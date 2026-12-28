using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;

namespace KeePassXC.MCP.Tests;

/// <summary>The staging delete flow (vault_staged_remove): a hard delete (its `rm` parks a copy,
/// the flow clears the staging Recycle Bin after it — #64), the exact-path confirm knob, and the
/// sidecar cleanup (manifest record + provenance). Talks the real MCP protocol to the built exe;
/// what is and is not in the staging file is proven with a RAW keepassxc-cli search/listing —
/// our own listing filters Recycle Bin paths out, so its silence proves nothing either way.
/// The raw-CLI bin semantics that the supersede guards assume are pinned here too, at the CLI
/// call, so a change in the CLI's behaviour fails where the assumption is stated.</summary>
public class StagedRemoveTests
{
    private static string Text(CallToolResult result) =>
        string.Join('\n', result.Content.OfType<TextContentBlock>().Select(c => c.Text));

    private static async Task<McpClient> ConnectAsync(VaultHarness harness)
    {
        var transport = new StdioClientTransport(new StdioClientTransportOptions
        {
            Name = "keepassxc-mcp",
            Command = VaultHarness.ServerExePath,
            Arguments = ["mcp"],
            EnvironmentVariables = new Dictionary<string, string?>(StringComparer.Ordinal) { ["KEEPASSXC_MCP_CONFIG"] = harness.Paths.ConfigFile },
        });
        return await McpClient.CreateAsync(transport).ConfigureAwait(false);
    }

    [RequiresCliFact]
    public async Task Stage_Promote_Request_Then_Remove_GoneFromEverySidecar()
    {
        //Given a staged value and a recorded promotion request that promises to promote it
        using var harness = await VaultHarness.CreateAsync();
        await using var client = await ConnectAsync(harness);

        var stage = Text(await client.CallToolAsync("vault_stage_value", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["label"] = "Inbox/RemoveMe",
            ["value"] = "doomed-secret-value-1",
        }));
        stage.Should().Contain("Staged into sandbox");

        var promote = Text(await client.CallToolAsync("vault_promote", new Dictionary<string, object?>(StringComparer.Ordinal)));
        promote.Should().Contain("Promotion request recorded");

        //When the entry is discarded with the exact-path confirm
        var remove = Text(await client.CallToolAsync("vault_staged_remove", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["entryPath"] = "Inbox/RemoveMe",
            ["confirm"] = "Inbox/RemoveMe",
        }));

        //Then: the receipt says plainly what happened — deleted, with the bin cleared, not parked
        remove.Should().Contain("DELETED").And.Contain("\"Disposition\": \"deleted\"");

        //Then: no sidecar still advertises it — not the staged listing, not the promotion manifest, not
        // provenance
        var list = Text(await client.CallToolAsync("vault_list_staged", new Dictionary<string, object?>(StringComparer.Ordinal)));
        list.Should().NotContain("Inbox/RemoveMe");
        var pending = TestProtocol.ReadPendingRequest(harness.Paths.PendingFile);
        pending.Should().NotBeNull();
        pending.Entries.Should().NotContain(e => e.Path == "Inbox/RemoveMe");
        TestProtocol.ReadProvenance(harness.Paths.ProvenanceFile).Records.Should().NotContain(r => r.Path == "Inbox/RemoveMe");

        //Then: the delete is proven RAW, not through our own filtered view of the file: the real recursive
        // listing (`ls -R`, Recycle Bin included) holds no copy of that title anywhere. Before #64 this
        // asserted the opposite — the entry parked under 'Recycle Bin/RemoveMe'. That difference IS this
        // card: the CLI's `rm` parks a copy, and the flow now clears the bin after it, so recovery is no
        // longer a restore — stage or generate the entry again.
        var raw = await harness.Cli.EntryPathsAsync(harness.StagingPath, VaultHarness.StagingPassword, keyfilePath: null);
        raw.Should().NotContain("Inbox/RemoveMe")
            .And.NotContain(p => p.Contains("RemoveMe", StringComparison.OrdinalIgnoreCase));

        //Then: and this flow's own listing agrees — though its silence alone would prove nothing, since
        // the harness's staged listing leaves bin copies out by design
        (await harness.StagedEntryPathsAsync()).Should().NotContain("Inbox/RemoveMe");
    }

    [RequiresCliFact]
    public async Task Remove_ConfirmMismatch_Refuses_EntryAndSidecarsUntouched()
    {
        //Given a staged entry with a provenance record, and a connected MCP client
        using var harness = await VaultHarness.CreateAsync();
        await harness.StageAsync("Inbox", "KeepMe", "notes");
        TestProtocol.SeedProvenance(harness.Paths, ("Inbox/KeepMe", null, "seen-by-model"));
        await using var client = await ConnectAsync(harness);

        //When the confirm text does not equal the entry path
        var reply = Text(await client.CallToolAsync("vault_staged_remove", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["entryPath"] = "Inbox/KeepMe",
            ["confirm"] = "Inbox/WRONG",
        }));

        //Then: it refuses, and the entry and its provenance are exactly as they were
        reply.Should().Contain("Error").And.Contain("confirmation does not match");

        (await harness.StagedEntryPathsAsync()).Should().Contain("Inbox/KeepMe");
        TestProtocol.ReadProvenance(harness.Paths.ProvenanceFile).Records.Should().Contain(r => r.Path == "Inbox/KeepMe");
    }

    [RequiresCliFact]
    public async Task Remove_MistypedPath_ErrorsWithCurrentListing()
    {
        //Given one staged entry, and a connected MCP client
        using var harness = await VaultHarness.CreateAsync();
        await harness.StageAsync("Inbox", "RealEntry", "notes");
        await using var client = await ConnectAsync(harness);

        //When removal is asked for a path that was never staged
        var reply = Text(await client.CallToolAsync("vault_staged_remove", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["entryPath"] = "Inbox/NoSuchEntry",
            ["confirm"] = "Inbox/NoSuchEntry",
        }));

        //Then: the error carries the CURRENT staged listing — the agent can self-correct without guessing
        reply.Should().Contain("Error").And.Contain("is not in staging").And.Contain("Inbox/RealEntry"); // the current staged listing comes with the error

        (await harness.StagedEntryPathsAsync()).Should().Contain("Inbox/RealEntry"); // nothing changed
    }

    [RequiresCliFact]
    public async Task Remove_ThenRestage_SamePath_CleanProvenanceUpsert()
    {
        //Given an entry staged with one value, then discarded
        using var harness = await VaultHarness.CreateAsync();
        await using var client = await ConnectAsync(harness);

        await client.CallToolAsync("vault_stage_value", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["label"] = "Inbox/ReStaged",
            ["value"] = "first-value-aaa",
        });
        var remove = Text(await client.CallToolAsync("vault_staged_remove", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["entryPath"] = "Inbox/ReStaged",
            ["confirm"] = "Inbox/ReStaged",
        }));
        remove.Should().Contain("DELETED");
        TestProtocol.ReadProvenance(harness.Paths.ProvenanceFile).Records.Should().BeEmpty();

        //When the SAME path is staged again with a new value
        var restage = Text(await client.CallToolAsync("vault_stage_value", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["label"] = "Inbox/ReStaged",
            ["value"] = "second-value-bbb",
        }));

        //Then: the stage succeeds
        restage.Should().Contain("Staged into sandbox");

        //Then: provenance upserts one fresh record for that path — not the old one, carried over. It is
        // brand new in the only way the record can now say so: created and last changed in the same
        // instant, with no earlier value's history attached to it. (It used to be proved by the
        // fingerprint not matching the first value and matching the second; the ledger holds neither.)
        var prov = TestProtocol.ReadProvenance(harness.Paths.ProvenanceFile);
        var rec = prov.Records.Should().ContainSingle().Subject;
        rec.Path.Should().Be("Inbox/ReStaged");
        rec.Origin.Should().Be("seen-by-model");
        rec.CreatedAtUtc.Should().Be(rec.LastChangedUtc,
            "a record reused from the discarded entry would carry its earlier CreatedAtUtc");

        //Then: the file on disk carries nothing of either value — neither the values themselves nor a
        // hash of them, which is what used to be written here
        var sidecar = await File.ReadAllTextAsync(harness.Paths.ProvenanceFile, TestContext.Current.CancellationToken);
        sidecar.Should().NotContain("first-value-aaa").And.NotContain("second-value-bbb")
            .And.NotContain("fingerprint").And.NotContain("Sha256");

        //Then: the re-staged entry is LIVE — visible in the real listing, and the raw database shows
        // exactly one copy, not parked under Recycle Bin (the field anomaly: a "successful" stage
        // that wrote into the recycled copy and listed nothing, because success was checked only via
        // show, never via the listing)
        (await harness.StagedEntryPathsAsync()).Should().Contain("Inbox/ReStaged");
        var search = await harness.Cli.SearchAsync(harness.StagingPath, VaultHarness.StagingPassword, keyfilePath: null, "ReStaged");
        search.StdOut.Should().Contain("Inbox/ReStaged").And.NotContain("Recycle Bin");
    }

    [RequiresCliFact]
    public async Task RestageEntry_After_StagedRemove_EntryIsLiveAgain()
    {
        //Given an entry with notes + an attachment (the WG-config shape that hit the field
        // bug): staged, then discarded — the symptom was two successful calls and an entry
        // that never listed again, because the re-stage wrote into the recycled copy
        using var harness = await VaultHarness.CreateAsync();
        await using var client = await ConnectAsync(harness);
        var dir = Directory.CreateTempSubdirectory("kpxc-restage-").FullName;
        var conf = Path.Combine(dir, "vpn-laptop.conf");
        try
        {
            File.WriteAllText(conf, "v1 conf bytes");
            Text(await client.CallToolAsync("vault_stage_entry", new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["group"] = "WireGuard",
                ["title"] = "vpn-laptop",
                ["notes"] = "v1",
                ["files"] = new[] { conf },
            })).Should().Contain("Staged into sandbox");
            Text(await client.CallToolAsync("vault_staged_remove", new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["entryPath"] = "WireGuard/vpn-laptop",
                ["confirm"] = "WireGuard/vpn-laptop",
            })).Should().Contain("DELETED");

            //When the same path is re-staged with fresh content — the attachment keeps its NAME so the
            // live copy is provable by the NEW sha256
            File.WriteAllText(conf, "v2 conf bytes with different content");
            var expectedSha = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(conf)));
            var restage = Text(await client.CallToolAsync("vault_stage_entry", new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["group"] = "WireGuard",
                ["title"] = "vpn-laptop",
                ["notes"] = "v2",
                ["files"] = new[] { conf },
            }));

            //Then: it creates the entry fresh with the new attachment and claims NO supersede — the discard
            // cleared the bin, so there was no copy left to supersede. (The positive case, where a copy
            // really is parked by a raw keepassxc-cli `rm`, is pinned by SecretFlowsTests
            // GenerateVerb_AfterParkedCopy / StageVerb_PipedValue_AfterParkedCopy. The field bug this test
            // was written for — a stage that wrote into the recycled copy and listed nothing — is what a
            // hard delete rules out at the source.)
            restage.Should().Contain("Staged into sandbox").And.Contain(expectedSha)
                .And.Contain("\"ReplacedRecycledCopy\": false").And.NotContain("superseded");

            //Then: the entry is LIVE — in the real listing, with the new attachment, and
            // the raw database shows exactly one copy, none under Recycle Bin
            (await harness.StagedEntryPathsAsync()).Should().Contain("WireGuard/vpn-laptop");
            var list = Text(await client.CallToolAsync("vault_list_staged", new Dictionary<string, object?>(StringComparer.Ordinal)));
            list.Should().Contain("WireGuard/vpn-laptop");
            var search = await harness.Cli.SearchAsync(harness.StagingPath, VaultHarness.StagingPassword, keyfilePath: null, "vpn-laptop");
            search.StdOut.Should().Contain("WireGuard/vpn-laptop").And.NotContain("Recycle Bin");
        }
        finally { Directory.Delete(dir, recursive: true); }
    }

    [RequiresCliFact]
    public async Task RestageValue_After_ARawRemove_ReceiptAndTextSayTheCopyWasSuperseded()
    {
        //Given the value-ingest flows — the 0.4.0-beta.7 drill found this gap in them: vault_stage_entry
        // reported ReplacedRecycledCopy, the value flows did not.
        using var harness = await VaultHarness.CreateAsync();
        await using var client = await ConnectAsync(harness);

        //When a label is staged while nothing is parked behind it
        var first = Text(await client.CallToolAsync("vault_stage_value", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["label"] = "Inbox/WgKey",
            ["value"] = "wireguard-key-v1",
        }));

        //Then: the receipt reports the flag as false and says nothing about superseding — the sentence
        // appears only when a parked copy really was replaced
        first.Should().Contain("Staged into sandbox")
            .And.Contain("\"ReplacedRecycledCopy\": false").And.NotContain("superseded");

        //When the entry is parked in the staging Recycle Bin by a RAW keepassxc-cli rm — what a human
        // tidying staging does. (It is no longer what vault_staged_remove does: since #64 that flow
        // clears the bin, and the matching case is RestageValue_After_StagedRemove_ClaimsNoSupersede.)
        (await harness.Cli.RemoveEntryAsync(harness.StagingPath, VaultHarness.StagingPassword, keyfilePath: null, "Inbox/WgKey"))
            .Success.Should().BeTrue();
        var parked = await harness.Cli.EntryPathsAsync(harness.StagingPath, VaultHarness.StagingPassword, keyfilePath: null);
        parked.Should().Contain("Recycle Bin/WgKey");

        //When the same label is staged again with a new value
        var restage = Text(await client.CallToolAsync("vault_stage_value", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["label"] = "Inbox/WgKey",
            ["value"] = "wireguard-key-v2",
        }));

        //Then: the receipt reports the superseding AND the text says it in words —
        // "ReplacedRecycledCopy": true alone left the caller unable to tell a re-created entry from
        // an updated one
        restage.Should().Contain("\"ReplacedRecycledCopy\": true").And.Contain("superseded");

        //Then: the entry is genuinely LIVE — in the real listing with the new value, and nothing left
        // parked under Recycle Bin
        (await harness.StagedEntryPathsAsync()).Should().Contain("Inbox/WgKey");
        (await harness.ReadStagedValueAsync("Inbox/WgKey")).Should().Be("wireguard-key-v2");
        var search = await harness.Cli.SearchAsync(harness.StagingPath, VaultHarness.StagingPassword, keyfilePath: null, "WgKey");
        search.StdOut.Should().Contain("Inbox/WgKey").And.NotContain("Recycle Bin");
    }

    [RequiresCliFact]
    public async Task RestageValue_After_StagedRemove_ClaimsNoSupersede_BecauseTheDiscardLeftNothing()
    {
        //Given a staged value that was then discarded through the tool — the flow whose default changed
        // in #64: its rm parks a copy, the flow clears the bin after it
        using var harness = await VaultHarness.CreateAsync();
        await using var client = await ConnectAsync(harness);
        Text(await client.CallToolAsync("vault_stage_value", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["label"] = "Inbox/HardDelete",
            ["value"] = "before-value",
        })).Should().Contain("Staged into sandbox");
        Text(await client.CallToolAsync("vault_staged_remove", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["entryPath"] = "Inbox/HardDelete",
            ["confirm"] = "Inbox/HardDelete",
        })).Should().Contain("DELETED");

        //Then (the measurement this card is about): the RAW listing shows no copy at all — not the entry,
        // not a parked one
        var raw = await harness.Cli.EntryPathsAsync(harness.StagingPath, VaultHarness.StagingPassword, keyfilePath: null);
        raw.Should().NotContain("Inbox/HardDelete").And.NotContain("Recycle Bin/HardDelete");

        //When the same label is staged again
        var restage = Text(await client.CallToolAsync("vault_stage_value", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["label"] = "Inbox/HardDelete",
            ["value"] = "after-value",
        }));

        //Then: it is created fresh and the receipts do not claim a supersede they did not do
        restage.Should().Contain("Staged into sandbox")
            .And.Contain("\"ReplacedRecycledCopy\": false").And.NotContain("superseded");
        (await harness.ReadStagedValueAsync("Inbox/HardDelete")).Should().Be("after-value");
    }

    [RequiresCliFact]
    public async Task RestageValueAtRoot_After_StagedRemove_CreatesFresh_LeavesNothingInTheBin()
    {
        //Given a value staged at the VAULT ROOT (no group) and then discarded through the tool. This is the
        // field shape behind #90 — a discarded entry left a copy in the staging bin and the same name was
        // staged again at the root — and the shape no staging test took before #63 asked for it, which is
        // exactly why the root/group difference in the CLI's path resolution stayed invisible (measured pair:
        // RecycleSemantics_BinPathPurgeFreesThePathForRecreate below).
        using var harness = await VaultHarness.CreateAsync();
        await using var client = await ConnectAsync(harness);
        Text(await client.CallToolAsync("vault_stage_value", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["label"] = "RootRestage",
            ["value"] = "before-root-value",
        })).Should().Contain("Staged into sandbox");
        Text(await client.CallToolAsync("vault_staged_remove", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["entryPath"] = "RootRestage",
            ["confirm"] = "RootRestage",
        })).Should().Contain("DELETED");

        //Then: the RAW listing holds neither the entry nor a parked copy of it — the discard cleared the bin,
        // so the root path is free. Proven at the root as well as at a grouped path, because at the root the
        // bin child is what would have blocked the create.
        var raw = await harness.Cli.EntryPathsAsync(harness.StagingPath, VaultHarness.StagingPassword, keyfilePath: null);
        raw.Should().NotContain("RootRestage").And.NotContain("Recycle Bin/RootRestage");

        //When the same root label is staged again
        var restage = Text(await client.CallToolAsync("vault_stage_value", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["label"] = "RootRestage",
            ["value"] = "after-root-value",
        }));

        //Then: it creates a live entry at the root and claims no supersede — there was nothing to supersede.
        // This is the case that says the parked-collision purge #63 removes is not what makes the flow a
        // human actually takes work: the bin is already empty by the time the create is asked for.
        restage.Should().Contain("Staged into sandbox")
            .And.Contain("\"ReplacedRecycledCopy\": false").And.NotContain("superseded");
        (await harness.StagedEntryPathsAsync()).Should().Contain("RootRestage");
        (await harness.ReadStagedValueAsync("RootRestage")).Should().Be("after-root-value");
        (await harness.Cli.EntryPathsAsync(harness.StagingPath, VaultHarness.StagingPassword, keyfilePath: null))
            .Should().NotContain("Recycle Bin/RootRestage");
    }

    [RequiresCliFact]
    public async Task RestageValueAtRoot_After_ARawRemove_Errors_TheWriteWentIntoTheParkedCopy()
    {
        //Given a value staged at the vault ROOT and then discarded with a RAW keepassxc-cli rm — the only way a
        // copy still reaches the staging bin (since #64 the tool's own discard clears it). This is exactly the
        // state the parked-copy guard removed in #63 used to repair by deleting the copy and creating again, so
        // the case says what that flow answers now instead.
        using var harness = await VaultHarness.CreateAsync();
        await using var client = await ConnectAsync(harness);
        Text(await client.CallToolAsync("vault_stage_value", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["label"] = "RootClash",
            ["value"] = "first-root-value",
        })).Should().Contain("Staged into sandbox");
        (await harness.Cli.RemoveEntryAsync(harness.StagingPath, VaultHarness.StagingPassword, keyfilePath: null, "RootClash"))
            .Success.Should().BeTrue();
        (await harness.Cli.EntryPathsAsync(harness.StagingPath, VaultHarness.StagingPassword, keyfilePath: null))
            .Should().Contain("Recycle Bin/RootClash");

        //When the same root label is staged again through the tool
        var reply = Text(await client.CallToolAsync("vault_stage_value", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["label"] = "RootClash",
            ["value"] = "second-root-value",
        }));

        //Then: an error, and it names the path. At the root the single-segment create IS refused by the parked
        // copy (pinned at the CLI call in RecycleSemantics_BinPathPurgeFreesThePathForRecreate), so the flow
        // falls through to its update verb — measured: `edit -p` exits 0 and puts the value in the copy IN the
        // Recycle Bin — and the live-listing check is what turns that into a failure. That check is the reason
        // removing the guard was safe: no staging write reports success for an entry the listing does not see.
        reply.Should().Contain("Error").And.Contain("not visible in the live staging listing").And.Contain("RootClash");

        //Then: nothing claims a staged entry. The live listing holds no such path, and the only copy that exists
        // is the bin one — mutated, which is the honest cost of the removed repair, and loud rather than a wrong
        // success (the F12b anomaly these checks were written for).
        (await harness.StagedEntryPathsAsync()).Should().NotContain("RootClash");
        (await harness.Cli.EntryPathsAsync(harness.StagingPath, VaultHarness.StagingPassword, keyfilePath: null))
            .Should().NotContain("RootClash").And.Contain("Recycle Bin/RootClash");

        //Then: the error names the path and never the value — same as every other value-flow answer
        reply.Should().NotContain("first-root-value").And.NotContain("second-root-value");
    }

    [RequiresCliFact]
    public async Task RecycleSemantics_BinPathPurgeFreesThePathForRecreate()
    {
        //Given the raw-CLI semantics the supersede guards assume: an entry staged into the staging
        // database and then removed from it, with no flow of ours involved.
        //
        // This is where those CLI facts live, on purpose. The rule is NOT "an add never collides with
        // Recycle-Bin contents" — that is only true for a path with a group in it. Measured, and pinned
        // below for both shapes (#63): a single-segment path at the vault root is resolved against EVERY
        // entry whose leaf has that title, the Recycle-Bin child included, while a "Group/Title" path is
        // resolved only inside its own group. What makes the production guard dead is not the path shape but
        // #64: `vault_staged_remove` clears the bin, so no flow of ours leaves a copy there.
        using var harness = await VaultHarness.CreateAsync();
        await harness.StageAsync("Inbox", "Pinned", "v1");
        (await harness.Cli.RemoveEntryAsync(harness.StagingPath, VaultHarness.StagingPassword, keyfilePath: null, "Inbox/Pinned"))
            .Success.Should().BeTrue();

        //Then: the removed copy parks under 'Recycle Bin/<title>' — the group path is lost, and the live
        // listing hides it
        var raw = await harness.Cli.EntryPathsAsync(harness.StagingPath, VaultHarness.StagingPassword, keyfilePath: null);
        raw.Should().Contain("Recycle Bin/Pinned").And.NotContain("Inbox/Pinned");
        (await harness.StagedEntryPathsAsync()).Should().NotContain("Inbox/Pinned"); // the live listing hides it

        //When the original path is asked for anyway
        var parked = await harness.Cli.ShowRawAsync(harness.StagingPath, VaultHarness.StagingPassword, keyfilePath: null, "Inbox/Pinned");

        //Then: it does not resolve the parked copy — show exits 1 (verified against the real CLI), and the
        // failure text does not pretend the path exists
        parked.Success.Should().BeFalse("a copy in the bin is not the live entry at its old path");
        parked.StdOut.Should().BeEmpty("nothing was printed, so nothing was read");

        //When `rm` runs on the BIN path
        var purge = await harness.Cli.RemoveEntryAsync(harness.StagingPath, VaultHarness.StagingPassword, keyfilePath: null, "Recycle Bin/Pinned");

        //Then: that call succeeds, and the copy is deleted for good — no path containing "Pinned" is left
        purge.Success.Should().BeTrue();
        (await harness.Cli.EntryPathsAsync(harness.StagingPath, VaultHarness.StagingPassword, keyfilePath: null))
            .Should().NotContain("Pinned"); // purged for good

        //When the original path is created again
        var recreate = await harness.Cli.AddEntryAsync(harness.StagingPath, VaultHarness.StagingPassword, keyfilePath: null, "Inbox/Pinned", "v2");

        //Then: it succeeds, and the entry is live and listed — the purge freed the path
        recreate.Success.Should().BeTrue();
        (await harness.StagedEntryPathsAsync()).Should().Contain("Inbox/Pinned");

        // ── the other half of the rule, measured for #63: the same shape asked at the VAULT ROOT, where the
        // path has ONE segment. A single-segment path is resolved against every entry whose leaf has that
        // title — the Recycle-Bin child included — while a group-qualified path is resolved only inside its
        // own group. That is the whole difference, and every case above is grouped.
        (await harness.Cli.AddEntryAsync(harness.StagingPath, VaultHarness.StagingPassword, keyfilePath: null, "RootPinned", "v1"))
            .Success.Should().BeTrue();
        (await harness.Cli.RemoveEntryAsync(harness.StagingPath, VaultHarness.StagingPassword, keyfilePath: null, "RootPinned"))
            .Success.Should().BeTrue();
        (await harness.Cli.EntryPathsAsync(harness.StagingPath, VaultHarness.StagingPassword, keyfilePath: null))
            .Should().Contain("Recycle Bin/RootPinned");

        //Then: a single-segment create at that title IS refused, and the answer has exactly the shape the
        // collision test in StagingOps matched on — "Could not create entry" with EMPTY stdout (an answer
        // this code does not understand was never treated as a collision)
        var collide = await harness.Cli.AddEntryAsync(harness.StagingPath, VaultHarness.StagingPassword, keyfilePath: null, "RootPinned", "v2");
        collide.Success.Should().BeFalse();
        collide.StdErr.Should().Contain("Could not create entry");
        collide.StdOut.Should().BeEmpty();

        //Then: `show` DOES resolve the parked copy at the root (contrast with 'Inbox/Pinned' above, which
        // exits 1) — the root name found it. And a write falls THROUGH into it: `edit` exits 0 and puts the
        // notes in the copy in the Recycle Bin, which `show` reads back while the live listing stays empty.
        // That is what create-collides-then-edits does at the root, and it is why the live listing, not
        // `show`, is the oracle for "staged": show cannot tell a live entry from a parked one.
        (await harness.Cli.ShowAsync(harness.StagingPath, VaultHarness.StagingPassword, keyfilePath: null, "RootPinned")).StdOut
            .Should().Contain("Title: RootPinned");
        (await harness.Cli.EditNotesAsync(harness.StagingPath, VaultHarness.StagingPassword, keyfilePath: null, "RootPinned", "edited-into-the-bin"))
            .Success.Should().BeTrue();
        (await harness.Cli.ShowAsync(harness.StagingPath, VaultHarness.StagingPassword, keyfilePath: null, "RootPinned")).StdOut
            .Should().Contain("edited-into-the-bin");
        (await harness.StagedEntryPathsAsync()).Should().NotContain("RootPinned");

        //When that bin copy is purged, the root path is free again, and the next create lands live
        (await harness.Cli.RemoveEntryAsync(harness.StagingPath, VaultHarness.StagingPassword, keyfilePath: null, "Recycle Bin/RootPinned"))
            .Success.Should().BeTrue();
        (await harness.Cli.AddEntryAsync(harness.StagingPath, VaultHarness.StagingPassword, keyfilePath: null, "RootPinned", "v3"))
            .Success.Should().BeTrue();
        (await harness.StagedEntryPathsAsync()).Should().Contain("RootPinned");
    }

    [RequiresCliFact]
    public async Task BinCopyDoesNotCollideWithAnAdd_AtTheOriginalPath()
    {
        //Given a copy sitting in the staging Recycle Bin: staged with the real CLI, then removed with the
        // real CLI. Nothing here goes through vault_staged_remove — since #64 that flow clears the bin, so
        // the only way to have a bin copy is a raw rm (a human tidying staging does exactly this).
        using var harness = await VaultHarness.CreateAsync();
        await harness.StageAsync("Inbox", "Guarded", "v1");
        (await harness.Cli.RemoveEntryAsync(harness.StagingPath, VaultHarness.StagingPassword, keyfilePath: null, "Inbox/Guarded"))
            .Success.Should().BeTrue();

        //Then: the copy is really there (a filtered listing would hide it — that silence proves nothing)
        (await harness.Cli.EntryPathsAsync(harness.StagingPath, VaultHarness.StagingPassword, keyfilePath: null))
            .Should().Contain("Recycle Bin/Guarded");

        //When `add` is asked for the ORIGINAL path while that copy sits in the bin
        var add = await harness.Cli.AddEntryAsync(harness.StagingPath, VaultHarness.StagingPassword, keyfilePath: null, "Inbox/Guarded", "v2");

        //Then: it succeeds. For a GROUPED path the CLI does not collide a create with Recycle-Bin contents —
        // which is the half every flow of ours takes (all staging writes name a group), and the reason the
        // parked-collision purge in StagingOps had no reachable input. The other half is pinned next door:
        // at the vault root a single-segment create IS refused by the bin copy
        // (RecycleSemantics_BinPathPurgeFreesThePathForRecreate).
        add.Success.Should().BeTrue();

        //Then: and the two coexist — the entry is live and listed, and the bin copy is untouched. Nothing
        // purged it, because nothing was asked to.
        (await harness.StagedEntryPathsAsync()).Should().Contain("Inbox/Guarded");
        (await harness.Cli.EntryPathsAsync(harness.StagingPath, VaultHarness.StagingPassword, keyfilePath: null))
            .Should().Contain("Recycle Bin/Guarded");

        //When the same leaf name is created in ANOTHER group while that copy is still parked, and the group
        // exists — which is what every staging write does first, through EnsureGroupAsync
        await harness.Cli.EnsureGroupAsync(harness.StagingPath, VaultHarness.StagingPassword, keyfilePath: null, "OtherGuarded");

        //Then: it succeeds as well. A group-qualified path is resolved inside its own group, so it never
        // reaches the Recycle-Bin child: a parked copy does not block that name anywhere but at the root.
        (await harness.Cli.AddEntryAsync(harness.StagingPath, VaultHarness.StagingPassword, keyfilePath: null, "OtherGuarded/Guarded", "v2"))
            .Success.Should().BeTrue();

        //Then: what does answer "Could not create entry" for a group-qualified path is a MISSING group —
        // measured because the collision test in StagingOps reads exactly those words (with empty stdout) as
        // "the path is taken". Those two answers are indistinguishable from the CLI's output, so the safety of
        // reading them as a collision rests on the caller having created the group first — never on the words.
        var noGroup = await harness.Cli.AddEntryAsync(harness.StagingPath, VaultHarness.StagingPassword, keyfilePath: null, "NoSuchGroup/Guarded", "v3");
        noGroup.Success.Should().BeFalse();
        noGroup.StdErr.Should().Contain("Could not create entry");
        noGroup.StdOut.Should().BeEmpty();
    }
}
