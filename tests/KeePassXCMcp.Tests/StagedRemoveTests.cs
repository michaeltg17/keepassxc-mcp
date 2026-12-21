using KeePassXCMcp.Infra;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;

namespace KeePassXCMcp.Tests;

/// <summary>The staging delete flow (vault_staged_remove): recycle-only disposition,
/// the exact-path confirm knob, and the sidecar cleanup (manifest record + provenance).
/// Talks the real MCP protocol to the built exe; recycle-bin presence is proven with a
/// RAW keepassxc-cli search (listings deliberately hide recycled entries — that absence
/// is the expected behavior, not proof).</summary>
public class StagedRemoveTests
{
    private static string Text(CallToolResult result) =>
        string.Join("\n", result.Content.OfType<TextContentBlock>().Select(c => c.Text));

    private static async Task<McpClient> ConnectAsync(VaultHarness harness)
    {
        var transport = new StdioClientTransport(new StdioClientTransportOptions
        {
            Name = "keepassxc-mcp",
            Command = VaultHarness.ServerExePath,
            Arguments = ["mcp"],
            EnvironmentVariables = new Dictionary<string, string?> { ["KEEPASSXC_MCP_CONFIG"] = harness.Paths.ConfigFile },
        });
        return await McpClient.CreateAsync(transport);
    }

    [RequiresCliFact]
    public async Task Stage_Promote_Request_Then_Remove_GoneFromEverySidecar()
    {
        //Given a staged value and a recorded promotion request that promises to promote it
        using var harness = await VaultHarness.CreateAsync();
        await using var client = await ConnectAsync(harness);

        var stage = Text(await client.CallToolAsync("vault_stage_value", new Dictionary<string, object?>
        {
            ["label"] = "Inbox/RemoveMe",
            ["value"] = "doomed-secret-value-1",
        }));
        stage.Should().Contain("Staged into sandbox");

        var promote = Text(await client.CallToolAsync("vault_promote", new Dictionary<string, object?>()));
        promote.Should().Contain("Promotion request recorded");

        //When the entry is discarded with the exact-path confirm
        var remove = Text(await client.CallToolAsync("vault_staged_remove", new Dictionary<string, object?>
        {
            ["entryPath"] = "Inbox/RemoveMe",
            ["confirm"] = "Inbox/RemoveMe",
        }));

        //Then: the receipt says plainly what happened — recycled, not purged
        remove.Should().Contain("RECYCLED, not purged").And.Contain("recycled");

        //Then: no sidecar still advertises it — not the staged listing, not the promotion manifest, not
        // provenance
        var list = Text(await client.CallToolAsync("vault_list_staged", new Dictionary<string, object?>()));
        list.Should().NotContain("Inbox/RemoveMe");
        var pending = PendingRequest.TryLoad(harness.Paths);
        pending.Should().NotBeNull();
        pending!.Entries.Should().NotContain(e => e.Path == "Inbox/RemoveMe");
        ProvenanceStore.Load(harness.Paths).Records.Should().NotContain(r => r.Path == "Inbox/RemoveMe");

        //Then: the recycle claim is proven RAW — keepassxc-cli search still finds the entry parked under
        // Recycle Bin (a filtered ls would not; that absence is expected, not proof). Recovery is
        // the KeePassXC GUI.
        var search = await harness.Cli.SearchAsync(harness.StagingPath, VaultHarness.StagingPassword, null, "RemoveMe");
        Assert.True(search.Success, search.FailureSummary);
        search.StdOut.Should().Contain("Recycle Bin").And.Contain("RemoveMe");
    }

    [RequiresCliFact]
    public async Task Remove_ConfirmMismatch_Refuses_EntryAndSidecarsUntouched()
    {
        //Given a staged entry with a provenance record, and a connected MCP client
        using var harness = await VaultHarness.CreateAsync();
        await harness.StageAsync("Inbox", "KeepMe", "notes");
        var prov = ProvenanceStore.Load(harness.Paths);
        prov.Upsert("Inbox/KeepMe", null, Origin.SeenByModel);
        prov.Save(harness.Paths);
        await using var client = await ConnectAsync(harness);

        //When the confirm text does not equal the entry path
        var reply = Text(await client.CallToolAsync("vault_staged_remove", new Dictionary<string, object?>
        {
            ["entryPath"] = "Inbox/KeepMe",
            ["confirm"] = "Inbox/WRONG",
        }));

        //Then: it refuses, and the entry and its provenance are exactly as they were
        reply.Should().Contain("Error").And.Contain("confirmation does not match");

        (await harness.StagedEntryPathsAsync()).Should().Contain("Inbox/KeepMe");
        ProvenanceStore.Load(harness.Paths).Records.Should().Contain(r => r.Path == "Inbox/KeepMe");
    }

    [RequiresCliFact]
    public async Task Remove_MistypedPath_ErrorsWithCurrentListing()
    {
        //Given one staged entry, and a connected MCP client
        using var harness = await VaultHarness.CreateAsync();
        await harness.StageAsync("Inbox", "RealEntry", "notes");
        await using var client = await ConnectAsync(harness);

        //When removal is asked for a path that was never staged
        var reply = Text(await client.CallToolAsync("vault_staged_remove", new Dictionary<string, object?>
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

        await client.CallToolAsync("vault_stage_value", new Dictionary<string, object?>
        {
            ["label"] = "Inbox/ReStaged",
            ["value"] = "first-value-aaa",
        });
        var remove = Text(await client.CallToolAsync("vault_staged_remove", new Dictionary<string, object?>
        {
            ["entryPath"] = "Inbox/ReStaged",
            ["confirm"] = "Inbox/ReStaged",
        }));
        remove.Should().Contain("RECYCLED");
        ProvenanceStore.Load(harness.Paths).Records.Should().BeEmpty();

        //When the SAME path is staged again with a new value
        var restage = Text(await client.CallToolAsync("vault_stage_value", new Dictionary<string, object?>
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
        var prov = ProvenanceStore.Load(harness.Paths);
        var rec = Assert.Single(prov.Records);
        rec.Path.Should().Be("Inbox/ReStaged");
        rec.Origin.Should().Be(Origin.SeenByModel);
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
        var search = await harness.Cli.SearchAsync(harness.StagingPath, VaultHarness.StagingPassword, null, "ReStaged");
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
            Text(await client.CallToolAsync("vault_stage_entry", new Dictionary<string, object?>
            {
                ["group"] = "WireGuard", ["title"] = "vpn-laptop", ["notes"] = "v1", ["files"] = new[] { conf },
            })).Should().Contain("Staged into sandbox");
            Text(await client.CallToolAsync("vault_staged_remove", new Dictionary<string, object?>
            {
                ["entryPath"] = "WireGuard/vpn-laptop", ["confirm"] = "WireGuard/vpn-laptop",
            })).Should().Contain("RECYCLED");

            //When the same path is re-staged with fresh content — the attachment keeps its NAME so the
            // live copy is provable by the NEW sha256
            File.WriteAllText(conf, "v2 conf bytes with different content");
            var expectedSha = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(conf)));
            var restage = Text(await client.CallToolAsync("vault_stage_entry", new Dictionary<string, object?>
            {
                ["group"] = "WireGuard", ["title"] = "vpn-laptop", ["notes"] = "v2", ["files"] = new[] { conf },
            }));

            //Then: the tool says plainly that a recycled copy was replaced
            restage.Should().Contain("Staged into sandbox").And.Contain(expectedSha)
                .And.Contain("\"ReplacedRecycledCopy\": true");

            //Then: the entry is LIVE — in the real listing, with the new attachment, and
            // the raw database shows exactly one copy, none under Recycle Bin
            (await harness.StagedEntryPathsAsync()).Should().Contain("WireGuard/vpn-laptop");
            var list = Text(await client.CallToolAsync("vault_list_staged", new Dictionary<string, object?>()));
            list.Should().Contain("WireGuard/vpn-laptop");
            var search = await harness.Cli.SearchAsync(harness.StagingPath, VaultHarness.StagingPassword, null, "vpn-laptop");
            search.StdOut.Should().Contain("WireGuard/vpn-laptop").And.NotContain("Recycle Bin");
        }
        finally { Directory.Delete(dir, true); }
    }

    [RequiresCliFact]
    public async Task RestageValue_After_StagedRemove_ReceiptAndTextSayTheCopyWasSuperseded()
    {
        //Given the value-ingest flows — the 0.4.0-beta.7 drill found this gap in them: vault_stage_entry
        // reported ReplacedRecycledCopy, the value flows did not.
        using var harness = await VaultHarness.CreateAsync();
        await using var client = await ConnectAsync(harness);

        //When a label is staged while nothing is parked behind it
        var first = Text(await client.CallToolAsync("vault_stage_value", new Dictionary<string, object?>
        {
            ["label"] = "Inbox/WgKey", ["value"] = "wireguard-key-v1",
        }));

        //Then: the receipt reports the flag as false and says nothing about superseding — the sentence
        // appears only when a parked copy really was replaced
        first.Should().Contain("Staged into sandbox")
            .And.Contain("\"ReplacedRecycledCopy\": false").And.NotContain("superseded");

        //When that entry is discarded, so a copy now sits in the staging Recycle Bin
        var discard = Text(await client.CallToolAsync("vault_staged_remove", new Dictionary<string, object?>
        {
            ["entryPath"] = "Inbox/WgKey", ["confirm"] = "Inbox/WgKey",
        }));

        //Then: the discard says plainly that the copy was recycled
        discard.Should().Contain("RECYCLED");

        //When the same label is staged again with a new value
        var restage = Text(await client.CallToolAsync("vault_stage_value", new Dictionary<string, object?>
        {
            ["label"] = "Inbox/WgKey", ["value"] = "wireguard-key-v2",
        }));

        //Then: the receipt reports the superseding AND the text says it in words —
        // "ReplacedRecycledCopy": true alone left the caller unable to tell a re-created entry from
        // an updated one
        restage.Should().Contain("\"ReplacedRecycledCopy\": true").And.Contain("superseded");

        //Then: the entry is genuinely LIVE — in the real listing with the new value, and nothing left
        // parked under Recycle Bin
        (await harness.StagedEntryPathsAsync()).Should().Contain("Inbox/WgKey");
        (await harness.ReadStagedValueAsync("Inbox/WgKey")).Should().Be("wireguard-key-v2");
        var search = await harness.Cli.SearchAsync(harness.StagingPath, VaultHarness.StagingPassword, null, "WgKey");
        search.StdOut.Should().Contain("Inbox/WgKey").And.NotContain("Recycle Bin");
    }

    [RequiresCliFact]
    public async Task RecycleSemantics_BinPathPurgeFreesThePathForRecreate()
    {
        //Given the raw-CLI semantics the re-stage recovery is built on: an entry staged into the
        // staging database and then removed from it.
        using var harness = await VaultHarness.CreateAsync();
        await harness.StageAsync("Inbox", "Pinned", "v1");
        (await harness.Cli.RemoveEntryAsync(harness.StagingPath, VaultHarness.StagingPassword, null, "Inbox/Pinned"))
            .Success.Should().BeTrue();

        //Then: the removed copy parks under 'Recycle Bin/<title>' — the group path is lost, and the live
        // listing hides it
        var raw = await harness.Cli.ListEntryPathsAsync(harness.StagingPath, VaultHarness.StagingPassword, null);
        raw.Should().Contain("Recycle Bin/Pinned").And.NotContain("Inbox/Pinned");
        (await harness.StagedEntryPathsAsync()).Should().NotContain("Inbox/Pinned"); // the live listing hides it

        //When the original path is asked for anyway
        Func<Task> showParked = async () => await harness.Cli.ShowAsync(harness.StagingPath, VaultHarness.StagingPassword, null, "Inbox/Pinned");

        //Then: it does not resolve the parked copy — show exits 1 (verified against the real CLI)
        await Assert.ThrowsAsync<KeePassXCCliException>(showParked);

        //When `rm` runs on the BIN path
        var purge = await harness.Cli.RemoveEntryAsync(harness.StagingPath, VaultHarness.StagingPassword, null, "Recycle Bin/Pinned");

        //Then: that call succeeds, and the copy is deleted for good — no path containing "Pinned" is left
        purge.Success.Should().BeTrue();
        (await harness.Cli.ListEntryPathsAsync(harness.StagingPath, VaultHarness.StagingPassword, null))
            .Should().NotContain("Pinned"); // purged for good

        //When the original path is created again
        var recreate = await harness.Cli.AddEntryAsync(harness.StagingPath, VaultHarness.StagingPassword, null, "Inbox/Pinned", "v2");

        //Then: it succeeds, and the entry is live and listed — the purge freed the path
        recreate.Success.Should().BeTrue();
        (await harness.StagedEntryPathsAsync()).Should().Contain("Inbox/Pinned");
    }
}
