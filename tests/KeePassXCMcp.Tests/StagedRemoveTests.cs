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
        // given: a staged value and a recorded promotion request that promises to promote it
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

        // when: the entry is discarded with the exact-path confirm, then: the receipt says
        // plainly what happened: recycled, not purged
        var remove = Text(await client.CallToolAsync("vault_staged_remove", new Dictionary<string, object?>
        {
            ["entryPath"] = "Inbox/RemoveMe",
            ["confirm"] = "Inbox/RemoveMe",
        }));
        remove.Should().Contain("RECYCLED, not purged").And.Contain("recycled");

        // then: no sidecar still advertises it — not the staged listing, not the promotion
        // manifest, not provenance
        var list = Text(await client.CallToolAsync("vault_list_staged", new Dictionary<string, object?>()));
        list.Should().NotContain("Inbox/RemoveMe");
        var pending = PendingRequest.TryLoad(harness.Paths);
        pending.Should().NotBeNull();
        pending!.Entries.Should().NotContain(e => e.Path == "Inbox/RemoveMe");
        ProvenanceStore.Load(harness.Paths).Records.Should().NotContain(r => r.Path == "Inbox/RemoveMe");

        // and: the recycle claim is proven RAW — keepassxc-cli search still finds the entry
        // parked under Recycle Bin (a filtered ls would not; that absence is expected, not
        // proof). Recovery is the KeePassXC GUI.
        var search = await harness.Cli.SearchAsync(harness.StagingPath, VaultHarness.StagingPassword, null, "RemoveMe");
        Assert.True(search.Success, search.FailureSummary);
        search.StdOut.Should().Contain("Recycle Bin").And.Contain("RemoveMe");
    }

    [RequiresCliFact]
    public async Task Remove_ConfirmMismatch_Refuses_EntryAndSidecarsUntouched()
    {
        // given: a staged entry with a provenance record
        using var harness = await VaultHarness.CreateAsync();
        await harness.StageAsync("Inbox", "KeepMe", "notes");
        var prov = ProvenanceStore.Load(harness.Paths);
        prov.Upsert("Inbox/KeepMe", null, Origin.SeenByModel, "fp");
        prov.Save(harness.Paths);

        // when: the confirm does not equal the entry path, then: refusal — and the entry
        // and its provenance are exactly as they were
        await using var client = await ConnectAsync(harness);
        var reply = Text(await client.CallToolAsync("vault_staged_remove", new Dictionary<string, object?>
        {
            ["entryPath"] = "Inbox/KeepMe",
            ["confirm"] = "Inbox/WRONG",
        }));
        reply.Should().Contain("Error").And.Contain("confirmation does not match");

        (await harness.StagedEntryPathsAsync()).Should().Contain("Inbox/KeepMe");
        ProvenanceStore.Load(harness.Paths).Records.Should().Contain(r => r.Path == "Inbox/KeepMe");
    }

    [RequiresCliFact]
    public async Task Remove_MistypedPath_ErrorsWithCurrentListing()
    {
        // given: one staged entry
        using var harness = await VaultHarness.CreateAsync();
        await harness.StageAsync("Inbox", "RealEntry", "notes");

        // when: removal is asked for a path that was never staged, then: an error that
        // carries the CURRENT staged listing — the agent can self-correct without guessing
        await using var client = await ConnectAsync(harness);
        var reply = Text(await client.CallToolAsync("vault_staged_remove", new Dictionary<string, object?>
        {
            ["entryPath"] = "Inbox/NoSuchEntry",
            ["confirm"] = "Inbox/NoSuchEntry",
        }));
        reply.Should().Contain("Error").And.Contain("is not in staging").And.Contain("Inbox/RealEntry"); // the current staged listing comes with the error

        (await harness.StagedEntryPathsAsync()).Should().Contain("Inbox/RealEntry"); // nothing changed
    }

    [RequiresCliFact]
    public async Task Remove_ThenRestage_SamePath_CleanProvenanceUpsert()
    {
        // given: an entry staged with one value, then discarded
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

        // when: the SAME path is staged again with a new value, then: provenance upserts a
        // single fresh record — no stale fingerprint, no retired leftovers from the old entry
        var restage = Text(await client.CallToolAsync("vault_stage_value", new Dictionary<string, object?>
        {
            ["label"] = "Inbox/ReStaged",
            ["value"] = "second-value-bbb",
        }));
        restage.Should().Contain("Staged into sandbox");

        var rec = Assert.Single(ProvenanceStore.Load(harness.Paths).Records);
        rec.Path.Should().Be("Inbox/ReStaged");
        rec.Origin.Should().Be(Origin.SeenByModel);
        rec.RetiredFingerprints.Should().BeEmpty();
        rec.FingerprintSha256.Should().NotBe(Hashing.Sha256Hex("first-value-aaa"));
        rec.FingerprintSha256.Should().Be(Hashing.Sha256Hex("second-value-bbb"));

        // and: the re-staged entry is LIVE — visible in the real listing, and the raw
        // database shows exactly one copy, not parked under Recycle Bin (the field
        // anomaly: a "successful" stage that wrote into the recycled copy and listed
        // nothing, because success was checked only via show, never via the listing)
        (await harness.StagedEntryPathsAsync()).Should().Contain("Inbox/ReStaged");
        var search = await harness.Cli.SearchAsync(harness.StagingPath, VaultHarness.StagingPassword, null, "ReStaged");
        search.StdOut.Should().Contain("Inbox/ReStaged").And.NotContain("Recycle Bin");
    }

    [RequiresCliFact]
    public async Task RestageEntry_After_StagedRemove_EntryIsLiveAgain()
    {
        // given: an entry with notes + an attachment (the WG-config shape that hit the field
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

            // when: the same path is re-staged with fresh content — the attachment keeps its
            // NAME so the live copy is provable by the NEW sha256 — then: the tool says
            // plainly that a recycled copy was replaced
            File.WriteAllText(conf, "v2 conf bytes with different content");
            var expectedSha = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(conf)));
            var restage = Text(await client.CallToolAsync("vault_stage_entry", new Dictionary<string, object?>
            {
                ["group"] = "WireGuard", ["title"] = "vpn-laptop", ["notes"] = "v2", ["files"] = new[] { conf },
            }));
            restage.Should().Contain("Staged into sandbox").And.Contain(expectedSha)
                .And.Contain("\"ReplacedRecycledCopy\": true");

            // then: the entry is LIVE — in the real listing, with the new attachment, and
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
        // given/when: a VALUE-ingest staging write (the flow the 0.4.0-beta.7 drill found this
        // gap in — vault_stage_entry reported ReplacedRecycledCopy, the value flows did not)…
        using var harness = await VaultHarness.CreateAsync();
        await using var client = await ConnectAsync(harness);

        // then: an ordinary stage reports the flag as false and says nothing about superseding —
        // the sentence appears only when a parked copy really was replaced
        var first = Text(await client.CallToolAsync("vault_stage_value", new Dictionary<string, object?>
        {
            ["label"] = "Inbox/WgKey", ["value"] = "wireguard-key-v1",
        }));
        first.Should().Contain("Staged into sandbox")
            .And.Contain("\"ReplacedRecycledCopy\": false").And.NotContain("superseded");

        // given: the entry is discarded, so a copy now sits in the staging Recycle Bin
        Text(await client.CallToolAsync("vault_staged_remove", new Dictionary<string, object?>
        {
            ["entryPath"] = "Inbox/WgKey", ["confirm"] = "Inbox/WgKey",
        })).Should().Contain("RECYCLED");

        // when: the same label is staged again with a new value, then: the receipt reports the
        // superseding AND the text says it in words — "ReplacedRecycledCopy": true alone left
        // the caller unable to tell a re-created entry from an updated one
        var restage = Text(await client.CallToolAsync("vault_stage_value", new Dictionary<string, object?>
        {
            ["label"] = "Inbox/WgKey", ["value"] = "wireguard-key-v2",
        }));
        restage.Should().Contain("\"ReplacedRecycledCopy\": true").And.Contain("superseded");

        // then: and the entry is genuinely LIVE — in the real listing with the new value, and
        // nothing left parked under Recycle Bin
        (await harness.StagedEntryPathsAsync()).Should().Contain("Inbox/WgKey");
        (await harness.Cli.ReadAttributeAsync(harness.StagingPath, VaultHarness.StagingPassword, null, "Inbox/WgKey", "Password"))
            .TrimEnd('\r', '\n').Should().Be("wireguard-key-v2");
        var search = await harness.Cli.SearchAsync(harness.StagingPath, VaultHarness.StagingPassword, null, "WgKey");
        search.StdOut.Should().Contain("Inbox/WgKey").And.NotContain("Recycle Bin");
    }

    [RequiresCliFact]
    public async Task RecycleSemantics_BinPathPurgeFreesThePathForRecreate()
    {
        // pins the exact raw-CLI semantics the re-stage recovery is built on: a removed
        // entry parks under 'Recycle Bin/<title>' (the group path is lost — the original
        // path no longer resolves), `rm` on the BIN path deletes for good, and creating
        // the original path then succeeds with a live, listed entry
        using var harness = await VaultHarness.CreateAsync();
        await harness.StageAsync("Inbox", "Pinned", "v1");
        (await harness.Cli.RemoveEntryAsync(harness.StagingPath, VaultHarness.StagingPassword, null, "Inbox/Pinned"))
            .Success.Should().BeTrue();

        var raw = await harness.Cli.ListEntryPathsAsync(harness.StagingPath, VaultHarness.StagingPassword, null);
        raw.Should().Contain("Recycle Bin/Pinned").And.NotContain("Inbox/Pinned");
        (await harness.StagedEntryPathsAsync()).Should().NotContain("Inbox/Pinned"); // the live listing hides it

        // the original path does NOT resolve the parked copy: show exits 1 (verified)
        await Assert.ThrowsAsync<KeePassCliException>(
            async () => await harness.Cli.ShowAsync(harness.StagingPath, VaultHarness.StagingPassword, null, "Inbox/Pinned"));

        (await harness.Cli.RemoveEntryAsync(harness.StagingPath, VaultHarness.StagingPassword, null, "Recycle Bin/Pinned"))
            .Success.Should().BeTrue();
        (await harness.Cli.ListEntryPathsAsync(harness.StagingPath, VaultHarness.StagingPassword, null))
            .Should().NotContain("Pinned"); // purged for good

        (await harness.Cli.AddEntryAsync(harness.StagingPath, VaultHarness.StagingPassword, null, "Inbox/Pinned", "v2"))
            .Success.Should().BeTrue();
        (await harness.StagedEntryPathsAsync()).Should().Contain("Inbox/Pinned");
    }
}
