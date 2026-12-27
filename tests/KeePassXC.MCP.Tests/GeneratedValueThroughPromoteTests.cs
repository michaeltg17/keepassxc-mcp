using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;

namespace KeePassXC.MCP.Tests;

/// <summary>The two claims that only hold once a value has travelled the whole way: a secret generated
/// inside keepassxc-cli ends up in the main vault without the server ever holding it, and the exposure
/// ledger still finds that entry afterwards.
///
/// The first one is the property SECURITY.md invariant 11 and #44 are about: `edit -g` regenerates the
/// password inside the CLI, the merge is `keepassxc-cli merge`, and every value read in the suite is a
/// separate child process — so the vault is the only witness, and the only honest test of the generate
/// path is a vault-level one. The second one is the join key: since #44 removed the value hash, the
/// entry UUID is the only thing tying `provenance.json` to an entry, and `Provenance.cs:28` claimed the
/// merge preserves it without anything verifying that claim (SPEC.md open question 1).
///
/// Rotation is only reachable through the MCP tool — there is no `rotate` verb — so these tests drive
/// real stdio JSON-RPC and then a real approver window.</summary>
public class GeneratedValueThroughPromoteTests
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

    [RequiresPtyFact]
    public async Task RotateThenPromote_MainVaultHoldsNewValueNotTheOldOne()
    {
        //Given a staged entry holding a value this test wrote and knows — a distinctive string, so a
        // later "the old value is gone" claim cannot pass by accident — read back through a child this
        // test starts itself, not through KeePassXCCli, which is the code under test here
        using var h = await VaultHarness.CreateAsync();
        const string path = "Svcs/RotatedMerge";
        const string original = "original-known-value-0d41c7";
        var (stageExit, stageOut, stageErr) = await h.RunVerbPipingStdinAsync(original + "\n", "stage", "--label", path);
        stageExit.Should().Be(0, $"`stage` refused the piped value (exit {stageExit}): {stageErr}");
        (await h.ReadStagedValueAsync(path)).Should().Be(original);

        //When the real rotation runs: the built server over stdio JSON-RPC, `vault_rotate` at 40 chars.
        // The connection closes at the end of this block, before the approver window opens, so only one
        // server ever holds this config.
        string rotated;
        {
            await using var client = await ConnectAsync(h);
            rotated = Text(await client.CallToolAsync("vault_rotate", new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["label"] = path,
                ["length"] = 40,
            }));
        }

        //Then: a different, 40-char value is in staging, and the rotation itself never brought it near
        // the caller — `edit -g` wrote it inside keepassxc-cli, and the receipt that came back carries
        // neither value and nothing derived from either one (no "Length", no "FingerprintSha256").
        var generated = await h.ReadStagedValueAsync(path);
        rotated.Should().Contain("regenerated").And.Contain(path);
        generated.Should().NotBe(original).And.HaveLength(40);
        rotated.Should().NotContain(original).And.NotContain(generated)
            .And.NotContain("\"Length\"").And.NotContain("\"FingerprintSha256\"");

        //Then: the ledger agrees that the value now in that entry is one no model ever saw — that tag
        // is what keeps it out of the audit list, and it is the only statement the record can make
        // about the value since #44 removed the hash.
        var rec = TestProtocol.ReadProvenance(h.Paths.ProvenanceFile).Records.Should().ContainSingle().Subject;
        rec.Path.Should().Be(path);
        rec.Origin.Should().Be("generated");

        await h.RecordPromotionRequestAsync();

        //When a human approves the merge in a real window and types the main vault's password
        using var window = await PtyTerminal.StartAsync(h, "promote");
        (await window.OpenPromoteSessionAsync(approve: true))
            .Should().BeTrue("the window reaches the merge question and the password prompt");
        var log = await window.LogAtExitAsync();
        window.HasExited.Should().BeTrue("the approver window ends when its work is done");
        window.ExitCode.Should().Be(WindowExit.Merged);

        //Then: the MAIN vault holds the value keepassxc-cli generated, byte for byte, and not the one
        // this test wrote. This is the strongest statement available that the server never holds a value
        // it generates: nothing between the generator and the vault is a value channel, so the vault is
        // the only place it can be observed — and the old value really is gone, not shadowed.
        var delivered = await h.ReadMainValueAsync(path);
        delivered.Should().Be(generated).And.HaveLength(40);
        delivered.Should().NotBe(original);

        //Then: nothing the program printed on the way there names either value — the review a person
        // reads is safe to read aloud. (The window's own diff is the last place a password could be
        // echoed: it goes through `show`, which prints that field masked.) The positive half of the
        // claim is asserted first: the window really did talk about this entry, so the absence below is
        // about a review that was printed, not about an empty screen.
        log.Should().Contain(path).And.MatchRegex("Added:|Creating missing");
        log.Should().NotContain(original).And.NotContain(generated);

        //Then: the merge was a move — a rotated copy left in staging would rotate independently of the
        // one in the main vault from then on.
        (await h.StagedEntryPathsAsync()).Should().BeEmpty();
    }

    [RequiresPtyFact]
    public async Task ProvenanceRecordUuidMatchesMainVaultEntry()
    {
        //Given a staged secret written through the real `stage` verb — the flow that writes a provenance
        // record — and a promotion request for it
        using var h = await VaultHarness.CreateAsync();
        const string path = "Svcs/JoinKey";
        const string value = "join-key-value-6b1e83";
        var (stageExit, _, stageErr) = await h.RunVerbPipingStdinAsync(value + "\n", "stage", "--label", path);
        stageExit.Should().Be(0, $"`stage` refused the piped value (exit {stageExit}): {stageErr}");
        var request = await h.RecordPromotionRequestAsync();
        request.Entries.Should().ContainSingle();

        //Then: before the merge, the record's UUID is the staged entry's UUID exactly as keepassxc-cli
        // prints it (braces included). Established first so the claim below cannot be about two strings
        // that merely happen to match.
        var stagedUuid = TestCli.ParseShow(
            (await h.Cli.ShowAsync(h.StagingPath, VaultHarness.StagingPassword, keyfilePath: null, path)).StdOut).Uuid;
        stagedUuid.Should().NotBeEmpty();
        var rec = TestProtocol.ReadProvenance(h.Paths.ProvenanceFile).Records.Should().ContainSingle().Subject;
        rec.Path.Should().Be(path);
        rec.Origin.Should().Be("piped");
        rec.Uuid.Should().Be(stagedUuid);

        //When a human approves the merge in a real window
        using var window = await PtyTerminal.StartAsync(h, "promote");
        (await window.OpenPromoteSessionAsync(approve: true))
            .Should().BeTrue("the window reaches the merge question and the password prompt");
        window.WaitForExit(120_000).Should().BeTrue("the approver window ends when its work is done");
        window.ExitCode.Should().Be(WindowExit.Merged);
        (await h.MainHasEntryAsync(path)).Should().BeTrue();

        //Then: the merged entry in the main vault carries that same UUID — the merge is a move, not a
        // recreate, so the entry a record points at is still the entry in the vault.
        var mainUuid = TestCli.ParseShow(await h.ShowMainAsync(path)).Uuid;
        mainUuid.Should().NotBeEmpty();

        //Then: and the record still points at it afterwards, still tagged `piped`. Since #44 removed the
        // value hash this UUID is the only join between the ledger and a vault entry, and `vault_get`
        // looks provenance up by path OR UUID: a record that stopped matching would disappear from the
        // audit and from `vault_get` silently, with no test and no error to show for it. The origin tag
        // survives because moving a value does not change where it came from.
        rec = TestProtocol.ReadProvenance(h.Paths.ProvenanceFile).Records.Should().ContainSingle().Subject;
        rec.Uuid.Should().Be(mainUuid).And.Be(stagedUuid);
        rec.Origin.Should().Be("piped", "a merge moves a value, it does not change its origin");
    }
}
