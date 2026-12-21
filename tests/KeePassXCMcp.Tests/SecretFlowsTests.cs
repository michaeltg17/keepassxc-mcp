using System.Diagnostics;
using KeePassXCMcp.Infra;

namespace KeePassXCMcp.Tests;

/// <summary>End-to-end tests for the CLI verbs of SPEC.md flows F1/F2.1 (generate, stage
/// from stdin) and the audit view. Real binary, real keepassxc-cli — the whole point of
/// these flows is that the VALUE never appears in stdout/stderr, which is asserted.</summary>
public class SecretFlowsTests
{
    private static async Task<(int Exit, string StdOut, string StdErr)> RunVerbAsync(
        VaultHarness h, string? stdin, params string[] argv)
    {
        var psi = new ProcessStartInfo
        {
            FileName = VaultHarness.ServerExePath,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var a in argv) psi.ArgumentList.Add(a);
        psi.Environment["KEEPASSXC_MCP_CONFIG"] = h.Paths.ConfigFile;

        using var proc = Process.Start(psi)!;
        if (stdin is not null) await proc.StandardInput.WriteAsync(stdin);
        proc.StandardInput.Close();
        var stdout = await proc.StandardOutput.ReadToEndAsync(TestContext.Current.CancellationToken);
        var stderr = await proc.StandardError.ReadToEndAsync(TestContext.Current.CancellationToken);
        await proc.WaitForExitAsync(TestContext.Current.CancellationToken);
        return (proc.ExitCode, stdout, stderr);
    }

    [RequiresCliFact]
    public async Task GenerateVerb_StagesGeneratedValue_ProvenanceGenerated_OutputValueFree()
    {
        //When the `generate` verb creates a staged entry with a 20-char value…
        using var h = await VaultHarness.CreateAsync();
        var (exit, stdout, stderr) = await RunVerbAsync(h, null, "generate", "--label", "Svcs/generated", "--length", "20");

        //Then: it succeeds and identifies the entry by label…
        exit.Should().Be(0);
        stdout.Should().Contain("Generated").And.Contain("Svcs/generated");

        // …and the entry really exists in staging with a real 20-char password…
        var staged = await h.StagedEntryPathsAsync();
        staged.Should().Contain("Svcs/generated");
        var value = (await h.Cli.ReadAttributeAsync(h.StagingPath, VaultHarness.StagingPassword, null, "Svcs/generated", "Password")).TrimEnd('\r', '\n');
        value.Should().HaveLength(20);

        // …but the value never appears in any output — only path/uuid/fingerprint do,
        // because keepassxc-cli generated it inside its own process
        stdout.Should().NotContain(value);
        stderr.Should().NotContain(value);

        //Then: provenance records it as generated, fingerprint = sha256 of the actual
        // stored value (the audit can later prove what was never seen)
        var prov = ProvenanceStore.Load(h.Paths);
        var rec = Assert.Single(prov.Records);
        rec.Path.Should().Be("Svcs/generated");
        rec.Origin.Should().Be(Origin.Generated);
        rec.FingerprintSha256.Should().Be(Hashing.Sha256Hex(value));

        //Then: the main vault is untouched — staging is the only thing this verb writes
        (await h.MainHasEntryAsync("Svcs/generated")).Should().BeFalse();
    }

    [RequiresCliFact]
    public async Task GenerateVerb_Twice_IsClearError_NotSilentReplace()
    {
        //Given a label that was already generated once
        using var h = await VaultHarness.CreateAsync();
        var first = await RunVerbAsync(h, null, "generate", "--label", "Svcs/dup");
        first.Exit.Should().Be(0);

        //When generate runs again for the SAME label
        var (exit, _, stderr) = await RunVerbAsync(h, null, "generate", "--label", "Svcs/dup");

        //Then: exit 1 and an error that explains the situation and names the intended remedy — never a
        // silent overwrite
        exit.Should().Be(1);
        stderr.Should().Contain("already exists").And.Contain("vault_rotate");
    }

    [RequiresCliFact]
    public async Task StageVerb_PipedValue_EntersStaging_TaggedPiped_OutputValueFree()
    {
        //Given a secret the agent has never seen, available only on the command pipe
        using var h = await VaultHarness.CreateAsync();
        const string value = "s3cr3t-service-key-9f2a";

        //When it is piped through the `stage` verb
        var (exit, stdout, stderr) = await RunVerbAsync(h, value + "\n", "stage", "--label", "Svcs/piped", "--notes", "from service");

        //Then: staging holds exactly that value — and the value is never echoed on stdout or stderr on
        // the way in
        exit.Should().Be(0);
        var stored = await h.Cli.ReadAttributeAsync(h.StagingPath, VaultHarness.StagingPassword, null, "Svcs/piped", "Password");
        stored.Should().Be(value);
        stdout.Should().NotContain(value);
        stderr.Should().NotContain(value);

        //Then: provenance tags the flow honestly as `piped` with the true fingerprint —
        // no rotation prompt needed, because no model ever saw it
        var prov = ProvenanceStore.Load(h.Paths);
        var rec = Assert.Single(prov.Records);
        rec.Origin.Should().Be(Origin.Piped);
        rec.FingerprintSha256.Should().Be(Hashing.Sha256Hex(value));
    }

    [RequiresCliFact]
    public async Task StageVerb_PipedValue_AfterParkedCopy_SaysTheCopyWasSuperseded()
    {
        //Given a title whose staged copy was discarded earlier, so a copy sits in the staging
        // Recycle Bin (the raw `rm` here is exactly what vault_staged_remove does — pinned by
        // StagedRemoveTests.RecycleSemantics_BinPathPurgeFreesThePathForRecreate)
        using var h = await VaultHarness.CreateAsync();
        await h.StageAsync("Svcs", "parked", "v1");
        (await h.Cli.RemoveEntryAsync(h.StagingPath, VaultHarness.StagingPassword, null, "Svcs/parked"))
            .Success.Should().BeTrue();

        //When the piped `stage` verb re-creates that label
        const string value = "fresh-piped-key-4c1d";
        var (exit, stdout, stderr) = await RunVerbAsync(h, value + "\n", "stage", "--label", "Svcs/parked");

        //Then: it succeeds, the entry is LIVE again, and the human line says the parked copy was
        // superseded — the behavior was always right; the 0.4.0-beta.7 drill found that nothing said
        // so
        exit.Should().Be(0);
        stdout.Should().Contain("superseded").And.Contain("\"ReplacedRecycledCopy\": true");
        (await h.StagedEntryPathsAsync()).Should().Contain("Svcs/parked");
        (await h.Cli.ReadAttributeAsync(h.StagingPath, VaultHarness.StagingPassword, null, "Svcs/parked", "Password"))
            .TrimEnd('\r', '\n').Should().Be(value);

        //Then: still value-free output — the sentence names the entry, never the secret
        stdout.Should().NotContain(value);
        stderr.Should().NotContain(value);
    }

    [RequiresCliFact]
    public async Task GenerateVerb_AfterParkedCopy_SaysTheCopyWasSuperseded()
    {
        //Given the same parked-copy state, reached by a removal
        using var h = await VaultHarness.CreateAsync();
        await h.StageAsync("Svcs", "parkedgen", "v1");
        (await h.Cli.RemoveEntryAsync(h.StagingPath, VaultHarness.StagingPassword, null, "Svcs/parkedgen"))
            .Success.Should().BeTrue();

        //When `generate` runs for that label
        var (exit, stdout, _) = await RunVerbAsync(h, null, "generate", "--label", "Svcs/parkedgen");

        //Then: it is NOT refused as "already exists"
        // (a parked copy must never send the caller to vault_rotate, which needs a live entry),
        // it creates the entry live, and it says the parked copy was superseded
        exit.Should().Be(0);
        stdout.Should().Contain("superseded").And.Contain("\"ReplacedRecycledCopy\": true");
        (await h.StagedEntryPathsAsync()).Should().Contain("Svcs/parkedgen");
        var search = await h.Cli.SearchAsync(h.StagingPath, VaultHarness.StagingPassword, null, "parkedgen");
        search.StdOut.Should().Contain("Svcs/parkedgen").And.NotContain("Recycle Bin");
    }

    [RequiresCliFact]
    public async Task StageVerb_FileFlag_EntersStaging_TaggedImported_OutputValueFree()
    {
        //Given a secret that exists as a one-line file on disk (the generated-WireGuard-key
        // shape), with a trailing newline the reader must strip
        using var h = await VaultHarness.CreateAsync();
        const string value = "file-sourced-key-6b8e";
        var file = Path.Combine(Path.GetTempPath(), $"mcp-stage-{Guid.NewGuid():N}.key");
        try
        {
            await File.WriteAllTextAsync(file, value + "\n", TestContext.Current.CancellationToken);

            //When `stage --file` runs (no stdin)
            var (exit, stdout, stderr) = await RunVerbAsync(h, null, "stage", "--label", "Svcs/fromfile", "--file", file);

            //Then: staging holds exactly the file's bytes — and the value appears in neither stdout nor
            // stderr
            exit.Should().Be(0);
            var stored = await h.Cli.ReadAttributeAsync(h.StagingPath, VaultHarness.StagingPassword, null, "Svcs/fromfile", "Password");
            stored.Should().Be(value);
            stdout.Should().NotContain(value);
            stderr.Should().NotContain(value);

            //Then: provenance tags the honest channel with the true fingerprint — and the
            // user's file is left exactly as it was
            var prov = ProvenanceStore.Load(h.Paths);
            var rec = Assert.Single(prov.Records);
            rec.Origin.Should().Be(Origin.Imported);
            rec.FingerprintSha256.Should().Be(Hashing.Sha256Hex(value));
            (await File.ReadAllTextAsync(file, TestContext.Current.CancellationToken)).Should().Be(value + "\n");
        }
        finally { File.Delete(file); }
    }

    [RequiresCliFact]
    public async Task StageVerb_FileFlag_MissingAndMultiline_FailClean()
    {
        //Given bad file inputs — missing, and multi-line (a whole PEM: never stage a
        // silently truncated first line)
        using var h = await VaultHarness.CreateAsync();
        var multi = Path.Combine(Path.GetTempPath(), $"mcp-stage-{Guid.NewGuid():N}.pem");
        await File.WriteAllTextAsync(multi, "header-line\nbody-line\n", TestContext.Current.CancellationToken);
        try
        {
            var missing = await RunVerbAsync(h, null, "stage", "--label", "Svcs/gone",
                "--file", Path.Combine(Path.GetTempPath(), $"nope-{Guid.NewGuid():N}"));
            missing.Exit.Should().Be(1);
            missing.StdErr.Should().Contain("No file at");

            var (exit, _, stderr) = await RunVerbAsync(h, null, "stage", "--label", "Svcs/bad", "--file", multi);
            exit.Should().Be(1);
            stderr.Should().Contain("more than one line");

            //Then: no half-written state — nothing staged, no provenance record
            (await h.StagedEntryPathsAsync()).Should().BeEmpty();
            ProvenanceStore.Load(h.Paths).Records.Should().BeEmpty();
        }
        finally { File.Delete(multi); }
    }

    [RequiresCliFact]
    public async Task StageVerb_EmptyStdin_Refuses()
    {
        //When `stage` is invoked but stdin carries nothing
        using var h = await VaultHarness.CreateAsync();
        var (exit, _, stderr) = await RunVerbAsync(h, "", "stage", "--label", "Svcs/empty");

        //Then: exit 1 with a clear reason — and an empty provenance store, not a half-written record
        exit.Should().Be(1);
        stderr.Should().Contain("Empty stdin");
        ProvenanceStore.Load(h.Paths).Records.Should().BeEmpty();
    }

    [RequiresCliFact]
    public async Task AuditVerb_ListsTrackedAndExposedCounts()
    {
        //Given two entries created by the honest flows (generated, piped) plus one
        // seeded seen-by-model record — exactly the state the audit exists to report
        using var h = await VaultHarness.CreateAsync();
        (await RunVerbAsync(h, null, "generate", "--label", "Svcs/one")).Exit.Should().Be(0);
        (await RunVerbAsync(h, "v\n", "stage", "--label", "Svcs/two")).Exit.Should().Be(0);

        var prov = ProvenanceStore.Load(h.Paths);
        prov.Upsert("Svcs/exposed", null, Origin.SeenByModel, "abc");
        prov.Save(h.Paths);

        //When `audit` is run
        var (exit, stdout, _) = await RunVerbAsync(h, null, "audit");

        //Then: all three tracked entries are listed, the exposure
        // count is exact (1), and the remedy wording is present
        exit.Should().Be(0);
        stdout.Should().Contain("Svcs/one").And.Contain("Svcs/exposed")
            .And.Contain("exposed to a model: 1").And.Contain("rotate or dismiss");
    }
}
