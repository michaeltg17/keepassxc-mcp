
namespace KeePassXC.MCP.Tests;

/// <summary>End-to-end tests for the CLI verbs of SPEC.md flows F1/F2.1 (generate, stage
/// from stdin) and the audit view. Real binary, real keepassxc-cli — the whole point of
/// these flows is that the VALUE never appears in stdout/stderr, which is asserted.</summary>
public class SecretFlowsTests
{
    private static async Task<(int Exit, string StdOut, string StdErr)> RunVerbAsync(
        VaultHarness h, string? stdin, params string[] argv) =>
        await h.RunVerbPipingStdinAsync(stdin, argv).ConfigureAwait(false);

    [RequiresCliFact]
    public async Task GenerateVerb_StagesGeneratedValue_ProvenanceGenerated_OutputValueFree()
    {
        //When the `generate` verb creates a staged entry with a 20-char value…
        using var h = await VaultHarness.CreateAsync();
        var (exit, stdout, stderr) = await RunVerbAsync(h, stdin: null, "generate", "--label", "Svcs/generated", "--length", "20");

        //Then: it succeeds and identifies the entry by label…
        exit.Should().Be(0);
        stdout.Should().Contain("Generated").And.Contain("Svcs/generated");

        // …and the entry really exists in staging with a real 20-char password…
        var staged = await h.StagedEntryPathsAsync();
        staged.Should().Contain("Svcs/generated");
        var value = await h.ReadStagedValueAsync("Svcs/generated");
        value.Should().HaveLength(20);

        // …but nothing about it appears in the output — not the value, not a "Length" key, not a
        // fingerprint — because keepassxc-cli generated it inside its own process and this program
        // never asked for it
        stdout.Should().NotContain(value).And.NotContain("\"Length\"").And.NotContain("\"FingerprintSha256\"");
        stderr.Should().NotContain(value);

        //Then: provenance records it as generated and names the entry by path and UUID only. It used to
        // store sha256 of this exact value, which proved nothing to anyone who could not re-read the
        // vault; identity and origin are what the audit actually acts on.
        var prov = TestProtocol.ReadProvenance(h.Paths.ProvenanceFile);
        var rec = prov.Records.Should().ContainSingle().Subject;
        rec.Path.Should().Be("Svcs/generated");
        rec.Origin.Should().Be("generated");
        rec.Uuid.Should().NotBeNullOrEmpty();

        //Then: the main vault is untouched — staging is the only thing this verb writes
        (await h.MainHasEntryAsync("Svcs/generated")).Should().BeFalse();
    }

    [RequiresCliFact]
    public async Task GenerateVerb_Twice_IsClearError_NotSilentReplace()
    {
        //Given a label that was already generated once
        using var h = await VaultHarness.CreateAsync();
        var (firstExit, _, _) = await RunVerbAsync(h, stdin: null, "generate", "--label", "Svcs/dup");
        firstExit.Should().Be(0);

        //When generate runs again for the SAME label
        var (exit, _, stderr) = await RunVerbAsync(h, stdin: null, "generate", "--label", "Svcs/dup");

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
        // the way in, nor is anything derived from it (no length, no hash)
        exit.Should().Be(0);
        var stored = await h.ReadStagedValueAsync("Svcs/piped");
        stored.Should().Be(value);
        stdout.Should().NotContain(value).And.NotContain("\"Length\"").And.NotContain("\"FingerprintSha256\"");
        stderr.Should().NotContain(value);

        //Then: provenance tags the flow honestly as `piped` — no rotation prompt needed, because no
        // model ever saw it. The tag is the finding; the record keeps no hash of the value to check
        // against later.
        var prov = TestProtocol.ReadProvenance(h.Paths.ProvenanceFile);
        var rec = prov.Records.Should().ContainSingle().Subject;
        rec.Origin.Should().Be("piped");
        rec.Uuid.Should().NotBeNullOrEmpty();
    }

    [RequiresCliFact]
    public async Task StageVerb_PipedValue_AfterParkedCopy_SaysTheCopyWasSuperseded()
    {
        //Given a title whose staged copy sits in the staging Recycle Bin - reached with the raw CLI `rm`,
        // which is what a human tidying staging does. (Since #64 it is NOT what vault_staged_remove does:
        // that flow clears the bin after its own rm, so it leaves nothing to supersede - pinned by
        // StagedRemoveTests.RestageValue_After_StagedRemove_ClaimsNoSupersede. The CLI facts this state
        // depends on are pinned by StagedRemoveTests.RecycleSemantics_BinPathPurgeFreesThePathForRecreate
        // and BinCopyDoesNotCollideWithAnAdd_AtTheOriginalPath.)
        using var h = await VaultHarness.CreateAsync();
        await h.StageAsync("Svcs", "parked", "v1");
        (await h.Cli.RemoveEntryAsync(h.StagingPath, VaultHarness.StagingPassword, keyfilePath: null, "Svcs/parked"))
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
        (await h.ReadStagedValueAsync("Svcs/parked")).Should().Be(value);

        //Then: still value-free output — the sentence names the entry, never the secret
        stdout.Should().NotContain(value);
        stderr.Should().NotContain(value);
    }

    [RequiresCliFact]
    public async Task GenerateVerb_AfterParkedCopy_SaysTheCopyWasSuperseded()
    {
        //Given the same parked-copy state, reached the way a human reaches it: a raw `keepassxc-cli rm`
        // (not vault_staged_remove, which clears the bin since #64)
        using var h = await VaultHarness.CreateAsync();
        await h.StageAsync("Svcs", "parkedgen", "v1");
        (await h.Cli.RemoveEntryAsync(h.StagingPath, VaultHarness.StagingPassword, keyfilePath: null, "Svcs/parkedgen"))
            .Success.Should().BeTrue();

        //When `generate` runs for that label
        var (exit, stdout, _) = await RunVerbAsync(h, stdin: null, "generate", "--label", "Svcs/parkedgen");

        //Then: it is NOT refused as "already exists"
        // (a parked copy must never send the caller to vault_rotate, which needs a live entry),
        // it creates the entry live, and it says the parked copy was superseded
        exit.Should().Be(0);
        stdout.Should().Contain("superseded").And.Contain("\"ReplacedRecycledCopy\": true");
        (await h.StagedEntryPathsAsync()).Should().Contain("Svcs/parkedgen");
        var search = await h.Cli.SearchAsync(h.StagingPath, VaultHarness.StagingPassword, keyfilePath: null, "parkedgen");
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
            var (exit, stdout, stderr) = await RunVerbAsync(h, stdin: null, "stage", "--label", "Svcs/fromfile", "--file", file);

            //Then: staging holds exactly the file's bytes — and the value appears in neither stdout nor
            // stderr, nor does its length or a hash of it
            exit.Should().Be(0);
            var stored = await h.ReadStagedValueAsync("Svcs/fromfile");
            stored.Should().Be(value);
            stdout.Should().NotContain(value).And.NotContain("\"Length\"").And.NotContain("\"FingerprintSha256\"");
            stderr.Should().NotContain(value);

            //Then: provenance tags the honest channel — and the user's file is left exactly as it was.
            // This is the channel where a length in the receipt used to be REAL (the other two echoed the
            // caller's own argument), so its absence is asserted on the output above, not here.
            var prov = TestProtocol.ReadProvenance(h.Paths.ProvenanceFile);
            var rec = prov.Records.Should().ContainSingle().Subject;
            rec.Origin.Should().Be("imported-from-file");
            rec.Uuid.Should().NotBeNullOrEmpty();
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
            var (missingExit, _, missingErr) = await RunVerbAsync(h, stdin: null, "stage", "--label", "Svcs/gone",
                "--file", Path.Combine(Path.GetTempPath(), $"nope-{Guid.NewGuid():N}"));
            missingExit.Should().Be(1);
            missingErr.Should().Contain("No file at");

            var (exit, _, stderr) = await RunVerbAsync(h, stdin: null, "stage", "--label", "Svcs/bad", "--file", multi);
            exit.Should().Be(1);
            stderr.Should().Contain("more than one line");

            //Then: no half-written state — nothing staged, no provenance record
            (await h.StagedEntryPathsAsync()).Should().BeEmpty();
            TestProtocol.ReadProvenance(h.Paths.ProvenanceFile).Records.Should().BeEmpty();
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
        TestProtocol.ReadProvenance(h.Paths.ProvenanceFile).Records.Should().BeEmpty();
    }

    [RequiresCliFact]
    public async Task StageVerb_RootLevelLabelWithASpace_NoGroup_StaysAtTheRoot_AndIsLive()
    {
        //Given a value to stage and a label with NO group in front of it. No staging case in this suite
        // took that shape before #63 — every other one stages under "Svcs/" or "Inbox/" — and the shape is
        // not cosmetic: keepassxc-cli resolves a single-segment path differently from "Group/Title" (the
        // measured pair is pinned at the CLI call in
        // StagedRemoveTests.RecycleSemantics_BinPathPurgeFreesThePathForRecreate).
        using var h = await VaultHarness.CreateAsync();
        const string value = "root-level-service-key-4c7d";

        //When it is staged at the vault root through the `stage` verb, under a title with a space in it
        var (exit, stdout, stderr) = await RunVerbAsync(h, value + "\n", "stage", "--label", "root token");

        //Then: it succeeds and the receipt names the path with no group in front of it
        exit.Should().Be(0);
        stdout.Should().Contain("\"Entry\": \"root token\"");

        //Then: it really is AT THE ROOT — the raw recursive listing holds that exact path, and no group was
        // created to hold it (a group would appear as another path ending in the same title)
        var raw = await h.Cli.EntryPathsAsync(h.StagingPath, VaultHarness.StagingPassword, keyfilePath: null);
        raw.Should().Contain("root token");
        raw.Should().NotContain(p => p != "root token" && p.Contains("root token", StringComparison.Ordinal));
        (await h.StagedEntryPathsAsync()).Should().Contain("root token");

        //Then: the value is in the entry, and the root path is no freer with secrets than a grouped one —
        // neither the value nor anything derived from it is echoed on the way in
        (await h.ReadStagedValueAsync("root token")).Should().Be(value);
        stdout.Should().NotContain(value);
        stderr.Should().NotContain(value);
    }

    [RequiresCliFact]
    public async Task AuditVerb_ListsTrackedAndExposedCounts()
    {
        //Given two entries created by the honest flows (generated, piped) plus one
        // seeded seen-by-model record — exactly the state the audit exists to report
        using var h = await VaultHarness.CreateAsync();
        (await RunVerbAsync(h, stdin: null, "generate", "--label", "Svcs/one")).Exit.Should().Be(0);
        (await RunVerbAsync(h, "v\n", "stage", "--label", "Svcs/two")).Exit.Should().Be(0);

        TestProtocol.SeedProvenance(h.Paths, ("Svcs/exposed", null, "seen-by-model"));

        //When `audit` is run
        var (exit, stdout, _) = await RunVerbAsync(h, stdin: null, "audit");

        //Then: all three tracked entries are listed, the exposure
        // count is exact (1), and the remedy wording is present
        exit.Should().Be(0);
        stdout.Should().Contain("Svcs/one").And.Contain("Svcs/exposed")
            .And.Contain("exposed to a model: 1").And.Contain("rotate or dismiss");
    }

    [RequiresCliFact]
    public async Task AuditVerb_LegacyLedger_StillListsIt_AndTheNextWriteDropsTheValueHashes()
    {
        //Given a provenance.json exactly as an earlier version wrote it: the same path/UUID/origin/
        // timestamps this version reads, plus sha256 of the value and a list of retired hashes.
        // Written by hand on purpose — the subject is the FILE, and a real user's ledger on disk looks
        // like this after an upgrade. The claim being pinned is "no migration, no version bump".
        using var h = await VaultHarness.CreateAsync();
        Directory.CreateDirectory(h.Paths.Dir);
        var legacy = """
            {
              "version": 1,
              "records": [
                {
                  "path": "Old/from-before",
                  "uuid": "11111111-2222-4333-8444-555555555555",
                  "origin": "seen-by-model",
                  "createdAtUtc": "2026-01-05T09:00:00.0000000+00:00",
                  "lastChangedUtc": "2026-01-06T10:30:00.0000000+00:00",
                  "fingerprintSha256": "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0",
                  "retiredFingerprints": [
                    "1111111111111111111111111111111111111111111111111111111111111111",
                    "2222222222222222222222222222222222222222222222222222222222222222"
                  ]
                }
              ]
            }
            """;
        await File.WriteAllTextAsync(h.Paths.ProvenanceFile, legacy, TestContext.Current.CancellationToken);

        //When the real `audit` verb reads that file
        var (exit, stdout, _) = await RunVerbAsync(h, stdin: null, "audit");

        //Then: the entry is still listed and still tagged exposed — the upgrade lost nothing a person
        // can see, which is the whole reason no migration was written
        exit.Should().Be(0);
        stdout.Should().Contain("Old/from-before").And.Contain("seen-by-model")
            .And.Contain("exposed to a model: 1");

        //When the ordinary next flow writes the ledger for that very entry — `generate` is what an agent or a
        // person uses, and it records an origin of its own, so this is the real next write and not a repair path
        (await RunVerbAsync(h, stdin: null, "generate", "--label", "Old/from-before")).Exit.Should().Be(0);

        //Then: still one record for that path, and its original creation time intact — an upsert that could not
        // read the old file would have written a fresh row and lost the whole history of it.
        var rec = TestProtocol.ReadProvenance(h.Paths.ProvenanceFile).Records.Should().ContainSingle().Subject;
        rec.Path.Should().Be("Old/from-before");
        rec.Origin.Should().Be("generated", "the new flow is the tag change; nothing else records it");
        rec.CreatedAtUtc.Should().Be(new DateTimeOffset(2026, 1, 5, 9, 0, 0, TimeSpan.Zero),
            "the timestamps an older version wrote are still read back");
        // The uuid is deliberately not pinned by this case: `generate` wrote a new entry into the vault, so the
        // row now carries that entry's identity. Requiring the old uuid here would claim a merge-style identity
        // that no flow promises; the uuid-to-entry agreement is what MergeUuidStabilityTests measures.
        rec.Uuid.Should().NotBeNullOrWhiteSpace("a tracked record names the entry it describes");

        //Then: the value hashes are gone from the file — ignored on load, simply not written again
        var raw = await File.ReadAllTextAsync(h.Paths.ProvenanceFile, TestContext.Current.CancellationToken);
        raw.Should().NotContain("fingerprint").And.NotContain("0f1e2d3c4b5a6978")
            .And.NotContain("2222222222222222");
    }
}
