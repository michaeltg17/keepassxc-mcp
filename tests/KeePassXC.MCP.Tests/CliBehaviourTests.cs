using System.Security.Cryptography;

namespace KeePassXC.MCP.Tests;

/// <summary>The keepassxc-cli behaviour this whole suite stands on, measured against throwaway kdbxs —
/// the spike's guarantees (stdin passwords, keyfile combo, attachment round-trip) as tests.</summary>
public class CliBehaviourTests
{
    [RequiresCliFact]
    public async Task DbCreate_Then_ListAndAddEntry_ShowRoundTrip()
    {
        //Given a freshly created staging database with no entries at all
        using var h = await VaultHarness.CreateAsync();
        (await h.StagedEntryPathsAsync()).Should().BeEmpty();

        //When a nested group and an entry with multi-line notes are created through
        // the CLI wrapper (password on stdin, never on the command line)
        await h.Cli.EnsureGroupAsync(h.StagingPath, VaultHarness.StagingPassword, keyfilePath: null, "Inbox/Nested");
        var add = await h.Cli.AddEntryAsync(h.StagingPath, VaultHarness.StagingPassword, keyfilePath: null, "Inbox/Nested/Alpha", "line one\nline two");
        add.Success.Should().BeTrue(add.FailureSummary);

        //Then: the flat recursive listing finds it…
        var entries = await h.StagedEntryPathsAsync();
        entries.Should().Contain("Inbox/Nested/Alpha");

        // …and `show` round-trips: title exact, notes exactly as written, lines intact
        var show = await h.Cli.ShowAsync(h.StagingPath, VaultHarness.StagingPassword, keyfilePath: null, "Inbox/Nested/Alpha");
        var parsed = TestCli.ParseShow(show.StdOut);
        parsed.Title.Should().Be("Alpha");
        parsed.Notes.Should().Be("line one\nline two");
    }

    [RequiresCliFact]
    public async Task AttachmentRoundTrip_HashMatchesStored()
    {
        //Given a 4 KiB file and its independently computed sha256
        using var h = await VaultHarness.CreateAsync();
        var source = h.CreateAttachmentFile("report.bin", 4096);
        var sourceSha = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(source)));

        //When an entry with that attachment is staged into the sandbox
        var (entry, attachments) = await h.StageAsync("Inbox", "WithFile", "notes body", source);

        //Then: the receipt states exactly the file that went in — name, size, and content hash
        entry.Should().Be("Inbox/WithFile");
        var (Name, Sha256, Size) = attachments.Should().ContainSingle().Subject;
        Name.Should().Be("report.bin");
        Size.Should().Be(4096);
        Sha256.Should().Be(sourceSha);
    }

    [RequiresCliFact]
    public async Task MergeDryRun_PredictsAdds_WithoutTouchingMain()
    {
        //Given staged content (entry + attachment) awaiting promotion
        using var h = await VaultHarness.CreateAsync();
        var source = h.CreateAttachmentFile("payload.txt", 256);
        await h.StageAsync("Inbox", "ToMerge", "body", source);

        //When merge --dry-run is asked what it WOULD do
        var dry = await h.Cli.MergeAsync(h.MainPath, VaultHarness.MainPassword, targetKeyfilePath: null, h.StagingPath, VaultHarness.StagingPassword, dryRun: true);

        //Then: the diff predicts the add (wording varies by CLI version)…
        dry.Success.Should().BeTrue(dry.FailureSummary);
        dry.StdOut.Should().MatchRegex("Added:|Creating missing");

        // …and main is untouched — a preview must never be a mutation
        (await h.MainHasEntryAsync("Inbox/ToMerge")).Should().BeFalse("dry-run must not modify the main vault");
    }

    [RequiresCliTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Merge_Then_VerifyAttachments(bool mainWithKeyfile)
    {
        //Given a staged PDF, and a main vault that is password-only or password+keyfile
        using var h = await VaultHarness.CreateAsync(mainWithKeyfile);
        var source = h.CreateAttachmentFile("doc.pdf", 2048);
        var (entry, attachments) = await h.StageAsync("Reports/Q1", "Doc", "pdf body", source);

        //When the merge runs for real (the keyfile variant must work in one invocation)
        var merge = await h.Cli.MergeAsync(h.MainPath, VaultHarness.MainPassword,
            targetKeyfilePath: h.MainHasKeyfile ? h.KeyfilePath : null,
            h.StagingPath, VaultHarness.StagingPassword, dryRun: false);
        merge.Success.Should().BeTrue(merge.FailureSummary);

        //Then: main holds the entry, its attachment is intact — exactly one, right name —
        // and re-hashing what is STORED in main matches the hash staged promised
        (await h.MainHasEntryAsync(entry)).Should().BeTrue();
        var show = TestCli.ParseShow(await h.ShowMainAsync(entry));
        var stored = show.Attachments.Should().ContainSingle().Subject;
        stored.Name.Should().Be("doc.pdf");
        var (sha, size) = await h.Cli.HashStoredAttachmentAsync(h.MainPath, VaultHarness.MainPassword, h.MainHasKeyfile ? h.KeyfilePath : null, entry, "doc.pdf");
        sha.Should().Be(attachments[0].Sha256);
        size.Should().Be(2048);
    }

    [RequiresCliFact]
    public async Task KeyfileVault_RequiresBothCredentialsInOneInvocation()
    {
        //Given a main vault protected by password AND keyfile
        using var h = await VaultHarness.CreateAsync(mainWithKeyfile: true);

        //When it is opened with the password only (no -k)
        var noKeyfile = await h.Cli.ShowRawAsync(h.MainPath, VaultHarness.MainPassword, keyfilePath: null, "anything");

        //Then: it cannot be opened
        noKeyfile.Success.Should().BeFalse();

        //When both credentials arrive in ONE invocation
        var ls = await h.Cli.EntryPathsAsync(h.MainPath, VaultHarness.MainPassword, h.KeyfilePath);

        //Then: it opens — the empty listing succeeds and really is empty
        ls.Should().BeEmpty();
    }

    [RequiresCliFact]
    public async Task ListEntryPaths_SkipsEmptyGroupSentinels()
    {
        //Given a database with one entry, one empty group — so keepassxc-cli's
        // "[empty]" sentinel appears in the listing (bare for a wholly empty db,
        // prefixed "Group/[empty]" otherwise; neither is an entry. Regression: 0.3.0
        // beta parsed "Recycle Bin/[empty]" as a staged entry)
        using var h = await VaultHarness.CreateAsync();
        await h.Cli.EnsureGroupAsync(h.MainPath, VaultHarness.MainPassword, keyfilePath: null, "Keep");
        var add = await h.Cli.AddEntryAsync(h.MainPath, VaultHarness.MainPassword, keyfilePath: null, "Keep/Me", "note");
        add.Success.Should().BeTrue(add.FailureSummary);
        await h.Cli.EnsureGroupAsync(h.MainPath, VaultHarness.MainPassword, keyfilePath: null, "EmptyGroup");

        //When the flat recursive listing is parsed
        var paths = await h.Cli.EntryPathsAsync(h.MainPath, VaultHarness.MainPassword, keyfilePath: null);

        //Then: the real entry is there and no sentinel ever looks like an entry
        paths.Should().Contain("Keep/Me").And.NotContain(p => p.Contains("[empty]"));
    }

    [Fact]
    public void ShowParser_ParsesMultiLineNotesAndAttachments()
    {
        //Given real `keepassxc-cli show` output with multi-line notes and two attachments
        var raw = """
            Title: Note
            UserName:
            Password: PROTECTED
            URL:
            Notes: first line
              second line
            Uuid: {11885d0e-7cb6-4a90-be69-bce2d32da693}
            Tags:

            Attachments:
              payload.txt (16 B)
              big.bin (1.5 KiB)
            """;

        //When it is parsed
        var parsed = TestCli.ParseShow(raw);

        //Then: the title is exact, the notes keep their lines and indentation, and both attachments
        // survive in order with their sizes
        parsed.Title.Should().Be("Note");
        parsed.Notes.Should().Be("first line\n  second line");
        parsed.Attachments.Should().HaveCount(2);
        parsed.Attachments.Select(a => (a.Name, a.SizeBytes)).Should()
            .Equal(("payload.txt", 16L), ("big.bin", 1536L)); // ordered sequence equality
    }
}
