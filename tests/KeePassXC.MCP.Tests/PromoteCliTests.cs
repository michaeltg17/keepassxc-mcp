
namespace KeePassXC.MCP.Tests;

/// <summary>End-to-end CLI approver tests: run `keepassxc-mcp promote` in a real terminal window
/// and type what the human types there — the master password one key at a time, then `y` or `n` at the
/// merge question, which the window asks only after the live dry-run diff (#67).</summary>
public partial class PromoteCliTests
{
    /// <summary>Runs the approver window and drives it by keystrokes, IN THE ORDER THE WINDOW ASKS: the
    /// master-password answers first (the window re-asks until one matches; an empty entry is just Enter — an
    /// empty password, which is never tried), then the answer to the merge question — the run's one yes/no,
    /// standing after the live dry-run diff (#67). Pass no merge key to answer nothing at that question: the
    /// runs that stop before asking it, and the ones where the human's gesture is something else (Ctrl+C), are
    /// driven that way. Returns the exit code and the whole window. Giving up with
    /// Ctrl+C is not driven here: that test has to watch for the interrupt being taken, because not
    /// every terminal delivers one (see <see cref="GivingUpAtThePasswordPrompt_CtrlCAbortsAsNoOp"/>).
    ///
    /// A terminal has one screen, so the child's stdout and stderr arrive merged — which is what a
    /// human reads too. Assertions here are therefore about what the window says, not about which
    /// stream said it.
    ///
    /// Every prompt is waited for before it is answered, because that is what a person does and what
    /// the app requires: the review gate swallows every key but Enter, and a password typed early would be
    /// typed into a question that is not standing.</summary>
    private static Task<(int Exit, string Window)> RunPromoteAsync(VaultHarness harness, params string[] passwordAnswers) =>
        RunPromoteAsync(harness, passwordAnswers, mergeKey: null);

    private static async Task<(int Exit, string Window)> RunPromoteAsync(
        VaultHarness harness, string[] passwordAnswers, string? mergeKey)
    {
        using var window = await PtyTerminal.StartAsync(harness, "promote").ConfigureAwait(false);
        await window.WaitUntilAsync(t => t.Contains(PtyTerminal.EnterGate, StringComparison.Ordinal), "the review gate", 60).ConfigureAwait(false);
        await window.PressAsync("\r").ConfigureAwait(false);

        // Each answer waits for its OWN prompt: the previous try must have been answered honestly
        // first, because typing the next password into a window that has not asked again would be
        // the test inventing a step the human never had. There is no attempt number to wait for
        // (#66): the window asks until a password matches, so the honest anchor is how many answers
        // it has admitted.
        for (var i = 0; i < passwordAnswers.Length; i++)
        {
            if (!await window.WaitUntilOrEndAsync(
                    t => t.Contains(PtyTerminal.PasswordPrompt, StringComparison.Ordinal) && AdmittedPasswordAnswers(t) >= i, 60).ConfigureAwait(false))
                break;
            await window.PressAsync(passwordAnswers[i].Length == 0 ? "\r" : passwordAnswers[i] + "\r").ConfigureAwait(false);
        }

        // The merge question is asked last and is waited for like every other prompt. A run that stopped
        // before asking it (no request, a vault file that is not there) types nothing here, and the exit
        // below is that refusal's own.
        if (mergeKey is not null &&
            await window.WaitUntilShownOrEndAsync(PtyTerminal.MergeQuestion, "the merge question, after the diff", 60).ConfigureAwait(false))
            await window.PressAsync(mergeKey).ConfigureAwait(false);

        var text = await window.LogAtExitAsync().ConfigureAwait(false);
        // A run that never ended is only diagnosable from the last thing the window said, and the
        // screen is long: the tail is where a stuck prompt would be.
        window.WaitForExit(0).Should().BeTrue("the approver window ends when its work is done. " +
            "last words of the window: " + Tail(text));
        return (window.ExitCode, text);
    }

    /// <summary>The last part of a window's words — long enough to see a prompt and what came after
    /// it, short enough to read inside a failure message.</summary>
    private static string Tail(string windowText, int chars = 1200) =>
        windowText.Length <= chars ? windowText : "…" + windowText[^chars..];

    /// <summary>How many password answers the window has admitted so far. Every one is reported to
    /// the human — <c>Attempt failed: …</c> when it was tried and rejected, <c>Empty password …</c>
    /// when nothing was typed — so this count is what a person at the window can see, and with the
    /// attempt cap gone it is the only honest way to know the next prompt is standing there. Counted
    /// without the sentence's dash on purpose: an assertion here is about the fact the window said,
    /// not about how one character of it reached the test's terminal.</summary>
    private static int AdmittedPasswordAnswers(string windowText) => FailedAttempts.Count(windowText) + EmptyPasswordAnswers.Count(windowText);

    // The window lines these tests count, compiled with the assembly rather than parsed on every poll.
    [System.Text.RegularExpressions.GeneratedRegex("Attempt failed")]
    private static partial System.Text.RegularExpressions.Regex FailedAttempts { get; }

    [System.Text.RegularExpressions.GeneratedRegex("Empty password")]
    private static partial System.Text.RegularExpressions.Regex EmptyPasswordAnswers { get; }

    [System.Text.RegularExpressions.GeneratedRegex("Merge these")]
    private static partial System.Text.RegularExpressions.Regex MergeQuestions { get; }

    [System.Text.RegularExpressions.GeneratedRegex(@"merge \-\-dry\-run")]
    private static partial System.Text.RegularExpressions.Regex DryRunHeadings { get; }

    [RequiresPtyFact]
    public async Task Approve_MergesVerifiesFlushesAndClearsRequest()
    {
        //Given a staged entry with a 3 KiB attachment and a recorded promotion request
        using var h = await VaultHarness.CreateAsync();
        var source = h.CreateAttachmentFile("contract.pdf", 3072);
        await h.StageAsync("Inbox/Legal", "Contract", "signed copy", source);
        var request = await h.RecordPromotionRequestAsync();
        var expectedSha = request.Attachments.Should().ContainSingle().Subject.Sha256;

        //When the human approves ("y") and types the main password once at the prompt
        var (exit, window) = await RunPromoteAsync(h, [VaultHarness.MainPassword], "y");

        //Then: success — the dry-run diff was printed for review (the human's actual
        // review surface), the entry and attachment are in MAIN with a matching hash…
        exit.Should().Be(WindowExit.Merged);
        // the dry-run diff names the entry on the one screen the human reads:
        window.Should().MatchRegex("Added:|Creating missing").And.Contain("Contract");
        // merge happened, attachment present with matching hash:
        (await h.MainHasEntryAsync("Inbox/Legal/Contract")).Should().BeTrue();
        var show = TestCli.ParseShow(await h.ShowMainAsync("Inbox/Legal/Contract"));
        var att = show.Attachments.Should().ContainSingle().Subject;
        att.Name.Should().Be("contract.pdf");
        var (sha, _) = await h.Cli.HashStoredAttachmentAsync(h.MainPath, VaultHarness.MainPassword, keyfilePath: null, "Inbox/Legal/Contract", "contract.pdf");
        sha.Should().Be(expectedSha);

        // …and the flow is finished honestly: staging flushed, request consumed, state
        // recorded for the next promote's staleness check.
        (await h.StagedEntryPathsAsync()).Should().BeEmpty();
        TestProtocol.ReadPendingRequest(h.Paths.PendingFile).Should().BeNull();
        var state = TestProtocol.ReadState(h.Paths.StateFile);
        state.LastPromotedUtc.Should().NotBeNull();
        state.LastMainMtimeUtc.Should().NotBeNull();

        //Then: and the throwaway merge source is gone. It is a copy of staging with the Recycle Bin
        // removed, sitting beside a person's real staging file for the whole run; nothing in the suite
        // looked at the filesystem before, so "every path cleans up after itself" was an unread promise.
        File.Exists(h.StagingPath + ".merge-source").Should().BeFalse("the merge source is temporary by name");

        //Then: the human's own view agrees with what the flow claims. This is the screen they are told to
        // check after a promote ("run status"), so an empty staging, a cleared request and a dated
        // last-promote line have to be TRUE there — a promote that only reports success inside the window
        // and leaves the state page saying otherwise is not finished.
        var (statusExit, statusOut, _) = await h.RunVerbAsync("status");
        statusExit.Should().Be(0);
        statusOut.Should().Contain("staged entries: 0")
            .And.Contain("pending request : none")
            .And.MatchRegex(@"last promote\s+: \d{4}-\d{2}-\d{2}T[\d:.]+(?:Z|[+-]\d{2}:\d{2}) \(1 entries\)");
    }

    [RequiresPtyFact]
    public async Task Promote_DeliversSecretValueByteIdentical()
    {
        //Given a value staged through the real `stage` verb — the F12 path, whose whole point is that the
        // value reaches a vault and travels nowhere else. The characters are not decoration: a value that
        // got shell-quoted, re-encoded or line-wrapped on its way in would change under them.
        using var h = await VaultHarness.CreateAsync();
        const string secret = "cross-merge proof 8F2d!x <q>&| { } 0";
        var (stageExit, _, stageErr) = await h.RunVerbPipingStdinAsync(secret + "\n", "stage", "--label", "Svcs/MergeProof");
        stageExit.Should().Be(0, $"`stage` refused the piped value (exit {stageExit}): {stageErr}");

        // and: what the staging vault really holds, read by a child this test starts itself rather than
        // through KeePassXCCli — the class whose rule the merge is supposed to honour, so it cannot be the
        // witness for both sides. Establishing this first is what makes a later failure mean one thing:
        // a broken witness would have failed here, not there.
        var staged = await h.ReadStagedValueAsync("Svcs/MergeProof");
        staged.Should().Be(secret);
        var request = await h.RecordPromotionRequestAsync();
        request.Entries.Should().ContainSingle();

        //When the human approves the merge and types the main vault's password once at its prompt
        var (exit, _) = await RunPromoteAsync(h, [VaultHarness.MainPassword], "y");

        //Then: the approver succeeded — without this the value claim below would be about a vault the
        // human never agreed to write to.
        exit.Should().Be(WindowExit.Merged);

        //Then: the MAIN vault holds exactly the bytes the staging vault held. Nothing in the suite asserted
        // this before: a merged entry's existence, notes and attachment hash were checked, never the field
        // the design exists to protect. The merge is `keepassxc-cli merge`, so this is precisely where a
        // value could arrive empty, masked, or with a line ending added.
        var delivered = await h.ReadMainValueAsync("Svcs/MergeProof");
        delivered.Should().Be(staged).And.Be(secret);

        //Then: the merge is a move. A value left behind in staging is a second copy that later rotates
        // independently of the one in the main vault.
        (await h.StagedEntryPathsAsync()).Should().BeEmpty();
    }

    /// <summary>The stream the review runs on, asserted instead of commented (#83). The code used to claim
    /// stdout was "reserved for the dry-run diff", a promise nothing used; what is real is narrower, and this
    /// holds it: the manifest, the merge question and the password prompt are on the window — the machine
    /// channel carries keepassxc-cli's diff lines, never a question, and never the staged value (INV-A).
    ///
    /// A redirected run is the only way to see which stream carried which word. Every other test in this file
    /// reads the window as one screen on purpose, because that is what a human sees; here the two halves are
    /// deliberately pulled apart.</summary>
    [RequiresPtyFact]
    public async Task ReviewAndQuestionsStayOnTheWindow_StdoutCarriesTheDiffAndNeverTheValue()
    {
        //Given a staged entry whose value this test chose, and the request the merge question needs. The value
        // goes in through the channel that flow really uses — a pipe carrying the value, not an answer.
        using var h = await VaultHarness.CreateAsync();
        const string value = "a-value-nobody-asked-to-save";
        var (staged, _, _) = await h.RunVerbPipingStdinAsync(value + "\n", "stage",
            "--label", "Inbox/ChannelProof", "--notes", "the channel test");
        staged.Should().Be(0);
        await h.RecordPromotionRequestAsync();

        //When the human approves at a real window — Enter at the gate, the master password, then y at the
        // question below the diff — while stdout goes to a file and the window keeps its own transcript.
        var (window, stdoutFile) = await PtyTerminal.StartRedirectingAsync(
            h.Paths.ConfigFile, "promote", PtyTerminal.Redirect.Stdout);
        try
        {
            (await window.OpenPromoteSessionAsync()).Should().BeTrue("the window asks its own question");
            var screen = await window.LogAtExitAsync();
            var diverted = await PtyTerminal.ReadRedirectedFileAsync(stdoutFile);

            //Then: the merge really went through, so a diff really was computed and printed — the assertions
            // below are about where it went, not about whether it existed.
            window.WaitForExit(0).Should().BeTrue("the approver window ends when its work is done");
            window.ExitCode.Should().Be(WindowExit.Merged);

            //Then: the window carried the review and every question a person answers.
            screen.Should().Contain(PtyTerminal.EnterGate).And.Contain("ChannelProof")
                .And.Contain(PtyTerminal.MergeQuestion).And.Contain(PtyTerminal.PasswordPrompt);

            //Then: the file carried the dry-run diff — the one result this flow has for a machine.
            diverted.Should().MatchRegex("Added:|Creating missing");

            //Then: and it carried no question and not the value. That last claim is the check the card asked
            // for before anyone may promise a saved diff: measured here, on the real flow, on the current CLI.
            diverted.Should().NotContain(PtyTerminal.MergeQuestion)
                .And.NotContain(PtyTerminal.PasswordPrompt)
                .And.NotContain(value);
        }
        finally
        {
            // The shell is the pty's child here, so the tree is what has to go — and a process still holding
            // the scratch directory would turn this cleanup into the failure the test reports.
            await PtyTerminal.KillShellTreeAsync(window.Pid);
            window.Dispose();
        }
    }

    [RequiresPtyFact]
    public async Task RecycledStagedEntries_AreNeitherListedNorPromoted()
    {
        // A human tidying staging uses `keepassxc-cli rm`, which parks entries in the
        // Recycle Bin. Parked entries are not staged content: they must not appear in
        // listings or promotion requests, must never reach the main vault, and the
        // dry-run diff the human reviews must not even show them — merge copies the
        // source structure wholesale, and the 0.4.0 field run carried a dirty staging
        // bin (group + copies) straight into the main vault. Promote clears the bin
        // after the y and before the dry-run.

        //Given two staged entries, then one is removed straight from staging with
        // keepassxc-cli rm (a human tidying up) — which parks it in the Recycle Bin.
        using var h = await VaultHarness.CreateAsync();
        await h.StageAsync("Inbox", "Keeper", "survives");
        await h.StageAsync("Inbox", "Undone", "deleted before promote");
        (await h.StagedEntryPathsAsync()).Should().HaveCount(2);

        var rm = await h.Cli.RemoveEntryAsync(h.StagingPath, VaultHarness.StagingPassword, keyfilePath: null, "Inbox/Undone");
        rm.Success.Should().BeTrue(rm.FailureSummary);

        //Then: listings show exactly the survivor — no Recycle Bin entries, no sentinels;
        // the request promises only it; and the merge delivers only it
        var listed = await h.StagedEntryPathsAsync();
        listed.Should().Equal("Inbox/Keeper"); // exact ordered listing

        var request = await h.RecordPromotionRequestAsync();
        request.Entries.Should().ContainSingle().Subject.Path.Should().Be("Inbox/Keeper");

        var (exit, window) = await RunPromoteAsync(h, [VaultHarness.MainPassword], "y");
        exit.Should().Be(WindowExit.Merged);
        (await h.MainHasEntryAsync("Inbox/Keeper")).Should().BeTrue();
        (await h.MainHasEntryAsync("Inbox/Undone")).Should().BeFalse(); // parked entry never merges
        (await h.MainHasEntryAsync("Recycle Bin/Undone")).Should().BeFalse(); // nor under its bin path

        // the bin never crosses: the human's diff mentions no bin, and main's raw
        // listing contains no bin group and no bin-segment entry path (0.4.0 field bug);
        // real staging is only ever flushed on success — the merge ran from its copy
        window.Should().Contain("Excluded removed (Recycle Bin) copies");
        // The human's review never mentions the parked entry. The 0.4.0 bug carried the staging
        // Recycle Bin — the group and its copies — into the main vault, so the tell is that neither
        // the bin's entries nor the removed one appear in what they were shown. It is scoped to the
        // entry name because the honest line just above says "Recycle Bin" itself, and a terminal
        // window has one screen to compare against, not two streams.
        window.Should().NotContain("Undone");
        (await h.Cli.EntryPathsAsync(h.MainPath, VaultHarness.MainPassword, keyfilePath: null))
            .Should().NotContain(p => p.Split('/').Contains("Recycle Bin"));
    }

    [RequiresPtyFact]
    public async Task DiscardedStagedEntry_LeavesNoEmptyFolderInTheMainVault()
    {
        // The v0.5.0-beta.7 field observation: promoting ONE entry also created two folders at the
        // top level of a real main vault — `/Passwords/Services` and `/Passwords/Services/infra`,
        // each shown in the dry-run as "(Number of entries in group: 0)". merge copies the source
        // database's structure wholesale, and staging keeps the folder skeleton a discarded entry
        // leaves behind. Nothing in the suite reached that state before.

        //Given a staged entry in a nested group, discarded with keepassxc-cli rm (a human tidying
        // staging: the copy is parked in the bin, the scaffold stays), then one entry in another
        // group to promote.
        using var h = await VaultHarness.CreateAsync();
        await h.StageAsync("Services/infra", "Gone", "discarded before promote");
        var rm = await h.Cli.RemoveEntryAsync(h.StagingPath, VaultHarness.StagingPassword, keyfilePath: null, "Services/infra/Gone");
        rm.Success.Should().BeTrue(rm.FailureSummary);
        await h.StageAsync("Inbox", "Kept", "the one entry this promote is about");
        await h.RecordPromotionRequestAsync();

        //When the human approves in a real window.
        var (exit, window) = await RunPromoteAsync(h, [VaultHarness.MainPassword], "y");
        exit.Should().Be(WindowExit.Merged);

        //Then: the entry lands, and nothing that holds no entry comes with it.
        (await h.MainHasEntryAsync("Inbox/Kept")).Should().BeTrue();

        //Then: the review says what was excluded, in the same shape as the bin line it already used.
        window.Should().Contain("Excluded 1 folder(s) left by discarded staged entries");
        window.Should().Contain("Excluded removed (Recycle Bin) copies");

        //Then: the dry-run the human was shown never promised an empty group — that line is the
        // fingerprint of the bug, and it is now absent rather than merely harmless.
        window.Should().NotContain("Number of entries in group: 0");

        //Then: the main vault's own tree (groups included, which the entry-only listing cannot see)
        // holds neither the scaffold nor a bin.
        var tree = await h.Cli.TreeLinesAsync(h.MainPath, VaultHarness.MainPassword, keyfilePath: null);
        tree.Should().NotContain("Services/").And.NotContain("Services/infra/");
        tree.Should().NotContain(p => p.Contains("Recycle Bin", StringComparison.Ordinal));
        tree.Should().NotContain(p => p.EndsWith("Gone", StringComparison.Ordinal));
    }

    [RequiresPtyFact]
    public async Task PromotedEntryInANewGroup_TakesThatGroupIntoTheMainVault()
    {
        //The counterpart, because `group` is the placement channel of the staging tools and this card
        // must not quietly root-ify the vault: a group that carries a promoted entry is never
        // entry-less, so the prune cannot remove the structure the promotion needs.

        //Given a staged entry two groups deep that the main vault does not have…
        using var h = await VaultHarness.CreateAsync();
        await h.StageAsync("Svcs/Deep", "Token", "placement stays a feature");
        await h.RecordPromotionRequestAsync();

        //When…
        var (exit, window) = await RunPromoteAsync(h, [VaultHarness.MainPassword], "y");
        exit.Should().Be(WindowExit.Merged);

        //Then: the entry is in main, under the groups it was staged in.
        (await h.MainHasEntryAsync("Svcs/Deep/Token")).Should().BeTrue();
        var tree = await h.Cli.TreeLinesAsync(h.MainPath, VaultHarness.MainPassword, keyfilePath: null);
        tree.Should().Contain("Svcs/").And.Contain("Svcs/Deep/");

        //Then: nothing was pruned, and the run says so by not claiming it did.
        window.Should().NotContain("folder(s) left by discarded staged entries");
    }

    [RequiresPtyFact]
    public async Task PruningAnEmptyGroup_AboveAGroupMainAlreadyHas_IsANoOp_AndNeverParksItInTheBin()
    {
        // The order of the two merge-source steps is the claim here. Measured on keepassxc-cli 2.8.0:
        // merging a source whose group is still alive in that source's own Recycle Bin answers
        // `Moved: '/Passwords/Recycle Bin/Services' · Previous location: Services` — MAIN's group, moved
        // into main's bin. Clearing the copy's bin before pruning would create that state by
        // construction, so the merge source is pruned first and its bin cleared after.

        //Given a staging entry merged into main by a raw merge (main now owns Services/infra), then that
        // entry hard-deleted from staging (rm parks a copy; removing the bin leaves the empty scaffold),
        // then a second entry staged and promoted — the retry shape where main already has the group.
        using var h = await VaultHarness.CreateAsync();
        await h.StageAsync("Services/infra", "First", "merged into main by hand");
        var merge = await h.Cli.MergeAsync(h.MainPath, VaultHarness.MainPassword, targetKeyfilePath: null, h.StagingPath, VaultHarness.StagingPassword, dryRun: false);
        merge.Success.Should().BeTrue(merge.FailureSummary);
        (await h.MainHasEntryAsync("Services/infra/First")).Should().BeTrue();

        var rm = await h.Cli.RemoveEntryAsync(h.StagingPath, VaultHarness.StagingPassword, keyfilePath: null, "Services/infra/First");
        rm.Success.Should().BeTrue(rm.FailureSummary);
        var binClear = await h.Cli.RemoveGroupAsync(h.StagingPath, VaultHarness.StagingPassword, keyfilePath: null, "Recycle Bin");
        binClear.Success.Should().BeTrue(binClear.FailureSummary);
        await h.StageAsync("Inbox", "Second", "what this promote is about");
        await h.RecordPromotionRequestAsync();

        //When…
        var (exit, window) = await RunPromoteAsync(h, [VaultHarness.MainPassword], "y");
        exit.Should().Be(WindowExit.Merged);

        //Then: the scaffold was pruned from the copy…
        window.Should().Contain("Excluded 1 folder(s) left by discarded staged entries");

        //Then: and main is untouched by it — the group it already has is still there with its entry, and
        // no Recycle Bin was created in it. A no-op, not a move and not a delete.
        (await h.MainHasEntryAsync("Services/infra/First")).Should().BeTrue();
        (await h.MainHasEntryAsync("Inbox/Second")).Should().BeTrue();
        var tree = await h.Cli.TreeLinesAsync(h.MainPath, VaultHarness.MainPassword, keyfilePath: null);
        tree.Should().Contain("Services/infra/");
        tree.Should().NotContain(p => p.Contains("Recycle Bin", StringComparison.Ordinal));
    }

    [RequiresPtyFact]
    public async Task Approve_WithKeyfileVault()
    {
        //Given a main vault whose protection needs password AND keyfile
        using var h = await VaultHarness.CreateAsync(mainWithKeyfile: true);
        var source = h.CreateAttachmentFile("keynote.txt", 128);
        await h.StageAsync("Inbox", "WithKeyfile", "main vault uses keyfile", source);
        await h.RecordPromotionRequestAsync();

        //When the human approves with the password (the keyfile comes from config)
        var (exit, window) = await RunPromoteAsync(h, [VaultHarness.MainPassword], "y");

        //Then: the merge works with the combined credentials, and the flow completes
        exit.Should().Be(WindowExit.Merged);
        window.Should().MatchRegex("Added:|Creating missing");
        (await h.MainHasEntryAsync("Inbox/WithKeyfile")).Should().BeTrue();
        (await h.StagedEntryPathsAsync()).Should().BeEmpty();
    }

    [RequiresPtyFact]
    public async Task Deny_IsNoOp()
    {
        //Given a staged entry (with attachment) and a recorded request
        using var h = await VaultHarness.CreateAsync();
        await h.StageAsync("Inbox", "DeniedEntry", "should never merge", h.CreateAttachmentFile("x.bin", 64));
        await h.RecordPromotionRequestAsync();

        //When the human types the master password, reads the live diff the window then puts on the screen,
        // and says no
        var (exit, window) = await RunPromoteAsync(h, [VaultHarness.MainPassword], "n");

        //Then: a pure no-op — nothing moved anywhere, the request survives for a later retry
        exit.Should().Be(WindowExit.HumanSaidNo);
        window.Should().Contain("Denied");
        (await h.MainHasEntryAsync("Inbox/DeniedEntry")).Should().BeFalse();
        (await h.StagedEntryPathsAsync()).Should().ContainSingle(); // staging untouched
        TestProtocol.ReadPendingRequest(h.Paths.PendingFile).Should().NotBeNull();        // request kept

        //Then: the "no" came AFTER the diff it is a decision about (#67). The window showed the live
        // dry-run keepassxc-cli computed for this merge, so the refusal was an answer rather than a guess
        // made before anything was on screen — and every attempt that got there was read-only, which is
        // why "nothing moved" is still true after a full review.
        window.Should().MatchRegex("Added:|Creating missing");
        window.IndexOf("Merge these", StringComparison.Ordinal)
            .Should().BeGreaterThan(window.IndexOf("merge --dry-run", StringComparison.Ordinal),
                "the confirmation stands below the diff it introduces, which is the whole point of #67");

        //Then: one question per run. The confirmation that used to sit before the password prompt is gone:
        // a question that cannot be answered from anything the window has shown is an interruption, not a
        // decision, and the password prompt is already a read-only probe of the same merge.
        MergeQuestions.Count(window).Should().Be(1,
            "the flow asks once, at the one point where the human can answer it");
    }

    [RequiresPtyFact]
    public async Task NoPendingRequest_Refuses()
    {
        //When promote is invoked with no pending request at all
        using var h = await VaultHarness.CreateAsync();
        var (exit, window) = await RunPromoteAsync(h, [VaultHarness.MainPassword], "y");

        //Then: it refuses clearly instead of prompting into a void
        exit.Should().Be(WindowExit.Stopped);
        window.Should().Contain("No pending promotion request");
    }

    [RequiresPtyFact]
    public async Task GivingUpAtThePasswordPrompt_CtrlCAbortsAsNoOp()
    {
        //Given a staged entry and a recorded request
        using var h = await VaultHarness.CreateAsync();
        await h.StageAsync("Inbox", "Protected", "body", h.CreateAttachmentFile("y.bin", 64));
        await h.RecordPromotionRequestAsync();

        using var window = await PtyTerminal.StartAsync(h, "promote");
        await window.WaitUntilShownAsync(PtyTerminal.EnterGate, "the review gate", 60);
        await window.PressAsync("\r");

        //When one password is wrong, so the window has answered honestly and is asking again, and the
        // human decides to stop there: Ctrl+C in the window. There is no question before the password
        // prompt to answer first any more (#67) - the password prompt is the first thing the window asks.
        await window.WaitUntilShownAsync(PtyTerminal.PasswordPrompt, "the first password prompt", 60);
        await window.PressAsync("totally-wrong-password\r");
        await window.WaitUntilShownAsync("Attempt failed", "the honest answer to a wrong password", 60);
        await window.PressCtrlCAsync();

        if (!await window.WaitUntilShownOrEndAsync("Aborted (Ctrl+C)", "the window taking the interrupt", 20))
            // Not every terminal hands an interrupt to the program in a way a program can read. On this
            // machine's Windows console host, writing 0x03 into the ConPTY reaches the child as neither
            // a key nor a console signal (measured with a probe: the child sees nothing at all), so
            // there is no keystroke here for the app to act on — while a POSIX pty with ISIG delivers it
            // as SIGINT, and so does the ConPTY of the CI windows runner, whose leg runs this test and
            // passes it. The skip is about the host, never about "Windows". And what a real terminal
            // emulator sends is MANUAL_TEST.md's Ctrl+C probe.
            // Passing here would be a lie and failing would blame the app for its terminal, so the test
            // says which host could not perform the gesture.
            Assert.Skip("this host's pty does not deliver Ctrl+C to the child: nothing arrived to be answered");

        //Then: a clean no-op abort with an honest explanation; everything stays put
        window.WaitForExit(30_000).Should().BeTrue("a window whose human gave up ends");
        window.ExitCode.Should().Be(WindowExit.CtrlC);
        (await window.LogAtExitAsync()).Should().Contain("Attempt failed").And.Contain("Aborted (Ctrl+C)");
        (await h.MainHasEntryAsync("Inbox/Protected")).Should().BeFalse();
        (await h.StagedEntryPathsAsync()).Should().ContainSingle();
        TestProtocol.ReadPendingRequest(h.Paths.PendingFile).Should().NotBeNull();
    }

    [RequiresPtyFact]
    public async Task GivingUpAfterReadingTheDiff_CtrlCAbortsAsNoOp()
    {
        //Given a staged entry and a recorded request, and a human who has unlocked the vault and been
        // shown the live diff - the point in the flow where the window now asks its one question (#67),
        // and therefore the point where a person who reads something they did not expect says "not today".
        using var h = await VaultHarness.CreateAsync();
        await h.StageAsync("Inbox", "SecondThoughts", "body", h.CreateAttachmentFile("w.bin", 64));
        await h.RecordPromotionRequestAsync();

        using var window = await PtyTerminal.StartAsync(h, "promote");
        await window.WaitUntilShownAsync(PtyTerminal.EnterGate, "the review gate", 60);
        await window.PressAsync("\r");
        await window.WaitUntilShownAsync(PtyTerminal.PasswordPrompt, "the password prompt", 60);
        await window.PressAsync(VaultHarness.MainPassword + "\r");

        //When the diff is on the screen, the question is standing below it, and the human presses Ctrl+C
        // instead of answering it.
        await window.WaitUntilShownAsync("merge --dry-run", "the dry-run heading", 60);
        await window.WaitUntilShownAsync(PtyTerminal.MergeQuestion, "the merge question, below the diff", 60);
        await window.PressCtrlCAsync();

        if (!await window.WaitUntilShownOrEndAsync("Aborted (Ctrl+C)", "the window taking the interrupt", 20))
            // Same host limit, same words, as GivingUpAtThePasswordPrompt_CtrlCAbortsAsNoOp: this desktop's
            // ConPTY does not hand 0x03 to its child, while a POSIX pty and the CI windows runner's do.
            Assert.Skip("this host's pty does not deliver Ctrl+C to the child: nothing arrived to be answered");

        //Then: the same no-op contract as a refusal, because nothing had been written yet: the diff was a
        // read-only dry-run, so giving up after it changes nothing anywhere.
        window.WaitForExit(30_000).Should().BeTrue("a window whose human gave up ends");
        window.ExitCode.Should().Be(WindowExit.CtrlC);
        var screen = await window.LogAtExitAsync();
        screen.Should().Contain("merge --dry-run").And.Contain("Aborted (Ctrl+C)");
        (await h.MainHasEntryAsync("Inbox/SecondThoughts")).Should().BeFalse();
        (await h.StagedEntryPathsAsync()).Should().ContainSingle();
        TestProtocol.ReadPendingRequest(h.Paths.PendingFile).Should().NotBeNull();

        //Then: the run was interrupted at the question, not past it - the window never reported a merge.
        screen.Should().NotContain("entries promoted").And.NotContain("merge failed:");
    }

    [RequiresPtyFact]
    public async Task KeepsAskingAfterEveryWrongAnswer_MergesWhenAPasswordMatches()
    {
        //Given a staged entry and a recorded request
        using var h = await VaultHarness.CreateAsync();
        await h.StageAsync("Inbox", "Retryable", "body", h.CreateAttachmentFile("z.bin", 64));
        await h.RecordPromotionRequestAsync();

        //When the human is wrong, then presses Enter with nothing typed, then is wrong three more
        // times — five answers, past the 3 the old cap allowed — and only then types the right one
        var (exit, window) = await RunPromoteAsync(h, ["wrong-one", "", "wrong-two", "wrong-three", "wrong-four", VaultHarness.MainPassword], "y");

        //Then: it asks until a password matches. Nothing ended the run at the third try: the right
        // answer is the sixth, and it merged.
        exit.Should().Be(WindowExit.Merged);
        AdmittedPasswordAnswers(window).Should().Be(5, "every wrong or empty answer is reported, and none of them is the last one");
        window.Should().Contain("Empty password");

        //Then: the window never counted tries out loud. The counter is gone from the contract, so an
        // `attempt N/M` line anywhere would mean the cap came back with it.
        window.Should().NotMatchRegex(@"attempt \d+/\d+");

        //Then: the dry-run heading appears once, and only above the diff it introduces. Four wrong answers
        // (and one empty Enter) came before the right one here, and every wrong one used to print
        // "merge --dry-run (computed now …)" before its attempt had even run — a heading with no diff under
        // it and the refusal below it, which is what the human at the 0.4.0 drill saw. Measured: the old
        // order prints that heading 5 times in this window (four refusals plus the diff), the fix prints it
        // once — so the count is the assertion, and the position is the part that says *which* one.
        DryRunHeadings.Count(window).Should().Be(1,
            "one diff was computed for the human, so the window shows one heading, not one per refused answer");
        window.IndexOf("merge --dry-run", StringComparison.Ordinal)
            .Should().BeGreaterThan(window.LastIndexOf("Attempt failed", StringComparison.Ordinal),
                "the heading follows every refusal and introduces the diff, it does not dangle over a failed attempt");

        //Then: the merge itself happened normally — the asking loop changed nothing after a match
        window.Should().MatchRegex("Added:|Creating missing");
        (await h.MainHasEntryAsync("Inbox/Retryable")).Should().BeTrue();
        (await h.StagedEntryPathsAsync()).Should().BeEmpty();
        TestProtocol.ReadPendingRequest(h.Paths.PendingFile).Should().BeNull();
    }

    [RequiresPtyFact]
    public async Task ClosedInputAtThePasswordPrompt_EndsAsANoOp_KeepsEverything()
    {
        //Given a staged entry and a recorded request, and a window that has already rejected two
        // passwords — so it is standing at the prompt again, with no cap behind it
        using var h = await VaultHarness.CreateAsync();
        await h.StageAsync("Inbox", "Guarded", "body", h.CreateAttachmentFile("w.bin", 64));
        await h.RecordPromotionRequestAsync();

        using var window = await PtyTerminal.StartAsync(h, "promote");
        await window.WaitUntilShownAsync(PtyTerminal.EnterGate, "the review gate", 60);
        await window.PressAsync("\r");
        await window.WaitUntilShownAsync(PtyTerminal.PasswordPrompt, "the first password prompt", 60);
        await window.PressAsync("wrong-one\r");
        await window.WaitUntilShownAsync("Attempt failed", "the honest answer to the first wrong password", 60);
        await window.PressAsync("wrong-two\r");
        await window.WaitUntilShownAsync("Attempt failed", "the honest answer to the second wrong password", 60);

        //When the input path itself ends (the terminal's input closes): no more answers are possible,
        // and nothing here may invent one.
        await window.CloseInputAsync();

        if (!window.WaitForExit(15_000))
            // Asked, not assumed. On this machine the pty's input closing is never handed to the child
            // as end-of-input: the window sat at its prompt and kept asking, which is the correct
            // behaviour for a prompt that was not ended (measured with this test before the guard
            // existed). A host whose pty does report the closed input takes the branch below. The skip
            // names the host's pty, never "Windows".
            Assert.Skip("this host's pty does not deliver a closed input to the child: the window was still waiting at its prompt");

        //Then: a clean no-op with the documented exit, said in words, not a crash and not a retry loop
        window.ExitCode.Should().Be(WindowExit.HumanSaidNo);
        var text = await window.LogAtExitAsync();
        text.Should().Contain("went away at the password prompt").And.Contain("Nothing changed");
        text.Should().NotMatchRegex(@"attempt \d+/\d+");
        File.Exists(h.StagingPath + ".merge-source").Should().BeFalse("the temporary merge source does not outlive the run");

        //Then: everything is exactly as it was, and the tries that were answered honestly are still
        // the only record of them
        AdmittedPasswordAnswers(text).Should().Be(2, "both wrong passwords were answered, and neither ended the run");
        (await h.MainHasEntryAsync("Inbox/Guarded")).Should().BeFalse();
        (await h.StagedEntryPathsAsync()).Should().ContainSingle(); // staging kept
        TestProtocol.ReadPendingRequest(h.Paths.PendingFile).Should().NotBeNull();        // request kept
    }

    [RequiresPtyFact]
    public async Task MtimeWarning_AppearsWhenMainChangedOutsideFlow()
    {
        //Given a previous promote that recorded an older mtime, then the main vault
        // file changed outside the flow — the next merge might miss someone else's edits
        using var h = await VaultHarness.CreateAsync();
        TestProtocol.SeedState(h.Paths, DateTimeOffset.UtcNow.AddDays(-1),
            new DateTimeOffset(File.GetLastWriteTimeUtc(h.MainPath).AddMinutes(-30), TimeSpan.Zero));
        File.SetLastWriteTimeUtc(h.MainPath, DateTime.UtcNow.AddMinutes(5));

        await h.StageAsync("Inbox", "MtimeEntry", "body");
        await h.RecordPromotionRequestAsync();

        //When the human approves anyway
        var (_, window) = await RunPromoteAsync(h, [VaultHarness.MainPassword], "y");

        //Then: the warning is in front of them —
        // the decision stays theirs, but it is never made blind
        window.Should().Contain("WARNING: main vault file changed");
    }

    [RequiresPtyFact]
    public async Task VerificationFailure_WhenStagingChangedAfterRequest_KeepsEverything()
    {
        //Given a request that promises "promote Inbox/Vanishing", but between
        // vault_promote and the approval someone removes the staged entry directly
        // (keepassxc-cli rm → parked in the Recycle Bin). The merge will deliver nothing.
        using var h = await VaultHarness.CreateAsync();
        await h.StageAsync("Inbox", "Vanishing", "body");
        await h.RecordPromotionRequestAsync();

        var rm = await h.Cli.RemoveEntryAsync(h.StagingPath, VaultHarness.StagingPassword, keyfilePath: null, "Inbox/Vanishing");
        rm.Success.Should().BeTrue(rm.FailureSummary);

        //When the human approves and the merge silently delivers nothing
        var (exit, window) = await RunPromoteAsync(h, [VaultHarness.MainPassword], "y");

        //Then: post-merge verification CATCHES the gap — and staging + request stay exactly as
        // they are, so the flow can be re-run after the surprise is understood
        exit.Should().Be(WindowExit.Stopped);
        window.Should().Contain("verification FAILED")
            .And.Contain("entry not found after merge: Inbox/Vanishing")
            .And.Contain("Staging was NOT flushed");
        (await h.MainHasEntryAsync("Inbox/Vanishing")).Should().BeFalse();
        TestProtocol.ReadPendingRequest(h.Paths.PendingFile).Should().NotBeNull();        // request kept
        var raw = await h.Cli.EntryPathsAsync(h.StagingPath, VaultHarness.StagingPassword, keyfilePath: null);
        raw.Should().Contain(p => p.Contains("Vanishing"));          // staging kept (entry sits parked)
    }

    [RequiresPtyFact]
    public async Task SecondPromote_WarnsOnExternalEdits_AndKeepsThem()
    {
        //Given the multi-day case: a first promote with no prior state, which must say so honestly…
        using var h = await VaultHarness.CreateAsync();
        await h.StageAsync("Inbox", "First", "original");
        await h.RecordPromotionRequestAsync();
        var (exit1, window1) = await RunPromoteAsync(h, [VaultHarness.MainPassword], "y");
        exit1.Should().Be(WindowExit.Merged);
        window1.Should().Contain("no previous promote is recorded");

        //When the user then edits that entry in the main vault, outside this flow ("in the GUI")
        var edit = await h.Cli.EditNotesAsync(h.MainPath, VaultHarness.MainPassword, keyfilePath: null, "Inbox/First", "edited in the GUI after promote");
        edit.Success.Should().BeTrue(edit.FailureSummary);

        //When new content is staged and a second promote runs
        await h.StageAsync("Inbox", "Second", "new content");
        await h.RecordPromotionRequestAsync();
        var (exit2, window2) = await RunPromoteAsync(h, [VaultHarness.MainPassword], "y");

        //Then: the approver is warned that the main vault changed outside the flow
        window2.Should().Contain("main vault file changed since the last promote");
        exit2.Should().Be(WindowExit.Merged);

        //Then: the merge is safe and BOTH survive — the GUI edit and the newly promoted entry
        var show = TestCli.ParseShow(await h.ShowMainAsync("Inbox/First"));
        show.Notes.Should().Contain("edited in the GUI after promote");   // external edit survives the merge
        (await h.MainHasEntryAsync("Inbox/Second")).Should().BeTrue();    // and the new content landed
    }

    [RequiresPtyFact]
    public async Task MissingMainVault_StopsBeforeTheQuestion_KeepsStagingAndRequest()
    {
        //Given staged content and a recorded request, and then the main vault file is gone — the case a
        // person reaches by moving or syncing the vault while the agent was working.
        using var h = await VaultHarness.CreateAsync();
        await h.StageAsync("Inbox", "Stranded", "body");
        await h.RecordPromotionRequestAsync();
        File.Delete(h.MainPath);

        //When the human opens the approver and presses Enter at the review gate, and answers nothing
        // because no question is asked
        var (exit, window) = await RunPromoteAsync(h);

        //Then: the window names the file it could not open and stops. It does not ask for the master
        // password, show a diff or ask whether to merge: a yes here would be a decision about a file that
        // is not there, and no keystroke of the human's is spent on a run that cannot work.
        exit.Should().Be(WindowExit.Stopped);
        window.Should().Contain($"Main vault not found at {h.MainPath}").And.Contain("Nothing changed");
        window.Should().NotContain("Merge these").And.NotContain("merge --dry-run")
            .And.NotContain(PtyTerminal.PasswordPrompt);

        //Then: the work is where it was — the entry is still staged and the request is still pending, so
        // once the file is back the review is the same one, not a rebuilt guess.
        (await h.StagedEntryPathsAsync()).Should().Contain("Inbox/Stranded");
        TestProtocol.ReadPendingRequest(h.Paths.PendingFile).Should().NotBeNull();

        //Then: nothing was left beside staging. The merge source is a copy of a file that was never read
        // here, and no path through promote leaves it behind (#56: the filesystem was never inspected).
        File.Exists(h.StagingPath + ".merge-source").Should().BeFalse();
    }

    [RequiresPtyFact]
    public async Task MissingStagingVault_StopsBeforeTheQuestion_TheRequestIsKept()
    {
        //Given the same request, and then the STAGING file is gone (a sync tool moved it, or a person
        // renamed it after the agent asked). The main vault is fine and untouched.
        using var h = await VaultHarness.CreateAsync();
        await h.StageAsync("Inbox", "Homeless", "body");
        await h.RecordPromotionRequestAsync();
        var mainBefore = new FileInfo(h.MainPath).LastWriteTimeUtc;
        File.Delete(h.StagingPath);

        //When the human opens the approver and answers nothing
        var (exit, window) = await RunPromoteAsync(h);

        //Then: the window says which file is missing, and says what happens to the request — the wording
        // differs from the main-vault case on purpose, because here there IS a request to keep.
        exit.Should().Be(WindowExit.Stopped);
        window.Should().Contain($"Staging database not found at {h.StagingPath}")
            .And.Contain("the request is kept");
        window.Should().NotContain("Merge these");

        //Then: the request really is kept, and the main vault was not opened, written, or created.
        TestProtocol.ReadPendingRequest(h.Paths.PendingFile).Should().NotBeNull();
        (await h.MainHasEntryAsync("Inbox/Homeless")).Should().BeFalse();
        new FileInfo(h.MainPath).LastWriteTimeUtc.Should().Be(mainBefore);

        //Then: no merge source was ever made — there was nothing to copy.
        File.Exists(h.StagingPath + ".merge-source").Should().BeFalse();
    }

    [RequiresPtyFact]
    public async Task MergeFailsAfterTheDryRun_NamesTheFailure_AndTheMainVaultReallyWasNotWritten()
    {
        //Given a staged entry, a recorded request, and a main vault file that cannot be written to —
        // read-only, which is how a person hits it (the vault is open in a GUI with the file locked, or
        // the file is read-only on disk). The dry-run only READS the main vault, so the review still
        // happens; only the real merge fails. Nothing here is faked: keepassxc-cli decides.
        using var h = await VaultHarness.CreateAsync();
        await h.StageAsync("Inbox", "Blocked", "body");
        await h.RecordPromotionRequestAsync();
        var mainBefore = new FileInfo(h.MainPath).LastWriteTimeUtc;
        try
        {
            File.SetAttributes(h.MainPath, FileAttributes.ReadOnly);

            // A guard, not a phase, and it asks the OS instead of trusting a platform name: if this
            // host's user may write a read-only file, `merge` would just succeed and the test would be
            // asserting a failure that never happened. That is not hypothetical — the Linux leg's
            // container runs as uid 0, which ignores the permission bits (measured: `id -u` is 0 in the
            // image ci/Dockerfile.test builds), and its first run of this case reported Exit.Ok. The
            // Windows leg of the gate runs it, which is where the write really is refused.
            if (WritesAllowedDespiteReadOnly(h.MainPath))
                Assert.Skip("this host writes a file marked read-only, so `merge` cannot be made to fail " +
                    "that way here — the refusal this case checks never happened");

            //When the human approves and types the password
            var (exit, window) = await RunPromoteAsync(h, [VaultHarness.MainPassword], "y");

            //Then: the review came first, exactly as it does on the success path — the human saw the diff
            // that was about to be written, then the failure.
            exit.Should().Be(WindowExit.Stopped);
            window.Should().Contain("merge --dry-run").And.MatchRegex("Added:|Creating missing");

            //Then: the failure is named as a merge failure, with what the CLI said, and the claim that
            // followed it is the one this test exists to check.
            window.Should().Contain("merge failed:").And.Contain("The main vault was not written.");

            //Then: that claim is true, measured from outside the process — the file's bytes are untouched
            // and nothing was merged into it.
            new FileInfo(h.MainPath).LastWriteTimeUtc.Should().Be(mainBefore);
            (await h.MainHasEntryAsync("Inbox/Blocked")).Should().BeFalse();

            //Then: a failed merge is a no-op on both sides: staging still holds the entry, the request is
            // still pending, and the throwaway copy is gone anyway.
            (await h.StagedEntryPathsAsync()).Should().Contain("Inbox/Blocked");
            TestProtocol.ReadPendingRequest(h.Paths.PendingFile).Should().NotBeNull();
            File.Exists(h.StagingPath + ".merge-source").Should().BeFalse();
        }
        finally
        {
            File.SetAttributes(h.MainPath, FileAttributes.Normal);   // the harness must be able to clean up
        }
    }

    [RequiresPtyFact]
    public async Task AttachmentChangedAfterTheRequest_MismatchIsNamed_AndSaysWhichBytesItFound()
    {
        //Given a request that records an attachment by name, sha256 and size, and then the bytes under
        // that name are replaced in staging between vault_promote and the approval — the same move
        // VerificationFailure_WhenStagingChangedAfterRequest makes, done to an attachment instead of an
        // entry. This is the failure the entry check cannot see: the entry arrives, the attachment does
        // not match what was reviewed.
        using var h = await VaultHarness.CreateAsync();
        var original = h.CreateAttachmentFile("contract.pdf", 1024);
        await h.StageAsync("Inbox/Legal", "Revised", "signed copy", original);
        var request = await h.RecordPromotionRequestAsync();
        var recorded = request.Attachments.Should().ContainSingle().Subject;
        var replacement = h.CreateAttachmentFile("contract-revised.pdf", 2048);

        var import = await h.Cli.ImportAttachmentAsync(h.StagingPath, VaultHarness.StagingPassword, keyfilePath: null,
            "Inbox/Legal/Revised", recorded.Name, replacement);
        import.Success.Should().BeTrue(import.FailureSummary);

        //When the human approves the merge they reviewed
        var (exit, window) = await RunPromoteAsync(h, [VaultHarness.MainPassword], "y");

        //Then: verification compares the merged entry against the RECORDED bytes and reports the mismatch,
        // naming the attachment, the entry, and the size it actually found.
        exit.Should().Be(WindowExit.Stopped);
        window.Should().Contain("verification FAILED")
            .And.Contain($"attachment hash/size mismatch: {recorded.Name} on Inbox/Legal/Revised")
            .And.Contain($"got {new FileInfo(replacement).Length} B")
            .And.Contain("Staging was NOT flushed");

        //Then: the finding is real, not a reporting artifact — the bytes that reached the main vault are the
        // new ones, which is exactly why the recorded hash no longer matches. `merge` has already written,
        // so this failure cannot be rolled back; the contract is that everything else is kept.
        var (mergedSha, mergedSize) = await h.Cli.HashStoredAttachmentAsync(h.MainPath, VaultHarness.MainPassword, keyfilePath: null, "Inbox/Legal/Revised", recorded.Name);
        mergedSize.Should().Be(new FileInfo(replacement).Length);
        mergedSha.Should().NotBe(recorded.Sha256);

        //Then: staging is not flushed and the request is kept, so the review can be re-run after the
        // surprise is understood.
        (await h.StagedEntryPathsAsync()).Should().Contain("Inbox/Legal/Revised");
        TestProtocol.ReadPendingRequest(h.Paths.PendingFile).Should().NotBeNull();
    }

    [RequiresPtyFact]
    public async Task AttachmentRemovedAfterTheRequest_MissingAttachmentIsNamed_NotJustADifferentHash()
    {
        //Given the same recorded attachment, and then someone removes it from the staged entry with
        // `keepassxc-cli attachment-rm` — the entry still exists and still merges, so the entry-level
        // check passes and only the attachment check can notice anything at all.
        using var h = await VaultHarness.CreateAsync();
        var original = h.CreateAttachmentFile("contract.pdf", 1024);
        await h.StageAsync("Inbox/Legal", "Emptied", "signed copy", original);
        var request = await h.RecordPromotionRequestAsync();
        var recorded = request.Attachments.Should().ContainSingle().Subject;
        await RemoveStagedAttachmentAsync(h, "Inbox/Legal/Emptied", recorded.Name);

        //When the human approves a merge whose entry has quietly lost its attachment
        var (exit, window) = await RunPromoteAsync(h, [VaultHarness.MainPassword], "y");

        //Then: the absence is named as an absence — not as a hash mismatch, and not missed.
        exit.Should().Be(WindowExit.Stopped);
        window.Should().Contain("verification FAILED")
            .And.Contain($"attachment missing after merge: {recorded.Name} on Inbox/Legal/Emptied");
        window.Should().NotContain("hash/size mismatch")
            .And.Contain("Staging was NOT flushed and the request is kept");

        //Then: the entry did merge (it exists in main) and it has no attachment there — the human is told
        // about the difference instead of finding out later.
        (await h.MainHasEntryAsync("Inbox/Legal/Emptied")).Should().BeTrue();
        TestCli.ParseShow(await h.ShowMainAsync("Inbox/Legal/Emptied")).Attachments.Should().BeEmpty();

        //Then: and again, staging and the request survive the failed verification.
        (await h.StagedEntryPathsAsync()).Should().Contain("Inbox/Legal/Emptied");
        TestProtocol.ReadPendingRequest(h.Paths.PendingFile).Should().NotBeNull();
    }

    /// <summary>Does this host still let the current user WRITE a file whose read-only bit is set? This
    /// is asked of the OS rather than answered from a platform name, because that is the honest form of
    /// the claim: for an ordinary Windows or POSIX user the write is refused — which is what makes the
    /// failed-merge case real — while uid 0 ignores the permission bits and lets it through (and the
    /// Linux test container runs as root, measured: `id -u` is 0 in the image the Linux leg builds).</summary>
    private static bool WritesAllowedDespiteReadOnly(string path)
    {
        try
        {
            using var handle = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.None);
            return true;
        }
        // .NET reports "this file is not yours to write" as UnauthorizedAccessException on both platforms,
        // and as IOException when the directory entry itself refuses (a sharing violation on Windows).
        catch (Exception e) when (e is UnauthorizedAccessException or IOException)
        {
            return false;
        }
    }

    /// <summary>Removes an attachment from a STAGED entry — what a person types in a terminal
    /// (<c>attachment-rm</c>), not something this program does, so <see cref="VaultHarness.Cli"/> has no
    /// verb for it. The raw argv goes through the same CLI runner the product uses, so the child is real;
    /// adding a production method that nothing in the product calls, only so a test could call it, would
    /// put dead code in the shipped binary.</summary>
    private static async Task RemoveStagedAttachmentAsync(VaultHarness h, string entryPath, string attachmentName)
    {
        var rm = await h.Cli.RunAsync(["attachment-rm", "-q", h.StagingPath, entryPath, attachmentName],
            [VaultHarness.StagingPassword]).ConfigureAwait(false);

        // A setup step that failed quietly would leave the test asserting a merge that still has its
        // attachment, and the "missing" claim would be measuring nothing.
        rm.Success.Should().BeTrue($"attachment-rm has to really remove it: {rm.FailureSummary}");
    }
}
