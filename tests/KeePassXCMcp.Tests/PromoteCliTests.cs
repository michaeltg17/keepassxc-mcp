using KeePassXCMcp.Infra;
using KeePassXCMcp.Tools;

namespace KeePassXCMcp.Tests;

/// <summary>End-to-end CLI approver tests: run `keepassxc-mcp promote` in a real terminal window
/// and type what the human types there — Enter at the review gate, y or n at the merge question,
/// the master password one key at a time.</summary>
public class PromoteCliTests
{
    /// <summary>Runs the approver window and drives it by keystrokes: <c>"y"</c>/<c>"n"</c> at the
    /// merge question, then one entry per password prompt (an empty entry is just Enter — an empty
    /// password, which is never tried). Returns the exit code and the whole window. Giving up with
    /// Ctrl+C is not driven here: that test has to watch for the interrupt being taken, because not
    /// every terminal delivers one (see <see cref="GivingUpAtThePasswordPrompt_CtrlCAbortsAsNoOp"/>).
    ///
    /// A terminal has one screen, so the child's stdout and stderr arrive merged — which is what a
    /// human reads too. Assertions here are therefore about what the window says, not about which
    /// stream said it.
    ///
    /// Every prompt is waited for before it is answered, because that is what a person does and what
    /// the app requires: the review gate swallows every key but Enter, and a "y" typed early would be
    /// typed into the password instead.</summary>
    private static async Task<(Promoter.Exit Exit, string Window)> RunPromoteAsync(
        VaultHarness harness, params string[] answers)
    {
        using var window = await PtyTerminal.StartAsync(harness, "promote");
        await window.WaitUntilAsync(t => t.Contains(PtyTerminal.EnterGate), "the review gate", 60);
        await window.PressAsync("\r");

        static string KeysFor(string answer, bool atPasswordPrompt) => answer switch
        {
            "" when atPasswordPrompt => "\r",
            _ => atPasswordPrompt ? answer + "\r" : answer,
        };

        var answered = 0;
        if (answers.Length > 0 && await window.WaitUntilOrEndAsync(t => t.Contains(PtyTerminal.MergeQuestion), 60))
        {
            await window.PressAsync(KeysFor(answers[0], atPasswordPrompt: false));
            answered = 1;
        }

        // Each remaining answer waits for its OWN numbered attempt: three tries is the contract, and
        // typing the third into a prompt that never came would be the test inventing a step the
        // human never had.
        for (var i = answered; i < answers.Length; i++)
        {
            var attempt = i - answered + 1;
            if (!await window.WaitUntilOrEndAsync(
                    t => t.Contains(PtyTerminal.PasswordPrompt) && t.Contains($"attempt {attempt}/"), 60))
                break;
            await window.PressAsync(KeysFor(answers[i], atPasswordPrompt: true));
        }

        var text = await window.LogAtExitAsync();
        window.WaitForExit(0).Should().BeTrue("the approver window ends when its work is done");
        return ((Promoter.Exit)window.ExitCode, text);
    }

    [RequiresPtyFact]
    public async Task Approve_MergesVerifiesFlushesAndClearsRequest()
    {
        //Given a staged entry with a 3 KiB attachment and a recorded promotion request
        using var h = await VaultHarness.CreateAsync();
        var source = h.CreateAttachmentFile("contract.pdf", 3072);
        await h.StageAsync("Inbox/Legal", "Contract", "signed copy", source);
        var request = await h.RecordPromotionRequestAsync();
        var expectedSha = Assert.Single(request.Attachments).Sha256;

        //When the human approves ("y") and types the main password once at the prompt
        var (exit, window) = await RunPromoteAsync(h, "y", VaultHarness.MainPassword);

        //Then: success — the dry-run diff was printed for review (the human's actual
        // review surface), the entry and attachment are in MAIN with a matching hash…
        exit.Should().Be(Promoter.Exit.Ok);
        // the dry-run diff names the entry on the one screen the human reads:
        window.Should().MatchRegex("Added:|Creating missing").And.Contain("Contract");
        // merge happened, attachment present with matching hash:
        (await h.MainHasEntryAsync("Inbox/Legal/Contract")).Should().BeTrue();
        var show = ShowParser.Parse(await h.ShowMainAsync("Inbox/Legal/Contract"));
        var att = Assert.Single(show.Attachments);
        att.Name.Should().Be("contract.pdf");
        var (sha, _) = await StagingOps.HashStoredAttachmentAsync(
            h.Config, h.Cli, h.MainPath, VaultHarness.MainPassword, null, "Inbox/Legal/Contract", "contract.pdf");
        sha.Should().Be(expectedSha);

        // …and the flow is finished honestly: staging flushed, request consumed, state
        // recorded for the next promote's staleness check.
        (await h.StagedEntryPathsAsync()).Should().BeEmpty();
        PendingRequest.TryLoad(h.Paths).Should().BeNull();
        var state = PromoterState.Load(h.Paths);
        state.LastPromotedUtc.Should().NotBeNull();
        state.LastMainMtimeUtc.Should().NotBeNull();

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
        Assert.True(stageExit == 0, $"`stage` refused the piped value (exit {stageExit}): {stageErr}");

        // and: what the staging vault really holds, read by a child this test starts itself rather than
        // through KeePassXCCli — the class whose rule the merge is supposed to honour, so it cannot be the
        // witness for both sides. Establishing this first is what makes a later failure mean one thing:
        // a broken witness would have failed here, not there.
        var staged = await h.ReadStagedValueAsync("Svcs/MergeProof");
        staged.Should().Be(secret);
        var request = await h.RecordPromotionRequestAsync();
        Assert.Single(request.Entries);

        //When the human approves the merge and types the main vault's password once at its prompt
        var (exit, _) = await RunPromoteAsync(h, "y", VaultHarness.MainPassword);

        //Then: the approver succeeded — without this the value claim below would be about a vault the
        // human never agreed to write to.
        exit.Should().Be(Promoter.Exit.Ok);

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

        var rm = await h.Cli.RemoveEntryAsync(h.StagingPath, VaultHarness.StagingPassword, null, "Inbox/Undone");
        Assert.True(rm.Success, rm.FailureSummary);

        //Then: listings show exactly the survivor — no Recycle Bin entries, no sentinels;
        // the request promises only it; and the merge delivers only it
        var listed = await h.StagedEntryPathsAsync();
        listed.Should().Equal("Inbox/Keeper"); // exact ordered listing

        var request = await h.RecordPromotionRequestAsync();
        Assert.Single(request.Entries).Path.Should().Be("Inbox/Keeper");

        var (exit, window) = await RunPromoteAsync(h, "y", VaultHarness.MainPassword);
        exit.Should().Be(Promoter.Exit.Ok);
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
        (await h.Cli.ListEntryPathsAsync(h.MainPath, VaultHarness.MainPassword, null))
            .Should().NotContain(p => p.Split('/').Contains("Recycle Bin"));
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
        var (exit, window) = await RunPromoteAsync(h, "y", VaultHarness.MainPassword);

        //Then: the merge works with the combined credentials, and the flow completes
        exit.Should().Be(Promoter.Exit.Ok);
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

        //When the human says no
        var (exit, window) = await RunPromoteAsync(h, "n");

        //Then: a pure no-op — nothing moved anywhere, the request survives for a later retry
        exit.Should().Be(Promoter.Exit.Denied);
        window.Should().Contain("Denied");
        (await h.MainHasEntryAsync("Inbox/DeniedEntry")).Should().BeFalse();
        (await h.StagedEntryPathsAsync()).Should().ContainSingle(); // staging untouched
        PendingRequest.TryLoad(h.Paths).Should().NotBeNull();        // request kept
    }

    [RequiresPtyFact]
    public async Task NoPendingRequest_Refuses()
    {
        //When promote is invoked with no pending request at all
        using var h = await VaultHarness.CreateAsync();
        var (exit, window) = await RunPromoteAsync(h, "y", VaultHarness.MainPassword);

        //Then: it refuses clearly instead of prompting into a void
        exit.Should().Be(Promoter.Exit.Error);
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
        await window.WaitUntilShownAsync(PtyTerminal.MergeQuestion, "the merge question", 60);
        await window.PressAsync("y");

        //When one password is wrong, so the window is standing at attempt 2/3, and the human decides
        // to stop there: Ctrl+C in the window.
        await window.WaitUntilShownAsync("attempt 1/3", "the first password prompt", 60);
        await window.PressAsync("totally-wrong-password\r");
        await window.WaitUntilShownAsync("attempt 2/3", "the second password prompt", 60);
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
        window.ExitCode.Should().Be((int)Promoter.Exit.Cancelled);
        (await window.LogAtExitAsync()).Should().Contain("Attempt failed").And.Contain("Aborted (Ctrl+C)");
        (await h.MainHasEntryAsync("Inbox/Protected")).Should().BeFalse();
        (await h.StagedEntryPathsAsync()).Should().ContainSingle();
        PendingRequest.TryLoad(h.Paths).Should().NotBeNull();
    }

    [RequiresPtyFact]
    public async Task WrongThenEmptyThenCorrect_MergesOnThirdAttempt()
    {
        //Given a staged entry and a recorded request
        using var h = await VaultHarness.CreateAsync();
        await h.StageAsync("Inbox", "Retryable", "body", h.CreateAttachmentFile("z.bin", 64));
        await h.RecordPromotionRequestAsync();

        //When attempt 1 is wrong, attempt 2 is empty, attempt 3 is right
        var (exit, window) = await RunPromoteAsync(h, "y", "wrong-one", "", VaultHarness.MainPassword);

        //Then: it still merges — and the failures are reported honestly, attempt by attempt
        exit.Should().Be(Promoter.Exit.Ok);
        window.Should().Contain("attempt 1/3").And.Contain("Empty password");
        window.Should().MatchRegex("Added:|Creating missing");
        (await h.MainHasEntryAsync("Inbox/Retryable")).Should().BeTrue();
        (await h.StagedEntryPathsAsync()).Should().BeEmpty();
        PendingRequest.TryLoad(h.Paths).Should().BeNull();
    }

    [RequiresPtyFact]
    public async Task ThreeFailedAttempts_StopsCleanly_KeepsEverything()
    {
        //Given a staged entry and a recorded request
        using var h = await VaultHarness.CreateAsync();
        await h.StageAsync("Inbox", "Guarded", "body", h.CreateAttachmentFile("w.bin", 64));
        await h.RecordPromotionRequestAsync();

        //When all three password attempts are wrong
        var (exit, window) = await RunPromoteAsync(h, "y", "wrong-1", "wrong-2", "wrong-3");

        //Then: it stops cleanly after the third try, counts them honestly, and keeps
        // staging + request exactly as they were
        exit.Should().Be(Promoter.Exit.Error);
        window.Should().Contain("attempt 3/3").And.Contain("3 password attempts failed");
        (await h.MainHasEntryAsync("Inbox/Guarded")).Should().BeFalse();
        (await h.StagedEntryPathsAsync()).Should().ContainSingle(); // staging kept
        PendingRequest.TryLoad(h.Paths).Should().NotBeNull();        // request kept
    }

    [RequiresPtyFact]
    public async Task MtimeWarning_AppearsWhenMainChangedOutsideFlow()
    {
        //Given a previous promote that recorded an older mtime, then the main vault
        // file changed outside the flow — the next merge might miss someone else's edits
        using var h = await VaultHarness.CreateAsync();
        new PromoterState { LastPromotedUtc = DateTimeOffset.UtcNow.AddDays(-1), LastMainMtimeUtc = File.GetLastWriteTimeUtc(h.MainPath).AddMinutes(-30) }.Save(h.Paths);
        File.SetLastWriteTimeUtc(h.MainPath, DateTime.UtcNow.AddMinutes(5));

        await h.StageAsync("Inbox", "MtimeEntry", "body");
        await h.RecordPromotionRequestAsync();

        //When the human approves anyway
        var (_, window) = await RunPromoteAsync(h, "y", VaultHarness.MainPassword);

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

        var rm = await h.Cli.RemoveEntryAsync(h.StagingPath, VaultHarness.StagingPassword, null, "Inbox/Vanishing");
        Assert.True(rm.Success, rm.FailureSummary);

        //When the human approves and the merge silently delivers nothing
        var (exit, window) = await RunPromoteAsync(h, "y", VaultHarness.MainPassword);

        //Then: post-merge verification CATCHES the gap — and staging + request stay exactly as
        // they are, so the flow can be re-run after the surprise is understood
        exit.Should().Be(Promoter.Exit.Error);
        window.Should().Contain("verification FAILED")
            .And.Contain("entry not found after merge: Inbox/Vanishing")
            .And.Contain("Staging was NOT flushed");
        (await h.MainHasEntryAsync("Inbox/Vanishing")).Should().BeFalse();
        PendingRequest.TryLoad(h.Paths).Should().NotBeNull();        // request kept
        var raw = await h.Cli.ListEntryPathsAsync(h.StagingPath, VaultHarness.StagingPassword, null);
        raw.Should().Contain(p => p.Contains("Vanishing"));          // staging kept (entry sits parked)
    }

    [RequiresPtyFact]
    public async Task SecondPromote_WarnsOnExternalEdits_AndKeepsThem()
    {
        //Given the multi-day case: a first promote with no prior state, which must say so honestly…
        using var h = await VaultHarness.CreateAsync();
        await h.StageAsync("Inbox", "First", "original");
        await h.RecordPromotionRequestAsync();
        var (exit1, window1) = await RunPromoteAsync(h, "y", VaultHarness.MainPassword);
        exit1.Should().Be(Promoter.Exit.Ok);
        window1.Should().Contain("no previous promote is recorded");

        //When the user then edits that entry in the main vault, outside this flow ("in the GUI")
        var edit = await h.Cli.EditNotesAsync(h.MainPath, VaultHarness.MainPassword, null, "Inbox/First", "edited in the GUI after promote");
        Assert.True(edit.Success, edit.FailureSummary);

        //When new content is staged and a second promote runs
        await h.StageAsync("Inbox", "Second", "new content");
        await h.RecordPromotionRequestAsync();
        var (exit2, window2) = await RunPromoteAsync(h, "y", VaultHarness.MainPassword);

        //Then: the approver is warned that the main vault changed outside the flow
        window2.Should().Contain("main vault file changed since the last promote");
        exit2.Should().Be(Promoter.Exit.Ok);

        //Then: the merge is safe and BOTH survive — the GUI edit and the newly promoted entry
        var show = ShowParser.Parse(await h.ShowMainAsync("Inbox/First"));
        show.Notes.Should().Contain("edited in the GUI after promote");   // external edit survives the merge
        (await h.MainHasEntryAsync("Inbox/Second")).Should().BeTrue();    // and the new content landed
    }
}
