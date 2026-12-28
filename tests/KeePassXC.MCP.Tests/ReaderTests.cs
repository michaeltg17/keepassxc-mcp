using System.Diagnostics;
using System.Globalization;

namespace KeePassXC.MCP.Tests;

/// <summary>End-to-end reader session (SPEC.md E1): a real reader window in a real terminal, its
/// master password typed key by key at the prompt like a human types it, driven over the exact file
/// protocol vault_search/vault_get use. Core assertion: reads work AND the entry's secret value
/// never appears in any result.</summary>
public partial class ReaderTests
{
    // The window's refusal line for one wrong password, compiled with the assembly: the cases below poll for
    // it and count it, because "each wrong try earns exactly one line" is the claim.
    [System.Text.RegularExpressions.GeneratedRegex("Attempt failed")]
    private static partial System.Text.RegularExpressions.Regex FailedAttempts { get; }

    [RequiresPtyFact]
    public async Task ReaderSession_Search_Get_Close_NeverLeaksValue()
    {
        //Given a main vault with one entry holding a secret value, and no reader yet
        using var h = await VaultHarness.CreateAsync();
        const string secret = "reader-entry-secret-42";
        await h.Cli.EnsureGroupAsync(h.MainPath, VaultHarness.MainPassword, keyfilePath: null, "Inbox");
        var add = await h.Cli.AddWithValueAsync(h.MainPath, VaultHarness.MainPassword, keyfilePath: null,
            "Inbox/ReaderEntry", secret, "reader notes", "svc-user", "https://example.test");
        add.Success.Should().BeTrue(add.FailureSummary);

        // and: a reader window, unlocked by the master password typed once at its prompt
        using var window = await PtyTerminal.StartAsync(h, "reader");
        await window.OpenReaderSessionAsync();

        //When the agent asks whether a reader session is live
        var isLive = TestProtocol.TryLiveSession(h.Paths, out var liveSession);

        //Then: the answer is yes — the window opened a session
        isLive.Should().BeTrue("the window opened a session");

        //When the agent searches through the reader protocol
        var search = await TestProtocol.AskAsync(h.Paths, "search", "Reader", TimeSpan.FromSeconds(60), TestContext.Current.CancellationToken);

        //Then: the search is answered
        search.Ok.Should().BeTrue(search.Error);

        //Then: the session belongs to THIS window: the pid in the session file is the window's process,
        // which is what every "is a reader alive" answer and the orphan guard are built on.
        TestProtocol.TryLiveSession(h.Paths, out var session).Should().BeTrue();
        session.Pid.Should().Be(window.Pid);

        //Then: search lists paths only — never the value
        search.Output.Should().Contain("Inbox/ReaderEntry").And.NotContain(secret);

        //Then: get returns metadata, masks the password (PROTECTED end-to-end), and never
        // puts the value anywhere in the output
        var get = await TestProtocol.AskAsync(h.Paths, "get", "Inbox/ReaderEntry", TimeSpan.FromSeconds(60), TestContext.Current.CancellationToken);
        get.Ok.Should().BeTrue(get.Error);
        get.Output.Should().Contain("Title: ReaderEntry").And.Contain("UserName: svc-user")
            .And.Contain("reader notes").And.Contain("Password: PROTECTED")
            .And.NotContain(secret);

        //When get asks for a missing entry
        var missing = await TestProtocol.AskAsync(h.Paths, "get", "Inbox/Nope", TimeSpan.FromSeconds(60), TestContext.Current.CancellationToken);

        //Then: a clean error result — and the session
        // stays alive for the next request
        missing.Ok.Should().BeFalse();
        var stillAlive = await TestProtocol.AskAsync(h.Paths, "search", "Reader", TimeSpan.FromSeconds(60), TestContext.Current.CancellationToken);
        stillAlive.Ok.Should().BeTrue(stillAlive.Error);

        //When close is requested
        var close = await TestProtocol.AskAsync(h.Paths, "close", "", TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);

        //Then: clean exit, session file removed, honest goodbye
        close.Ok.Should().BeTrue(close.Error);
        window.WaitForExit(30_000).Should().BeTrue("a closed reader window ends, like any window the human closed");
        window.ExitCode.Should().Be(0);
        File.Exists(h.Paths.ReaderSessionFile).Should().BeFalse();
        window.Text.Should().Contain("Closed by request");
        _ = await window.LogAtExitAsync();
    }

    [RequiresPtyFact]
    public async Task ReaderSummary_ListsEveryLookupItAnswered_NeverTheValue()
    {
        //Given the same main vault and a reader window — rendered rich, because the close summary is
        // the rich record of what the session did.
        using var h = await VaultHarness.CreateAsync();
        const string secret = "reader-summary-secret-77";
        await h.Cli.EnsureGroupAsync(h.MainPath, VaultHarness.MainPassword, keyfilePath: null, "Inbox");
        var add = await h.Cli.AddWithValueAsync(h.MainPath, VaultHarness.MainPassword, keyfilePath: null,
            "Inbox/SummaryEntry", secret, "summary notes", "svc-user", "https://example.test");
        add.Success.Should().BeTrue(add.FailureSummary);

        using var window = await PtyTerminal.StartAsync(h, "reader", PtyTerminal.Render.Rich);
        await window.OpenReaderSessionAsync();

        //When the agent searches, reads that entry, asks for one that is not there, searches again, and
        // then asks to close — so the window writes its summary
        var search = await TestProtocol.AskAsync(h.Paths, "search", "Summary", TimeSpan.FromSeconds(60), TestContext.Current.CancellationToken);
        search.Ok.Should().BeTrue(search.Error);
        var get = await TestProtocol.AskAsync(h.Paths, "get", "Inbox/SummaryEntry", TimeSpan.FromSeconds(60), TestContext.Current.CancellationToken);
        get.Ok.Should().BeTrue(get.Error);
        var missing = await TestProtocol.AskAsync(h.Paths, "get", "Inbox/Absent", TimeSpan.FromSeconds(60), TestContext.Current.CancellationToken);
        missing.Ok.Should().BeFalse("the entry does not exist — and the summary has to show that attempt too");
        var again = await TestProtocol.AskAsync(h.Paths, "search", "Summary", TimeSpan.FromSeconds(60), TestContext.Current.CancellationToken);
        again.Ok.Should().BeTrue(again.Error);

        var close = await TestProtocol.AskAsync(h.Paths, "close", "", TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
        close.Ok.Should().BeTrue(close.Error);
        window.WaitForExit(30_000).Should().BeTrue();

        //Then: the summary names what it looked at, not only how many times — the term it searched
        // with and how many entries that matched, the entry it read, and the repeat as a count.
        var screen = PtyTerminal.Undrawn(await window.LogAtExitAsync());
        screen.Should().Contain("Read session summary")
            .And.Contain("search \"Summary\"")
            .And.Contain("1 entry")
            .And.Contain("×2")
            .And.Contain("get Inbox/SummaryEntry");

        //Then: the attempt that came back an error is on the record as an error — a human reading this
        // after the fact cannot tell a lookup from a miss otherwise.
        screen.Should().Contain("get Inbox/Absent").And.Contain("answered an error");

        //Then: no value. The summary is a list of paths and terms — which is all this window ever
        // held, since search answers with paths and get masks the password.
        screen.Should().NotContain(secret);

        //Then: each record is under its own heading. Two lists of paths printed one after another
        // read as a single list, and these say different things — what was looked at, what was copied,
        // what was run.
        screen.Should().Contain("looked at:")
            .And.Contain("copies, per entry:")
            .And.Contain("commands, per entry:");
    }

    [RequiresPtyFact]
    public async Task Reader_KeepsAskingAfterEveryWrongAnswer_NoCap_NoSession()
    {
        //Given a reader window at its own password gate. The window asks until a password matches, so
        // a run with only wrong answers never ends on its own — that is the whole point of #66, and
        // this drives it past the 3 tries the old cap allowed. How such a run DOES end (Ctrl+C, or a
        // closed input) is the other tests' subject, not this one's.
        using var h = await VaultHarness.CreateAsync();
        using var window = await PtyTerminal.StartAsync(h, "reader");

        //When the human presses Enter and then types a wrong password five times
        await window.WaitUntilAsync(t => t.Contains(PtyTerminal.EnterGate, StringComparison.Ordinal), "the reader's Enter gate", 60);
        await window.PressAsync("\r");
        await window.WaitUntilAsync(t => t.Contains(PtyTerminal.PasswordPrompt, StringComparison.Ordinal), "the master-password prompt", 30);

        for (var tried = 1; tried <= 5; tried++)
        {
            await window.PressAsync($"totally-wrong-password-{tried}\r");

            //Then: each wrong try is answered honestly — the window says the attempt failed instead of
            // silently taking it, and asks again. No try is numbered: there is no budget to run out of.
            await window.WaitUntilAsync(
                t => FailedAttempts.Count(t) >= tried,
                $"the honest answer to wrong try {tried}", 30);
        }

        //Then: the fifth answer is not the last one. Nothing ended the run, and nothing counted it —
        // and a window that never unlocked has no session for the agent to mistake for a live one.
        window.HasExited.Should().BeFalse("a window that has not been given a matching password keeps asking");
        window.Text.Should().NotMatchRegex(@"attempt \d+/\d+");
        TestProtocol.TryLiveSession(h.Paths, out _).Should().BeFalse("a reader that never unlocked has no session");
        File.Exists(h.Paths.ReaderSessionFile).Should().BeFalse();
    }

    /// <summary>The other ending a password prompt has besides a match: the window's input closing. This
    /// mode says it in its own words — a read session has no staging vault and no pending request, so it
    /// says it is exiting rather than "Nothing changed" (#53 keeps that message per-mode, and the shared
    /// prompt deliberately hands the ending back to the caller). Like promote's twin case, this asks its
    /// host whether the closed input reached the child instead of assuming it: measured on this desktop and
    /// on both CI pty hosts it does not, and a window that keeps its question open when nothing ended it is
    /// correct behaviour, not a failure to report against the app.</summary>
    [RequiresPtyFact]
    public async Task Reader_ClosedInputAtThePasswordPrompt_ExitsInItsOwnWords_LeavesNoSession()
    {
        //Given a reader window that asked for the master password and honestly refused one wrong answer
        using var h = await VaultHarness.CreateAsync();
        using var window = await PtyTerminal.StartAsync(h, "reader");

        await window.WaitUntilAsync(t => t.Contains(PtyTerminal.EnterGate, StringComparison.Ordinal), "the reader's Enter gate", 60);
        await window.PressAsync("\r");
        await window.WaitUntilAsync(t => t.Contains(PtyTerminal.PasswordPrompt, StringComparison.Ordinal), "the master-password prompt", 30);
        await window.PressAsync("totally-wrong-reader-password\r");
        await window.WaitUntilShownAsync("Attempt failed", "the honest answer to a wrong password", 30);

        //When the input path itself ends: no further answer is possible, and the window may not invent a
        // password for the human.
        await window.CloseInputAsync();

        if (!window.WaitForExit(15_000))
            Assert.Skip("this host's pty does not deliver a closed input to the child: the window was still waiting at its prompt");

        //Then: this mode's own ending — its exit code and its words, not promote's. "Nothing changed" names
        // a staging vault and a pending request, and this window never had either.
        window.ExitCode.Should().Be(1);
        window.Text.Should().Contain("went away at the password prompt").And.Contain("exiting");
        window.Text.Should().NotContain("Nothing changed");

        //Then: no session file was written, so the agent's next read says plainly that none is open
        TestProtocol.TryLiveSession(h.Paths, out _).Should().BeFalse("a reader that never unlocked has no session");
        File.Exists(h.Paths.ReaderSessionFile).Should().BeFalse();
    }

    /// <summary>The other way a reader window is stopped by a person: Ctrl+C. Card #86 — this is the exit path
    /// the release shipped with no automated coverage at all (its promote twin has had one since the pty suite
    /// landed). What is being pinned is not a message but a safety claim: the reader holds the main-vault
    /// password for its whole life, so "Ctrl+C ends it and leaves nothing that looks like a session" is today
    /// checked only by a human at a keyboard (MANUAL_TEST.md).
    ///
    /// Both states are driven, because they are different states: a window still at its password prompt never
    /// opened anything, and a window that has served real reads is holding a live session and a password. The
    /// same platform honesty as the promote twin: this desktop host's ConPTY does not deliver the interrupt to
    /// the child, so the test says which host could not perform the gesture, and the Linux leg (and the CI
    /// Windows runner's ConPTY) drives it for real.</summary>
    [RequiresPtyFact]
    public async Task Reader_CtrlCAtThePasswordPrompt_ClosesInItsOwnWords_LeavesNoSession()
    {
        //Given a reader window at its master-password prompt, having honestly refused one wrong answer — the
        // state a person is in when they decide to stop, and the same state the closed-input case above reaches
        // by a different ending.
        using var h = await VaultHarness.CreateAsync();
        using var window = await PtyTerminal.StartReaderAsync(h);

        await window.WaitUntilShownAsync(PtyTerminal.EnterGate, "the reader's Enter gate", 60);
        await window.PressAsync("\r");
        await window.WaitUntilShownAsync(PtyTerminal.PasswordPrompt, "the master-password prompt", 30);
        await window.PressAsync("totally-wrong-reader-password\r");
        await window.WaitUntilShownAsync("Attempt failed", "the honest answer to a wrong password", 30);

        //When the human gives up: Ctrl+C in the window.
        await window.PressCtrlCAsync();

        if (!await window.WaitUntilShownOrEndAsync("Closed (Ctrl+C)", "the window taking the interrupt", 20))
            // Same measured fact as PromoteCliTests.GivingUpAtThePasswordPrompt_CtrlCAbortsAsNoOp spells out:
            // on this desktop host, writing 0x03 into the ConPTY reaches the child as neither a key nor a
            // console signal, so there is no gesture for the app to answer — while a POSIX pty with ISIG
            // delivers SIGINT, and so does the ConPTY of the CI Windows runner. The skip names the host, never
            // "Windows", and MANUAL_TEST.md keeps the real terminal emulator's own probe.
            Assert.Skip("this host's pty does not deliver Ctrl+C to the child: nothing arrived to be answered");

        //Then: exit 0 — an interrupted read session did nothing wrong, so the mode reports success, which is
        // also what `Reader`'s own success path returns.
        window.WaitForExit(30_000).Should().BeTrue("a window whose human gave up ends");
        window.ExitCode.Should().Be(0, "an interrupted read session is not an error, and nothing was written");

        //Then: this mode's own words, in its own voice. "Aborted… Staging and vault untouched" is promote's
        // sentence — a read session has no staging vault and no pending request, so it says the reader thing
        // instead (#53 keeps the per-mode endings apart on purpose).
        (await window.LogAtExitAsync()).Should()
            .Contain("Closed (Ctrl+C). Nothing was ever read or written.");

        //Then: and nothing is left that an agent could mistake for a session — no live session, no session file,
        // so the next read answers plainly that none is open, and no orphan guard is holding one.
        TestProtocol.TryLiveSession(h.Paths, out _).Should().BeFalse("a reader that never unlocked has no session");
        File.Exists(h.Paths.ReaderSessionFile).Should().BeFalse();
    }

    /// <summary>The state the safety claim is really about: a window that has served reads, so it holds the
    /// main-vault password and an open session the agent is using. Interrupting THAT window must end the
    /// session, not just the process. This is the test that failed against the old code: the process exited,
    /// the record did not.</summary>
    [RequiresPtyFact]
    public async Task Reader_CtrlCAfterARealRead_EndsTheSession_LeavesNothingLive()
    {
        //Given a reader session that has really served a read.
        using var h = await VaultHarness.CreateAsync();
        const string secret = "reader-interrupted-secret-11";
        await h.Cli.EnsureGroupAsync(h.MainPath, VaultHarness.MainPassword, keyfilePath: null, "Inbox");
        var add = await h.Cli.AddWithValueAsync(h.MainPath, VaultHarness.MainPassword, keyfilePath: null,
            "Inbox/Interrupted", secret, "reader notes", "svc-user", "https://example.test");
        add.Success.Should().BeTrue(add.FailureSummary);

        using var window = await PtyTerminal.StartReaderAsync(h);
        await window.OpenReaderSessionAsync();

        var search = await TestProtocol.AskAsync(h.Paths, "search", "Interrupted", TimeSpan.FromSeconds(60), TestContext.Current.CancellationToken);
        search.Ok.Should().BeTrue(search.Error);
        TestProtocol.TryLiveSession(h.Paths, out _).Should().BeTrue("the window has a live session to interrupt");

        //When the human interrupts that window with Ctrl+C.
        await window.PressCtrlCAsync();

        if (!await window.WaitUntilShownOrEndAsync("Closed (Ctrl+C)", "the window taking the interrupt", 20))
            Assert.Skip("this host's pty does not deliver Ctrl+C to the child: nothing arrived to be answered");

        //Then: the session ends — exit 0 (nothing wrong happened), and no live session and no session file
        // afterwards, which is the whole point of the card: nothing keeps the vault unlocked or looks alive.
        window.WaitForExit(30_000).Should().BeTrue("Ctrl+C ends the window that was serving reads");
        window.ExitCode.Should().Be(0);
        TestProtocol.TryLiveSession(h.Paths, out _).Should().BeFalse("an interrupted session is not a live one");
        File.Exists(h.Paths.ReaderSessionFile).Should().BeFalse();

        //Then: the window names the interrupt as what ended it, and says what is true in THIS state: a session
        // was open, so it does not claim nothing happened. Before #86's test, this state printed the same
        // sentence as the prompt state ("Nothing was ever read or written"), which is false here.
        (await window.LogAtExitAsync()).Should()
            .Contain("Closed (Ctrl+C). The read session is over; nothing was ever written to your main vault.");
    }

    /// <summary>The third thing a person's Ctrl+C must not leave behind: a copy this window started, still
    /// counting down on the desktop after the window that promised to own it is gone. Same root cause as the
    /// session record above - the interrupt used to exit the process before any of the session's shutdown ran -
    /// and the claim is the one <c>ClipboardCopyTests.Close_WhileACopyIsStillCounting…</c> makes for the
    /// requested close, now made for the interrupted one.</summary>
    [RequiresPtyFact]
    public async Task Reader_CtrlCWhileACopyIsStillCounting_EndsThatCopy_LeavesNothingRunning()
    {
        if (!ClipboardProbe.Available)
            Assert.Skip("this host has no desktop clipboard to leave clean: " + ClipboardProbe.Why);

        //Given a reader session that has been allowed to copy one entry, and a copy still counting down
        // (30 s - far longer than anything here takes, so a clipboard that goes empty was cleared by the
        // interrupt, not by its own deadline).
        using var h = await VaultHarness.CreateAsync();
        const string entry = "Inbox/CopyInterrupted";
        var secret = "copy-interrupted-" + Guid.NewGuid().ToString("n");
        await ClipboardHarness.AddMainEntryAsync(h, entry, secret);

        using var window = await PtyTerminal.StartReaderAsync(h);
        await window.OpenReaderSessionAsync();

        var ask = ClipboardHarness.AskAsync(h, entry);
        // The prompt's own key line is what proves the question is open; ConsentKeystrokeTests and
        // ClipboardHarness wait on the same words, each holding its own copy of the marker.
        await window.WaitUntilAsync(t => t.Contains("changes nothing", StringComparison.Ordinal),
            "the copy-permission prompt and its key line", 30);
        await window.PressAsync("a"); // for the session, so the copy itself asks nothing further
        (await ask).Output.Should().Be("session");

        var started = DateTime.UtcNow;
        var copy = await ClipboardHarness.CopyAsync(h, entry, ttlSeconds: 30).ConfigureAwait(false);
        copy.Ok.Should().BeTrue(copy.Error);
        copy.Output.Should().Be("30");
        (await ClipboardHarness.WaitClipboardAsync(t => string.Equals(t, secret, StringComparison.Ordinal), 10)
            .ConfigureAwait(false))
            .Should().BeTrue("the copy the session started is on the clipboard and still counting down");

        //When the human interrupts that window while its copy is still counting.
        await window.PressCtrlCAsync().ConfigureAwait(false);
        if (!await window.WaitUntilShownOrEndAsync("Closed (Ctrl+C)", "the window taking the interrupt", 20).ConfigureAwait(false))
        {
            // A skip must not leave a 30 s copy timer on somebody else's desktop - that is the defect this
            // test is about, arriving as an unrelated later test's clipboard being wiped. The window is still
            // there, so close it the polite way, which ends its copy too.
            await ClipboardHarness.CloseAsync(h).ConfigureAwait(false);
            Assert.Skip("this host's pty does not deliver Ctrl+C to the child: nothing arrived to be answered");
        }

        //Then: the window ends its own copy, in front of the human, instead of leaving the timer to change the
        // desktop after it is gone. Two parts, like ClipboardCopyTests states the same claim for a polite close.
        window.WaitForExit(30_000).Should().BeTrue("Ctrl+C ends the window and what it started");
        window.ExitCode.Should().Be(0);
        (await window.LogAtExitAsync().ConfigureAwait(false)).Should()
            .Contain("this session is ending").And.Contain("clearing that copy now"); // two parts: the drawn sentence between them has an em dash

        //Then: the value really is off the desktop, and nothing this session started is still alive to put it
        // back or clear it later - what a human would otherwise notice as their clipboard changing by itself.
        (await ClipboardHarness.WaitClipboardAsync(t => !string.Equals(t, secret, StringComparison.Ordinal), 10).ConfigureAwait(false))
            .Should().BeTrue("an interrupted copy must not outlive the window that started it");
        ClipboardHarness.CopyChildrenAlive(h, started).Should().BeEmpty(
            "the reader left a copy timer running after the interrupt ended it");

        //Then: and the session is gone from the protocol too.
        TestProtocol.TryLiveSession(h.Paths, out _).Should().BeFalse();
        File.Exists(h.Paths.ReaderSessionFile).Should().BeFalse();
    }

    [RequiresPtyFact]
    public async Task Reader_OrphanGuard_ExitsWhenServerPidGone()
    {
        //Given a reader started with --server pointing at a pid that almost certainly
        // does not exist (no MCP server to serve)
        using var h = await VaultHarness.CreateAsync();
        using var window = await PtyTerminal.StartAsync(h, "reader",
            extraArgs: ["--server", "999999"]);

        //When the session unlocks successfully despite the dead server
        await window.WaitUntilAsync(t => t.Contains(PtyTerminal.EnterGate, StringComparison.Ordinal), "the reader's Enter gate", 60);
        await window.PressAsync("\r");
        await window.WaitUntilAsync(t => t.Contains(PtyTerminal.PasswordPrompt, StringComparison.Ordinal), "the master-password prompt", 60);
        await window.PressAsync(VaultHarness.MainPassword + "\r");

        //Then: the guard closes it — clean exit, the reason in the window, session file gone
        window.WaitForExit(60_000).Should().BeTrue("the orphan guard ends the window on its own");
        window.ExitCode.Should().Be(0);
        (await window.LogAtExitAsync()).Should().Contain("orphan guard");
        File.Exists(h.Paths.ReaderSessionFile).Should().BeFalse();
    }

    /// <summary>#88, the mechanism: a request names the pid of the server that wrote it, and the guard follows
    /// that process instead of the one this window was launched for. The card's shape, with the request written
    /// raw so the pid in it is exactly the one the test controls: a live agent-server process, and a launch
    /// argument that is already dead.</summary>
    [RequiresPtyFact]
    public async Task Reader_OrphanGuard_ReHomesToTheLiveServerThatAsked_ThenEndsWithIt()
    {
        //Given an entry to be found, and an agent-server process that is alive but has asked for nothing yet.
        using var h = await VaultHarness.CreateAsync();
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/RehomedProbe", "rehomed-value");
        using var otherServer = StartQuietAgentServer(h);

        //Given a request already in the queue carrying that live pid, and this window launched for a server
        // that is already gone (the launch argument is a pid that does not exist). The request is written
        // before the session opens on purpose: it has to be there before the guard's first tick can truthfully
        // say nobody is talking to this window.
        var probeId = ProtocolProbe.AskRaw(h.Paths, "search", "RehomedProbe", otherServer.Id);
        using var window = await PtyTerminal.StartAsync(h, "reader", extraArgs: ["--server", "999999"]);

        //When the human unlocks it.
        await window.OpenReaderSessionAsync();

        //Then: the request was served — a request whose sender is alive is not skipped because the launch
        // argument names a dead process.
        var answer = await ProtocolProbe.AnswerAsync(h.Paths, probeId);
        answer.Should().NotBeNull("the window serves the request that named a live server");
        answer.Ok.Should().BeTrue(answer.Error);
        answer.Output.Should().Contain("Inbox/RehomedProbe");

        //Then: the guard follows that process, and the record on disk says so. A stale pid in that file is
        // what made everything that reads it next - this window's own next tick, another agent - wrong.
        TestProtocol.TryLiveSession(h.Paths, out var record).Should().BeTrue("the session is still live");
        record.ServerPid.Should().Be(otherServer.Id, "the record names the live server that asked, not the launch argument");

        //Then: and the window says what it decided, in its own transcript - that line is the human's only
        // witness of who is keeping this window open now.
        await window.WaitUntilAsync(t => t.Contains("now watches server pid", StringComparison.Ordinal),
            "the window naming the server it re-homed its guard to", 30);

        //When that last live server goes away.
        otherServer.Kill(entireProcessTree: true);
        otherServer.WaitForExit(10_000).Should().BeTrue("the test's own server process ended");

        //Then: the guard keeps its teeth. A window no agent is talking to does not sit unlocked.
        window.WaitForExit(60_000).Should().BeTrue("no agent session is left using this window");
        window.ExitCode.Should().Be(0);
        (await window.LogAtExitAsync()).Should().Contain("orphan guard");
        File.Exists(h.Paths.ReaderSessionFile).Should().BeFalse();
    }

    /// <summary>#88, the failure it is for: two agent sessions share one reader window (one reader per config),
    /// and the session that OPENED it must not be the one whose exit ends it. Driven the way an agent really
    /// works - a real second MCP server over stdio, and a real process killed at the OS level.</summary>
    [RequiresPtyFact]
    public async Task Reader_OrphanGuard_KeepsTheWindowForTheSessionStillUsing_WhenTheOneThatOpenedItGoes()
    {
        //Given a reader window opened for one agent server (its pid is the launch argument), and an entry.
        using var h = await VaultHarness.CreateAsync();
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/SharedWindowProbe", "shared-window-value");
        using var opener = StartQuietAgentServer(h);
        using var window = await PtyTerminal.StartAsync(h, "reader",
            extraArgs: ["--server", opener.Id.ToString(CultureInfo.InvariantCulture)]);
        await window.OpenReaderSessionAsync();

        //Given: at first this window belongs to the session that opened it - that is what the record says.
        TestProtocol.TryLiveSession(h.Paths, out var record).Should().BeTrue("the session is live");
        record.ServerPid.Should().Be(opener.Id, "the launch argument is the watch until something changes it");

        //When a SECOND agent session - a real MCP server over the real stdio transport - asks for a read.
        await using var second = await ClipboardHarness.ConnectAsync(h);
        var firstSearch = ClipboardHarness.Text(await second.CallToolAsync("vault_search",
            new Dictionary<string, object?>(StringComparer.Ordinal) { ["term"] = "SharedWindowProbe" }));

        //Then: it is answered, and the record has moved off the opener. The exact pid is asserted as a live
        // process rather than copied from the SDK's transport: what matters is that the watch no longer rests
        // on a pid that is about to die.
        firstSearch.Should().Contain("Inbox/SharedWindowProbe");
        TestProtocol.TryLiveSession(h.Paths, out record).Should().BeTrue("the session is still live");
        record.ServerPid.Should().NotBe(opener.Id, "another session's request re-homed the guard");
        Process.GetProcessById(record.ServerPid).HasExited.Should().BeFalse("the pid in the record is a live session");

        //When the session that OPENED the window ends. This is the defect: with the guard tied to the opener,
        // every other session lost the window and a human pressed Enter and typed the master password again.
        opener.Kill(entireProcessTree: true);
        opener.WaitForExit(10_000).Should().BeTrue("the test's own server process ended");

        //Then: the window is still open - and the session that is using it still gets its answers.
        window.WaitForExit(5_000).Should()
            .BeFalse("a window another agent session is using does not die with the one that opened it");
        var secondSearch = ClipboardHarness.Text(await second.CallToolAsync("vault_search",
            new Dictionary<string, object?>(StringComparer.Ordinal) { ["term"] = "SharedWindowProbe" }));
        secondSearch.Should().Contain("Inbox/SharedWindowProbe");

        //When that session goes too - nobody is talking to this window any more.
        await second.DisposeAsync(); // its server process ends with its client

        //Then: the property that was never relaxed. The window ends by itself, says why, and leaves nothing
        // live behind: an unlocked master password with nobody able to ask it anything is still not allowed.
        window.WaitForExit(60_000).Should().BeTrue("the last agent session going is what ends the window");
        window.ExitCode.Should().Be(0);
        (await window.LogAtExitAsync()).Should().Contain("orphan guard");
        File.Exists(h.Paths.ReaderSessionFile).Should().BeFalse();
    }

    /// <summary>#88, the other direction: a window a person opened themselves (`keepassxc-mcp reader`, no
    /// `--server`) is not put under an orphan watch by the fact that an agent happens to use it. The card's
    /// re-homing must follow the sessions of a window the agent opened, and must never create a watch nobody
    /// asked for - otherwise closing a laptop's agent would close a window a human is sitting at.</summary>
    [RequiresPtyFact]
    public async Task Reader_OrphanGuard_AgentsNeverStartTheWatchOnAHumanOpenedWindow()
    {
        //Given an entry, a live agent-server process, and a request carrying its pid - and this window started
        // with no --server at all, which is what `keepassxc-mcp reader` does.
        using var h = await VaultHarness.CreateAsync();
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/HumanWindowProbe", "human-window-value");
        using var agent = StartQuietAgentServer(h);
        var probeId = ProtocolProbe.AskRaw(h.Paths, "search", "HumanWindowProbe", agent.Id);
        using var window = await PtyTerminal.StartReaderAsync(h);

        //When the human unlocks it and the request is served.
        await window.OpenReaderSessionAsync();
        var answer = await ProtocolProbe.AnswerAsync(h.Paths, probeId);
        answer.Should().NotBeNull("a human's window does answer an agent's read");
        answer.Ok.Should().BeTrue(answer.Error);
        answer.Output.Should().Contain("Inbox/HumanWindowProbe");

        //Then: nothing was adopted. The record still names no server, which is the window saying "I belong to
        // the person at this keyboard" - the same answer `status` and a second `vault_reader_open` read.
        TestProtocol.TryLiveSession(h.Paths, out var record).Should().BeTrue("the session is live");
        record.ServerPid.Should().Be(0, "an agent's request never puts a human's window under a watch");

        //When that agent process goes away.
        agent.Kill(entireProcessTree: true);
        agent.WaitForExit(10_000).Should().BeTrue("the test's own server process ended");

        //Then: the window stays. Only the idle timeout or the human ends this one - the guard that would close
        // it does not exist here, and no request can build one.
        window.WaitForExit(10_000).Should().BeFalse("a human-opened window outlives the agents that used it");
        window.Text.Should().NotContain("now watches server pid",
            "the window never took the watch, so it never says it took one");
    }

    /// <summary>#88, the third thing the card asked for: a session record naming a server that has already gone
    /// is a report every later reader of it repeats - `status`, another agent - and the agent standing in front
    /// of it is the live one. Fixing that report must not open a second window: one reader per config is the
    /// rule, and a second window means the same human being asked for the same password again.</summary>
    [RequiresPtyFact]
    public async Task Reader_OrphanGuard_ASecondServerNamesItselfInADeadRecord_WithoutOpeningASecondWindow()
    {
        //Given a reader window launched for one agent server, and that server stays alive.
        using var h = await VaultHarness.CreateAsync();
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/DeadRecordProbe", "dead-record-value");
        using var opener = StartQuietAgentServer(h);
        using var window = await PtyTerminal.StartAsync(h, "reader",
            extraArgs: ["--server", opener.Id.ToString(CultureInfo.InvariantCulture)]);
        await window.OpenReaderSessionAsync();

        //Given: a second agent server asks for one read and then dies. The record followed that request, so it
        // now names a pid that no longer exists while the window is still alive - that stale pid is the defect
        // this half of the card is about, and it is reachable precisely because the guard kept the window up.
        using var asker = StartQuietAgentServer(h);
        var probeId = ProtocolProbe.AskRaw(h.Paths, "search", "DeadRecordProbe", asker.Id);
        (await ProtocolProbe.AnswerAsync(h.Paths, probeId))!.Ok.Should().BeTrue();
        TestProtocol.TryLiveSession(h.Paths, out var record).Should().BeTrue("the session is live");
        record.ServerPid.Should().Be(asker.Id, "the record followed the server that asked");
        var windowPid = record.Pid;
        asker.Kill(entireProcessTree: true);
        asker.WaitForExit(10_000).Should().BeTrue("the test's own server process ended");

        //When a THIRD agent session asks to open a reader.
        await using var third = await ClipboardHarness.ConnectAsync(h);
        var reply = ClipboardHarness.Text(await third.CallToolAsync("vault_reader_open",
            new Dictionary<string, object?>(StringComparer.Ordinal)));

        //Then: it is pointed at the window that already exists, and the record still names that same window -
        // taking over a record never starts a second window.
        reply.Should().Contain("already open");
        TestProtocol.TryLiveSession(h.Paths, out record).Should().BeTrue("the session is still live");
        record.Pid.Should().Be(windowPid, "one reader per config: naming itself in the record opens nothing");

        //Then: the record names a live session now, and says so to the agent that asked.
        TestProtocol.ProcessLives(record.ServerPid).Should().BeTrue("the pid in the record is a live session");
        record.ServerPid.Should().NotBe(opener.Id, "this server is the one talking to the window now");
        reply.Should().Contain("names this one now", "the answer says what it changed rather than quietly lying");

        //Then: and the window really does serve the session it now names - the record and the conversation agree.
        ClipboardHarness.Text(await third.CallToolAsync("vault_search",
            new Dictionary<string, object?>(StringComparer.Ordinal) { ["term"] = "DeadRecordProbe" }))
            .Should().Contain("Inbox/DeadRecordProbe");
    }

    /// <summary>A real agent-server process that stays alive until the test ends it: the built exe in mcp mode
    /// with its stdin left open, so it waits exactly as a session that opened a reader window and then went
    /// quiet does. #88's guard is about processes, so a made-up number will not do - the test has to be able
    /// to start a pid and then kill it, and the window has to follow the process rather than the number.</summary>
    private static Process StartQuietAgentServer(VaultHarness h)
    {
        var start = new ProcessStartInfo(VaultHarness.ServerExePath, "mcp")
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        start.Environment["KEEPASSXC_MCP_CONFIG"] = h.Paths.ConfigFile;
        var server = Process.Start(start) ?? throw new InvalidOperationException("the agent-server process did not start");
        server.BeginOutputReadLine(); // nobody reads what it says; the pipes only must not fill up
        server.BeginErrorReadLine();
        Task.Delay(TimeSpan.FromSeconds(1), TestContext.Current.CancellationToken)
            .GetAwaiter().GetResult(); // a config refusal would show up here, not as a confusing kill
        server.HasExited.Should().BeFalse("the test needs a pid that is really alive");
        return server;
    }

    /// <summary>The reader's identity banner — the same contract the approver's is tested on
    /// (ApproverWindowTests), never tested here until now. This window is the one that asks for the
    /// MAIN vault master password, so it must say which binary is asking: path, version, sha256 — and
    /// it must say it before anything is read. Config deliberately points at vaults that do not exist:
    /// the banner prints first whatever happens next, and the refusal afterwards is plain.</summary>
    [RequiresPtyFact]
    public async Task Reader_BannerIdentifiesItsOwnExecutable_BeforeAnythingIsRead()
    {
        var dir = Path.Combine(Path.GetTempPath(), "kpxc-mcp-rbanner-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var configFile = Path.Combine(dir, "config.json");
        File.WriteAllText(configFile, """
            { "mainVaultPath": "unused.kdbx", "stagingVaultPath": "unused-staging.kdbx",
              "stagingPassword": "unused", "keepassxcCliPath": "keepassxc-cli" }
            """);
        var paths = new TestFiles(dir);
        try
        {
            using var window = await PtyTerminal.StartAsync(configFile, "reader");

            //Then: no Enter, no password, no vault touched — and still the human knows exactly what they
            // are being asked to authenticate, and that this window only reads.
            await window.WaitUntilAsync(t => t.Contains("its sha256", StringComparison.Ordinal), "the identity banner with its sha256", 60);
            window.Text.Should().Contain(VaultHarness.ServerExePath)
                .And.Contain($"(v{TestServer.ServedVersion})")
                .And.MatchRegex(@"its sha256\s*: [0-9a-f]{64}")
                .And.Contain("reads only; a vault write can never happen here");
            window.Text.Should().NotContain(PtyTerminal.PasswordPrompt, "the identity comes before any password is asked for");

            //When the human does press Enter
            await window.WaitUntilShownAsync(PtyTerminal.EnterGate, "the reader's Enter gate", 60);
            await window.PressAsync("\r");

            //Then: the missing vault is said plainly, with a non-zero
            // exit — and no session file is left for the agent to mistake for a live reader.
            window.WaitForExit(30_000).Should().BeTrue();
            window.ExitCode.Should().Be(1);
            window.Text.Should().Contain("Main vault not found at");
            File.Exists(paths.ReaderSessionFile).Should().BeFalse();
            _ = await window.LogAtExitAsync();
        }
        finally { Directory.Delete(dir, recursive: true); }
    }

    /// <summary>The password prompt in the shape a person actually hits it: wrong, then an accidental
    /// empty Enter, then wrong again twice, then the right one. An empty password is not tried against
    /// the vault (it would be a wasted unlock) and it costs nothing — there is no budget to spend
    /// (#66), so nothing treats the fourth or fifth try as already spent, and the window never numbers
    /// them. And because the entry is masked, no password — wrong or right — is ever on the screen.</summary>
    [RequiresPtyFact]
    public async Task Reader_PasswordWrongThenEmptyThenRight_OpensWhenAPasswordMatches_EchoesNoPassword()
    {
        using var h = await VaultHarness.CreateAsync();
        const string wrong = "totally-wrong-reader-password";
        using var window = await PtyTerminal.StartAsync(h, "reader");

        await window.WaitUntilShownAsync(PtyTerminal.EnterGate, "the reader's Enter gate", 60);
        await window.PressAsync("\r");

        // a wrong one: told, not guessed at, and the prompt comes back
        await window.WaitUntilShownAsync(PtyTerminal.PasswordPrompt, "the master-password prompt", 30);
        await window.PressAsync(wrong + "\r");
        await window.WaitUntilShownAsync("Attempt failed", "the honest answer to a wrong password", 30);

        // an Enter with nothing typed — not tried, and not the end of the flow
        var attemptsTriedBefore = FailedAttempts.Count(window.Text);
        await window.PressAsync("\r");
        await window.WaitUntilShownAsync("Empty password", "the honest answer to an empty password", 30);
        FailedAttempts.Count(window.Text).Should()
            .Be(attemptsTriedBefore, "an empty password was never tried against the vault, so it earns no failure line");

        // two more wrong ones, past the 3 the old cap allowed — the window is still asking, and it
        // never started counting
        for (var extra = 1; extra <= 2; extra++)
        {
            await window.PressAsync($"{wrong}-{extra}\r");
            await window.WaitUntilAsync(
                t => FailedAttempts.Count(t) >= attemptsTriedBefore + extra,
                $"the honest answer to wrong try {extra}", 30);
        }
        window.Text.Should().NotMatchRegex(@"attempt \d+/\d+");
        window.HasExited.Should().BeFalse("no answer has been accepted yet, so the window is still at its prompt");

        // the right one: the window opens the session
        await window.PressAsync(VaultHarness.MainPassword + "\r");
        await window.WaitUntilShownAsync(PtyTerminal.SessionOpen, "the open read session", 60);
        TestProtocol.TryLiveSession(h.Paths, out _).Should().BeTrue();

        //Then: what the window showed is what a human can screenshot — the refusals and their reasons,
        // never a password. The typed text was masked, so neither the wrong one nor the right one is there.
        window.Text.Should().NotContain(wrong).And.NotContain(VaultHarness.MainPassword);

        //Then: the session works, and reads still carry no value
        const string secret = "fifth-attempt-secret-7";
        await h.Cli.EnsureGroupAsync(h.MainPath, VaultHarness.MainPassword, keyfilePath: null, "Inbox");
        (await h.Cli.AddWithValueAsync(h.MainPath, VaultHarness.MainPassword, keyfilePath: null,
            "Inbox/FifthTry", secret, "notes", "svc-user", url: null)).Success.Should().BeTrue();
        var get = await TestProtocol.AskAsync(h.Paths, "get", "Inbox/FifthTry", TimeSpan.FromSeconds(60), TestContext.Current.CancellationToken);
        get.Ok.Should().BeTrue(get.Error);
        get.Output.Should().Contain("FifthTry").And.NotContain(secret);

        var close = await TestProtocol.AskAsync(h.Paths, "close", "", TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
        close.Ok.Should().BeTrue(close.Error);
        window.WaitForExit(30_000).Should().BeTrue();
        _ = await window.LogAtExitAsync();
    }

    /// <summary>Closing the window (the exit every prompt points a human at) ends the session —
    /// including the rude version: a window killed at the OS level, which leaves a session FILE behind
    /// because nothing was there to delete it. A file whose process is gone is not a session, and every
    /// later answer must say so instead of waiting for a reader that will never reply.</summary>
    [RequiresPtyFact]
    public async Task ReaderWindowKilled_OffTheRecord_NoSessionIsTrusted_AndEveryLaterAnswerSaysSo()
    {
        using var h = await VaultHarness.CreateAsync();
        const string secret = "killed-window-secret-3";
        await h.Cli.EnsureGroupAsync(h.MainPath, VaultHarness.MainPassword, keyfilePath: null, "Inbox");
        (await h.Cli.AddWithValueAsync(h.MainPath, VaultHarness.MainPassword, keyfilePath: null,
            "Inbox/Gone", secret, "notes", "svc-user", url: null)).Success.Should().BeTrue();

        using var window = await PtyTerminal.StartReaderAsync(h);
        await window.OpenReaderSessionAsync();
        var pid = window.Pid;

        //When the window goes away the way a closed terminal tab does — no chance to clean up
        System.Diagnostics.Process.GetProcessById(pid).Kill(entireProcessTree: true);
        window.WaitForExit(15_000).Should().BeTrue("the killed window is gone");

        //Then: the session file may well still be on disk — and it must not be believed
        TestProtocol.TryLiveSession(h.Paths, out _).Should().BeFalse(
            "a session file whose pid no longer exists is a record, not a session");

        //Then: the next read answers in seconds with the honest reason, rather than hanging until the
        // caller's deadline — the stale session file is not believed. (What the AGENT is told for this is the
        // tool's own sentence, and that is pinned at the tool surface in ClipboardCopyTests, not through the
        // test's own window client.)
        var askedAt = Environment.TickCount64;
        var after = await TestProtocol.AskAsync(h.Paths, "get", "Inbox/Gone", TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        after.Ok.Should().BeFalse();
        (Environment.TickCount64 - askedAt).Should().BeLessThan(5_000,
            "a dead window is known at once; waiting the full deadline would look like a slow reader");

        //Then: `status` says the same thing to the human, in the same words
        var (exit, stdout, _) = await h.RunVerbAsync("status");
        exit.Should().Be(0);
        stdout.Should().Contain("reader session  : none");

        //Then: a new window can open — the dead one's file never blocks it (one reader per config, and
        // only a LIVE one counts)
        using var second = await PtyTerminal.StartReaderAsync(h);
        await second.OpenReaderSessionAsync();
        TestProtocol.TryLiveSession(h.Paths, out var live).Should().BeTrue();
        live.Pid.Should().NotBe(pid);
        var close = await TestProtocol.AskAsync(h.Paths, "close", "", TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
        close.Ok.Should().BeTrue(close.Error);
        second.WaitForExit(30_000).Should().BeTrue();
        _ = await window.LogAtExitAsync();
        _ = await second.LogAtExitAsync();
    }

    /// <summary>The idle close — and the setting that makes it reachable (readerIdleMinutes). This path
    /// had no coverage at all before: the timeout was a parameter nothing ever passed, so the only value
    /// that ever ran was 10, and no test could wait for it. Deliberately ONE case: it is the slowest
    /// test in the suite because it waits the real minutes out, and there is no test-only knob to
    /// shorten it (a knob only tests can see would leave the real path untested and be a second source
    /// of truth next to the config).</summary>
    [RequiresPtyFact]
    public async Task IdleTimeout_SetInConfig_ClosesTheWindow_AndEveryLaterReadSaysSo()
    {
        //Given a main vault with one entry, and a reader window whose idle timeout is 1 minute,
        // set the way a user sets it — in config
        const int configuredIdleMinutes = 1;
        using var h = await VaultHarness.CreateAsync();
        const string secret = "idle-window-secret-11";
        await h.Cli.EnsureGroupAsync(h.MainPath, VaultHarness.MainPassword, keyfilePath: null, "Inbox");
        (await h.Cli.AddWithValueAsync(h.MainPath, VaultHarness.MainPassword, keyfilePath: null,
            "Inbox/IdleEntry", secret, "idle notes", "svc-user", url: null)).Success.Should().BeTrue();
        h.WriteConfigFile(h.Config with { ReaderIdleMinutes = configuredIdleMinutes });

        using var window = await PtyTerminal.StartReaderAsync(h);
        await window.OpenReaderSessionAsync();

        //Then: the number the window advertises is the one the config said, not the built-in default…
        window.Text.Should().Contain($"idle timeout {configuredIdleMinutes} min");
        // …and the same number is what `status` will read out of the session file
        TestProtocol.TryLiveSession(h.Paths, out var session).Should().BeTrue();
        session.IdleMinutes.Should().Be(configuredIdleMinutes);

        //Then: while it stands, reads work (and stay value-free)
        var get = await TestProtocol.AskAsync(h.Paths, "get", "Inbox/IdleEntry", TimeSpan.FromSeconds(60), TestContext.Current.CancellationToken);
        get.Ok.Should().BeTrue(get.Error);
        get.Output.Should().Contain("IdleEntry").And.NotContain(secret);

        //When nobody asks it anything
        await window.WaitUntilShownAsync("closing the reader session", "the idle close", 150);

        //Then: it closes itself, says why, and leaves no session behind
        window.WaitForExit(30_000).Should().BeTrue("the idle close ends the window process");
        window.ExitCode.Should().Be(0);
        TestProtocol.TryLiveSession(h.Paths, out _).Should().BeFalse("the session went with the window");

        //Then: the next read answers honestly instead of hanging — the downstream half of the same path,
        // which until this setting existed no test had ever produced
        var after = await TestProtocol.AskAsync(h.Paths, "get", "Inbox/IdleEntry", TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        after.Ok.Should().BeFalse("a closed reader is not asked again");
        // The sentence the agent gets for a closed window is the tool's, and it is pinned at the tool surface
        // (ClipboardCopyTests), not asserted through the test's own window client.

        //Then: `status` tells the human the same thing (the label column is padded - this is the
        // exact line, as StatusModeTests pins the others), and it names the configured number rather
        // than the built-in default, so the two places that advertise the timeout cannot disagree
        var (exit, stdout, _) = await h.RunVerbAsync("status");
        exit.Should().Be(0);
        stdout.Should().Contain("reader session  : none")
            .And.Contain($"it waits {configuredIdleMinutes} min between reads")
            .And.NotContain("it waits 10 min between reads", "10 is the built-in default; the config said otherwise");
    }

    [RequiresCliFact]
    public async Task IdleTimeout_OutOfRange_IsAConfigRefusal_NotASilentDefault()
    {
        // A wrong value is REFUSED, never corrected. A silent clamp would put a number in the window
        // banner and in `status` that the user never wrote — the exact disagreement this setting exists
        // to remove. The range (1..240 min) is the lifetime of a process holding the main-vault password.
        using var h = await VaultHarness.CreateAsync();
        foreach (var bad in new[] { 0, -5, 241 })
        {
            h.WriteConfigFile(h.Config with { ReaderIdleMinutes = bad });
            var (exit, _, stderr) = await h.RunVerbAsync("status");
            exit.Should().Be(2, $"readerIdleMinutes {bad} must not be accepted");
            stderr.Should().Contain("readerIdleMinutes").And.Contain($"got {bad}");
        }

        //Then: the ends of the range are accepted — 1 is what the idle test above runs with
        h.WriteConfigFile(h.Config with { ReaderIdleMinutes = 1 });
        (await h.RunVerbAsync("status")).Exit.Should().Be(0);
    }
}
