
namespace KeePassXC.MCP.Tests;

/// <summary>The keystroke half of INV-G, asserted at the prompt itself (SPEC.md INV-G; the human half
/// of it is MANUAL_TEST.md's desktop-paste step). This is not a second, parallel way to drive the flow: the app has
/// one way to answer a prompt — <c>ReadKey</c> + <c>KeyAvailable</c>, one key with no Enter, masked
/// password entry — and <c>Console.IsInputRedirected</c> follows the real stdin handle, so a pty is
/// the only way any test can reach it. What this file adds on top of CopyConsentTests is the claim
/// that the answer arrives as <em>keys</em>: a single <c>y</c> with nothing after it, a key that is
/// not an answer leaving the same question open, the mask drawn one star per key pressed.
///
/// The window is otherwise an ordinary reader session: the master password is typed as keystrokes,
/// the vault is the harness's, and the agent's half is the real file protocol.</summary>
public partial class ConsentKeystrokeTests
{
    // The whitespace this class flattens before comparing a line: the claim is about the words the window
    // wrote, not about the terminal's own spacing or where it wrapped.
    [System.Text.RegularExpressions.GeneratedRegex(@"\s+")]
    private static partial System.Text.RegularExpressions.Regex Whitespace { get; }

    [RequiresPtyFact]
    public async Task InARealWindow_OneKeyAnswers_WithoutEnter()
    {
        using var h = await VaultHarness.CreateAsync();
        const string entry = "Inbox/TypedLogin";
        var secret = "typed-consent-" + Guid.NewGuid().ToString("n");
        await ClipboardHarness.AddMainEntryAsync(h, entry, secret);

        using var window = await PtyTerminal.StartReaderAsync(h);
        await window.OpenReaderSessionAsync();

        //Given the agent asks to copy, and a human is about to answer at the window
        var ask = ClipboardHarness.AskAsync(h, entry);
        await window.WaitUntilAsync(t => t.Contains(PromptMarker, StringComparison.Ordinal), "the copy-permission prompt and its key line", 30);
        var shownBefore = Count(window.Text, PromptMarker);

        //When Enter is pressed by accident at the prompt
        await window.PressAsync("\r");

        //Then: nothing was decided — the window names the key and says the question is still open, the
        // key line is shown again, and the agent's request has NOT been answered either way. A
        // refusal would be sticky, so "Enter means nothing here" is not cosmetics: it is the
        // difference between a human losing a copy they meant to allow and not.
        await window.WaitUntilAsync(t => t.Contains("is not an answer", StringComparison.Ordinal) && t.Contains("the question is still open", StringComparison.Ordinal),
            "the not-an-answer line naming Enter", 30);
        // the question is re-shown, so a human who stepped away still sees the keys
        Count(window.Text, PromptMarker).Should().BeGreaterThan(shownBefore);
        // an accidental Enter answers nothing: the ask is still open and no result was written — not for
        // this request, not for anybody else's (#87: every answer names the request it answers)
        ask.IsCompleted.Should().BeFalse();
        ProtocolProbe.UndeliveredResults(h.Paths).Should().BeEmpty("no key was pressed, so nothing was answered");

        //When the human answers with ONE key — no Enter, nothing else typed
        await window.PressAsync("y");

        //Then: that single key is the answer, and it is exactly one copy.
        var answer = await ask;
        answer.Ok.Should().BeTrue(answer.Error);
        answer.Output.Should().Be("once");
        window.Text.Should().Contain("clipboard ask").And.Contain(entry);

        await ClipboardHarness.CloseAsync(h);
        window.WaitForExit(20_000).Should().BeTrue("a window with a real terminal closes like any other");
        window.ExitCode.Should().Be(0);
    }

    [RequiresPtyFact]
    public async Task InARealWindow_KeysThatAreNotAnAnswer_DecideNothing_AndNIsTheOnlyNo()
    {
        using var h = await VaultHarness.CreateAsync();
        const string entry = "Inbox/RefusedLogin";
        await ClipboardHarness.AddMainEntryAsync(h, entry, "typed-refusal-" + Guid.NewGuid().ToString("n"));

        using var window = await PtyTerminal.StartReaderAsync(h);
        await window.OpenReaderSessionAsync();

        var ask = ClipboardHarness.AskAsync(h, entry);
        await window.WaitUntilAsync(t => t.Contains(PromptMarker, StringComparison.Ordinal), "the copy-permission prompt and its key line", 30);

        //When the human presses Esc, then a stray letter
        await window.PressAsync("\x1b");
        await window.WaitUntilAsync(t => t.Contains("Escape is not an answer", StringComparison.Ordinal), "the not-an-answer line naming Escape", 30);
        await window.PressAsync("x");
        await window.WaitUntilAsync(t => t.Contains("'x' is not an answer", StringComparison.Ordinal), "the not-an-answer line naming the stray letter", 30);

        //Then: none of them decided anything — the ask is still open after three keys
        ask.IsCompleted.Should().BeFalse("Esc and a stray letter are not answers, so the question stays open");

        //When the human really does say no
        await window.PressAsync("n");
        var answer = await ask;
        answer.Ok.Should().BeTrue(answer.Error);
        answer.Output.Should().Be("denied");

        //Then: and the refusal is the answer the agent gets — no copy without a yes.
        var copy = await ClipboardHarness.CopyAsync(h, entry);
        copy.Ok.Should().BeFalse();
        copy.Error.Should().Contain("no");

        await ClipboardHarness.CloseAsync(h);
        window.WaitForExit(20_000).Should().BeTrue();
        window.ExitCode.Should().Be(0);
    }

    [RequiresPtyFact]
    public async Task InARealWindow_TheMasterPasswordIsTypedKeyByKey_AndTheWindowShowsOnlyStars()
    {
        // The masked ReadPassword loop: the human's typing works (the session opens with the typed
        // password), and the window carries stars and never the password itself. That is the terminal
        // half of the rule that the master password is never anywhere the MCP server can reach — the
        // other half, that it never reaches the protocol files either, is what
        // ReaderProtocolFilesTests scans the config directory for.
        using var h = await VaultHarness.CreateAsync();
        using var window = await PtyTerminal.StartReaderAsync(h);
        await window.OpenReaderSessionAsync();

        //Then: every typed character came through (the session opened with it), while what the
        // window actually drew was one star per character.
        window.Text.Should().Contain(new string('*', VaultHarness.MainPassword.Length)); // one star per key pressed
        window.Text.Should().NotContain(VaultHarness.MainPassword); // the typed password is never echoed

        await ClipboardHarness.CloseAsync(h);
        window.WaitForExit(20_000).Should().BeTrue();
        window.ExitCode.Should().Be(0);
        // including after the close summary: the whole session, start to end, never printed it.
        window.Text.Should().NotContain(VaultHarness.MainPassword);
    }

    [RequiresPtyFact]
    public async Task InARealWindow_AnAgentReasonThatNamesTheMasterPassword_IsNeverPrintedOrKept()
    {
        // The other half of #91's safety claim. The reason an agent states is free text from a model, and
        // a model repeats what a human typed at it — including the master password. The window's rule does
        // not care where the words came from: what it draws and what it keeps holds no value, and the
        // reason still reaches the human, masked.
        using var h = await VaultHarness.CreateAsync();
        const string entry = "Inbox/SaidPw";
        await ClipboardHarness.AddMainEntryAsync(h, entry, "said-pw-" + Guid.NewGuid().ToString("n"));

        using var window = await PtyTerminal.StartReaderAsync(h);
        await window.OpenReaderSessionAsync();

        //When the agent asks with a reason that repeats the master password, and the human says no
        var ask = ClipboardHarness.AskAsync(h, entry, purpose: $"log in with {VaultHarness.MainPassword}");
        await window.WaitUntilAsync(t => t.Contains(PromptMarker, StringComparison.Ordinal), "the copy-permission prompt and its key line", 30);
        await window.PressAsync("n");
        var answer = await ask;
        answer.Ok.Should().BeTrue(answer.Error);

        //Then: the reason really was put in front of the human, with the value replaced by the mask —
        // not dropped, so the ask is still answerable.
        window.Text.Should().Contain("agent says : log in with " + TestProtocol.MaskedValueText);

        //Then: the value itself is nowhere in what the window drew, and once the exchange is over, in
        // nothing on disk either: the request file carried the agent's raw words only while it was queued.
        window.Text.Should().NotContain(VaultHarness.MainPassword);
        ReaderProtocolFilesTests.AssertNoSecretBytes(h.Paths, VaultHarness.MainPassword);

        await ClipboardHarness.CloseAsync(h);
        window.WaitForExit(20_000).Should().BeTrue();
        window.Text.Should().NotContain(VaultHarness.MainPassword); // including the close summary
    }

    [RequiresPtyFact]
    public async Task InARealWindow_AReasonThatWouldTakeTwoLines_IsCutAndSaidSo()
    {
        // The reader's own half of the length rule: the tool edge refuses a two-line or over-long reason
        // (#91), but the window cannot assume every client came through that edge, and its record is one
        // event per line. So a reason that arrived too long is folded and cut, and the cut is shown rather
        // than hidden — a silent truncation would read as a complete sentence.
        using var h = await VaultHarness.CreateAsync();
        const string entry = "Inbox/LongWhy";
        await ClipboardHarness.AddMainEntryAsync(h, entry, "long-why-" + Guid.NewGuid().ToString("n"));

        using var window = await PtyTerminal.StartReaderAsync(h);
        await window.OpenReaderSessionAsync();

        //When the agent states a reason that is both over the limit and carries a line break
        var ask = ClipboardHarness.AskAsync(h, entry,
            purpose: new string('w', TestProtocol.PurposeCharacterLimit + 20) + "\nsecond half");
        await window.WaitUntilAsync(t => t.Contains(PromptMarker, StringComparison.Ordinal), "the copy-permission prompt and its key line", 30);
        await window.PressAsync("n");
        var answer = await ask;
        answer.Ok.Should().BeTrue(answer.Error);

        //Then: the text is still on the window's line, cut at the limit with the cut marked, and the part
        // that fell off the end never became a second line. The comparison drops every space and line
        // break, including the prompt's own "agent says :" spacing: the claim is about the one line the
        // window wrote, not about the terminal's width.
        var flat = Whitespace.Replace(window.Text, "");
        flat.Should().Contain("agentsays:" + new string('w', TestProtocol.PurposeCharacterLimit - 3) + "...");
        flat.Should().NotContain("secondhalf");

        await ClipboardHarness.CloseAsync(h);
        window.WaitForExit(20_000).Should().BeTrue();
    }

    [RequiresPtyFact]
    public async Task InARealWindow_AForTheSession_AnswersOnceAndNeverInterruptsAgain()
    {
        using var h = await VaultHarness.CreateAsync();
        const string entry = "Inbox/SessionLogin";
        await ClipboardHarness.AddMainEntryAsync(h, entry, "typed-session-" + Guid.NewGuid().ToString("n"));

        using var window = await PtyTerminal.StartReaderAsync(h);
        await window.OpenReaderSessionAsync();

        //When the human presses a — one key, no Enter
        var ask = ClipboardHarness.AskAsync(h, entry);
        await window.WaitUntilAsync(t => t.Contains(PromptMarker, StringComparison.Ordinal), "the copy-permission prompt and its key line", 30);
        await window.PressAsync("a");

        var answer = await ask;
        answer.Ok.Should().BeTrue(answer.Error);
        answer.Output.Should().Be("session");
        window.Text.Should().Contain("clipboard allow").And.Contain("allowed: this entry, for the whole session");

        //Then: asking again does not ask the human again. Checking is not asking, and a standing yes that
        // produced a second prompt would be the exact interruption this design avoids.
        var check = await ClipboardHarness.AskAsync(h, entry);
        check.Ok.Should().BeTrue(check.Error);
        check.Output.Should().Be("session");
        // the same single ask, nothing more — no new prompt was drawn for the same entry
        Count(window.Text, "clipboard ask").Should().Be(1);

        await ClipboardHarness.CloseAsync(h);
        window.WaitForExit(20_000).Should().BeTrue();
        window.ExitCode.Should().Be(0);
    }

    [RequiresPtyFact]
    public async Task AKilledWindow_AnswersNothing_AndLeavesNoSessionBehind()
    {
        // The window going away while a question is open — and not Ctrl+C for this: a Windows ConPTY
        // was measured not to hand that interrupt to its child at all (see
        // PromoteCliTests.GivingUpAtThePasswordPrompt_CtrlCAbortsAsNoOp), while closing a window is a
        // gesture every terminal has.
        using var h = await VaultHarness.CreateAsync();
        const string entry = "Inbox/InterruptedLogin";
        await ClipboardHarness.AddMainEntryAsync(h, entry, "typed-interrupted-" + Guid.NewGuid().ToString("n"));

        using var window = await PtyTerminal.StartReaderAsync(h);
        await window.OpenReaderSessionAsync();

        //Given a copy question the human has not answered
        var ask = ClipboardHarness.AskAsync(h, entry);
        await window.WaitUntilAsync(t => t.Contains(PromptMarker, StringComparison.Ordinal), "the copy-permission prompt and its key line", 30);

        //When the terminal closes out from under the reader
        window.Kill();
        window.WaitForExit(15_000).Should().BeTrue("a window whose terminal is gone ends with it");

        //Then: nobody invents an answer on the human's behalf. The request comes back saying the reader
        // did not answer, and it carries NO grant — not a yes, and not a sticky no that would refuse
        // every later copy of that entry for a decision nobody made.
        var answer = await ask;
        answer.Ok.Should().BeFalse();
        answer.Output.Should().BeEmpty("no grant name may be reported for a question nobody answered");
        answer.Error.Should().NotBeNullOrEmpty("a request nobody answered is reported as unanswered, not as an empty success");

        //Then: the dead window wrote no answer, and this client took its own request back out of the
        // queue (#87) — otherwise the next window would serve a question whose human is long gone and
        // count it in a summary nobody is waiting for.
        ProtocolProbe.UndeliveredResults(h.Paths).Should().BeEmpty("the window that was killed never answered");
        ProtocolProbe.QueuedRequests(h.Paths).Should().BeEmpty("the client takes back a request nobody can answer any more");

        //Then: the config is not wedged by the dead window. A stale session must not hold the
        // one-reader rule forever, or every later window would be refused by a window nobody can see.
        TestProtocol.TryLiveSession(h.Paths, out _).Should().BeFalse();
        using var next = await PtyTerminal.StartReaderAsync(h);
        await next.WaitUntilAsync(t => t.Contains("Press Enter in this window", StringComparison.Ordinal), "a NEW window's Enter gate", 60);
        await next.PressAsync("\r");
        // If the dead window still counted as a live session, this is where the new one would
        // report that another reader session is already open instead of asking for the password.
        await next.WaitUntilAsync(t => t.Contains("Master password", StringComparison.Ordinal), "a NEW window's password prompt", 60);
    }

    /// <summary>Part of the key line, in the words the contract fixes on every surface (prompt,
    /// repeat hint, tool description, docs) — so it doubles as the marker that a prompt is on
    /// screen. Kept short on purpose: a long marker could be soft-wrapped by the terminal.</summary>
    private const string PromptMarker = "changes nothing";

    private static int Count(string text, string needle) => text.Split(needle).Length - 1;
}
