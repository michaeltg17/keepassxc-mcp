using KeePassXC.MCP.Infra;

namespace KeePassXC.MCP.Tests;

/// <summary>F6 end-to-end (SPEC.md F6, SECURITY.md invariant 12): a real reader process, the
/// real keepassxc-cli `clip`, and the real OS clipboard. Two things must both be true, and this
/// file asserts them together — the password DOES reach the desktop (otherwise the flow is
/// useless), and NOTHING the agent can read ever carries it: not the tool receipt, not the
/// reader protocol files, not the reader window's own log. Plus the timer contract: the newest
/// copy owns the clear-timer, the clipboard really does go empty, no copy outlives the session
/// that started it, and a clear that happens while a question is open is reported at that moment
/// rather than after the answer (#85).
///
/// Permission to copy (INV-G) is granted here by typing `y` in the reader window (PtyTerminal);
/// the grant rules themselves are CopyConsentTests.</summary>
public class ClipboardCopyTests
{
    [RequiresClipboardFact]
    public async Task VaultCopy_PutsTheValueOnTheClipboard_AndNothingTheAgentReadsCarriesIt()
    {
        //Given a main vault entry whose password only ever travels to the clipboard
        using var h = await VaultHarness.CreateAsync();
        var secret = "clipboard-flow-" + Guid.NewGuid().ToString("n");
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/LoginEntry", secret);

        using var reader = ClipboardHarness.StartReader(h, ["a"]); // the human allows this entry, for the session
        await ClipboardHarness.WaitSessionOpenAsync(h);

        //When the agent asks for permission through the tool it really calls
        await using var client = await ClipboardHarness.ConnectAsync(h);
        var allow = ClipboardHarness.Text(await client.CallToolAsync("vault_copy_allow",
            new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["entryPath"] = "Inbox/LoginEntry",
                ["purpose"] = "router admin login page",
            }));

        //Then: the entry is allowed for the session, and the receipt never carries the value
        allow.Should().Contain("Allowed for this session").And.NotContain(secret);

        //When the agent calls vault_copy through real MCP
        var reply = ClipboardHarness.Text(await client.CallToolAsync("vault_copy", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["entryPath"] = "Inbox/LoginEntry",
            ["purpose"] = "the login page is open",
        }));

        //Then: the receipt explains the flow and its deadline - and never contains the value.
        // The deadline is the window's own clipboard TTL: 10 seconds is the number its receipt prints, the
        // same default keepassxc-cli uses, and the block below waits that out to prove the timer ends it.
        const int clipboardClearsAfterSeconds = 10;
        reply.Should().Contain("on the user's clipboard")
            .And.Contain(clipboardClearsAfterSeconds.ToString())
            .And.NotContain(secret);

        //Then: the value really landed on the desktop — and the reader protocol files, which
        // carry the whole exchange, still hold none of its bytes.
        await ClipboardHarness.AssertClipboardShowsAsync(reader, t => string.Equals(t, secret, StringComparison.Ordinal),
            "the copied password (probe says: " + ClipboardProbe.Why + ")", 5);
        ReaderProtocolFilesTests.AssertNoSecretBytes(h.Paths, secret);

        //Then: the timer really ends it — the hygiene guarantee, asserted, not documented.
        await Task.Delay(TimeSpan.FromSeconds(clipboardClearsAfterSeconds + 3), TestContext.Current.CancellationToken);
        ClipboardProbe.ReadTextOrNull().Should().NotBe(secret);

        //Then: close it and read the window's own log. It shows what happened to the desktop
        // (so a human can tell whether a paste landed in time) and never prints the value.
        await client.CallToolAsync("vault_reader_close", new Dictionary<string, object?>(StringComparer.Ordinal));
        await reader.WaitForExitAsync(TestContext.Current.CancellationToken);
        (await reader.Window).Should().Contain("clipboard allow").And.Contain("Inbox/LoginEntry")
            .And.Contain("clipboard copy").And.Contain("clipboard clear").And.NotContain(secret);

        //Then: #91 — the human's record says WHY. The reason the agent stated is shown at the ask,
        // attributed as the agent's statement, and the copy line carries the reason that was on record,
        // so a copy in the log is never an unexplained event.
        (await reader.Window).Should().Contain("agent says : router admin login page")
            .And.Contain("for: the login page is open");
    }

    [RequiresClipboardFact]
    public async Task CopyTwice_TheNewestCopyOwnsTheClearTimer()
    {
        //Given two entries, both allowed for the session, and a copy of the first counting down
        using var h = await VaultHarness.CreateAsync();
        var firstValue = "clipboard-first-" + Guid.NewGuid().ToString("n");
        var secondValue = "clipboard-second-" + Guid.NewGuid().ToString("n");
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/CopyA", firstValue);
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/CopyB", secondValue);

        using var reader = ClipboardHarness.StartReader(h, ["a", "a"]); // both entries allowed for the session
        await ClipboardHarness.WaitSessionOpenAsync(h);
        Assert.True(string.Equals((await ClipboardHarness.AskAsync(h, "Inbox/CopyA")).Output, "session", StringComparison.Ordinal));
        Assert.True(string.Equals((await ClipboardHarness.AskAsync(h, "Inbox/CopyB")).Output, "session", StringComparison.Ordinal));

        //When a second copy is requested while the first is still live
        var first = await ClipboardHarness.CopyAsync(h, "Inbox/CopyA", ttlSeconds: 3);

        //Then: the reader stops the first child — otherwise the older timer would clear the
        // NEWER value early, which is exactly the failure a user would experience as "the
        // box went empty for no reason".
        Assert.True(first.Ok, first.Error);
        first.Output.Should().Be("3"); // the applied TTL is reported truthfully, not assumed
        await ClipboardHarness.AssertClipboardShowsAsync(reader, t => string.Equals(t, firstValue, StringComparison.Ordinal), "the first copy", 5);

        var second = await ClipboardHarness.CopyAsync(h, "Inbox/CopyB", ttlSeconds: 10);
        Assert.True(second.Ok, second.Error);
        await ClipboardHarness.AssertClipboardShowsAsync(reader, t => string.Equals(t, secondValue, StringComparison.Ordinal), "the second copy", 5);

        //Then: well past the first copy's 3 s deadline, the second value is still there…
        await Task.Delay(TimeSpan.FromSeconds(4.5), TestContext.Current.CancellationToken);
        ClipboardProbe.ReadTextOrNull().Should().Be(secondValue);

        // …and the second copy's own timer does still end it.
        await ClipboardHarness.AssertClipboardShowsAsync(reader, t => !string.Equals(t, secondValue, StringComparison.Ordinal),
            "the clipboard to go empty on its own", 15);

        await ClipboardHarness.CloseAndKillAsync(h, reader);
    }

    [RequiresClipboardFact]
    public async Task Close_WhileACopyIsStillCounting_EndsThatCopy_LeavingNothingRunningAfterwards()
    {
        //Given a copy with a 30 s deadline — far longer than anything in this test takes, so a
        // clipboard that goes empty here was cleared by the close, not by a timer that expired.
        using var h = await VaultHarness.CreateAsync();
        var secret = "clipboard-close-" + Guid.NewGuid().ToString("n");
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/CloseWhileLive", secret);

        using var reader = ClipboardHarness.StartReader(h, ["a"]);
        var started = reader.StartedUtc;
        await ClipboardHarness.WaitSessionOpenAsync(h);
        Assert.True(string.Equals((await ClipboardHarness.AskAsync(h, "Inbox/CloseWhileLive")).Output, "session", StringComparison.Ordinal));

        var copy = await ClipboardHarness.CopyAsync(h, "Inbox/CloseWhileLive", ttlSeconds: 30);
        Assert.True(copy.Ok, copy.Error);
        copy.Output.Should().Be("30");
        await ClipboardHarness.AssertClipboardShowsAsync(reader, t => string.Equals(t, secret, StringComparison.Ordinal),
            "the copy that is still counting down", 5);

        //When the human closes the session while that copy is still counting down. Then the session AND
        // everything it started must be finished: not waiting out the 30 s deadline it just
        // cancelled, and not leaving a copy child behind to do it later. Both halves are asserted on
        // their own terms now. A terminal window does not proxy its children the way redirected
        // output pipes used to (a copy child inherits the terminal handle, but the window's exit is
        // its own process ending), so the children are waited for explicitly below rather than
        // inferred from the reader's exit — which is the honest way to state the claim anyway. That
        // old implicit wait is also why Windows never showed the defect this came from: an abandoned
        // copy child was invisible until after the next test had begun — and on Linux keepassxc-cli
        // hands the value to a separate clipping helper and exits, so nothing was held open and the
        // abandoned timer cleared the desktop inside the NEXT test's assertion window.
        await ClipboardHarness.CloseAsync(h);
        using (var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15)))
        {
            try { await reader.WaitForExitAsync(cts.Token); }
            catch (OperationCanceledException)
            {
                Assert.Fail("15 s after the close the session was still not finished — a copy child it " +
                        "started is still running, and it is what will change the desktop later");
            }
        }

        //Then: the value is gone. The deadline is honoured by the session that made the copy, and the
        // desktop is left empty rather than holding a password nobody owns any more.
        (await ClipboardHarness.WaitClipboardAsync(t => !string.Equals(t, secret, StringComparison.Ordinal), 10))
            .Should().BeTrue("a copy must not outlive the session that started it");

        // …and nothing this test started is still alive to change the desktop later. This is the part
        // a user would otherwise experience as "my clipboard changed by itself, a few seconds after I
        // closed the reader" — and what made one clipboard test wipe another's result.
        ClipboardHarness.CopyChildrenAlive(h, started).Should().BeEmpty(
            "the reader left a copy timer running after it exited");

        // …and the window said what it did, while it was still there to say it.
        (await reader.Window).Should().Contain("clipboard copy")
            .And.Contain("this session is ending").And.NotContain(secret);
    }

    [RequiresClipboardFact]
    public async Task CopyDeadlinePassingWhileAQuestionIsOpen_TheWindowReportsTheClearAtThatMoment()
    {
        //Given an entry the human allowed for ONE copy. A spent one-time permission is one of the two
        // answers a re-ask may legitimately revisit, and that is how a question ends up open while a copy
        // is still counting down — the exact shape of the real session this was reported from (#85):
        // a copy at 14:10:56, a re-ask at 14:10:58, and the window's own "clear" line only at 14:11:14.
        using var h = await VaultHarness.CreateAsync();
        var secret = "clear-during-prompt-" + Guid.NewGuid().ToString("n");
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/ClearDuringPrompt", secret);

        using var reader = ClipboardHarness.StartReader(h, ["y"]);
        await ClipboardHarness.WaitSessionOpenAsync(h);
        var first = await ClipboardHarness.AskAsync(h, "Inbox/ClearDuringPrompt");
        Assert.True(first.Ok, first.Error);
        first.Output.Should().Be("once");

        //When a copy starts with the product's own deadline, and a re-ask then opens while that timer is
        //still running and nobody is at the window.
        var copy = await ClipboardHarness.CopyAsync(h, "Inbox/ClearDuringPrompt", 10);
        Assert.True(copy.Ok, copy.Error);
        await ClipboardHarness.AssertClipboardShowsAsync(reader, t => string.Equals(t, secret, StringComparison.Ordinal),
            "the copy that is counting down", 5);
        var reask = Task.Run(() => ClipboardHarness.AskAsync(h, "Inbox/ClearDuringPrompt", reask: true));
        await reader.Terminal.WaitUntilShownAsync("re-ask", "the re-ask of the spent permission", 30);

        //Then: the question really is open and interactive at this moment — a key that is not an answer is
        // named, and the question stays. Without this, the assertion below could be measuring a window
        // that never asked anything.
        await reader.Terminal.PressAsync("\r");
        await reader.Terminal.WaitUntilShownAsync("is not an answer", "the named non-answer", 30);

        //Then: the clear is reported WHILE the question is open. The bound is the copy's own deadline plus
        // a grace period, which is what gives this test its teeth: with the defect present the poll loop
        // stays stopped until the question ends on its own 120 s timeout, so nothing here can print the
        // line in time. (A wait shorter than the TTL measures nothing — that is how the first draft of
        // this test passed with the bug in place.)
        var wait = 10 + 10;
        await reader.Terminal.WaitUntilAsync(t => t.Contains("clipboard clear", StringComparison.Ordinal),
            "the copy's clear line, while the question is still open", wait);

        //Then: and it arrived with no answer given. One allow line exists at this point — the key the
        // human typed at the FIRST ask; the second question is still unanswered.
        var midQuestion = reader.Tail();
        Count(midQuestion, "clipboard allow").Should().Be(1, "the question is still open — nothing else was answered");
        Count(midQuestion, "clipboard clear").Should().Be(1);

        //When the human finally answers the question that was open all along.
        await reader.Terminal.PressAsync("y");
        var answered = await reask;

        //Then: that answer is used normally — a prompt that outlived a copy is not a broken prompt.
        answered.Ok.Should().BeTrue(answered.Error);
        answered.Output.Should().Be("once");
        answered.Prompted.Should().BeTrue();
        answered.Answered.Should().BeTrue();

        //Then: and the session carries on.
        var still = await TestProtocol.AskAsync(h.Paths, "search", "ClearDuringPrompt",
            TimeSpan.FromSeconds(60), TestContext.Current.CancellationToken);
        Assert.True(still.Ok, still.Error);
        still.Output.Should().Contain("Inbox/ClearDuringPrompt");

        //Then: read as a whole, the window's record puts the clear before the answer it waited for. That
        // ordering IS the promise ("every copy and every clear is logged in this window" — MANUAL_TEST.md);
        // a clear logged after the answer misstates how long a password sat on the desktop.
        await ClipboardHarness.CloseAndKillAsync(h, reader);
        var log = await reader.Window;
        Count(log, "clipboard clear").Should().Be(1);
        log.IndexOf("clipboard clear").Should().BeGreaterThan(0);
        log.IndexOf("clipboard clear").Should().BeLessThan(log.LastIndexOf("clipboard allow"));
        log.Should().NotContain(secret);
    }

    /// <summary>How many times the window wrote <paramref name="marker"/>. Counting rather than
    /// <c>Contains</c> is what lets this test say "the clear arrived, and no answer did".</summary>
    private static int Count(string text, string marker)
    {
        var n = 0;
        for (var at = text.IndexOf(marker, StringComparison.Ordinal); at >= 0; at = text.IndexOf(marker, at + marker.Length, StringComparison.Ordinal))
            n++;
        return n;
    }

    [RequiresPtyFact]
    public async Task Copy_MissingEntry_FailsHonestly_AndTheSessionStaysUsable()
    {
        //Given an open reader session (this case needs no clipboard — the path is rejected
        // before any desktop is touched — so it runs everywhere the rest of the suite does)
        using var h = await VaultHarness.CreateAsync();
        var secret = "clipboard-keepalive-" + Guid.NewGuid().ToString("n");
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/CopyTarget", secret);

        using var reader = ClipboardHarness.StartReader(h, ["y"]);
        await ClipboardHarness.WaitSessionOpenAsync(h);
        Assert.True((await ClipboardHarness.AskAsync(h, "Inbox/CopyTarget")).Ok, "the allow should have been granted");

        //When the agent asks for a path that does not exist
        var missing = await ClipboardHarness.CopyAsync(h, "Inbox/NoSuchEntry");

        //Then: a clean error…
        missing.Ok.Should().BeFalse();
        string.IsNullOrEmpty(missing.Error).Should().BeFalse("an error with no reason is not a real failure");

        // …and the session is unharmed for the next request.
        var still = await TestProtocol.AskAsync(h.Paths, "search", "CopyTarget",
            TimeSpan.FromSeconds(60), TestContext.Current.CancellationToken);
        Assert.True(still.Ok, still.Error);
        still.Output.Should().Contain("Inbox/CopyTarget");

        await ClipboardHarness.CloseAndKillAsync(h, reader);
    }

    [RequiresCliFact]
    public async Task VaultCopy_WithoutAReaderSession_OrWithABadPath_ExplainsItself()
    {
        using var h = await VaultHarness.CreateAsync();
        await using var client = await ClipboardHarness.ConnectAsync(h);

        // no reader session: the answer names the prerequisite, and promises nothing was copied
        var noSession = ClipboardHarness.Text(await client.CallToolAsync("vault_copy", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["entryPath"] = "Inbox/Whatever",
        }));
        noSession.Should().Contain("No reader session is open");

        //Then: the same for the permission ask — an agent must never be told "granted" by silence
        var noSessionAsk = ClipboardHarness.Text(await client.CallToolAsync("vault_copy_allow", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["entryPath"] = "Inbox/Whatever",
            ["purpose"] = "checking the no-session path",
        }));
        noSessionAsk.Should().Contain("No reader session is open").And.Contain("Nothing was allowed");

        // a path that is not a single line never reaches the protocol
        var badPath = ClipboardHarness.Text(await client.CallToolAsync("vault_copy", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["entryPath"] = "Inbox/line1\nline2",
        }));
        badPath.Should().StartWith("Error:");
        var badAsk = ClipboardHarness.Text(await client.CallToolAsync("vault_copy_allow", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["entryPath"] = "Inbox/line1\nline2",
            ["purpose"] = "checking the bad-path path",
        }));
        badAsk.Should().StartWith("Error:").And.Contain("entryPath");

        //Then: #91 — an ask with no stated reason is refused, and it is visible WHICH layer refuses while
        // the effect stays the same: nothing reaches the queue, so a human is never interrupted by a
        // question they cannot answer. Leaving the property out is caught by the tool schema (the parameter
        // is required); a blank reason reaches the tool's own check, which says what to add.
        var omitted = ClipboardHarness.Text(await client.CallToolAsync("vault_copy_allow", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["entryPath"] = "Inbox/Whatever",
        }));
        omitted.Should().Contain("vault_copy_allow").And.NotContain("Allowed");
        var blank = ClipboardHarness.Text(await client.CallToolAsync("vault_copy_allow", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["entryPath"] = "Inbox/Whatever",
            ["purpose"] = "   ",
        }));
        blank.Should().StartWith("Error:").And.Contain("purpose is required").And.Contain("which login box");

        // A two-line reason would break the window's one-event-per-line record, and a paragraph is
        // skimmed rather than read, so both are refused with the reason.
        var multiline = ClipboardHarness.Text(await client.CallToolAsync("vault_copy_allow", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["entryPath"] = "Inbox/Whatever",
            ["purpose"] = "one line\nand another",
        }));
        multiline.Should().StartWith("Error:").And.Contain("one line");
        var tooLong = ClipboardHarness.Text(await client.CallToolAsync("vault_copy_allow", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["entryPath"] = "Inbox/Whatever",
            ["purpose"] = new string('x', TestProtocol.PurposeCharacterLimit + 1),
        }));
        tooLong.Should().StartWith("Error:").And.Contain(TestProtocol.PurposeCharacterLimit.ToString());
    }
}
