using KeePassXCMcp.Infra;

namespace KeePassXCMcp.Tests;

/// <summary>F6 end-to-end (SPEC.md F6, SECURITY.md invariant 12): a real reader process, the
/// real keepassxc-cli `clip`, and the real OS clipboard. Two things must both be true, and this
/// file asserts them together — the password DOES reach the desktop (otherwise the flow is
/// useless), and NOTHING the agent can read ever carries it: not the tool receipt, not the
/// reader protocol files, not the reader window's own log. Plus the timer contract: the newest
/// copy owns the clear-timer, the clipboard really does go empty, and no copy outlives the
/// session that started it.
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
            new Dictionary<string, object?>(StringComparer.Ordinal) { ["entryPath"] = "Inbox/LoginEntry" }));

        //Then: the entry is allowed for the session, and the receipt never carries the value
        allow.Should().Contain("Allowed for this session").And.NotContain(secret);

        //When the agent calls vault_copy through real MCP
        var reply = ClipboardHarness.Text(await client.CallToolAsync("vault_copy", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["entryPath"] = "Inbox/LoginEntry",
        }));

        //Then: the receipt explains the flow and its deadline — and never contains the value.
        reply.Should().Contain("on the user's clipboard")
            .And.Contain(ReaderProtocol.DefaultClipboardTtlSeconds.ToString())
            .And.NotContain(secret);

        //Then: the value really landed on the desktop — and the reader protocol files, which
        // carry the whole exchange, still hold none of its bytes.
        await ClipboardHarness.AssertClipboardShowsAsync(reader, t => string.Equals(t, secret, StringComparison.Ordinal),
            "the copied password (probe says: " + ClipboardProbe.Why + ")", 5);
        ReaderProtocolFilesTests.AssertNoSecretBytes(h.Paths, secret);

        //Then: the timer really ends it — the hygiene guarantee, asserted, not documented.
        await Task.Delay(TimeSpan.FromSeconds(ReaderProtocol.DefaultClipboardTtlSeconds + 3), TestContext.Current.CancellationToken);
        ClipboardProbe.ReadTextOrNull().Should().NotBe(secret);

        //Then: close it and read the window's own log. It shows what happened to the desktop
        // (so a human can tell whether a paste landed in time) and never prints the value.
        await client.CallToolAsync("vault_reader_close", new Dictionary<string, object?>(StringComparer.Ordinal));
        await reader.WaitForExitAsync(TestContext.Current.CancellationToken);
        (await reader.Window).Should().Contain("clipboard allow").And.Contain("Inbox/LoginEntry")
            .And.Contain("clipboard copy").And.Contain("clipboard clear").And.NotContain(secret);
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
        var still = await ReaderClient.SendAsync(h.Paths, "search", "CopyTarget",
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
        }));
        badAsk.Should().StartWith("Error:");
    }
}
