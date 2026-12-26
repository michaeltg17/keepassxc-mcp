using KeePassXC.MCP.Infra;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;

namespace KeePassXC.MCP.Tests;

/// <summary>Two agent servers on one reader window (#87, #14 item 2). One reader per config is the rule
/// (a second window is refused), so several agent sessions really do share one request queue — and a single
/// fixed command/result file cannot carry two servers' work: the last writer wins, the first request is
/// never served, and one server can delete the answer meant for another. Every test here is the same
/// shape: a window parked at a keyboard question, which is the only moment two requests are genuinely in
/// the queue together, and one a human is in whenever they are asked something while a second agent works.</summary>
public class ReaderQueueTests
{
    /// <summary>The copy-permission prompt's own key line: what proves a question is open. Same words the
    /// consent tests wait on, each holding its own copy of the marker.</summary>
    private const string PromptKeyLine = "any other key changes nothing";

    [RequiresPtyFact]
    public async Task Reader_TwoServersOnOneWindow_EachGetsItsOwnAnswer_AndNothingIsLeftInTheQueue()
    {
        //Given a main vault with two entries, so each server can search for its own and the two
        // answers are distinguishable.
        using var h = await VaultHarness.CreateAsync();
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/FirstTwin", "twin-value-one");
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/SecondTwin", "twin-value-two");

        //Given one reader window, unlocked, holding an unanswered copy question: the window is parked at the
        // keyboard, exactly as it is when a human is asked something and a second agent starts working.
        using var reader = ClipboardHarness.StartReader(h);
        await ClipboardHarness.WaitSessionOpenAsync(h);
        var ask = ClipboardHarness.AskAsync(h, "Inbox/FirstTwin");
        await reader.Terminal.WaitUntilAsync(t => t.Contains(PromptKeyLine, StringComparison.Ordinal),
            "the copy-permission prompt and its key line", 60);

        //Given TWO MCP servers over this one config — two agent sessions in one workspace.
        await using var firstServer = await ClipboardHarness.ConnectAsync(h);
        await using var secondServer = await ClipboardHarness.ConnectAsync(h);

        //When both servers ask for their own entry while the window is still parked.
        var firstSearch = SearchAsync(firstServer, "FirstTwin");
        var secondSearch = SearchAsync(secondServer, "SecondTwin");

        //Then: the queue holds BOTH requests. This is the defect: with one fixed command file the second
        // write replaced the first, and the other server waited out its timeout for a request nobody asked.
        await ProtocolProbe.AssertQueueHoldsAsync(h.Paths, 2,
            "both servers' searches, queued behind a question the human has not answered yet");

        //When the human answers the question that was holding the window. 'n' keeps the desktop out of it:
        // this test is about the queue, not about a copy.
        await reader.Terminal.PressAsync("n");

        //Then: each server gets its OWN answer — the wrong answer would be worse than a timeout, and the
        // identity check alone could not save a protocol whose answer file gets read by whoever polls first.
        var firstText = ClipboardHarness.Text(await firstSearch);
        var secondText = ClipboardHarness.Text(await secondSearch);
        firstText.Should().NotContain("did not answer");
        secondText.Should().NotContain("did not answer");

        //Then: neither answer names the other server's entry — each exchange is its own pair of files.
        firstText.Should().Contain("Inbox/FirstTwin").And.NotContain("SecondTwin");
        secondText.Should().Contain("Inbox/SecondTwin").And.NotContain("FirstTwin");

        //Then: no request and no answer is left on disk. Each server read and took ONLY its own result file,
        // which is the half a shared result slot got wrong: A deleted the answer meant for B.
        ProtocolProbe.QueuedRequests(h.Paths).Should().BeEmpty("every queued request was served and taken");
        ProtocolProbe.UndeliveredResults(h.Paths).Should().BeEmpty("every answer was read by the server that asked");

        //Then: the human's key is what answered the question — nothing was invented while the window was
        // busy with two other servers' work.
        var refused = await ask;
        refused.Ok.Should().BeTrue(refused.Error);
        refused.Output.Should().Be("denied");

        //Then: the window is still the one session both servers shared, and it closes politely with both of
        // them still connected — neither server ended, claimed or wedged it.
        var close = await ClipboardHarness.CloseAsync(h);
        close.Ok.Should().BeTrue(close.Error);
        reader.Terminal.WaitForExit(30_000).Should().BeTrue();
        reader.Terminal.ExitCode.Should().Be(0);
    }

    /// <summary>One agent server's search, over the MCP tool and stdio transport it really uses. Started,
    /// not awaited: two servers' requests have to be in the queue at the same time, and the test goes on to
    /// watch the queue while both calls are in the air.</summary>
    private static Task<CallToolResult> SearchAsync(McpClient client, string term) =>
        client.CallToolAsync("vault_search",
            new Dictionary<string, object?>(StringComparer.Ordinal) { ["term"] = term }).AsTask();

    [RequiresPtyFact]
    public async Task Reader_AServerGivesUp_TakesBackOnlyItsOwnRequest_AndTheNextServerStillGetsAnswered()
    {
        //Given a window parked at a copy question one agent server asked and the human has not answered —
        // a real request from a real server process, which is what holds the queue open.
        using var h = await VaultHarness.CreateAsync();
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/QuickTwin", "twin-value-one");
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/SlowTwin", "twin-value-two");
        using var reader = ClipboardHarness.StartReader(h);
        await ClipboardHarness.WaitSessionOpenAsync(h);
        await using var asking = await ClipboardHarness.ConnectAsync(h);
        var parkedQuestion = asking.CallToolAsync("vault_copy_allow",
            new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["entryPath"] = "Inbox/QuickTwin",
                ["purpose"] = "the queue test's copy request",
            }).AsTask();
        await reader.Terminal.WaitUntilAsync(t => t.Contains(PromptKeyLine, StringComparison.Ordinal),
            "the copy-permission prompt and its key line", 60);

        //Given a second agent server, whose search will wait in the same queue.
        await using var waiting = await ClipboardHarness.ConnectAsync(h);

        //When a third client gives up after 8 s — its own timeout, the kind the caller passes (the pipe
        // flows and vault_reader_close pass one), just the shortest version that is not a race with a
        // second request being queued behind it.
        var impatient = TestProtocol.AskAsync(h.Paths, "search", "QuickTwin",
            TimeSpan.FromSeconds(8), TestContext.Current.CancellationToken);
        var queued = SearchAsync(waiting, "SlowTwin");
        await ProtocolProbe.AssertQueueHoldsAsync(h.Paths, 2, "the impatient request and the waiting server's request");

        //When the impatient client times out.
        var gaveUp = await impatient;

        //Then: it says so plainly rather than pretending an answer.
        gaveUp.Ok.Should().BeFalse();
        gaveUp.Output.Should().BeEmpty("a client that gave up is handed no answer to report");

        //Then: it took back ITS request and left the other one queued. A client that gives up must not
        // leave its request for a later window to answer at a summary nobody is waiting for — and it must
        // not be able to remove a request it did not make.
        ProtocolProbe.QueuedRequests(h.Paths).Should().HaveCount(1, "only the server that is still waiting has a request queued");
        ProtocolProbe.UndeliveredResults(h.Paths).Should().BeEmpty("giving up writes no answer");

        //When the human answers the question that was holding the window.
        await reader.Terminal.PressAsync("n");

        //Then: the request that was still queued is answered, and the answer reaches the server that asked
        // for it — one client walking away did not wedge the queue for the others.
        var text = ClipboardHarness.Text(await queued);
        text.Should().NotContain("did not answer");
        text.Should().Contain("Inbox/SlowTwin");

        //Then: and the question that held the window was answered too, by the key the human pressed.
        ClipboardHarness.Text(await parkedQuestion).Should().Contain("refused");

        //Then: and nothing is left behind for the next window to trip over.
        ProtocolProbe.QueuedRequests(h.Paths).Should().BeEmpty();
        ProtocolProbe.UndeliveredResults(h.Paths).Should().BeEmpty();

        await ClipboardHarness.CloseAsync(h);
        reader.Terminal.WaitForExit(30_000).Should().BeTrue();
    }

    [RequiresPtyFact]
    public async Task Reader_OpeningClearsTheAnswersNobodyCollected_ButAnswersTheRequestsItFound()
    {
        //Given a config dir holding what a dead window leaves behind: an answer whose client stopped
        // listening (written raw, under the id of a request that no longer exists), and a request that was
        // queued just as that window went away. Both are real states: a client checks for a live session
        // before it writes, so a file like this can only arrive around a window that has just died.
        using var h = await VaultHarness.CreateAsync();
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/QueuedThroughTheGap", "twin-value-one");
        const string ghostId = "answer-nobody-collected";
        TestProtocol.WriteJson(h.Paths.ReaderResultFile(ghostId),
            new TestProtocol.TestAnswer { Id = ghostId, Ok = true, Output = "an answer from a window that is gone" });

        const string queuedId = "request-through-the-gap";
        TestProtocol.WriteJson(h.Paths.ReaderCommandFile(queuedId),
            new TestProtocol.TestRequest { Id = queuedId, Op = "search", Arg = "QueuedThroughTheGap" });

        //When a NEW reader window opens over the same config.
        using var window = await PtyTerminal.StartReaderAsync(h);
        await window.OpenReaderSessionAsync(h);

        //Then: the answer nobody is waiting for is gone. This window has no request with that id, so that
        // file could only ever be mistaken for one of its own, or sit there until a disk fills up.
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(30);
        while (File.Exists(h.Paths.ReaderResultFile(ghostId)) && DateTime.UtcNow < deadline)
            await Task.Delay(100, TestContext.Current.CancellationToken);
        File.Exists(h.Paths.ReaderResultFile(ghostId)).Should().BeFalse(
            "a window clears the answers of a session that is already over when it opens");

        //Then: the request it found was not thrown away: the window serves it, and the answer goes to the
        // file named for that request. Dropping queued work because it arrived around a gap is the easy
        // wrong answer; a human's agent asked for it.
        var answerFile = h.Paths.ReaderResultFile(queuedId);
        deadline = DateTime.UtcNow + TimeSpan.FromSeconds(60);
        TestProtocol.TestAnswer? answered = null;
        while (answered is null && DateTime.UtcNow < deadline)
        {
            answered = TestProtocol.ReadJson<TestProtocol.TestAnswer>(answerFile);
            if (answered is null) await Task.Delay(100, TestContext.Current.CancellationToken);
        }
        answered.Should().NotBeNull("a request found in the queue is answered, not discarded");
        answered!.Ok.Should().BeTrue(answered.Error);
        answered.Output.Should().Contain("Inbox/QueuedThroughTheGap");

        //Then: the new window works normally afterwards — the request it found through a gap did not wedge
        // it or confuse it.
        var served = await TestProtocol.AskAsync(h.Paths, "search", "QueuedThroughTheGap",
            TimeSpan.FromSeconds(60), TestContext.Current.CancellationToken);
        served.Ok.Should().BeTrue(served.Error);
        served.Output.Should().Contain("Inbox/QueuedThroughTheGap");

        //Then: closing it leaves no request in the queue. The one answer still on disk is the one this test
        // asked for by writing a raw request with no client behind it: a window does not delete an answer it
        // was asked to write, and the next window clears it when it opens - the claim asserted above.
        var close = await ClipboardHarness.CloseAsync(h);
        close.Ok.Should().BeTrue(close.Error);
        window.WaitForExit(30_000).Should().BeTrue();
        window.ExitCode.Should().Be(0);
        ProtocolProbe.QueuedRequests(h.Paths).Should().BeEmpty("every request the window found was served");
        ProtocolProbe.UndeliveredResults(h.Paths).Select(Path.GetFileName)
            .Should().Equal("reader-result." + queuedId + ".json");
        _ = await window.LogAtExitAsync();
    }
}
