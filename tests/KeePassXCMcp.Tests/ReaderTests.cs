using KeePassXCMcp.Infra;

namespace KeePassXCMcp.Tests;

/// <summary>End-to-end reader session (SPEC.md E1): a real reader window in a real terminal, its
/// master password typed key by key at the prompt like a human types it, driven over the exact file
/// protocol vault_search/vault_get use. Core assertion: reads work AND the entry's secret value
/// never appears in any result.</summary>
public class ReaderTests
{
    [RequiresPtyFact]
    public async Task ReaderSession_Search_Get_Close_NeverLeaksValue()
    {
        // given: a main vault with one entry holding a secret value, and no reader yet
        using var h = await VaultHarness.CreateAsync();
        const string secret = "reader-entry-secret-42";
        await h.Cli.EnsureGroupAsync(h.MainPath, VaultHarness.MainPassword, null, "Inbox");
        var add = await h.Cli.AddWithValueAsync(h.MainPath, VaultHarness.MainPassword, null,
            "Inbox/ReaderEntry", new Secret(secret), "reader notes", "svc-user", "https://example.test");
        Assert.True(add.Success, add.FailureSummary);

        // and: a reader window, unlocked by the master password typed once at its prompt
        using var window = await PtyTerminal.StartAsync(h, "reader");
        await window.OpenReaderSessionAsync(h);

        // when: the session comes up, its file advertises the live process
        ReaderProtocol.TryGetLiveSession(h.Paths, out var liveSession).Should().BeTrue("the window opened a session");
        var search = await ReaderClient.SendAsync(h.Paths, "search", "Reader", TimeSpan.FromSeconds(60), TestContext.Current.CancellationToken);
        Assert.True(search.Ok, search.Error);

        // the session belongs to THIS window: the pid in the session file is the window's process,
        // which is what every "is a reader alive" answer and the orphan guard are built on.
        ReaderProtocol.TryGetLiveSession(h.Paths, out var session).Should().BeTrue();
        session.Pid.Should().Be(window.Pid);

        // then: search lists paths only — never the value
        search.Output.Should().Contain("Inbox/ReaderEntry").And.NotContain(secret);

        // then: get returns metadata, masks the password (PROTECTED end-to-end), and never
        // puts the value anywhere in the output
        var get = await ReaderClient.SendAsync(h.Paths, "get", "Inbox/ReaderEntry", TimeSpan.FromSeconds(60), TestContext.Current.CancellationToken);
        Assert.True(get.Ok, get.Error);
        get.Output.Should().Contain("Title: ReaderEntry").And.Contain("UserName: svc-user")
            .And.Contain("reader notes").And.Contain("Password: PROTECTED")
            .And.NotContain(secret);

        // when: get asks for a missing entry, then: a clean error result — and the session
        // stays alive for the next request
        var missing = await ReaderClient.SendAsync(h.Paths, "get", "Inbox/Nope", TimeSpan.FromSeconds(60), TestContext.Current.CancellationToken);
        missing.Ok.Should().BeFalse();
        var stillAlive = await ReaderClient.SendAsync(h.Paths, "search", "Reader", TimeSpan.FromSeconds(60), TestContext.Current.CancellationToken);
        Assert.True(stillAlive.Ok, stillAlive.Error);

        // when: close is requested, then: clean exit, session file removed, honest goodbye
        var close = await ReaderClient.SendAsync(h.Paths, "close", "", TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
        Assert.True(close.Ok, close.Error);
        window.WaitForExit(30_000).Should().BeTrue("a closed reader window ends, like any window the human closed");
        window.ExitCode.Should().Be(0);
        File.Exists(h.Paths.ReaderSessionFile).Should().BeFalse();
        window.Text.Should().Contain("Closed by request");
        _ = await window.LogAtExitAsync();
    }

    [RequiresPtyFact]
    public async Task Reader_WrongPasswords_ThreeTries_ThenHonestFailure_NoSession()
    {
        // Three tries is the contract, and a wrong one is told, not guessed at. With a real terminal
        // there is no "input closed" shortcut: the honest failure is a human who typed it wrong three
        // times, and that is what this drives — including that no session file is left behind for the
        // agent to mistake for a live reader.
        using var h = await VaultHarness.CreateAsync();
        using var window = await PtyTerminal.StartAsync(h, "reader");

        await window.WaitUntilAsync(t => t.Contains(PtyTerminal.EnterGate), "the reader's Enter gate", 60);
        await window.PressAsync("\r");

        for (var attempt = 1; attempt <= 3; attempt++)
        {
            await window.WaitUntilAsync(t => t.Contains($"attempt {attempt}/3"), $"the master-password prompt, attempt {attempt}/3", 30);
            await window.PressAsync($"totally-wrong-password-{attempt}\r");
            await window.WaitUntilAsync(t => t.Contains("Attempt failed"), $"the honest answer to attempt {attempt}/3", 30);
        }

        window.WaitForExit(30_000).Should().BeTrue();
        window.ExitCode.Should().Be(1);
        window.Text.Should().Contain("3 password attempts failed");
        ReaderProtocol.TryGetLiveSession(h.Paths, out _).Should().BeFalse("a reader that never unlocked has no session");
        File.Exists(h.Paths.ReaderSessionFile).Should().BeFalse();
    }

    [RequiresPtyFact]
    public async Task Reader_OrphanGuard_ExitsWhenServerPidGone()
    {
        // given: a reader started with --server pointing at a pid that almost certainly
        // does not exist (no MCP server to serve)
        using var h = await VaultHarness.CreateAsync();
        using var window = await PtyTerminal.StartAsync(h, "reader",
            extraArgs: ["--server", "999999"]);

        // when: the session unlocks successfully despite the dead server
        await window.WaitUntilAsync(t => t.Contains(PtyTerminal.EnterGate), "the reader's Enter gate", 60);
        await window.PressAsync("\r");
        await window.WaitUntilAsync(t => t.Contains(PtyTerminal.PasswordPrompt), "the master-password prompt", 60);
        await window.PressAsync(VaultHarness.MainPassword + "\r");

        // then: the guard closes it — clean exit, the reason in the window, session file gone
        window.WaitForExit(60_000).Should().BeTrue("the orphan guard ends the window on its own");
        window.ExitCode.Should().Be(0);
        (await window.LogAtExitAsync()).Should().Contain("orphan guard");
        File.Exists(h.Paths.ReaderSessionFile).Should().BeFalse();
    }
}
