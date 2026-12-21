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

    /// <summary>The idle close — and the setting that makes it reachable (readerIdleMinutes). This path
    /// had no coverage at all before: the timeout was a parameter nothing ever passed, so the only value
    /// that ever ran was 10, and no test could wait for it. Deliberately ONE case: it is the slowest
    /// test in the suite because it waits the real minutes out, and there is no test-only knob to
    /// shorten it (a knob only tests can see would leave the real path untested and be a second source
    /// of truth next to the config).</summary>
    [RequiresPtyFact]
    public async Task IdleTimeout_SetInConfig_ClosesTheWindow_AndEveryLaterReadSaysSo()
    {
        // given: a main vault with one entry, and a reader window whose idle timeout is 1 minute,
        // set the way a user sets it — in config
        const int configuredIdleMinutes = 1;
        using var h = await VaultHarness.CreateAsync();
        const string secret = "idle-window-secret-11";
        await h.Cli.EnsureGroupAsync(h.MainPath, VaultHarness.MainPassword, null, "Inbox");
        Assert.True((await h.Cli.AddWithValueAsync(h.MainPath, VaultHarness.MainPassword, null,
            "Inbox/IdleEntry", new Secret(secret), "idle notes", "svc-user", null)).Success);
        h.WriteConfigFile(h.Config with { ReaderIdleMinutes = configuredIdleMinutes });

        using var window = await PtyTerminal.StartReaderAsync(h);
        await window.OpenReaderSessionAsync(h);

        // then: the number the window advertises is the one the config said, not the built-in default…
        window.Text.Should().Contain($"idle timeout {configuredIdleMinutes} min");
        // …and the same number is what `status` will read out of the session file
        ReaderProtocol.TryGetLiveSession(h.Paths, out var session).Should().BeTrue();
        session.IdleMinutes.Should().Be(configuredIdleMinutes);

        // and: while it stands, reads work (and stay value-free)
        var get = await ReaderClient.SendAsync(h.Paths, "get", "Inbox/IdleEntry", TimeSpan.FromSeconds(60), TestContext.Current.CancellationToken);
        Assert.True(get.Ok, get.Error);
        get.Output.Should().Contain("IdleEntry").And.NotContain(secret);

        // when: nobody asks it anything, then: it closes itself, says why, and leaves no session behind
        await window.WaitUntilShownAsync("closing the reader session", "the idle close", 150);
        window.WaitForExit(30_000).Should().BeTrue("the idle close ends the window process");
        window.ExitCode.Should().Be(0);
        ReaderProtocol.TryGetLiveSession(h.Paths, out _).Should().BeFalse("the session went with the window");

        // and: the next read answers honestly instead of hanging — the downstream half of the same path,
        // which until this setting existed no test had ever produced
        var after = await ReaderClient.SendAsync(h.Paths, "get", "Inbox/IdleEntry", TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        after.Ok.Should().BeFalse("a closed reader is not asked again");
        after.Error.Should().Contain("No reader session is open").And.Contain("vault_reader_open");

        // and: `status` tells the human the same thing (the label column is padded - this is the
        // exact line, as StatusModeTests pins the others), and it names the configured number rather
        // than the built-in default, so the two places that advertise the timeout cannot disagree
        var (exit, stdout, _) = await RunVerbAsync(h, "status");
        exit.Should().Be(0);
        stdout.Should().Contain("reader session  : none")
            .And.Contain($"it waits {configuredIdleMinutes} min between reads")
            .And.NotContain($"it waits {ReaderProtocol.DefaultIdleMinutes} min between reads");
    }

    [RequiresCliFact]
    public async Task IdleTimeout_OutOfRange_IsAConfigRefusal_NotASilentDefault()
    {
        // A wrong value is REFUSED, never corrected. A silent clamp would put a number in the window
        // banner and in `status` that the user never wrote — the exact disagreement this setting exists
        // to remove. The range (1..240 min) is the lifetime of a process holding the main-vault password.
        using var h = await VaultHarness.CreateAsync();
        foreach (var bad in new[] { 0, -5, ReaderProtocol.MaxIdleMinutes + 1 })
        {
            h.WriteConfigFile(h.Config with { ReaderIdleMinutes = bad });
            var (exit, _, stderr) = await RunVerbAsync(h, "status");
            exit.Should().Be(2, $"readerIdleMinutes {bad} must not be accepted");
            stderr.Should().Contain("readerIdleMinutes").And.Contain($"got {bad}");
        }

        // and: the ends of the range are accepted — 1 is what the idle test above runs with
        h.WriteConfigFile(h.Config with { ReaderIdleMinutes = ReaderProtocol.MinIdleMinutes });
        (await RunVerbAsync(h, "status")).Exit.Should().Be(0);
    }

    private static async Task<(int Exit, string StdOut, string StdErr)> RunVerbAsync(VaultHarness h, params string[] argv)
    {
        var psi = new System.Diagnostics.ProcessStartInfo
        {
            FileName = VaultHarness.ServerExePath,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var a in argv) psi.ArgumentList.Add(a);
        psi.Environment["KEEPASSXC_MCP_CONFIG"] = h.Paths.ConfigFile;

        using var proc = System.Diagnostics.Process.Start(psi)!;
        var stdout = await proc.StandardOutput.ReadToEndAsync(TestContext.Current.CancellationToken);
        var stderr = await proc.StandardError.ReadToEndAsync(TestContext.Current.CancellationToken);
        await proc.WaitForExitAsync(TestContext.Current.CancellationToken);
        return (proc.ExitCode, stdout, stderr);
    }
}
