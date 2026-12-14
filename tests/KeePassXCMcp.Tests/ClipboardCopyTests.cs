using System.Diagnostics;
using KeePassXCMcp.Infra;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;

namespace KeePassXCMcp.Tests;

/// <summary>F6 end-to-end (SPEC.md F6, SECURITY.md invariant 12): a real reader process, the
/// real keepassxc-cli `clip`, and the real OS clipboard. Two things must both be true, and this
/// file asserts them together — the password DOES reach the desktop (otherwise the flow is
/// useless), and NOTHING the agent can read ever carries it: not the tool receipt, not the
/// reader protocol files, not the reader window's own log. Plus the timer contract: the newest
/// copy owns the clear-timer, and the clipboard really does go empty.</summary>
public class ClipboardCopyTests
{
    private static string Text(CallToolResult result) =>
        string.Join("\n", result.Content.OfType<TextContentBlock>().Select(c => c.Text));

    private static async Task<McpClient> ConnectAsync(VaultHarness harness)
    {
        var transport = new StdioClientTransport(new StdioClientTransportOptions
        {
            Name = "keepassxc-mcp",
            Command = VaultHarness.ServerExePath,
            Arguments = ["mcp"],
            EnvironmentVariables = new Dictionary<string, string?> { ["KEEPASSXC_MCP_CONFIG"] = harness.Paths.ConfigFile },
        });
        return await McpClient.CreateAsync(transport);
    }

    /// <summary>A real reader window, password typed once on redirected stdin (the test
    /// analogue of typing it in a terminal) — exactly the pattern ReaderTests uses.</summary>
    private static Process StartReader(VaultHarness h)
    {
        var psi = new ProcessStartInfo
        {
            FileName = VaultHarness.ServerExePath,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        psi.ArgumentList.Add("reader");
        psi.Environment["KEEPASSXC_MCP_CONFIG"] = h.Paths.ConfigFile;
        return Process.Start(psi)!;
    }

    private static async Task WaitSessionOpenAsync(VaultHarness h)
    {
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(30);
        while (!ReaderProtocol.TryGetLiveSession(h.Paths, out _) && DateTime.UtcNow < deadline)
            await Task.Delay(200, TestContext.Current.CancellationToken);
        Assert.True(ReaderProtocol.TryGetLiveSession(h.Paths, out _), "reader session never opened");
    }

    private static async Task AddMainEntryAsync(VaultHarness h, string path, string value)
    {
        await h.Cli.EnsureGroupAsync(h.MainPath, VaultHarness.MainPassword, null, path[..path.LastIndexOf('/')]);
        var add = await h.Cli.AddWithValueAsync(h.MainPath, VaultHarness.MainPassword, null,
            path, new Secret(value), "clipboard drill", "svc-user", "https://example.test");
        Assert.True(add.Success, add.FailureSummary);
    }

    /// <summary>Waits until the OS clipboard satisfies <paramref name="matches"/>. Reading the
    /// clipboard is a test-only capability (ClipboardProbe) — the product never reads it.</summary>
    private static async Task<bool> WaitClipboardAsync(Func<string?, bool> matches, double seconds)
    {
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(seconds);
        while (DateTime.UtcNow < deadline)
        {
            if (matches(ClipboardProbe.ReadTextOrNull())) return true;
            await Task.Delay(200, TestContext.Current.CancellationToken);
        }
        return false;
    }

    [RequiresClipboardFact]
    public async Task VaultCopy_PutsTheValueOnTheClipboard_AndNothingTheAgentReadsCarriesIt()
    {
        // given: a main vault entry whose password only ever travels to the clipboard
        using var h = await VaultHarness.CreateAsync();
        var secret = "clipboard-flow-" + Guid.NewGuid().ToString("N");
        await AddMainEntryAsync(h, "Inbox/LoginEntry", secret);

        using var proc = StartReader(h);
        var stderrTask = proc.StandardError.ReadToEndAsync(TestContext.Current.CancellationToken);
        var stdoutTask = proc.StandardOutput.ReadToEndAsync(TestContext.Current.CancellationToken);
        proc.StandardInput.WriteLine(VaultHarness.MainPassword);
        proc.StandardInput.Close();
        await WaitSessionOpenAsync(h);

        // when: the agent calls vault_copy through real MCP, then: the receipt explains the
        // flow and its deadline — and never contains the value.
        await using var client = await ConnectAsync(h);
        var reply = Text(await client.CallToolAsync("vault_copy", new Dictionary<string, object?>
        {
            ["entryPath"] = "Inbox/LoginEntry",
        }));
        reply.Should().Contain("on the user's clipboard")
            .And.Contain(ReaderProtocol.DefaultClipboardTtlSeconds.ToString())
            .And.NotContain(secret);

        // then: the value really landed on the desktop — and the reader protocol files, which
        // carry the whole exchange, still hold none of its bytes.
        (await WaitClipboardAsync(t => t == secret, 5)).Should()
            .BeTrue("the password never reached the clipboard (probe says: " + ClipboardProbe.Why + ")");
        ReaderProtocolFilesTests.AssertNoSecretBytes(h.Paths, secret);

        // then: the timer really ends it — the hygiene guarantee, asserted, not documented.
        await Task.Delay(TimeSpan.FromSeconds(ReaderProtocol.DefaultClipboardTtlSeconds + 3), TestContext.Current.CancellationToken);
        ClipboardProbe.ReadTextOrNull().Should().NotBe(secret);

        // then: close it and read the window's own log. It shows what happened to the desktop
        // (so a human can tell whether a paste landed in time) and never prints the value.
        await client.CallToolAsync("vault_reader_close", new Dictionary<string, object?>());
        await proc.WaitForExitAsync(TestContext.Current.CancellationToken);
        var window = await stderrTask;
        _ = await stdoutTask;
        window.Should().Contain("clipboard copy").And.Contain("Inbox/LoginEntry")
            .And.Contain("clipboard clear").And.NotContain(secret);
    }

    [RequiresClipboardFact]
    public async Task CopyTwice_TheNewestCopyOwnsTheClearTimer()
    {
        // given: two entries, and a copy of the first already counting down
        using var h = await VaultHarness.CreateAsync();
        var firstValue = "clipboard-first-" + Guid.NewGuid().ToString("N");
        var secondValue = "clipboard-second-" + Guid.NewGuid().ToString("N");
        await AddMainEntryAsync(h, "Inbox/CopyA", firstValue);
        await AddMainEntryAsync(h, "Inbox/CopyB", secondValue);

        using var proc = StartReader(h);
        _ = proc.StandardError.ReadToEndAsync(TestContext.Current.CancellationToken);
        _ = proc.StandardOutput.ReadToEndAsync(TestContext.Current.CancellationToken);
        proc.StandardInput.WriteLine(VaultHarness.MainPassword);
        proc.StandardInput.Close();
        await WaitSessionOpenAsync(h);

        // when: a second copy is requested while the first is still live, then: the reader stops
        // the first child — otherwise the older timer would clear the NEWER value early, which is
        // exactly the failure a user would experience as "the box went empty for no reason".
        var first = await ReaderClient.SendAsync(h.Paths, "copy", "Inbox/CopyA", TimeSpan.FromSeconds(60),
            TestContext.Current.CancellationToken, ttlSeconds: 3);
        Assert.True(first.Ok, first.Error);
        first.Output.Should().Be("3"); // the applied TTL is reported truthfully, not assumed
        (await WaitClipboardAsync(t => t == firstValue, 5)).Should().BeTrue("first copy never landed");

        var second = await ReaderClient.SendAsync(h.Paths, "copy", "Inbox/CopyB", TimeSpan.FromSeconds(60),
            TestContext.Current.CancellationToken, ttlSeconds: 10);
        Assert.True(second.Ok, second.Error);
        (await WaitClipboardAsync(t => t == secondValue, 5)).Should().BeTrue("second copy never landed");

        // then: well past the first copy's 3 s deadline, the second value is still there…
        await Task.Delay(TimeSpan.FromSeconds(4.5), TestContext.Current.CancellationToken);
        ClipboardProbe.ReadTextOrNull().Should().Be(secondValue);

        // …and the second copy's own timer does still end it.
        (await WaitClipboardAsync(t => t != secondValue, 15)).Should()
            .BeTrue("the newest copy's timer never cleared the clipboard");

        // then: a normal close — no reader process is left holding the harness dir.
        (await ReaderClient.SendAsync(h.Paths, "close", "", TimeSpan.FromSeconds(30),
            TestContext.Current.CancellationToken)).Ok.Should().BeTrue();
        await proc.WaitForExitAsync(TestContext.Current.CancellationToken);
    }

    [RequiresCliFact]
    public async Task Copy_MissingEntry_FailsHonestly_AndTheSessionStaysUsable()
    {
        // given: an open reader session (this case needs no clipboard — the CLI rejects the path
        // first — so it runs everywhere the rest of the suite does)
        using var h = await VaultHarness.CreateAsync();
        var secret = "clipboard-keepalive-" + Guid.NewGuid().ToString("N");
        await AddMainEntryAsync(h, "Inbox/CopyTarget", secret);

        using var proc = StartReader(h);
        _ = proc.StandardError.ReadToEndAsync(TestContext.Current.CancellationToken);
        _ = proc.StandardOutput.ReadToEndAsync(TestContext.Current.CancellationToken);
        proc.StandardInput.WriteLine(VaultHarness.MainPassword);
        proc.StandardInput.Close();
        await WaitSessionOpenAsync(h);

        // when: the agent asks for a path that does not exist, then: a clean error…
        var missing = await ReaderClient.SendAsync(h.Paths, "copy", "Inbox/NoSuchEntry",
            TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
        missing.Ok.Should().BeFalse();
        string.IsNullOrEmpty(missing.Error).Should().BeFalse("an error with no reason is not a real failure");

        // …and the session is unharmed for the next request.
        var still = await ReaderClient.SendAsync(h.Paths, "search", "CopyTarget",
            TimeSpan.FromSeconds(60), TestContext.Current.CancellationToken);
        Assert.True(still.Ok, still.Error);
        still.Output.Should().Contain("Inbox/CopyTarget");

        // then: a normal close, so no reader process is left holding the harness dir.
        (await ReaderClient.SendAsync(h.Paths, "close", "", TimeSpan.FromSeconds(30),
            TestContext.Current.CancellationToken)).Ok.Should().BeTrue();
        await proc.WaitForExitAsync(TestContext.Current.CancellationToken);
    }

    [RequiresCliFact]
    public async Task VaultCopy_WithoutAReaderSession_OrWithABadPath_ExplainsItself()
    {
        using var h = await VaultHarness.CreateAsync();
        await using var client = await ConnectAsync(h);

        // no reader session: the answer names the prerequisite, and promises nothing was copied
        var noSession = Text(await client.CallToolAsync("vault_copy", new Dictionary<string, object?>
        {
            ["entryPath"] = "Inbox/Whatever",
        }));
        noSession.Should().Contain("No reader session is open");

        // a path that is not a single line never reaches the protocol
        var badPath = Text(await client.CallToolAsync("vault_copy", new Dictionary<string, object?>
        {
            ["entryPath"] = "Inbox/line1\nline2",
        }));
        badPath.Should().StartWith("Error:");
    }
}
