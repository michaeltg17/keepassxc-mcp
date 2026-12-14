using System.Diagnostics;
using KeePassXCMcp.Infra;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;

namespace KeePassXCMcp.Tests;

/// <summary>Shared rig for the clipboard flows (F6 + INV-G): a real reader process with the
/// master password typed on redirected stdin, real MCP calls, the real OS clipboard.
///
/// The answers to a copy permission ask (INV-G) are pre-fed on the same stdin, in order — the
/// test analogue of a human pressing Enter / y / another key in the window when the prompt shows
/// up. That is why answers are given up front instead of streamed: the reader asks exactly once
/// per request, in a known order.</summary>
internal static class ClipboardHarness
{
    public static string Text(CallToolResult result) =>
        string.Join("\n", result.Content.OfType<TextContentBlock>().Select(c => c.Text));

    public static async Task<McpClient> ConnectAsync(VaultHarness harness)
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

    /// <summary>A real reader window. `answers` are the keys the human would press at copy
    /// prompts, in order ("y" = that entry once, "a" = that entry for the session, "n" = refuse);
    /// any other line is not an answer and the prompt keeps waiting, exactly as in a real terminal.
    /// Pass closeStdin: false to keep stdin open (a no-answer case wants it
    /// closed: closed input is what "nobody answered" means for a redirected test process).</summary>
    public static ReaderHandle StartReader(VaultHarness h, IReadOnlyList<string>? answers = null, bool closeStdin = false)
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
        var proc = Process.Start(psi)!;
        var window = proc.StandardError.ReadToEndAsync();
        _ = proc.StandardOutput.ReadToEndAsync();
        proc.StandardInput.WriteLine(VaultHarness.MainPassword);
        foreach (var a in answers ?? [])
            proc.StandardInput.WriteLine(a);
        if (closeStdin) proc.StandardInput.Close();
        // `Window` is the reader's own log — the human-facing half of every clipboard assertion.
        return new ReaderHandle { Proc = proc, Window = window };
    }

    /// <summary>A test's reader process. Disposable on purpose: a reader left behind by a failing
    /// assertion keeps `serverapp\keepassxc-mcp.exe` locked, and the next build then fails with
    /// MSB3021 ("file is locked by keepassxc-mcp") while tests run against a STALE binary — a
    /// confusing failure that looks like a product bug. Tests still close the reader properly when
    /// they want its exit and its log; Dispose is only the safety net.</summary>
    internal sealed class ReaderHandle : IDisposable
    {
        public required Process Proc { get; init; }

        /// <summary>The reader window's stderr — what the human would see.</summary>
        public required Task<string> Window { get; init; }

        public void Dispose()
        {
            try
            {
                if (!Proc.HasExited) Proc.Kill(entireProcessTree: true);
                Proc.WaitForExit(5_000);
            }
            catch (Exception)
            {
                // A cleanup that fails is not a test failure; the harness directory is disposable.
            }
            finally
            {
                Proc.Dispose();
            }
        }
    }

    public static async Task WaitSessionOpenAsync(VaultHarness h)
    {
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(30);
        while (!ReaderProtocol.TryGetLiveSession(h.Paths, out _) && DateTime.UtcNow < deadline)
            await Task.Delay(200, TestContext.Current.CancellationToken);
        Assert.True(ReaderProtocol.TryGetLiveSession(h.Paths, out _), "reader session never opened");
    }

    public static async Task AddMainEntryAsync(VaultHarness h, string path, string value)
    {
        await h.Cli.EnsureGroupAsync(h.MainPath, VaultHarness.MainPassword, null, path[..path.LastIndexOf('/')]);
        var add = await h.Cli.AddWithValueAsync(h.MainPath, VaultHarness.MainPassword, null,
            path, new Secret(value), "clipboard drill", "svc-user", "https://example.test");
        Assert.True(add.Success, add.FailureSummary);
    }

    /// <summary>Asks for permission over the exact protocol the tool uses (the prompt's answer is
    /// already in stdin's buffer). The reader's own prompt timeout must not cut this short.</summary>
    public static Task<ReaderResult> AskAsync(VaultHarness h, string path, bool reask = false) =>
        ReaderClient.SendAsync(h.Paths, "copy-allow", path,
            ReaderProtocol.ConsentPromptTimeout + TimeSpan.FromSeconds(30),
            TestContext.Current.CancellationToken, reask: reask);

    public static Task<ReaderResult> CopyAsync(VaultHarness h, string path, int ttlSeconds = 0) =>
        ReaderClient.SendAsync(h.Paths, "copy", path, TimeSpan.FromSeconds(60),
            TestContext.Current.CancellationToken, ttlSeconds);

    public static Task<ReaderResult> CloseAsync(VaultHarness h) =>
        ReaderClient.SendAsync(h.Paths, "close", "", TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);

    /// <summary>Waits until the OS clipboard satisfies <paramref name="matches"/>. Reading the
    /// clipboard is a test-only capability (ClipboardProbe) — the product never reads it.</summary>
    public static async Task<bool> WaitClipboardAsync(Func<string?, bool> matches, double seconds)
    {
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(seconds);
        while (DateTime.UtcNow < deadline)
        {
            if (matches(ClipboardProbe.ReadTextOrNull())) return true;
            await Task.Delay(200, TestContext.Current.CancellationToken);
        }
        return false;
    }

    /// <summary>Closes the reader cleanly so no child holds the harness directory.</summary>
    public static async Task CloseAndKillAsync(VaultHarness h, Process proc)
    {
        if (ReaderProtocol.TryGetLiveSession(h.Paths, out _))
            await CloseAsync(h);
        try { await proc.WaitForExitAsync(TestContext.Current.CancellationToken); }
        catch (OperationCanceledException) { }
        if (!proc.HasExited) proc.Kill(entireProcessTree: true);
    }
}
