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
        // The window is accumulated line by line rather than ReadToEnd: a clipboard assertion that
        // fails mid-test needs the reader's words at that moment (keepassxc-cli's late complaint
        // only ever appears there — the product may not read the clipboard, INV-F), not only after
        // the process is gone.
        var tail = new List<string>();
        string Snapshot() { lock (tail) return string.Join("\n", tail); }
        proc.ErrorDataReceived += (_, e) => { if (e.Data is not null) lock (tail) tail.Add(e.Data); };
        proc.BeginErrorReadLine();
        _ = proc.StandardOutput.ReadToEndAsync();
        var window = proc.WaitForExitAsync().ContinueWith(_ => Snapshot());
        proc.StandardInput.WriteLine(VaultHarness.MainPassword);
        foreach (var a in answers ?? [])
            proc.StandardInput.WriteLine(a);
        if (closeStdin) proc.StandardInput.Close();
        // `Window` is the reader's own log — the human-facing half of every clipboard assertion.
        return new ReaderHandle { Proc = proc, Window = window, Tail = Snapshot };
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

        /// <summary>The same window's text as it stands right now, for an assertion that fails while
        /// the reader is still running (the exit log arrives too late to explain a stuck copy).</summary>
        public required Func<string> Tail { get; init; }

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

    /// <summary>Asserts the desktop shows what the reader agreed to copy. When it does not, the
    /// failure carries the reader's own window: the copy request was already accepted at that point,
    /// so the one honest witness of what went wrong afterwards is the log a human would be reading
    /// (the product may never read the clipboard back, INV-F).</summary>
    public static async Task AssertClipboardShowsAsync(
        ReaderHandle reader, Func<string?, bool> matches, string what, double seconds)
    {
        if (await WaitClipboardAsync(matches, seconds)) return;
        // Both halves of the picture: what the desktop held at that moment (empty vs. someone
        // else's value is a different bug), and the reader's own lines about the copy. The values
        // in these tests are throwaway tokens from a harness vault, so naming one here is safe.
        var held = ClipboardProbe.ReadTextOrNull();
        var shown = string.IsNullOrEmpty(held)
            ? "nothing"
            : "'" + (held.Length > 80 ? held[..80] + "…" : held) + "'";
        Assert.Fail($"the desktop clipboard never showed {what} within {seconds:0} s — it held " +
                    $"{shown}.\n{StrayCopyDiagnosis(reader.Proc)}\nthe reader window said:\n{reader.Tail()}");
    }

    /// <summary>One line that says whether a live `clip` child explains what the desktop is doing.
    ///
    /// Worth having because the alternative is reading the product to find this out: a `clip` child
    /// owns the desktop's value while it lives and clears it as it exits, so "the clipboard went
    /// empty a few seconds after a successful copy" is almost always one of these processes ending.
    /// That is the difference between a copy that failed to land and a copy that was cleared by
    /// something the test did not intend — and the failure message is the only place a CI log can
    /// say it.</summary>
    private static string StrayCopyDiagnosis(Process reader)
    {
        var cli = CliProbe.PathOrNull;
        if (cli is null) return "diagnostic   : no keepassxc-cli to look for copy children by.";
        var since = StartedUtc(reader);
        var alive = CopyChildrenAlive(cli, since);
        try
        {
            return alive.Length == 0
                ? "diagnostic   : no keepassxc-cli copy child of this run is alive — the desktop is not " +
                  "being held or cleared by anything this test started."
                : $"diagnostic   : {alive.Length} keepassxc-cli copy child(ren) started since this reader " +
                  "started are still alive — one owns the desktop's value and clears it as it exits; " +
                  "that is what changed the clipboard.";
        }
        finally
        {
            foreach (var p in alive) p.Dispose();
        }
    }

    /// <summary>Closes the reader cleanly so no child holds the harness directory, and leaves no
    /// clipboard work running: see <see cref="WaitNoCopyChildrenAsync"/>.</summary>
    public static async Task CloseAndKillAsync(VaultHarness h, Process proc)
    {
        // Before anything is killed: what counts as "started by this test".
        var since = StartedUtc(proc);
        if (ReaderProtocol.TryGetLiveSession(h.Paths, out _))
            await CloseAsync(h);
        try { await proc.WaitForExitAsync(TestContext.Current.CancellationToken); }
        catch (OperationCanceledException) { }
        if (!proc.HasExited) proc.Kill(entireProcessTree: true);
        await WaitNoCopyChildrenAsync(h, since);
    }

    /// <summary>The keepassxc-cli copy children (`clip`) that started at or after <paramref name="since"/>,
    /// i.e. the ones this test caused. A `clip` child is not a passive timer: while it lives it owns
    /// the desktop's copy of the value and clears it as it exits, so one that outlives its reader
    /// session can wipe what the NEXT test copied — which surfaces as an unrelated test's clipboard
    /// assertion failing seconds after its own copy succeeded. The product ends that copy when its
    /// session closes (Reader.cs, ClipboardCopies.FinishAtSessionEndAsync); this is the harness half
    /// of that promise, so a regression there costs one honest test failure instead of random ones
    /// elsewhere.</summary>
    public static Process[] CopyChildrenAlive(VaultHarness h, DateTime since) =>
        CopyChildrenAlive(h.Cli.ExePath, since);

    /// <summary>By executable, because that is all a process list can tell us: keepassxc-cli
    /// processes started at or after <paramref name="since"/>. In these tests the only such process
    /// is a reader's `clip` child — the harness's own CLI calls happen before the reader starts —
    /// so a hit means a copy timer is still running somewhere.</summary>
    public static Process[] CopyChildrenAlive(string cliExePath, DateTime since)
    {
        var name = Path.GetFileNameWithoutExtension(cliExePath);
        var found = new List<Process>();
        foreach (var p in Process.GetProcessesByName(name))
        {
            try
            {
                if (p.StartTime >= since) found.Add(p);
                else p.Dispose();
            }
            catch (Exception e) when (e is InvalidOperationException or NotSupportedException)
            {
                // Gone between the listing and the read, or not ours to inspect: either way it is
                // not a live child we can wait for.
                p.Dispose();
            }
        }
        return found.ToArray();
    }

    /// <summary>Waits for this test's `clip` children to be gone. Returns how many were still alive
    /// when the wait ran out — cleanup, not an assertion: a leftover is a real defect, but the test
    /// that happens to be cleaning up is the wrong place to fail for it. Copying is asserted in
    /// ClipboardCopyTests, where the claim is actually about the timer.</summary>
    public static async Task<int> WaitNoCopyChildrenAsync(VaultHarness h, DateTime since, double seconds = 20)
    {
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(seconds);
        while (true)
        {
            var alive = CopyChildrenAlive(h, since);
            var left = alive.Length;
            foreach (var p in alive) p.Dispose();
            if (left == 0 || DateTime.UtcNow >= deadline) return left;
            await Task.Delay(200, TestContext.Current.CancellationToken);
        }
    }

    public static DateTime StartedUtc(Process proc)
    {
        try { return proc.StartTime.ToUniversalTime(); }
        catch (Exception) { return DateTime.MinValue; } // already gone: nothing this test started can be alive
    }
}
