using System.Diagnostics;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;

namespace KeePassXC.MCP.Tests;

/// <summary>Shared rig for the clipboard flows (F6 + INV-G): a real reader window in a real
/// pseudo-terminal with the master password typed into it, real MCP calls, the real OS clipboard.
///
/// The answers to a copy permission ask (INV-G) are the keys the human presses at those prompts, in
/// order — typed by <see cref="PtyTerminal"/> when each prompt is actually on the screen, which is
/// what a person does. That matters beyond realism: the app has one way to answer a prompt
/// (ApproverConsole reads keystrokes), so this is the only way these flows can be driven at all.</summary>
internal static class ClipboardHarness
{
    public static string Text(CallToolResult result) =>
        string.Join('\n', result.Content.OfType<TextContentBlock>().Select(c => c.Text));

    /// <summary>An MCP client over the real stdio transport, against this harness's config.
    /// <paramref name="extraEnvironment"/> is for tests whose subject is the environment the server was
    /// started with (a console rendering flag, for instance): the protocol channel is the one output that
    /// must be identical either way, and the SDK client is a strict reader — a decorated byte written to
    /// stdout instead of JSON fails the call, which is exactly what such a test wants to know.</summary>
    public static async Task<McpClient> ConnectAsync(
        VaultHarness harness, IDictionary<string, string?>? extraEnvironment = null)
    {
        var environment = new Dictionary<string, string?>(StringComparer.Ordinal) { ["KEEPASSXC_MCP_CONFIG"] = harness.Paths.ConfigFile };
        if (extraEnvironment is not null)
            foreach (var (name, value) in extraEnvironment) environment[name] = value;

        var transport = new StdioClientTransport(new StdioClientTransportOptions
        {
            Name = "keepassxc-mcp",
            Command = VaultHarness.ServerExePath,
            Arguments = ["mcp"],
            EnvironmentVariables = environment,
        });
        return await McpClient.CreateAsync(transport).ConfigureAwait(false);
    }

    /// <summary>A real reader window. <paramref name="answers"/> are the keys the human presses at
    /// copy prompts, in order ("y" = that entry once, "a" = that entry for the session, "n" = refuse,
    /// "" = an Enter that is not an answer, any other letter = a key that is not an answer either);
    /// nothing is typed until the prompt it answers is on the screen, so a stray key cannot be
    /// swallowed by the password prompt or the Enter gate. No answers = nobody is at the window: the
    /// question sits there until the reader's own prompt timeout answers it with "nothing granted".
    ///
    /// Kept synchronous on purpose: the call only waits for the terminal to come up, and every test
    /// that owns a window must be able to create and dispose it on one line — a window left running
    /// holds the built binary and the next build fails confusingly.</summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Usage", "CA2000:Dispose objects before losing scope", Justification = "the window is not lost: ownership moves into ReaderHandle on the next line, and that handle is what every caller disposes")]
    public static ReaderHandle StartReader(VaultHarness h, IReadOnlyList<string>? answers = null)
    {
        // The window belongs to the handle from the moment it is opened: if anything below throws,
        // this call is the only thing that can close it, and a window left open holds the built binary.
        var reader = new ReaderHandle(PtyTerminal.StartReaderAsync(h).GetAwaiter().GetResult());
        try
        {
            reader.AnswerPromptsInBackground(answers ?? []);
            return reader;
        }
        catch
        {
            reader.Dispose();
            throw;
        }
    }

    /// <summary>A test's reader window. Disposable on purpose: a reader left behind by a failing
    /// assertion keeps `serverapp\keepassxc-mcp.exe` locked, and the next build then fails with
    /// MSB3021 ("file is locked by keepassxc-mcp") while tests run against a STALE binary — a
    /// confusing failure that looks like a product bug. Tests still close the reader properly when
    /// they want its exit and its log; Dispose is only the safety net.</summary>
    internal sealed class ReaderHandle : IDisposable
    {
        private Exception? _fault;

        internal ReaderHandle(PtyTerminal.Window window)
        {
            Terminal = window;
        }

        /// <summary>The terminal window itself: press keys, read what it shows.</summary>
        public PtyTerminal.Window Terminal { get; }

        /// <summary>The reader window's text once the window has ended — what the human would have
        /// seen, and the witness every "and the window said so" assertion reads.</summary>
        public Task<string> Window => Terminal.LogAtExitAsync();

        /// <summary>The same text as it stands right now, for an assertion that fails while the
        /// reader is still running (the exit log arrives too late to explain a stuck copy).</summary>
        public string Tail()
        {
            ThrowIfFaulted();
            return Terminal.Text;
        }

        /// <summary>When this window started, for finding the keepassxc-cli copy children it caused.</summary>
        public DateTime StartedUtc => Terminal.StartedUtc;

        public int ExitCode => Terminal.ExitCode;

        public async Task WaitForExitAsync(CancellationToken ct)
        {
            while (!Terminal.WaitForExit(200))
            {
                ct.ThrowIfCancellationRequested();
                await Task.Delay(200, CancellationToken.None).ConfigureAwait(false); // the wait itself is not cancelled:
                                                                                     // the window must be re-polled, not abandoned.
            }
            ThrowIfFaulted();
        }

        /// <summary>Types the answers at the prompts they belong to, on its own thread — the test
        /// proceeds with the protocol half while the "human" is at the window.</summary>
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031:Do not catch general exception types", Justification = "a background answerer for a child's prompts; when it cannot answer, the test fails on the child's own behaviour")]
        internal void AnswerPromptsInBackground(IReadOnlyList<string> answers)
        {
            _ = Task.Run(async () =>
            {
                try
                {
                    await Terminal.OpenReaderSessionAsync().ConfigureAwait(false);
                    var promptsAnswered = PromptsOnScreen(); // the banner and any earlier prompt do not count
                    foreach (var answer in answers)
                    {
                        // Wait for THIS prompt to be drawn before answering it: pressing early would
                        // land in whatever reads next (the password prompt would type it into the
                        // password), and the whole point is that a human answers a question they can see.
                        await Terminal.WaitUntilAsync(_ => PromptsOnScreen() > promptsAnswered,
                            "the copy-permission prompt", 60).ConfigureAwait(false);
                        promptsAnswered = PromptsOnScreen();
                        await Terminal.PressAsync(PtyTerminal.KeyFor(answer)).ConfigureAwait(false);
                    }
                }
                catch (Exception e)
                {
                    _fault = e; // reported at the next checkpoint, so it does not vanish and leave the
                                // test waiting for an answer that will never come.
                }
            });
        }

        /// <summary>How many times a prompt has been drawn. Each ask draws its key line once, and
        /// each key that was not an answer re-draws it — which is exactly the contract being
        /// asserted, and why counting it is the safe way to know a question is open.</summary>
        private int PromptsOnScreen() => Terminal.Text.Split(PromptMarker).Length - 1;

        private const string PromptMarker = "any other key changes nothing";

        /// <summary>An answer that could not be typed is a broken test, and the honest place to say
        /// so is the first point where the test would otherwise hang waiting for it.</summary>
        public void ThrowIfFaulted()
        {
            if (_fault is not null)
                throw new InvalidOperationException("the reader window could not be driven by keystrokes: " +
                                                   _fault.Message, _fault);
        }

        [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031:Do not catch general exception types", Justification = "teardown must not throw over the failure the test just found")]
        public void Dispose()
        {
            try
            {
                Terminal.Kill();
                Terminal.WaitForExit(5_000);
            }
            catch (Exception)
            {
                // A cleanup that fails is not a test failure; the harness directory is disposable.
            }
            finally
            {
                Terminal.Dispose();
            }
        }
    }

    public static async Task WaitSessionOpenAsync(VaultHarness h)
    {
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(30);
        while (!TestProtocol.TryLiveSession(h.Paths, out _) && DateTime.UtcNow < deadline)
            await Task.Delay(200, TestContext.Current.CancellationToken).ConfigureAwait(false);
        TestProtocol.TryLiveSession(h.Paths, out _).Should().BeTrue("reader session never opened");
    }

    public static async Task AddMainEntryAsync(VaultHarness h, string path, string value)
    {
        await h.Cli.EnsureGroupAsync(h.MainPath, VaultHarness.MainPassword, keyfilePath: null, path[..path.LastIndexOf('/', StringComparison.Ordinal)]).ConfigureAwait(false);
        var add = await h.Cli.AddWithValueAsync(h.MainPath, VaultHarness.MainPassword, keyfilePath: null,
            path, value, "clipboard drill", "svc-user", "https://example.test").ConfigureAwait(false);
        add.Success.Should().BeTrue(add.FailureSummary);
    }

    /// <summary>Asks for permission over the exact protocol the tool uses. The human's answer is
    /// typed at the prompt by the window's own keystroke driver, so this must not time out before
    /// the reader's own prompt timeout — that timeout is the product's, not the test's.
    ///
    /// <paramref name="purpose"/> is what the agent says the copy is for (#91). The tool requires it;
    /// the protocol does not, and "" means nothing was stated, which is the shape every prompt test here
    /// was written against — so leaving it out must not change what the window draws.</summary>
    public static Task<TestProtocol.TestAnswer> AskAsync(VaultHarness h, string path, bool reask = false, string purpose = "") =>
        TestProtocol.AskAsync(h.Paths, "copy-allow", path,
            // The window's own consent prompt closes unanswered after 2 minutes; this request has to still be
            // listening when that happens, so it waits a little past the product's timeout, never short of it.
            TimeSpan.FromSeconds(150),
            TestContext.Current.CancellationToken, reask: reask, purpose: purpose);

    public static Task<TestProtocol.TestAnswer> CopyAsync(VaultHarness h, string path, int ttlSeconds = 0) =>
        TestProtocol.AskAsync(h.Paths, "copy", path, TimeSpan.FromSeconds(60),
            TestContext.Current.CancellationToken, ttlSeconds);

    public static Task<TestProtocol.TestAnswer> CloseAsync(VaultHarness h) =>
        TestProtocol.AskAsync(h.Paths, "close", "", TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);

    /// <summary>Waits until the OS clipboard satisfies <paramref name="matches"/>. Reading the
    /// clipboard is a test-only capability (ClipboardProbe) — the product never reads it.</summary>
    public static async Task<bool> WaitClipboardAsync(Func<string?, bool> matches, double seconds)
    {
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(seconds);
        while (DateTime.UtcNow < deadline)
        {
            if (matches(ClipboardProbe.ReadTextOrNull())) return true;
            await Task.Delay(200, TestContext.Current.CancellationToken).ConfigureAwait(false);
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
        if (await WaitClipboardAsync(matches, seconds).ConfigureAwait(false)) return;
        // Both halves of the picture: what the desktop held at that moment (empty vs. someone
        // else's value is a different bug), and the reader's own lines about the copy. The values
        // in these tests are throwaway tokens from a harness vault, so naming one here is safe.
        var held = ClipboardProbe.ReadTextOrNull();
        var shown = string.IsNullOrEmpty(held)
            ? "nothing"
            : "'" + (held.Length > 80 ? held[..80] + "…" : held) + "'";
        // Tail() is not used here on purpose: this message must survive whatever went wrong,
        // including a window that could not be driven at all.
        Assert.Fail($"""
            the desktop clipboard never showed {what} within {seconds:0} s — it held {shown}.
            {StrayCopyDiagnosis(reader.StartedUtc)}
            the reader window said:
            {reader.Terminal.Text}
            """);
    }

    /// <summary>One line that says whether a live `clip` child explains what the desktop is doing.
    ///
    /// Worth having because the alternative is reading the product to find this out: a `clip` child
    /// owns the desktop's value while it lives and clears it as it exits, so "the clipboard went
    /// empty a few seconds after a successful copy" is almost always one of these processes ending.
    /// That is the difference between a copy that failed to land and a copy that was cleared by
    /// something the test did not intend — and the failure message is the only place a CI log can
    /// say it.</summary>
    private static string StrayCopyDiagnosis(DateTime since)
    {
        var cli = CliProbe.PathOrNull;
        if (cli is null) return "diagnostic   : no keepassxc-cli to look for copy children by.";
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
    public static async Task CloseAndKillAsync(VaultHarness h, ReaderHandle reader)
    {
        // Before anything is killed: what counts as "started by this test".
        var since = reader.StartedUtc;
        if (TestProtocol.TryLiveSession(h.Paths, out _))
            await CloseAsync(h).ConfigureAwait(false);
        try { await reader.WaitForExitAsync(TestContext.Current.CancellationToken).ConfigureAwait(false); }
        catch (OperationCanceledException) { }
        if (!reader.Terminal.WaitForExit(0)) reader.Terminal.Kill();
        await WaitNoCopyChildrenAsync(h, since).ConfigureAwait(false);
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
        return [.. found];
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
            await Task.Delay(200, TestContext.Current.CancellationToken).ConfigureAwait(false);
        }
    }
}
