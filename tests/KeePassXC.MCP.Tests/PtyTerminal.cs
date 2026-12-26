using System.Runtime.CompilerServices;
using System.Text;
using System.Text.RegularExpressions;
using Porta.Pty;

namespace KeePassXC.MCP.Tests;

/// <summary>Drives the app the way a human does: as the program of a real terminal window, answering
/// its prompts with keystrokes.
///
/// This is not a nicer fixture — it is the only way to reach the code. A child process decides
/// <c>Console.IsInputRedirected</c> from its own stdin handle, so a pipe can only ever reach a
/// line-reader and never the <c>Console.ReadKey</c> loop a person at a window actually uses. A
/// pseudo-terminal (ConPTY on Windows, a POSIX pty on Linux) gives the child a real terminal, so keys
/// arrive as keys: one key with no Enter, echo off while a password is typed.
///
/// Porta.Pty is used rather than hand-rolled ConPTY P/Invoke: CreatePseudoConsole plus the overlapped
/// pipe plumbing (CreateProcess extended-attribute list — error 87 on this host when done by hand) is
/// a spike's worth of platform code, and this library is the tested version of it.
///
/// A terminal has one screen, so everything the child writes comes back interleaved exactly as a human
/// sees it. Assertions here therefore talk about what the window says, not about which stream said it.</summary>
internal static partial class PtyTerminal
{
    // What the app prints before each prompt. A test waits for these before typing, exactly as a
    // person waits to see the question before answering it.
    public const string EnterGate = "Press Enter in this window";
    public const string PasswordPrompt = "Master password for the main vault";
    public const string MergeQuestion = "Merge these";
    public const string SessionOpen = "Reader session open";

    /// <summary>Whether the window renders as a human's terminal does (ANSI cards) or as plain bytes.
    /// Plain is the default: it keeps an assertion about words separate from the drawing, and it is
    /// what the app itself chooses when there is no terminal.</summary>
    internal enum Render { Plain, Rich }

    /// <summary>Probed once per run: can this host create a pty at all? Asked, never assumed — a
    /// Windows runner without a working ConPTY, or a container without a pty, should say so in a skip
    /// reason instead of failing (or pretending) every terminal test.</summary>
    public static bool Available => Probe.Value;

    private static readonly Lazy<bool> Probe = new(() =>
    {
        try
        {
            var options = new PtyOptions
            {
                App = OperatingSystem.IsWindows() ? "cmd.exe" : "/bin/sh",
                CommandLine = OperatingSystem.IsWindows() ? ["/c", "exit 0"] : ["-c", "exit 0"],
                Cwd = Path.GetTempPath(),
                Cols = 40,
                Rows = 10,
            };
            using var pty = PtyProvider.SpawnAsync(options, CancellationToken.None).GetAwaiter().GetResult();
            return pty.WaitForExit(30_000) && pty.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    });

    /// <summary>Starts <c>keepassxc-mcp &lt;verb&gt;</c> as a real terminal window on this harness's
    /// config, and starts collecting everything it writes.</summary>
    public static Task<Window> StartAsync(VaultHarness h, string verb, Render render = Render.Plain,
        string[]? extraArgs = null) =>
        StartAsync(h.Paths.ConfigFile, verb, render, extraArgs);

    /// <summary>Same, for a test that built its own config file instead of a whole vault pair.</summary>
    public static async Task<Window> StartAsync(string configFile, string verb, Render render = Render.Plain,
        string[]? extraArgs = null)
    {
        if (!Available)
            throw new InvalidOperationException("no pseudo-terminal on this host — gate the test with RequiresPtyFact");

        var args = new List<string> { verb };
        if (extraArgs is not null) args.AddRange(extraArgs);

        var connection = await PtyProvider.SpawnAsync(new PtyOptions
        {
            App = VaultHarness.ServerExePath,
            CommandLine = [.. args],
            Cwd = Path.GetDirectoryName(Path.GetFullPath(configFile)) ?? Path.GetTempPath(),
            Cols = 200,   // wide on purpose: nothing a test asserts about gets soft-wrapped away
            Rows = 50,
            InheritEnvironment = true, // the dictionary below adds to the environment, it is not the environment
            Environment = ChildEnvironment(configFile, render),
        }, TestContext.Current.CancellationToken).ConfigureAwait(false);

        return new Window(connection);
    }

    /// <summary>Starts a <c>reader</c> window. Opening its session (typing the master password) is a
    /// separate step, because several tests need to fail before that point on purpose.</summary>
    public static Task<Window> StartReaderAsync(VaultHarness h, Render render = Render.Plain) =>
        StartAsync(h, "reader", render);

    /// <summary>Which of the child's two output streams a redirected-output test sends to a file.</summary>
    internal enum Redirect { Stdout, Stderr }

    /// <summary>Starts <c>keepassxc-mcp &lt;verb&gt;</c> with ONE output stream redirected to a file while
    /// its input stays a real terminal — the shape of <c>keepassxc-mcp reader 2&gt;log.txt</c>, which is
    /// how a person actually gets into the case this measures (#82: a window whose narration went to a file
    /// and is now waiting for a key nobody can see the question behind).
    ///
    /// No amount of piping produces this shape: a pipe on stdin is a different refusal, and a pty alone puts
    /// every stream on one screen. Porta.Pty has no per-handle redirection, so the platform's own shell
    /// performs the redirect — and the child keeps the pty as its console, so
    /// <c>Console.IsInputRedirected</c> is false and only the redirected stream tells a different story.
    /// The redirect is handed over as a one-line script rather than as extra text in the argument list:
    /// measured, a <c>2&gt;</c> inside that argument list does not survive the terminal layer's own quoting
    /// round (cmd answers "The filename, directory name, or volume label syntax is incorrect"), while the
    /// identical line written in a script is parsed as if it had been typed at a prompt.
    ///
    /// Returns the window (its screen is the stream that was NOT redirected) and the path the redirected
    /// stream was written to.</summary>
    public static async Task<(Window Window, string RedirectedFile)> StartRedirectingAsync(
        string configFile, string verb, Redirect to, Render render = Render.Plain)
    {
        if (!Available)
            throw new InvalidOperationException("no pseudo-terminal on this host — gate the test with RequiresPtyFact");

        var dir = Path.GetDirectoryName(Path.GetFullPath(configFile)) ?? Path.GetTempPath();
        var windows = OperatingSystem.IsWindows();
        var target = Path.Combine(dir, "redirected-" + (to == Redirect.Stderr ? "stderr" : "stdout") + ".txt");
        // Quoted paths: a profile path with a space in it is ordinary. None of the paths involved here
        // contain a quote character, so no escaping is needed beyond the quoting itself.
        var script = Path.Combine(dir, windows ? "redirect.cmd" : "redirect.sh");
        File.WriteAllText(script,
            (windows ? "@echo off" + Environment.NewLine : "#!/bin/sh" + Environment.NewLine) +
            "\"" + VaultHarness.ServerExePath + "\" " + verb + " " +
            (to == Redirect.Stderr ? "2>" : "1>") + "\"" + target + "\"" + Environment.NewLine);

        var connection = await PtyProvider.SpawnAsync(new PtyOptions
        {
            App = windows ? "cmd.exe" : "/bin/sh",
            // No hand-written quoting here: this argument is a plain path, and the library quotes it.
            // (Measured: quoting it by hand is what makes cmd see `"C:\…\redirect.cmd"` with literal
            // backslashes and answer "is not recognized as an internal or external command".)
            CommandLine = windows ? ["/c", script] : [script],
            Cwd = dir,
            Cols = 200,
            Rows = 50,
            InheritEnvironment = true,
            Environment = ChildEnvironment(configFile, render),
        }, TestContext.Current.CancellationToken).ConfigureAwait(false);

        return (new Window(connection), target);
    }

    /// <summary>Reads the file a redirected-stream test wrote, once the child has let go of it. A Windows
    /// sharing violation here is a race with the child's own handle, not a finding, so it is retried briefly;
    /// a file that never becomes readable is a finding and says so.</summary>
    public static Task<string> ReadRedirectedFileAsync(string path) => ReadTheRedirectedFileAsync(path, whileRunning: false);

    /// <summary>The same file read while its writer is still running, for the test whose claim is that a live
    /// process put <em>nothing</em> there. The window is left asking in that test on purpose, so a shared read
    /// is the only way to look without ending it.</summary>
    public static Task<string> ReadRedirectedFileWhileRunningAsync(string path) => ReadTheRedirectedFileAsync(path, whileRunning: true);

    private static async Task<string> ReadTheRedirectedFileAsync(string path, bool whileRunning)
    {
        for (var attempt = 0; attempt < 40; attempt++)
        {
            try
            {
                if (whileRunning)
                {
                    using var handle = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                    using var shared = new StreamReader(handle);
                    return await shared.ReadToEndAsync(TestContext.Current.CancellationToken).ConfigureAwait(false);
                }
                return await File.ReadAllTextAsync(path, TestContext.Current.CancellationToken).ConfigureAwait(false);
            }
            catch (IOException)
            {
                await Task.Delay(250, TestContext.Current.CancellationToken).ConfigureAwait(false);
            }
        }
        throw new InvalidOperationException($"the redirected stream at '{path}' was never readable");
    }

    /// <summary>Turns one human answer into the keys that give it: a single key, no Enter — that is the
    /// contract the prompts teach. <c>""</c> is an Enter, which deliberately decides nothing;
    /// <c>&lt;ctrl+c&gt;</c> and <c>&lt;esc&gt;</c> are the other keys a person reaches for.</summary>
    public static string KeyFor(string answer) => answer switch
    {
        "" => "\r",
        "<ctrl+c>" => "\x03",
        "<esc>" => "\x1b",
        _ => answer,
    };

    /// <summary>Ends the shell AND the mode it started — the cleanup a redirected run needs. The pty's pid is
    /// the shell's in that shape, and keepassxc-mcp runs as its child, so closing the window alone can leave a
    /// process holding a temp folder: the failure a test then reports is a cleanup error instead of the
    /// assertion that failed. <c>taskkill /T</c> walks the tree on Windows; on POSIX the pty child is a
    /// process-group leader (forkpty), so a negative pid means "this group". Best effort either way: a window
    /// that already exited has nothing left to end.</summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031:Do not catch general exception types", Justification = "killing a pty shell tree that may already be gone; the pty's own state is what the test observes")]
    public static async Task KillShellTreeAsync(int shellPid)
    {
        var windows = OperatingSystem.IsWindows();
        var psi = new System.Diagnostics.ProcessStartInfo
        {
            FileName = windows ? "taskkill.exe" : "/bin/kill",
            UseShellExecute = false,
            CreateNoWindow = true,
            // taskkill is chatty ("SUCCESS: The process with PID … has been terminated.") and this runs
            // after tests: its words belong nowhere in the suite's output.
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var a in windows ? new[] { "/T", "/F", "/PID", shellPid.ToString() } : ["-KILL", "-" + shellPid])
            psi.ArgumentList.Add(a);
        try
        {
            using var killer = System.Diagnostics.Process.Start(psi);
            if (killer is not null)
            {
                // The handlers, even empty ones, are what make the redirected streams actually drain.
                killer.OutputDataReceived += (_, _) => { };
                killer.ErrorDataReceived += (_, _) => { };
                killer.BeginOutputReadLine();
                killer.BeginErrorReadLine();
                await killer.WaitForExitAsync(TestContext.Current.CancellationToken).ConfigureAwait(false);
            }
        }
        catch (Exception)
        {
            // Nothing to end, or no kill tool on this image: the window's own Dispose is still what ends it.
        }
    }

    private static IDictionary<string, string> ChildEnvironment(string configFile, Render render)
    {
        var env = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            // The window must be on THIS test's config. Inheriting the environment is not enough:
            // the test process does not carry KEEPASSXC_MCP_CONFIG, so a window that is not told
            // falls back to the default config — the user's real vault, in front of a test that
            // thinks it is driving a throwaway one.
            ["KEEPASSXC_MCP_CONFIG"] = configFile,
        };
        if (render == Render.Plain)
            env["NO_COLOR"] = "1"; // a terminal with colour off: the same bytes here and on a runner
        else
        {
            // Forced rich, and NO_COLOR explicitly empty: a person's own NO_COLOR wins over the force
            // flag now (no-color.org), so a suite that is HERE to look at the themed path has to say so
            // in the child's environment rather than hope the developer's shell agrees.
            env["KEEPASSXC_MCP_RICH"] = "1";
            env["NO_COLOR"] = "";
            env["KEEPASSXC_MCP_WIDTH"] = "200";
        }
        return env;
    }

    /// <summary>One live terminal window: keys go in, the whole screen comes back out.</summary>
    internal sealed class Window : IDisposable
    {
        private readonly IPtyConnection _pty;
        private readonly Lock _sync = new();
        private readonly StringBuilder _screen = new();
        private readonly Decoder _utf8 = Encoding.UTF8.GetDecoder();
        private string? _streamEnded;

        internal Window(IPtyConnection pty)
        {
            _pty = pty;
            StartedUtc = DateTime.UtcNow;
            _ = Task.Run(DrainAsync); // the screen must be read continuously or the child blocks on it
        }

        /// <summary>The pid of the process the pty started. For <see cref="StartAsync(string, string, Render, string[])"/> that is
        /// keepassxc-mcp itself; for <c>StartRedirectingAsync</c> it is the shell, and the mode runs as its
        /// child — which is why cleaning up a redirected run ends the whole tree, not this pid.</summary>
        public int Pid => _pty.Pid;
        public bool HasExited => _pty.HasExited;
        public int ExitCode => _pty.ExitCode;

        /// <summary>When this window was started. Used to tell the processes this test caused from
        /// other keepassxc-cli processes on the machine, so a couple of seconds of slack is by design.</summary>
        public DateTime StartedUtc { get; }

        /// <summary>Everything the window has shown so far, control codes left in.</summary>
        public string Screen
        {
            get { lock (_sync) return _screen.ToString(); }
        }

        /// <summary>The same screen as the words a human reads: the drawing (ANSI) removed, the text —
        /// including the mask a password entry drew — kept.</summary>
        public string Text => Undrawn(Screen);

        public async Task PressAsync(string keys)
        {
            var bytes = Encoding.UTF8.GetBytes(keys);
            await _pty.WriterStream.WriteAsync(bytes).ConfigureAwait(false);
            await _pty.WriterStream.FlushAsync().ConfigureAwait(false);
        }

        public Task PressCtrlCAsync() => PressAsync("\x03");

        /// <summary>Ends the window's input: no more keys will ever arrive, so the next read finds the
        /// input path closed. A person gives up with Ctrl+C; this is the other end of the same prompt,
        /// and it is the only way a test can produce it — the app must answer it as a clean no-op
        /// (#66), never as a guess or a crash.</summary>
        public Task CloseInputAsync()
        {
            try
            {
                _pty.WriterStream.Flush();
                _pty.WriterStream.Dispose();
            }
            catch (Exception ex) when (ex is ObjectDisposedException or InvalidOperationException)
            {
                // The window is already gone: the input ended, which is the fact being asked for.
            }
            return Task.CompletedTask;
        }

        /// <summary>Unlocks a read session the way a person at the window does: Enter at the gate, then
        /// the master password typed at the prompt, one key at a time.</summary>
        public async Task OpenReaderSessionAsync(string? password = null)
        {
            await WaitUntilShownAsync(EnterGate, "the reader's Enter gate", 60).ConfigureAwait(false);
            await PressAsync("\r").ConfigureAwait(false);
            await WaitUntilShownAsync(PasswordPrompt, "the master-password prompt", 60).ConfigureAwait(false);
            await PressAsync((password ?? VaultHarness.MainPassword) + "\r").ConfigureAwait(false);
            await WaitUntilShownAsync(SessionOpen, "the open read session", 60).ConfigureAwait(false);
        }

        /// <summary>Drives <c>promote</c> the way the human flow does: Enter at the review gate, the master
        /// password at the prompt, then y or n at the merge question. That order is the flow (#67) — the
        /// window asks the question only after the live dry-run is on screen, so waiting for the question
        /// here is also what proves the diff came before it. Answers false when the window never asked that
        /// question at all (no pending request, a vault file that is not there), rather than waiting for a
        /// question that cannot come.</summary>
        public async Task<bool> OpenPromoteSessionAsync(bool approve = true, string? password = null)
        {
            await WaitUntilShownAsync(EnterGate, "the review gate", 60).ConfigureAwait(false);
            await PressAsync("\r").ConfigureAwait(false);
            if (!await WaitUntilShownOrEndAsync(PasswordPrompt, "the master-password prompt", 60).ConfigureAwait(false)) return false;
            await PressAsync((password ?? VaultHarness.MainPassword) + "\r").ConfigureAwait(false);
            if (!await WaitUntilShownOrEndAsync(MergeQuestion, "the merge question, after the dry-run diff", 60).ConfigureAwait(false)) return false;
            await PressAsync(approve ? "y" : "n").ConfigureAwait(false);
            return true;
        }

        /// <summary>Waits until the window shows what a test is about to answer. Fails with the whole
        /// screen if the window said something else instead or stopped talking: a prompt that never
        /// came is a finding, not a timeout.</summary>
        public Task WaitUntilAsync(Func<string, bool> matches, string what, double seconds = 30) =>
            WaitUntilCoreAsync(matches, what, seconds, throwOnEnd: true, throwOnTimeout: true);

        /// <summary>Like <see cref="WaitUntilAsync"/> but answers false instead of failing, for a prompt
        /// that may legitimately never appear: no pending request means no merge question, a refusal
        /// means no password prompt. "Not shown yet" and "never going to be shown" are different facts,
        /// and a driver that cannot tell them apart either hangs or lies.</summary>
        public Task<bool> WaitUntilOrEndAsync(Func<string, bool> matches, double seconds = 30) =>
            WaitUntilCoreAsync(matches, "a prompt that may not come", seconds, throwOnEnd: false, throwOnTimeout: false);

        public Task WaitUntilShownAsync(string text, string what, double seconds = 30) =>
            WaitUntilAsync(t => t.Contains(text, StringComparison.Ordinal), $"{what} (\"{text}\")", seconds);

        public Task<bool> WaitUntilShownOrEndAsync(string text, string what, double seconds = 30) =>
            WaitUntilCoreAsync(t => t.Contains(text, StringComparison.Ordinal), $"{what} (\"{text}\")", seconds, throwOnEnd: false, throwOnTimeout: false);

        private async Task<bool> WaitUntilCoreAsync(Func<string, bool> matches, string what, double seconds,
            bool throwOnEnd, bool throwOnTimeout)
        {
            var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(seconds);
            while (DateTime.UtcNow < deadline)
            {
                if (matches(Text)) return true;
                if (_streamEnded is not null || _pty.HasExited)
                {
                    if (throwOnEnd) throw new InvalidOperationException($"the window ended before showing {what}:{Describe()}");
                    return false;
                }
                await Task.Delay(100, TestContext.Current.CancellationToken).ConfigureAwait(false);
            }
            if (throwOnTimeout) throw new TimeoutException($"the window never showed {what} in {seconds:0}s:{Describe()}");
            return false;
        }

        public bool WaitForExit(int milliseconds) => _pty.WaitForExit(milliseconds);

        /// <summary>Waits for the window to close, then returns its whole screen — for the tests whose
        /// claim is about what a window said before it went away.</summary>
        public async Task<string> LogAtExitAsync(int milliseconds = 120_000)
        {
            var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(Math.Max(1, milliseconds / 1000));
            while (_streamEnded is null && !_pty.HasExited && DateTime.UtcNow < deadline)
                await Task.Delay(100, TestContext.Current.CancellationToken).ConfigureAwait(false);

            // A pty keeps its screen open until every handle to it is closed, so a grandchild that
            // outlives the window (keepassxc-cli, a detached clipboard helper) can hold it open after
            // the window is gone. The process ending is the fact; the last words are already buffered.
            if (!_pty.HasExited) _pty.WaitForExit(10_000);
            await Task.Delay(150).ConfigureAwait(false);
            return Text;
        }

        [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031:Do not catch general exception types", Justification = "ending a pty process that the case has usually already ended")]
        public void Kill()
        {
            try { _pty.Kill(); } catch { /* already gone */ }
        }

        public void Dispose()
        {
            Kill();
            _pty.Dispose();
        }

        private string Describe() => "\n--- the window said ---\n" + Screen + "\n--- end of window ---";

        [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031:Do not catch general exception types", Justification = "draining the pipes of a process that is exiting; the output is a witness, never a claim")]
        private async Task DrainAsync()
        {
            var bytes = new byte[8192];
            var chars = new char[8192];
            try
            {
                while (true)
                {
                    var read = await _pty.ReaderStream.ReadAsync(bytes).ConfigureAwait(false);
                    if (read <= 0) break;
                    // Decoded with retained state: a UTF-8 sequence split across two reads is still one
                    // character, and a mask or a box-drawing character must not turn into replacement
                    // marks in the text a test asserts against.
                    var decoded = _utf8.GetChars(bytes, 0, read, chars, 0);
                    lock (_sync) _screen.Append(chars, 0, decoded);
                }
            }
            catch (Exception ex)
            {
                lock (_sync) _screen.Append($"\n[the terminal stream closed: {ex.GetType().Name}]\n");
            }

            lock (_sync) _streamEnded = "closed";
        }
    }

    /// <summary>The window's words without the drawing: SGR colours, cursor moves and erase sequences
    /// removed. Only ANSI goes — ordinary control characters stay, so a test can still see (and assert)
    /// what a masked password entry printed.</summary>
    public static string Undrawn(string screen) => Ansi.Replace(screen, "");

    // Compiled with the assembly: this runs on every chunk of a window's output, so the pattern is
    // built once rather than interpreted per read.
    [GeneratedRegex("""\u001B\[[0-?]*[ -/]*[@-~]|\u001B\][^\u0007\u001B]*(\u0007|\u001B\\)|\u001B[@-Z\\]""")]
    private static partial Regex Ansi { get; }
}

/// <summary>Gates a test that needs a real terminal window: keepassxc-cli for the vault work, and a
/// working pty on this host. The reason goes in the skip message, so a machine that cannot run one
/// says so instead of reporting a green run that never reached a prompt.</summary>
internal sealed class RequiresPtyFactAttribute : FactAttribute
{
    public RequiresPtyFactAttribute(
        [CallerFilePath] string? sourceFilePath = null,
        [CallerLineNumber] int sourceLineNumber = -1)
        : base(sourceFilePath, sourceLineNumber)
    {
        if (CliProbe.PathOrNull is null)
            Skip = "keepassxc-cli not available (install KeePassXC or set KEEPASSXC_CLI)";
        else if (!PtyTerminal.Available)
            Skip = "no pseudo-terminal on this host (ConPTY on Windows, pty on Linux)";
    }
}
