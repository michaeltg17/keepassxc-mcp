using System.ComponentModel;
using System.Diagnostics;
using System.Text;

namespace KeePassXC.MCP.Infra;

/// <summary>What one value-injecting child run produced (SPEC.md F13). Every string here has
/// ALREADY been masked against the injected value (SPEC.md E2 / INV-E) — that can only be done
/// in the process that knows the value, which is the reader, so masking is part of this call and
/// never a later step in the caller.</summary>
internal sealed record PipeOutcome(bool TimedOut, int ExitCode, string StdOut, string StdErr, string? StdinError)
{
    public bool Ran => !TimedOut && StdinError is null;
}

/// <summary>F13 — run ONE command with a vault value on its **standard input**.
///
/// The channel is stdin on purpose, and it is the whole design:
/// - not argv: an argument is visible in the process list, in shell history, in any audit log or
///   crash dump, and in every error message that echoes the command line;
/// - not the environment: on Linux `/proc/&lt;pid&gt;/environ` is readable by that uid (and root) and
///   `ps e` shows it, and the block outlives the value's one use;
/// - stdin: written once, read once by the child, gone when the pipe closes, and it never appears
///   in the process list at all.
///
/// No shell is involved (`ArgumentList`, never a command line string), so nothing here can
/// re-interpret the agent's arguments into a second command, and the value can never be
/// re-read as part of one. There is no shell metacharacter to escape because the value is
/// never placed where a shell would look.</summary>
internal static class ValuePipe
{
    /// <summary>How much of a child's output may travel back. A command that prints a lot is
    /// still answerable; a command that prints a megabyte is not something an agent should
    /// receive, and a long output is where an unmasked value would hide.</summary>
    public const int MaxOutputChars = 4_000;

    /// <summary>The exact bytes a value-injecting child receives on its standard input: the value,
    /// then ONE line feed. Named because it is a contract, not a formatting detail — it is what a tool
    /// reading a secret from stdin (this project's own `stage`, `docker login --password-stdin`, a
    /// script's `read`) parses, and it has to be the same on every platform. Never `WriteLine`:
    /// `Environment.NewLine` is CRLF on Windows, and a consumer that reads a line keeps the carriage
    /// return (measured on the first real use: a command built a JSON body from the value and the API
    /// answered 400, because a raw CR is not legal inside a JSON string).</summary>
    public static string StdinPayload(string value) => value + "\n";

    public static async Task<PipeOutcome> RunAsync(
        string command, IReadOnlyList<string> args, string value, TimeSpan timeout,
        IReadOnlyList<string> otherSecrets, CancellationToken ct = default)
    {
        var psi = StartInfo(command, args);

        using var proc = new Process { StartInfo = psi };
        try
        {
            if (!proc.Start())
                return Masked(new PipeOutcome(TimedOut: false, ExitCode: -1, StdOut: "",
                    StdErr: $"could not start '{command}'", StdinError: null), value, otherSecrets);
        }
        catch (Exception e) when (e is Win32Exception or InvalidOperationException)
        {
            // Win32Exception is what Start() throws for "no such file" on both platforms; this is
            // an ordinary answer to "run this command", not a crash, and the agent has to be able
            // to read it and fix the command.
            return Masked(new PipeOutcome(TimedOut: false, ExitCode: -1, StdOut: "",
                StdErr: $"could not start '{command}': {Shorten(e.Message)}", StdinError: null), value, otherSecrets);
        }

        // Both output pipes are drained from the start: a child that writes more than the OS pipe
        // buffer would otherwise sit blocked in a write and never finish, and the run would look
        // like a timeout when it is a full pipe.
        var stdoutTask = proc.StandardOutput.ReadToEndAsync(ct);
        var stderrTask = proc.StandardError.ReadToEndAsync(ct);

        // One line, then the pipe closes — the same stdin contract as `keepassxc-mcp stage`
        // (SPEC.md F2.1), so a tool that reads a secret from stdin reads ours too. The contract is
        // StdinPayload, named and tested on every platform: a raw echo (`cat`) exists only where a
        // line ending is already LF, so a child alone cannot witness the Windows half of it.
        var stdinError = await WriteValueToStdinAsync(proc.StandardInput, value, ct).ConfigureAwait(false);

        bool timedOut;
        using (var timeoutCts = new CancellationTokenSource(timeout))
        {
            try
            {
                await proc.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
                timedOut = false;
            }
            catch (OperationCanceledException)
            {
                timedOut = true;
                // Kill the whole tree: a command that started children of its own must not leave
                // them holding a copy of the value after the run was called off.
                try { proc.Kill(entireProcessTree: true); }
                catch (InvalidOperationException) { }
            }
        }

        var (stdout, stderr) = await DrainPipesAsync(stdoutTask, stderrTask).ConfigureAwait(false);
        return Masked(new PipeOutcome(timedOut, timedOut ? -1 : proc.ExitCode, stdout, stderr, stdinError),
            value, otherSecrets);
    }

    /// <summary>How the command is started: directly, with no shell, so the command line the human agreed
    /// to is the command that runs (INV-H - a shell would let the agent's string mean something else).
    /// The three streams are UTF-8 without a BOM because the value travels on one of them, and a BOM is
    /// bytes the reading program would have to know about.</summary>
    private static ProcessStartInfo StartInfo(string command, IReadOnlyList<string> args)
    {
        var psi = new ProcessStartInfo
        {
            FileName = command,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardOutputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
            StandardErrorEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
            StandardInputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
        };
        foreach (var a in args) psi.ArgumentList.Add(a);
        return psi;
    }

    /// <summary>Writes the value as one line and closes stdin, in the same order every time: one line,
    /// then the end of the stream, so a command that reads until EOF gets exactly the value
    /// (SPEC.md F2.1). Returns the error to report, or null when the child took the value. The error is
    /// returned and not thrown: a child that never read stdin still ran, and the caller has to say
    /// which of the two happened.</summary>
    private static async Task<string?> WriteValueToStdinAsync(StreamWriter stdin, string value, CancellationToken ct)
    {
        try
        {
            await stdin.WriteAsync(StdinPayload(value).AsMemory(), ct).ConfigureAwait(false);
            await stdin.FlushAsync(ct).ConfigureAwait(false);
            stdin.Close();
            return null;
        }
        catch (IOException e)
        {
            // The child hung up before taking the value (it never read stdin). Naming this is the
            // difference between "the command ran without it" and a silent nothing-happened.
            try { stdin.Close(); } catch (Exception e2) when (e2 is IOException or InvalidOperationException) { }
            return "the command closed its standard input before reading the value: " + Shorten(e.Message);
        }
        catch (InvalidOperationException)
        {
            return "the command had no standard input to write to";
        }
    }

    /// <summary>Waits for the two output pipes to close. They close when the child (or its tree) is gone,
    /// so these complete; bounded anyway so a wedged grandchild holding a handle cannot make the reader
    /// stop answering. A timeout yields empty text, which is what the run actually produced.</summary>
    private static async Task<(string Stdout, string Stderr)> DrainPipesAsync(Task<string> stdoutTask, Task<string> stderrTask)
    {
        var drained = Task.WhenAll(stdoutTask, stderrTask);
        var winner = await Task.WhenAny(drained, Task.Delay(TimeSpan.FromSeconds(5), CancellationToken.None)).ConfigureAwait(false);
        return winner == drained
            ? (await stdoutTask.ConfigureAwait(false), await stderrTask.ConfigureAwait(false))
            : ("", "");
    }

    /// <summary>INV-E: nothing a value-injecting run produced may carry that value. Masking runs
    /// here because this is where the value is known — the caller never sees it, so it could not
    /// do this itself. Best effort by nature (a command may transform the value), which is why the
    /// human reviews the command before it ever runs.</summary>
    private static PipeOutcome Masked(PipeOutcome o, string value, IReadOnlyList<string> otherSecrets)
    {
        var secrets = new List<string> { value };
        secrets.AddRange(otherSecrets);
        return o with
        {
            StdOut = Shorten(Redact.Apply(o.StdOut, secrets)),
            StdErr = Shorten(Redact.Apply(o.StdErr, secrets)),
            StdinError = o.StdinError is null ? null : Shorten(Redact.Apply(o.StdinError, secrets)),
        };
    }

    private static string Shorten(string s) =>
        s.Length <= MaxOutputChars ? s : s[..MaxOutputChars] + $"… ({s.Length - MaxOutputChars} more chars not shown)";

    /// <summary>The exact command as the human reads it in the reader window: name + one quoted
    /// word per argument. Display only — the child is started from the argument list, never from
    /// this string.</summary>
    public static string Display(string command, IReadOnlyList<string> args)
    {
        var sb = new StringBuilder(command);
        foreach (var a in args)
        {
            sb.Append(' ');
            sb.Append(a.Length == 0 || a.Any(c => char.IsWhiteSpace(c) || c is '"' or '\'') ? "\"" + a.Replace("\"", "\\\"", StringComparison.Ordinal) + "\"" : a);
        }
        return sb.ToString();
    }

    /// <summary>The permission key: this entry with THIS exact command (name and every argument,
    /// unquoted and unambiguous). A session permission covers repeating that one command — which is
    /// what a rotation does — and never a different one.</summary>
    public static string KeyOf(string entryPath, string command, IReadOnlyList<string> args) =>
        string.Join("\u0000", [entryPath, command, .. args]);
}
