using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Text;

namespace KeePassXC.MCP.Tests;

/// <summary>Does this machine have a command that reads its standard input and writes it back?
///
/// That is the witness the F13 tests need: a child whose output can only be the value the reader
/// handed it, so "the value was masked on the way out" is asserted against a real process instead of
/// against a guess. Probed once, by doing the round-trip — never by branching on the OS: `cat` is
/// what a POSIX box has and `findstr /r .` is what a Windows box has, and either can be missing or
/// present on the other.</summary>
internal static class StdinEchoProbe
{
    private static readonly Lazy<(string Command, string[] Args)> Cached = new(Run);

    public static bool Available => Cached.Value.Command.Length > 0;
    public static string Command => Cached.Value.Command;
    public static string[] Args => Cached.Value.Args;

    /// <summary>Is the witness a raw byte echo rather than a line reader? `cat` writes back exactly
    /// the bytes it was given; `findstr` reads LINES and writes its own terminator, so it cannot
    /// tell one line ending from another. Only the first can witness a line-ending contract.</summary>
    public static bool IsRawEcho => string.Equals(Command, "cat", StringComparison.Ordinal);

    /// <summary>How it would be named in a skip message, so a future reader learns what the
    /// environment lacked rather than being told a platform.</summary>
    public static string Why => Available
        ? $"a stdin round-trip was verified with {Command}"
        : "no command on this host reads standard input and echoes it back (tried: cat, findstr)";

    private static (string Command, string[] Args) Run()
    {
        foreach (var candidate in new (string, string[])[] { ("cat", []), ("findstr", ["/r", "."]) })
        {
            if (Echoes(candidate.Item1, candidate.Item2)) return candidate;
        }
        return ("", []);
    }

    private static bool Echoes(string command, string[] args)
    {
        var token = "stdin-probe-" + Guid.NewGuid().ToString("n");
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = command,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
                StandardInputEncoding = new UTF8Encoding(false),
                StandardOutputEncoding = new UTF8Encoding(false),
            };
            foreach (var a in args) psi.ArgumentList.Add(a);
            using var p = new Process { StartInfo = psi };
            if (!p.Start()) return false;

            var stdout = p.StandardOutput.ReadToEndAsync();
            p.StandardInput.WriteLine(token);
            p.StandardInput.Close();
            if (!p.WaitForExit(5_000))
            {
                try { p.Kill(entireProcessTree: true); }
                catch (InvalidOperationException) { }
                return false;
            }
            return stdout.GetAwaiter().GetResult().Contains(token, StringComparison.Ordinal);
        }
        catch (Exception e) when (e is Win32Exception or InvalidOperationException)
        {
            return false; // no such command — try the next candidate
        }
    }
}

/// <summary>Skips (rather than fails) when F13 cannot be driven here: no keepassxc-cli to read the
/// entry password, no terminal to type a permission into, or no command that can receive it.</summary>
internal sealed class RequiresPipeFactAttribute : FactAttribute
{
    public RequiresPipeFactAttribute(
        [CallerFilePath] string? sourceFilePath = null,
        [CallerLineNumber] int sourceLineNumber = -1)
        : base(sourceFilePath, sourceLineNumber)
    {
        if (CliProbe.PathOrNull is null)
            Skip = "keepassxc-cli not available (install KeePassXC or set KEEPASSXC_CLI)";
        else if (!PtyTerminal.Available)
            // Every permission is a keystroke in a real window (INV-G), and this flow has one.
            Skip = "no pseudo-terminal available on this host (ConPTY on Windows, pty on Linux)";
        else if (!StdinEchoProbe.Available)
            Skip = StdinEchoProbe.Why;
    }
}

/// <summary>For the one claim that needs a byte-exact witness: what the child received on stdin,
/// verbatim. A line reader like `findstr` re-terminates the line itself and cannot tell LF from
/// CRLF, so this skips where only a line reader exists — the difference is what is being asserted.</summary>
internal sealed class RequiresRawEchoFactAttribute : FactAttribute
{
    public RequiresRawEchoFactAttribute(
        [CallerFilePath] string? sourceFilePath = null,
        [CallerLineNumber] int sourceLineNumber = -1)
        : base(sourceFilePath, sourceLineNumber)
    {
        if (!StdinEchoProbe.IsRawEcho)
            Skip = "no command here echoes its standard input byte for byte " +
                   $"(this host has: {(StdinEchoProbe.Available ? StdinEchoProbe.Command : "nothing that reads stdin")})";
    }
}
