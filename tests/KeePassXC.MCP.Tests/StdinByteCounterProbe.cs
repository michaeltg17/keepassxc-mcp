using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Text;

namespace KeePassXC.MCP.Tests;

/// <summary>A child that answers with one number: how many bytes its standard input held, as
/// <c>bytes=&lt;n&gt;</c>.
///
/// This is the witness for the framing contract of a value-injecting run (SPEC.md F13): what the child
/// is given is the value and then exactly ONE byte of line ending. A count states that without repeating
/// the value — a count is not a value, so it may come back in a tool result without breaking the rule
/// that no entry value travels in one (INV-A/INV-E) — and it states it on a host that has no raw echo:
/// a carriage return is a byte, so a payload framed with CRLF counts one more than a payload framed with
/// a line feed, and a payload with no framing counts one less.
///
/// Verified by running the candidate exactly as a value-injecting child is run — standard input
/// redirected, UTF-8, no shell in between — and requiring it to report the length of a payload this
/// probe wrote. A candidate that prints no number, or the wrong number, is not counting what it was
/// handed, and the claim that needs it says so in its skip message instead of assuming a platform.</summary>
internal static class StdinByteCounterProbe
{
    private static readonly Lazy<(string Command, string[] Args)> Cached = new(Run);

    public static bool Available => Cached.Value.Command.Length > 0;
    public static string Command => Cached.Value.Command;
    public static string[] Args => Cached.Value.Args;

    public static string Why => Available
        ? $"a stdin byte count was verified with {Command}"
        : "no command on this host reads all of standard input and reports how many bytes it got";

    private static (string Command, string[] Args) Run()
    {
        foreach (var candidate in new (string, string[])[]
        {
            ("sh", ["-c", "printf 'bytes='; wc -c | tr -d ' '"]),
            ("bash", ["-c", "printf 'bytes='; wc -c | tr -d ' '"]),
            ("powershell", ["-NoProfile", "-Command",
                "$b=0;$s=[Console]::OpenStandardInput();while(($x=$s.ReadByte()) -ge 0){$b++};Write-Output ('bytes=' + $b)"]),
        })
        {
            if (Counts(candidate.Item1, candidate.Item2)) return candidate;
        }
        return ("", []);
    }

    /// <summary>Feeds one known payload and asks for its length back. The payload ends with a line feed —
    /// the framing the contract promises — so the expected answer is the payload's length plus one.</summary>
    private static bool Counts(string command, string[] args)
    {
        var payload = "byte-count-probe-" + Guid.NewGuid().ToString("n");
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
                StandardInputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
                StandardOutputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
            };
            foreach (var a in args) psi.ArgumentList.Add(a);
            using var p = new Process { StartInfo = psi };
            if (!p.Start()) return false;

            var stdout = p.StandardOutput.ReadToEndAsync();
            // One line feed, written rather than WriteLine: this probe is measuring a line ending, so it
            // must not be produced by the platform's default.
            p.StandardInput.Write(payload + "\n");
            p.StandardInput.Close();
            if (!p.WaitForExit(10_000))
            {
                try { p.Kill(entireProcessTree: true); }
                catch (InvalidOperationException) { }
                return false;
            }
            return stdout.GetAwaiter().GetResult().Contains("bytes=" + (payload.Length + 1), StringComparison.Ordinal);
        }
        catch (Exception e) when (e is Win32Exception or InvalidOperationException)
        {
            return false; // no such command here — try the next candidate
        }
    }
}

/// <summary>Skips (rather than fails) when the byte-count witness is not available here, on top of what
/// every F13 case needs: keepassxc-cli to read the entry password, and a terminal to type the permission
/// into.</summary>
internal sealed class RequiresByteCountFactAttribute : FactAttribute
{
    public RequiresByteCountFactAttribute(
        [CallerFilePath] string? sourceFilePath = null,
        [CallerLineNumber] int sourceLineNumber = -1)
        : base(sourceFilePath, sourceLineNumber)
    {
        if (CliProbe.PathOrNull is null)
            Skip = "keepassxc-cli not available (install KeePassXC or set KEEPASSXC_CLI)";
        else if (!PtyTerminal.Available)
            Skip = "no pseudo-terminal available on this host (ConPTY on Windows, pty on Linux)";
        else if (!StdinByteCounterProbe.Available)
            Skip = StdinByteCounterProbe.Why;
    }
}
