using System.Diagnostics;
using System.Text;

namespace KeePassXC.MCP.Tests;

/// <summary>Reads one entry attribute in the clear, from a keepassxc-cli child this class starts
/// itself — the witness the suite did not have: nothing else here can say what a vault actually
/// holds after a merge.
///
/// Deliberately NOT built on the application's keepassxc-cli runner. That class is where the
/// rule "no server-side process holds a decrypted password field" lives, so an assertion about a
/// value crossing the merge must not be measured with it: a mistake in how that class reads an
/// attribute would then sit on both sides of the comparison and cancel out. <see cref="CliProbe"/>
/// says where the binary is; the child is started the way a person at a terminal starts it —
/// <c>show -q -s -a Password</c> (quiet: the database password comes from stdin, not a prompt;
/// show-protected: the field is printed rather than masked; -a: only that attribute, and verified
/// against the real CLI its value is printed with no label), and the value arrives on stdout.
///
/// A witness, not a verdict: it returns what the vault holds and leaves the judgement to the test.</summary>
internal static class VaultValueReader
{
    /// <summary>The attribute exactly as the CLI printed it, with one trailing line terminator taken
    /// off and nothing else touched. "The value crossed intact" is a claim about bytes, so this does
    /// not trim whitespace: a leading space or a changed trailing character has to survive to be
    /// noticed. The terminator is excluded because it is how the CLI ends its output line, not part
    /// of what the vault stores.</summary>
    public static async Task<string> ReadAsync(string dbPath, string password, string? keyfilePath,
        string entryPath, string attribute = "Password")
    {
        var args = new List<string> { "show", "-q", "-s", "-a", attribute };
        if (keyfilePath is not null)
        {
            args.Add("-k");
            args.Add(keyfilePath);
        }
        args.Add(dbPath);
        args.Add(entryPath);

        var psi = new ProcessStartInfo
        {
            FileName = CliProbe.Path,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardOutputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
            StandardInputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
        };
        foreach (var a in args) psi.ArgumentList.Add(a);

        using var proc = Process.Start(psi)!;
        var stdoutTask = proc.StandardOutput.ReadToEndAsync(TestContext.Current.CancellationToken);
        var stderrTask = proc.StandardError.ReadToEndAsync(TestContext.Current.CancellationToken);
        // One "\n", not WriteLine: on Windows that would append CR LF, and a carriage return that
        // the CLI strips from the password line must never become part of what this witness claims.
        proc.StandardInput.Write(password + "\n");
        proc.StandardInput.Flush();
        proc.StandardInput.Close();

        var stdout = await stdoutTask.ConfigureAwait(false);
        var stderr = await stderrTask.ConfigureAwait(false);
        await proc.WaitForExitAsync(TestContext.Current.CancellationToken).ConfigureAwait(false);

        // An unsuccessful read is never returned as an empty string: a missing entry and an empty
        // password are different facts, and a test that confuses them reads a pass out of a failure.
        if (proc.ExitCode != 0)
            throw new InvalidOperationException(
                $"keepassxc-cli show -a {attribute} '{entryPath}' exited {proc.ExitCode}: {stderr.Trim()}");

        return stdout.EndsWith("\r\n", StringComparison.Ordinal) ? stdout[..^2]
            : stdout.EndsWith('\n', StringComparison.Ordinal) ? stdout[..^1]
            : stdout;
    }
}
