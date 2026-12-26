using System.Diagnostics;
using System.Runtime.CompilerServices;

namespace KeePassXC.MCP.Tests;

/// <summary>Does this machine have a clipboard keepassxc-cli can actually write to, and can a
/// test read it back? Probed once, by doing a real round-trip on a throwaway database — never
/// by branching on the OS. Verified behaviour: without any clipboard provider `clip` exits 1
/// immediately ("All clipping programs failed"), and it does NOT fail under a headless Linux
/// setup that has Xvfb + xclip (that combination is what CI uses). So the answer is a property
/// of the environment, and only a probe can state it honestly.</summary>
internal static class ClipboardProbe
{
    private static readonly Lazy<(bool Ok, string Why)> Cached = new(Run);

    public static bool Available => Cached.Value.Ok;
    public static string Why => Cached.Value.Why;

    private static (bool Ok, string Why) Run()
    {
        if (CliProbe.PathOrNull is null) return (false, "keepassxc-cli not available");

        var dir = Path.Combine(Path.GetTempPath(), "kpxc-mcp-clipprobe-" + Guid.NewGuid().ToString("N"));
        const string pw = "clip-probe-pw";
        var value = "clip-probe-" + Guid.NewGuid().ToString("N");
        try
        {
            Directory.CreateDirectory(dir);
            var db = Path.Combine(dir, "probe.kdbx");
            var cli = new TestCli(CliProbe.Path);
            cli.DbCreateAsync(db, pw).GetAwaiter().GetResult();
            cli.EnsureGroupAsync(db, pw, keyfilePath: null, "Probe").GetAwaiter().GetResult();
            var add = cli.AddWithValueAsync(db, pw, keyfilePath: null, "Probe/item", value,
                notes: "probe", username: null, url: null)
                .GetAwaiter().GetResult();
            if (!add.Success) return (false, "could not create the probe entry: " + add.FailureSummary);

            // timeout 0 = write and return, no timer (verified) — then read the value back.
            var clip = cli.RunAsync(["clip", "-q", db, "Probe/item", "0"], [pw]).GetAwaiter().GetResult();
            if (!clip.Success) return (false, "keepassxc-cli clip: " + clip.FailureSummary);

            var read = ReadTextOrNull();
            if (!string.Equals(read, value, StringComparison.Ordinal))
                return (false, $"clipboard read-back returned {(string.IsNullOrEmpty(read) ? "nothing" : "a different value")}");

            // Leave the user's clipboard empty rather than holding the probe value. (Testing the
            // clipboard necessarily touches the one shared clipboard — same as the product does.)
            cli.RunAsync(["clip", "-q", db, "Probe/item", "1"], [pw]).GetAwaiter().GetResult();
            return (true, "clipboard write + read-back verified");
        }
        catch (Exception e) when (e is Exception and not OperationCanceledException)
        {
            return (false, e.Message);
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
        }
    }

    /// <summary>Reads the OS clipboard as text, or null when it holds nothing readable.
    ///
    /// TEST-ONLY on purpose: the product never reads the clipboard (SECURITY.md invariant 12),
    /// so there is no read path in src/ to reuse — this exists purely so a test can prove the
    /// value really landed, and really went away.</summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031:Do not catch general exception types", Justification = "the probe reads whichever clipping program this host has; no clipboard is a normal answer (#68)")]
    public static string? ReadTextOrNull()
    {
        string exe;
        var args = new List<string>();
        if (OperatingSystem.IsWindows()) { exe = "powershell.exe"; args.AddRange(["-NoProfile", "-Command", "Get-Clipboard"]); }
        else if (OperatingSystem.IsMacOS()) { exe = "pbpaste"; }
        else { exe = "xclip"; args.AddRange(["-selection", "clipboard", "-o"]); }

        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = exe,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            foreach (var a in args) psi.ArgumentList.Add(a);

            using var proc = Process.Start(psi);
            if (proc is null) return null;
            // A stalled read must cost one poll, not the caller's whole wait window: ReadToEnd has
            // no deadline of its own, and ExitCode throws while the process is still alive (that
            // exception was swallowed below, after burning 5 s of a 5 s assertion window).
            var stdout = proc.StandardOutput.ReadToEndAsync();
            if (!stdout.Wait(2_000) || !proc.WaitForExit(500))
            {
                try { proc.Kill(entireProcessTree: true); } catch (Exception) { }
                return null;
            }
            return proc.ExitCode == 0 ? stdout.Result.Trim('\r', '\n') : null;
        }
        catch (Exception)
        {
            return null; // no reader available on this platform — the fact gates itself off
        }
    }
}

/// <summary>Skips (rather than fails) when this environment has no usable clipboard, no terminal to
/// drive a reader window in, or no keepassxc-cli. The reason goes into the skip message, so a
/// future reader learns what the environment lacked instead of trusting a platform guess.</summary>
internal sealed class RequiresClipboardFactAttribute : FactAttribute
{
    public RequiresClipboardFactAttribute(
        [CallerFilePath] string? sourceFilePath = null,
        [CallerLineNumber] int sourceLineNumber = -1)
        : base(sourceFilePath, sourceLineNumber)
    {
        if (CliProbe.PathOrNull is null)
            Skip = "keepassxc-cli not available (install KeePassXC or set KEEPASSXC_CLI)";
        else if (!PtyTerminal.Available)
            // Every copy permission is granted by keystrokes in a real window now, so a clipboard
            // test needs a terminal as well as a desktop.
            Skip = "no pseudo-terminal available on this host (ConPTY on Windows, pty on Linux)";
        else if (!ClipboardProbe.Available)
            Skip = "no usable clipboard here: " + ClipboardProbe.Why;
    }
}
