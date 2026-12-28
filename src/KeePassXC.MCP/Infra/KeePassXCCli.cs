using System.Diagnostics;
using System.Text;

namespace KeePassXC.MCP.Infra;

internal sealed record CliResult(int ExitCode, string StdOut, string StdErr)
{
    public bool Success => ExitCode == 0;

    /// <summary>Short failure description safe for users/logs (never contains stdin).</summary>
    public string FailureSummary =>
        $"keepassxc-cli exited {ExitCode}: {Shorten(StdErr.Trim().Length > 0 ? StdErr.Trim() : StdOut.Trim())}";

    private static string Shorten(string s) => s.Length <= 400 ? s : s[..400] + "…";
}

internal sealed class KeePassXCCliException(string message) : Exception(message);

/// <summary>A keepassxc-cli child the caller deliberately does NOT wait for.
///
/// `clip` blocks for its whole timeout and clears the clipboard just before it exits, so
/// waiting for it would freeze the reader session for that long and then report an already-
/// empty clipboard. Instead the caller confirms the copy by the child STILL BEING ALIVE: the
/// CLI fails within ~100 ms when the entry is missing or no clipboard exists (verified: exit 1,
/// "All clipping programs failed"), and stays alive quietly once the value is written.
///
/// The reader owns the child until it exits — it holds the reference so nothing finalizes it
/// mid-flight, and stops it when a newer copy takes over the clipboard (otherwise the older
/// timer would clear the newer value early).</summary>
internal sealed class CliChild
{
    private readonly Process _proc;
    private readonly Task<string> _stdoutTask;
    private readonly Task<string> _stderrTask;

    internal CliChild(Process proc, Task<string> stdoutTask, Task<string> stderrTask)
    {
        _proc = proc;
        _stdoutTask = stdoutTask;
        _stderrTask = stderrTask;
    }

    public bool HasExited
    {
        get
        {
            try { return _proc.HasExited; }
            catch (InvalidOperationException) { return false; } // not started (we only make these from StartChild)
        }
    }

    /// <summary>The child finished and reported failure.</summary>
    public bool Failed => HasExited && _proc.ExitCode != 0;

    public string ExitCodeOrText => HasExited ? _proc.ExitCode.ToString() : "still running";

    /// <summary>Short failure text. No secret can travel here: the value stays inside
    /// keepassxc-cli (clipboard) and the master password only goes OUT on stdin. Callers
    /// still redact it like any other agent-facing text.</summary>
    public async Task<string> FailureAsync()
    {
        var text = "";
        try
        {
            text = (await _stderrTask.ConfigureAwait(false)).Trim();
            if (text.Length == 0) text = (await _stdoutTask.ConfigureAwait(false)).Trim();
        }
        catch (Exception e) when (e is IOException or InvalidOperationException) { }
        if (text.Length == 0) text = $"exit {_proc.ExitCode}, no output";
        return text.Length <= 300 ? text : text[..300] + "…";
    }

    /// <summary>Whatever the child printed, once it has exited (empty on a successful copy —
    /// keepassxc-cli prints nothing when the clipboard write worked). Safe to call only after
    /// HasExited: both pipes are drained from the moment the child starts.</summary>
    public string OutputIfExited()
    {
        if (!HasExited) return "";
        var text = "";
        try { text = (_stderrTask.GetAwaiter().GetResult() + "\n" + _stdoutTask.GetAwaiter().GetResult()).Trim(); }
        catch (Exception e) when (e is IOException or InvalidOperationException) { }
        return text.Length <= 300 ? text : text[..300] + "…";
    }

    /// <summary>Ends the clear-timer without touching the clipboard.</summary>
    public void Stop()
    {
        try { if (!_proc.HasExited) _proc.Kill(entireProcessTree: true); }
        catch (Exception e) when (e is InvalidOperationException or NotSupportedException) { }
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031:Do not catch general exception types", Justification = "an exit path: a failed dispose of the clear-timer child has no remedy and must not replace the real exit")]
    public void DisposeQuietly()
    {
        try { _proc.Dispose(); } catch (Exception) { }
    }
}

/// <summary>Password generation profile passed to keepassxc-cli's own generator
/// (`add -g` / `edit -g`). The generator lives in the official binary — this repo
/// holds no password-generation code (the `-L` length maps to keepassxc-cli's range).</summary>
internal sealed record GenProfile(int Length = 32)
{
    public bool Lower { get; init; } = true;
    public bool Upper { get; init; } = true;
    public bool Numeric { get; init; } = true;
    public bool Special { get; init; } = true;
    public bool EveryGroup { get; init; } = true;

    public List<string> ArgFlags()
    {
        // ArgumentException with no parameter name: this record checks its own properties, and MA0015
        // refuses nameof(Length) ("'Length' is not a valid parameter name", measured) because there is
        // no parameter here to name. The message names the field a human has to fix.
        if (Length is < 6 or > 128)
            throw new ArgumentException("length must be between 6 and 128.");
        var flags = new List<string> { "-L", Length.ToString() };
        if (Lower) flags.Add("-l");
        if (Upper) flags.Add("-U");
        if (Numeric) flags.Add("-n");
        if (Special) flags.Add("-s");
        if (!(Lower || Upper || Numeric || Special))
            throw new ArgumentException("at least one character class must be enabled.");
        if (EveryGroup && Lower && Upper && Numeric && Special) flags.Add("--every-group");
        return flags;
    }
}

/// <summary>
/// Process runner for the official keepassxc-cli. All invocation is via argv arrays —
/// never shell strings — and unlock passwords are fed ONLY through stdin, never argv.
/// This repo implements no kdbx crypto; every vault operation is keepassxc-cli's.
/// </summary>
internal sealed class KeePassXCCli(string exePath)
{
    public string ExePath { get; } = exePath;

    public async Task<CliResult> RunAsync(
        IReadOnlyList<string> args,
        IReadOnlyList<string>? stdinLines = null,
        CancellationToken ct = default)
    {
        var psi = BuildStartInfo(args, stdinLines is not null);
        using var proc = new Process { StartInfo = psi };
        if (!proc.Start())
            throw new KeePassXCCliException($"Could not start '{ExePath}'. Is KeePassXC installed? (config key: keepassxcCliPath)");

        var stdoutTask = proc.StandardOutput.ReadToEndAsync(ct);
        var stderrTask = proc.StandardError.ReadToEndAsync(ct);
        if (stdinLines is not null)
        {
            foreach (var line in stdinLines)
                // The async write, not WriteLine: this is the path every vault password and every staged
                // value takes into keepassxc-cli, and a blocking write here holds an orchestrator thread
                // while the child decides whether to read. The flush+close that follow are unchanged, so
                // the child still sees the same bytes in the same order and the same end of stdin.
                await proc.StandardInput.WriteLineAsync(line, ct).ConfigureAwait(false);
            await proc.StandardInput.FlushAsync(ct).ConfigureAwait(false);
            proc.StandardInput.Close();
        }

        var stdout = await stdoutTask.ConfigureAwait(false);
        var stderr = await stderrTask.ConfigureAwait(false);
        await proc.WaitForExitAsync(ct).ConfigureAwait(false);
        return new CliResult(proc.ExitCode, stdout, stderr);
    }

    public async Task<CliResult> RunCheckedAsync(
        IReadOnlyList<string> args,
        IReadOnlyList<string>? stdinLines = null,
        CancellationToken ct = default)
    {
        var result = await RunAsync(args, stdinLines, ct).ConfigureAwait(false);
        if (!result.Success)
            throw new KeePassXCCliException(result.FailureSummary);
        return result;
    }

    // ---- typed wrappers ----------------------------------------------------

    /// <summary>Read-only unlock probe: `ls -q -f` succeeds only with a valid key.
    /// Used by the reader mode to validate the typed master password before going idle.</summary>
    public Task<CliResult> UnlockProbeAsync(string dbPath, string password, string? keyfilePath, CancellationToken ct = default)
        => RunAsync([.. WithKeyfile(["ls", "-q", "-f"], keyfilePath), dbPath], [password], ct);

    /// <summary>`db-create -p &lt;db&gt;` (+ optional keyfile). kdbx cannot have empty password
    /// AND empty keyfile, so the password is format-mandatory. Prompts twice: pw, repeat.</summary>
    public Task<CliResult> DbCreateAsync(string dbPath, string password, string? keyfilePath = null, CancellationToken ct = default)
    {
        var args = new List<string> { "db-create", "-p" };
        if (keyfilePath is not null) { args.Add("--set-key-file"); args.Add(keyfilePath); }
        args.Add(dbPath);
        return RunCheckedAsync(args, [password, password], ct);
    }

    /// <summary>`mkdir` walks one level at a time (keepassxc-cli has no -p): creates each
    /// missing segment of a group path. "already exists" is tolerated.</summary>
    public async Task EnsureGroupAsync(string dbPath, string password, string? keyfilePath, string group, CancellationToken ct = default)
    {
        var segments = group.Split('/', StringSplitOptions.RemoveEmptyEntries);
        var current = new StringBuilder();
        for (var i = 0; i < segments.Length; i++)
        {
            if (current.Length > 0) current.Append('/');
            current.Append(segments[i]);
            var path = current.ToString();
            var result = await RunAsync(
                [.. WithKeyfile(["mkdir", "-q"], keyfilePath), dbPath, path],
                [password], ct).ConfigureAwait(false);
            if (!result.Success && !result.StdErr.Contains("already exists", StringComparison.OrdinalIgnoreCase))
                throw new KeePassXCCliException($"mkdir {path}: {result.FailureSummary}");
        }
    }

    public Task<CliResult> AddEntryAsync(string dbPath, string password, string? keyfilePath, string entryPath, string notes, CancellationToken ct = default)
        => RunAsync([.. WithKeyfile(["add", "-q"], keyfilePath), dbPath, entryPath, "--notes", notes], [password], ct);

    /// <summary>`rm -q` — moves an entry to the database's Recycle Bin (KeePass semantics;
    /// rm on an entry already IN the bin deletes it for good). Password via stdin.</summary>
    public Task<CliResult> RemoveEntryAsync(string dbPath, string password, string? keyfilePath, string entryPath, CancellationToken ct = default)
        => RunAsync([.. WithKeyfile(["rm", "-q"], keyfilePath), dbPath, entryPath], [password], ct);

    /// <summary>`rmdir -q` — removes a group. Verified against the real CLI: it removes the
    /// group WITH its entries (recursive), and exits 1 "Group … not found" when absent —
    /// callers decide whether that is tolerated. Password via stdin.</summary>
    public Task<CliResult> RemoveGroupAsync(string dbPath, string password, string? keyfilePath, string group, CancellationToken ct = default)
        => RunAsync([.. WithKeyfile(["rmdir", "-q"], keyfilePath), dbPath, group], [password], ct);

    public Task<CliResult> EditNotesAsync(string dbPath, string password, string? keyfilePath, string entryPath, string notes, CancellationToken ct = default)
        => RunCheckedAsync([.. WithKeyfile(["edit", "-q"], keyfilePath), dbPath, entryPath, "--notes", notes], [password], ct);

    public Task<CliResult> ImportAttachmentAsync(string dbPath, string password, string? keyfilePath, string entryPath, string attachmentName, string sourceFile, CancellationToken ct = default)
        => RunCheckedAsync([.. WithKeyfile(["attachment-import", "-q", "-f"], keyfilePath), dbPath, entryPath, attachmentName, sourceFile], [password], ct);

    public Task<CliResult> ExportAttachmentAsync(string dbPath, string password, string? keyfilePath, string entryPath, string attachmentName, string outFile, CancellationToken ct = default)
        => RunCheckedAsync([.. WithKeyfile(["attachment-export", "-q"], keyfilePath), dbPath, entryPath, attachmentName, outFile], [password], ct);

    public Task<CliResult> ShowAsync(string dbPath, string password, string? keyfilePath, string entryPath, bool showAttachments = true, CancellationToken ct = default)
        => RunCheckedAsync(ShowArgs(dbPath, keyfilePath, entryPath, showAttachments), [password], ct);

    /// <summary>`show` WITHOUT the checked wrapper — returns the failure for existence probes.</summary>
    public Task<CliResult> ShowRawAsync(string dbPath, string password, string? keyfilePath, string entryPath, bool showAttachments = true, CancellationToken ct = default)
        => RunAsync(ShowArgs(dbPath, keyfilePath, entryPath, showAttachments), [password], ct);

    private static List<string> ShowArgs(string dbPath, string? keyfilePath, string entryPath, bool showAttachments)
    {
        var args = new List<string> { "show", "-q" };
        if (showAttachments) args.Add("--show-attachments");
        if (keyfilePath is not null) { args.Add("-k"); args.Add(keyfilePath); }
        args.Add(dbPath);
        args.Add(entryPath);
        return args;
    }

    /// <summary>`ls -R -f` — flat recursive listing. Groups end with '/', entries don't.
    /// keepassxc-cli prints "[empty]" as a sentinel for empty groups — bare when the whole
    /// database is empty, prefixed with the group path otherwise ("Some Group/[empty]");
    /// neither is an entry, both must never leak into the result (0.3.0 beta drill caught
    /// the prefixed variant being parsed as an entry).</summary>
    public async Task<IReadOnlyList<string>> ListEntryPathsAsync(string dbPath, string password, string? keyfilePath, CancellationToken ct = default)
    {
        var lines = await ListTreeLinesAsync(dbPath, password, keyfilePath, ct).ConfigureAwait(false);
        return [.. lines
            .Where(line => !line.EndsWith('/', StringComparison.Ordinal)
                           && !string.Equals(line[(line.LastIndexOf('/', StringComparison.Ordinal) + 1)..], "[empty]", StringComparison.Ordinal))];
    }

    /// <summary>`ls -q -R -f` as lines, UNFILTERED: group paths end with '/', entry paths don't, and an
    /// empty group prints as a `[empty]` sentinel on its own line or as `Some Group/[empty]`. Verified
    /// against the real CLI: the root group itself is never printed, so every path here is root-relative —
    /// the same path space `mkdir`, `rmdir`, `add` and `rm` take (unlike the `merge` diff, which prints
    /// absolute paths including the root group's name). Everything that is not a group line and not a
    /// sentinel is an entry; the entry-only view is <see cref="ListEntryPathsAsync"/>.</summary>
    public async Task<IReadOnlyList<string>> ListTreeLinesAsync(string dbPath, string password, string? keyfilePath, CancellationToken ct = default)
    {
        var result = await RunCheckedAsync([.. WithKeyfile(["ls", "-q", "-R", "-f"], keyfilePath), dbPath], [password], ct).ConfigureAwait(false);
        return [.. result.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)];
    }

    /// <summary>`search` — path-per-line results (verified format). Never prints secret values.</summary>
    public Task<CliResult> SearchAsync(string dbPath, string password, string? keyfilePath, string term, CancellationToken ct = default)
        => RunCheckedAsync([.. WithKeyfile(["search", "-q"], keyfilePath), dbPath, term], [password], ct);

    /// <summary>`search` without the throw: "no results" is exit 1, and some callers ask on purpose
    /// (a probe for "does this entry exist?"). Verified against the real CLI: the no-results case
    /// prints "No results for that search term." and nothing on stdout; any other non-zero exit is a
    /// real failure (wrong key, unreadable database) and its stderr says so.</summary>
    public Task<CliResult> TrySearchAsync(string dbPath, string password, string? keyfilePath, string term, CancellationToken ct = default)
        => RunAsync([.. WithKeyfile(["search", "-q"], keyfilePath), dbPath, term], [password], ct);

    /// <summary>`add -g` — creates the entry with a password generated INSIDE keepassxc-cli;
    /// the value never enters this process. Entry stays unlocked for readback (db password only).</summary>
    public Task<CliResult> AddGeneratedAsync(string dbPath, string password, string? keyfilePath, string entryPath, GenProfile profile, string? notes, CancellationToken ct = default)
    {
        var args = new List<string> { "add", "-q", "-g" };
        args.AddRange(profile.ArgFlags());
        if (!string.IsNullOrEmpty(notes)) { args.Add("--notes"); args.Add(notes); }
        return RunAsync([.. WithKeyfile(args, keyfilePath), dbPath, entryPath], [password], ct);
    }

    /// <summary>`add -p` — entry password supplied on stdin (db pw, entry pw, repeat).</summary>
    public Task<CliResult> AddWithValueAsync(string dbPath, string password, string? keyfilePath, string entryPath, Secret entryValue, string? notes, string? username, string? url, CancellationToken ct = default)
    {
        var args = new List<string> { "add", "-q", "-p" };
        if (!string.IsNullOrEmpty(notes)) { args.Add("--notes"); args.Add(notes); }
        if (!string.IsNullOrEmpty(username)) { args.Add("-u"); args.Add(username); }
        if (!string.IsNullOrEmpty(url)) { args.Add("--url"); args.Add(url); }
        return RunAsync([.. WithKeyfile(args, keyfilePath), dbPath, entryPath], [password, entryValue.Reveal(), entryValue.Reveal()], ct);
    }

    /// <summary>`edit -p` — replaces the entry password from stdin (db pw, new entry pw, repeat).</summary>
    public Task<CliResult> EditWithValueAsync(string dbPath, string password, string? keyfilePath, string entryPath, Secret entryValue, string? notes, string? username, string? url, CancellationToken ct = default)
    {
        var args = new List<string> { "edit", "-q", "-p" };
        if (notes is not null) { args.Add("--notes"); args.Add(notes); }
        if (!string.IsNullOrEmpty(username)) { args.Add("-u"); args.Add(username); }
        if (!string.IsNullOrEmpty(url)) { args.Add("--url"); args.Add(url); }
        return RunAsync([.. WithKeyfile(args, keyfilePath), dbPath, entryPath], [password, entryValue.Reveal(), entryValue.Reveal()], ct);
    }

    /// <summary>`edit -g` — regenerates the entry password inside keepassxc-cli (rotation).</summary>
    public Task<CliResult> EditGeneratedAsync(string dbPath, string password, string? keyfilePath, string entryPath, GenProfile profile, CancellationToken ct = default)
    {
        var args = new List<string> { "edit", "-q", "-g" };
        args.AddRange(profile.ArgFlags());
        return RunAsync([.. WithKeyfile(args, keyfilePath), dbPath, entryPath], [password], ct);
    }

    /// <summary>F13 — the entry's PASSWORD in clear text (`show -q -s -a Password`), for one purpose:
    /// it becomes the standard input of the command the human just approved (SPEC.md F13, INV-A/INV-H).
    ///
    /// This is the only clear-text value read in the program. The one that used to sit here existed to
    /// fingerprint a value for the provenance sidecar, and that is gone (SECURITY.md invariant 11) —
    /// which is also why there is no general "read any attribute" method any more: a wide reader is an
    /// invitation to put a value in a place the spec does not allow it. What happens with the string
    /// this returns is fixed by its one caller: straight into a child's stdin, output masked on the way
    /// back (ValuePipe), never an argument, never an environment variable, never a tool result.
    ///
    /// The signature has no attribute parameter on purpose: no flow here reads any other field in the
    /// clear, and `show -s` without `-a` would print the whole entry.</summary>
    public async Task<string> ReadPasswordForPipeAsync(string dbPath, string password, string? keyfilePath, string entryPath, CancellationToken ct = default)
    {
        var result = await RunCheckedAsync(
            [.. WithKeyfile(["show", "-q", "-s", "-a", "Password"], keyfilePath), dbPath, entryPath], [password], ct).ConfigureAwait(false);
        return result.StdOut.TrimEnd('\r', '\n');
    }

    /// <summary>F6 — `clip`: keepassxc-cli puts the entry's PASSWORD on the desktop clipboard
    /// and clears it after <paramref name="ttlSeconds"/>. The value never travels our channels:
    /// it is written inside the CLI's own process, stdout/stderr carry none of it, and the master
    /// password only goes OUT, on stdin. Not awaited — see <see cref="CliChild"/>.
    ///
    /// Verified against the real CLI (2.8.0 Windows, 2.7.6 Ubuntu): a non-zero timeout blocks for
    /// the whole timeout and the clipboard is ALREADY cleared when the child exits; timeout 0
    /// returns at once and leaves the value; with no clipboard provider it exits 1 immediately
    /// ("All clipping programs failed"). That fast failure is what makes the liveness check in
    /// ReaderRunner an answer rather than a guess.</summary>
    public CliChild StartClipboardCopy(string dbPath, string password, string? keyfilePath, string entryPath, int ttlSeconds)
    {
        var args = WithKeyfile(["clip", "-q"], keyfilePath);
        args.Add(dbPath);
        args.Add(entryPath);
        args.Add(ttlSeconds.ToString());
        return StartChild(args, [password]);
    }

    /// <summary>The same `clip` call, awaited — used only to END a copy, never to make one. With a
    /// non-zero timeout keepassxc-cli writes the value, waits, clears the clipboard and exits, so a
    /// caller that runs this with ttlSeconds=1 ends whatever the desktop is holding in about a second
    /// and is left with no running child. That is how the reader finishes a copy as its session
    /// closes: the clear stays keepassxc-cli's, which is the only thing in this repo that touches the
    /// desktop clipboard, so no platform branching or clipboard code appears here.</summary>
    public Task<CliResult> FinishClipboardCopyAsync(string dbPath, string password, string? keyfilePath,
        string entryPath, int ttlSeconds, CancellationToken ct = default)
    {
        var args = WithKeyfile(["clip", "-q"], keyfilePath);
        args.Add(dbPath);
        args.Add(entryPath);
        args.Add(ttlSeconds.ToString());
        return RunAsync(args, [password], ct);
    }

    /// <summary>Starts a child and hands back an unawaited handle (both output pipes are drained
    /// into memory so they can never fill and wedge the child). Only flows that own a timer use it.</summary>
    private CliChild StartChild(IReadOnlyList<string> args, IReadOnlyList<string> stdinLines)
    {
        var psi = BuildStartInfo(args, feedsStdin: true);
        var proc = new Process { StartInfo = psi };
        if (!proc.Start())
            throw new KeePassXCCliException($"Could not start '{ExePath}'. Is KeePassXC installed? (config key: keepassxcCliPath)");

        var stdoutTask = proc.StandardOutput.ReadToEndAsync();
        var stderrTask = proc.StandardError.ReadToEndAsync();
        foreach (var line in stdinLines)
            proc.StandardInput.WriteLine(line);
        proc.StandardInput.Flush();
        proc.StandardInput.Close();
        return new CliChild(proc, stdoutTask, stderrTask);
    }

    private ProcessStartInfo BuildStartInfo(IReadOnlyList<string> args, bool feedsStdin)
    {
        var psi = new ProcessStartInfo
        {
            FileName = ExePath,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = feedsStdin,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardOutputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
            StandardErrorEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
        };
        if (feedsStdin) psi.StandardInputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        foreach (var a in args) psi.ArgumentList.Add(a);
        return psi;
    }

    /// <summary>`merge` (or `merge --dry-run`). keepassxc-cli prompts for the MAIN password
    /// first, then the STAGING one — both fed as separate stdin lines. NOTE: no -q here —
    /// `-q` silences the merge diff, which is the human's review surface in promote mode.</summary>
    public Task<CliResult> MergeAsync(string mainPath, string mainPassword, string? mainKeyfilePath, string stagingPath, string stagingPassword, bool dryRun, CancellationToken ct = default)
    {
        var args = new List<string> { "merge" };
        if (dryRun) args.Add("--dry-run");
        if (mainKeyfilePath is not null) { args.Add("-k"); args.Add(mainKeyfilePath); }
        args.Add(mainPath);
        args.Add(stagingPath);
        return RunAsync(args, [mainPassword, stagingPassword], ct);
    }

    public Task<CliResult> VersionAsync(CancellationToken ct = default)
        => RunCheckedAsync(["--version"], ct: ct);

    private static List<string> WithKeyfile(IEnumerable<string> args, string? keyfilePath)
    {
        var list = new List<string>(args);
        if (keyfilePath is not null) { list.Add("-k"); list.Add(keyfilePath); }
        return list;
    }
}
