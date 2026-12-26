using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace KeePassXC.MCP.Tests;

/// <summary>What a keepassxc-cli child answered: its exit code and both output streams, exactly as
/// the child wrote them. A test decides what to make of a non-zero exit; this never throws on one,
/// because "the CLI refused" is often the fact under test.</summary>
internal sealed record TestCliRun(int ExitCode, string StdOut, string StdErr)
{
    public bool Success => ExitCode == 0;

    /// <summary>A failure in one line, for the assertion message of a setup step. Stdin is never
    /// included: the passwords and staged values travel there.</summary>
    public string FailureSummary =>
        $"keepassxc-cli exited {ExitCode}: {Shorten((StdErr.Trim().Length > 0 ? StdErr : StdOut).Trim())}";

    private static string Shorten(string s) => s.Length <= 400 ? s : s[..400] + "…";
}

/// <summary>An entry as one entry's `show` output describes it: what the fields say and which
/// attachments are stored with it. The password is deliberately not modelled — the attribute a test
/// wants in the clear is read by <see cref="VaultValueReader"/>, which says why that is separate.
///
/// This is the test project's own reading of the CLI's text output (#95). The application parses the
/// same output for its agent-facing reads; two readers of one external format is the point — a change
/// in what keepassxc-cli prints has to be noticed by both, and a test that reused the product's
/// parser would agree with a wrong answer.</summary>
internal sealed record TestShowOutput(
    string Title,
    string Notes,
    IReadOnlyList<TestAttachment> Attachments,
    string Uuid = "",
    string UserName = "",
    string Url = "");

/// <summary>One attachment as the `Attachments:` block lists it: name and stored size in bytes.</summary>
internal sealed record TestAttachment(string Name, long SizeBytes);

/// <summary>Runs keepassxc-cli as a child process THIS test starts, with the argv spelled out here.
///
/// This is the harness's own copy of that process boundary, not the application's runner (#95): the
/// suite's fixtures (entries in a sandbox vault) and the suite's witnesses (what a vault really holds
/// afterwards) must not be measured with the class whose behaviour is under test. The same reasoning
/// is already in <see cref="VaultValueReader"/>, which refuses to use the application's reader for a
/// value that crossed a merge.
///
/// Every password and every staged value goes in on standard input, never in argv — the same rule the
/// product follows, restated here because a test that broke it would be testing a call the product
/// never makes. Output is read as UTF-8 on both platforms, as the product asks for it.
///
/// The method names are the CLI's own verbs where one exists, so reading a test says what argv ran.
/// Two helpers are named for what they do rather than for a verb, because the CLI has no single verb
/// for them: <see cref="EnsureGroupAsync"/> (mkdir has no -p) and <see cref="EntryPathsAsync"/>
/// (`ls -q -R -f` minus its group lines and its empty-group sentinel).</summary>
internal sealed partial class TestCli(string exePath)
{
    public string ExePath { get; } = exePath;

    /// <summary>One child, its argv and (when given) the lines it is fed on stdin, then both pipes
    /// drained. The lines are written with a line terminator because that is how the CLI ends a
    /// prompt answer; the value itself is never trimmed or re-encoded here.</summary>
    public async Task<TestCliRun> RunAsync(
        IReadOnlyList<string> argv,
        IReadOnlyList<string>? stdinLines = null)
    {
        var ct = TestContext.Current.CancellationToken;
        var psi = new ProcessStartInfo
        {
            FileName = ExePath,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = stdinLines is not null,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardOutputEncoding = new UTF8Encoding(false),
            StandardErrorEncoding = new UTF8Encoding(false),
        };
        if (stdinLines is not null) psi.StandardInputEncoding = new UTF8Encoding(false);
        foreach (var a in argv) psi.ArgumentList.Add(a);

        using var proc = Process.Start(psi)
            ?? throw new InvalidOperationException($"could not start '{ExePath}'");

        var stdoutTask = proc.StandardOutput.ReadToEndAsync(ct);
        var stderrTask = proc.StandardError.ReadToEndAsync(ct);
        if (stdinLines is not null)
        {
            foreach (var line in stdinLines)
                await proc.StandardInput.WriteLineAsync(line).ConfigureAwait(false);
            await proc.StandardInput.FlushAsync(ct).ConfigureAwait(false);
            proc.StandardInput.Close();
        }

        var stdout = await stdoutTask.ConfigureAwait(false);
        var stderr = await stderrTask.ConfigureAwait(false);
        await proc.WaitForExitAsync(ct).ConfigureAwait(false);
        return new TestCliRun(proc.ExitCode, stdout, stderr);
    }

    // ---- the CLI's own verbs, as argv -------------------------------------

    /// <summary>`db-create -p`: kdbx cannot have neither a password nor a keyfile, so a password is
    /// format-mandatory, and the CLI asks for it twice. Throws when the database was not created: a
    /// fixture with no vault is not a test, and the next call's failure would not say so.</summary>
    public async Task<TestCliRun> DbCreateAsync(string dbPath, string password, string? keyfilePath = null)
    {
        var args = new List<string> { "db-create", "-p" };
        if (keyfilePath is not null) { args.Add("--set-key-file"); args.Add(keyfilePath); }
        args.Add(dbPath);
        var result = await RunAsync(args, [password, password]).ConfigureAwait(false);
        if (!result.Success)
            throw new InvalidOperationException($"db-create {dbPath}: {result.FailureSummary}");
        return result;
    }

    /// <summary>`mkdir -q` for one path segment at a time — keepassxc-cli has no -p, so a nested
    /// group is created level by level, and "already exists" is not a failure.</summary>
    public async Task EnsureGroupAsync(string dbPath, string password, string? keyfilePath, string group)
    {
        var current = new StringBuilder();
        foreach (var segment in group.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            if (current.Length > 0) current.Append('/');
            current.Append(segment);
            var path = current.ToString();
            var result = await RunAsync(
                WithKeyfile(["mkdir", "-q"], keyfilePath).Concat([dbPath, path]).ToList(),
                [password]).ConfigureAwait(false);
            if (!result.Success && !result.StdErr.Contains("already exists", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException($"mkdir {path}: {result.FailureSummary}");
        }
    }

    /// <summary>`add -q --notes` — an entry with no password of its own.</summary>
    public Task<TestCliRun> AddEntryAsync(string dbPath, string password, string? keyfilePath, string entryPath, string notes)
        => RunAsync(WithKeyfile(["add", "-q"], keyfilePath).Concat([dbPath, entryPath, "--notes", notes]).ToList(), [password]);

    /// <summary>`add -q -p` — the entry's own value comes from stdin (db password, value, repeat),
    /// so it never appears in argv.</summary>
    public Task<TestCliRun> AddWithValueAsync(
        string dbPath, string password, string? keyfilePath, string entryPath, string entryValue,
        string? notes, string? username, string? url)
    {
        var args = new List<string> { "add", "-q", "-p" };
        if (!string.IsNullOrEmpty(notes)) { args.Add("--notes"); args.Add(notes); }
        if (!string.IsNullOrEmpty(username)) { args.Add("-u"); args.Add(username); }
        if (!string.IsNullOrEmpty(url)) { args.Add("--url"); args.Add(url); }
        return RunAsync(WithKeyfile(args, keyfilePath).Concat([dbPath, entryPath]).ToList(),
            [password, entryValue, entryValue]);
    }

    /// <summary>`rm -q` — kdbx sends a deleted entry to the database's Recycle Bin.</summary>
    public Task<TestCliRun> RemoveEntryAsync(string dbPath, string password, string? keyfilePath, string entryPath)
        => RunAsync(WithKeyfile(["rm", "-q"], keyfilePath).Concat([dbPath, entryPath]).ToList(), [password]);

    /// <summary>`rmdir -q` — removes a group with its entries.</summary>
    public Task<TestCliRun> RemoveGroupAsync(string dbPath, string password, string? keyfilePath, string group)
        => RunAsync(WithKeyfile(["rmdir", "-q"], keyfilePath).Concat([dbPath, group]).ToList(), [password]);

    /// <summary>`edit -q --notes`.</summary>
    public Task<TestCliRun> EditNotesAsync(string dbPath, string password, string? keyfilePath, string entryPath, string notes)
        => RunAsync(WithKeyfile(["edit", "-q"], keyfilePath).Concat([dbPath, entryPath, "--notes", notes]).ToList(), [password]);

    /// <summary>`attachment-import -q -f`.</summary>
    public Task<TestCliRun> ImportAttachmentAsync(
        string dbPath, string password, string? keyfilePath, string entryPath, string attachmentName, string sourceFile)
        => RunAsync(WithKeyfile(["attachment-import", "-q", "-f"], keyfilePath)
            .Concat([dbPath, entryPath, attachmentName, sourceFile]).ToList(), [password]);

    /// <summary>`attachment-export -q` — writes the stored bytes to a file on disk.</summary>
    public Task<TestCliRun> ExportAttachmentAsync(
        string dbPath, string password, string? keyfilePath, string entryPath, string attachmentName, string outFile)
        => RunAsync(WithKeyfile(["attachment-export", "-q"], keyfilePath)
            .Concat([dbPath, entryPath, attachmentName, outFile]).ToList(), [password]);

    /// <summary>`show -q --show-attachments`. Throws on a non-zero exit: a caller asking to see an
    /// entry means to read it.</summary>
    public async Task<TestCliRun> ShowAsync(string dbPath, string password, string? keyfilePath, string entryPath)
    {
        var result = await ShowRawAsync(dbPath, password, keyfilePath, entryPath).ConfigureAwait(false);
        if (!result.Success)
            throw new InvalidOperationException($"show {entryPath}: {result.FailureSummary}");
        return result;
    }

    /// <summary>The same `show`, unanswered-for: "is this entry there?" is a question with a no.</summary>
    public Task<TestCliRun> ShowRawAsync(string dbPath, string password, string? keyfilePath, string entryPath)
        => RunAsync(WithKeyfile(["show", "-q", "--show-attachments"], keyfilePath)
            .Concat([dbPath, entryPath]).ToList(), [password]);

    /// <summary>`search -q` — one path per line, and no attribute values.</summary>
    public Task<TestCliRun> SearchAsync(string dbPath, string password, string? keyfilePath, string term)
        => RunAsync(WithKeyfile(["search", "-q"], keyfilePath).Concat([dbPath, term]).ToList(), [password]);

    /// <summary>`merge` / `merge --dry-run`. The CLI asks for the target's password first and the
    /// source's second. No `-q`: the diff is what a person reviews in the promotion window.</summary>
    public Task<TestCliRun> MergeAsync(
        string targetPath, string targetPassword, string? targetKeyfilePath,
        string sourcePath, string sourcePassword, bool dryRun)
    {
        var args = new List<string> { "merge" };
        if (dryRun) args.Add("--dry-run");
        if (targetKeyfilePath is not null) { args.Add("-k"); args.Add(targetKeyfilePath); }
        args.Add(targetPath);
        args.Add(sourcePath);
        return RunAsync(args, [targetPassword, sourcePassword]);
    }

    // ---- two views of `ls`, because that output needs reading --------------

    /// <summary>`ls -q -R -f` as lines, unfiltered: group paths end with '/', entry paths do not, and
    /// an empty group prints a `[empty]` sentinel — bare when the database is empty, prefixed with the
    /// group path otherwise.</summary>
    public async Task<IReadOnlyList<string>> TreeLinesAsync(string dbPath, string password, string? keyfilePath)
    {
        var result = await RunAsync(
            WithKeyfile(["ls", "-q", "-R", "-f"], keyfilePath).Concat([dbPath]).ToList(), [password]).ConfigureAwait(false);
        if (!result.Success)
            throw new InvalidOperationException($"ls {dbPath}: {result.FailureSummary}");
        return result.StdOut
            .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToList();
    }

    /// <summary>The entry paths in that listing: not a group line, never an empty-group sentinel.
    /// (The prefixed sentinel was once read as an entry — "Recycle Bin/[empty]" appeared as a staged
    /// entry in the 0.3.0 beta drill.)</summary>
    public async Task<IReadOnlyList<string>> EntryPathsAsync(string dbPath, string password, string? keyfilePath)
    {
        var lines = await TreeLinesAsync(dbPath, password, keyfilePath).ConfigureAwait(false);
        return lines
            .Where(line => !line.EndsWith('/', StringComparison.Ordinal)
                           && !string.Equals(line[(line.LastIndexOf('/', StringComparison.Ordinal) + 1)..], "[empty]",
                               StringComparison.Ordinal))
            .ToList();
    }

    /// <summary>The attachment a vault really stores, hashed from the bytes the CLI writes out — the
    /// suite's own check that what a stage receipt promised and what survived a merge are the same file.
    /// The hash is sha256 in lowercase hex, the form the receipt and the sidecar use.</summary>
    public async Task<(string Sha256, long SizeBytes)> HashStoredAttachmentAsync(
        string dbPath, string password, string? keyfilePath, string entryPath, string attachmentName)
    {
        var outPath = Path.Combine(Path.GetTempPath(), "kpxc-mcp-attachment-" + Guid.NewGuid().ToString("N"));
        try
        {
            var exported = await ExportAttachmentAsync(dbPath, password, keyfilePath, entryPath, attachmentName, outPath)
                .ConfigureAwait(false);
            if (!exported.Success)
                throw new InvalidOperationException($"attachment-export {attachmentName}: {exported.FailureSummary}");

            await using var fs = File.OpenRead(outPath);
            var hash = await SHA256.HashDataAsync(fs, TestContext.Current.CancellationToken).ConfigureAwait(false);
            return (Convert.ToHexStringLower(hash), new FileInfo(outPath).Length);
        }
        finally
        {
            try { File.Delete(outPath); } catch (IOException) { }
        }
    }

    // ---- reading `show` ---------------------------------------------------

    [GeneratedRegex(@"^  (?<name>.+) \((?<size>[\d.]+) (?<unit>B|KiB|MiB|GiB|TiB)\)$")]
    private static partial Regex AttachmentLine();

    // A field line ends a multi-line notes block.
    [GeneratedRegex(@"^(UserName|Password|URL|Uuid|Tags):")]
    private static partial Regex FieldMarker();

    /// <summary>Reads one entry's `show` output: Title, UserName, URL, Notes and Uuid are printed as
    /// fields, Password prints as PROTECTED (so it is never in what this returns), and with
    /// `--show-attachments` the stored files are listed under an `Attachments:` header as
    /// `  name (size unit)`.</summary>
    internal static TestShowOutput ParseShow(string showOutput)
    {
        var lines = showOutput.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        var title = "";
        var notes = "";
        var uuid = "";
        var userName = "";
        var url = "";
        var attachments = new List<TestAttachment>();
        var inNotes = false;
        var inAttachments = false;

        foreach (var line in lines)
        {
            if (line.StartsWith("Title: ", StringComparison.Ordinal)) { title = line["Title: ".Length..]; continue; }
            if (line.StartsWith("Notes: ", StringComparison.Ordinal)) { notes = line["Notes: ".Length..]; inNotes = true; inAttachments = false; continue; }
            if (line.StartsWith("Attachments:", StringComparison.Ordinal)) { inNotes = false; inAttachments = true; continue; }
            if (line.StartsWith("Uuid: ", StringComparison.Ordinal)) { uuid = line["Uuid: ".Length..]; continue; }
            if (line.StartsWith("UserName: ", StringComparison.Ordinal)) { userName = line["UserName: ".Length..]; continue; }
            if (line.StartsWith("URL: ", StringComparison.Ordinal)) { url = line["URL: ".Length..]; continue; }
            if (line.StartsWith("Password: ", StringComparison.Ordinal)) { continue; }

            if (inNotes)
            {
                // A field line ends the notes; anything else is another line of them.
                if (FieldMarker().IsMatch(line)) { inNotes = false; continue; }
                notes += "\n" + line;
                continue;
            }
            if (inAttachments)
            {
                var m = AttachmentLine().Match(line);
                if (m.Success)
                    attachments.Add(new TestAttachment(m.Groups["name"].Value, ToBytes(m.Groups["size"].Value, m.Groups["unit"].Value)));
            }
        }
        return new TestShowOutput(title, notes.TrimEnd(), attachments, uuid, userName, url);
    }

    private static long ToBytes(string number, string unit) => unit switch
    {
        "B" => (long)double.Parse(number, CultureInfo.InvariantCulture),
        "KiB" => (long)(double.Parse(number, CultureInfo.InvariantCulture) * 1024),
        "MiB" => (long)(double.Parse(number, CultureInfo.InvariantCulture) * 1024 * 1024),
        "GiB" => (long)(double.Parse(number, CultureInfo.InvariantCulture) * 1024 * 1024 * 1024),
        "TiB" => (long)(double.Parse(number, CultureInfo.InvariantCulture) * 1024L * 1024 * 1024 * 1024),
        _ => throw new InvalidOperationException($"unknown size unit {unit}"),
    };

    private static List<string> WithKeyfile(IEnumerable<string> args, string? keyfilePath)
    {
        var list = new List<string>(args);
        if (keyfilePath is not null) { list.Add("-k"); list.Add(keyfilePath); }
        return list;
    }
}
