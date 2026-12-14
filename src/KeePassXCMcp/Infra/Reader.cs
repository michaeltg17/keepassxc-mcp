using System.ComponentModel;
using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace KeePassXCMcp.Infra;

// ---------------------------------------------------------------------------
// The reader session (SPEC.md E1). One master password typed once, in a terminal
// the MCP server can never read. The reader is a separate process (same identity-
// banner pattern as the approver): it holds the password in memory and services
// main-vault READ requests over a small file protocol — never pipes (the server
// must not own any channel through which the password could travel).
// Results are entry metadata only: `keepassxc-cli show` prints Password as
// PROTECTED, and the reader additionally redacts the master password from every
// result as belt-and-braces. Nothing that leaves the reader can carry a secret.
// The one thing that may LEAVE the reader is F6's clipboard copy — and it leaves
// through keepassxc-cli's own process writing to the desktop, never through this
// protocol. The clipboard is write-only: nothing here ever reads it back (INV-F).
// ---------------------------------------------------------------------------

public sealed class ReaderSession
{
    public int Pid { get; set; }
    public DateTimeOffset OpenedAtUtc { get; set; }
    public int IdleMinutes { get; set; }
    /// <summary>Pid of the MCP server that opened this window (0 = human-launched, no
    /// orphan-watch). Not a secret; passed as an argv argument, never as data.</summary>
    public int ServerPid { get; set; }
}

public sealed class ReaderCommand
{
    public string Id { get; set; } = "";
    /// <summary>"search" | "get" | "copy" | "close".</summary>
    public string Op { get; set; } = "";
    public string Arg { get; set; } = "";
    /// <summary>F6 only: clipboard TTL in seconds; 0 = the product default below. Not a secret.</summary>
    public int TtlSeconds { get; set; }
}

public sealed class ReaderResult
{
    public string Id { get; set; } = "";
    public bool Ok { get; set; }
    /// <summary>Metadata for read ops — never a secret. For "copy" it is the TTL actually
    /// applied, as a number, so the tool can tell the truth about when the clipboard clears.</summary>
    public string Output { get; set; } = "";
    public string? Error { get; set; }
}

public static class ReaderProtocol
{
    public const int DefaultIdleMinutes = 10;

    /// <summary>F6 clipboard hygiene (SPEC.md F6 / SECURITY.md inv. 12): the value is for ONE
    /// paste, so it is on the clipboard only briefly. This mirrors keepassxc-cli's own default;
    /// it is passed explicitly so a KeePassXC upgrade cannot silently change our contract.
    /// Raising it later is one line here plus the test that pins it.</summary>
    public const int DefaultClipboardTtlSeconds = 10;

    /// <summary>How long the reader waits to hear back from a `clip` child before calling the
    /// copy good. keepassxc-cli fails fast (≈100 ms) when the entry is missing or no clipboard
    /// exists, and stays alive silently once the value is written — so "still alive" IS the
    /// confirmation, and this window only has to outrun the timer, not outlast it.</summary>
    public static readonly TimeSpan ClipboardConfirmWindow = TimeSpan.FromMilliseconds(1_200);

    internal static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    /// <summary>Atomic write: temp file + move, so a poll never sees a half-written document.</summary>
    public static void WriteAtomic(string path, object value)
    {
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(value, JsonOpts));
        File.Move(tmp, path, overwrite: true);
    }

    public static T? TryReadAtomic<T>(string path) where T : class
    {
        try
        {
            return File.Exists(path) ? JsonSerializer.Deserialize<T>(File.ReadAllText(path), JsonOpts) : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>Session file present AND the recorded pid alive.</summary>
    public static bool TryGetLiveSession(ConfigPaths paths, out ReaderSession session)
    {
        session = ReaderProtocol.TryReadAtomic<ReaderSession>(paths.ReaderSessionFile) ?? new ReaderSession();
        if (session.Pid <= 0) return false;
        try
        {
            var proc = Process.GetProcessById(session.Pid);
            return !proc.HasExited;
        }
        catch (ArgumentException)
        {
            return false; // pid no longer exists
        }
        catch (Win32Exception)
        {
            return false; // process exists but is not accessible — treat as stale
        }
    }
}

/// <summary>The HUMAN side (`keepassxc-mcp reader`), run in a real terminal window.
/// Reads the master password interactively (masked, max 3 attempts — the ls-probe doubles
/// as the credential check), then services the file protocol until close/idle/orphan.</summary>
public static class ReaderRunner
{
    private const int MaxPasswordAttempts = 3;
    private const int PollMs = 200;

    public static async Task<int> RunAsync(VaultConfig cfg, ConfigPaths paths, KeePassCli cli,
        int serverPid = 0, int idleMinutes = ReaderProtocol.DefaultIdleMinutes, CancellationToken ct = default)
    {
        // A reader window is a terminal-only experience; on a pipe this is today's exact text.
        var ui = ConsoleUi.ForStderr();
        // The one thing this window must make unmistakable: it READS, it never writes.
        ui.Line("keepassxc-mcp reader — main-vault read session (reads only; a vault write can never happen here)", Tone.AccentStructural);
        var self = Environment.ProcessPath ?? "";
        ui.Line($"this executable : {self} (v{AppInfo.Version})", Tone.Muted);
        if (self.Length > 0 && File.Exists(self))
        {
            var (selfSha, selfSize) = await Hashing.Sha256FileAsync(self, ct);
            ui.Segments(
                ($"  its sha256    : {selfSha} ({selfSize} B) — ", Tone.Muted),
                ("verify before typing any password", Tone.Accent));
        }
        // Honest capability list — the clipboard line is new with F6, so it is stated up front
        // rather than discovered by surprise at the first copy.
        ui.Line("what this session CAN do : read entry metadata · put one entry's password on your clipboard so it can be pasted", Tone.Muted);
        ui.Line($"                       (the clipboard clears itself after {ReaderProtocol.DefaultClipboardTtlSeconds} s; every copy is logged in this window)", Tone.Muted);
        ui.Line("what it can NEVER do    : write the vault · read your clipboard back", Tone.Muted);
        ui.Line();
        var enterPrompt = "Press Enter in this window to begin (nothing has been read yet): ";
        ui.PromptBox(enterPrompt, "READ session · reads only · no vault write can happen here");
        ApproverConsole.WaitEnter(ui.Rich ? "" : enterPrompt);
        ui.Line($"main vault : {cfg.MainVaultPath}" + (cfg.MainHasKeyfile ? " (+ keyfile)" : " (password only)"), Tone.Muted);

        if (!File.Exists(cfg.MainVaultPath))
        {
            ui.Line($"Main vault not found at {cfg.MainVaultPath}. Nothing to read.", Tone.Error);
            return 1;
        }

        var password = string.Empty;
        for (var attempt = 1; attempt <= MaxPasswordAttempts; attempt++)
        {
            var passwordPrompt = $"Master password for the main vault (attempt {attempt}/{MaxPasswordAttempts}, input hidden): ";
            ui.PromptBox(passwordPrompt, "unlocking READS ONLY · no vault write can happen in this session");
            var entered = ApproverConsole.ReadPassword(ui.Rich ? "" : passwordPrompt);
            if (entered is null)
            {
                ui.Line("Input closed at the password prompt — exiting.", Tone.Warning);
                return 1;
            }
            if (entered.Length == 0)
            {
                ui.Line("Empty password — not tried against the vault.", Tone.Warning);
                continue;
            }
            var probe = await cli.UnlockProbeAsync(cfg.MainVaultPath, entered, cfg.MainKeyfilePath, ct);
            if (probe.Success)
            {
                password = entered;
                break;
            }
            ui.Line("Attempt failed: " + Redact.Apply(probe.FailureSummary, cfg.KnownSecrets), Tone.Error);
        }
        if (password.Length == 0)
        {
            ui.Line($"{MaxPasswordAttempts} password attempts failed — no session opened.", Tone.Error);
            return 1;
        }

        try
        {
            ReaderProtocol.WriteAtomic(paths.ReaderSessionFile, new ReaderSession
            {
                Pid = Environment.ProcessId,
                OpenedAtUtc = DateTimeOffset.UtcNow,
                IdleMinutes = idleMinutes,
                ServerPid = serverPid,
            });
            var openedUtc = DateTimeOffset.UtcNow;
            var readsServed = 0;
            var copies = new ClipboardCopies();
            void SessionSummary()
            {
                // Honest close summary — content the plain output never carried, so it
                // is decoration and lives only on the rich path.
                if (!ui.Rich) return;
                ui.Line();
                using var s = ui.Section("Read session summary");
                s.Kv("duration", $"{(DateTimeOffset.UtcNow - openedUtc):hh\\:mm\\:ss}", 16, Tone.Muted);
                s.Kv("reads served", readsServed.ToString(), 16, readsServed > 0 ? Tone.Success : Tone.Muted);
                s.Kv("vault writes", "0 — this session could not write", 16, Tone.Muted);
                s.Kv("clipboard copies", copies.Total.ToString(), 16, copies.Total > 0 ? Tone.Accent : Tone.Muted);
                if (copies.Total > 0)
                    s.Line("the clipboard is write-only: this session never read it back", Tone.Muted);
            }

            ui.Line($"Reader session open (idle timeout {idleMinutes} min" +
                (serverPid > 0 ? $", closes if server pid {serverPid} exits" : "") + "). Ctrl+C closes it.", Tone.Success);
            ui.Line("A clipboard copy is a real thing that happens to your desktop — every copy and every timer clear is logged here.", Tone.Muted);

            var lastActivity = DateTimeOffset.UtcNow;
            while (!ct.IsCancellationRequested)
            {
                await Task.Delay(PollMs, ct);
                copies.Reap(ui); // notices the timers that fired and says so in the window

                if (File.Exists(paths.ReaderCommandFile))
                {
                    lastActivity = DateTimeOffset.UtcNow;
                    var cmd = ReaderProtocol.TryReadAtomic<ReaderCommand>(paths.ReaderCommandFile);
                    File.Delete(paths.ReaderCommandFile);
                    if (cmd is null || string.IsNullOrEmpty(cmd.Id)) continue;

                    if (cmd.Op == "close")
                    {
                        ReaderProtocol.WriteAtomic(paths.ReaderResultFile, new ReaderResult { Id = cmd.Id, Ok = true, Output = "closed" });
                        ui.Line("Closed by request.", Tone.Success);
                        SessionSummary();
                        return 0;
                    }

                    var result = await ServiceAsync(cfg, cli, password, cmd, copies, ui, ct);
                    if (cmd.Op != "copy") readsServed++;
                    ReaderProtocol.WriteAtomic(paths.ReaderResultFile, result);
                    continue;
                }

                if (DateTimeOffset.UtcNow - lastActivity > TimeSpan.FromMinutes(idleMinutes))
                {
                    ui.Line($"Idle for {idleMinutes} minutes — closing the reader session.", Tone.Warning);
                    SessionSummary();
                    return 0;
                }
                if (serverPid > 0 && !ProcessAlive(serverPid))
                {
                    ui.Line($"Server pid {serverPid} is gone — closing the reader session (orphan guard).", Tone.Warning);
                    SessionSummary();
                    return 0;
                }
            }
            return 0;
        }
        catch (OperationCanceledException)
        {
            return 0;
        }
        finally
        {
            if (File.Exists(paths.ReaderSessionFile))
            {
                var owned = ReaderProtocol.TryReadAtomic<ReaderSession>(paths.ReaderSessionFile)?.Pid == Environment.ProcessId;
                if (owned) File.Delete(paths.ReaderSessionFile);
            }
            password = string.Empty;
        }
    }

    private static async Task<ReaderResult> ServiceAsync(VaultConfig cfg, KeePassCli cli, string password, ReaderCommand cmd,
        ClipboardCopies copies, ConsoleUi ui, CancellationToken ct)
    {
        try
        {
            switch (cmd.Op)
            {
                case "search":
                {
                    var search = await cli.SearchAsync(cfg.MainVaultPath, password, cfg.MainKeyfilePath, cmd.Arg, ct);
                    var paths = search.StdOut
                        .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                        .Select(p => p.TrimStart('/'));
                    return Done(cmd, string.Join("\n", paths), password);
                }
                case "get":
                {
                    var show = await cli.ShowAsync(cfg.MainVaultPath, password, cfg.MainKeyfilePath, cmd.Arg, ct: ct);
                    return Done(cmd, show.StdOut, password);
                }
                case "copy":
                {
                    // F6 — the value goes to the desktop inside keepassxc-cli's own process. It
                    // never enters this protocol, and the result carries only the TTL applied.
                    var ttl = cmd.TtlSeconds > 0 ? cmd.TtlSeconds : ReaderProtocol.DefaultClipboardTtlSeconds;
                    copies.StopLive(ui); // one timer at a time: an older one would wipe this value early
                    var child = cli.StartClipboardCopy(cfg.MainVaultPath, password, cfg.MainKeyfilePath, cmd.Arg, ttl);

                    // Do not await the timer (that would freeze the session for the whole TTL).
                    // The child fails within ~100 ms if the entry is missing or no clipboard
                    // exists; being alive past the confirm window means the value IS written.
                    var deadline = DateTime.UtcNow + ReaderProtocol.ClipboardConfirmWindow;
                    while (DateTime.UtcNow < deadline)
                    {
                        await Task.Delay(100, ct);
                        if (child.HasExited) break;
                    }
                    if (child.Failed)
                    {
                        var why = await child.FailureAsync();
                        child.DisposeQuietly();
                        return new ReaderResult { Id = cmd.Id, Ok = false, Error = Redact.Apply("keepassxc-cli clip: " + why, [password, .. cfg.KnownSecrets]) };
                    }
                    copies.Track(child, cmd.Arg, ttl, ui);
                    return new ReaderResult { Id = cmd.Id, Ok = true, Output = ttl.ToString() };
                }
                default:
                    return new ReaderResult { Id = cmd.Id, Ok = false, Error = $"unknown op '{cmd.Op}'" };
            }
        }
        catch (KeePassCliException ex)
        {
            return new ReaderResult { Id = cmd.Id, Ok = false, Error = Redact.Apply(ex.Message, [password, .. cfg.KnownSecrets]) };
        }
    }

    /// <summary>The `clip` children this session started, plus the honest log for them.
    ///
    /// Every child owns a clear-timer, so only the newest copy may stay alive: a new copy stops
    /// the older one first, otherwise the older timer would wipe the newer value early. Reaping
    /// is how this window learns a timer ended — those log lines are the point of the visibility
    /// design: a human can see whether the paste landed before the clipboard went away (and the
    /// agent is not allowed to find that out by reading the clipboard, INV-F).</summary>
    private sealed class ClipboardCopies
    {
        private readonly record struct Entry(CliChild Child, string Path, int Ttl);

        private readonly List<Entry> _live = [];

        public int Total { get; private set; }

        public void StopLive(ConsoleUi ui)
        {
            if (_live.Count == 0) return;
            foreach (var e in _live)
            {
                e.Child.Stop();
                e.Child.DisposeQuietly();
            }
            _live.Clear();
            ui.Line("clipboard      : stopped the previous copy's timer — the newest copy owns the clipboard now", Tone.Muted);
        }

        public void Track(CliChild child, string entryPath, int ttl, ConsoleUi ui)
        {
            _live.Add(new Entry(child, entryPath, ttl));
            Total++;
            ui.Line($"{DateTime.Now:HH:mm:ss}  clipboard copy : {entryPath} → your clipboard (clears in {ttl} s)", Tone.Accent);
        }

        /// <summary>Notes the timers that have fired. Called on every poll tick, so the window
        /// says "cleared" within a second of the clipboard actually going empty. A copy that
        /// produced output (a failure keepassxc-cli reported late, after we had already answered)
        /// is shown too — a silent failure here would be the one thing a human could not see.</summary>
        public void Reap(ConsoleUi ui)
        {
            for (var i = _live.Count - 1; i >= 0; i--)
            {
                var e = _live[i];
                if (!e.Child.HasExited) continue;
                ui.Line($"{DateTime.Now:HH:mm:ss}  clipboard clear: {e.Path} — the {e.Ttl} s timer ended", Tone.Muted);
                var said = e.Child.OutputIfExited();
                if (said.Length > 0)
                    ui.Line($"                  keepassxc-cli ({e.Child.ExitCodeOrText}): {said}", e.Child.Failed ? Tone.Error : Tone.Warning);
                e.Child.DisposeQuietly();
                _live.RemoveAt(i);
            }
        }
    }

    private static ReaderResult Done(ReaderCommand cmd, string output, string password) => new()
    {
        Id = cmd.Id,
        Ok = true,
        // belt-and-braces: the master password is redacted from every result even though
        // no read path formats it into output in the first place (show masks Password).
        Output = Redact.Apply(output, [password]),
    };

    private static bool ProcessAlive(int pid)
    {
        try
        {
            return !Process.GetProcessById(pid).HasExited;
        }
        catch (Exception e) when (e is ArgumentException or Win32Exception)
        {
            return false;
        }
    }
}
