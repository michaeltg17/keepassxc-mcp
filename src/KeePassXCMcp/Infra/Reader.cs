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
// And no entry may be copied until the human has allowed THAT entry in THIS session
// (INV-G): the session is what makes a copy possible at all, the per-entry grant is
// what makes it allowed. Grants live in this process only — never on disk, never in
// the session file — so they cannot outlive the session or leak into another one.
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
    /// <summary>"search" | "get" | "copy" | "copy-allow" | "close".</summary>
    public string Op { get; set; } = "";
    public string Arg { get; set; } = "";
    /// <summary>F6 only: clipboard TTL in seconds; 0 = the product default below. Not a secret.</summary>
    public int TtlSeconds { get; set; }
    /// <summary>"copy-allow" only: ask again even if this entry was already decided — the human's
    /// answer then REPLACES the earlier one (that is how a grant is revoked). Never a secret.</summary>
    public bool Reask { get; set; }
}

public sealed class ReaderResult
{
    public string Id { get; set; } = "";
    public bool Ok { get; set; }
    /// <summary>Metadata for read ops — never a secret. For "copy" it is the TTL actually
    /// applied, as a number, so the tool can tell the truth about when the clipboard clears.
    /// For "copy-allow" it is the grant the human gave: see CopyGrantState.</summary>
    public string Output { get; set; } = "";
    public string? Error { get; set; }
}

/// <summary>What one entry may be copied to the clipboard, for this reader session only
/// (SPEC.md INV-G). Names are what the protocol and the tools use, so the wording of a
/// receipt comes from here rather than from three places.</summary>
public enum CopyGrant
{
    /// <summary>Never asked, or a one-time grant already used.</summary>
    None,
    /// <summary>One copy of this entry, and nothing further.</summary>
    Once,
    /// <summary>This entry, as often as the agent needs it, until the session ends.</summary>
    Session,
    /// <summary>The human refused: further copies of this entry are refused without asking again.</summary>
    Denied,
    /// <summary>A one-time grant that has been spent. Only a deliberate re-ask (again:true) opens
    /// the question again — an agent may not quietly reuse a permission that was for one copy.</summary>
    Used,
}

public static class ReaderProtocol
{
    public const int DefaultIdleMinutes = 10;

    /// <summary>Protocol names for <see cref="CopyGrant"/> (also the tool-facing wording).</summary>
    public static string GrantName(CopyGrant g) => g switch
    {
        CopyGrant.Once => "once",
        CopyGrant.Session => "session",
        CopyGrant.Denied => "denied",
        CopyGrant.Used => "used",
        _ => "none",
    };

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

    /// <summary>How long a copy request waits in the window for a human who may be nowhere near
    /// it. No answer is an honest answer: nothing is granted, the session keeps working, and the
    /// agent is told to ask in chat. Only `vault_copy_allow` waits — `vault_copy` never blocks.</summary>
    public static readonly TimeSpan ConsentPromptTimeout = TimeSpan.FromSeconds(120);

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
        // Honest capability list — the clipboard lines are new with F6/INV-G, so they are stated
        // up front rather than discovered by surprise at the first copy.
        ui.Line("what this session CAN do : read entry metadata · put ONE entry's password on your clipboard for a paste", Tone.Muted);
        ui.Line($"                       (only an entry you have allowed, one entry at a time; each copy clears itself after {ReaderProtocol.DefaultClipboardTtlSeconds} s;", Tone.Muted);
        ui.Line("                         every allow, every copy and every clear is logged in this window)", Tone.Muted);
        ui.Line("what it can NEVER do    : write the vault · read your clipboard back · copy any entry you did not allow", Tone.Muted);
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

        // One reader per config, always. Two windows would share one request queue and each hold
        // its OWN copy permissions, so an entry allowed in one could be refused by the other —
        // confusing in a way the human cannot see. Checked before the password prompt, so nobody
        // types a master key into a window that was never going to work.
        if (ReaderProtocol.TryGetLiveSession(paths, out var other))
        {
            ui.Line($"Another reader session is already open (pid {other.Pid}, since {other.OpenedAtUtc.ToLocalTime():HH:mm:ss}) — this window will not open.", Tone.Error);
            ui.Line("Two windows cannot share one request queue, and each holds its own copy permissions; close the other first (Ctrl+C in its window, or vault_reader_close).", Tone.Muted);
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
                ui.Line("The terminal went away at the password prompt — exiting.", Tone.Warning);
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

        // Declared outside the try so the finally below can reach it: no `clip` child of this
        // session may outlive it. See ClipboardCopies.FinishAtSessionEndAsync.
        var copies = new ClipboardCopies();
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
            var consent = new CopyConsent();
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
                s.Kv("copy asks", consent.Prompted.ToString(), 16, Tone.Muted);
                s.Kv("clipboard copies", copies.Total.ToString(), 16, copies.Total > 0 ? Tone.Accent : Tone.Muted);
                // Per entry, and what the human had allowed for it: "2 copies" is only honest
                // next to "you had allowed that entry for the session".
                foreach (var c in consent.Entries())
                    s.Line($"  - {c.Path} ×{c.Copies} · your permission: {consent.Describe(c.Grant)}" +
                        (c.Copies == 0 ? " · never copied" : ""), Tone.Muted);
                if (consent.Entries().Count == 0)
                    s.Line(copies.Total > 0 ? "  - (no per-entry record)" : "  - nothing was allowed, so nothing could be copied", Tone.Muted);
                if (copies.Total > 0)
                    s.Line("the clipboard is write-only: this session never read it back", Tone.Muted);
            }

            ui.Line($"Reader session open (idle timeout {idleMinutes} min" +
                (serverPid > 0 ? $", closes if server pid {serverPid} exits" : "") + "). Ctrl+C closes it.", Tone.Success);
            ui.Line("No entry can be copied to your clipboard until you allow THAT entry — the agent asks, you answer in this window.", Tone.Muted);
            ui.Line("Keys at that prompt: y = this one copy · a = this entry, whole session · n = no · any other key does nothing.", Tone.Muted);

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

                    var result = await ServiceAsync(cfg, cli, password, cmd, copies, consent, ui, ct);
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
            // Last thing the session does, on EVERY exit (close, idle, orphan guard, Ctrl+C): no
            // `clip` child of this session may still be running when it goes. Stopping them here is
            // what keeps the window's promise true — every copy and every clear either happened while
            // this window was open to say so, or is finished here, before the window closes.
            await copies.FinishAtSessionEndAsync(cli, cfg, password, ui);
            if (File.Exists(paths.ReaderSessionFile))
            {
                var owned = ReaderProtocol.TryReadAtomic<ReaderSession>(paths.ReaderSessionFile)?.Pid == Environment.ProcessId;
                if (owned) File.Delete(paths.ReaderSessionFile);
            }
            password = string.Empty;
        }
    }

    private static async Task<ReaderResult> ServiceAsync(VaultConfig cfg, KeePassCli cli, string password, ReaderCommand cmd,
        ClipboardCopies copies, CopyConsent consent, ConsoleUi ui, CancellationToken ct)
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
                case "copy-allow":
                {
                    // INV-G — the human's decision about ONE entry. Asking is the only flow that
                    // waits for a keystroke, and the agent chooses when to ask, so it can ask
                    // before it plans the paste instead of blocking in the middle of a task.
                    var path = CopyConsent.Key(cmd.Arg);
                    if (path.Length == 0)
                        return new ReaderResult { Id = cmd.Id, Ok = false, Error = "no entry path given" };

                    var existing = consent.Of(path);
                    // INV-G: an answer that is STILL GOOD is never asked again. A yes — one copy, or
                    // the whole session — stands whether or not the agent passes again:true, because
                    // re-asking a human who already said yes could only interrupt them to widen or
                    // narrow a decision they made. What a deliberate re-ask CAN revisit is a no (the
                    // human reconsidering) and a spent one-time permission (a new copy is a new
                    // decision). Both still show up in the window, so the record stays complete.
                    var revisit = cmd.Reask && existing is CopyGrant.Denied or CopyGrant.Used;
                    if (existing != CopyGrant.None && !revisit)
                    {
                        // Checking, or asking again about an entry that is already allowed: no prompt
                        // either way. The window logs it, so "the agent asked twice" is still visible.
                        ui.Line($"{DateTime.Now:HH:mm:ss}  clipboard check: '{path}' — {consent.Describe(existing)}{(cmd.Reask ? " (asked again — your earlier answer stands)" : " (not asked again)")}", Tone.Muted);
                        return new ReaderResult { Id = cmd.Id, Ok = true, Output = ReaderProtocol.GrantName(existing) };
                    }

                    // Do not ask about something that does not exist — a human should never be
                    // prompted to approve a typo, and the path they approve should be the real one.
                    // Validated with `search` (the same way the agent got the path from
                    // vault_search), NOT with `show`: `clip` resolves paths the way search prints
                    // them, so a stricter check here would reject entries that copy fine.
                    var leaf = path.Contains('/') ? path[(path.LastIndexOf('/') + 1)..] : path;
                    var probe = await cli.TrySearchAsync(cfg.MainVaultPath, password, cfg.MainKeyfilePath, leaf, ct);
                    var candidates = probe.StdOut
                        .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                        .Select(p => p.TrimStart('/')).ToList();
                    // Verified against the real CLI: "no results" is exit 1 with
                    // "No results for that search term." — an ordinary answer, not a failure. Any
                    // other non-zero exit IS one (wrong key, unreadable file), and must never be
                    // reported as "no such entry", or the agent goes chasing a path that was fine.
                    if (!probe.Success && candidates.Count == 0
                        && !probe.StdErr.Contains("No results for that search term", StringComparison.OrdinalIgnoreCase))
                        return new ReaderResult
                        {
                            Id = cmd.Id, Ok = false,
                            Error = Redact.Apply("keepassxc-cli search: " + probe.FailureSummary, [password, .. cfg.KnownSecrets]),
                        };
                    if (!candidates.Contains(path, StringComparer.Ordinal))
                        return new ReaderResult
                        {
                            Id = cmd.Id, Ok = false,
                            Error = Redact.Apply($"no entry at that path — {(candidates.Count == 0 ? $"nothing named '{leaf}' was found" : "close names: " + string.Join(", ", candidates.Take(3)))}",
                                [password, .. cfg.KnownSecrets]),
                        };

                    var ttl = ReaderProtocol.DefaultClipboardTtlSeconds;
                    // Two states can be prompted a second time: a no, and a one-time permission that
                    // is already spent. The prompt names that state, so a human can see what their
                    // key replaces instead of reading every prompt as a fresh request. (A yes is
                    // never re-asked at all — see above.)
                    var now = consent.CurrentAnswer(existing);
                    // Three explicit keys, and nothing else answers. Enter, Esc or a stray letter must
                    // never record a refusal — a denial is sticky, so only y / a / n may decide. These
                    // words are the contract: the same on every surface (prompt, repeat hint, tool
                    // description, docs).
                    var keys = "y = just this one copy · a = this entry, whole session · n = " +
                               (existing == CopyGrant.Denied ? "still no" : "no");
                    var keysLine = $"[{keys} · any other key changes nothing]";
                    var plain = $"\nCopy the password for '{path}'?\n" +
                                (now.Length == 0 ? "" : $"   {now} — your answer now replaces that\n") +
                                $"   this replaces what is on your clipboard now, and it clears itself in {ttl} s\n" +
                                $"   {keysLine}: ";
                    ui.PromptBox($"copy to clipboard: '{path}'",
                        (now.Length == 0 ? "" : now + " — this answer replaces it · ") +
                        $"replaces your clipboard for {ttl} s · {keys} · any other key changes nothing");
                    consent.NotePrompt();
                    // The log line names a re-ask and says what it replaces: an answer that changes
                    // an earlier one has to read as such in the window, not just in the prompt.
                    var secs = (int)ReaderProtocol.ConsentPromptTimeout.TotalSeconds;
                    var askNote = now.Length == 0
                        ? $"waiting for your key in this window (up to {secs} s)"
                        : $"re-ask: {now}; your key now replaces that (up to {secs} s)";
                    ui.Line($"{DateTime.Now:HH:mm:ss}  clipboard ask  : '{path}' — {askNote}", Tone.Muted);
                    var answer = ApproverConsole.ReadConsent(ui.Rich ? "" : plain, keysLine, ReaderProtocol.ConsentPromptTimeout);
                    consent.Set(path, answer switch
                    {
                        ApproverConsole.Consent.Once => CopyGrant.Once,
                        ApproverConsole.Consent.Session => CopyGrant.Session,
                        ApproverConsole.Consent.Denied => CopyGrant.Denied,
                        _ => CopyGrant.None,
                    });
                    var grant = consent.Of(path);
                    consent.Record(ui, path, grant);
                    // "Nobody answered" is an answer to the question, not a failed request: the
                    // tool has to be able to say which of the two the agent got.
                    return new ReaderResult { Id = cmd.Id, Ok = true, Output = ReaderProtocol.GrantName(grant) };
                }
                case "copy":
                {
                    // F6 — the value goes to the desktop inside keepassxc-cli's own process. It
                    // never enters this protocol, and the result carries only the TTL applied.
                    var path = CopyConsent.Key(cmd.Arg);
                    if (!consent.Allowed(path))
                    {
                        // Refused here, in the window too: the human should be able to see that a
                        // copy was attempted and not allowed. No prompt — no answer was asked for.
                        var why = consent.Reason(path);
                        ui.Line($"{DateTime.Now:HH:mm:ss}  clipboard NO   : '{path}' — {why}", Tone.Warning);
                        return new ReaderResult { Id = cmd.Id, Ok = false, Error = "not allowed: " + why };
                    }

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
                    copies.Track(child, path, ttl, ui);
                    // Only a copy that really happened spends a permission.
                    consent.Commit(path, ui);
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

        /// <summary>Ends this session's copy as the session ends, on every exit path.
        ///
        /// A `clip` child is not a passive timer: while it lives it is the desktop's owner of that
        /// value, and it clears the clipboard just before it exits. So the session may not simply kill
        /// it — on Windows the value would then stand on the clipboard with nothing left to clear it,
        /// a password outliving the deadline the human was given by as long as nobody copied over it.
        /// And it may not leave it running either: its window is closing, so the clear that follows
        /// would be reported to nobody, and an unowned process would change the user's desktop after
        /// the session that promised to own it had gone. (A test suite meets the same defect as an
        /// unrelated later test's copy being wiped.)
        ///
        /// So: end the timer here, and clear with it. The clear is keepassxc-cli's own — one awaited
        /// `clip` with a 1 s timeout writes the value and clears it as it exits — because this program
        /// holds no clipboard code of its own, and INV-F means it cannot check whether the desktop
        /// still holds its value (it clears what is there, exactly as the timer would have at its
        /// deadline). The cost is bounded and small: about a second of exit time. The close ANSWER is
        /// written before this runs, so the agent is not kept waiting; only the reader process lingers
        /// long enough to finish what it started, instead of holding the vault password for the whole
        /// remaining TTL.</summary>
        public async Task FinishAtSessionEndAsync(KeePassCli cli, VaultConfig cfg, string password, ConsoleUi ui)
        {
            if (_live.Count == 0) return;
            var path = _live[^1].Path; // the newest copy is the one that owns the desktop's value
            foreach (var e in _live)
            {
                e.Child.Stop();
                e.Child.DisposeQuietly();
            }
            _live.Clear();
            ui.Line("clipboard      : this session is ending — clearing that copy now, instead of leaving a timer running", Tone.Muted);
            // Bounded: a wedged keepassxc-cli must not hold the exit open, and an exit that never
            // happens would leave the vault password in memory far longer than any copy deadline.
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            try
            {
                var cleared = await cli.FinishClipboardCopyAsync(
                    cfg.MainVaultPath, password, cfg.MainKeyfilePath, path, 1, cts.Token);
                if (!cleared.Success)
                    ui.Line("                  the clear did not run (" +
                        Redact.Apply(cleared.FailureSummary, [password, .. cfg.KnownSecrets]) +
                        ") — the value stays on the clipboard until the next copy", Tone.Warning);
            }
            catch (OperationCanceledException)
            {
                ui.Line("                  the clear did not finish in time — the value stays on the " +
                        "clipboard until the next copy", Tone.Warning);
            }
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

    /// <summary>Which entries this session's human has allowed onto the clipboard (SPEC.md INV-G).
    ///
    /// Per entry, always: there is no "any entry" permission anywhere in this program. A grant is
    /// either for ONE copy or for that entry for the rest of the session; a refusal sticks (so an
    /// agent cannot wear a human down), and a YES that still stands is never asked about again —
    /// only a no, or a one-time permission that spent itself, can be revisited. A session grant
    /// therefore ends when the session ends, never by re-asking.
    ///
    /// In memory only. Nothing here is written to disk or to the session file, so a permission
    /// cannot outlive the window it was given in — not the idle timeout, not a restart.</summary>
    private sealed class CopyConsent
    {
        private sealed record Entry(string Path)
        {
            public CopyGrant Grant { get; set; } = CopyGrant.None;
            public int Copies { get; set; }
        }

        private readonly List<Entry> _rows = [];

        /// <summary>How many times this window asked the human — counted in the close summary next
        /// to the copies, because being asked is a cost too.</summary>
        public int Prompted { get; private set; }

        public void NotePrompt() => Prompted++;

        /// <summary>The path as the reader names it (no leading slash), so a grant given through
        /// `vault_search` output matches a copy asked for the same entry.</summary>
        public static string Key(string path) => (path ?? "").Trim().TrimStart('/');

        private Entry RowFor(string path)
        {
            var row = _rows.Find(r => r.Path == path);
            if (row is null) _rows.Add(row = new Entry(path));
            return row;
        }

        public CopyGrant Of(string path) => _rows.Find(r => r.Path == path)?.Grant ?? CopyGrant.None;

        public void Set(string path, CopyGrant grant) => RowFor(path).Grant = grant;

        public bool Allowed(string path) => Of(path) is CopyGrant.Once or CopyGrant.Session;

        /// <summary>Why a copy is refused, in words the agent can act on. The three cases need
        /// different answers, so they must not share one message.</summary>
        public string Reason(string path) => Of(path) switch
        {
            CopyGrant.Denied => $"the human said no to '{path}' in this session — ask them in chat, or call vault_copy_allow with again:true only if you genuinely mean to re-ask",
            CopyGrant.Used => $"the one-time permission for '{path}' was already used — ask again (vault_copy_allow with again:true) if you need another copy",
            _ => $"no permission for '{path}' — ask the human first with vault_copy_allow",
        };

        /// <summary>The copy happened: spend a one-time grant, keep the session grant, and count it.</summary>
        public void Commit(string path, ConsoleUi ui)
        {
            var row = RowFor(path);
            row.Copies++;
            if (row.Grant == CopyGrant.Once)
            {
                row.Grant = CopyGrant.Used;
                ui.Line($"{DateTime.Now:HH:mm:ss}  clipboard used : permission for '{path}' was for one copy — it is spent", Tone.Muted);
            }
        }

        public void Record(ConsoleUi ui, string path, CopyGrant grant) =>
            ui.Line($"{DateTime.Now:HH:mm:ss}  clipboard allow: '{path}' — {Describe(grant)}",
                grant is CopyGrant.Once or CopyGrant.Session ? Tone.Success : Tone.Warning);

        public string Describe(CopyGrant grant) => grant switch
        {
            CopyGrant.Once => "allowed: this entry, one copy",
            CopyGrant.Session => "allowed: this entry, for the whole session",
            CopyGrant.Denied => "you refused this entry for this session",
            CopyGrant.Used => "its one copy was used",
            _ => "no answer — nothing granted",
        };

        /// <summary>What the human has ALREADY answered, phrased for them to read in a prompt. Only
        /// reachable for the two states a re-ask may revisit — a no, and a one-time permission that
        /// is spent. A yes that still stands is answered without any prompt (see the copy-allow
        /// guard), so it never needs a sentence here.</summary>
        public string CurrentAnswer(CopyGrant grant) => grant switch
        {
            CopyGrant.Used => "the one copy you allowed for this entry has been used",
            CopyGrant.Denied => "you said no to this entry earlier in this session",
            _ => "",
        };

        public List<(string Path, int Copies, CopyGrant Grant)> Entries() =>
            _rows.ConvertAll(r => (r.Path, r.Copies, r.Grant));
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
