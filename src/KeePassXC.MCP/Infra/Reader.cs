using System.ComponentModel;
using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace KeePassXC.MCP.Infra;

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

internal sealed class ReaderSession
{
    public int Pid { get; set; }
    public DateTimeOffset OpenedAtUtc { get; set; }
    public int IdleMinutes { get; set; }
    /// <summary>The agent server this window is watching for the orphan guard — re-homed to the newest live
    /// one by its requests (#88), so it is never a pid that has already gone. 0 = human-launched: no
    /// orphan watch, and nothing a server asks ever starts one. Not a secret; passed as an argv argument or
    /// in a command file, never as vault data.</summary>
    public int ServerPid { get; set; }
}

internal sealed class ReaderCommand
{
    public string Id { get; set; } = "";
    /// <summary>"search" | "get" | "copy" | "copy-allow" | "pipe" | "pipe-allow" | "close".</summary>
    public string Op { get; set; } = "";
    public string Arg { get; set; } = "";
    /// <summary>F6 only: clipboard TTL in seconds; 0 = the product default below. Not a secret.</summary>
    public int TtlSeconds { get; set; }
    /// <summary>"copy-allow"/"pipe-allow" only: deliberately revisit a decision that CAN change — a
    /// refusal, or a one-time permission whose use has already happened. A yes that still stands is
    /// never re-asked: the existing answer is returned and this flag changes nothing but the window's
    /// log line, so a session permission ends when the session ends, never by re-asking (SPEC.md
    /// INV-G). Never a secret.</summary>
    public bool Reask { get; set; }
    /// <summary>F13 only: the command to run (name only, no shell). The vault value is given to it
    /// on standard input — never as an argument, never in its environment. Not a secret.</summary>
    public string Command { get; set; } = "";
    /// <summary>F13 only: the command's arguments, one entry each, exactly as the agent composed
    /// them. The value is NOT among them. Not a secret.</summary>
    public List<string> Args { get; set; } = [];
    /// <summary>F13 only: how long the child may run; 0 = the product default below.</summary>
    public int TimeoutSeconds { get; set; }
    /// <summary>What the agent says the task is, in one line (#91). An ask names the entry and the exact
    /// command — which answers "what will happen?" but not "what is this for, and which program actually
    /// receives the value?", and for something like <c>ssh … "bash /tmp/x.sh"</c> the second question is
    /// unanswerable from the command line. So the agent may state its intent, and the window shows it
    /// labelled <c>agent says :</c> because it is a claim by the agent, never a fact this program checked.
    ///
    /// It is NOT part of any permission key: a grant is that entry with that command (INV-G), so rewording
    /// the reason never mints a new ask and never re-opens a standing yes. Drift is visibility, not a new
    /// decision path. Redacted before display, one line, never a secret, never written to the session file —
    /// the window's log and the protocol file for this request are its only homes.</summary>
    public string Purpose { get; set; } = "";
    /// <summary>The pid of the agent server that sent this request (#88). It is what lets the orphan guard
    /// re-home itself instead of closing a shared window when whichever session happened to open it goes away:
    /// the property being protected is "no live agent is talking to this window", not "the opener lives".
    /// A plain integer for the guard, never data, never a secret — same convention as the launch argument
    /// (<see cref="ApproverLauncher"/>). 0 = the sender does not name itself, which re-homes nothing.</summary>
    public int ServerPid { get; set; }
}

/// <summary>F13 wire form: what one value-injecting run produced, already masked (its values were
/// masked where they were known — in the reader). The tool turns this into the agent's answer.</summary>
internal sealed class PipeWire
{
    public int ExitCode { get; set; }
    public string StdOut { get; set; } = "";
    public string StdErr { get; set; } = "";
    public bool TimedOut { get; set; }
    public string? StdinError { get; set; }
    public int TimeoutSeconds { get; set; }
}

internal sealed class ReaderResult
{
    public string Id { get; set; } = "";
    public bool Ok { get; set; }
    /// <summary>Metadata for read ops — never a secret. For "copy" it is the TTL actually
    /// applied, as a number, so the tool can tell the truth about when the clipboard clears.
    /// For "copy-allow" it is the grant the human gave: see CopyGrantState. For "pipe" it is a
    /// masked <see cref="PipeWire"/> as JSON (SPEC.md F13/E2).</summary>
    public string Output { get; set; } = "";
    public string? Error { get; set; }
    /// <summary>"copy-allow"/"pipe-allow" only: this request DID reach the human as a prompt. False
    /// when an existing answer was returned without interrupting them. The grant name alone cannot say
    /// which happened — "session" is what a standing answer returns AND what a reconsidered no turns
    /// into — and only the second case may be reported to the agent as "you were not asked again".
    /// Metadata, never a secret.</summary>
    public bool Prompted { get; set; }
    /// <summary>"copy-allow"/"pipe-allow" only, and only meaningful with <see cref="Prompted"/>: the
    /// human gave a real key (y / a / n). False when the prompt closed unanswered — which changes
    /// nothing, so the earlier decision still stands and the grant name is that earlier answer. The
    /// agent must be able to tell "the human reconsidered and decided again" from "the human was never
    /// at the window". Metadata, never a secret.</summary>
    public bool Answered { get; set; }
}

/// <summary>What one entry may be copied to the clipboard, for this reader session only
/// (SPEC.md INV-G). Names are what the protocol and the tools use, so the wording of a
/// receipt comes from here rather than from three places.</summary>
internal enum CopyGrant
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

internal static class ReaderProtocol
{
    public const int DefaultIdleMinutes = 10;

    /// <summary>The range `readerIdleMinutes` may set (SPEC.md E1). 1 minute is the smallest useful ask
    /// — and the shortest wait a test can honestly sit through; 240 keeps a forgotten window from holding
    /// an unlocked main vault past a working day. Anything outside the range is a config refusal.</summary>
    public const int MinIdleMinutes = 1;
    public const int MaxIdleMinutes = 240;

    /// <summary>Protocol names for <see cref="CopyGrant"/> (also the tool-facing wording).</summary>
    /// <summary>How long a stated purpose (#91) may be, in characters. It is one line a human reads before
    /// deciding, on both the tool edge (refused there) and the window (folded and cut here), because the
    /// record it belongs to is one event per line.</summary>
    public const int PurposeLimit = 200;

    /// <summary>The two names that mean "this session decided it earlier and the window did not ask again":
    /// a yes that still stands. A tool may tell the agent it was not interrupted only for these, and only
    /// when <c>Prompted</c> is false - the grant name alone cannot say that, because "session" is also what
    /// a reconsidered no becomes.</summary>
    public static bool StandsWithoutAsking(string grantName) =>
        string.Equals(grantName, GrantName(CopyGrant.Session), StringComparison.Ordinal)
        || string.Equals(grantName, GrantName(CopyGrant.Once), StringComparison.Ordinal);

    /// <summary>The two names that may come back from a prompt the human never answered: a no and a spent
    /// permission, both left exactly as sticky as they were. The tool has to say so, or the agent reports a
    /// reconsideration that never happened. ("none" needs no note - that answer already says nobody
    /// answered, and a standing yes is answered without any prompt at all.)</summary>
    public static bool SettledWithoutAnAnswer(string grantName) =>
        string.Equals(grantName, GrantName(CopyGrant.Denied), StringComparison.Ordinal)
        || string.Equals(grantName, GrantName(CopyGrant.Used), StringComparison.Ordinal);

    public static string GrantName(CopyGrant g) => g switch
    {
        CopyGrant.Once => "once",
        CopyGrant.Session => "session",
        CopyGrant.Denied => "denied",
        CopyGrant.Used => "used",
        // None is named because it is the protocol's own "no permission" word. The catch-all stays for
        // a number outside this enum - a sidecar written by a newer build - which the reader answers as
        // if nothing was granted, never as a session grant.
        CopyGrant.None => "none",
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

    /// <summary>F13: how long a command the agent asked for may run. A product constant for the same
    /// reason as the clipboard TTL — the reader services one request at a time, so an unbounded child
    /// is a reader that stops answering, and the agent does not get to decide how long its own
    /// subprocess may hold the session. It may ask for less, or for more up to the ceiling.</summary>
    public const int DefaultPipeTimeoutSeconds = 30;
    public const int MaxPipeTimeoutSeconds = 300;

    public static int PipeTimeoutSeconds(int requested) =>
        requested is > 0 and <= MaxPipeTimeoutSeconds ? requested : DefaultPipeTimeoutSeconds;

    /// <summary>How long the SERVER waits for a pipe answer: the child's own limit plus the round
    /// trip. Cutting this short would report "the reader did not answer" for a command that is
    /// merely slow, and the reader would still be running it.</summary>
    public static TimeSpan PipeResultWindow(int requested) =>
        TimeSpan.FromSeconds(PipeTimeoutSeconds(requested) + 20);

    internal static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    /// <summary>Atomic write: temp file + move, so a poll never sees a half-written document. The shared
    /// implementation is <see cref="SidecarFiles.WriteAtomic"/>, and the part that matters here is its temp
    /// name: this file is written by the window (its own start, and the orphan guard re-homing it) AND by an
    /// agent server taking over a record that named a dead window (#88) - two processes on one target. With a
    /// shared temp name, one writer's write is a sharing violation inside the other's.</summary>
    public static void WriteAtomic(string path, object value) =>
        SidecarFiles.WriteAtomic(path, JsonSerializer.Serialize(value, JsonOpts));

    /// <summary>
    /// Reads a document this protocol wrote, or null if it is not there (yet). Two transient states are part
    /// of the contract and must not be read as "absent": a half-written document (<see cref="JsonException"/>),
    /// and a path the writer still holds open for the instant its atomic move lands - on Windows that is an
    /// <see cref="IOException"/>, and a poll that treats it as "no session file" answers a question about a
    /// live window with a false "the reader closed". So the read is retried briefly before giving up; giving
    /// up keeps today's behaviour, and no caller waits on this - the poll cadence is far slower.
    /// </summary>
    public static T? TryReadAtomic<T>(string path) where T : class
    {
        for (var attempt = 0; attempt < LockedPathRetries; attempt++)
        {
            try
            {
                if (!File.Exists(path)) return null;
                // Opened with the sharing an atomic-replacement writer needs: FileShare.Delete lets the
                // writer's overwrite move land while this read is in flight (without it, Windows refuses
                // the MOVE - the reader fails the writer), ReadWrite lets a move that already happened be
                // read as the complete older file it is. Then the worst case left is the instant between
                // Exists and the open, which the retry below waits out.
                using var stream = new FileStream(path, FileMode.Open, FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete);
                return JsonSerializer.Deserialize<T>(stream, JsonOpts);
            }
            catch (JsonException)
            {
                return null;
            }
            catch (IOException)
            {
                // The file is there and someone is finishing writing it. Wait the shortest honest time.
                Thread.Sleep(LockedPathRetryMs);
            }
        }
        return null;
    }

    /// <summary>How long a poll waits out a path its writer still holds: ~0.1 s, no slower than one poll
    /// interval, and only ever paid on the rare host that holds a destination mid-move.</summary>
    private const int LockedPathRetries = 5;
    private const int LockedPathRetryMs = 25;

    /// <summary>The requests this window owes an answer to, oldest first (#87). One file per request,
    /// each named by its own id, which is what lets several agent servers queue against one reader window:
    /// no writer can overwrite another's request, so no request is lost and nobody waits out their timeout
    /// for an answer that was never queued. The name is parsed back into the id here because the answer
    /// has to go back through the matching result file.
    ///
    /// A <c>.tmp</c> half of an atomic write is never a request: only the renamed file is complete.
    /// Oldest-first is the order a person expects from a queue; two requests in the same clock tick are
    /// ordered arbitrarily on purpose, because the order only decides which agent reads its OWN answer
    /// first — it cannot send an answer to the wrong server.</summary>
    public static IReadOnlyList<(string File, string Id)> PendingCommands(ConfigPaths paths)
    {
        if (!Directory.Exists(paths.Dir)) return [];
        var found = new List<(string File, string Id, DateTime Queued)>();
        foreach (var file in Directory.GetFiles(paths.Dir))
        {
            var name = Path.GetFileName(file);
            if (!name.StartsWith(ConfigPaths.ReaderCommandPrefix, StringComparison.Ordinal)
                || !name.EndsWith(".json", StringComparison.Ordinal)
                || name.Length <= ConfigPaths.ReaderCommandPrefix.Length + ".json".Length)
                continue; // including the fixed "reader-command.json" of the pre-#87 protocol: no id to answer
            var id = name[ConfigPaths.ReaderCommandPrefix.Length..^".json".Length];
            try
            {
                found.Add((file, id, new FileInfo(file).CreationTimeUtc));
            }
            catch (IOException)
            {
                // Gone between the listing and the look: not a request this window can take.
            }
        }
        return [.. found
            .OrderBy(x => x.Queued).ThenBy(x => x.Id, StringComparer.Ordinal)
            .Select(x => (x.File, x.Id))];
    }

    /// <summary>Takes back a request whose answer is never coming, so it does not sit in the queue for a
    /// later window to answer and a summary to report (#87). Only a request that still carries this
    /// client's own id is removed — the same ownership discipline the session record uses, spelled out at
    /// the point where a file is deleted. With one file per request the name is already the proof; the
    /// content check is what keeps that rule true for the next person who adds a cleanup.</summary>
    public static void RemoveOwnCommand(ConfigPaths paths, string id)
    {
        var file = paths.ReaderCommandFile(id);
        try
        {
            var queued = TryReadAtomic<ReaderCommand>(file);
            if (queued is not null && !string.Equals(queued.Id, id, StringComparison.Ordinal)) return;
            if (File.Exists(file)) File.Delete(file);
        }
        catch (IOException)
        {
            // Somebody else finished with it first — which is the outcome this call wanted.
        }
    }

    /// <summary>Removes the answers nobody is waiting for when a window opens (#87). A result file exists
    /// only because a live session was going to answer a request; a window opening means no session was
    /// live (a second reader is refused while one is open), so every result file on disk belongs to a
    /// window that is already gone and a client that has already been told it was not answered.
    ///
    /// Requests are deliberately NOT dropped here: a request whose answer never arrived is still something
    /// this window can honour, and answering it beats silently throwing away what the human's agent asked
    /// for.</summary>
    public static void ClearUndeliveredResults(ConfigPaths paths)
    {
        if (!Directory.Exists(paths.Dir)) return;
        foreach (var file in Directory.GetFiles(paths.Dir))
        {
            var name = Path.GetFileName(file);
            if (!name.StartsWith(ConfigPaths.ReaderResultPrefix, StringComparison.Ordinal)
                || !name.EndsWith(".json", StringComparison.Ordinal))
                continue;
            try
            {
                File.Delete(file);
            }
            catch (IOException)
            {
                // Already gone.
            }
        }
    }

    /// <summary>Does that process still exist? A pid that was never started, or has already been reaped, is
    /// not a client - and that is the whole basis of the orphan guard (#88): it asks the operating system
    /// rather than trusting a heartbeat file this program would have to keep fresh itself. Pid reuse is the
    /// one thing this cannot see, and it is the same exposure the guard has always had; the idle timeout is
    /// what ends a window nobody uses. 0 (never named) is never alive.
    ///
    /// `Process.TryGetProcessById` answers both of those without an exception - measured on the pinned SDK
    /// (11.0.101), it returns false for a pid that never existed and for one that has been reaped. It still
    /// throws for a pid of zero or less, which is why that guard stays first. What is left to catch is the
    /// last case - a process that exists but cannot be opened here, where reading `HasExited` is what
    /// fails - and that answer is unchanged: stale.</summary>
    public static bool IsProcessAlive(int pid)
    {
        if (pid <= 0) return false;
        if (!Process.TryGetProcessById(pid, out var proc)) return false;
        try
        {
            return !proc.HasExited;
        }
        catch (Exception e) when (e is InvalidOperationException or Win32Exception)
        {
            return false;
        }
    }

    /// <summary>Session file present AND the recorded pid alive.</summary>
    public static bool TryGetLiveSession(ConfigPaths paths, out ReaderSession session)
    {
        session = ReaderProtocol.TryReadAtomic<ReaderSession>(paths.ReaderSessionFile) ?? new ReaderSession();
        if (session.Pid <= 0) return false;
        if (!Process.TryGetProcessById(session.Pid, out var proc)) return false; // pid no longer exists
        try
        {
            return !proc.HasExited;
        }
        catch (Exception e) when (e is InvalidOperationException or Win32Exception)
        {
            return false; // process exists but is not accessible — treat as stale
        }
    }
}

/// <summary>The HUMAN side (`keepassxc-mcp reader`), run in a real terminal window.
/// Reads the master password interactively (masked, and asked again after every answer that the
/// ls-probe rejects — the ls-probe doubles as the credential check; Ctrl+C gives up, #66), then
/// services the file protocol until close/idle/orphan.
///
/// The entry point and the serving of one protocol command live here. The run itself — the introduction,
/// the two refusals, the password prompt, the session file, the poll loop, the close summary and the
/// session-end cleanup — is <see cref="ReaderSessionRun"/>, one named phase per step. It is nested rather
/// than a sibling type because the session's records (ClipboardCopies, CopyConsent, PipeConsent,
/// ReadLedger) are nested here too: they are this window's state, not types anything else constructs.
/// </summary>
internal static class ReaderRunner
{
    private const int PollMs = 200;

    /// <summary>Runs one read session in a human window and returns its process exit code: 0 when a session
    /// opened and ended on purpose (close, idle, orphan guard, Ctrl+C), 1 when this window refused to open.
    /// The phases are <see cref="ReaderSessionRun"/>; keeping this signature unchanged is what lets them have
    /// names without anything outside — the CLI verb that starts this window, the tests, the file
    /// protocol — having to change.</summary>
    public static Task<int> RunAsync(VaultConfig cfg, ConfigPaths paths, KeePassXCCli cli,
        int serverPid = 0, int idleMinutes = ReaderProtocol.DefaultIdleMinutes, CancellationToken ct = default) =>
        new ReaderSessionRun(cfg, paths, cli, serverPid, idleMinutes).RunAsync(ct);

    /// <summary>One run of `keepassxc-mcp reader`: a window that reads the main vault and never writes it.
    /// This is <see cref="ReaderRunner.RunAsync"/> with its phases given the names they already had — the
    /// window's own introduction, the two reasons this window refuses to open, the shared password prompt (#53)
    /// checked by the ls-probe, the session file, the poll loop that answers the file protocol, the close
    /// summary, and the last thing the session does on every exit (stop its `clip` children, remove its own
    /// session record).
    ///
    /// Like <see cref="PromotionRun"/>, this exists so the run can be read in order: <see cref="RunAsync"/> is
    /// short and every way out of it is visible there. Nothing about what a reader window says or does moved on
    /// the way here — the phases are the ones a reader of <c>ReaderTests</c> would already describe (open,
    /// serve, close by request / idle / orphan guard), and those tests are what says whether they are.
    ///
    /// Two lifetimes deliberately stay in <see cref="RunAsync"/> rather than becoming fields:
    ///
    /// 1. the main-vault password's name. It arrives from the prompt below and is handed to exactly two things —
    ///    the command serving, and the session-end cleanup that stops a `clip` child with it. The summary, which
    ///    is what a human reads to learn what the session exposed, cannot see it at all.
    /// 2. the <see langword="try"/>/<see langword="finally"/> around the session. Its <see langword="finally"/> runs on every exit that unwinds
    ///    (close, idle, orphan guard), and Ctrl+C reaches the same shutdown from <see cref="ReaderSessionRun.OnInterrupted"/>
    ///    before it exits the process. Either way the window's promise holds: every copy and every clear either
    ///    happened while this window was open to say so, or is finished before the window closes, and no session
    ///    record of this window's is left behind.</summary>
    private sealed class ReaderSessionRun(VaultConfig cfg, ConfigPaths paths, KeePassXCCli cli, int serverPid, int idleMinutes)
    {
        // stderr carries the session's whole log — every ask, allow, copy, clear and refusal is written here on
        // purpose (INV-G: a human must be able to see what the agent did with the vault). The prompts themselves
        // go through ApproverConsole (one key, masked echo), and a piped stdin was refused before this point.
        private readonly ConsoleUi ui = ConsoleUi.ForHuman();

        // The session's records, for exactly as long as the session runs: what the human allowed (per entry for
        // the clipboard, per entry+command for a pipe), what was looked at, and what is on the clipboard now.
        // The close summary reads these, which is why they belong to the run and not to the poll loop.
        private readonly ClipboardCopies copies = new();
        private readonly CopyConsent consent = new();
        private readonly PipeConsent pipes = new();
        private readonly ReadLedger reads = new();
        // The agent sessions this window keeps itself alive for (#88). Seeded with the pid it was launched to
        // serve and added to by every request that arrives, because one reader window is shared by every agent
        // server in this config: it must end when the LAST of them goes, not when whichever one happened to
        // open it does. `orphanWatch` is false for a human-launched window (--server 0) and no agent's request
        // can change that — that window belongs to the person who typed the password.
        // The pid written in the session record is the newest live one here, so nothing on disk names a server
        // that has already gone.
        private readonly List<int> watchedServers = [];
        private bool orphanWatch;
        private ReaderSession? sessionRecord; // this window's own record, rewritten when the watch moves
        private DateTimeOffset openedUtc;
        private int readsServed;

        // Set the moment this window publishes itself as the live session, and read by the interrupt handler
        // below: it is what tells that handler which of the two states the window is in, and therefore which
        // sentence is true to print. It stays true after a normal close on purpose - "this window did have a
        // session" is a fact about its whole life, and a sentence must not claim a window read nothing when it
        // read plenty a moment ago. The password is the same value the session holds anyway: this process,
        // never the config dir, never the protocol files.
        private bool _sessionOpened;
        private string? _sessionPassword;
        private int _interrupted;

        public async Task<int> RunAsync(CancellationToken ct)
        {
            // This window's Ctrl+C is answered here rather than by the CLI verb, because everything it has to
            // leave behind is state only this run holds: whether a session was ever opened (the sentence the
            // window prints says exactly that), this window's own copy timers, and its own session record.
            Console.CancelKeyPress += OnInterrupted;

            await PrintWindowIntroAsync(ct).ConfigureAwait(false);

            // Both refusals come BEFORE a master key is asked for, so nobody types one into a window that was
            // never going to work. Both exit 1, like every reader refusal.
            if (RefuseIfMainVaultMissing()) return 1;
            if (RefuseIfAnotherReaderOpen()) return 1;

            var password = await AskForMainVaultPasswordAsync(ct).ConfigureAwait(false);
            if (password is null) return 1;

            try
            {
                _sessionPassword = password;
                OpenSessionFile();
                PrintSessionOpenedBanner();
                return await ServeSessionAsync(password, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return 0;
            }
            finally
            {
                await FinishSessionAsync(password).ConfigureAwait(false);
                _sessionPassword = null; // no session of this window's is live from here on
            }
        }

        /// <summary>Ctrl+C in this window: the one place that answers it, and the reason the answer is here is
        /// that both halves of it need state this run owns - see the field it reads.
        ///
        /// It ends the process itself instead of unwinding, and that is deliberate: a person who presses
        /// Ctrl+C while the window is blocked at the password prompt gets an answer immediately, and the
        /// prompt loop keeps its own contract (#66: it does not watch a cancellation token). So the shutdown
        /// this window promises has to happen before the exit, here, which is exactly what was missing before
        /// #86's tests: the interrupt was answered in the CLI verb by an immediate exit, so a session that had
        /// served real reads left its record on disk and left its `clip` timer running after the window that
        /// promised to own it had gone.
        ///
        /// The sentence matches the state. A window that never unlocked really has read nothing; a window that
        /// has served reads must not claim otherwise, so it says the session is over - and in both states
        /// nothing was ever written, which is what a read session can promise either way.</summary>
        [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031:Do not catch general exception types", Justification = "the Ctrl+C path must reach its closing sentence; the failure is named in words before the exit (#86)")]
        private void OnInterrupted(object? _, ConsoleCancelEventArgs e)
        {
            e.Cancel = true; // this handler ends the process, so the runtime must not do it first
            if (Interlocked.Exchange(ref _interrupted, 1) != 0) return; // a second Ctrl+C while the first is finishing

            var hadSession = _sessionOpened;
            var password = _sessionPassword; // null when the normal shutdown has already run
            if (password is not null)
            {
                // Bounded already: finishing a copy waits at most for its own 15 s deadline, and a clear that
                // does not finish in time is reported by the window in its own words. The exit must still
                // happen, so nothing here may throw on the way out.
                try
                {
                    FinishSessionAsync(password).GetAwaiter().GetResult();
                }
                catch (Exception ex)
                {
                    ConsoleUi.PlainHumanLine("The session could not be closed cleanly: " + ex.GetType().Name);
                }
            }
            RemoveOwnSessionRecord(); // idempotent and ownership-guarded, so an exit path cannot skip it

            ConsoleUi.PlainHumanLine();
            ConsoleUi.PlainHumanLine(hadSession
                ? "Closed (Ctrl+C). The read session is over; nothing was ever written to your main vault."
                : "Closed (Ctrl+C). Nothing was ever read or written.");
            Environment.Exit(0);
        }

        /// <summary>Who is asking, and what this window can and cannot do — the capability list is stated up
        /// front rather than discovered by surprise at the first copy, because the clipboard lines (F6/INV-G) and
        /// the pipe lines (F13) both describe things a human has to know before the first ask. The banner and the
        /// Enter gate are the shared ones (HumanWindow); this mode's own words are the title line and the list
        /// that follows it.</summary>
        private async Task PrintWindowIntroAsync(CancellationToken ct)
        {
            await HumanWindow.PrintIdentityBannerAsync(ui,
                "keepassxc-mcp reader — main-vault read session (reads only; a vault write can never happen here)", ct).ConfigureAwait(false);
            ui.Line("what this session CAN do : read entry metadata · put ONE entry's password on your clipboard for a paste", Tone.Muted);
            ui.Line($"                       (only an entry you have allowed, one entry at a time; each copy clears itself after {ReaderProtocol.DefaultClipboardTtlSeconds} s;", Tone.Muted);
            ui.Line("                         every allow, every copy and every clear is logged in this window)", Tone.Muted);
            ui.Line("                       · run ONE command you allowed with ONE entry's password on its STANDARD INPUT", Tone.Muted);
            ui.Line("                       (you see that exact command before you allow it, and its output comes back to the agent", Tone.Muted);
            ui.Line("                        with the value masked; every ask and every run is logged here)", Tone.Muted);
            ui.Line("what it can NEVER do    : write the vault · read your clipboard back · copy any entry you did not allow", Tone.Muted);
            ui.Line("                        · give a password to a command as an argument or an environment variable", Tone.Muted);
            ui.Line();
            HumanWindow.WaitForGoAhead(
                ui,
                "Press Enter in this window to begin (nothing has been read yet): ",
                "READ session · reads only · no vault write can happen here");
            HumanWindow.ShowVaultIdentity(ui, cfg, includeStaging: false);
        }

        /// <summary>Said it and refuses: no vault file to read. True means "this window must not open".</summary>
        private bool RefuseIfMainVaultMissing()
        {
            if (File.Exists(cfg.MainVaultPath)) return false;
            ui.Line($"Main vault not found at {cfg.MainVaultPath}. Nothing to read.", Tone.Error);
            return true;
        }

        /// <summary>Said it and refuses: one reader per config, always. Two windows would share one request
        /// queue and each hold their OWN copy permissions, so an entry allowed in one could be refused by the
        /// other — confusing in a way the human cannot see. True means "this window must not open".</summary>
        private bool RefuseIfAnotherReaderOpen()
        {
            if (!ReaderProtocol.TryGetLiveSession(paths, out var other)) return false;
            ui.Line($"Another reader session is already open (pid {other.Pid}, since {other.OpenedAtUtc.ToLocalTime():HH:mm:ss}) — this window will not open.", Tone.Error);
            ui.Line("Two windows cannot share one request queue, and each holds its own copy permissions; close the other first (Ctrl+C in its window, or vault_reader_close).", Tone.Muted);
            return true;
        }

        /// <summary>Asks the shared window prompt (#53) with the same words the promote window uses, and checks
        /// each answer HERE by the ls-probe, which IS the credential check — nothing is read from the main vault
        /// until a typed password passed it. No attempt budget (#66): the same prompt comes back after every
        /// wrong answer, and an empty one (an accidental Enter, or Esc) is reported and costs nothing. Ctrl+C is
        /// the only give-up gesture (Cli/ReaderVerb.cs: exit 0, no session ever opened); a terminal that goes away
        /// mid-typing is the other end, and returns null here — before any session file exists, so the caller's
        /// exit is a clean no-op.</summary>
        private async Task<string?> AskForMainVaultPasswordAsync(CancellationToken ct)
        {
            var asked = await HumanWindow.TryMainVaultPasswordAsync(
                ui, cfg,
                "ctrl+c gives up · unlocking READS ONLY · no vault write can happen here",
                entered => cli.UnlockProbeAsync(cfg.MainVaultPath, entered, cfg.MainKeyfilePath, ct)).ConfigureAwait(false);
            if (asked is MainVaultPromptResult.Accepted unlocked) return unlocked.Password;

            ui.Line("The terminal went away at the password prompt — exiting.", Tone.Warning);
            return null;
        }

        /// <summary>Publishes this window as THE live reader session, so the agent side can find it (and a second
        /// reader window can refuse to open). Written before the "open" banner, so there is no moment where the
        /// agent is told a session exists that is not yet discoverable.
        ///
        /// The answers nobody is waiting for are cleared FIRST (#87): a result file belongs to a request an
        /// earlier window was going to serve, and doing this before the session file exists means no client can
        /// have queued a request that this cleanup would then swallow.</summary>
        private void OpenSessionFile()
        {
            ReaderProtocol.ClearUndeliveredResults(paths);
            sessionRecord = new ReaderSession
            {
                Pid = Environment.ProcessId,
                OpenedAtUtc = DateTimeOffset.UtcNow,
                IdleMinutes = idleMinutes,
                ServerPid = serverPid,
            };
            // The watch exists only when someone launched this window to serve an agent. A pid that is already
            // gone is still a watch: the guard's first tick ends the window, which is what a launch into a dead
            // server means.
            orphanWatch = serverPid > 0;
            if (orphanWatch) watchedServers.Add(serverPid);
            ReaderProtocol.WriteAtomic(paths.ReaderSessionFile, sessionRecord);
            openedUtc = DateTimeOffset.UtcNow;
            _sessionOpened = true; // from this line on, this window has a session to clean up
        }

        /// <summary>What a human needs before the first ask arrives: that the session is open, how long it stays
        /// open on its own, and what the keys at a consent prompt mean — stated here, not discovered at the
        /// prompt.</summary>
        private void PrintSessionOpenedBanner()
        {
            ui.Line($"Reader session open (idle timeout {idleMinutes} min" +
                (serverPid > 0 ? ", closes when no agent session is talking to it" : "") + "). Ctrl+C closes it.", Tone.Success);
            ui.Line("No entry can be copied to your clipboard, and no command can be given a password, until you allow it — the agent asks, you answer in this window.", Tone.Muted);
            ui.Line("Keys at that prompt: y = this one · a = for the whole session · n = no · any other key does nothing.", Tone.Muted);
        }

        /// <summary>The session itself: poll the protocol files and answer what arrives, one request at a time
        /// and oldest first (every request is its own file, #87, so several agent servers may queue against this
        /// window and none of them can overwrite another's request), until the human or the agent closes it, the
        /// idle timeout passes, or no agent session is talking to it any more (the orphan guard, #88: it follows
        /// the servers that use this window, not only the one that opened it, because the thing being protected
        /// is an unlocked vault with nobody in front of it) or Ctrl+C ends the window. The three closes that
        /// happen on purpose say so and print the summary first;
        /// Ctrl+C is not one of them - it is answered in <see cref="OnInterrupted"/>, which prints no summary
        /// because the window is going away mid-sentence, but still ends this window's copy and removes its own
        /// session record before it exits.</summary>
        private async Task<int> ServeSessionAsync(string password, CancellationToken ct)
        {
            var lastActivity = DateTimeOffset.UtcNow;
            while (!ct.IsCancellationRequested)
            {
                await Task.Delay(PollMs, ct).ConfigureAwait(false);
                copies.Reap(ui); // notices the timers that fired and says so in the window

                var queued = ReaderProtocol.PendingCommands(paths);
                if (queued.Count > 0)
                {
                    lastActivity = DateTimeOffset.UtcNow;
                    var (commandFile, requestId) = queued[0]; // oldest first: a queue, not a lottery
                    var cmd = ReaderProtocol.TryReadAtomic<ReaderCommand>(commandFile);
                    File.Delete(commandFile); // taken before it is served: one request, one answer
                    if (cmd is null || string.IsNullOrEmpty(cmd.Id)) continue;
                    // The name carries the id the answering server polls (#87). A request whose own
                    // content disagrees with its name cannot be answered where anybody is looking, so it
                    // is dropped rather than written into a file no client will ever read.
                    if (!string.Equals(cmd.Id, requestId, StringComparison.Ordinal)) continue;

                    // Whoever wrote this request is a live agent session, so it joins the ones this window
                    // stays alive for (#88) - before it is served, because the request is the evidence and a
                    // question the human has not answered yet must not leave the window watching a dead pid.
                    AdoptServer(cmd.ServerPid);

                    if (string.Equals(cmd.Op, "close", StringComparison.Ordinal))
                    {
                        ReaderProtocol.WriteAtomic(paths.ReaderResultFile(cmd.Id), new ReaderResult { Id = cmd.Id, Ok = true, Output = "closed" });
                        ui.Line("Closed by request.", Tone.Success);
                        PrintSessionSummary();
                        return 0;
                    }

                    var result = await ServiceAsync(cfg, cli, password, cmd, copies, consent, pipes, ui, ct).ConfigureAwait(false);
                    // "reads served" counts lookups. A copy and a command run are counted in their
                    // own ledgers, and calling them reads would misstate what the session did.
                    if (cmd.Op is not ("copy" or "pipe")) readsServed++;
                    // And the summary says WHICH lookups, not only how many: a human closing this
                    // window is told what the agent looked at. Only search and get are recorded here —
                    // the copy and pipe flows already carry their own per-entry record below, and a
                    // value never reaches this window at all, so nothing here can hold one.
                    reads.Note(cmd.Op, cmd.Arg, result);
                    ReaderProtocol.WriteAtomic(paths.ReaderResultFile(cmd.Id), result);
                    continue;
                }

                if (DateTimeOffset.UtcNow - lastActivity > TimeSpan.FromMinutes(idleMinutes))
                {
                    ui.Line($"Idle for {idleMinutes} minutes — closing the reader session.", Tone.Warning);
                    PrintSessionSummary();
                    return 0;
                }
                if (orphanWatch && NoAgentLeft())
                {
                    ui.Line("No agent session is talking to this window — closing the reader session (orphan guard).", Tone.Warning);
                    PrintSessionSummary();
                    return 0;
                }
            }
            return 0;
        }

        /// <summary>Adds the server that just asked to the ones this window keeps itself alive for (#88), and
        /// moves the pid in the session record to it. Nothing in the product reads that field today - the guard's
        /// answer comes from this list, never from the file - so the record's only job is to be true: for the
        /// human looking in the config dir, and for whatever asks next who a window is serving.
        ///
        /// Two things are deliberately not done. Nothing is adopted into a window a human launched: the
        /// <c>--server 0</c> of that launch is the promise that this window belongs to the person at the
        /// keyboard, and their agent's requests must not put it under a watch nobody asked for. And a pid that
        /// is already gone is not adopted either - a request from a process that no longer exists is not a
        /// client, and adopting it would be the guard watching a number instead of a process.</summary>
        private void AdoptServer(int pid)
        {
            if (!orphanWatch || pid <= 0 || pid == Environment.ProcessId) return;
            if (watchedServers.Contains(pid)) return; // already one of the sessions this window is kept for
            if (!ReaderProtocol.IsProcessAlive(pid)) return;
            watchedServers.Add(pid);
            if (sessionRecord is not null)
            {
                sessionRecord.ServerPid = pid;
                ReaderProtocol.WriteAtomic(paths.ReaderSessionFile, sessionRecord);
            }
            ui.Line($"Orphan guard now watches server pid {pid} too — {watchedServers.Count} agent session(s) use this window.", Tone.Muted);
        }

        /// <summary>Is every agent session this window was kept for gone? Dead pids are dropped as they are
        /// noticed, which is what makes that answer true without a heartbeat file: the operating system knows
        /// whether a pid lives, and a live server asks again. Pid reuse is the one thing this cannot see, and
        /// it is the same exposure the single-pid guard always had - the idle timeout, not the pid, is what
        /// ends a window nobody is using.</summary>
        private bool NoAgentLeft()
        {
            _ = watchedServers.RemoveAll(pid => !ReaderProtocol.IsProcessAlive(pid));
            return watchedServers.Count == 0;
        }

        /// <summary>The honest close summary: what this session actually did, in the numbers the ledgers hold and
        /// the paths they name. It is decoration, so it lives only on the rich path — a pipe gets the plain
        /// ending line, which is what it has always printed.
        ///
        /// A method rather than the local function it was: a nested function inside the poll loop is exactly what
        /// MA0051's statement budget counts, and it could not be reached from any of the three close paths without
        /// being declared above all of them. It takes no parameters because the state it reports is this run's,
        /// and it is read only while the run is alive — passing it in would mean re-passing five ledgers to read
        /// counters that cannot change after the loop has returned.</summary>
        private void PrintSessionSummary()
        {
            if (!ui.Rich) return;
            ui.Line();
            using var s = ui.Section("Read session summary");
            s.Kv("duration", $"{DateTimeOffset.UtcNow - openedUtc:hh\\:mm\\:ss}", 16, Tone.Muted);
            s.Kv("reads served", readsServed.ToString(), 16, readsServed > 0 ? Tone.Success : Tone.Muted);
            s.Kv("vault writes", "0 — this session could not write", 16, Tone.Muted);
            s.Kv("copy asks", consent.Prompted.ToString(), 16, Tone.Muted);
            s.Kv("clipboard copies", copies.Total.ToString(), 16, copies.Total > 0 ? Tone.Accent : Tone.Muted);
            // F13 counted separately from copies on purpose: a command that was given the value
            // is a different exposure than a paste, and a human reading this summary has to be
            // able to tell the two apart.
            s.Kv("pipe asks", pipes.Prompted.ToString(), 16, Tone.Muted);
            s.Kv("commands run", pipes.Runs.ToString(), 16, pipes.Runs > 0 ? Tone.Accent : Tone.Muted);
            // What the counts above only imply: WHICH lookups this session answered. A search term
            // and an entry path are metadata (they are what the agent's own tool results show), and
            // a value is never in this window's records, so listing them adds no exposure — it closes
            // the gap between "reads served 4" and a human being able to see what was read.
            s.Line("looked at:", Tone.Muted);
            if (reads.Count == 0)
                s.Line("  - nothing was looked up: no search, no entry read", Tone.Muted);
            else
            {
                foreach (var r in reads.Shown()) s.Line($"  - {r}", Tone.Muted);
                if (reads.HiddenCount > 0)
                    s.Line($"  - … {reads.HiddenCount} more not listed here — the protocol files hold the whole exchange", Tone.Muted);
            }
            // Per entry, and what the human had allowed for it: "2 copies" is only honest
            // next to "you had allowed that entry for the session". Each group of rows here is
            // under its own heading: without one, a list of paths under a list of paths reads as
            // one list, and these three say different things about the session.
            s.Line("copies, per entry:", Tone.Muted);
            foreach (var c in consent.Entries())
                s.Line($"  - {c.Path} ×{c.Copies} · your permission: {CopyConsent.Describe(c.Grant)}" +
                    (c.Copies == 0 ? " · never copied" : ""), Tone.Muted);
            if (consent.Entries().Count == 0)
                s.Line(copies.Total > 0 ? "  - (no per-entry record)" : "  - nothing was allowed, so nothing could be copied", Tone.Muted);
            if (copies.Total > 0)
                s.Line("the clipboard is write-only: this session never read it back", Tone.Muted);
            // Per command, because for a pipe the permission is for the command, not just the
            // entry — the thing a human is deciding to allow.
            s.Line("commands, per entry:", Tone.Muted);
            foreach (var p in pipes.Entries())
                s.Line($"  - {p.Path} → {p.Command} ×{p.Runs} · your permission: {PipeConsent.Describe(p.Grant)}" +
                    (p.Runs == 0 ? " · never run" : ""), Tone.Muted);
            if (pipes.Entries().Count == 0 && pipes.Runs == 0)
                s.Line("  - no command was asked for, so none could run", Tone.Muted);
            if (pipes.Runs > 0)
                s.Line("each run had the password on its standard input only, and its output was masked", Tone.Muted);
        }

        /// <summary>The last thing the session does, on every exit that unwinds (close, idle, orphan guard) and
        /// from the interrupt handler: no `clip` child of this session may still be running when it goes.
        /// Stopping them here is what keeps the window's promise true - every copy and every clear either
        /// happened while this window was open to say so, or is finished here, before the window closes. Then
        /// this window removes its own session record - and only its own, in case another reader opened after
        /// this one's last check (a session file that names a different pid stays for that window to clean
        /// up).</summary>
        private async Task FinishSessionAsync(string password)
        {
            await copies.FinishAtSessionEndAsync(cli, cfg, password, ui).ConfigureAwait(false);
            RemoveOwnSessionRecord();
        }

        /// <summary>One rule, used by every way this window ends: the session record goes away only if it names
        /// THIS process. A record belonging to a different reader stays for that window to remove, and deleting
        /// it here would tell that window's agent client that its session is over when it is not.</summary>
        private void RemoveOwnSessionRecord()
        {
            if (!File.Exists(paths.ReaderSessionFile)) return;
            var owned = ReaderProtocol.TryReadAtomic<ReaderSession>(paths.ReaderSessionFile)?.Pid == Environment.ProcessId;
            if (owned) File.Delete(paths.ReaderSessionFile);
        }
    }


    private static async Task<ReaderResult> ServiceAsync(VaultConfig cfg, KeePassXCCli cli, string password, ReaderCommand cmd,
        ClipboardCopies copies, CopyConsent consent, PipeConsent pipes, ConsoleUi ui, CancellationToken ct)
    {
        try
        {
            // One method per verb, in the order the verbs are documented (SPEC.md F4-F13). The dispatch and the
            // catch stay together here on purpose: this is the one place that decides what a failed operation
            // means for the window - a keepassxc-cli failure is an answer with the window's secrets redacted out
            // of it, never an exception that ends the session mid-request.
            return cmd.Op switch
            {
                "search" => await SearchAsync(cfg, cli, password, cmd, ct).ConfigureAwait(false),
                "get" => await GetAsync(cfg, cli, password, cmd, ct).ConfigureAwait(false),
                "copy-allow" => await CopyAllowAsync(cfg, cli, password, cmd, copies, consent, ui, ct).ConfigureAwait(false),
                "copy" => await CopyAsync(cfg, cli, password, cmd, copies, consent, ui, ct).ConfigureAwait(false),
                "pipe-allow" => await PipeAllowAsync(cfg, cli, password, cmd, copies, pipes, ui, ct).ConfigureAwait(false),
                "pipe" => await PipeAsync(cfg, cli, password, cmd, pipes, ui, ct).ConfigureAwait(false),
                // An op this build does not know: the window answers, it does not stop. A newer agent server
                // and an older window are two programs, and the older one says what it could not do.
                _ => new ReaderResult { Id = cmd.Id, Ok = false, Error = $"unknown op '{cmd.Op}'" },
            };
        }
        catch (KeePassXCCliException ex)
        {
            return new ReaderResult { Id = cmd.Id, Ok = false, Error = Redact.Apply(ex.Message, [password, .. cfg.KnownSecrets]) };
        }
    }

    /// <summary>F4 - the entry list for a term. Only the paths are returned, and a leading '/' is the CLI's
    /// own, not part of a path a human or an agent would type.</summary>
    private static async Task<ReaderResult> SearchAsync(VaultConfig cfg, KeePassXCCli cli, string password, ReaderCommand cmd, CancellationToken ct)
    {
        var search = await cli.SearchAsync(cfg.MainVaultPath, password, cfg.MainKeyfilePath, cmd.Arg, ct).ConfigureAwait(false);
        var paths = search.StdOut
            .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(p => p.TrimStart('/'));
        return Done(cmd, string.Join('\n', paths), password);
    }

    /// <summary>F4 - one entry, as keepassxc-cli prints it. The password field is PROTECTED in that output,
    /// so this never carries a value (SPEC.md: plain `show` masks it).</summary>
    private static async Task<ReaderResult> GetAsync(VaultConfig cfg, KeePassXCCli cli, string password, ReaderCommand cmd, CancellationToken ct)
    {
        var show = await cli.ShowAsync(cfg.MainVaultPath, password, cfg.MainKeyfilePath, cmd.Arg, ct: ct).ConfigureAwait(false);
        return Done(cmd, show.StdOut, password);
    }

    /// <summary>F6 - the human's decision about ONE entry, asked with one keystroke in this window.
    ///
    /// INV-G - asking is the only flow that waits for a human, and the agent chooses when to ask, so it can
    /// ask before it plans the paste instead of blocking in the middle of a task.</summary>
    private static async Task<ReaderResult> CopyAllowAsync(VaultConfig cfg, KeePassXCCli cli, string password, ReaderCommand cmd,
        ClipboardCopies copies, CopyConsent consent, ConsoleUi ui, CancellationToken ct)
    {
        // INV-G — the human's decision about ONE entry. Asking is the only flow that
        // waits for a keystroke, and the agent chooses when to ask, so it can ask
        // before it plans the paste instead of blocking in the middle of a task.
        var path = CopyConsent.Key(cmd.Arg);
        if (path.Length == 0)
            return new ReaderResult { Id = cmd.Id, Ok = false, Error = "no entry path given" };

        var existing = consent.Of(path);
        // What the agent says this is for (#91), in displayable shape. It is shown at the ask and
        // logged with the copy; it is never part of the key above, so a reworded reason cannot
        // mint a new ask or re-open a standing yes.
        var says = StatedPurpose(cmd, password, cfg);
        // INV-G: an answer that is STILL GOOD is never asked again. A yes — one copy, or
        // the whole session — stands whether or not the agent passes again:true, because
        // re-asking a human who already said yes could only interrupt them to widen or
        // narrow a decision they made. What a deliberate re-ask CAN revisit is a no (the
        // human reconsidering) and a spent one-time permission (a new copy is a new
        // decision). Both still show up in the window, so the record stays complete.
        var revisit = cmd.Reask && existing is CopyGrant.Denied or CopyGrant.Used;
        if (existing != CopyGrant.None && !revisit)
            return StandingCopyAnswer(cmd, path, existing, says, consent, ui);

        // Do not ask about something that does not exist — a human should never be
        // prompted to approve a typo, and the path they approve should be the real one.
        // Same rule for the pipe ask (F13): see UnknownEntryAsync.
        var unknown = await UnknownEntryAsync(cmd, cfg, cli, password, path, ct).ConfigureAwait(false);
        if (unknown is not null) return unknown;

        return AskCopyConsent(cmd, path, existing, says, consent, copies, ui);
    }

    /// <summary>The answer for an entry this session has already decided: no prompt either way.</summary>
    private static ReaderResult StandingCopyAnswer(ReaderCommand cmd, string path, CopyGrant existing, string says,
        CopyConsent consent, ConsoleUi ui)
    {
        // Checking, or asking again about an entry that is already allowed: no prompt
        // either way. The window logs it, so "the agent asked twice" is still visible.
        // If the stated reason has changed since the human answered, the line says so: the
        // permission stands (that is INV-G), and what the human could not otherwise see is
        // that the thing they agreed to is now being used for something else.
        var drift = says.Length > 0 && !string.Equals(says, consent.StatedPurpose(path), StringComparison.Ordinal);
        consent.NotePurpose(path, says);
        ui.Line($"{DateTime.Now:HH:mm:ss}  clipboard check: '{path}' — {CopyConsent.Describe(existing)}{(cmd.Reask ? " (asked again — your earlier answer stands)" : " (not asked again)")}" +
            (drift ? $" (the reason it says now: {says})" : ""), Tone.Muted);
        // Prompted stays false here, and that is the whole point of the flag: the tool
        // may tell the agent "the human was not interrupted" only for this branch.
        return new ReaderResult { Id = cmd.Id, Ok = true, Output = ReaderProtocol.GrantName(existing) };
    }

    /// <summary>Puts the copy question in front of the human - the prompt box, its plain-text form for a
    /// transcript, and the window line saying a question is open - and hands back the two strings the key
    /// reader repeats. Nothing is decided here.</summary>
    private static (string Plain, string KeysLine) ShowCopyAsk(string path, CopyGrant existing,
        string says, CopyConsent consent, ConsoleUi ui)
    {
        var ttl = ReaderProtocol.DefaultClipboardTtlSeconds;
        // Two states can be prompted a second time: a no, and a one-time permission that
        // is already spent. The prompt names that state, so a human can see what their
        // key replaces instead of reading every prompt as a fresh request. (A yes is
        // never re-asked at all — see above.)
        var now = CopyConsent.CurrentAnswer(existing);
        // Three explicit keys, and nothing else answers. Enter, Esc or a stray letter must
        // never record a refusal — a denial is sticky, so only y / a / n may decide. These
        // words are the contract: the same on every surface (prompt, repeat hint, tool
        // description, docs).
        var keys = "y = just this one copy · a = this entry, whole session · n = " +
                   (existing == CopyGrant.Denied ? "still no" : "no");
        var keysLine = $"[{keys} · any other key changes nothing]";
        var plain = $"\nCopy the password for '{path}'?\n" +
                    (says.Length == 0 ? "" : $"   agent says : {says}\n") +
                    (now.Length == 0 ? "" : $"   {now} — your answer now replaces that\n") +
                    $"   this replaces what is on your clipboard now, and it clears itself in {ttl} s\n" +
                    $"   {keysLine}: ";
        ui.PromptBox($"copy to clipboard: '{path}'",
            (now.Length == 0 ? "" : now + " — this answer replaces it · ") +
            $"replaces your clipboard for {ttl} s · {keys} · any other key changes nothing",
            says);
        consent.NotePrompt();
        // The stated reason is kept with the entry for the rest of this window (#91), so the copy
        // line can name the reason for a copy whose call did not restate one. It is not a
        // permission and it decides nothing: the grant above is the decision.
        consent.NotePurpose(path, says);
        // The log line names a re-ask and says what it replaces: an answer that changes
        // an earlier one has to read as such in the window, not just in the prompt.
        var secs = (int)ReaderProtocol.ConsentPromptTimeout.TotalSeconds;
        var askNote = now.Length == 0
            ? $"waiting for your key in this window (up to {secs} s)"
            : $"re-ask: {now}; your key now replaces that (up to {secs} s)";
        ui.Line($"{DateTime.Now:HH:mm:ss}  clipboard ask  : '{path}' — {askNote}", Tone.Muted);
        return (plain, keysLine);
    }

    /// <summary>Waits for one key at the copy question and records what it decided.</summary>
    private static ReaderResult AskCopyConsent(ReaderCommand cmd, string path, CopyGrant existing,
        string says, CopyConsent consent, ClipboardCopies copies, ConsoleUi ui)
    {
        var (plain, keysLine) = ShowCopyAsk(path, existing, says, consent, ui);
        // A copy started before this question can reach its deadline DURING the question, and
        // nothing else runs while the window is parked here — so this is where that clear gets
        // noticed. Same Reap() the poll loop uses, not a second version of it (#85).
        var answer = ApproverConsole.ReadConsent(ui, ui.Rich ? "" : plain, keysLine, ReaderProtocol.ConsentPromptTimeout,
            onIdle: () => copies.Reap(ui));
        // Only a real key changes anything. Silence is NOT a second answer: a human who was
        // away from the window must not undo a decision they made in it, so an unanswered
        // re-ask leaves a no — or a spent permission — exactly as sticky as it was. The
        // prompt already promises this ("any other key changes nothing"); a timeout is that,
        // with no key at all.
        var answered = answer != ApproverConsole.Consent.NoAnswer;
        if (answered)
            consent.Set(path, answer switch
            {
                ApproverConsole.Consent.Once => CopyGrant.Once,
                ApproverConsole.Consent.Session => CopyGrant.Session,
                ApproverConsole.Consent.Denied => CopyGrant.Denied,
                // Nobody answered: the grant stays what it was, which this call writes back unchanged.
                ApproverConsole.Consent.NoAnswer => CopyGrant.None,
                // A value outside the declared members is not an answer either.
                _ => CopyGrant.None,
            });
        var grant = consent.Of(path);
        if (answered) CopyConsent.Record(ui, path, grant);
        // Logged apart from the allow line on purpose: nothing was allowed, and the record
        // has to show an unanswered question, not a decision.
        else ui.Line($"{DateTime.Now:HH:mm:ss}  clipboard none : '{path}' — nobody answered: " +
            (existing == CopyGrant.None ? "nothing granted"
                : $"your earlier answer still stands ({CopyConsent.Describe(existing)})"), Tone.Warning);
        // "Nobody answered" is an answer to the question, not a failed request: the
        // tool has to be able to say which of the two the agent got. Prompted is true
        // either way — the question WAS put to the human; Answered is whether they gave a
        // key, which is the difference between a new decision and a missed question.
        return new ReaderResult
        {
            Id = cmd.Id,
            Ok = true,
            Output = ReaderProtocol.GrantName(grant),
            Prompted = true,
            Answered = answered,
        };
    }

    /// <summary>F6 - the copy itself. The value goes to the desktop inside keepassxc-cli's own process: it
    /// never enters this protocol, and the result carries only the TTL that was applied.</summary>
    private static async Task<ReaderResult> CopyAsync(VaultConfig cfg, KeePassXCCli cli, string password, ReaderCommand cmd,
        ClipboardCopies copies, CopyConsent consent, ConsoleUi ui, CancellationToken ct)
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
            await Task.Delay(100, ct).ConfigureAwait(false);
            if (child.HasExited) break;
        }
        if (child.Failed)
        {
            var why = await child.FailureAsync().ConfigureAwait(false);
            child.DisposeQuietly();
            return new ReaderResult { Id = cmd.Id, Ok = false, Error = Redact.Apply("keepassxc-cli clip: " + why, [password, .. cfg.KnownSecrets]) };
        }
        // The window's record of a copy says why it happened (#91): this call's stated reason if it
        // gave one, otherwise the reason the human was asked with, which is still the reason on
        // record. Nothing about that changes the permission — an unallowed copy never gets here.
        consent.NotePurpose(path, StatedPurpose(cmd, password, cfg));
        copies.Track(child, path, ttl, consent.StatedPurpose(path), ui);
        // Only a copy that really happened spends a permission.
        consent.Commit(path, ui);
        return new ReaderResult { Id = cmd.Id, Ok = true, Output = ttl.ToString() };
    }

    /// <summary>F13 - the human's decision about ONE entry with ONE command, asked the same way a copy is
    /// asked (INV-G). What differs is what the human is deciding, so the prompt shows the exact command, and
    /// the permission is for that entry WITH that command: "a" means *this* command may keep being run with
    /// this password (that is what a rotation repeats), never "any command I like".</summary>
    private static async Task<ReaderResult> PipeAllowAsync(VaultConfig cfg, KeePassXCCli cli, string password, ReaderCommand cmd,
        ClipboardCopies copies, PipeConsent pipes, ConsoleUi ui, CancellationToken ct)
    {
        // F13, gated exactly like a copy (INV-G): one entry, this session, one
        // keystroke, asked before the work starts. What differs is what the human is
        // deciding, so the prompt shows the EXACT command, and the permission is for
        // that entry WITH that command: "a" means *this* command may keep being run with
        // this password (that is what a rotation repeats), never "any command I like".
        var path = CopyConsent.Key(cmd.Arg);
        if (path.Length == 0)
            return new ReaderResult { Id = cmd.Id, Ok = false, Error = "no entry path given" };
        if (string.IsNullOrWhiteSpace(cmd.Command) || cmd.Command.Any(char.IsControl))
            return new ReaderResult { Id = cmd.Id, Ok = false, Error = "no command given — the human is asked about a specific command" };

        var pkey = ValuePipe.KeyOf(path, cmd.Command, cmd.Args);
        var shown = ValuePipe.Display(cmd.Command, cmd.Args);
        var existing = pipes.Of(pkey);
        // What the agent says this command is for (#91). For a pipe this is the whole gap the field
        // exists to close: `ssh host "bash /tmp/x.sh"` says which program starts, not which program
        // reads the value or what it does with it, and the human is the one deciding.
        var says = StatedPurpose(cmd, password, cfg);
        var revisit = cmd.Reask && existing is CopyGrant.Denied or CopyGrant.Used;
        if (existing != CopyGrant.None && !revisit)
            return StandingPipeAnswer(cmd, path, pkey, shown, existing, says, pipes, ui);

        var unknown = await UnknownEntryAsync(cmd, cfg, cli, password, path, ct).ConfigureAwait(false);
        if (unknown is not null) return unknown;

        return AskPipeConsent(cmd, path, pkey, shown, existing, says, pipes, copies, ui);
    }

    /// <summary>The answer for a command this session has already decided about this entry: no
    /// prompt. Drift is visibility only - the decision is that entry with that exact command.</summary>
    private static ReaderResult StandingPipeAnswer(ReaderCommand cmd, string path, string pkey, string shown, CopyGrant existing,
        string says, PipeConsent pipes, ConsoleUi ui)
    {
        // Drift is visibility only: the standing answer still applies to that entry with that
        // command (INV-G), and what the human could not otherwise notice is that the reason
        // they agreed to has changed underneath it.
        var drift = says.Length > 0 && !string.Equals(says, pipes.StatedPurpose(pkey), StringComparison.Ordinal);
        pipes.NotePurpose(pkey, path, shown, says);
        ui.Line($"{DateTime.Now:HH:mm:ss}  pipe check   : '{path}' → {shown} — {PipeConsent.Describe(existing)}{(cmd.Reask ? " (asked again — your earlier answer stands)" : " (not asked again)")}" +
            (drift ? $" (the reason it says now: {says})" : ""), Tone.Muted);
        // Prompted stays false here, as in the clipboard ask above.
        return new ReaderResult { Id = cmd.Id, Ok = true, Output = ReaderProtocol.GrantName(existing) };
    }

    /// <summary>Puts the pipe question in front of the human. The command line is shown exactly as the
    /// agent composed it - the human is deciding about that command, not about a kind of command.</summary>
    private static (string Plain, string KeysLine) ShowPipeAsk(string path, string pkey, string shown,
        CopyGrant existing, string says, PipeConsent pipes, ConsoleUi ui)
    {
        var now = PipeConsent.CurrentAnswer(existing);
        var keys = "y = just this one run · a = this command, whole session · n = " +
                   (existing == CopyGrant.Denied ? "still no" : "no");
        var keysLine = $"[{keys} · any other key changes nothing]";
        var plain = $"\nRun a command with the password for '{path}' on its standard input?\n" +
                    (says.Length == 0 ? "" : $"   agent says : {says}\n") +
                    $"   command  : {shown}\n" +
                    "   the password goes on that command's standard input only — never an argument,\n" +
                    "   never its environment — and whatever it prints comes back to the agent masked\n" +
                    (now.Length == 0 ? "" : $"   {now} — your answer now replaces that\n") +
                    $"   {keysLine}: ";
        ui.PromptBox($"run a command with a password: '{path}' → {shown}",
            (now.Length == 0 ? "" : now + " — this answer replaces it · ") +
            $"stdin only, output masked · {keys} · any other key changes nothing",
            says);
        pipes.NotePrompt();
        // Kept with the grant for the rest of this window (#91), so a later run of the same command
        // still says why it is being run. Not part of the key: the decision above is the permission.
        pipes.NotePurpose(pkey, path, shown, says);
        var secs = (int)ReaderProtocol.ConsentPromptTimeout.TotalSeconds;
        var askNote = now.Length == 0
            ? $"waiting for your key in this window (up to {secs} s)"
            : $"re-ask: {now}; your key now replaces that (up to {secs} s)";
        ui.Line($"{DateTime.Now:HH:mm:ss}  pipe ask     : '{path}' → {shown} — {askNote}", Tone.Muted);
        return (plain, keysLine);
    }

    /// <summary>Waits for one key at the pipe question and records what it decided, with the same rule
    /// as the copy above: silence is not a second answer.</summary>
    private static ReaderResult AskPipeConsent(ReaderCommand cmd, string path, string pkey, string shown,
        CopyGrant existing, string says, PipeConsent pipes, ClipboardCopies copies, ConsoleUi ui)
    {
        var (plain, keysLine) = ShowPipeAsk(path, pkey, shown, existing, says, pipes, ui);
        // Same as the clipboard ask: a copy can be counting down while this question is open
        // (the agent copies a password, then asks to run a command with another), and the
        // window is parked here for the whole question. The clear belongs in the log when it
        // happens, whichever question was on screen (#85).
        var answer = ApproverConsole.ReadConsent(ui, ui.Rich ? "" : plain, keysLine, ReaderProtocol.ConsentPromptTimeout,
            onIdle: () => copies.Reap(ui));
        // Same rule as the clipboard ask: silence is not a second answer, so a question the
        // human never answered leaves their earlier decision standing, sticky as before.
        var answered = answer != ApproverConsole.Consent.NoAnswer;
        if (answered)
            pipes.Set(pkey, path, shown, answer switch
            {
                ApproverConsole.Consent.Once => CopyGrant.Once,
                ApproverConsole.Consent.Session => CopyGrant.Session,
                ApproverConsole.Consent.Denied => CopyGrant.Denied,
                // Nobody answered: the grant stays what it was, which this call writes back unchanged.
                ApproverConsole.Consent.NoAnswer => CopyGrant.None,
                // A value outside the declared members is not an answer either.
                _ => CopyGrant.None,
            });
        var grant = pipes.Of(pkey);
        if (answered) PipeConsent.Record(ui, path, shown, grant);
        else ui.Line($"{DateTime.Now:HH:mm:ss}  pipe silent  : '{path}' → {shown} — nobody answered: " +
            (existing == CopyGrant.None ? "nothing granted"
                : $"your earlier answer still stands ({PipeConsent.Describe(existing)})"), Tone.Warning);
        // Same contract as the clipboard ask: Prompted says the prompt reached the human,
        // Answered says whether they gave a key.
        return new ReaderResult
        {
            Id = cmd.Id,
            Ok = true,
            Output = ReaderProtocol.GrantName(grant),
            Prompted = true,
            Answered = answered,
        };
    }

    /// <summary>F13 - run the allowed command with the entry's password on its standard input. The value is
    /// read here, in the reader, because that is the only process allowed to know it, and it is masked on the
    /// way out for the same reason (INV-E: only the process that injected the value can mask it).</summary>
    private static async Task<ReaderResult> PipeAsync(VaultConfig cfg, KeePassXCCli cli, string password, ReaderCommand cmd,
        PipeConsent pipes, ConsoleUi ui, CancellationToken ct)
    {
        // F13 — the one outbound flow for a task with no paste target: the value becomes
        // the standard input of a command. It is read here, in the reader, because that
        // is the only process allowed to know it, and it is masked on the way out for the
        // same reason (INV-E: only the process that injected the value can mask it).
        var path = CopyConsent.Key(cmd.Arg);
        if (path.Length == 0)
            return new ReaderResult { Id = cmd.Id, Ok = false, Error = "no entry path given" };
        var pkey = ValuePipe.KeyOf(path, cmd.Command, cmd.Args);
        var shown = ValuePipe.Display(cmd.Command, cmd.Args);
        if (!pipes.Allowed(pkey))
        {
            var why = pipes.Reason(path, shown, pkey);
            ui.Line($"{DateTime.Now:HH:mm:ss}  pipe NO      : '{path}' → {shown} — {why}", Tone.Warning);
            return new ReaderResult { Id = cmd.Id, Ok = false, Error = "not allowed: " + why };
        }

        var (value, noValue) = await ReadPipeValueAsync(cfg, cli, password, cmd, path, ct).ConfigureAwait(false);
        if (noValue is not null)
            return new ReaderResult { Id = cmd.Id, Ok = false, Error = noValue };

        var seconds = ReaderProtocol.PipeTimeoutSeconds(cmd.TimeoutSeconds);
        // The run's record says why it happened (#91): this call's stated reason if it gave one,
        // otherwise the reason the human was asked with. The permission was decided above by entry +
        // exact command, and nothing here is part of that decision.
        pipes.NotePurpose(pkey, path, shown, StatedPurpose(cmd, password, cfg));
        var forWhat = pipes.StatedPurpose(pkey);
        ui.Line($"{DateTime.Now:HH:mm:ss}  pipe run     : '{path}' → {shown} (up to {seconds} s · stdin only · output masked)" +
            (forWhat.Length == 0 ? "" : $" · for: {forWhat}"), Tone.Accent);
        var outcome = await ValuePipe.RunAsync(cmd.Command, cmd.Args, value,
            TimeSpan.FromSeconds(seconds), [password, .. cfg.KnownSecrets], ct).ConfigureAwait(false);
        // The value lived for this call only: ReadPipeValueAsync returns it to this method and nothing
        // after the run reads it, so this window keeps no copy of a main-vault password.

        ReportPipeRun(ui, outcome, seconds);

        // A run spends the permission when the command actually took the value — that is
        // the exposure, whether or not the command then succeeded. A child that closed
        // stdin before reading it was never given anything, so its permission stands.
        if (outcome.StdinError is null) pipes.Commit(pkey, ui);

        return new ReaderResult
        {
            Id = cmd.Id,
            Ok = true,
            Output = JsonSerializer.Serialize(new PipeWire
            {
                ExitCode = outcome.ExitCode,
                StdOut = outcome.StdOut,
                StdErr = outcome.StdErr,
                TimedOut = outcome.TimedOut,
                StdinError = outcome.StdinError,
                TimeoutSeconds = seconds,
            }, ReaderProtocol.JsonOpts),
        };
    }

    /// <summary>Returns the value to run with, or the reason there is nothing to give. Both of those are
    /// answers to the agent, not a failure of this window: a run that never happened is a clean no.</summary>
    private static async Task<(string Value, string? Error)> ReadPipeValueAsync(VaultConfig cfg, KeePassXCCli cli, string password,
        ReaderCommand cmd, string path, CancellationToken ct)
    {
        // The one clear-text value read in this program (see KeePassXCCli.ReadPasswordForPipeAsync):
        // the entry password, for this one call. It goes to the child's stdin and nowhere
        // else — not the file protocol, not the log, not the result. (Verified CLI
        // behaviour, SPEC.md: plain `show` masks it.)
        var value = await cli.ReadPasswordForPipeAsync(cfg.MainVaultPath, password, cfg.MainKeyfilePath,
            cmd.Arg, ct).ConfigureAwait(false);
        if (value.Length == 0)
            return ("", $"'{path}' has no password to give - nothing was run");
        if (value.Contains('\n', StringComparison.Ordinal))
            // Same contract as the file/pipe ingest (SPEC.md F2): one line, never a
            // silently truncated first line.
            return ("", "the entry's password is multi-line - this flow hands a command exactly one line");
        return (value, null);
    }

    /// <summary>What the window says about one run, under the line that started it. Every outcome gets a
    /// line, including success: a human who allowed a command to see a password should be able to see what
    /// happened to it.</summary>
    private static void ReportPipeRun(ConsoleUi ui, PipeOutcome outcome, int seconds)
    {
        if (outcome.TimedOut)
            ui.Line($"                  timed out after {seconds} s — the command and anything it started were stopped", Tone.Warning);
        else if (outcome.StdinError is not null)
            ui.Line($"                  {outcome.StdinError}", Tone.Warning);
        else if (outcome.ExitCode != 0)
            ui.Line($"                  exit {outcome.ExitCode}", Tone.Warning);
        else
            ui.Line("                  exit 0", Tone.Muted);
    }

    /// <summary>The reason the agent says it is asking (#91), in the shape this window may show or log.
    ///
    /// Redacted first, like every other piece of text that reaches a terminal from a process that holds the
    /// vault password: the agent never holds that password, but a value can be repeated in prose, and a
    /// secret printed into a window or written into a log line is out of the room either way. Then folded to
    /// one line and cut to the limit the tool edge already enforces — both only ever bite on a client that
    /// did not come through that edge, and the window's record is one event per line, so a purpose that
    /// wrapped would read as two events.
    ///
    /// An empty result means nothing was stated, which is not the same as an empty sentence: nothing is
    /// printed then, never a bare label.</summary>
    private static string StatedPurpose(ReaderCommand cmd, string password, VaultConfig cfg)
    {
        var text = (cmd.Purpose ?? "").Trim();
        if (text.Length == 0) return "";
        text = string.Concat(Redact.Apply(text, [password, .. cfg.KnownSecrets])
            .Select(c => char.IsControl(c) ? ' ' : c)).Trim();
        if (text.Length <= ReaderProtocol.PurposeLimit) return text;
        // The cut is shown, not hidden — and the marker is ASCII on purpose: this line is written to
        // whatever terminal a human happens to have, and a marker that degrades to a dot or a question
        // mark hides the very thing it exists to say. The total stays at the limit.
        return text[..(ReaderProtocol.PurposeLimit - 3)] + "...";
    }

    /// <summary>Does this entry path really exist? Asked before ANY prompt that names an entry —
    /// the clipboard ask (INV-G) and the command ask (F13) alike — so a human is never asked to
    /// approve a typo, and the path they approve is the real one.
    ///
    /// Validated with `search` (the same way the agent got the path from vault_search), NOT with
    /// `show`: `clip` resolves paths the way search prints them, so a stricter check here would
    /// reject entries that copy fine. Returns null when the path is real, otherwise the honest
    /// answer to send back in its place.</summary>
    private static async Task<ReaderResult?> UnknownEntryAsync(ReaderCommand cmd, VaultConfig cfg, KeePassXCCli cli,
        string password, string path, CancellationToken ct)
    {
        var leaf = path.Contains('/', StringComparison.Ordinal) ? path[(path.LastIndexOf('/', StringComparison.Ordinal) + 1)..] : path;
        var probe = await cli.TrySearchAsync(cfg.MainVaultPath, password, cfg.MainKeyfilePath, leaf, ct).ConfigureAwait(false);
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
                Id = cmd.Id,
                Ok = false,
                Error = Redact.Apply("keepassxc-cli search: " + probe.FailureSummary, [password, .. cfg.KnownSecrets]),
            };
        if (!candidates.Contains(path, StringComparer.Ordinal))
            return new ReaderResult
            {
                Id = cmd.Id,
                Ok = false,
                Error = Redact.Apply($"no entry at that path — {(candidates.Count == 0 ? $"nothing named '{leaf}' was found" : "close names: " + string.Join(", ", candidates.Take(3)))}",
                    [password, .. cfg.KnownSecrets]),
            };
        return null;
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
        public async Task FinishAtSessionEndAsync(KeePassXCCli cli, VaultConfig cfg, string password, ConsoleUi ui)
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
                    cfg.MainVaultPath, password, cfg.MainKeyfilePath, path, 1, cts.Token).ConfigureAwait(false);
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

        /// <summary>Starts the record line for a copy that happened. <paramref name="purpose"/> is the reason on
        /// record for it (#91) — appended to the same line, because the window's log is one event per line and
        /// a reason that wraps would read as a second event.</summary>
        public void Track(CliChild child, string entryPath, int ttl, string purpose, ConsoleUi ui)
        {
            _live.Add(new Entry(child, entryPath, ttl));
            Total++;
            ui.Line($"{DateTime.Now:HH:mm:ss}  clipboard copy : {entryPath} → your clipboard (clears in {ttl} s)" +
                (purpose.Length == 0 ? "" : $" · for: {purpose}"), Tone.Accent);
        }

        /// <summary>Notes the timers that have fired. Called on every poll tick AND from the idle branch of a
        /// consent prompt (<see cref="ApproverConsole.ReadConsent"/>), so the window says "cleared" within a
        /// second of the clipboard actually going empty even when the session is parked waiting for a key —
        /// a parked window is a stopped poll loop, which is how a clear came to be reported 18 s late
        /// (#85). Safe to call from either place: one thread services one request at a time, a reaped child
        /// leaves the list, and the two callers can never run at once. A copy that produced output (a
        /// failure keepassxc-cli reported late, after we had already answered) is shown too — a silent
        /// failure here would be the one thing a human could not see.</summary>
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
            /// <summary>The last reason the agent stated for this entry (#91) — in memory only, like the
            /// grant itself. It is not part of the key: the permission is this entry, and a reworded reason
            /// must never look like a new ask. It is remembered so the copy line can say why the copy
            /// happened when the copy itself does not restate it.</summary>
            public string Purpose { get; set; } = "";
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
            var row = _rows.Find(r => string.Equals(r.Path, path, StringComparison.Ordinal));
            if (row is null) _rows.Add(row = new Entry(path));
            return row;
        }

        public CopyGrant Of(string path) => _rows.Find(r => string.Equals(r.Path, path, StringComparison.Ordinal))?.Grant ?? CopyGrant.None;

        public void Set(string path, CopyGrant grant) => RowFor(path).Grant = grant;

        /// <summary>The reason last stated for this entry, or "" (nothing has been said about it).</summary>
        public string StatedPurpose(string path) =>
            _rows.Find(r => string.Equals(r.Path, path, StringComparison.Ordinal))?.Purpose ?? "";

        /// <summary>Records what the agent says this is for (#91). Never part of the decision: it changes no
        /// grant and mints no ask. Empty is not a statement, so it never erases an earlier one.</summary>
        public void NotePurpose(string path, string purpose)
        {
            if (purpose.Length == 0) return;
            RowFor(path).Purpose = purpose;
        }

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

        public static void Record(ConsoleUi ui, string path, CopyGrant grant) =>
            ui.Line($"{DateTime.Now:HH:mm:ss}  clipboard allow: '{path}' — {Describe(grant)}",
                grant is CopyGrant.Once or CopyGrant.Session ? Tone.Success : Tone.Warning);

        public static string Describe(CopyGrant grant) => grant switch
        {
            CopyGrant.Once => "allowed: this entry, one copy",
            CopyGrant.Session => "allowed: this entry, for the whole session",
            CopyGrant.Denied => "you refused this entry for this session",
            CopyGrant.Used => "its one copy was used",
            CopyGrant.None => "no answer - nothing granted",
            _ => "no answer - nothing granted",
        };

        /// <summary>What the human has ALREADY answered, phrased for them to read in a prompt. Only
        /// reachable for the two states a re-ask may revisit — a no, and a one-time permission that
        /// is spent. A yes that still stands is answered without any prompt (see the copy-allow
        /// guard), so it never needs a sentence here.</summary>
        public static string CurrentAnswer(CopyGrant grant) => grant switch
        {
            CopyGrant.Used => "the one copy you allowed for this entry has been used",
            CopyGrant.Denied => "you said no to this entry earlier in this session",
            // Nothing to show: a question never asked, and a yes that is still good (that entry is
            // copied without any prompt, so this prompt never runs for it).
            CopyGrant.None or CopyGrant.Once or CopyGrant.Session => "",
            // A value outside the declared members (a sidecar from a newer build): nothing to show, and
            // the grant itself was already read as None by the caller.
            _ => "",
        };

        public List<(string Path, int Copies, CopyGrant Grant)> Entries() =>
            _rows.ConvertAll(r => (r.Path, r.Copies, r.Grant));
    }

    /// <summary>Which (entry, command) pairs this session's human agreed a password may be piped
    /// into (SPEC.md F13 / SECURITY.md invariant 14).
    ///
    /// The state machine is deliberately the same one the clipboard gate uses — a per-entry yes, a
    /// refusal that sticks, one use or the whole session, in memory only, never re-asking a yes that
    /// still stands — because the guarantee being kept is the same. It is a SEPARATE ledger because a
    /// permission in one channel is not a permission in the other: allowing a paste does not allow
    /// handing the same password to a command, and the human must be asked about the thing that is
    /// actually going to happen.
    ///
    /// Keyed by entry AND the exact command (its name and every argument): a session grant means
    /// *this* command may keep being run with this password — which is what rotating a credential
    /// repeats, week after week — while a different command is a different question. A grant therefore
    /// describes an exposure the human has seen in full, not a class of them.</summary>
    private sealed class PipeConsent
    {
        private sealed record Entry(string Key, string Path, string Command)
        {
            public CopyGrant Grant { get; set; } = CopyGrant.None;
            public int Runs { get; set; }
            /// <summary>The last reason the agent stated for this entry with this command (#91) — in memory
            /// only, like the grant. Not part of the key, so rewording never mints a new ask; remembered so
            /// the run line can say why the run happened when the run itself does not restate it.</summary>
            public string Purpose { get; set; } = "";
        }

        private readonly List<Entry> _rows = [];

        /// <summary>Commands this window was asked to run — counted in the close summary next to the
        /// runs, because being asked is a cost too.</summary>
        public int Prompted { get; private set; }

        /// <summary>Runs that actually happened.</summary>
        public int Runs { get; private set; }

        public void NotePrompt() => Prompted++;

        private Entry RowFor(string key, string path, string command)
        {
            var row = _rows.Find(r => string.Equals(r.Key, key, StringComparison.Ordinal));
            if (row is null) _rows.Add(row = new Entry(key, path, command));
            return row;
        }

        public CopyGrant Of(string key) => _rows.Find(r => string.Equals(r.Key, key, StringComparison.Ordinal))?.Grant ?? CopyGrant.None;

        public void Set(string key, string path, string command, CopyGrant grant) =>
            RowFor(key, path, command).Grant = grant;

        /// <summary>The reason last stated for this entry with this command, or "" (nothing has been said).</summary>
        public string StatedPurpose(string key) =>
            _rows.Find(r => string.Equals(r.Key, key, StringComparison.Ordinal))?.Purpose ?? "";

        /// <summary>Records what the agent says this run is for (#91) — never part of the decision, never an
        /// ask. Empty is not a statement, so it never erases an earlier one.</summary>
        public void NotePurpose(string key, string path, string command, string purpose)
        {
            if (purpose.Length == 0) return;
            RowFor(key, path, command).Purpose = purpose;
        }

        public bool Allowed(string key) => Of(key) is CopyGrant.Once or CopyGrant.Session;

        /// <summary>Why a run is refused, in words the agent can act on. Note that a session
        /// permission for a NEARLY identical command is not a permission for this one — the commonest
        /// way to land here, and it needs a different answer from never having asked.</summary>
        public string Reason(string path, string command, string key)
        {
            var near = _rows.Find(r => string.Equals(r.Path, path, StringComparison.Ordinal) && r.Grant is CopyGrant.Session);
            var extra = near is null
                ? ""
                : $" (you did allow '{near.Command}' with this entry — this is a different command, so it is a new ask)";
            return Of(key) switch
            {
                CopyGrant.Denied => $"the human said no to '{command}' with '{path}' in this session — ask them in chat, or call vault_pipe_allow with again:true only if you genuinely mean to re-ask",
                CopyGrant.Used => $"the one-time permission for '{command}' with '{path}' was already used — ask again (vault_pipe_allow with again:true) if you need another run",
                _ => $"no permission for '{command}' with '{path}' — ask the human first with vault_pipe_allow{extra}",
            };
        }

        /// <summary>The run happened (the command was given the value): spend a one-time permission,
        /// keep the session one, count it.</summary>
        public void Commit(string key, ConsoleUi ui)
        {
            var row = _rows.Find(r => string.Equals(r.Key, key, StringComparison.Ordinal));
            if (row is null) return;
            row.Runs++;
            Runs++;
            if (row.Grant == CopyGrant.Once)
            {
                row.Grant = CopyGrant.Used;
                ui.Line($"{DateTime.Now:HH:mm:ss}  pipe used    : permission for '{row.Command}' with '{row.Path}' was for one run — it is spent", Tone.Muted);
            }
        }

        public static void Record(ConsoleUi ui, string path, string command, CopyGrant grant) =>
            ui.Line($"{DateTime.Now:HH:mm:ss}  pipe allow   : '{path}' → {command} — {Describe(grant)}",
                grant is CopyGrant.Once or CopyGrant.Session ? Tone.Success : Tone.Warning);

        public static string Describe(CopyGrant grant) => grant switch
        {
            CopyGrant.Once => "allowed: this command, one run",
            CopyGrant.Session => "allowed: this command, for the whole session",
            CopyGrant.Denied => "you refused this command for this session",
            CopyGrant.Used => "its one run was used",
            CopyGrant.None => "no answer - nothing granted",
            _ => "no answer - nothing granted",
        };

        /// <summary>What the human has ALREADY answered, phrased for them to read in a prompt. Only
        /// reachable for the two states a re-ask may revisit — a no, and a one-time permission whose
        /// run has happened.</summary>
        public static string CurrentAnswer(CopyGrant grant) => grant switch
        {
            CopyGrant.Used => "the one run you allowed for this command has happened",
            CopyGrant.Denied => "you said no to this command earlier in this session",
            // Nothing to show: a question never asked, and a yes that is still good (that command runs
            // without any prompt, so this prompt never runs for it).
            CopyGrant.None or CopyGrant.Once or CopyGrant.Session => "",
            // A value outside the declared members (a sidecar from a newer build): nothing to show, and
            // the grant itself was already read as None by the caller.
            _ => "",
        };

        public List<(string Path, string Command, int Runs, CopyGrant Grant)> Entries() =>
            _rows.ConvertAll(r => (r.Path, r.Command, r.Runs, r.Grant));
    }

    /// <summary>Which lookups this session answered — the search terms and entry paths it was asked
    /// for, how often, and whether the answer came back an error. Only the close summary reads it.
    ///
    /// Nothing in here can be a secret: `search` answers with paths and `get` answers with the
    /// password masked, so this process never holds a value that could be listed (SPEC.md INV-A/INV-F) —
    /// what is recorded is exactly what the agent's own tool results already show. Repeats of the same
    /// lookup merge into one line with a count, and the list is bounded: a terminal is a screen, and the
    /// protocol files are the complete record.</summary>
    private sealed class ReadLedger
    {
        /// <summary>How many rows the summary prints before it says how many it left out.</summary>
        public const int MaxShown = 12;

        private sealed record Row(string Op, string Target, bool Failed)
        {
            public int Times { get; set; } = 1;

            /// <summary>Entries a successful search returned; -1 when the row is not a search answer.</summary>
            public int Matches { get; set; } = -1;

            public string Describe() => this switch
            {
                { Op: "search", Failed: false, Matches: >= 0 } =>
                    $"search \"{Target}\" → {Matches} {(Matches == 1 ? "entry" : "entries")}{Suffix(Times)}",
                { Op: "search", Failed: false } => $"search \"{Target}\"{Suffix(Times)}",
                { Op: "search", Failed: true } => $"search \"{Target}\" — answered an error{Suffix(Times)}",
                { Failed: false } => $"get {Target}{Suffix(Times)}",
                _ => $"get {Target} — answered an error{Suffix(Times)}",
            };

            private static string Suffix(int times) => times > 1 ? $" ×{times}" : "";
        }

        private readonly List<Row> _rows = [];

        public int Count => _rows.Count;

        public IReadOnlyList<string> Shown() => [.. _rows.Take(MaxShown).Select(r => r.Describe())];

        public int HiddenCount => Math.Max(0, _rows.Count - MaxShown);

        /// <summary>Records one answered request. Only a lookup is recorded: a copy and a command run
        /// have their own per-entry record in the same summary, and an ask for permission is neither —
        /// counting it as a read would misstate what the session did.</summary>
        public void Note(string op, string arg, ReaderResult result)
        {
            if (op is not ("search" or "get")) return;

            // The same path the consent ledgers use, so the summary's rows and the permission rows
            // name an entry identically. A search term is not a path and is kept exactly as asked.
            var target = string.Equals(op, "get", StringComparison.Ordinal) ? CopyConsent.Key(arg) : (arg ?? "").Trim();
            var failed = !result.Ok;

            var matches = -1;
            if (string.Equals(op, "search", StringComparison.Ordinal) && !failed)
                matches = result.Output
                    .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                    .Select(p => p.TrimStart('/'))
                    .Distinct(StringComparer.Ordinal)
                    .Count();

            var row = _rows.Find(r => string.Equals(r.Op, op, StringComparison.Ordinal) && string.Equals(r.Target, target, StringComparison.Ordinal) && r.Failed == failed);
            if (row is null) _rows.Add(new Row(op, target, failed) { Matches = matches });
            else
            {
                row.Times++;
                if (matches >= 0) row.Matches = matches;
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
}
