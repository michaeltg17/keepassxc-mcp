using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace KeePassXC.MCP.Tests;

/// <summary>The files this program leaves beside its config.json, read and written HERE, in the test
/// project — the reader's request/answer queue, its session record, the promotion manifest, the provenance
/// sidecar, the staging claim.
///
/// This is the whole point of #95. A test that asks the product to read its own sidecar is asking the
/// product a question it cannot answer wrongly: if the format and the reader change together, the test still
/// passes with nothing on disk holding its shape. The only other process that reads these files has the file
/// name and the JSON and nothing else, so that is what a test gets here. It duplicates the schema on
/// purpose: a field renamed in the product breaks a test, which is the claim the test was making.
///
/// What the product SAYS about these files (its refusal wording, its receipt text) is asserted where a human
/// or an agent can hear it — a verb's output, a tool call over stdio — not here.</summary>
internal static class TestProtocol
{
    internal static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    /// <summary>How long an agent may state its reason for a copy or a run, in characters. This is the number
    /// in the tool's own refusal ("purpose must be at most 200 characters") and the length the window cuts a
    /// longer reason to, marking the cut with an ASCII "...". It belongs to the ask, so it is written here in
    /// the words the agent and the human see - not read back from a product constant.</summary>
    internal const int PurposeCharacterLimit = 200;

    /// <summary>What a masked value reads as in the text an agent or a person is shown (SPEC.md E2): in a
    /// value-injecting run's stdout/stderr, in the window's log line, in a failure message. Written here as
    /// the literal because it is the string on the screen, and a test that compares against the product's own
    /// constant would still pass if the masking disappeared and only the constant stayed.
    ///
    /// This is also the one case where the test cannot get the word from its own subject: no flow here prints
    /// a vault value unmasked, so "[REDACTED]" is what a masked run says, and nothing else does.</summary>
    internal const string MaskedValueText = "[REDACTED]";

    // ---------------------------------------------------------------- the config file a person writes

    /// <summary>`config.json` as the file the user edits: these are its keys, spelled as they appear on disk.
    ///
    /// The harness used to build the application's own config record and serialise that, which meant a test
    /// could not write a config the product would not accept, and a rename of a key moved the test and the
    /// reader together with nothing in between holding the shape. A test that wants to change a setting now
    /// changes the key it would change by hand.
    ///
    /// There is deliberately no main-vault password here: that value never exists in config (SECURITY.md).</summary>
    internal sealed record TestConfig(
        string MainVaultPath,
        string? MainKeyfilePath,
        string StagingVaultPath,
        string StagingPassword,
        string KeepassxcCliPath,
        bool? AllowAgentApproverWindow = null,
        int? ReaderIdleMinutes = null);

    /// <summary>Writes that file. Indented camelCase, because a person is expected to read and edit it.</summary>
    internal static void WriteConfig(string configFile, TestConfig config) =>
        File.WriteAllText(configFile, JsonSerializer.Serialize(config, JsonOpts));

    // ---------------------------------------------------------------- the two files of one request

    /// <summary>A request to a reader window, in the shape its command file holds: the fields are the ones
    /// on disk, named as the file names them.</summary>
    internal sealed class TestRequest
    {
        public string Id { get; set; } = "";
        public string Op { get; set; } = "";
        public string Arg { get; set; } = "";
        public int TtlSeconds { get; set; }
        public bool Reask { get; set; }
        public string Command { get; set; } = "";
        public List<string> Args { get; set; } = [];
        public int TimeoutSeconds { get; set; }
        public string Purpose { get; set; } = "";
        public int ServerPid { get; set; }
    }

    /// <summary>A window's answer, as its result file holds it.</summary>
    internal sealed class TestAnswer
    {
        public string Id { get; set; } = "";
        public bool Ok { get; set; }
        public string Output { get; set; } = "";
        public string? Error { get; set; }
        public bool Prompted { get; set; }
        public bool Answered { get; set; }
    }

    /// <summary>The reader session record — the file that says a window is open, which pid it is, and which
    /// agent server that window is watching for the orphan guard (#88).</summary>
    internal sealed class TestSession
    {
        public int Pid { get; set; }
        public DateTimeOffset OpenedAtUtc { get; set; }
        public int IdleMinutes { get; set; }
        public int ServerPid { get; set; }
    }

    /// <summary>The promotion manifest, as pending-request.json holds it.</summary>
    internal sealed class TestPendingRequest
    {
        public int Version { get; set; }
        public DateTimeOffset RequestedAtUtc { get; set; }
        public string MainVaultPath { get; set; } = "";
        public List<TestStagedEntry> Entries { get; set; } = [];
        public List<TestStagedAttachment> Attachments { get; set; } = [];
    }

    internal sealed record TestStagedEntry(string Path, string Group, string Title, string Notes);

    internal sealed record TestStagedAttachment(string EntryPath, string Name, long SizeBytes, string Sha256);

    /// <summary>The exposure sidecar, as provenance.json holds it.</summary>
    internal sealed class TestProvenance
    {
        public int Version { get; set; }
        public List<TestProvenanceRecord> Records { get; set; } = [];
    }

    internal sealed class TestProvenanceRecord
    {
        public string Path { get; set; } = "";
        public string? Uuid { get; set; }
        public string Origin { get; set; } = "";
        public DateTimeOffset CreatedAtUtc { get; set; }
        public DateTimeOffset LastChangedUtc { get; set; }
    }

    /// <summary>The staging claim file (`&lt;staging-vault&gt;.claim`) — one writer at a time (#89). Its field
    /// names are the ones on disk, because a claim is read by whichever session comes next, not by the one that
    /// wrote it.</summary>
    internal sealed class TestClaim
    {
        public int Pid { get; set; }
        public string HeldFor { get; set; } = "";
        public DateTimeOffset TakenAtUtc { get; set; }
    }

    /// <summary>Promoter bookkeeping — state.json: when the last promotion ran, the main vault's mtime at that
    /// moment, and how many entries were in it. Read by `status`, written by the approver's run.</summary>
    internal sealed class TestState
    {
        public DateTimeOffset? LastPromotedUtc { get; set; }
        public DateTimeOffset? LastMainMtimeUtc { get; set; }
        public int LastPromotedEntryCount { get; set; }
    }

    /// <summary>What one value-injecting run produced, as the window puts it in the answer's `output` field:
    /// the child's exit code, its stdout and stderr ALREADY masked, whether it hit its time limit, and how long
    /// it was allowed to run. The values were masked where they were known — in the window — so this document is
    /// the only form they reach the agent in (SPEC.md F13/E2).</summary>
    internal sealed class TestPipeResult
    {
        public int ExitCode { get; set; }
        public string StdOut { get; set; } = "";
        public string StdErr { get; set; } = "";
        public bool TimedOut { get; set; }
        public string? StdinError { get; set; }
        public int TimeoutSeconds { get; set; }
    }

    // ---------------------------------------------------------------- reading and writing them

    /// <summary>Reads one of these documents, or null when it is not there.
    ///
    /// A path another process still holds open is NOT read as absent: every writer here replaces its file by
    /// an atomic move, and on Windows the instant between "it exists" and "I opened it" is a sharing
    /// violation. A poll that takes that for "the file is gone" answers a question about a live window with
    /// a false "the window closed", so the wait is paid here, in the test's own copy of the rule.</summary>
    internal static T? ReadJson<T>(string path) where T : class
    {
        for (var attempt = 0; attempt < 5; attempt++)
        {
            try
            {
                if (!File.Exists(path)) return null;
                using var stream = new FileStream(path, FileMode.Open, FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete);
                return JsonSerializer.Deserialize<T>(stream, JsonOpts);
            }
            catch (JsonException)
            {
                return null; // half-written: there is no document to read yet
            }
            catch (IOException)
            {
                Thread.Sleep(25);
            }
        }

        return null;
    }

    /// <summary>Writes one the same way: a temp file next to the target, then the move. Two processes do
    /// write these files at the same time (a window and an agent server, #88), so a test that writes one
    /// must not leave a half-written document for the other to read.</summary>
    internal static void WriteJson(string path, object value)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var tmp = path + ".tmp-" + Guid.NewGuid().ToString("N");
        File.WriteAllText(tmp, JsonSerializer.Serialize(value, JsonOpts));
        File.Move(tmp, path, overwrite: true);
    }

    internal static TestPendingRequest? ReadPendingRequest(string file) => ReadJson<TestPendingRequest>(file);

    internal static TestProvenance ReadProvenance(string file) => ReadJson<TestProvenance>(file) ?? new TestProvenance();

    internal static TestClaim? ReadClaim(string file) => ReadJson<TestClaim>(file);

    /// <summary>The report of one value-injecting run, as it sits inside the `output` field of a window answer.
    /// Its values were masked where they were known (in the window), so this document is the only form such a
    /// run reaches the agent in — and therefore the only form a test may read it in.</summary>
    internal static TestPipeResult ReadPipeResult(string json) =>
        JsonSerializer.Deserialize<TestPipeResult>(json, JsonOpts)
        ?? throw new InvalidOperationException("the output of a pipe answer is not the JSON document the protocol promises: " + json);

    /// <summary>Puts records in the exposure sidecar, as a test's starting state.
    ///
    /// A test that needs a `seen-by-model` record does not ask the product's own store to make one: the file
    /// is the state, it is a file a person can edit by hand, and writing it here says what the audit and the
    /// rotate remedy are actually given. `origin` is the word that appears in the audit listing
    /// (`generated`, `piped`, `imported-from-file`, `seen-by-model`) — spelled as the file spells it.</summary>
    internal static void SeedProvenance(TestFiles files, params (string Path, string? Uuid, string Origin)[] records)
    {
        var now = DateTimeOffset.UtcNow;
        var doc = ReadProvenance(files.ProvenanceFile);
        // The version a real ledger carries. Left at 0 (the shape of "no file yet"), a seeded file would be an
        // older format by accident, and a case about today's format would quietly be about an upgrade.
        doc.Version = 1;
        foreach (var r in records)
        {
            doc.Records.RemoveAll(x => string.Equals(x.Path, r.Path, StringComparison.Ordinal));
            doc.Records.Add(new TestProvenanceRecord
            {
                Path = r.Path,
                Uuid = r.Uuid,
                Origin = r.Origin,
                CreatedAtUtc = now,
                LastChangedUtc = now,
            });
        }

        WriteJson(files.ProvenanceFile, doc);
    }

    /// <summary>state.json, as it is on disk.</summary>
    internal static TestState ReadState(string file) => ReadJson<TestState>(file) ?? new TestState();

    /// <summary>Puts a previous promotion in state.json — the starting state the staleness warning and
    /// `status` read. Written here because a test that needs a past promote should not have to run one.</summary>
    internal static void SeedState(TestFiles files, DateTimeOffset? lastPromotedUtc, DateTimeOffset? lastMainMtimeUtc,
        int entryCount = 0) =>
        WriteJson(files.StateFile, new TestState
        {
            LastPromotedUtc = lastPromotedUtc,
            LastMainMtimeUtc = lastMainMtimeUtc,
            LastPromotedEntryCount = entryCount,
        });

    /// <summary>Where the claim on a staging database sits: beside the database it guards, named from it.</summary>
    internal static string ClaimFileFor(string stagingVaultPath) => stagingVaultPath + ".claim";

    /// <summary>The claim, when the process that wrote it is still running; null when nobody holds staging.
    /// The question is asked of the operating system, not of a clock: a session that is thinking is not a
    /// crashed one, and a machine that was asleep looks the same to a timeout.</summary>
    internal static TestClaim? LiveClaim(string claimFile)
    {
        var claim = ReadJson<TestClaim>(claimFile);
        return claim is null || !ProcessLives(claim.Pid) ? null : claim;
    }

    /// <summary>Writes a document exactly as given — used where a test wants the field names on disk to be
    /// visible in its own source rather than produced by a class it also uses to check them.</summary>
    internal static void WriteRawText(string path, string json)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var tmp = path + ".tmp-" + Guid.NewGuid().ToString("N");
        File.WriteAllText(tmp, json);
        File.Move(tmp, path, overwrite: true);
    }

    // ---------------------------------------------------------------- the window and its pid

    /// <summary>Whether a pid is a process that is still running. This is the question the orphan guard and
    /// the "is that window still there" checks ask: a process, not a clock.</summary>
    internal static bool ProcessLives(int pid)
    {
        if (pid <= 0) return false;
        if (!Process.TryGetProcessById(pid, out var proc)) return false;
        try
        {
            return !proc.HasExited;
        }
        catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return false;
        }
    }

    /// <summary>True when the session file names a window whose process is alive.</summary>
    internal static bool TryLiveSession(TestFiles files, out TestSession session)
    {
        session = ReadJson<TestSession>(files.ReaderSessionFile) ?? new TestSession();
        return session.Pid > 0 && ProcessLives(session.Pid);
    }

    // ---------------------------------------------------------------- asking a window a question

    /// <summary>The request/answer exchange of the reader protocol, driven from the test: write this
    /// request's own command file, poll for this request's own answer file, take it once.
    ///
    /// Deliberately not the product's client. A test of what a WINDOW does with a request cannot borrow the
    /// code that composes the request — the same reasoning as ProtocolProbe counting the queue by directory
    /// listing rather than asking the reader what it has queued. A window that answers a request it was never
    /// given, or leaves a request in the queue, is then visible here.
    ///
    /// `TEST:` prefixes the two answers only this helper can produce, so a test that asserts a product
    /// sentence cannot accidentally be asserting one of these.</summary>
    internal static async Task<TestAnswer> AskAsync(TestFiles files, string op, string arg,
        TimeSpan? timeout = null, CancellationToken ct = default, int ttlSeconds = 0, bool reask = false,
        string command = "", List<string>? args = null, int timeoutSeconds = 0, string purpose = "",
        int serverPid = 0)
    {
        if (!TryLiveSession(files, out _))
            return new TestAnswer { Ok = false, Error = "TEST: no live reader window is open for this config dir" };

        var id = Guid.NewGuid().ToString("N");
        var commandFile = files.ReaderCommandFile(id);
        var answerFile = files.ReaderResultFile(id);
        var deadline = DateTime.UtcNow + (timeout ?? TimeSpan.FromMinutes(4));

        WriteJson(commandFile, new TestRequest
        {
            Id = id,
            Op = op,
            Arg = arg,
            TtlSeconds = ttlSeconds,
            Reask = reask,
            Command = command,
            Args = args ?? [],
            TimeoutSeconds = timeoutSeconds,
            Purpose = purpose,
            // Stamped by the caller, not by this helper: the tests that name a pid are naming one THEY made
            // up (a dead server, #88), and this process is not one of those.
            ServerPid = serverPid == 0 ? Environment.ProcessId : serverPid,
        });

        while (DateTime.UtcNow < deadline)
        {
            await Task.Delay(150, ct).ConfigureAwait(false);
            var answer = ReadJson<TestAnswer>(answerFile);
            if (answer is null)
            {
                if (!TryLiveSession(files, out _))
                {
                    File.Delete(commandFile);
                    return new TestAnswer { Id = id, Ok = false, Error = "TEST: the reader window went away mid-request" };
                }

                continue;
            }

            File.Delete(answerFile); // this answer belongs to this id, and is taken once
            return answer;
        }

        File.Delete(commandFile); // take back the request nobody answered
        return new TestAnswer { Id = id, Ok = false, Error = "TEST: the reader window never answered" };
    }
}
