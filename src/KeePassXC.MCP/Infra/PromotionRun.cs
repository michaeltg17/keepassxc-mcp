using KeePassXC.MCP.Tools;

namespace KeePassXC.MCP.Infra;

/// <summary>One run of `keepassxc-mcp promote`, in the order the human experiences it. This is
/// <see cref="Promoter.RunAsync"/> with its phases given the names they already had: a guard that says
/// why it refuses, a warning, the manifest, the throwaway merge source, the shared password prompt (#53)
/// whose dry-run is also the credential probe, the diff on stdout, the one-key consent (#67: asked after the
/// diff is on screen, because that is the first point a human can answer it), the merge, the
/// verification, and only then the commit.
///
/// The method body is short on purpose: it reads like the exit-code contract documented on
/// <see cref="Promoter.Exit"/>, and every way out is visible there — a guard phase returns the exit it
/// chose (<see langword="null"/> means "continue"), and a phase that produces something returns it plainly. No wording,
/// no behaviour and no exit code changed on the way here; splitting a 190-line method into named parts is
/// worth doing only if the parts are the ones a reader would have written, and the tests in
/// <c>PromoteCliTests</c> are what says whether they are.
///
/// Three lifetimes stay in <see cref="RunAsync"/> rather than becoming fields, because each is correct only
/// while one scope holds:
///
/// 1. the throwaway <c>*.merge-source</c> file, deleted exactly once in the <see langword="finally"/> across every
///    early return after it exists;
/// 2. the main-vault password's name, confined to the block it is used in (see the block's own comment);
/// 3. <see cref="PromoterState"/>, loaded once for the drift warning and mutated only at commit — a field
///    would make "loaded before, saved only on success" a habit instead of a fact.</summary>
internal sealed class PromotionRun(VaultConfig cfg, ConfigPaths paths, KeePassXCCli cli)
{
    // The review, the prompts and every hint are on stderr because of the channel rule this repo runs by —
    // stdout is the machine channel. In server mode stdout carries only JSON-RPC frames (Cli/McpCommand.cs
    // sends all logging to stderr for exactly that reason); in the verbs it carries the result a script may
    // capture — the receipt of `generate`/`stage`, `status` text — and the reason for a failure goes to
    // stderr, never the value. That half is asserted, not assumed: `SecretFlowsTests` (receipt on stdout,
    // failure on stderr, value in neither) and `StatusModeTests`.
    // What this comment deliberately does NOT promise is that the split is a feature to use — no
    // `promote 1>diff.txt` contract, no supported way to save the review or the diff (#83, decided): the
    // diff's own comment says what that would put in a file. On a real terminal both streams arrive themed,
    // and a terminal has one screen, so the human reads them together — which is why the e2e tests assert on
    // the window, not on a stream. Every prompt goes through ApproverConsole: one key, masked echo, and a
    // piped stdin was already refused before this point
    // (Cli/Preflight.HumanAtATerminal, from Cli/PromoteCommand.cs).
    private readonly ConsoleUi ui = ConsoleUi.ForHuman();

    // Constructed with the run, used once — in CommitPromotionAsync, after the verification has passed:
    // flushing staging is the last thing that may change anything.
    private readonly StagingMaintenance staging = new(cli, cfg);

    /// <summary>The throwaway copy of staging the merge runs from. Named once, deleted once.</summary>
    private string MergeSourcePath => cfg.StagingVaultPath + ".merge-source";

    public async Task<Promoter.Exit> RunAsync(CancellationToken ct)
    {
        // Shared window intro (HumanWindow): who is asking, then which vault it will open. The blank line
        // stays here rather than inside the helper because this mode prints nothing in between, while the
        // reader fills that gap with its capability list — the shape each window wants.
        await HumanWindow.PrintIdentityBannerAsync(
            ui, "keepassxc-mcp promote - human approval for staged vault changes", ct).ConfigureAwait(false);
        ui.Line();
        HumanWindow.WaitForGoAhead(
            ui,
            "Press Enter in this window to begin the review (nothing has been read or merged): ",
            "nothing happens before you press Enter here");
        HumanWindow.ShowVaultIdentity(ui, cfg, includeStaging: true);

        // The claim is taken once the human has begun the review, and held for the whole run (#89). Two reasons,
        // both about the thing this flow promises: the diff the human reads is produced from a COPY of staging
        // taken below, so an entry staged during the review would be absent from the promotion they just agreed
        // to with no warning; and the flush at the end replaces that file wholesale, which is exactly the write
        // two sessions must not both make. A window opened and left is therefore the one cost, and the refusal
        // names the pid and how long it has been waiting, so the reason is never a mystery.
        using var claim = StagingClaim.TryTake(cfg, "promote");
        if (claim is null)
        {
            ui.Line();
            ui.Line(StagingClaim.RefusalText(cfg), Tone.Error);
            ui.Line("Nothing was merged and nothing was changed — run promote again once that session is done.", Tone.Error);
            return Promoter.Exit.Error;
        }
        var request = RefuseIfNothingToMerge();
        if (request is null) return Promoter.Exit.Error;

        var state = PromoterState.Load(paths);
        WarnIfMainVaultDrifted(state);
        PrintRequestManifest(request);

        var mergeSource = MergeSourcePath;
        try
        {
            await PrepareMergeSourceAsync(mergeSource, ct).ConfigureAwait(false);

            // ─── main-vault password scope ───────────────────────────────────────────────
            // The password name exists inside this block and nowhere after it. It arrives from the shared
            // prompt below, is used by the dry-run, the merge and the verification, and then it cannot be
            // written again: handing the main password to a staging call (which must use
            // cfg.StagingPassword) stops being a convention to remember and becomes a compile error.
            // A bare block is the whole mechanism — it costs nothing and cannot drift out of sync the way
            // a `finally { password = string.Empty; }` did: that store was a no-op dressed as a security
            // measure. .NET strings are immutable, and the value had already been copied into the stdin
            // write path of every CLI child, so nothing here ever erased anything.
            if (await AskMergeAndVerifyAsync(mergeSource, request, ct).ConfigureAwait(false) is { } refused) return refused;

            return await CommitPromotionAsync(request, ct).ConfigureAwait(false);
        }
        finally
        {
            TryDelete(mergeSource);
        }
    }

    /// <summary>The run's middle: ask for the main-vault password, show the live dry-run, ask the one
    /// question, merge, verify. It is a phase of its own for the reason the run has always stated: the
    /// password name exists inside this method and nowhere after it. Handing the main password to a staging
    /// call (which must use cfg.StagingPassword) stops being a convention to remember and becomes a compile
    /// error — a bare block used to do this, and before that a `finally { password = string.Empty; }` that
    /// was a no-op dressed as a security measure (.NET strings are immutable, and the value had already been
    /// copied into the stdin write path of every CLI child, so nothing there ever erased anything).
    ///
    /// Returns null to mean "continue with the commit", or the exit this phase chose. A stop before the
    /// merge is a clean no-op: every attempt of the password prompt is a read-only `merge --dry-run`, and
    /// the one question stands after the diff rather than before the password (#67) so a human answers it
    /// from what is on the screen — the manifest and the live dry-run of exactly this merge — with nothing
    /// written to the main vault yet.</summary>
    private async Task<Promoter.Exit?> AskMergeAndVerifyAsync(string mergeSource, PendingRequest request, CancellationToken ct)
    {
        var asked = await AskForMainVaultPasswordAsync(mergeSource, ct).ConfigureAwait(false);
        if (asked is not MainVaultPromptResult.Accepted unlocked)
        {
            ui.Line("The terminal went away at the password prompt — aborting. Nothing changed.", Tone.Warning);
            return Promoter.Exit.Denied;
        }

        PrintDryRunDiff(unlocked.LastProbe);

        if (AskForMergeAfterDiff(request) is { } denied) return denied;

        if (await RunMergeAsync(unlocked.Password, mergeSource, ct).ConfigureAwait(false) is { } mergeFailed) return mergeFailed;
        if (await VerifyPromotionAsync(unlocked.Password, request, ct).ConfigureAwait(false) is { } verifyFailed) return verifyFailed;
        return null;
    }

    /// <summary>Refuses, in the human's words, before anything is asked of them: no request, or a vault
    /// file that is not there. Returns null to mean "stop", and every such stop exits
    /// <see cref="Promoter.Exit.Error"/> — the three cases differ in their sentence, not in their exit, and
    /// the sentences are what a person acts on. Checked before anything is asked of the human — before the
    /// password prompt, which is now the first question in the run — so nobody types a master password into a
    /// run that could not have worked.</summary>
    private PendingRequest? RefuseIfNothingToMerge()
    {
        var request = PendingRequest.TryLoad(paths);
        if (request is null)
        {
            ui.Line();
            ui.Line("No pending promotion request. Nothing to do — the agent must call vault_promote first.", Tone.Error);
            return null;
        }
        if (!File.Exists(cfg.MainVaultPath))
        {
            ui.Line($"Main vault not found at {cfg.MainVaultPath}. Nothing changed.", Tone.Error);
            return null;
        }
        if (!File.Exists(cfg.StagingVaultPath))
        {
            ui.Line($"Staging database not found at {cfg.StagingVaultPath}. Nothing changed — the request is kept.", Tone.Error);
            return null;
        }
        return request;
    }

    /// <summary>Tells the human if the main vault was written by something outside this flow (a GUI edit,
    /// a sync tool) since the last promote — the dry-run below is still true, but it is a diff against a
    /// file they may not have expected to change. A first run says so plainly instead of staying silent,
    /// because silence here would read like a clean comparison.</summary>
    private void WarnIfMainVaultDrifted(PromoterState state)
    {
        var mainMtime = File.GetLastWriteTimeUtc(cfg.MainVaultPath);
        // Both sides are UTC instants and the comparison now says so: `seen` is stored as a DateTimeOffset
        // (it is JSON state), and comparing it to a DateTime let the compiler pick the conversion for us.
        if (state.LastMainMtimeUtc is { } seen && mainMtime != seen.UtcDateTime)
            ui.Line(
                $"WARNING: main vault file changed since the last promote (mtime {mainMtime:O} vs recorded {seen:O}) — " +
                "something wrote it outside this flow (GUI edit? sync tool?). Review the dry-run diff carefully.", Tone.Warning);
        else if (state.LastMainMtimeUtc is null)
            ui.Line("note: no previous promote is recorded; the main vault may have been edited outside this flow.", Tone.Warning);
    }

    /// <summary>What is about to move: every staged entry path, and every attachment with its name, size
    /// and sha256. This is the list the human consents to below, so it is printed from the request itself,
    /// not from a summary of it.</summary>
    private void PrintRequestManifest(PendingRequest request)
    {
        ui.Line();
        ui.Line($"Requested {request.RequestedAtUtc:O} by vault_promote:", Tone.AccentStructural);
        if (ui.Rich)
        {
            // manifest as a table with added/updated markers — what will move, per line.
            var rows = request.Entries.Select(e => new[] { "+", "entry", e.Path, "" }).ToList();
            rows.AddRange(request.Attachments.Select(a => new[] { "+", "attachment", a.EntryPath, $"{a.Name} ({a.SizeBytes} B, sha256 {a.Sha256})" }));
            ui.Table(["", "kind", "target", "attachment"], rows,
                [.. rows.Select(_ => Tone.Added)]);
        }
        else
        {
            foreach (var e in request.Entries)
                ui.Line($"  entry      {e.Path}");
            foreach (var a in request.Attachments)
                ui.Line($"  attachment {a.EntryPath} :: {a.Name} ({a.SizeBytes} B, sha256 {a.Sha256})");
        }
    }

    /// <summary>The one question that can start a merge: ONE key, no Enter, only `y` says yes — Enter, Esc
    /// or any other key means no, so nobody gets a merge they did not press. A "no" is a clean no-op:
    /// staging, vault and request all stay as they are.
    ///
    /// Where it stands is the decision (#67, recorded by the owner on 2026-12-25): ONE interruption per
    /// promote, asked after <see cref="PrintDryRunDiff"/> has put the live diff on the screen. This prompt
    /// used to stand before the master-password prompt, so the human committed to a merge before ever being
    /// shown what it would do to their live vault — and the password prompt already doubles as the read-only
    /// credential probe, so the earlier question could not be answered from anything the window had shown.
    /// <c>MANUAL_TEST.md</c> narrated the post-diff order all along (Part A: "the live <c>merge --dry-run</c>
    /// diff … → <c>y</c> → merge"), so the doc became the spec and the code followed it.
    ///
    /// The wording and the key hint are the ones this window has always used, deliberately: the prompt is the
    /// same question, only answerable, and <c>n</c> keeps meaning the same thing (exit
    /// <see cref="Promoter.Exit.Denied"/>, nothing written, request kept).</summary>
    private Promoter.Exit? AskForMergeAfterDiff(PendingRequest request)
    {
        ui.Line();
        var confirmPrompt = $"Merge these {request.Entries.Count} entries into {cfg.MainVaultPath}? [y/N] ";
        ui.PromptBox(confirmPrompt, "y merge · n keep staging · ctrl+c abort");
        if (ApproverConsole.Confirm(ui, ui.Rich ? "" : confirmPrompt)) return null;

        ui.Line("Denied. Staging and vault untouched; request kept.", Tone.Warning);
        return Promoter.Exit.Denied;
    }

    /// <summary>merge copies the source database's structure WHOLESALE — the 0.4.0 beta field run carried
    /// the staging Recycle Bin (the group + its removed copies) into the main vault. So the merge runs from
    /// a throwaway COPY of the staging database, sanitized in two steps: entry-less folders pruned (#90),
    /// then the Recycle Bin emptied. The dry-run the human reviews equals exactly what the merge will do,
    /// and the real staging — parked copies and folder skeleton included — stays untouched until
    /// verification passes and the normal flush runs (every failure path keeps everything, per the 0.3.0
    /// verification-failure contract).</summary>
    private async Task PrepareMergeSourceAsync(string mergeSource, CancellationToken ct)
    {
        File.Copy(cfg.StagingVaultPath, mergeSource, overwrite: true);

        // Prune first, bin clear last — the reason is in PruneEntrylessGroupsAsync.
        var pruned = await PruneEntrylessGroupsAsync(mergeSource, ct).ConfigureAwait(false);
        if (pruned > 0)
            ui.Line($"Excluded {pruned} folder(s) left by discarded staged entries from the merge — real staging untouched, they are not part of the promotion.", Tone.Muted);

        if (await ClearRecycleBinAsync(mergeSource, ct).ConfigureAwait(false))
            ui.Line("Excluded removed (Recycle Bin) copies from the merge — real staging untouched, they are not part of the promotion.", Tone.Muted);
    }

    /// <summary>Removes every group of the merge-source copy that has no entry anywhere under it, and
    /// returns how many were removed (#90). Staging creates the whole group chain for any grouped stage
    /// (`StagingOps.StageEntryAsync`), and a discarded entry leaves that skeleton standing, so the folders
    /// a human never asked for reach the main vault: the v0.5.0-beta.7 field run added `/Passwords/Services`
    /// and `/Passwords/Services/infra` to a real vault for one promoted entry. What is left standing is now
    /// exactly the structure that carries a promoted entry — a group holding one is never entry-less, so the
    /// invariant this installs cannot prune a group the promotion needs.</summary>
    /// <remarks>The order with <see cref="ClearRecycleBinAsync"/> is not cosmetic: `rmdir` does not delete,
    /// it parks the group in THIS database's own Recycle Bin. Clearing the bin first would leave the pruned
    /// groups alive in the copy's bin, and with a same-UUID group already in main, merge then moves
    /// MAIN's group into main's bin (measured: `Moved: '/Passwords/Recycle Bin/Services'`) — the 0.4.0
    /// anomaly, made worse. Only the topmost entry-less group of a chain is asked for, because `rmdir` is
    /// recursive. The bin group itself is never a candidate here: removing it is the next step's job.</remarks>
    private async Task<int> PruneEntrylessGroupsAsync(string dbPath, CancellationToken ct)
    {
        var lines = await cli.ListTreeLinesAsync(dbPath, cfg.StagingPassword, keyfilePath: null, ct).ConfigureAwait(false);

        // Group lines end with '/', and the root group is never printed — so these are root-relative names
        // in the same path space rmdir takes. Sentinels are neither a group nor an entry.
        var groups = lines
            .Where(static l => l.EndsWith('/', StringComparison.Ordinal))
            .Select(static l => l[..^1])
            .Where(static g => g.Length > 0)
            .Distinct(StringComparer.Ordinal)
            .ToList();

        static string LastSegment(string l) => l[(l.LastIndexOf('/', StringComparison.Ordinal) + 1)..];
        bool IsSentinel(string l) => string.Equals(LastSegment(l), "[empty]", StringComparison.Ordinal);
        bool IsEntry(string l) => !l.EndsWith('/', StringComparison.Ordinal) && !IsSentinel(l);

        var removable = groups
.Where(g => !IsRecycleBinGroup(g) && !lines.Any(l => IsEntry(l) && l.StartsWith(g + "/", StringComparison.Ordinal))).ToList();

        // rmdir takes the subtree, so a chain of empty groups is one call at its top.
        var topmost = removable
            .Where(g => !removable.Exists(other => !string.Equals(other, g, StringComparison.Ordinal)
                                                && g.StartsWith(other + "/", StringComparison.Ordinal)))
            .ToList();

        foreach (var group in topmost)
        {
            var result = await cli.RemoveGroupAsync(dbPath, cfg.StagingPassword, keyfilePath: null, group, ct).ConfigureAwait(false);
            if (result.Success) continue;
            throw new KeePassXCCliException(
                $"Could not prune the empty group '{group}' from the merge source: " + Redact.Apply(result.FailureSummary, cfg.KnownSecrets));
        }

        return topmost.Count;
    }

    private static bool IsRecycleBinGroup(string group) =>
        string.Equals(group, StagingMaintenance.RecycleBinGroupName, StringComparison.Ordinal);

    /// <summary>Asks the shared window prompt (#53) and checks each answer here, by <c>merge --dry-run</c>,
    /// which doubles as the READ-ONLY credential probe — nothing is written to the main vault until a typed
    /// password has passed it, and every try re-runs it against the current main vault. There is NO attempt
    /// budget (#66): a wrong answer is reported and the same prompt comes back, because a run that never
    /// merged already keeps staging and the request — the cap never limited the human's chances, it only
    /// ended one sitting, and an accidental Enter or Esc (which arrives here as an empty answer) spent
    /// budget without ever touching the vault. Ctrl+C is the only give-up gesture
    /// (Cli/PromoteCommand.cs: exit 130, nothing written); a terminal that goes away mid-typing is the
    /// other end, and the caller turns that into the clean no-op.</summary>
    private Task<MainVaultPromptResult> AskForMainVaultPasswordAsync(string mergeSource, CancellationToken ct) =>
        HumanWindow.TryMainVaultPasswordAsync(
            ui, cfg,
            "ctrl+c gives up · nothing is written until a password passes",
            async entered =>
            {
                // Nothing is said here. This call is the credential probe, and it fails as often as it
                // succeeds: printing the dry-run's heading before the attempt ran left a heading with no
                // diff under it on every wrong password, with the refusal line below it (the 0.4.0 manual
                // drill, #68). The heading belongs to the diff, so it is printed by PrintDryRunDiff, and
                // a human who is refused hears one thing only: that this answer was refused, and why.
                return await cli.MergeAsync(cfg.MainVaultPath, entered, cfg.MainKeyfilePath, mergeSource, cfg.StagingPassword, dryRun: true, ct: ct).ConfigureAwait(false);
            });

    /// <summary>The dry-run diff: keepassxc-cli's own lines (on 2.7.10+, <c>Added: …</c>; older builds say
    /// <c>Creating missing …</c>), rendered raw when piped and with +/- diff colours on a terminal. Within this
    /// run it is the only thing written to stdout, because it is the one output there that follows the verbs'
    /// result rule instead of the review's — result on stdout, reason and prose on stderr (see the field
    /// comment on <see cref="ui"/>).
    ///
    /// The heading is printed here, immediately above those lines, and nowhere else in the run. It used to be
    /// printed before the attempt that computes this result — the same call that doubles as the password probe —
    /// so a wrong password put a heading on the window with no diff under it and the refusal below it, and a
    /// human reading that saw a promise the next line contradicted (the 0.4.0 manual drill, #68). A heading is
    /// part of what it introduces, so the two are one unit and this is the only place either of them appears.
    ///
    /// What that rule does NOT buy is a contract to capture. Nothing reads this text, no flow saves it, and
    /// <c>promote 1&gt;diff.txt</c> is not a supported step (#83, decided): measured against keepassxc-cli
    /// 2.8.0, those lines name entry paths, group paths and UUIDs (<c>Added: '/…/Inbox'/{uuid}</c>) — a copy
    /// of part of a vault's shape, with no provenance record and no rotation prompt, which is INV-1/INV-12
    /// territory, for a caller that has no way to say what it is for. So the diff is printed for the human in
    /// front of the window and for nobody else, and it is the same result the password probe already produced:
    /// nothing here is computed twice.
    ///
    /// The prompt line filtered below is not what this build of keepassxc-cli does: its
    /// <c>Enter password to unlock …</c> prompts arrive on stderr, not in the diff. The filter is kept as a
    /// guard for a build where they were not, and removing it would be a behaviour change with no evidence.</summary>
    private void PrintDryRunDiff(CliResult dryRun)
    {
        ui.Line();
        ui.Line("merge --dry-run (computed now against the current main vault):", Tone.Muted);
        ConsoleUi.ForScript().Diff(dryRun.StdOut
            .Replace("\r\n", "\n", StringComparison.Ordinal)
            .Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Where(line => !line.TrimStart().StartsWith("Enter password to unlock", StringComparison.Ordinal))
            .Select(line => line.TrimEnd()));
    }

    /// <summary>The real merge, with the password that passed the probe. A failed merge is said twice on
    /// purpose: what the CLI reported, and the fact the main vault was not written.</summary>
    private async Task<Promoter.Exit?> RunMergeAsync(string mainPassword, string mergeSource, CancellationToken ct)
    {
        var merge = await cli.MergeAsync(cfg.MainVaultPath, mainPassword, cfg.MainKeyfilePath, mergeSource, cfg.StagingPassword, dryRun: false, ct: ct).ConfigureAwait(false);
        if (merge.Success) return null;

        ui.Line("merge failed: " + Redact.Apply(merge.FailureSummary, cfg.KnownSecrets), Tone.Error);
        ui.Line("The main vault was not written.", Tone.Error);
        return Promoter.Exit.Error;
    }

    /// <summary>Nothing may be claimed about a promotion this program did not look at: every promoted entry
    /// is read back out of the main vault, and every promoted attachment is re-hashed from the bytes now
    /// stored there and compared with the sha256 and size the human was shown. Anything missing or
    /// different is reported per item, staging is NOT flushed and the request is kept, so the next run can
    /// re-merge it — exit <see cref="Promoter.Exit.Error"/>, never 0.</summary>
    private async Task<Promoter.Exit?> VerifyPromotionAsync(string mainPassword, PendingRequest request, CancellationToken ct)
    {
        ui.Line();
        ui.Line("Verifying promoted entries in the main vault...", Tone.Muted);
        var problems = new List<string>();
        foreach (var entry in request.Entries)
        {
            var show = await cli.ShowRawAsync(cfg.MainVaultPath, mainPassword, cfg.MainKeyfilePath, entry.Path, ct: ct).ConfigureAwait(false);
            if (!show.Success)
            {
                problems.Add($"entry not found after merge: {entry.Path}");
                continue;
            }
            var parsed = ShowParser.Parse(show.StdOut);
            foreach (var expected in request.Attachments.Where(a => string.Equals(a.EntryPath, entry.Path, StringComparison.Ordinal)))
            {
                if (parsed.Attachments.All(a => !string.Equals(a.Name, expected.Name, StringComparison.Ordinal)))
                {
                    problems.Add($"attachment missing after merge: {expected.Name} on {entry.Path}");
                    continue;
                }
                var (sha, size) = await StagingOps.HashStoredAttachmentAsync(cli, cfg.MainVaultPath, mainPassword, cfg.MainKeyfilePath, entry.Path, expected.Name, ct).ConfigureAwait(false);
                if (!string.Equals(sha, expected.Sha256, StringComparison.Ordinal) || size != expected.SizeBytes)
                    problems.Add($"attachment hash/size mismatch: {expected.Name} on {entry.Path} (got {size} B, sha256 {sha})");
            }
        }
        if (problems.Count == 0) return null;

        ui.Line("WARNING: merge ran but verification FAILED:", Tone.Warning);
        foreach (var p in problems) ui.Line("  - " + p, Tone.Error);
        ui.Line("Staging was NOT flushed and the request is kept — inspect, then re-run promote.", Tone.Warning);
        return Promoter.Exit.Error;
    }

    /// <summary>The only path that changes anything: flush staging (delete + re-create), record this run in
    /// the state file, clear the pending request — in that order, so a failure before the flush leaves a
    /// human something to re-run — and then say what happened.</summary>
    private async Task<Promoter.Exit> CommitPromotionAsync(PendingRequest request, CancellationToken ct)
    {
        await staging.FlushAsync(ct).ConfigureAwait(false);
        // Written as an operation on the file as it is now, not as the document loaded at the start of the run:
        // two promotions on one config dir are two read-modify-writes of this file, and the older one would
        // otherwise overwrite the newer row with no error anywhere (#89).
        var recorded = PromoterState.TryApply(paths, state =>
        {
            state.LastPromotedUtc = DateTimeOffset.UtcNow;
            state.LastMainMtimeUtc = new DateTimeOffset(File.GetLastWriteTimeUtc(cfg.MainVaultPath), TimeSpan.Zero);
            state.LastPromotedEntryCount = request.Entries.Count;
        });
        PendingRequest.Clear(paths);

        ui.Line($"OK: {request.Entries.Count} entries promoted to the main vault; staging flushed; pending request cleared.", Tone.Success);
        if (!recorded)
            ui.Line("WARNING: this promotion was NOT written to state.json — another promotion updated that file at " +
                    "the same moment. The vault is correct; only the 'changed outside this flow' check in status " +
                    "is missing this run.", Tone.Warning);
        return Promoter.Exit.Ok;
    }

    private static void TryDelete(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); } catch (IOException) { /* temp merge source — the next run overwrites it */ }
    }

    /// <summary>Clears the Recycle Bin group of a staging database file — `rmdir` removes
    /// the group WITH its entries (verified against the real CLI). An absent bin is a
    /// no-op (that is the normal clean-staging case). In the merge source this runs AFTER
    /// <see cref="PruneEntrylessGroupsAsync"/>: it is also what removes the group copies the
    /// prune just parked here, so it must keep running second.</summary>
    private async Task<bool> ClearRecycleBinAsync(string dbPath, CancellationToken ct)
    {
        var result = await cli.RemoveGroupAsync(dbPath, cfg.StagingPassword, keyfilePath: null, StagingMaintenance.RecycleBinGroupName, ct).ConfigureAwait(false);
        if (result.Success) return true;
        if (result.StdErr.Contains("not found", StringComparison.OrdinalIgnoreCase)) return false;
        throw new KeePassXCCliException("Could not clear the Recycle Bin in the merge source: " + Redact.Apply(result.FailureSummary, cfg.KnownSecrets));
    }
}
