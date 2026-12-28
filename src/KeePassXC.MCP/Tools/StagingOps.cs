using System.Text.Json;
using KeePassXC.MCP.Infra;

namespace KeePassXC.MCP.Tools;

internal sealed record AttachmentReceipt(string Name, long Bytes, string Sha256, bool SourceMatches);

internal sealed record StageReceipt(string Entry, bool EntryPreexisted, IReadOnlyList<AttachmentReceipt> Attachments, string StagedAtUtc, bool ReplacedRecycledCopy);

/// <summary>How a staging write reached the state it is in — the answer of
/// <see cref="StagingOps.CreateOrUpdateAsync"/>, and what <see cref="StageReceipt.EntryPreexisted"/> reports:
/// the path was free, or it held a live entry (so this is an update, or a refusal to update). A parked copy
/// superseded after the fact is not an outcome here — it is <see cref="StageReceipt.ReplacedRecycledCopy"/>,
/// produced by the live-listing check.</summary>
internal enum StageOutcome { Created, Updated }

/// <summary>Receipt for a discarded staged entry. The disposition is "deleted": `rm -q` parks the
/// entry in the staging database's Recycle Bin (the CLI has no purge flag), and the removal clears
/// that bin, so after a successful discard neither the entry nor its parked copy is in the staging
/// file at all. Recovery is therefore not a restore: stage or generate the entry again. That is safe
/// by design — staging is not a confidentiality boundary (SECURITY.md), and the values this flow
/// discards are ones keepassxc-cli generated or the human chose to throw away.</summary>
internal sealed record StagedRemovalReceipt(string Entry, string Disposition, string RecoverVia, string RemovedAtUtc);

internal sealed record SnapshotEntry(string Path, string Group, string Title, string Notes, IReadOnlyList<StagedAttachmentInfo> Attachments);

internal sealed record StagingSnapshot(DateTimeOffset SnapshotAtUtc, IReadOnlyList<SnapshotEntry> Entries);

/// <summary>Staging operations shared by the MCP tools (and the test harness).
/// Everything here talks ONLY to the staging database from config.</summary>
internal static class StagingOps
{
    public static string ValidateSegment(string value, string what)
    {
        // `what` is the caller's human name for the field being validated ("title" or "group"), so it is also
        // the name worth reporting as the offending parameter - nameof(value) would say "value".
        var trimmed = value.Trim();
        if (trimmed.Length == 0) throw new ArgumentException($"{what} must not be empty.", what);
        if (trimmed.Contains('/', StringComparison.Ordinal) || string.Equals(trimmed, ".", StringComparison.Ordinal) || string.Equals(trimmed, "..", StringComparison.Ordinal))
            throw new ArgumentException($"{what} must not contain '/' or path segments (got '{value}'). Use nested groups via the group parameter.", what);
        if (trimmed.Any(char.IsControl)) throw new ArgumentException($"{what} must not contain control characters.", what);
        return trimmed;
    }

    public static string BuildEntryPath(string? group, string title) =>
        string.IsNullOrWhiteSpace(group) ? title : group.Trim('/') + "/" + title;

    /// <summary>add (or edit notes if the entry already exists), then attachment-import for each file, each one
    /// re-hashed as it is actually stored in the staging database (attachment-export), then the live-listing
    /// check. #63 dropped the extra `show` read-back of the entry's own fields: the title it compared is the last
    /// segment of the path the listing just confirmed, and a missing attachment already failed at its own export.</summary>
    public static async Task<StageReceipt> StageEntryAsync(
        VaultConfig cfg, KeePassXCCli cli, StagingMaintenance staging,
        string? group, string title, string? notes, IReadOnlyList<string>? files,
        CancellationToken ct = default)
    {
        var safeTitle = ValidateSegment(title, "title");
        var safeGroup = group is null ? null : string.Join('/', group.Split('/', StringSplitOptions.RemoveEmptyEntries).Select(g => ValidateSegment(g, "group")));
        notes ??= "";

        // The claim is taken before ANY work, including db-create: a session that changes staging while another
        // one is mid-write would have its entry lost with a clean exit code from both writers (#89).
        using var claim = StagingClaim.TryTake(cfg, "vault_stage_entry") ?? throw StagingClaim.Refusal(cfg);
        await staging.EnsureStagingAsync(ct).ConfigureAwait(false);
        if (!string.IsNullOrEmpty(safeGroup))
            await cli.EnsureGroupAsync(cfg.StagingVaultPath, cfg.StagingPassword, keyfilePath: null, safeGroup, ct).ConfigureAwait(false);

        var entryPath = BuildEntryPath(safeGroup, safeTitle);
        // The write goes through the one add-vs-collision decision every staging write makes; the receipt then
        // says which of the two it was (a fresh create, or an update of a live entry).
        var outcome = await CreateOrUpdateAsync(
            cfg, entryPath,
            "add", t => cli.AddEntryAsync(cfg.StagingVaultPath, cfg.StagingPassword, keyfilePath: null, entryPath, notes, t),
            "edit", t => cli.EditNotesAsync(cfg.StagingVaultPath, cfg.StagingPassword, keyfilePath: null, entryPath, notes, t),
            ct).ConfigureAwait(false);
        var receipts = await ImportAttachmentsAsync(cfg, cli, entryPath, files, ct).ConfigureAwait(false);

        // Verify-after-write: the live listing says this entry exists, and any same-title copy parked in the
        // staging bin is superseded in the same look. If that fails, nothing was staged — no success receipt.
        var superseded = await VerifyLiveAndSupersedeRecycledAsync(cfg, cli, entryPath, ct).ConfigureAwait(false);

        return new StageReceipt(entryPath, outcome == StageOutcome.Updated, receipts, DateTimeOffset.UtcNow.ToString("O"), superseded);
    }

    /// <summary>The add-vs-collision decision, asked once for all three staging write paths
    /// (`vault_stage_entry`, `vault_generate`, `vault_stage_value`). A failed create is asked one question: is
    /// this the "the path is taken" answer (<see cref="IsCreateCollision"/>)? If it is, the path holds a live
    /// entry — an update if this flow has an update verb, otherwise a refusal that names the remedy
    /// (`vault_generate` sends the caller to `vault_rotate`, which needs a live entry). Without that question a
    /// wrong password or a broken CLI would be reported as an update.
    ///
    /// A second question used to be asked here: purge a copy discarded at this title earlier, then retry? Gone
    /// with #63 — `vault_staged_remove` clears the staging bin (#64), so no flow of ours leaves one. The CLI
    /// behaviour behind both halves, including where a create IS still refused and what that fall-through does,
    /// is measured at the CLI call in `StagedRemoveTests.RecycleSemantics_BinPathPurgeFreesThePathForRecreate`.
    ///
    /// Each call site supplies its own verb pair so the messages stay exactly what they always were
    /// ("add"/"edit", "add -g", "add -p"/"edit -p"); the redaction of the CLI's own words is in
    /// <see cref="Fail"/>.</summary>
    public static async Task<StageOutcome> CreateOrUpdateAsync(
        VaultConfig cfg, string entryPath,
        string createVerb, Func<CancellationToken, Task<CliResult>> create,
        string? updateVerb, Func<CancellationToken, Task<CliResult>>? updateOnCollision,
        CancellationToken ct = default)
    {
        var add = await create(ct).ConfigureAwait(false);
        if (add.Success) return StageOutcome.Created;

        if (!IsCreateCollision(add)) throw Fail(cfg, createVerb, add);

        if (updateOnCollision is null)
            throw new InvalidOperationException($"An entry already exists at '{entryPath}'. Use vault_rotate to replace its password.");

        var edit = await updateOnCollision(ct).ConfigureAwait(false);
        if (!edit.Success) throw Fail(cfg, updateVerb ?? createVerb, edit);
        return StageOutcome.Updated;
    }

    /// <summary>Is this failed create the "the path is taken" answer, as opposed to a wrong password, a missing
    /// group, a broken CLI? Anything else must surface as itself. The same words with empty stdout also answer
    /// for a group that does not exist (measured, pinned in `StagedRemoveTests`), so reading them as "taken"
    /// rests on every staging write creating its group first — not on the CLI distinguishing the two. Empty
    /// stdout is part of the guard, not decoration: an answer this code does not understand is not a collision.</summary>
    private static bool IsCreateCollision(CliResult add) =>
        add.StdErr.Contains("Could not create entry", StringComparison.OrdinalIgnoreCase) && add.StdOut.Length == 0;

    /// <summary>The one shape every staging write uses to turn a failed CLI call into an exception: name the
    /// verb, then the CLI's own words with the vault's secrets redacted.</summary>
    public static KeePassXCCliException Fail(VaultConfig cfg, string verb, CliResult result, string what = "failed") =>
        new($"{verb} {what}: " + Redact.Apply(result.FailureSummary, cfg.KnownSecrets));

    /// <summary>Imports each file and immediately re-hashes it AS STORED in the staging database: the sha256
    /// and size on the receipt are what staging really holds, and `SourceMatches` says whether that equals
    /// what was asked for — an import that silently dropped or re-encoded bytes is visible on the receipt
    /// instead of at the next promote.</summary>
    private static async Task<List<AttachmentReceipt>> ImportAttachmentsAsync(
        VaultConfig cfg, KeePassXCCli cli, string entryPath, IReadOnlyList<string>? files, CancellationToken ct)
    {
        var receipts = new List<AttachmentReceipt>();
        foreach (var source in files ?? [])
        {
            if (!File.Exists(source))
                throw new ArgumentException($"Attachment source file not found: {source}", nameof(files));
            var name = Path.GetFileName(source);
            // Read below by hashing what the staging file actually holds, not by the CLI's answer.
            _ = await cli.ImportAttachmentAsync(cfg.StagingVaultPath, cfg.StagingPassword, keyfilePath: null, entryPath, name, source, ct).ConfigureAwait(false);

            var (sourceSha, sourceSize) = await Hashing.Sha256FileAsync(source, ct).ConfigureAwait(false);
            var (storedSha, storedSize) = await HashStoredAttachmentAsync(cli, cfg.StagingVaultPath, cfg.StagingPassword, keyfile: null, entryPath, name, ct).ConfigureAwait(false);
            receipts.Add(new AttachmentReceipt(name, storedSize, storedSha,
                SourceMatches: string.Equals(storedSha, sourceSha, StringComparison.Ordinal) && storedSize == sourceSize));
        }

        return receipts;
    }

    /// <summary>The live listing: the single oracle for "staged", and the only post-write check a staging write
    /// makes. A write the listing cannot see is an error, never a success receipt — without this one, an update
    /// that landed in a copy parked in the staging Recycle Bin (measured: `edit` exits 0 there) would report
    /// success. While the listing is in hand, a same-title copy in the bin is superseded; why a copy can be
    /// there at all, and what the CLI resolves it for, is measured in the suite at the CLI call
    /// (`StagedRemoveTests`, the root and grouped cases). Returns whether a copy was superseded.</summary>
    public static async Task<bool> VerifyLiveAndSupersedeRecycledAsync(
        VaultConfig cfg, KeePassXCCli cli, string entryPath, CancellationToken ct = default)
    {
        var raw = await cli.ListEntryPathsAsync(cfg.StagingVaultPath, cfg.StagingPassword, keyfilePath: null, ct).ConfigureAwait(false);
        // Ordinal on purpose, and written rather than left to the default: these are entry paths this program
        // wrote, and a culture-sensitive comparison would treat spellings keepassxc separates as one. Same for
        // the bin path below.
        if (!raw.Contains(entryPath, StringComparer.Ordinal))
            throw new KeePassXCCliException($"Staging verification failed: '{entryPath}' is not visible in the live staging listing after writing.");

        var binPath = RecycledPathFor(entryPath);
        if (!raw.Contains(binPath, StringComparer.Ordinal)) return false;
        var purge = await cli.RemoveEntryAsync(cfg.StagingVaultPath, cfg.StagingPassword, keyfilePath: null, binPath, ct).ConfigureAwait(false);
        if (!purge.Success)
            throw new KeePassXCCliException($"Could not supersede the removed copy at '{binPath}': " + Redact.Apply(purge.FailureSummary, cfg.KnownSecrets));
        return true;
    }

    /// <summary>The one sentence every staging write says when it superseded a parked copy -
    /// said out loud, not only as the receipt's `ReplacedRecycledCopy: true`, because the
    /// caller otherwise cannot tell a re-created entry from an updated one. The BEHAVIOUR was
    /// always right (proved in the 0.4.0-beta.7 drill); what was missing was the words. Since #64
    /// the parked copy this speaks about comes from a raw `keepassxc-cli rm`, not from
    /// `vault_staged_remove`, which clears the bin.</summary>
    public const string SupersededNote =
        "A copy parked at this title in the staging Recycle Bin was superseded — the entry is live again.";

    private static string RecycledPathFor(string entryPath) =>
        StagingMaintenance.RecycleBinGroupName + "/" + entryPath[(entryPath.LastIndexOf('/', StringComparison.Ordinal) + 1)..];

    /// <summary>Export an attachment from a database to a temp file and hash what is actually stored.</summary>
    public static async Task<(string Sha256, long Size)> HashStoredAttachmentAsync(
        KeePassXCCli cli, string dbPath, string password, string? keyfile,
        string entryPath, string attachmentName, CancellationToken ct = default)
    {
        var tmp = Path.Combine(Path.GetTempPath(), $"kpxc-mcp-verify-{Guid.NewGuid():N}");
        try
        {
            // The hash of the file it wrote is the answer this method returns; a failed export leaves nothing
            // (or the wrong bytes) at that path, and the caller compares the hash.
            _ = await cli.ExportAttachmentAsync(dbPath, password, keyfile, entryPath, attachmentName, tmp, ct).ConfigureAwait(false);
            return await Hashing.Sha256FileAsync(tmp, ct).ConfigureAwait(false);
        }
        finally
        {
            if (File.Exists(tmp)) File.Delete(tmp);
        }
    }

    /// <summary>Full snapshot of staging: entries, notes, and per-attachment name/size/sha256
    /// as actually stored in the staging kdbx.</summary>
    public static async Task<StagingSnapshot> SnapshotStagingAsync(VaultConfig cfg, KeePassXCCli cli, StagingMaintenance staging, CancellationToken ct = default)
    {
        await staging.EnsureStagingAsync(ct).ConfigureAwait(false);
        var paths = await staging.ListEntryPathsAsync(ct).ConfigureAwait(false);
        var entries = new List<SnapshotEntry>();
        foreach (var entryPath in paths)
        {
            var show = ShowParser.Parse((await cli.ShowAsync(cfg.StagingVaultPath, cfg.StagingPassword, keyfilePath: null, entryPath, ct: ct).ConfigureAwait(false)).StdOut);
            var attachments = new List<StagedAttachmentInfo>();
            foreach (var a in show.Attachments)
            {
                var (sha, size) = await HashStoredAttachmentAsync(cli, cfg.StagingVaultPath, cfg.StagingPassword, keyfile: null, entryPath, a.Name, ct).ConfigureAwait(false);
                attachments.Add(new StagedAttachmentInfo(entryPath, a.Name, size, sha));
            }
            var idx = entryPath.LastIndexOf('/', StringComparison.Ordinal);
            entries.Add(new SnapshotEntry(entryPath, idx < 0 ? "" : entryPath[..idx], idx < 0 ? entryPath : entryPath[(idx + 1)..], show.Notes, attachments));
        }
        return new StagingSnapshot(DateTimeOffset.UtcNow, entries);
    }

    /// <summary>Discard one STAGED entry before promote (the F-flow's delete half). Pure
    /// label operation — no secret value is read anywhere in this flow. The CLI's `rm -q` parks
    /// the copy in the staging database's Recycle Bin (there is no purge flag), so this flow
    /// clears that bin after it: a discarded staged entry is gone from the staging file, not
    /// parked in it. Verify-after-write mirrors the promote flow: rm exit 0 AND the entry gone
    /// from the active listing AND no copy left in the bin. Sidecars on success only: the
    /// manifest record is dropped and the provenance record removed — so neither can go stale.</summary>
    public static async Task<StagedRemovalReceipt> RemoveStagedAsync(
        VaultConfig cfg, ConfigPaths paths, KeePassXCCli cli, StagingMaintenance staging,
        string entryPath, string confirm, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(entryPath))
            throw new ArgumentException("entryPath must not be empty.", nameof(entryPath));

        // Claimed before the first look: the listing below is the basis for "this entry is in staging", and a
        // listing taken while another session is writing answers a question that has already moved (#89).
        using var claim = StagingClaim.TryTake(cfg, "vault_staged_remove") ?? throw StagingClaim.Refusal(cfg);

        var staged = await staging.ListEntryPathsAsync(ct).ConfigureAwait(false);
        if (!staged.Contains(entryPath, StringComparer.Ordinal))
            throw new InvalidOperationException(
                $"'{entryPath}' is not in staging. Nothing changed. Current staged entries:\n{ToJson(staged)}");

        // The only friction knob: the caller must repeat the exact path.
        if (!string.Equals(confirm, entryPath, StringComparison.Ordinal))
            throw new ArgumentException($"confirmation does not match — pass the exact entry path ('{entryPath}') as confirm to remove it. Nothing changed.", nameof(confirm));

        var rm = await cli.RemoveEntryAsync(cfg.StagingVaultPath, cfg.StagingPassword, keyfilePath: null, entryPath, ct).ConfigureAwait(false);
        if (!rm.Success)
            throw Fail(cfg, "rm", rm);

        // Hard delete: the `rm` above parks the copy in the staging Recycle Bin (the CLI has no purge
        // flag), so this flow clears the bin. `rmdir` removes the group WITH its entries — the same
        // call the promote merge makes at PromotionRun.ClearRecycleBinAsync. An absent bin is not an
        // error here either, and for the same reason the merge gives: the file simply has no bin, which
        // is what a clean staging file looks like.
        var bin = await cli.RemoveGroupAsync(cfg.StagingVaultPath, cfg.StagingPassword, keyfilePath: null, StagingMaintenance.RecycleBinGroupName, ct).ConfigureAwait(false);
        if (!bin.Success && !bin.StdErr.Contains("not found", StringComparison.OrdinalIgnoreCase))
            throw Fail(cfg, "rmdir", bin);

        // Post-removal verification — the same invariant every write path keeps, now stated for a
        // hard delete: the entry is gone from the ACTIVE listing, and no copy of it is left at a bin
        // path either. The raw recursive listing is used on purpose: StagingMaintenance.ListEntryPathsAsync
        // filters bin paths out, so it could never show the copy this flow just cleared.
        var after = await cli.ListEntryPathsAsync(cfg.StagingVaultPath, cfg.StagingPassword, keyfilePath: null, ct).ConfigureAwait(false);
        if (after.Any(p => !StagingMaintenance.IsRecycled(p) && string.Equals(p, entryPath, StringComparison.Ordinal)))
            throw new KeePassXCCliException($"Removal verification failed: '{entryPath}' is still in the staged listing.");
        var parked = after.FirstOrDefault(StagingMaintenance.IsRecycled);
        if (parked is not null)
            throw new KeePassXCCliException($"Removal verification failed: the staging Recycle Bin still holds '{parked}' after the bin was cleared.");

        if (!DropManifestRecord(paths, entryPath))
            throw new InvalidOperationException(
                $"'{entryPath}' was deleted from staging, but the pending promotion request could not be updated: " +
                "another session was writing it at that moment, so it may still name this entry. Run vault_promote " +
                "to re-snapshot the request from what staging really holds.");

        var provenanceRemoved = ProvenanceStore.TryApply(paths, store => store.Remove(entryPath));
        if (!provenanceRemoved)
            throw new InvalidOperationException(
                $"'{entryPath}' was deleted from staging, but its provenance record could not be removed: another " +
                "session was updating provenance.json at that moment. The entry is gone; clear the leftover record " +
                "with vault_audit_dismiss ('" + entryPath + "').");

        return new StagedRemovalReceipt(entryPath, "deleted",
            "not recoverable from the staging file — stage or generate the entry again",
            DateTimeOffset.UtcNow.ToString("O"));
    }

    /// <summary>Drop an entry (and its attachments) from the pending promotion request, if one exists — the same
    /// manifest the approver reviews must not advertise a removed entry. Applied to the file as it is on disk, and
    /// re-applied if another session writes it mid-change (#89): this manifest is what a human is asked to
    /// approve, so naming an entry that was just discarded is a wrong request, not a stale detail. Returns false
    /// only when the write was refused after <see cref="SidecarFiles.MergeAttempts"/> attempts; the manifest is
    /// rebuilt from staging by vault_promote, so that is recoverable and it is said out loud.</summary>
    private static bool DropManifestRecord(ConfigPaths paths, string entryPath) =>
        PendingRequest.TryApply(paths, pending =>
            pending.Entries.RemoveAll(e => string.Equals(e.Path, entryPath, StringComparison.Ordinal))
          + pending.Attachments.RemoveAll(a => string.Equals(a.EntryPath, entryPath, StringComparison.Ordinal)) > 0);

    // One option set, built once: JsonSerializerOptions compiles its property lookups on first use, and every
    // tool result goes through this line.
    private static readonly JsonSerializerOptions JsonIndented = new() { WriteIndented = true };

    public static string ToJson(object value) => JsonSerializer.Serialize(value, JsonIndented);
}
