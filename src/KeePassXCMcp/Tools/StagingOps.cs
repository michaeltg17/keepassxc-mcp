using System.Text.Json;
using KeePassXCMcp.Infra;

namespace KeePassXCMcp.Tools;

public sealed record AttachmentReceipt(string Name, long Bytes, string Sha256, bool SourceMatches);

public sealed record StageReceipt(string Entry, bool EntryPreexisted, IReadOnlyList<AttachmentReceipt> Attachments, string StagedAtUtc, bool ReplacedRecycledCopy);

/// <summary>How a staging write reached the state it is in — the answer of
/// <see cref="StagingOps.CreateOrUpdateAsync"/>, and what <see cref="StageReceipt.EntryPreexisted"/> and
/// <see cref="StageReceipt.ReplacedRecycledCopy"/> report. Three outcomes because there really are three:
/// the path was free; the path held a live entry (so this is an update, or a refusal to update); or the path
/// was blocked by a copy discarded earlier here, which was cleared so this create could run.</summary>
public enum StageOutcome { Created, Updated, Recreated }

/// <summary>Receipt for a discarded staged entry. The disposition is "deleted": `rm -q` parks the
/// entry in the staging database's Recycle Bin (the CLI has no purge flag), and the removal clears
/// that bin, so after a successful discard neither the entry nor its parked copy is in the staging
/// file at all. Recovery is therefore not a restore: stage or generate the entry again. That is safe
/// by design — staging is not a confidentiality boundary (SECURITY.md), and the values this flow
/// discards are ones keepassxc-cli generated or the human chose to throw away.</summary>
public sealed record StagedRemovalReceipt(string Entry, string Disposition, string RecoverVia, string RemovedAtUtc);

public sealed record SnapshotEntry(string Path, string Group, string Title, string Notes, IReadOnlyList<StagedAttachmentInfo> Attachments);

public sealed record StagingSnapshot(DateTimeOffset SnapshotAtUtc, IReadOnlyList<SnapshotEntry> Entries);

/// <summary>Staging operations shared by the MCP tools (and the test harness).
/// Everything here talks ONLY to the staging database from config.</summary>
public static class StagingOps
{
    public static string ValidateSegment(string value, string what)
    {
        var trimmed = value.Trim();
        if (trimmed.Length == 0) throw new ArgumentException($"{what} must not be empty.");
        if (trimmed.Contains('/') || trimmed == "." || trimmed == "..")
            throw new ArgumentException($"{what} must not contain '/' or path segments (got '{value}'). Use nested groups via the group parameter.");
        if (trimmed.Any(char.IsControl)) throw new ArgumentException($"{what} must not contain control characters.");
        return trimmed;
    }

    public static string BuildEntryPath(string? group, string title) =>
        string.IsNullOrWhiteSpace(group) ? title : group.Trim('/') + "/" + title;

    /// <summary>add (or edit notes if the entry already exists) + attachment-import (-f),
    /// then VERIFY by reading the entry back with show --show-attachments and re-hashing
    /// each attachment as it is actually stored in the staging database.</summary>
    public static async Task<StageReceipt> StageEntryAsync(
        VaultConfig cfg, KeePassXCCli cli, StagingMaintenance staging,
        string? group, string title, string? notes, IReadOnlyList<string>? files,
        CancellationToken ct = default)
    {
        var safeTitle = ValidateSegment(title, "title");
        var safeGroup = group is null ? null : string.Join('/', group.Split('/', StringSplitOptions.RemoveEmptyEntries).Select(g => ValidateSegment(g, "group")));
        notes ??= "";

        await staging.EnsureStagingAsync(ct);
        if (!string.IsNullOrEmpty(safeGroup))
            await cli.EnsureGroupAsync(cfg.StagingVaultPath, cfg.StagingPassword, null, safeGroup, ct);

        var entryPath = BuildEntryPath(safeGroup, safeTitle);
        // The write goes through the one add-vs-collision decision every staging write makes; the receipt
        // then says which of the three it actually was (an update of a live entry, or a fresh create that
        // superseded a copy discarded earlier at this title).
        var outcome = await CreateOrUpdateAsync(
            cfg, cli, staging, entryPath,
            "add", t => cli.AddEntryAsync(cfg.StagingVaultPath, cfg.StagingPassword, null, entryPath, notes, t),
            "edit", t => cli.EditNotesAsync(cfg.StagingVaultPath, cfg.StagingPassword, null, entryPath, notes, t),
            ct);
        var superseded = outcome == StageOutcome.Recreated;
        var receipts = await ImportAttachmentsAsync(cfg, cli, entryPath, files, ct);

        // Verify-after-write (the live listing) + supersede any recycled same-title copy,
        // THEN the content readback. Both verifications or nothing was staged.
        superseded |= await VerifyLiveAndSupersedeRecycledAsync(cfg, cli, staging, entryPath, ct);
        await VerifyStagedContentAsync(cfg, cli, entryPath, safeTitle, receipts, ct);

        return new StageReceipt(entryPath, outcome == StageOutcome.Updated, receipts, DateTimeOffset.UtcNow.ToString("O"), superseded);
    }

    /// <summary>The add-vs-collision decision, asked once for all three staging write paths
    /// (`vault_stage_entry`, `vault_generate`, `vault_stage_value`).
    ///
    /// A create that fails with "Could not create entry" is two different situations wearing one answer,
    /// and they are told apart by purging and retrying rather than by guessing from the exit:
    /// (1) a copy parked at this very path by a `keepassxc-cli rm` — purged, the create retried,
    ///     and the caller is told it recreated (someone discarded that copy; staging this name again is
    ///     the clear intent). Since #64 `vault_staged_remove` clears the bin, so the copy that reaches this
    ///     branch comes from a raw `rm` — a human tidying staging with the CLI, which is exactly what the
    ///     e2e cases that pin it do;
    /// (2) the entry is really live — an update, if this flow has an update verb; otherwise a refusal that
    ///     names the remedy (`vault_generate` sends the caller to `vault_rotate`, which needs a live entry).
    ///
    /// The empty-stdout half of the collision test is part of the guard, not decoration: a create that
    /// failed *with* output is neither of those two, and purging + retrying on an answer this code does not
    /// understand would decide something it cannot justify. All three paths ask with the strict form.
    ///
    /// Each call site supplies its own verb pair so the messages stay exactly what they always were
    /// ("add"/"edit", "add -g", "add -p"/"edit -p"); the redaction of the CLI's own words is in
    /// <see cref="Fail"/>.</summary>
    public static async Task<StageOutcome> CreateOrUpdateAsync(
        VaultConfig cfg, KeePassXCCli cli, StagingMaintenance staging, string entryPath,
        string createVerb, Func<CancellationToken, Task<CliResult>> create,
        string? updateVerb, Func<CancellationToken, Task<CliResult>>? updateOnCollision,
        CancellationToken ct = default)
    {
        var add = await create(ct);
        if (add.Success) return StageOutcome.Created;

        if (!IsCreateCollision(add)) throw Fail(cfg, createVerb, add);

        if (await PurgeParkedCollisionAsync(cfg, cli, staging, entryPath, ct))
        {
            var retry = await create(ct);
            if (!retry.Success)
                throw Fail(cfg, createVerb, retry, "failed after superseding the removed copy");
            return StageOutcome.Recreated;
        }

        if (updateOnCollision is null)
            throw new InvalidOperationException($"An entry already exists at '{entryPath}'. Use vault_rotate to replace its password.");

        var edit = await updateOnCollision(ct);
        if (!edit.Success) throw Fail(cfg, updateVerb ?? createVerb, edit);
        return StageOutcome.Updated;
    }

    /// <summary>Is this failed create the "the path is taken" answer, as opposed to a wrong password, a
    /// missing group, a broken CLI? Anything else must surface as itself.</summary>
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
                throw new ArgumentException($"Attachment source file not found: {source}");
            var name = Path.GetFileName(source);
            await cli.ImportAttachmentAsync(cfg.StagingVaultPath, cfg.StagingPassword, null, entryPath, name, source, ct);

            var (sourceSha, sourceSize) = await Hashing.Sha256FileAsync(source, ct);
            var (storedSha, storedSize) = await HashStoredAttachmentAsync(cfg, cli, cfg.StagingVaultPath, cfg.StagingPassword, null, entryPath, name, ct);
            receipts.Add(new AttachmentReceipt(name, storedSize, storedSha,
                SourceMatches: storedSha == sourceSha && storedSize == sourceSize));
        }

        return receipts;
    }

    /// <summary>The content read-back: the entry is fetched from staging again and checked against what this
    /// call was asked to write — the title it should carry, and every attachment the receipts claim is there.
    /// This runs after the live-listing check above, so a success receipt means both that the entry is visible
    /// where staging is listed and that its own fields say the same thing.</summary>
    private static async Task VerifyStagedContentAsync(
        VaultConfig cfg, KeePassXCCli cli, string entryPath, string safeTitle, IReadOnlyList<AttachmentReceipt> receipts, CancellationToken ct)
    {
        var show = ShowParser.Parse((await cli.ShowAsync(cfg.StagingVaultPath, cfg.StagingPassword, null, entryPath, ct: ct)).StdOut);
        if (show.Title != safeTitle || receipts.Any(r => show.Attachments.All(a => a.Name != r.Name)))
            throw new KeePassXCCliException($"Staging verification failed for {entryPath}.");
    }

    /// <summary>The live listing — the single oracle for "staged" (same one F12a's
    /// post-removal check uses). Two guarantees per successful create:
    /// (1) the entry appears in the live listing — a write the listing cannot see is an
    ///     error, never a success receipt (this is how the "stage silently landed in the
    ///     Recycle Bin copy" anomaly hid: everything was checked via show, nothing via
    ///     the listing);
    /// (2) a same-title copy parked in the staging Recycle Bin by a `keepassxc-cli rm` is
    ///     superseded — `rm` on a bin path deletes for good (verified against the real CLI).
    ///     Since #64 `vault_staged_remove` clears the bin after its own `rm`, so the copy that
    ///     reaches this check was parked by a raw `rm` — a human tidying staging, or a test
    ///     setting up the state the check exists for. The bin keeps only titles, the group path
    ///     is lost (verified), so a same-title copy from an unrelated group is superseded
    ///     too: it was explicitly removed, and re-staging this name is the clear intent.
    /// Returns whether any recycled copy was superseded.</summary>
    public static async Task<bool> VerifyLiveAndSupersedeRecycledAsync(
        VaultConfig cfg, KeePassXCCli cli, StagingMaintenance staging, string entryPath, CancellationToken ct = default)
    {
        var raw = await cli.ListEntryPathsAsync(cfg.StagingVaultPath, cfg.StagingPassword, null, ct);
        if (!raw.Contains(entryPath))
            throw new KeePassXCCliException($"Staging verification failed: '{entryPath}' is not visible in the live staging listing after writing.");

        var binPath = RecycledPathFor(entryPath);
        if (!raw.Contains(binPath)) return false;
        var purge = await cli.RemoveEntryAsync(cfg.StagingVaultPath, cfg.StagingPassword, null, binPath, ct);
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

    /// <summary>Guard for the "Could not create entry" collision: a LIVE entry means the
    /// normal update path; a copy parked at this very path in the staging Recycle Bin is
    /// purged so the caller can create fresh (the current CLI does not collide creates
    /// with bin contents - verified - so this is the guard for the variant that does).
    /// That variant is hypothetical: no flow of ours reaches this branch today, and since #64
    /// `vault_staged_remove` clears the bin, a parked copy can only come from a raw
    /// `keepassxc-cli rm`. The guard stays as insurance for now; whether it should is #63's
    /// question, not this card's.
    /// Returns true when the caller should retry the create.</summary>
    public static async Task<bool> PurgeParkedCollisionAsync(
        VaultConfig cfg, KeePassXCCli cli, StagingMaintenance staging, string entryPath, CancellationToken ct = default)
    {
        if ((await staging.ListEntryPathsAsync(ct)).Contains(entryPath)) return false;
        var raw = await cli.ListEntryPathsAsync(cfg.StagingVaultPath, cfg.StagingPassword, null, ct);
        var binPath = RecycledPathFor(entryPath);
        if (!raw.Contains(binPath)) return false;
        var purge = await cli.RemoveEntryAsync(cfg.StagingVaultPath, cfg.StagingPassword, null, binPath, ct);
        return purge.Success;
    }

    private static string RecycledPathFor(string entryPath) =>
        StagingMaintenance.RecycleBinGroupName + "/" + entryPath[(entryPath.LastIndexOf('/') + 1)..];

    /// <summary>Export an attachment from a database to a temp file and hash what is actually stored.</summary>
    public static async Task<(string Sha256, long Size)> HashStoredAttachmentAsync(
        VaultConfig cfg, KeePassXCCli cli, string dbPath, string password, string? keyfile,
        string entryPath, string attachmentName, CancellationToken ct = default)
    {
        var tmp = Path.Combine(Path.GetTempPath(), $"kpxc-mcp-verify-{Guid.NewGuid():N}");
        try
        {
            await cli.ExportAttachmentAsync(dbPath, password, keyfile, entryPath, attachmentName, tmp, ct);
            return await Hashing.Sha256FileAsync(tmp, ct);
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
        await staging.EnsureStagingAsync(ct);
        var paths = await staging.ListEntryPathsAsync(ct);
        var entries = new List<SnapshotEntry>();
        foreach (var entryPath in paths)
        {
            var show = ShowParser.Parse((await cli.ShowAsync(cfg.StagingVaultPath, cfg.StagingPassword, null, entryPath, ct: ct)).StdOut);
            var attachments = new List<StagedAttachmentInfo>();
            foreach (var a in show.Attachments)
            {
                var (sha, size) = await HashStoredAttachmentAsync(cfg, cli, cfg.StagingVaultPath, cfg.StagingPassword, null, entryPath, a.Name, ct);
                attachments.Add(new StagedAttachmentInfo(entryPath, a.Name, size, sha));
            }
            var idx = entryPath.LastIndexOf('/');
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
            throw new ArgumentException("entryPath must not be empty.");

        var staged = await staging.ListEntryPathsAsync(ct);
        if (!staged.Contains(entryPath))
            throw new InvalidOperationException(
                $"'{entryPath}' is not in staging. Nothing changed. Current staged entries:\n{ToJson(staged)}");

        // The only friction knob: the caller must repeat the exact path.
        if (confirm != entryPath)
            throw new ArgumentException($"confirmation does not match — pass the exact entry path ('{entryPath}') as confirm to remove it. Nothing changed.");

        var rm = await cli.RemoveEntryAsync(cfg.StagingVaultPath, cfg.StagingPassword, null, entryPath, ct);
        if (!rm.Success)
            throw Fail(cfg, "rm", rm);

        // Hard delete: the `rm` above parks the copy in the staging Recycle Bin (the CLI has no purge
        // flag), so this flow clears the bin. `rmdir` removes the group WITH its entries — the same
        // call the promote merge makes at PromotionRun.ClearRecycleBinAsync. An absent bin is not an
        // error here either, and for the same reason the merge gives: the file simply has no bin, which
        // is what a clean staging file looks like.
        var bin = await cli.RemoveGroupAsync(cfg.StagingVaultPath, cfg.StagingPassword, null, StagingMaintenance.RecycleBinGroupName, ct);
        if (!bin.Success && !bin.StdErr.Contains("not found", StringComparison.OrdinalIgnoreCase))
            throw Fail(cfg, "rmdir", bin);

        // Post-removal verification — the same invariant every write path keeps, now stated for a
        // hard delete: the entry is gone from the ACTIVE listing, and no copy of it is left at a bin
        // path either. The raw recursive listing is used on purpose: StagingMaintenance.ListEntryPathsAsync
        // filters bin paths out, so it could never show the copy this flow just cleared.
        var after = await cli.ListEntryPathsAsync(cfg.StagingVaultPath, cfg.StagingPassword, null, ct);
        if (after.Any(p => !StagingMaintenance.IsRecycled(p) && p == entryPath))
            throw new KeePassXCCliException($"Removal verification failed: '{entryPath}' is still in the staged listing.");
        var parked = after.FirstOrDefault(StagingMaintenance.IsRecycled);
        if (parked is not null)
            throw new KeePassXCCliException($"Removal verification failed: the staging Recycle Bin still holds '{parked}' after the bin was cleared.");

        DropManifestRecord(paths, entryPath);
        var provenance = ProvenanceStore.Load(paths);
        if (provenance.Remove(entryPath)) provenance.Save(paths);

        return new StagedRemovalReceipt(entryPath, "deleted",
            "not recoverable from the staging file — stage or generate the entry again",
            DateTimeOffset.UtcNow.ToString("O"));
    }

    /// <summary>Drop an entry (and its attachments) from the pending promotion request, if
    /// one exists — the same manifest the approver reviews must not advertise a removed entry.</summary>
    private static void DropManifestRecord(ConfigPaths paths, string entryPath)
    {
        var pending = PendingRequest.TryLoad(paths);
        if (pending is null) return;
        var dropped = pending.Entries.RemoveAll(e => e.Path == entryPath)
                    + pending.Attachments.RemoveAll(a => a.EntryPath == entryPath);
        if (dropped > 0) PendingRequest.Save(paths, pending);
    }

    public static string ToJson(object value) => JsonSerializer.Serialize(value, new JsonSerializerOptions { WriteIndented = true });
}
