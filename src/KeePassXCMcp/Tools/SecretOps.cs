using System.Text.Json;
using KeePassXCMcp.Infra;

namespace KeePassXCMcp.Tools;

/// <summary>Receipt for a staging write that carries a secret VALUE (generate / stage-value /
/// rotate). Like <see cref="StageReceipt"/> it reports ReplacedRecycledCopy: the superseding of
/// a copy an earlier vault_staged_remove parked in the staging Recycle Bin is part of what
/// happened, and a receipt that stayed silent about it reads like an ordinary update.
///
/// Identity and provenance only: entry path, UUID, origin tag, timestamp. Nothing derived from the
/// value is in it — not the value, not a hash of it, and no length either. The length used to be
/// `profile.Length` on generate/rotate, an echo of the caller's own `length` argument that confirmed
/// nothing about the value actually written, and on the `valueFile:` channel it was the one place it
/// was real — which made it a leak (SECURITY.md invariant 11).</summary>
public sealed record SecretReceipt(string Entry, string Uuid, string Origin, string AtUtc, bool ReplacedRecycledCopy);

/// <summary>Shared secret-into-vault operations (SPEC.md F1/F2/F3/F10), used by both the
/// MCP tools and the CLI verbs — same behavior over both entry points.
///
/// Generation always happens INSIDE keepassxc-cli (`add -g` / `edit -g`); values to store
/// arrive via stdin (`add -p` / `edit -p`). On the ingest channels the bytes do cross this
/// process — that is how a value arrives, and the single-line/size rules are checked here before
/// anything is written — but nothing is ever derived from them: the sha256 fingerprint this used to
/// compute for the provenance sidecar is gone, because a stored hash of a value was an oracle
/// nothing could query again (SECURITY.md invariant 11). They are never returned in any receipt.</summary>
public static class SecretOps
{
    /// <summary>Cap for the F2.2 value-file channel: the flow stages a single short line,
    /// never file contents (a whole keyring or PEM file is a wrong-input signal).</summary>
    public const int MaxValueFileBytes = 64 * 1024;

    public static (string? Group, string Title) SplitLabel(string label)
    {
        var idx = label.LastIndexOf('/');
        var group = idx < 0 ? null : label[..idx];
        var title = idx < 0 ? label : label[(idx + 1)..];
        title = StagingOps.ValidateSegment(title, "title");
        group = string.IsNullOrWhiteSpace(group) ? null
            : string.Join('/', group.Split('/', StringSplitOptions.RemoveEmptyEntries).Select(g => StagingOps.ValidateSegment(g, "group")));
        return (group, title);
    }

    /// <summary>F1: generate a new password inside keepassxc-cli and stage it. The value
    /// never enters this conversation; the caller only ever gets the receipt.</summary>
    public static async Task<SecretReceipt> GenerateAsync(
        VaultConfig cfg, ConfigPaths paths, KeePassXCCli cli, StagingMaintenance staging,
        string label, GenProfile profile, string? notes = null,
        CancellationToken ct = default)
    {
        var (group, title) = SplitLabel(label);
        await PrepareStagingAsync(cfg, cli, staging, group, ct);
        var entryPath = StagingOps.BuildEntryPath(group, title);

        var add = await cli.AddGeneratedAsync(cfg.StagingVaultPath, cfg.StagingPassword, null, entryPath, profile, notes, ct);
        var superseded = false;
        if (!add.Success)
        {
            if (add.StdErr.Contains("Could not create entry", StringComparison.OrdinalIgnoreCase))
            {
                // a parked (removed) copy at this title must never block a fresh generate —
                // "use vault_rotate" would be wrong: rotation targets a live entry
                if (await StagingOps.PurgeParkedCollisionAsync(cfg, cli, staging, entryPath, ct))
                {
                    superseded = true;
                    var retry = await cli.AddGeneratedAsync(cfg.StagingVaultPath, cfg.StagingPassword, null, entryPath, profile, notes, ct);
                    if (!retry.Success)
                        throw new KeePassXCCliException("add -g failed after superseding the removed copy: " + Redact.Apply(retry.FailureSummary, cfg.KnownSecrets));
                }
                else
                    throw new InvalidOperationException($"An entry already exists at '{entryPath}'. Use vault_rotate to replace its password.");
            }
            else
                throw new KeePassXCCliException("add -g failed: " + Redact.Apply(add.FailureSummary, cfg.KnownSecrets));
        }

        superseded |= await StagingOps.VerifyLiveAndSupersedeRecycledAsync(cfg, cli, staging, entryPath, ct);
        var uuid = await EntryUuidAsync(cfg, cli, entryPath, ct);
        RecordProvenance(paths, entryPath, uuid, Origin.Generated);
        return new SecretReceipt(entryPath, uuid, Origin.Generated, DateTimeOffset.UtcNow.ToString("O"), superseded);
    }

    /// <summary>The F2.2 file channel: read the single-line value from a file on disk
    /// (`vault_stage_value valueFile:` / `stage --file`). Only the path is ever named in
    /// any message; the bytes travel file → here (the single-line and size rules below are
    /// checked before anything is written) → keepassxc-cli stdin. They are never echoed,
    /// measured or hashed on the way. A trailing newline (LF or CRLF) is stripped; any
    /// remaining line break rejects the file rather than silently staging a first line
    /// (a whole PEM is the classic mistake — staging its header line would be worse
    /// than an error).</summary>
    public static Secret ReadValueFile(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
            throw new ArgumentException("the value file path must not be empty.");
        if (!File.Exists(path))
            throw new InvalidOperationException($"No file at '{path}'.");
        var size = new FileInfo(path).Length;
        if (size > MaxValueFileBytes)
            throw new InvalidOperationException($"'{path}' is {size} bytes — value files hold a single short line, not file contents (limit {MaxValueFileBytes} bytes).");

        var text = File.ReadAllText(path); // UTF-8, BOM detected
        if (text.EndsWith("\r\n")) text = text[..^2];
        else if (text.Length > 0 && (text[^1] == '\n' || text[^1] == '\r')) text = text[..^1];
        if (text.Length == 0)
            throw new InvalidOperationException($"'{path}' holds no value — nothing to stage.");
        if (text.Contains('\n') || text.Contains('\r'))
            throw new InvalidOperationException($"'{path}' has more than one line — this flow stages a single-line value; check the file (a whole PEM/keyring is not a single secret).");
        return new Secret(text);
    }

    /// <summary>F2/F3: store a value supplied by the caller (origin says how it got here:
    /// piped via CLI stdin, imported-from-file via a path argument, or seen-by-model via
    /// the literal tool parameter).</summary>
    public static async Task<SecretReceipt> StageValueAsync(
        VaultConfig cfg, ConfigPaths paths, KeePassXCCli cli, StagingMaintenance staging,
        string label, Secret value, string origin,
        string? notes = null, string? username = null, string? url = null,
        CancellationToken ct = default)
    {
        if (origin is not (Origin.Piped or Origin.Imported or Origin.SeenByModel))
            throw new ArgumentException($"origin must be '{Origin.Piped}', '{Origin.Imported}' or '{Origin.SeenByModel}'.");

        var (group, title) = SplitLabel(label);
        await PrepareStagingAsync(cfg, cli, staging, group, ct);
        var entryPath = StagingOps.BuildEntryPath(group, title);

        var add = await cli.AddWithValueAsync(cfg.StagingVaultPath, cfg.StagingPassword, null, entryPath, value, notes, username, url, ct);
        if (!add.Success)
        {
            // A collision means the staged copy is being updated, not a second entry created — the
            // same rule the entry flow follows. (It used to be remembered in `preexisted` to mark the
            // provenance record "rotated"; nothing distinguishes those any more, because the record
            // holds no value hash to retire.)
            if (add.StdErr.Contains("Could not create entry", StringComparison.OrdinalIgnoreCase) && add.StdOut.Length == 0)
            {
                var edit = await cli.EditWithValueAsync(cfg.StagingVaultPath, cfg.StagingPassword, null, entryPath, value, notes, username, url, ct);
                if (!edit.Success)
                    throw new KeePassXCCliException("edit -p failed: " + Redact.Apply(edit.FailureSummary, cfg.KnownSecrets));
            }
            else
            {
                throw new KeePassXCCliException("add -p failed: " + Redact.Apply(add.FailureSummary, cfg.KnownSecrets));
            }
        }

        // Verify-after-write (live listing) + supersede any copy an earlier
        // vault_staged_remove parked at this title — same invariant as StageEntryAsync:
        // a write the listing cannot see is an error, never a success receipt.
        var superseded = await StagingOps.VerifyLiveAndSupersedeRecycledAsync(cfg, cli, staging, entryPath, ct);

        var uuid = await EntryUuidAsync(cfg, cli, entryPath, ct);
        RecordProvenance(paths, entryPath, uuid, origin);
        return new SecretReceipt(entryPath, uuid, origin, DateTimeOffset.UtcNow.ToString("O"), superseded);
    }

    /// <summary>F10: rotate a STAGED entry's password (regenerated inside keepassxc-cli).
    /// Main-vault rotation runs through the promote flow: rotate the staged entry, or
    /// generate a replacement and promote it. The receipt names the entry and records the new
    /// value's origin; what a rotation IS in the ledger is that origin flip plus a new
    /// LastChangedUtc — there is no old value hash to mark retired.</summary>
    public static async Task<SecretReceipt> RotateAsync(
        VaultConfig cfg, ConfigPaths paths, KeePassXCCli cli, StagingMaintenance staging,
        string label, GenProfile profile,
        CancellationToken ct = default)
    {
        var (group, title) = SplitLabel(label);
        var entryPath = StagingOps.BuildEntryPath(group, title);
        await staging.EnsureStagingAsync(ct);

        var probe = await cli.ShowRawAsync(cfg.StagingVaultPath, cfg.StagingPassword, null, entryPath, ct: ct);
        if (!probe.Success)
            throw new InvalidOperationException($"'{entryPath}' is not in staging. Rotation always happens on the staged copy: stage the entry (or regenerate it), rotate, then promote — the human gate is never bypassed.");

        var edit = await cli.EditGeneratedAsync(cfg.StagingVaultPath, cfg.StagingPassword, null, entryPath, profile, ct);
        if (!edit.Success)
            throw new KeePassXCCliException("edit -g failed: " + Redact.Apply(edit.FailureSummary, cfg.KnownSecrets));

        var superseded = await StagingOps.VerifyLiveAndSupersedeRecycledAsync(cfg, cli, staging, entryPath, ct);

        var uuid = await EntryUuidAsync(cfg, cli, entryPath, ct);
        RecordProvenance(paths, entryPath, uuid, Origin.Generated);
        return new SecretReceipt(entryPath, uuid, Origin.Generated, DateTimeOffset.UtcNow.ToString("O"), superseded);
    }

    private static async Task PrepareStagingAsync(VaultConfig cfg, KeePassXCCli cli, StagingMaintenance staging, string? group, CancellationToken ct)
    {
        await staging.EnsureStagingAsync(ct);
        if (!string.IsNullOrEmpty(group))
            await cli.EnsureGroupAsync(cfg.StagingVaultPath, cfg.StagingPassword, null, group, ct);
    }

    /// <summary>The entry's UUID, read back from STAGING with plain <c>show</c> — which masks the
    /// password, so this read cannot see a value even by accident. The UUID is identity, not content:
    /// it is what <c>vault_get</c> can match on after a rename, and what shows a promote kept the
    /// same entry.
    ///
    /// This used to ask for the password as well, to hash it for the ledger. That second read is gone,
    /// and with it the only place in the product that asked keepassxc-cli for a decrypted value on a
    /// staging write — the hash it produced could never be queried again by anything (SECURITY.md
    /// invariant 11). The one clear-text value read that remains is the F13 pipe, next door in
    /// <see cref="KeePassXCCli.ReadPasswordForPipeAsync"/>.</summary>
    private static async Task<string> EntryUuidAsync(VaultConfig cfg, KeePassXCCli cli, string entryPath, CancellationToken ct)
    {
        var show = ShowParser.Parse((await cli.ShowAsync(cfg.StagingVaultPath, cfg.StagingPassword, null, entryPath, showAttachments: false, ct: ct)).StdOut);
        return show.Uuid;
    }

    private static void RecordProvenance(ConfigPaths paths, string entryPath, string uuid, string origin)
    {
        var store = ProvenanceStore.Load(paths);
        store.Upsert(entryPath, string.IsNullOrEmpty(uuid) ? null : uuid, origin);
        store.Save(paths);
    }

    public static string ToJson(object value) => JsonSerializer.Serialize(value, new JsonSerializerOptions { WriteIndented = true });
}
