using System.Text.Json;
using KeePassXC.MCP.Infra;

namespace KeePassXC.MCP.Tools;

/// <summary>Receipt for a staging write that carries a secret VALUE (generate / stage-value /
/// rotate). Like <see cref="StageReceipt"/> it reports ReplacedRecycledCopy: the superseding of
/// a copy left in the staging Recycle Bin (by a raw keepassxc-cli `rm` — `vault_staged_remove`
/// clears that bin) is part of what
/// happened, and a receipt that stayed silent about it reads like an ordinary update.
///
/// Identity and provenance only: entry path, UUID, origin tag, timestamp. Nothing derived from the
/// value is in it — not the value, not a hash of it, and no length either. The length used to be
/// `profile.Length` on generate/rotate, an echo of the caller's own `length` argument that confirmed
/// nothing about the value actually written, and on the `valueFile:` channel it was the one place it
/// was real — which made it a leak (SECURITY.md invariant 11).</summary>
internal sealed record SecretReceipt(string Entry, string Uuid, string Origin, string AtUtc, bool ReplacedRecycledCopy);

/// <summary>Shared secret-into-vault operations (SPEC.md F1/F2/F3/F10), used by both the
/// MCP tools and the CLI verbs — same behavior over both entry points.
///
/// Generation always happens INSIDE keepassxc-cli (`add -g` / `edit -g`); values to store
/// arrive via stdin (`add -p` / `edit -p`). On the ingest channels the bytes do cross this
/// process — that is how a value arrives, and the single-line/size rules are checked here before
/// anything is written — but nothing is ever derived from them: the sha256 fingerprint this used to
/// compute for the provenance sidecar is gone, because a stored hash of a value was an oracle
/// nothing could query again (SECURITY.md invariant 11). They are never returned in any receipt.</summary>
internal static class SecretOps
{
    /// <summary>Cap for the F2.2 value-file channel: the flow stages a single short line,
    /// never file contents (a whole keyring or PEM file is a wrong-input signal).</summary>
    public const int MaxValueFileBytes = 64 * 1024;

    public static (string? Group, string Title) SplitLabel(string label)
    {
        var idx = label.LastIndexOf('/', StringComparison.Ordinal);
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
        // One session changes staging at a time (#89): the claim is taken before anything is looked at or
        // written, so two sessions generating here cannot both exit clean and leave one entry missing.
        using var claim = StagingClaim.TryTake(cfg, "vault_generate") ?? throw StagingClaim.Refusal(cfg);
        await PrepareStagingAsync(cfg, cli, staging, group, ct).ConfigureAwait(false);
        var entryPath = StagingOps.BuildEntryPath(group, title);

        // The same add-vs-collision decision as every other staging write. This path deliberately has no
        // update verb: regenerating over a LIVE entry is vault_rotate's job, and the shared refusal names that
        // remedy. A copy parked at this title in the staging bin (only a raw keepassxc-cli `rm` leaves one —
        // `vault_staged_remove` clears the bin) is superseded by the listing check below, not by retrying the
        // create: at a grouped path the create does not collide with it at all.
        _ = await StagingOps.CreateOrUpdateAsync(
            cfg, entryPath,
            "add -g",
            t => cli.AddGeneratedAsync(cfg.StagingVaultPath, cfg.StagingPassword, keyfilePath: null, entryPath, profile, notes, t),
            updateVerb: null,
            updateOnCollision: null,
            ct: ct).ConfigureAwait(false);

        var superseded = await StagingOps.VerifyLiveAndSupersedeRecycledAsync(cfg, cli, entryPath, ct).ConfigureAwait(false);
        var uuid = await EntryUuidAsync(cfg, cli, entryPath, ct).ConfigureAwait(false);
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
            throw new ArgumentException("the value file path must not be empty.", nameof(path));
        if (!File.Exists(path))
            throw new InvalidOperationException($"No file at '{path}'.");
        var size = new FileInfo(path).Length;
        if (size > MaxValueFileBytes)
            throw new InvalidOperationException($"'{path}' is {size} bytes — value files hold a single short line, not file contents (limit {MaxValueFileBytes} bytes).");

        var text = File.ReadAllText(path); // UTF-8, BOM detected
        if (text.EndsWith("\r\n", StringComparison.Ordinal)) text = text[..^2];
        else if (text.Length > 0 && (text[^1] == '\n' || text[^1] == '\r')) text = text[..^1];
        if (text.Length == 0)
            throw new InvalidOperationException($"'{path}' holds no value — nothing to stage.");
        if (text.Contains('\n', StringComparison.Ordinal) || text.Contains('\r', StringComparison.Ordinal))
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
            throw new ArgumentException($"origin must be '{Origin.Piped}', '{Origin.Imported}' or '{Origin.SeenByModel}'.", nameof(origin));

        var (group, title) = SplitLabel(label);
        // Claimed before the value is put anywhere: if another session is changing staging, this one changes
        // nothing at all and says so (#89) — the value it was given stays where it was.
        using var claim = StagingClaim.TryTake(cfg, "vault_stage_value") ?? throw StagingClaim.Refusal(cfg);
        await PrepareStagingAsync(cfg, cli, staging, group, ct).ConfigureAwait(false);
        var entryPath = StagingOps.BuildEntryPath(group, title);

        // The same decision the entry and generate flows make. A collision here means the staged copy is
        // being updated, not a second entry created. (It used to be remembered in `preexisted` to mark the
        // provenance record "rotated"; nothing distinguishes those any more, because the record holds no
        // value hash to retire. Which of the two outcomes this was is not asked here at all since #63: the
        // only thing that read it was the parked-copy guard that went.)
        _ = await StagingOps.CreateOrUpdateAsync(
            cfg, entryPath,
            "add -p",
            t => cli.AddWithValueAsync(cfg.StagingVaultPath, cfg.StagingPassword, keyfilePath: null, entryPath, value, notes, username, url, t),
            "edit -p",
            t => cli.EditWithValueAsync(cfg.StagingVaultPath, cfg.StagingPassword, keyfilePath: null, entryPath, value, notes, username, url, t),
            ct: ct).ConfigureAwait(false);

        // Verify-after-write (live listing) + supersede any copy an earlier raw `keepassxc-cli rm` parked at
        // this title — same invariant as StageEntryAsync: a write the listing cannot see is an error, never a
        // success receipt.
        var superseded = await StagingOps.VerifyLiveAndSupersedeRecycledAsync(cfg, cli, entryPath, ct).ConfigureAwait(false);

        var uuid = await EntryUuidAsync(cfg, cli, entryPath, ct).ConfigureAwait(false);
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
        // Same rule as every other staging write: claim, then look, then change (#89). The probe below is what
        // answers "this entry is not in staging", so it must not read a file someone else is mid-write on.
        using var claim = StagingClaim.TryTake(cfg, "vault_rotate") ?? throw StagingClaim.Refusal(cfg);
        await staging.EnsureStagingAsync(ct).ConfigureAwait(false);

        var probe = await cli.ShowRawAsync(cfg.StagingVaultPath, cfg.StagingPassword, keyfilePath: null, entryPath, ct: ct).ConfigureAwait(false);
        if (!probe.Success)
            throw new InvalidOperationException($"'{entryPath}' is not in staging. Rotation always happens on the staged copy: stage the entry (or regenerate it), rotate, then promote — the human gate is never bypassed.");

        var edit = await cli.EditGeneratedAsync(cfg.StagingVaultPath, cfg.StagingPassword, keyfilePath: null, entryPath, profile, ct).ConfigureAwait(false);
        if (!edit.Success)
            throw StagingOps.Fail(cfg, "edit -g", edit);

        var superseded = await StagingOps.VerifyLiveAndSupersedeRecycledAsync(cfg, cli, entryPath, ct).ConfigureAwait(false);

        var uuid = await EntryUuidAsync(cfg, cli, entryPath, ct).ConfigureAwait(false);
        RecordProvenance(paths, entryPath, uuid, Origin.Generated);
        return new SecretReceipt(entryPath, uuid, Origin.Generated, DateTimeOffset.UtcNow.ToString("O"), superseded);
    }

    private static async Task PrepareStagingAsync(VaultConfig cfg, KeePassXCCli cli, StagingMaintenance staging, string? group, CancellationToken ct)
    {
        await staging.EnsureStagingAsync(ct).ConfigureAwait(false);
        if (!string.IsNullOrEmpty(group))
            await cli.EnsureGroupAsync(cfg.StagingVaultPath, cfg.StagingPassword, keyfilePath: null, group, ct).ConfigureAwait(false);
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
        var show = ShowParser.Parse((await cli.ShowAsync(cfg.StagingVaultPath, cfg.StagingPassword, keyfilePath: null, entryPath, showAttachments: false, ct: ct).ConfigureAwait(false)).StdOut);
        return show.Uuid;
    }

    /// <summary>Records where a value came from, in the audit sidecar, and means it across sessions (#89):
    /// several agent servers write this one file, and a plain read-modify-write would lose another session's
    /// record with no error anywhere. A refused write is said out loud, because this record is the only trace a
    /// <c>seen-by-model</c> value leaves — losing it silently is a security gap, not a bookkeeping one.</summary>
    private static void RecordProvenance(ConfigPaths paths, string entryPath, string uuid, string origin)
    {
        var written = ProvenanceStore.TryApply(paths, store =>
        {
            // Upsert hands back the record it wrote; this call needs only that the file now holds it.
            _ = store.Upsert(entryPath, string.IsNullOrEmpty(uuid) ? null : uuid, origin);
            return true;
        });
        if (!written)
            throw new InvalidOperationException(
                $"'{entryPath}' is staged, but its provenance record was NOT written: another session was updating " +
                "provenance.json at that moment. The entry itself is in staging and nothing else was lost; until a " +
                "record exists vault_audit cannot list this entry, and no later prompt will ask for it to be rotated.");
    }

    // One option set, built once: JsonSerializerOptions compiles its property lookups on first use, and every
    // tool result goes through this line.
    private static readonly JsonSerializerOptions JsonIndented = new() { WriteIndented = true };

    public static string ToJson(object value) => JsonSerializer.Serialize(value, JsonIndented);
}
