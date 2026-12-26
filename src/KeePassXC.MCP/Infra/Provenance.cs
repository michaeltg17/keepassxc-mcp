using System.Text.Json;
using System.Text.Json.Serialization;

namespace KeePassXC.MCP.Infra;

/// <summary>How a value got into the vault (SPEC.md E3). This is the whole point of the
/// sidecar: `generated`/`piped`/`imported-from-file` values were never visible to any
/// model; `seen-by-model` values must be surfaced for rotation at end of task
/// (P1: security before automation).</summary>
internal static class Origin
{
    public const string Generated = "generated"; // created by keepassxc-cli's generator (F1/F10)
    public const string Piped = "piped";         // flowed via stdin into `stage` (F2.1)
    public const string Imported = "imported-from-file"; // server read a one-line file (F2.2) — never in a context
    public const string SeenByModel = "seen-by-model"; // passed through agent context (F2.3/F3)
}

/// <summary>One entry: where its value came from and when it last changed.
///
/// Nothing value-derived is stored — not the value, not its length, not a hash of it. A stored
/// `sha256(value)` was an offline dictionary oracle for whoever happened to hold this file (a
/// backup, a sync folder, a support attachment) and could never be checked again, because nothing
/// in this program re-reads a password field from the main vault. So a rotation's history is the
/// origin flip plus `LastChangedUtc`, which is what the audit list and the rotate remedy act on.</summary>
internal sealed class ProvenanceRecord
{
    public string Path { get; set; } = "";             // entry path, the label (stable across promote)
    public string? Uuid { get; set; }                  // preserved by merge (pinned by ProvenanceRecordUuidMatchesMainVaultEntry) — corroborates renames
    public string Origin { get; set; } = "";
    public DateTimeOffset CreatedAtUtc { get; set; }
    public DateTimeOffset LastChangedUtc { get; set; }
}

/// <summary>The exposure sidecar (SPEC.md E3 / INV-D): paths, UUIDs, origin tags and
/// timestamps — NEVER anything about the value. Disposable by design: the user may delete the
/// file at any time; the worst case is an empty audit list (rotate-manually fallback).
///
/// Older files may still contain `fingerprintSha256` / `retiredFingerprints` keys. They are
/// ignored on load and disappear on the next save — no migration and no `Version` bump, because
/// the fields carried nothing any reader needed.</summary>
internal sealed class ProvenanceStore
{
    public int Version { get; set; } = 1;
    public List<ProvenanceRecord> Records { get; set; } = [];

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    public static ProvenanceStore Load(ConfigPaths paths) => DeserializeSidecar(ReadSidecar(paths)) ?? new ProvenanceStore();

    /// <summary>Reads the sidecar exactly as it is on disk right now, or null when there is no file.</summary>
    private static string? ReadSidecar(ConfigPaths paths) => SidecarFiles.ReadText(paths.ProvenanceFile);

    /// <summary>Unreadable content is said out loud rather than read as an empty store: this file is the audit
    /// list, and treating a damaged one as empty and then writing it back would quietly replace the user's
    /// history with nothing. A torn read is not a realistic cause any more — every writer here goes through an
    /// atomic move — so this means real damage.</summary>
    private static ProvenanceStore? DeserializeSidecar(string? text)
    {
        if (text is null) return null;
        try
        {
            return JsonSerializer.Deserialize<ProvenanceStore>(text, JsonOpts);
        }
        catch (JsonException e)
        {
            throw new InvalidOperationException($"provenance.json could not be read as JSON ({e.Message}) — nothing was written to it.");
        }
    }

    public void Save(ConfigPaths paths)
    {
        Directory.CreateDirectory(paths.Dir);
        SidecarFiles.WriteAtomic(paths.ProvenanceFile, JsonSerializer.Serialize(this, JsonOpts));
    }

    /// <summary>Applies one change (an upsert, a removal) to the file, and means it across processes (#89).
    ///
    /// <see cref="Load"/> and <see cref="Save"/> are a read-modify-write, and several agent sessions are
    /// separate processes writing this one file: the record another session just added is not in the copy we
    /// loaded, so writing our copy back loses it — with no error anywhere, because our merge is correct and our
    /// base is not. So the change is applied to the bytes that are actually on disk, and if the file moved
    /// under the write, the change is re-applied to THAT base and tried again (<see
    /// cref="SidecarFiles.TryApplyText"/>).
    ///
    /// This is why the caller passes a change and not a finished document: "upsert this path" is a thing that
    /// can be done again to a fresher file, and <see cref="Upsert"/>'s upsert-by-path is exactly the merge the
    /// re-apply needs. The change returns false to write nothing — a removal that matched no record must not
    /// create a file.
    ///
    /// False means the write was refused: several sessions were changing this file at the same instant, and this
    /// change is NOT in it. Callers must say that, with the remedy for their own operation — silently skipping
    /// it is the bug this method exists to fix.</summary>
    public static bool TryApply(ConfigPaths paths, Func<ProvenanceStore, bool> change)
    {
        Directory.CreateDirectory(paths.Dir);
        return SidecarFiles.TryApplyText(paths.ProvenanceFile, onDisk =>
        {
            var store = DeserializeSidecar(onDisk) ?? new ProvenanceStore();
            return change(store) ? JsonSerializer.Serialize(store, JsonOpts) : null;
        });
    }

    public static void Clear(ConfigPaths paths)
    {
        if (File.Exists(paths.ProvenanceFile)) File.Delete(paths.ProvenanceFile);
    }

    /// <summary>Upsert by entry path. A rotation rewrites the origin — a freshly generated value is
    /// no longer exposed, which is exactly what makes rotation the way to empty the audit list — and
    /// moves `LastChangedUtc`. That pair IS the rotation record: there is no old value hash to
    /// retire, because nothing here stores one.</summary>
    public ProvenanceRecord Upsert(string entryPath, string? uuid, string origin)
    {
        var now = DateTimeOffset.UtcNow;
        var existing = Records.FirstOrDefault(r => string.Equals(r.Path, entryPath, StringComparison.Ordinal));
        if (existing is null)
        {
            var rec = new ProvenanceRecord { Path = entryPath, Uuid = uuid, Origin = origin, CreatedAtUtc = now, LastChangedUtc = now };
            Records.Add(rec);
            return rec;
        }
        existing.Uuid = uuid ?? existing.Uuid;
        existing.Origin = origin;
        existing.LastChangedUtc = now;
        return existing;
    }

    public bool Remove(string entryPath) => Records.RemoveAll(r => string.Equals(r.Path, entryPath, StringComparison.Ordinal)) > 0;

    public IReadOnlyList<ProvenanceRecord> Exposed => Records.Where(r => string.Equals(r.Origin, Origin.SeenByModel, StringComparison.Ordinal)).ToList();
}
