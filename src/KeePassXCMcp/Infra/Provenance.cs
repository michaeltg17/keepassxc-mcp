using System.Text.Json;
using System.Text.Json.Serialization;

namespace KeePassXCMcp.Infra;

/// <summary>How a value got into the vault (SPEC.md E3). This is the whole point of the
/// sidecar: `generated`/`piped`/`imported-from-file` values were never visible to any
/// model; `seen-by-model` values must be surfaced for rotation at end of task
/// (P1: security before automation).</summary>
public static class Origin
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
public sealed class ProvenanceRecord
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
public sealed class ProvenanceStore
{
    public int Version { get; set; } = 1;
    public List<ProvenanceRecord> Records { get; set; } = [];

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    public static ProvenanceStore Load(ConfigPaths paths) =>
        File.Exists(paths.ProvenanceFile)
            ? JsonSerializer.Deserialize<ProvenanceStore>(File.ReadAllText(paths.ProvenanceFile), JsonOpts) ?? new ProvenanceStore()
            : new ProvenanceStore();

    public void Save(ConfigPaths paths)
    {
        Directory.CreateDirectory(paths.Dir);
        File.WriteAllText(paths.ProvenanceFile, JsonSerializer.Serialize(this, JsonOpts));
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
