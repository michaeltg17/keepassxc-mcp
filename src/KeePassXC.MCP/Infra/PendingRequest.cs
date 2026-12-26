using System.Text.Json;
using System.Text.Json.Serialization;

namespace KeePassXC.MCP.Infra;

internal sealed record StagedAttachmentInfo(string EntryPath, string Name, long SizeBytes, string Sha256);

internal sealed record StagedEntryInfo(string Path, string Group, string Title, string Notes);

/// <summary>
/// The agent's promotion REQUEST — a snapshot of staging (entries + attachment
/// name/size/sha256) written by vault_promote. It records intent only: it is NOT a diff
/// against the main vault, because only the approver (who can unlock the main vault)
/// can produce the real merge diff, and it is computed live at approval time.
/// </summary>
internal sealed class PendingRequest
{
    public int Version { get; set; } = 1;
    public DateTimeOffset RequestedAtUtc { get; set; }
    public string MainVaultPath { get; set; } = "";
    public List<StagedEntryInfo> Entries { get; set; } = [];
    public List<StagedAttachmentInfo> Attachments { get; set; } = [];

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    /// <summary>The recorded request, or null when there is none — including one this program cannot read, which
    /// is read as "no request" rather than as an error, because every reader of this file (the promote flow's
    /// refusal, <c>status</c>) is asking whether a human has something to approve. A damaged file is left
    /// untouched by everything here, so it can be re-recorded with vault_promote.</summary>
    public static PendingRequest? TryLoad(ConfigPaths paths) => Deserialize(SidecarFiles.ReadText(paths.PendingFile));

    private static PendingRequest? Deserialize(string? text)
    {
        if (text is null) return null;
        try
        {
            return JsonSerializer.Deserialize<PendingRequest>(text, JsonOpts);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    public static void Save(ConfigPaths paths, PendingRequest request)
    {
        Directory.CreateDirectory(paths.Dir);
        SidecarFiles.WriteAtomic(paths.PendingFile, JsonSerializer.Serialize(request, JsonOpts));
    }

    /// <summary>Edits the recorded request in place, across processes (#89). Several agent sessions share one
    /// config dir, and this file is read-modify-written by all of them: the entry another session just recorded
    /// is not in the copy we loaded, so saving our copy loses it silently. So the edit is applied to the bytes
    /// on disk and, if they moved under the write, re-applied to that fresher base and tried again (see
    /// <see cref="SidecarFiles.TryApplyText"/>).
    ///
    /// The callback returns false to write nothing (its entry is not in this manifest). A request file is never
    /// CREATED here — an empty manifest would tell <c>status</c> and the approver that someone is waiting on a
    /// promotion nobody asked for. Only <see cref="Save"/> (vault_promote) creates one, from the live staging
    /// listing.
    ///
    /// False means the edit was refused. For this file that is survivable — vault_promote re-snapshots the
    /// manifest from what staging actually holds — but a caller must say it, because until then the approver may
    /// be shown a stale list.</summary>
    public static bool TryApply(ConfigPaths paths, Func<PendingRequest, bool> change)
    {
        return SidecarFiles.TryApplyText(paths.PendingFile, onDisk =>
        {
            var doc = Deserialize(onDisk);
            if (doc is null) return null;
            return change(doc) ? JsonSerializer.Serialize(doc, JsonOpts) : null;
        });
    }

    public static void Clear(ConfigPaths paths)
    {
        if (File.Exists(paths.PendingFile)) File.Delete(paths.PendingFile);
    }
}

/// <summary>Promoter bookkeeping: main-vault mtime at last promote + last promote time. Written by the
/// approver's <c>promote</c> run and read by <c>status</c>; two promotion runs on one config dir are the same
/// read-modify-write hazard as every other sidecar (#89), so the update is an operation applied to whatever is
/// on disk, not a document composed in memory.</summary>
internal sealed class PromoterState
{
    public DateTimeOffset? LastPromotedUtc { get; set; }
    public DateTimeOffset? LastMainMtimeUtc { get; set; }
    public int LastPromotedEntryCount { get; set; }

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    public static PromoterState Load(ConfigPaths paths) =>
        Deserialize(SidecarFiles.ReadText(paths.StateFile)) ?? new PromoterState();

    private static PromoterState? Deserialize(string? text)
    {
        if (text is null) return null;
        try
        {
            return JsonSerializer.Deserialize<PromoterState>(text, JsonOpts);
        }
        catch (JsonException)
        {
            // Read as "no state": what every reader of this file asks is whether a previous promote exists to
            // compare a mtime against, and a file it cannot parse cannot answer that. The next promote writes a
            // whole new one.
            return null;
        }
    }

    public void Save(ConfigPaths paths)
    {
        Directory.CreateDirectory(paths.Dir);
        SidecarFiles.WriteAtomic(paths.StateFile, JsonSerializer.Serialize(this, JsonOpts));
    }

    /// <summary>Applies the promotion bookkeeping to the file as it is on disk (#89) — see
    /// <see cref="PendingRequest.TryApply"/> for why a read-modify-write of this file loses an update silently.
    /// Unlike the manifest, a first write here is expected: a promote that has never run has no state file.
    ///
    /// False means the write was refused after <see cref="SidecarFiles.MergeAttempts"/> collisions: another
    /// promotion committed while this one was finishing. Worth saying out loud — the drift warning
    /// <c>status</c> gives depends on this row being current.</summary>
    public static bool TryApply(ConfigPaths paths, Action<PromoterState> change)
    {
        Directory.CreateDirectory(paths.Dir);
        return SidecarFiles.TryApplyText(paths.StateFile, onDisk =>
        {
            var state = Deserialize(onDisk) ?? new PromoterState();
            change(state);
            return JsonSerializer.Serialize(state, JsonOpts);
        });
    }
}
