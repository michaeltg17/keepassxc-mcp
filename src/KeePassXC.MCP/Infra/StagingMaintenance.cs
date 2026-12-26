namespace KeePassXC.MCP.Infra;

/// <summary>Staging-database lifecycle: creation, listing, post-merge flush.
/// Flush = delete + re-create with the config password (kdbx can't have no credentials),
/// which guarantees no stale entries and no merge history bloat.</summary>
internal sealed class StagingMaintenance(KeePassXCCli cli, VaultConfig cfg)
{
    public async Task EnsureStagingAsync(CancellationToken ct = default)
    {
        if (File.Exists(cfg.StagingVaultPath)) return;
        var dir = Path.GetDirectoryName(Path.GetFullPath(cfg.StagingVaultPath));
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        // The result is not read here: a staging file that could not be created is named by the first
        // command that tries to use it, which is the error a person or an agent needs.
        _ = await cli.DbCreateAsync(cfg.StagingVaultPath, cfg.StagingPassword, ct: ct).ConfigureAwait(false);
    }

    public async Task FlushAsync(CancellationToken ct = default)
    {
        if (File.Exists(cfg.StagingVaultPath)) File.Delete(cfg.StagingVaultPath);
        await EnsureStagingAsync(ct).ConfigureAwait(false);
    }

    /// <summary>Staged content = every entry EXCEPT the Recycle Bin's. keepassxc-cli's `rm`
    /// parks deleted entries there (a human tidying staging does exactly that), and a parked
    /// entry is by definition NOT staged: listing it would put it in the promotion request
    /// under its old path, where the merge never delivers it (0.3.0 beta drill — failed
    /// post-merge verification). And merge DOES carry a dirty bin across (0.4.0 field: the
    /// staging bin group + its copies appeared in the main vault) — which is why Promoter
    /// merges from a bin-cleared copy of the staging file.</summary>
    public async Task<IReadOnlyList<string>> ListEntryPathsAsync(CancellationToken ct = default)
    {
        var all = await cli.ListEntryPathsAsync(cfg.StagingVaultPath, cfg.StagingPassword, keyfilePath: null, ct).ConfigureAwait(false);
        return [.. all.Where(p => !IsRecycled(p))];
    }

    /// <summary>Is this a path inside the Recycle Bin? Public because the removal flow verifies its
    /// own hard delete against the RAW listing (see StagingOps.RemoveStagedAsync) and must not
    /// re-state the bin-name rule a second time.</summary>
    public static bool IsRecycled(string path) =>
        path.StartsWith(RecycleBinGroupName + "/", StringComparison.OrdinalIgnoreCase);

    /// <summary>kdbx identifies the recycle bin by group UUID; keepassxc-cli's listing only
    /// exposes its default name, which is what any `rm` creates.</summary>
    public const string RecycleBinGroupName = "Recycle Bin";
}
