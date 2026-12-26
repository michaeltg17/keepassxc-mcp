using System.Text.Json;

namespace KeePassXC.MCP.Infra;

/// <summary>The whole configuration. Tool-facing vault paths come from here ONLY —
/// MCP tools can never target arbitrary databases.</summary>
internal sealed record VaultConfig(
    string MainVaultPath,
    string? MainKeyfilePath,
    string StagingVaultPath,
    string StagingPassword,
    string KeepassxcCliPath,
    bool? AllowAgentApproverWindow = null,
    int? ReaderIdleMinutes = null)
{
    /// <summary>Main vault may be password-only (null keyfile) or password+keyfile.</summary>
    public bool MainHasKeyfile => !string.IsNullOrWhiteSpace(MainKeyfilePath);

    /// <summary>Whether the agent may pop the approver window (vault_open_approver /
    /// promote-window). Default true; set "allowAgentApproverWindow": false in config to
    /// restore strict human-launches-everything mode.</summary>
    public bool AllowApproverWindow => AllowAgentApproverWindow ?? true;

    /// <summary>How long a reader window waits for the next read before it closes itself and lets
    /// the main-vault password go (SPEC.md E1). This is a setting because it is the lifetime of a
    /// process holding that password, and because the window's banner and `status` already advertise
    /// the number — a number nobody can change is a number nobody agreed to. The default is
    /// ReaderProtocol.DefaultIdleMinutes; an out-of-range value is a config REFUSAL
    /// (see ConfigLoader), never a quiet fall back to the default.</summary>
    public int ReaderIdleTimeoutMinutes => ReaderIdleMinutes ?? ReaderProtocol.DefaultIdleMinutes;

    /// <summary>Secrets this config holds, for the redaction filter. The main vault
    /// password is deliberately NOT part of this record — it never exists in config.</summary>
    public string[] KnownSecrets => [StagingPassword];
}

/// <summary>Where config.json (and the files that live beside it) are found per-OS.</summary>
internal sealed record ConfigPaths(string Dir, string ConfigFile)
{
    public string PendingFile => Path.Combine(Dir, "pending-request.json");
    public string StateFile => Path.Combine(Dir, "state.json");
    /// <summary>Exposure tracking (SPEC.md E3): paths, UUIDs, origin tags and timestamps only -
    /// never a secret value and nothing derived from one. Disposable by design: deleting it only
    /// loses the audit list.</summary>
    public string ProvenanceFile => Path.Combine(Dir, "provenance.json");
    // Reader-session file protocol (SPEC.md E1). The reader is a separate terminal process;
    // commands/results are exchanged through these files, never pipes, never the password.
    public string ReaderSessionFile => Path.Combine(Dir, "reader-session.json");

    /// <summary>One command file PER REQUEST, named by the request's own id (#87). Several agent servers
    /// share one reader window (one reader per config, always), and a single fixed name means the last
    /// writer wins: a server's request is never served and it waits out its whole timeout. The names are
    /// built here so the id in the path is the same rule on both sides of the protocol; reading and
    /// deleting is always only ever one's own request.</summary>
    public string ReaderCommandFile(string id) => Path.Combine(Dir, ReaderCommandPrefix + id + ".json");

    /// <summary>The answer to one request, by that request's id — see <see cref="ReaderCommandFile"/>.</summary>
    public string ReaderResultFile(string id) => Path.Combine(Dir, ReaderResultPrefix + id + ".json");

    /// <summary>The name prefixes, for the two places that must look at a whole set of these files:
    /// the reader listing the requests it owes an answer to, and a window clearing answers nobody is
    /// waiting for any more when it opens.</summary>
    public const string ReaderCommandPrefix = "reader-command.";
    public const string ReaderResultPrefix = "reader-result.";

    public static ConfigPaths Resolve()
    {
        var fromEnv = Environment.GetEnvironmentVariable("KEEPASSXC_MCP_CONFIG");
        if (!string.IsNullOrWhiteSpace(fromEnv))
        {
            // Either a directory containing config.json, or an explicit config.json path.
            if (Path.GetFileName(fromEnv).EndsWith(".json", StringComparison.OrdinalIgnoreCase))
                return new ConfigPaths(Path.GetDirectoryName(Path.GetFullPath(fromEnv))!, Path.GetFullPath(fromEnv));
            return new ConfigPaths(Path.GetFullPath(fromEnv), Path.Combine(fromEnv, "config.json"));
        }

        string dir;
        if (OperatingSystem.IsWindows())
            dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "keepassxc-mcp");
        else
        {
            var xdg = Environment.GetEnvironmentVariable("XDG_CONFIG_HOME");
            var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            dir = Path.Combine(string.IsNullOrWhiteSpace(xdg) ? Path.Combine(home, ".config") : xdg, "keepassxc-mcp");
        }
        return new ConfigPaths(dir, Path.Combine(dir, "config.json"));
    }
}

internal static class ConfigLoader
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
    };

    /// <summary>Throws ConfigException with an actionable message on any problem.</summary>
    public static (VaultConfig Config, ConfigPaths Paths) Load()
    {
        var paths = ConfigPaths.Resolve();
        if (!File.Exists(paths.ConfigFile))
            throw new ConfigException(
                $"No config found at {paths.ConfigFile}. Create it with keys: " +
                "mainVaultPath, mainKeyfilePath (optional), stagingVaultPath, stagingPassword, keepassxcCliPath (optional, default 'keepassxc-cli').");

        VaultConfig? cfg;
        try
        {
            cfg = JsonSerializer.Deserialize<VaultConfig>(File.ReadAllText(paths.ConfigFile), JsonOpts);
        }
        catch (JsonException ex)
        {
            throw new ConfigException($"Could not parse {paths.ConfigFile}: {ex.Message}");
        }

        if (cfg is null)
            throw new ConfigException($"Config at {paths.ConfigFile} is empty.");

        var errors = new List<string>();
        if (string.IsNullOrWhiteSpace(cfg.MainVaultPath)) errors.Add("mainVaultPath is required.");
        if (string.IsNullOrWhiteSpace(cfg.StagingVaultPath)) errors.Add("stagingVaultPath is required.");
        if (string.IsNullOrEmpty(cfg.StagingPassword))
            errors.Add("stagingPassword is required (kdbx format-mandatory; it is not a security boundary).");
        if (string.IsNullOrWhiteSpace(cfg.KeepassxcCliPath))
            cfg = cfg with { KeepassxcCliPath = "keepassxc-cli" };
        // readerIdleMinutes is REFUSED, not corrected: a silent clamp would make the number the reader
        // banner and `status` print disagree with the number the user wrote, which is exactly the
        // disagreement this setting exists to remove.
        if (cfg.ReaderIdleMinutes is { } idle && (idle < ReaderProtocol.MinIdleMinutes || idle > ReaderProtocol.MaxIdleMinutes))
            errors.Add($"readerIdleMinutes must be {ReaderProtocol.MinIdleMinutes}-{ReaderProtocol.MaxIdleMinutes} minutes (got {idle}) — the reader holds the main-vault password for that long, so the range is deliberate.");
        if (errors.Count > 0)
            throw new ConfigException(string.Join(' ', errors));

        return (cfg, paths);
    }
}

internal sealed class ConfigException(string message) : Exception(message);
