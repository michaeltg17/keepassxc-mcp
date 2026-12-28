using KeePassXC.MCP.Infra;
using KeePassXC.MCP.Tools;

namespace KeePassXC.MCP.Cli;

/// <summary>`keepassxc-mcp stage` — F2.1/F2.2: get a value a service already generated into staging without
/// any agent seeing it: `gh api … | keepassxc-mcp stage --label Services/github-token`, or `--file &lt;path&gt;`
/// to read the one-line value from a file. The value never appears in this command's output, and the
/// channel it arrived on is what decides the provenance tag.
///
/// This is the one verb whose stdin is a VALUE, not a prompt — which is why it is a pipe here while
/// `promote` and `reader` refuse a piped stdin (AGENTS.md: `stage`'s stdin is a value channel). An empty
/// stdin refuses with exit 1 and that wording is pinned by the suite; a stdin that is not a pipe at all
/// refuses with exit 2, because typing the value at a keyboard would put it in a conversation.</summary>
internal static class StageCommand
{
    internal static async Task<int> RunAsync(string[] args)
    {
        if (Preflight.LoadOrNull() is not (var cfg, var paths)) return 2;

        var label = Preflight.Flag(args, "--label");
        var file = Preflight.Flag(args, "--file");
        if (string.IsNullOrWhiteSpace(label))
        {
            ConsoleUi.ForHuman().Line("usage: echo <value> | keepassxc-mcp stage --label <group/entry> [--notes text]   (value is read from stdin, one line) — or --file <path> to read the one-line value from a file", Tone.Error);
            return 2;
        }

        // The value channel decides the provenance tag: stdin → 'piped', file path → 'imported-from-file'.
        var channel = ReadStageValue(cfg, file);
        if (channel.Exit != 0) return channel.Exit;

        return await Preflight.GuardedAsync(cfg, async () =>
        {
            var cli = new KeePassXCCli(cfg.KeepassxcCliPath);
            var receipt = await SecretOps.StageValueAsync(cfg, paths, cli, new StagingMaintenance(cli, cfg),
                label, channel.Value!, channel.Origin!, Preflight.Flag(args, "--notes")).ConfigureAwait(false);
            var ui = ConsoleUi.ForScript();
            ui.Line(string.Equals(channel.Origin, Origin.Imported
, StringComparison.Ordinal) ? $"Value read from '{file}' → staging (no agent saw it). Provenance: imported-from-file. The file was left untouched."
                : "Value piped stdin → staging (no agent saw it). Provenance: piped.", Tone.Success);
            if (receipt.ReplacedRecycledCopy) ui.Line(StagingOps.SupersededNote, Tone.Warning);
            ui.Line(SecretOps.ToJson(receipt)); // machine-readable receipt, raw
            ui.Line("Promote to move it into the vault.", Tone.Faint);
            return 0;
        }).ConfigureAwait(false);
    }

    /// <summary>The `stage` verb's value channel: exactly one line, from a file (--file, provenance
    /// 'imported-from-file') or from a pipe (provenance 'piped'). Exit != 0 means the caller must stop;
    /// the value never appears in any message. Its catch is narrower than a write's on purpose — no CLI
    /// call has happened yet, so nothing that could report a vault failure is in reach.</summary>
    private static (Secret? Value, string? Origin, int Exit) ReadStageValue(VaultConfig cfg, string? file)
    {
        if (!string.IsNullOrWhiteSpace(file))
        {
            try { return (SecretOps.ReadValueFile(file), Origin.Imported, 0); }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
            {
                return (null, null, Preflight.Fail(cfg, ex));
            }
        }

        if (!Console.IsInputRedirected)
        {
            ConsoleUi.ForHuman().Line("stdin is not a pipe — this verb takes the value on stdin (or --file <path>) so it never enters a conversation.", Tone.Error);
            return (null, null, 2);
        }
        var line = Console.ReadLine();
        if (string.IsNullOrEmpty(line))
        {
            ConsoleUi.ForHuman().Line("Empty stdin — nothing staged. Pipe exactly one line with the value.", Tone.Error);
            return (null, null, 1);
        }
        return (new Secret(line.Trim()), Origin.Piped, 0);
    }
}
