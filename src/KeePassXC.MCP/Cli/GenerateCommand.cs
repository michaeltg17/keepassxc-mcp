using KeePassXC.MCP.Infra;
using KeePassXC.MCP.Tools;

namespace KeePassXC.MCP.Cli;

/// <summary>`keepassxc-mcp generate` — the human/agent CLI front door for F1, the same operation as the
/// `vault_generate` tool: the value is made inside keepassxc-cli and goes straight into staging, so it is
/// never printed, never in argv, and never in this process's memory. The receipt is the same JSON the tool
/// returns; only the surrounding lines differ — a human gets the plain success line and the promote hint.
///
/// A missing or bad flag is a usage line on stderr and exit 2: the text is this verb's own, because the
/// whole option surface is the two flags named in that line and an argument package would replace a
/// sentence a person can read with generated help that says less.</summary>
internal static class GenerateCommand
{
    internal static async Task<int> RunAsync(string[] args)
    {
        if (Preflight.LoadOrNull() is not (var cfg, var paths)) return 2;

        var label = Preflight.Flag(args, "--label");
        if (string.IsNullOrWhiteSpace(label))
        {
            ConsoleUi.ForHuman().Line("usage: keepassxc-mcp generate --label <group/entry> [--length N]", Tone.Error);
            return 2;
        }
        var length = 32;
        if (Preflight.Flag(args, "--length") is { } l && !int.TryParse(l, out length))
        {
            ConsoleUi.ForHuman().Line("--length expects a number.", Tone.Error);
            return 2;
        }

        return await Preflight.GuardedAsync(cfg, async () =>
        {
            var cli = new KeePassXCCli(cfg.KeepassxcCliPath);
            var receipt = await SecretOps.GenerateAsync(cfg, paths, cli, new StagingMaintenance(cli, cfg), label, new GenProfile(length)).ConfigureAwait(false);
            var ui = ConsoleUi.ForScript();
            ui.Line("Generated (inside keepassxc-cli) and staged — value never printed anywhere. Provenance: generated.", Tone.Success);
            if (receipt.ReplacedRecycledCopy) ui.Line(StagingOps.SupersededNote, Tone.Warning);
            ui.Line(SecretOps.ToJson(receipt)); // the machine-readable receipt stays raw JSON, theme or not
            ui.Line("Promote to move it into the vault.", Tone.Faint);
            return 0;
        }).ConfigureAwait(false);
    }
}
