using KeePassXC.MCP.Infra;

namespace KeePassXC.MCP.Cli;

/// <summary>`keepassxc-mcp promote` and `promote-window` — the human half of staging: review the staged
/// request, type the master password, read the live merge dry-run, confirm with a keystroke.
///
/// The exit codes are the flow's own (<see cref="Promoter.Exit"/>), not this file's, and there is no
/// failure tail here on purpose: the approver reports every outcome itself, including the ones that end a
/// run (a refusal, a wrong password as often as the human likes, Ctrl+C as a no-op). The main vault
/// password is read from the terminal by that flow and never reaches this process's caller.</summary>
internal static class PromoteCommand
{
    internal static async Task<int> RunAsync()
    {
        if (Preflight.LoadOrNull() is not (var cfg, var paths)) return 2;

        if (!Preflight.HumanAtATerminal("promote")) return 2;

        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            // Plain on purpose, and on the human channel: this runs while the approver's own thread may be
            // mid-render, so no themed surface is built here — but the words go through the same writer the
            // window is using, so they land in its order, not after it (#84).
            ConsoleUi.PlainHumanLine();
            ConsoleUi.PlainHumanLine("Aborted (Ctrl+C). Staging and vault untouched.");
            Environment.Exit((int)Promoter.Exit.Cancelled);
        };

        return (int)await Promoter.RunAsync(cfg, paths, new KeePassXCCli(cfg.KeepassxcCliPath)).ConfigureAwait(false);
    }

    internal static int RunWindow()
    {
        var result = ApproverLauncher.TryOpenPromoteWindow();
        if (result.Launched)
        {
            var ui = ConsoleUi.ForScript();
            ui.Line($"Approver window opened: {result.Detail}", Tone.Success);
            ui.Line("Type the master password, read the live diff, then confirm y in that window.", Tone.Faint);
            return 0;
        }
        ConsoleUi.ForHuman().Line("Could not open an approver window: " + result.Detail, Tone.Error);
        return 1;
    }
}
