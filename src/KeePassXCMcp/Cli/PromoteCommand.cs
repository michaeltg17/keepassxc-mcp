using KeePassXCMcp.Infra;

namespace KeePassXCMcp.Cli;

/// <summary>`keepassxc-mcp promote` and `promote-window` — the human half of staging: review the staged
/// request and the live merge dry-run, confirm with a keystroke, type the master password.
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
            Console.Error.WriteLine();
            Console.Error.WriteLine("Aborted (Ctrl+C). Staging and vault untouched.");
            Environment.Exit((int)Promoter.Exit.Cancelled);
        };

        return (int)await Promoter.RunAsync(cfg, paths, new KeePassXCCli(cfg.KeepassxcCliPath)).ConfigureAwait(false);
    }

    internal static int RunWindow()
    {
        var result = ApproverLauncher.TryOpenPromoteWindow();
        if (result.Launched)
        {
            var ui = ConsoleUi.ForStdout();
            ui.Line($"Approver window opened: {result.Detail}", Tone.Success);
            ui.Line("Review the manifest, confirm y, and type the master password in that window.", Tone.Faint);
            return 0;
        }
        ConsoleUi.ForStderr().Line("Could not open an approver window: " + result.Detail, Tone.Error);
        return 1;
    }
}
