using KeePassXC.MCP.Infra;

namespace KeePassXC.MCP.Cli;

/// <summary>`keepassxc-mcp reader` and `reader-window` — a human-opened main-vault READ session: it types
/// the master password ONCE and then services main-vault reads over the file protocol (SPEC.md E1), so the
/// MCP server can ask it for paths, metadata and one allowed clipboard copy. No write ever happens here.
///
/// `--server &lt;pid&gt;`, passed by vault_reader_open, enables the orphan guard; a human-launched session has no
/// such parent and idles out instead. That guard follows the agent sessions which use the window, not only the
/// pid it was launched with (#88) — one reader serves every server in this config, so it ends when the last one
/// stops talking to it. The main vault password stays inside the reader process and its CLI
/// child — it never reaches the MCP server — and a session ends by `vault_reader_close`, by Ctrl+C in this
/// window, or by the idle timeout. Like `promote`, this verb answers only at a real terminal (a piped stdin
/// is refused up front), and a run's exit code is the one the reader flow reports — there is no failure tail
/// here to add, only the `--server` flag guard, whose exit 2 belongs to the flag.
///
/// Named `ReaderVerb`, not `ReaderCommand`: `Infra.ReaderCommand` is the reader protocol's request message,
/// and one program should not have two things with that name.</summary>
internal static class ReaderVerb
{
    internal static async Task<int> RunAsync(string[] args)
    {
        if (Preflight.LoadOrNull() is not (var cfg, var paths)) return 2;

        if (!Preflight.HumanAtATerminal("reader")) return 2;

        var serverPid = 0;
        if (Preflight.Flag(args, "--server") is { } s)
        {
            if (!int.TryParse(s, out serverPid))
            {
                ConsoleUi.ForHuman().Line("--server expects a numeric pid.", Tone.Error);
                return 2;
            }
        }

        // Ctrl+C in this window is answered by the reader run itself (#86), not here: what the window must
        // leave behind - its copy timer, its own session record, and which closing sentence is true - is state
        // that only that run has. This verb only starts the window and reports its exit code.

        // The idle timeout comes from config: the window that advertises "idle timeout N min" is then the
        // window that closes after N minutes. The reader-window paths (vault_reader_open, reader-window)
        // need nothing extra — that window is a new process which reads the same config.
        return await ReaderRunner.RunAsync(cfg, paths, new KeePassXCCli(cfg.KeepassxcCliPath), serverPid, cfg.ReaderIdleTimeoutMinutes).ConfigureAwait(false);
    }

    internal static int RunWindow()
    {
        var result = ApproverLauncher.TryOpenReaderWindow(serverPid: 0); // CLI-launched: no orphan watch, idles out
        if (result.Launched)
        {
            var ui = ConsoleUi.ForScript();
            ui.Line($"Reader window opened: {result.Detail}", Tone.Success);
            ui.Line("Type the master password once in that window; reads are served until it closes.", Tone.Faint);
            return 0;
        }
        ConsoleUi.ForHuman().Line("Could not open a reader window: " + result.Detail, Tone.Error);
        return 1;
    }
}
