using KeePassXC.MCP.Infra;

namespace KeePassXC.MCP.Cli;

/// <summary>The part every CLI verb does before its own work: read the flags it declares, decide whether
/// a human is sitting at a terminal, load the config, and turn "the operation failed" into the CLI's one
/// error line. Program.cs held the config preamble seven times and the failure tail three times, each copy
/// a slightly different answer to the same question; one place now says what the exit codes mean.</summary>
internal static class Preflight
{
    /// <summary>`--flag value` — the whole option parser: five flags (`--server`, `--label`, `--length`,
    /// `--file`, `--notes`) read at six call sites. The e2e suite asserts the usage and error text these
    /// callers produce, so the parser stays here rather than becoming a package's declarative wiring.</summary>
    internal static string? Flag(string[] args, string name)
    {
        for (var i = 0; i < args.Length - 1; i++)
            if (string.Equals(args[i], name, StringComparison.Ordinal)) return args[i + 1];
        return null;
    }

    /// <summary>The two human-facing modes have exactly one way to answer: a keystroke in a real
    /// terminal (ApproverConsole). A piped stdin is refused here, up front, instead of silently
    /// switching to a line reader — a script must not be able to type the master password or grant a
    /// copy on a human's behalf. The window-launching verbs (promote-window / reader-window) and
    /// vault_reader_open start this in a real console window, which is the supported way.
    ///
    /// The other half of the same requirement is the window's OUTPUT (#82). Everything a person reads
    /// — banner, key hints, the question, the <c>*</c> mask — is drawn on stderr
    /// (<see cref="ConsoleUi.ForHuman"/>), so <c>keepassxc-mcp reader 2&gt;log.txt</c> leaves a blank
    /// terminal and a process blocked in <c>Console.ReadKey</c>: there is no interface to answer, exactly
    /// as with a piped stdin, so it gets the same treatment — the reason, then exit 2, before anything is
    /// asked. The reason goes on stderr because that is where the human sent the window's narration: the
    /// file holds the explanation, the exit code is what the terminal shows.
    ///
    /// Only the prompt stream decides this. <c>1&gt;diff.txt</c> leaves the window on the screen and a
    /// human able to answer, so it is not refused (and what stdout may hold is #83's question, not this
    /// one). Order matters for the message, not for the exit code: a fully redirected invocation names the
    /// missing input first, which is the older and more specific complaint.</summary>
    internal static bool HumanAtATerminal(string verb)
    {
        if (Console.IsInputRedirected)
        {
            var piped = ConsoleUi.ForHuman();
            piped.Line($"`keepassxc-mcp {verb}` needs a real terminal: the manifest and the master password are " +
                       "answered by keystrokes in that window, never piped in.", Tone.Error);
            piped.Line($"Run it from a terminal window, or open one with `keepassxc-mcp {verb}-window`.", Tone.Faint);
            return false;
        }

        if (Console.IsErrorRedirected)
        {
            var invisible = ConsoleUi.ForHuman();
            invisible.Line($"`keepassxc-mcp {verb}` needs a real terminal: its questions, its key hints and the " +
                           "password mask are drawn in that window, and this process's error stream is redirected " +
                           "away from any terminal, so there is no window showing them.", Tone.Error);
            invisible.Line("Nothing would be visible to answer, so nothing was asked. Leave its output on the " +
                           $"terminal, or open a real window with `keepassxc-mcp {verb}-window`.", Tone.Faint);
            return false;
        }

        return true;
    }

    /// <summary>Loads the config, or says the config's own words and returns null — the caller's `return 2`.
    ///
    /// `plainHumanChannel` is the MCP server's case, and it is the only difference between the two
    /// config-error paths: stdout belongs to JSON-RPC, so the server says it as one plain line on the human
    /// channel (its host captures that stream as a log — escape codes there would be noise), while the human
    /// verbs print the themed <see cref="ConsoleUi.ConfigError"/> line. Same message, same exit code, one place.
    ///
    /// Not every verb wraps its own work in <see cref="GuardedAsync"/>: `promote` and `reader` return the
    /// exit codes their flows produce, and `audit`/`status` report what they can see rather than throwing.
    /// That difference is kept on purpose — adding a tail they never had would turn an unhandled crash into
    /// a clean exit 1, which is a change this card does not make.</summary>
    internal static (VaultConfig Cfg, ConfigPaths Paths)? LoadOrNull(bool plainHumanChannel = false)
    {
        try
        {
            return ConfigLoader.Load();
        }
        catch (ConfigException ex)
        {
            if (plainHumanChannel) ConsoleUi.PlainHumanLine(ex.Message);
            else ConsoleUi.ConfigError(ex.Message);
            return null;
        }
    }

    /// <summary>The one failure shape the verbs that write share: an operation that failed is one redacted
    /// line on stderr and exit 1. The list is explicit rather than `catch (Exception)` on purpose: anything
    /// else is a bug, and it must still crash the way it does today.</summary>
    internal static async Task<int> GuardedAsync(VaultConfig cfg, Func<Task<int>> verb)
    {
        try
        {
            return await verb().ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is ArgumentException or KeePassXCCliException or InvalidOperationException)
        {
            return Fail(cfg, ex);
        }
    }

    /// <summary>Reports one failed operation and returns its exit code. A verb whose own step can only fail
    /// a narrower way (the `--file` value channel: no CLI call has happened yet) keeps its narrower catch
    /// and ends here, so the reporting is one place without widening what gets swallowed.</summary>
    internal static int Fail(VaultConfig cfg, Exception ex)
    {
        ConsoleUi.ForHuman().Line("Error: " + Redact.Apply(ex.Message, cfg.KnownSecrets), Tone.Error);
        return 1;
    }
}
