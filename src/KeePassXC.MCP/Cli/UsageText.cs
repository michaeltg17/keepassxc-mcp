using KeePassXC.MCP.Infra;

namespace KeePassXC.MCP.Cli;

/// <summary>The help block: one verbatim string, printed identically for `help` and after an unknown mode.
///
/// On a real terminal the mode names and section labels are painted with the theme; piped output is the
/// same block byte for byte, because painting chooses a colour for a line, never different words. That is
/// also why this stays a literal in the source: an argument package's generated help would say less, and
/// the mode list here is the contract of the executable — every mode it names is a mode the suite runs.</summary>
internal static partial class UsageText
{
    // The painted help splits a command line from its description. The pattern is a constant in this file
    // next to the text it matches, so it is generated at compile time rather than interpreted per call.
    [System.Text.RegularExpressions.GeneratedRegex(@"^(?<lead>\s*keepassxc-mcp(?:\s+\S+)?)(?<desc>\s.*)$")]
    private static partial System.Text.RegularExpressions.Regex CommandLine();
    internal static void Print(ConsoleUi ui)
    {
        // The usage text never changes — on a terminal the mode names and section labels
        // are painted; piped output is the same block byte for byte.
        var block = """
            keepassxc-mcp — MCP server + approver/reader CLI for a KeePassXC vault
                          (writes: staging → human approval → merge; reads: human-opened read session)

            usage:
              keepassxc-mcp                stdio MCP server for the agent. Tools: vault_stage_entry,
                                           vault_list_staged, vault_promote, vault_open_approver,
                                           vault_reader_open/close, vault_search, vault_get,
                                           vault_generate, vault_stage_value, vault_rotate,
                                           vault_copy_allow + vault_copy (put one entry's password on
                                           the user's clipboard for a paste — only an entry the human
                                           allowed, one entry at a time), vault_audit,
                                           vault_audit_dismiss (see SPEC.md for the flows). NEVER
                                           touches the main vault password; the clipboard is
                                           WRITE-ONLY — no tool reads it back.
              keepassxc-mcp promote        HUMAN approver: review the staged request, type the master
                                           password, read the live merge dry-run, confirm. Run this in a
                                           real terminal.
              keepassxc-mcp promote-window opens `promote` in a new visible terminal window (the launcher
                                           passes no data; a human still types the password + y there).
              keepassxc-mcp reader         HUMAN read session: type the master password ONCE; serves
                                           main-vault reads (paths + metadata, never values) until
                                           close/idle. Writes never happen here. Also places one
                                           entry's password on YOUR clipboard for ~10 s (vault_copy);
                                           this program never reads the clipboard back.
              keepassxc-mcp reader-window  opens `reader` in a new visible terminal window.
              keepassxc-mcp generate       generate a NEW secret inside keepassxc-cli and stage it
                                           (--label <path> [--length N]; the value is never printed).
              keepassxc-mcp stage          pipe a service-generated value into staging WITHOUT any agent
                                           seeing it: echo <value> | keepassxc-mcp stage --label <path>
                                           (or --file <path> to read the one-line value from a file).
              keepassxc-mcp audit          list tracked secrets + which were ever visible to a model.
              keepassxc-mcp status         show config (password redacted), staging contents, pending
                                           request, reader session, provenance summary.
              keepassxc-mcp version        print the build version (also: --version).

            config: %APPDATA%\keepassxc-mcp\config.json on Windows, ~/.config/keepassxc-mcp/config.json on
            Linux/macOS, or set KEEPASSXC_MCP_CONFIG. Keep config and the kdbx files out of VCS/sync folders.
            """;

        foreach (var line in block.Replace("\r\n", "\n", StringComparison.Ordinal).Replace("\r", "\n", StringComparison.Ordinal).Split('\n'))
        {
            if (!ui.Rich)
            {
                ui.Line(line);
                continue;
            }
            var cmd = CommandLine().Match(line);
            if (line.StartsWith("keepassxc-mcp", StringComparison.Ordinal) || string.Equals(line.TrimStart(), "usage:", StringComparison.Ordinal))
                ui.Line(line, Tone.AccentStructural);
            else if (cmd.Success)
                ui.Segments((cmd.Groups["lead"].Value, Tone.Accent), (cmd.Groups["desc"].Value, Tone.Text));
            else if (line.TrimStart().StartsWith("config:", StringComparison.Ordinal))
                ui.Segments(("config:", Tone.AccentStructural), (line.TrimStart()["config:".Length..], Tone.Muted));
            else
                ui.Line(line, Tone.Muted); // descriptions, continuation lines, blanks
        }
    }
}
