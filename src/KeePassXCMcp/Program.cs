using KeePassXCMcp.Cli;
using KeePassXCMcp.Infra;
using KeePassXCMcp.Tools;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using ModelContextProtocol.Server;

// Single executable, two modes. `mcp` is the agent-facing stdio server; `promote` is the
// human approver. They are separate processes on purpose: an MCP stdio server owns its
// stdin/stdout for JSON-RPC and can never prompt on a terminal — so approval lives here.

switch ((args.Length == 0 ? "mcp" : args[0]).ToLowerInvariant())
{
    case "mcp":
        return await RunMcpAsync();
    case "promote":
        return await PromoteCommand.RunAsync();
    case "promote-window":
        return PromoteCommand.RunWindow();
    case "reader":
        return await ReaderVerb.RunAsync(args);
    case "reader-window":
        return ReaderVerb.RunWindow();
    case "generate":
        return await GenerateCommand.RunAsync(args);
    case "stage":
        return await StageCommand.RunAsync(args);
    case "audit":
        return AuditCommand.Run();
    case "status":
        return StatusCommand.Run();
    case "console-probe":
        return RunConsoleProbe();
    case "version" or "--version" or "-v":
        Console.WriteLine($"keepassxc-mcp {AppInfo.Version}");
        return 0;
    case "help" or "-h" or "--help":
        PrintUsage(ConsoleUi.ForStderr());
        return 0;
    default:
        var unknown = ConsoleUi.ForStderr();
        unknown.Line($"Unknown mode: {args[0]}", Tone.Error);
        PrintUsage(unknown);
        return 2;
}

static async Task<int> RunMcpAsync()
{
    if (Preflight.LoadOrNull(plainStderr: true) is not (var cfg, var paths)) return 2; // stderr only: stdout belongs to JSON-RPC

    VaultContext.Init(cfg, paths);

    var builder = Host.CreateApplicationBuilder([]);
    builder.Logging.ClearProviders();
    builder.Logging.AddConsole(consoleLogOptions =>
    {
        // ALL logging to stderr: stdout must carry only JSON-RPC frames.
        consoleLogOptions.LogToStandardErrorThreshold = LogLevel.Trace;
    });
    builder.Services
        .AddMcpServer()
        .WithStdioServerTransport()
        .WithToolsFromAssembly();

    try
    {
        await builder.Build().RunAsync();
        return 0;
    }
    catch (Exception ex)
    {
        await Console.Error.WriteLineAsync("MCP server error: " + Redact.Apply(ex.Message, cfg.KnownSecrets));
        return 1;
    }
}







/// <summary>A card inside a card, with a row before the inner card, one inside it, and one after it.
/// Test hook (issue #46): no shipped surface nests today, so without this the nesting case could only
/// be exercised from inside the assembly — and the bug it pins renders in the wrong ORDER rather than
/// throwing, which is how it stayed invisible. Deliberately absent from PrintUsage and deliberately
/// config-free: like the KEEPASSXC_MCP_RICH / KEEPASSXC_MCP_WIDTH hooks it runs under, it is a probe of
/// the renderer, not a command a person is meant to type.</summary>
static int RunConsoleProbe()
{
    var ui = ConsoleUi.ForStdout();
    using (var outer = ui.Section("OuterCard"))
    {
        outer.Kv("before", "row-outside", 8);
        using (var inner = ui.Section("InnerCard"))
        {
            inner.Kv("inside", "row-nested", 8);
        }
        outer.Kv("after", "row-reattached", 8);
    }
    return 0;
}

static void PrintUsage(ConsoleUi ui)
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
          keepassxc-mcp promote        HUMAN approver: review the staged request + live merge dry-run,
                                       confirm, type the master password. Run this in a real terminal.
          keepassxc-mcp promote-window opens `promote` in a new visible terminal window (the launcher
                                       passes no data; a human still types y + the password there).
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

    foreach (var line in block.Replace("\r\n", "\n").Replace("\r", "\n").Split('\n'))
    {
        if (!ui.Rich)
        {
            ui.Line(line);
            continue;
        }
        var cmd = System.Text.RegularExpressions.Regex.Match(line, @"^(?<lead>\s*keepassxc-mcp(?:\s+\S+)?)(?<desc>\s.*)$");
        if (line.StartsWith("keepassxc-mcp") || line.TrimStart() == "usage:")
            ui.Line(line, Tone.AccentStructural);
        else if (cmd.Success)
            ui.Segments((cmd.Groups["lead"].Value, Tone.Accent), (cmd.Groups["desc"].Value, Tone.Text));
        else if (line.TrimStart().StartsWith("config:"))
            ui.Segments(("config:", Tone.AccentStructural), (line.TrimStart()["config:".Length..], Tone.Muted));
        else
            ui.Line(line, Tone.Muted); // descriptions, continuation lines, blanks
    }
}
