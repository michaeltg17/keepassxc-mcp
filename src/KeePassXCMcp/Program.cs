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
        UsageText.Print(ConsoleUi.ForStderr());
        return 0;
    default:
        var unknown = ConsoleUi.ForStderr();
        unknown.Line($"Unknown mode: {args[0]}", Tone.Error);
        UsageText.Print(unknown);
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
