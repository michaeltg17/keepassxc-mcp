using KeePassXC.MCP.Infra;
using KeePassXC.MCP.Tools;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace KeePassXC.MCP.Cli;

/// <summary>`keepassxc-mcp` with no arguments — the agent-facing stdio MCP server: the only mode that
/// speaks JSON-RPC, and the only long-lived process that must never see the main vault password.
///
/// Two rules live here and nowhere else. Stdout carries only JSON-RPC frames: every log provider is cleared
/// and the console logger is told to send EVERYTHING to stderr, because a log line among the frames breaks
/// the transport. And a config problem is a plain line on stderr with exit 2 (no theme, no stdout), while a
/// host that fails to run is one redacted line with exit 1 — redacted because an exception message can carry
/// a value a child printed. `VaultContext.Init` is the hand-off the tool classes read instead of loading
/// config themselves; the tools are found from this assembly, so a new tool needs no registration.</summary>
internal static class McpCommand
{
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031:Do not catch general exception types", Justification = "the top-level boundary: any host failure becomes one redacted line and exit 1, never a stack trace on the JSON-RPC stream")]
    internal static async Task<int> RunAsync()
    {
        if (Preflight.LoadOrNull(plainHumanChannel: true) is not (var cfg, var paths)) return 2; // the human channel only: stdout belongs to JSON-RPC

        VaultContext.Init(cfg, paths);

        var builder = Host.CreateApplicationBuilder([]);
        _ = builder.Logging.ClearProviders();
        _ = builder.Logging.AddConsole(consoleLogOptions =>
        {
            // ALL logging to stderr: stdout must carry only JSON-RPC frames.
            consoleLogOptions.LogToStandardErrorThreshold = LogLevel.Trace;
        });
        _ = builder.Services
            .AddMcpServer()
            .WithStdioServerTransport()
            .WithToolsFromAssembly();

        try
        {
            await builder.Build().RunAsync().ConfigureAwait(false);
            return 0;
        }
        catch (Exception ex)
        {
            // Plain and on the human channel: this process' stdout belongs to the JSON-RPC transport, and its
            // stderr is whatever started us (an agent host's log), so this line carries words and nothing else
            // — no theme, no card. Redaction stays, because the message can quote a path that names a vault.
            ConsoleUi.PlainHumanLine("MCP server error: " + Redact.Apply(ex.Message, cfg.KnownSecrets));
            return 1;
        }
    }
}
