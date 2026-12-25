using KeePassXC.MCP.Cli;
using KeePassXC.MCP.Infra;

// The verb table: each mode below is implemented in one file under Cli/, and this file does nothing but
// choose which process the executable becomes.
//
// That separation is the product, not the packaging. An MCP stdio server owns its stdin/stdout for
// JSON-RPC and can never prompt a human, so the human-facing modes run as their own processes, in a real
// terminal, where the master password can be typed and a copy can be confirmed with a keystroke. `mcp`
// therefore never sees that password, and no mode carries an entry value through this file: the flags name
// a label, a length or a path, and a value itself always arrives on stdin, from a file, or from inside
// keepassxc-cli.

switch ((args.Length == 0 ? "mcp" : args[0]).ToLowerInvariant())
{
    case "mcp":
        return await McpCommand.RunAsync().ConfigureAwait(false);
    case "promote":
        return await PromoteCommand.RunAsync().ConfigureAwait(false);
    case "promote-window":
        return PromoteCommand.RunWindow();
    case "reader":
        return await ReaderVerb.RunAsync(args).ConfigureAwait(false);
    case "reader-window":
        return ReaderVerb.RunWindow();
    case "generate":
        return await GenerateCommand.RunAsync(args).ConfigureAwait(false);
    case "stage":
        return await StageCommand.RunAsync(args).ConfigureAwait(false);
    case "audit":
        return AuditCommand.Run();
    case "status":
        return StatusCommand.Run();
    case "console-probe":
        return RunConsoleProbe();
    case "version" or "--version" or "-v":
        ConsoleUi.ForScript().Line($"keepassxc-mcp {AppInfo.Version}");
        return 0;
    case "help" or "-h" or "--help":
        UsageText.Print(ConsoleUi.ForHuman());
        return 0;
    default:
        var unknown = ConsoleUi.ForHuman();
        unknown.Line($"Unknown mode: {args[0]}", Tone.Error);
        UsageText.Print(unknown);
        return 2;
}








// A card inside a card, with a row before the inner card, one inside it, and one after it.
// Test hook (issue #46): no shipped surface nests today, so without this the nesting case could only
// be exercised from inside the assembly — and the bug it pins renders in the wrong ORDER rather than
// throwing, which is how it stayed invisible. Deliberately absent from the help block and deliberately
// config-free: like the KEEPASSXC_MCP_RICH / KEEPASSXC_MCP_WIDTH hooks it runs under, it is a probe of
// the renderer, not a command a person is meant to type.
// (Plain `//` on purpose: this is a local function, and a `///` block here is not attached to any
// language element — the compiler says so, CS1587.)
static int RunConsoleProbe()
{
    var ui = ConsoleUi.ForScript();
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
