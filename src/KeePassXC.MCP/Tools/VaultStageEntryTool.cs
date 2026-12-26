using System.ComponentModel;
using KeePassXC.MCP.Infra;
using ModelContextProtocol.Server;

namespace KeePassXC.MCP.Tools;

[McpServerToolType]
internal static class VaultStageEntryTool
{
    [McpServerTool(Name = "vault_stage_entry")]
    [Description(
        "Stage one entry (title + notes + optional file attachments) into the sandbox STAGING database. " +
        "The real KeePassXC vault is NEVER touched — a human runs `keepassxc-mcp promote` in a terminal " +
        "to merge staged content after reviewing it. Re-staging the same group+title updates notes and " +
        "overwrites attachments of the same attachment file names; if the path was discarded earlier, " +
        "a copy left in the staging Recycle Bin (a raw keepassxc-cli `rm` — vault_staged_remove clears " +
        "that bin) is superseded and the entry is created live again. " +
        "Returns a JSON receipt with sha256/size " +
        "per attachment, computed from the attachment AS STORED in the staging database; " +
        "ReplacedRecycledCopy: true says a discarded copy was superseded.")]
    public static async Task<string> RunAsync(
        [Description("Entry title (required). Must not contain '/'.")] string title,
        [Description("Group path inside the staging database, e.g. 'Inbox' or 'Work/Reports' (created if missing). Omit for root.")] string? group = null,
        [Description("Notes body for the entry.")] string? notes = null,
        [Description("Absolute paths of files on disk to attach. Stored under their file names.")] string[]? files = null)
    {
        try
        {
            var receipt = await StagingOps.StageEntryAsync(
                VaultContext.Config, VaultContext.Cli, VaultContext.Staging, group, title, notes, files).ConfigureAwait(false);
            var note = "Staged into sandbox (main vault untouched).\n";
            if (receipt.ReplacedRecycledCopy) note += StagingOps.SupersededNote + "\n";
            return note + StagingOps.ToJson(receipt);
        }
        catch (Exception ex) when (ex is ArgumentException or KeePassXCCliException or InvalidOperationException)
        {
            return "Error: " + Redact.Apply(ex.Message, VaultContext.Config.KnownSecrets);
        }
    }
}
