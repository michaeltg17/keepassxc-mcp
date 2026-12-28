using System.ComponentModel;
using KeePassXC.MCP.Infra;
using ModelContextProtocol.Server;

namespace KeePassXC.MCP.Tools;

[McpServerToolType]
internal static class VaultStagedRemoveTool
{
    [McpServerTool(Name = "vault_staged_remove")]
    [Description(
        "Discard a STAGED entry from the sandbox before it is promoted — the delete half of " +
        "staging. Operates ONLY on the staging database; the main vault is never touched. " +
        "HARD DELETE: keepassxc-cli `rm` parks the copy in the staging database's Recycle Bin, " +
        "and this tool clears that bin as part of the discard, so nothing is left in the staging " +
        "file — recovery is not a restore: stage or generate the entry again. Safe by design — " +
        "staging is not a confidentiality boundary. The entry disappears from " +
        "vault_list_staged and the promotion manifest; provenance drops it too. confirm must " +
        "equal entryPath exactly — the deliberate friction step.")]
    public static async Task<string> RunAsync(
        [Description("Staged entry path, exactly as listed by vault_list_staged, e.g. 'Inbox/Mcp/McpEntry'.")] string entryPath,
        [Description("Must be the exact same string as entryPath — repetition is the confirmation.")] string confirm)
    {
        try
        {
            var receipt = await StagingOps.RemoveStagedAsync(
                VaultContext.Config, VaultContext.Paths, VaultContext.Cli, VaultContext.Staging,
                entryPath, confirm).ConfigureAwait(false);
            return "Removed from staging — DELETED. The staging Recycle Bin was cleared with it, so no copy " +
                   "is left in the staging file: recovery is not a restore, stage or generate the entry again. " +
                   "Main vault untouched.\n" +
                   StagingOps.ToJson(receipt);
        }
        catch (Exception ex) when (ex is ArgumentException or KeePassXCCliException or InvalidOperationException)
        {
            return "Error: " + Redact.Apply(ex.Message, VaultContext.Config.KnownSecrets);
        }
    }
}
