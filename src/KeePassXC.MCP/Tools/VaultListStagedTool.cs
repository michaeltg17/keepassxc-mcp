using System.ComponentModel;
using KeePassXC.MCP.Infra;
using ModelContextProtocol.Server;

namespace KeePassXC.MCP.Tools;

[McpServerToolType]
internal static class VaultListStagedTool
{
    [McpServerTool(Name = "vault_list_staged")]
    [Description(
        "List everything currently staged in the sandbox database: entries with notes and " +
        "per-attachment name/size/sha256 (hashes computed from the staging database itself). " +
        "Read-only; touches only the staging database, never the main vault.")]
    public static async Task<string> RunAsync()
    {
        try
        {
            var snapshot = await StagingOps.SnapshotStagingAsync(VaultContext.Config, VaultContext.Cli, VaultContext.Staging).ConfigureAwait(false);
            var attachmentCount = snapshot.Entries.Sum(e => e.Attachments.Count);
            return $"Staged entries: {snapshot.Entries.Count} ({attachmentCount} attachments). " +
                   "Call vault_promote to record a promotion request for the human approver.\n" +
                   StagingOps.ToJson(snapshot);
        }
        catch (Exception ex) when (ex is ArgumentException or KeePassXCCliException or InvalidOperationException)
        {
            return "Error: " + Redact.Apply(ex.Message, VaultContext.Config.KnownSecrets);
        }
    }
}
