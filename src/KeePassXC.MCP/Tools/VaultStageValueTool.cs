using System.ComponentModel;
using KeePassXC.MCP.Infra;
using ModelContextProtocol.Server;

namespace KeePassXC.MCP.Tools;

[McpServerToolType]
internal static class VaultStageValueTool
{
    [McpServerTool(Name = "vault_stage_value")]
    [Description(
        "Stage an EXISTING secret value (F2.2/F3) — e.g. a generated WireGuard key sitting in a " +
        "file, or a service that printed its one-time key into a tool output. Two channels, exactly " +
        "one required: valueFile = a file path on disk; the SERVER reads the file, the value never " +
        "appears in this conversation and is tagged 'imported-from-file' (preferred). value = the " +
        "literal string, for a value you already see — HONESTY REQUIREMENT: it is tagged " +
        "'seen-by-model' and listed by vault_audit as exposed (or prefer piping: `echo … | " +
        "keepassxc-mcp stage --label …` keeps it out of the conversation entirely). The value is " +
        "never echoed back in the receipt; the file is left untouched. If that label was discarded " +
        "earlier, this creates it live again - a copy left in the staging Recycle Bin (a raw " +
        "keepassxc-cli `rm`; vault_staged_remove clears that bin) is superseded, and the receipt and " +
        "this text both say so (ReplacedRecycledCopy: true). " +
        "Staged only; promote to move it into the vault.")]
    public static async Task<string> RunAsync(
        [Description("Entry label path, e.g. 'Services/github-deploy-key'. Groups are created if missing.")] string label,
        [Description("The literal secret value (single line), for a value already in this conversation. Tagged seen-by-model. Use valueFile instead when the value lives in a file.")] string? value = null,
        [Description("Absolute path of a file holding the single-line value. The server reads it; the value never enters this conversation. Tagged imported-from-file.")] string? valueFile = null,
        [Description("Optional notes body for the entry.")] string? notes = null,
        [Description("Optional username field for the entry.")] string? username = null,
        [Description("Optional URL field for the entry.")] string? url = null)
    {
        try
        {
            if ((value is null) == (valueFile is null))
                throw new ArgumentException("exactly one of 'value' (literal, tagged seen-by-model) or 'valueFile' (path the server reads, tagged imported-from-file) is required.", nameof(value));

            var (secret, origin) = valueFile is not null
                ? (SecretOps.ReadValueFile(valueFile), Origin.Imported)
                : (new Secret(value!), Origin.SeenByModel);

            var receipt = await SecretOps.StageValueAsync(
                VaultContext.Config, VaultContext.Paths, VaultContext.Cli, VaultContext.Staging,
                label, secret, origin, notes, username, url).ConfigureAwait(false);
            var note = string.Equals(origin, Origin.Imported
, StringComparison.Ordinal) ? "Staged into sandbox (main vault untouched). TAGGED imported-from-file: the server read the file — the value never appeared in this conversation, so vault_audit does not flag it. The file itself was left untouched; delete it when you are done.\n"
                : "Staged into sandbox (main vault untouched). TAGGED seen-by-model: the value was visible " +
                  "in this conversation, so it is on the vault_audit rotation list — recommend rotating it at the " +
                  "service once promoted.\n";
            if (receipt.ReplacedRecycledCopy) note += StagingOps.SupersededNote + "\n";
            return note + StagingOps.ToJson(receipt);
        }
        catch (Exception ex) when (ex is ArgumentException or KeePassXCCliException or InvalidOperationException)
        {
            return "Error: " + Redact.Apply(ex.Message, VaultContext.Config.KnownSecrets);
        }
    }
}
