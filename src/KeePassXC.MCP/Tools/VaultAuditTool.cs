using System.ComponentModel;
using KeePassXC.MCP.Infra;
using ModelContextProtocol.Server;

namespace KeePassXC.MCP.Tools;

[McpServerToolType]
internal static class VaultAuditTool
{
    [McpServerTool(Name = "vault_audit")]
    [Description(
        "Exposure audit (SPEC.md E3) — END-OF-TASK DUTY: if you used any vault tool in this " +
        "task, call this before finishing and surface the result to the user. Lists every " +
        "tracked secret with its provenance; entries tagged 'seen-by-model' were visible in " +
        "an agent conversation and SHOULD BE ROTATED (vault_rotate) or explicitly dismissed. " +
        "Reads only a local metadata file (paths, UUIDs, origin tags, timestamps - nothing about the " +
        "values themselves).")]
    public static string Audit()
    {
        var store = ProvenanceStore.Load(VaultContext.Paths);
        if (store.Records.Count == 0)
            return "No tracked secrets. (Tracking covers only values written through this tool's flows — " +
                   "the rest of the vault is untouched and untracked.)";

        var exposed = store.Exposed;
        var lines = new List<string>
        {
            $"Tracked secrets: {store.Records.Count} (exposed to a model: {exposed.Count}).",
        };
        foreach (var r in store.Records)
        {
            var mark = string.Equals(r.Origin, Origin.SeenByModel, StringComparison.Ordinal) ? "  <-- ROTATE or dismiss" : "";
            lines.Add($"- {r.Path}: {r.Origin} (changed {r.LastChangedUtc:O}){mark}");
        }
        if (exposed.Count > 0)
        {
            lines.Add("");
            lines.Add("RECOMMENDATION: rotate the seen-by-model entries — at the service side once promoted, or here with " +
                      "vault_rotate before promoting. The user may instead dismiss individual entries or delete the " +
                      "tracking file; security first: rotation is the default, dismissal needs their explicit choice.");
        }
        return string.Join("\n", lines);
    }

    [McpServerTool(Name = "vault_audit_dismiss")]
    [Description(
        "Dismiss exposure records ONLY after the user explicitly chose to (or confirmed the " +
        "secret was rotated at the service). With an entryPath, removes that one record; " +
        "without, discards the whole tracking file — always safe, it holds no secret values, " +
        "the worst case is an empty audit list.")]
    public static string Dismiss(
        [Description("Entry path to dismiss. Omit to discard the entire tracking file.")] string? entryPath = null)
    {
        if (string.IsNullOrWhiteSpace(entryPath))
        {
            var existed = File.Exists(VaultContext.Paths.ProvenanceFile);
            ProvenanceStore.Clear(VaultContext.Paths);
            return existed
                ? "Tracking file discarded (it never contained secret values). Future exposure tracking starts fresh."
                : "No tracking file existed — nothing to discard.";
        }
        // The record's absence and its removal are decided from the file, in one attempt, not from a copy loaded
        // beforehand: several agent sessions write this file (#89), so "is there a record?" asked before the
        // change may be answered by a base that is no longer there. The outputs are reset at the start of every
        // attempt so they can only ever describe the one that landed.
        var removed = false;
        var remaining = 0;
        var path = entryPath.Trim();
        if (!ProvenanceStore.TryApply(VaultContext.Paths, store =>
            {
                removed = false;
                remaining = 0;
                if (!store.Remove(path)) return false;
                removed = true;
                remaining = store.Records.Count;
                return true;
            }))
            return "Error: the record was NOT removed: another session was updating provenance.json at that moment. " +
                   "Run this again.";
        if (!removed) return $"No record for '{path}'. Nothing removed.";
        return $"Dismissed exposure record for '{path}'. Remaining tracked: {remaining}.";
    }
}
