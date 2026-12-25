using KeePassXC.MCP.Infra;

namespace KeePassXC.MCP.Cli;

/// <summary>`keepassxc-mcp audit` — the exposure ledger: which entries this program has handled, where each
/// value came from, and which of them were ever visible to a model (origin `seen-by-model` — the rows worth
/// acting on). It reads the provenance file and never calls keepassxc-cli, so it answers even when the
/// vault is closed, and it never prints a secret value: the file itself never contains one, which is what the closing note tells the reader.
///
/// No failure tail: like `status`, this verb reports what it can see instead of throwing, and giving it the
/// write verbs' tail would turn an unhandled crash into a clean exit 1 it never had.</summary>
internal static class AuditCommand
{
    internal static int Run()
    {
        if (Preflight.LoadOrNull() is not (var cfg, var paths)) return 2;

        var store = ProvenanceStore.Load(paths);
        var ui = ConsoleUi.ForScript();
        using (ui.Section("Exposure audit"))
        {
            ui.Line($"tracked secrets: {store.Records.Count} (exposed to a model: {store.Exposed.Count})",
                store.Exposed.Count > 0 ? Tone.Warning : Tone.Success);
            if (ui.Rich)
            {
                // recent-requests style table; seen-by-model rows are the ones to act on.
                ui.Table(
                    ["entry path", "origin", "changed", "remedy"],
                    store.Records.Select(r => new[] { r.Path, r.Origin.ToString(), r.LastChangedUtc.ToString("O"), string.Equals(r.Origin, Origin.SeenByModel, StringComparison.Ordinal) ? "rotate or dismiss" : "" }).ToList(),
                    store.Records.Select(r => string.Equals(r.Origin, Origin.SeenByModel, StringComparison.Ordinal) ? Tone.Accent : Tone.Muted).ToList());
            }
            else
            {
                foreach (var r in store.Records)
                    ui.Line($"  {r.Path}: {r.Origin} (changed {r.LastChangedUtc:O})" + (string.Equals(r.Origin, Origin.SeenByModel, StringComparison.Ordinal) ? "  <-- rotate or dismiss" : ""));
            }
            if (store.Exposed.Count > 0)
                ui.Line("Rotate the seen-by-model entries (vault_rotate before promote, or at the service), or delete this file to start fresh — it never contains secret values.", Tone.Faint);
        }
        return 0;
    }
}
