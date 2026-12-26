using System.ComponentModel;
using KeePassXC.MCP.Infra;
using ModelContextProtocol.Server;

namespace KeePassXC.MCP.Tools;

[McpServerToolType]
internal static class VaultReaderTools
{
    [McpServerTool(Name = "vault_reader_open")]
    [Description(
        "Open a MAIN-VAULT READ session: launches this executable in reader mode in a NEW " +
        "terminal window where the human types the master password ONCE (input hidden; the " +
        "server can never see it). The reader process services main-vault reads (vault_search, " +
        "vault_get) until it is closed, hits its idle timeout, or no agent session is talking to " +
        "it any more (the orphan guard follows the sessions that USE this window, not just the one " +
        "that opened it, so one session closing does not end a window another is still using) " +
        "— the timeout it will use is named in the result (the user's readerIdleMinutes " +
        "setting, so the human can be told how long the window waits). READS ONLY — it never " +
        "writes the main vault; writes still go through " +
        "staging + vault_promote. (vault_copy is the one outbound flow: it puts a value the human " +
        "allowed, entry by entry, on the user's clipboard for a paste — and the clipboard is never " +
        "read back.) Ask the user in chat before opening a password prompt.")]
    public static string Open()
    {
        if (ReaderProtocol.TryGetLiveSession(VaultContext.Paths, out var existing))
        {
            // One reader per config, so this server uses the window that is already there — it never launches
            // a second one at a human who already typed a password. What it does fix up is the record (#88):
            // if that record names a server that has already gone, the honest name is this one, because a live
            // agent session is standing right here asking to use the window. This is making a report true, not
            // moving the guard — the window decides whether it stays alive from the requests it serves, never
            // from this file. A record naming 0 is left alone: that says a person opened this window, and an
            // agent never takes that over.
            var tookOver = existing.ServerPid > 0 && !ReaderProtocol.IsProcessAlive(existing.ServerPid);
            if (tookOver)
            {
                existing.ServerPid = Environment.ProcessId;
                ReaderProtocol.WriteAtomic(VaultContext.Paths.ReaderSessionFile, existing);
            }
            return $"A reader session is already open (pid {existing.Pid}, since {existing.OpenedAtUtc:O}, idle {existing.IdleMinutes} min). " +
                   "One reader per config: this server can use it as it is — reads are served one at a time, oldest request first, and the window " +
                   "stays open while any agent session is talking to it. Use vault_search / vault_get, or vault_reader_close to end it." +
                   (tookOver ? " The session record named a server that has already gone; it names this one now." : "");
        }

        var result = ApproverLauncher.TryOpenReaderWindow(Environment.ProcessId);
        if (!result.Launched)
            return $"Could not open a reader window ({result.Detail}). The human can always run " +
                   "`keepassxc-mcp reader` in their own terminal instead.";

        return
            $"Reader window opened via {result.Method}: {result.Detail}\n" +
            "The human must press Enter, verify the identity banner, and type the master password " +
            "IN THAT WINDOW — it keeps asking until the password matches, and Ctrl+C in that window " +
            "gives up with nothing changed. This server cannot see the password or the prompt. " +
            "Then vault_search / vault_get work against the MAIN vault until the session closes " +
            $"(idle {VaultContext.Config.ReaderIdleTimeoutMinutes} min — the readerIdleMinutes setting — " +
            "or vault_reader_close). If the window did not appear, have the human " +
            "run `keepassxc-mcp reader` manually.";
    }

    [McpServerTool(Name = "vault_reader_close")]
    [Description(
        "Close the main-vault read session: the reader process ends, and the main-vault " +
        "password lived only in that process's memory. Call this when read work is done instead of waiting for the idle timeout.")]
    public static async Task<string> Close()
    {
        if (!ReaderProtocol.TryGetLiveSession(VaultContext.Paths, out _))
            return "No reader session is open.";
        var result = await ReaderClient.SendAsync(VaultContext.Paths, "close", "", TimeSpan.FromSeconds(10)).ConfigureAwait(false);
        return result.Ok
            ? "Reader session closed; the password is gone from memory."
            : "Close request failed: " + Redact.Apply(result.Error ?? "unknown error", VaultContext.Config.KnownSecrets);
    }

    [McpServerTool(Name = "vault_search")]
    [Description(
        "Search the MAIN vault by term (needs an open reader session). Returns entry PATHS " +
        "only — labels, never values. Use vault_get on a path for metadata. Secret values " +
        "are never returned (SPEC.md F4); nothing you can see here is exposed to the model.")]
    public static async Task<string> SearchAsync(
        [Description("Search term matched against entry fields by keepassxc-cli.")] string term)
    {
        if (string.IsNullOrWhiteSpace(term))
            return "Error: term must not be empty.";
        var result = await ReaderClient.SendAsync(VaultContext.Paths, "search", term.Trim()).ConfigureAwait(false);
        if (!result.Ok)
            return "Error: " + Redact.Apply(result.Error ?? "search failed", VaultContext.Config.KnownSecrets);
        var lines = result.Output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (lines.Length == 0)
            return "No entries match. (Paths only — search never returns values.)";
        return $"{lines.Length} matching entries (paths only):\n" + string.Join("\n", lines.Select(p => "- " + p));
    }

    [McpServerTool(Name = "vault_get")]
    [Description(
        "Read one MAIN-vault entry by exact path (needs an open reader session). Returns " +
        "title, username, URL, UUID, notes, attachment names, and the recorded provenance " +
        "tag — the entry's PASSWORD VALUE IS NEVER INCLUDED and cannot be requested. " +
        "Use it to decide whether an entry exists or to see its non-secret fields.")]
    public static async Task<string> GetAsync(
        [Description("Exact entry path in the main vault, e.g. 'Services/webhook-secret'.")] string entryPath)
    {
        if (string.IsNullOrWhiteSpace(entryPath) || entryPath.Any(char.IsControl))
            return "Error: entryPath must be a non-empty single line.";
        var result = await ReaderClient.SendAsync(VaultContext.Paths, "get", entryPath.Trim()).ConfigureAwait(false);
        if (!result.Ok)
            return "Error: " + Redact.Apply(result.Error ?? "get failed", VaultContext.Config.KnownSecrets);

        var show = ShowParser.Parse(result.Output);
        if (string.IsNullOrEmpty(show.Title))
            return $"No entry found at '{entryPath}' (or it has no title). Search with vault_search to find paths.";

        var store = ProvenanceStore.Load(VaultContext.Paths);
        var prov = store.Records.FirstOrDefault(r => string.Equals(r.Path, entryPath.Trim(), StringComparison.Ordinal) || (string.Equals(r.Uuid, show.Uuid, StringComparison.Ordinal) && show.Uuid.Length > 0));

        var lines = new List<string>
        {
            $"Entry: {entryPath.Trim()}",
            $"Title: {show.Title}",
            $"UserName: {show.UserName}",
            $"URL: {show.Url}",
            $"UUID: {show.Uuid}",
            $"Provenance: {(prov is null ? "not tracked (only values written by this tool's flows are tracked)" : prov.Origin)}",
            $"Notes:\n{show.Notes}",
        };
        if (show.Attachments.Count > 0)
            lines.Add("Attachments: " + string.Join(", ", show.Attachments.Select(a => $"{a.Name} ({a.SizeBytes} B)")));
        lines.Add("The password value is intentionally absent — this tool cannot expose it. To place " +
                  "it on the user's clipboard for a paste, ask permission for THIS entry with " +
                  "vault_copy_allow, then call vault_copy.");
        return string.Join("\n", lines);
    }
}
