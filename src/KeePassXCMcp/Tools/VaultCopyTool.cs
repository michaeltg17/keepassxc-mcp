using System.ComponentModel;
using KeePassXCMcp.Infra;
using ModelContextProtocol.Server;

namespace KeePassXCMcp.Tools;

/// <summary>F6 — the one outbound flow that keeps the value away from the model: the desktop
/// clipboard. Written by keepassxc-cli inside its own process (see SPEC.md F6 / SECURITY.md
/// invariant 12), never read back by anything in this program.</summary>
[McpServerToolType]
public static class VaultCopyTool
{
    [McpServerTool(Name = "vault_copy")]
    [Description(
        "Put one MAIN-vault entry's PASSWORD on the user's clipboard so it can be PASTED — into a " +
        "login box, a web form, a desktop dialog — by a paste keystroke (Ctrl+V) or by a human hand. " +
        "Needs an open reader session (the human types the master password once; ask them in chat first). " +
        "The value is written inside keepassxc-cli's own process: this tool never sees it and never " +
        "returns it. PASTE-ONLY CHANNEL — do not read the clipboard afterwards, not with any tool or " +
        "shell command, not even if the user asks (SECURITY.md invariant 12): a clipboard read would put " +
        "the value in your context with no provenance record, and that is not what this tool is for. If " +
        "the task genuinely needs the value itself, tell the user and ask — no tool here hands it to you. " +
        "Hygiene: paste only into a masked/password field, and do not screenshot or read back that part " +
        "of the page afterwards, since page text comes to you. The clipboard clears itself after ~10 s; " +
        "the reader window logs the copy and the clear, so if your paste landed too late, call this again.")]
    public static async Task<string> CopyAsync(
        [Description("Exact entry path in the main vault, e.g. 'Network/router-admin'. Its password field is what is copied.")] string entryPath)
    {
        if (string.IsNullOrWhiteSpace(entryPath) || entryPath.Any(char.IsControl))
            return "Error: entryPath must be a non-empty single line.";

        // ttlSeconds left at 0 on purpose: the TTL is the product's policy, not the agent's choice.
        var result = await ReaderClient.SendAsync(VaultContext.Paths, "copy", entryPath.Trim());
        if (!result.Ok)
        {
            var why = Redact.Apply(result.Error ?? "copy failed", VaultContext.Config.KnownSecrets);
            return "Error: " + why +
                   "\nNothing was put on the clipboard. (Usual causes: no entry at that path, or this " +
                   "session has no clipboard available.)";
        }

        var ttl = int.TryParse(result.Output, out var parsed) ? parsed : ReaderProtocol.DefaultClipboardTtlSeconds;
        return
            $"Password for '{entryPath.Trim()}' is on the user's clipboard; it clears itself in {ttl} s.\n" +
            "Place it with a PASTE keystroke into the masked field — do not read the clipboard, it is " +
            "write-only for you (SECURITY.md invariant 12). If the form also wants a username, take it " +
            "from vault_get. If the paste lands after the timer, call vault_copy again.";
    }
}
