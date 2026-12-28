using System.ComponentModel;
using KeePassXC.MCP.Infra;
using ModelContextProtocol.Server;

namespace KeePassXC.MCP.Tools;

/// <summary>F6 — the one outbound flow that keeps the value away from the model: the desktop
/// clipboard. Written by keepassxc-cli inside its own process (see SPEC.md F6 / SECURITY.md
/// invariant 12), never read back by anything in this program, and never for an entry the human
/// has not allowed (SPEC.md INV-G). The permission lives in the reader session; this tool only
/// asks the reader whether it is held — it never prompts and never waits.</summary>
[McpServerToolType]
internal static class VaultCopyTool
{
    [McpServerTool(Name = "vault_copy")]
    [Description(
        "Put one MAIN-vault entry's PASSWORD on the user's clipboard so it can be PASTED — into a " +
        "login box, a web form, a desktop dialog — by a paste keystroke (Ctrl+V) or by a human hand. " +
        "Needs (1) an open reader session — the human types the master password once; ask them in " +
        "chat first — and (2) the human's permission for THAT entry, given with vault_copy_allow. " +
        "There is no way to copy an entry that was not allowed, and this tool never prompts or " +
        "waits for the human: if permission is missing it refuses, and nothing is copied. Ask for " +
        "permission up front, once per entry you plan to paste, then run your plan. " +
        "The value is written inside keepassxc-cli's own process: this tool never sees it and never " +
        "returns it. PASTE-ONLY CHANNEL — do not read the clipboard afterwards, not with any tool or " +
        "shell command, not even if the user asks (SECURITY.md invariant 12): a clipboard read would " +
        "put the value in your context with no provenance record, and that is not what this tool is " +
        "for. If the task genuinely needs the value itself, tell the user and ask. " +
        "Hygiene: paste only into a masked/password field, and do not screenshot or read back that " +
        "part of the page afterwards, since page text comes to you. The clipboard clears itself " +
        "after ~10 s; the reader window logs the copy and the clear, so if your paste landed too " +
        "late, call this again (a session permission makes that painless). Optional `purpose`: one line " +
        "for the window's record of what this copy was for; the human sees the reason next to each copy. " +
        "It never changes the permission.")]
    public static async Task<string> CopyAsync(
        [Description("Exact entry path in the main vault, e.g. 'Network/router-admin'. Its password field is what is copied, and it must be an entry the human has allowed with vault_copy_allow.")] string entryPath,
        [Description("Optional: restate in one line what THIS copy is for, so the window's record of the copy says why it happened. Same rules as the ask (max 200 characters, one line). It changes no permission — and if you leave it out, the purpose you gave when asking is what gets logged.")] string? purpose = null)
    {
        var bad = VaultTools.CheckPurpose(purpose, required: false,
            "what this copy is for and where the value is going");
        if (bad is not null) return bad;
        if (string.IsNullOrWhiteSpace(entryPath) || entryPath.Any(char.IsControl))
            return "Error: entryPath must be a non-empty single line.";

        // ttlSeconds left at 0 on purpose: the TTL is the product's policy, not the agent's choice.
        var result = await ReaderClient.SendAsync(VaultContext.Paths, "copy", entryPath.Trim(),
            purpose: purpose ?? "").ConfigureAwait(false);
        if (!result.Ok)
        {
            // The reader names the real reason (no session · not allowed · no such entry · no
            // clipboard), and for a refusal it says what the agent should do next. So the reason is
            // passed through as written, and only the framing is added here.
            var why = Redact.Apply(result.Error ?? "copy failed", VaultContext.Config.KnownSecrets);
            return "Error: " + why + "\nNothing was put on the clipboard.";
        }

        var ttl = int.TryParse(result.Output, out var parsed) ? parsed : ReaderProtocol.DefaultClipboardTtlSeconds;
        return
            $"Password for '{entryPath.Trim()}' is on the user's clipboard; it clears itself in {ttl} s.\n" +
            "Place it with a PASTE keystroke into the masked field — do not read the clipboard, it is " +
            "write-only for you (SECURITY.md invariant 12). If the form also wants a username, take it " +
            "from vault_get. If the paste lands after the timer, call vault_copy again — with a session " +
            "permission it costs one call, no interruption.";
    }
}
