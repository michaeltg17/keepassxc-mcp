using System.ComponentModel;
using KeePassXCMcp.Infra;
using ModelContextProtocol.Server;

namespace KeePassXCMcp.Tools;

/// <summary>INV-G — the human's permission for ONE entry, which is what makes
/// <see cref="VaultCopyTool"/> possible at all. Asked in the reader window, decided there, and
/// remembered only for that session (SPEC.md INV-G, SECURITY.md invariant 12).</summary>
[McpServerToolType]
public static class VaultCopyAllowTool
{
    [McpServerTool(Name = "vault_copy_allow")]
    [Description(
        "Ask the HUMAN for permission to put ONE named entry's password on their clipboard. Every " +
        "copy needs this first, and there is NO 'any entry' permission — one entry, one ask. The " +
        "human answers in the reader window: Enter = that entry once, y = that entry for the rest of " +
        "the session, any other key = no. This is the only flow that interrupts a human, so ask at " +
        "the START of the task, once per entry you intend to paste, and then execute your plan with " +
        "vault_copy knowing the copies are allowed — vault_copy itself never prompts or waits. " +
        "Asking about an entry that is already decided does NOT bother the human again: it returns " +
        "the existing answer, which is also how you CHECK. Use again:true only to re-ask on purpose " +
        "(the new answer replaces the old one — that is how a grant is revoked or a refusal is " +
        "reconsidered). A denial is not a failure to retry: it means this entry is not permitted in " +
        "this session, so ask the user in chat instead.")]
    public static async Task<string> AllowAsync(
        [Description("Exact entry path you want permission for, e.g. 'Network/router-admin'. The human sees this path before deciding.")] string entryPath,
        [Description("true = deliberately re-ask an entry that already has an answer (the new answer replaces it; this is also how a grant is revoked). Default false: an existing answer is returned without asking the human again.")] bool again = false)
    {
        if (string.IsNullOrWhiteSpace(entryPath) || entryPath.Any(char.IsControl))
            return "Error: entryPath must be a non-empty single line — the human is asked about a specific entry.";

        var path = entryPath.Trim();

        // The reader owns the decision and the prompt, so the wait is its prompt timeout plus room
        // for the round trip — a normal reader round trip must not be cut short here.
        var result = await ReaderClient.SendAsync(VaultContext.Paths, "copy-allow", path,
            ReaderProtocol.ConsentPromptTimeout + TimeSpan.FromSeconds(30), reask: again);

        if (!result.Ok)
        {
            var why = Redact.Apply(result.Error ?? "the ask failed", VaultContext.Config.KnownSecrets);
            return "Error: " + why +
                   "\nNothing was allowed, and no entry was copied.";
        }

        // Both branches below are true as written: an already-decided entry gets the same answer
        // without the human being asked twice (the reader logs the check in its window instead).
        return result.Output switch
        {
            "session" => $"Allowed for this session: the password of '{path}' may go on the user's clipboard as often as you need, " +
                         "no further asking. Each copy still clears itself and is logged in the reader window. Copy it with vault_copy.",
            "once" => $"Allowed once: put '{path}' on the clipboard now with vault_copy. After that one copy the permission is spent " +
                      "— re-ask with again:true if you genuinely need another.",
            "denied" => $"The user refused '{path}' for this session. Nothing will be copied and asking again will not change it — " +
                        "explain in chat what you needed it for. (again:true is for when the situation has genuinely changed.)",
            "none" => "Nobody answered in the reader window within the time limit, so nothing is granted and nothing was copied. " +
                      "Ask the user in chat, or ask again when they are at the window.",
            "used" => $"'{path}' was allowed for one copy and that copy has already happened. Ask with again:true if you need another.",
            // An already-decided entry answered without asking the human again.
            _ => $"Already decided (the user was not asked again): {result.Output} for '{path}'.",
        };
    }

    private static CopyGrant GrantOf(string path) =>
        // No local cache of grants on purpose: the reader process is the only holder, so the
        // honest check is the one the reader answers (above). Nothing here pretends to know.
        CopyGrant.None;
}
