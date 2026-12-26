using System.ComponentModel;
using KeePassXC.MCP.Infra;
using ModelContextProtocol.Server;

namespace KeePassXC.MCP.Tools;

/// <summary>INV-G — the human's permission for ONE entry, which is what makes
/// <see cref="VaultCopyTool"/> possible at all. Asked in the reader window, decided there, and
/// remembered only for that session (SPEC.md INV-G, SECURITY.md invariant 12).</summary>
[McpServerToolType]
internal static class VaultCopyAllowTool
{
    [McpServerTool(Name = "vault_copy_allow")]
    [Description(
        "Ask the HUMAN for permission to put ONE named entry's password on their clipboard. Every " +
        "copy needs this first, and there is NO 'any entry' permission — one entry, one ask. The " +
        "human answers in the reader window with one key: y = that entry once, a = that entry for " +
        "the rest of the session, n = no; any other key is not an answer at all, so the question " +
        "stays open and nothing is decided by accident. This is the only flow that interrupts a " +
        "human, so ask at " +
        "the START of the task, once per entry you intend to paste, and then execute your plan with " +
        "vault_copy knowing the copies are allowed — vault_copy itself never prompts or waits. " +
        "Asking about an entry that is already decided does NOT bother the human again: it returns " +
        "the existing answer, which is also how you CHECK. A YES is final: once the human has " +
        "allowed an entry (once, or for the whole session), no further prompt ever appears for it, " +
        "with or without again:true — a session permission ends when the reader window ends, not by " +
        "re-asking. Use again:true only where a decision can genuinely change: to reconsider a " +
        "refusal, or to ask for another copy after a one-time permission was spent. A denial is not " +
        "a failure to retry: it means this entry is not permitted in " +
        "this session, so ask the user in chat instead. `purpose` is REQUIRED and is part of what the " +
        "human decides with: the window shows it above the copy question as `agent says :`. Say where " +
        "the value is going (which login box, which form, which machine) — a path like 'Network/" +
        "router-admin' tells them the entry's name, not what you are about to do with its password on " +
        "their desktop. It is your claim, attributed as such; it never widens the permission.")]
    public static async Task<string> AllowAsync(
        [Description("Exact entry path you want permission for, e.g. 'Network/router-admin'. The human sees this path before deciding.")] string entryPath,
        [Description("Required, one line, at most 200 characters: what the copy is for and where the value is going — which login box, form or machine. The human reads this before deciding; it is shown attributed as your statement, and it is logged with each copy. It does not widen or narrow the permission (that is this entry), and rewording it never re-opens a standing yes.")] string purpose,
        [Description("true = deliberately revisit a decision that CAN change: a refusal, or a one-time permission whose copy has been used. A yes that still stands is never re-asked — the existing answer is returned and the human is not interrupted. Default false: an existing answer is returned without asking again.")] bool again = false)
    {
        var bad = VaultTools.CheckPurpose(purpose, required: true,
            "what the copy is for and where the value is going — which login box, form or machine");
        if (bad is not null) return bad;
        if (string.IsNullOrWhiteSpace(entryPath) || entryPath.Any(char.IsControl))
            return "Error: entryPath must be a non-empty single line — the human is asked about a specific entry.";

        var path = entryPath.Trim();

        // The reader owns the decision and the prompt, so the wait is its prompt timeout plus room
        // for the round trip — a normal reader round trip must not be cut short here.
        // No local cache of copy grants on purpose: the reader process is the only holder, so the
        // honest check is the ask below, which the reader answers. Nothing here pretends to know.
        var result = await ReaderClient.SendAsync(VaultContext.Paths, "copy-allow", path,
            ReaderProtocol.ConsentPromptTimeout + TimeSpan.FromSeconds(30), reask: again,
            purpose: purpose.Trim()).ConfigureAwait(false);

        if (!result.Ok)
        {
            var why = Redact.Apply(result.Error ?? "the ask failed", VaultContext.Config.KnownSecrets);
            return "Error: " + why +
                   "\nNothing was allowed, and no entry was copied.";
        }

        // The reader answers an already-decided entry without prompting the human again (it logs the
        // check in its window instead). A standing yes is named as such here on purpose: re-asking
        // can never change it, and an agent that does not know that keeps trying.
        // Only the reader knows whether it interrupted the human, and the answer is on the result now:
        // the grant name alone cannot say, because "session" is what a standing answer returns AND
        // what a reconsidered no becomes. Saying "you were not asked again" about an answer the human
        // just typed would be the one sentence an agent acts on — it must not be a guess.
        var stands = again && !result.Prompted && ReaderProtocol.StandsWithoutAsking(result.Output)
            ? "You were not asked again, and the human was not interrupted — that permission already " +
              "stands, and re-asking cannot change it (it ends when the reader session ends).\n"
            : "";

        // An unanswered prompt decides nothing: the reader leaves the earlier answer standing and
        // returns it. The grant name alone would then read as a fresh decision, so the agent is told
        // the human was asked and was not there — otherwise it reports a reconsideration that never
        // happened. ("none" needs no note: that arm already says nobody answered.)
        var silent = result.Prompted && !result.Answered && ReaderProtocol.SettledWithoutAnAnswer(result.Output)
            ? "Nobody answered that prompt, so it decided nothing — the answer below is the one the human " +
              "gave earlier in this session, unchanged. Ask again when they are at the window.\n"
            : "";

        return stands + silent + GrantSentence(result.Output, path, result.Prompted);
    }

    /// <summary>What each answer of the reader means for the agent, in the agent's words. The names are the
    /// reader's protocol names (ReaderProtocol.GrantName), so the arm that recognises none of them is the
    /// version-skew case: it reports only what the reader actually said it did.</summary>
    private static string GrantSentence(string output, string path, bool prompted) => output switch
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
        // A grant name this build does not recognise (an older reader answering a newer server):
        // report only what the reader actually said it did.
        _ => $"Already decided for '{path}': {output} " +
             $"({(prompted ? "the human was asked again" : "the human was not asked again")}).",
    };
}
