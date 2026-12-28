using System.ComponentModel;
using KeePassXC.MCP.Infra;
using ModelContextProtocol.Server;

namespace KeePassXC.MCP.Tools;

/// <summary>F13 — the permission that makes a value-injecting run possible at all, in the same shape
/// as the clipboard gate (SPEC.md INV-G): one entry, this reader session, answered by a keystroke.
/// What is narrower here is the grant itself: it is for that entry WITH that exact command, because
/// running a command with a password is a different exposure from pasting it, and the human can only
/// agree to an exposure they can see in full (SECURITY.md invariant 14).</summary>
[McpServerToolType]
internal static class VaultPipeAllowTool
{
    [McpServerTool(Name = "vault_pipe_allow")]
    [Description(
        "Ask the HUMAN for permission to run ONE named command with ONE main-vault entry's password on " +
        "its STANDARD INPUT (SPEC.md F13). Needed before vault_pipe, and there is no broader " +
        "permission: the human decides for that entry AND that exact command (its name plus every " +
        "argument), so a session answer means 'keep running THIS command with this password' — what a " +
        "credential rotation repeats — and any other command is a new ask. They see the whole command " +
        "line in the reader window before answering, with one key: y = this one run, a = this command " +
        "for the rest of the session, n = no; any other key is not an answer, so nothing is decided by " +
        "accident. This interrupts a human, so ask at the START of the task, once per command you plan " +
        "to run — vault_pipe itself never prompts or waits. Asking about a decision that already exists " +
        "does not bother them again: it returns the existing answer, which is how you CHECK. Use " +
        "again:true only where the decision can genuinely change: to reconsider a refusal, or to ask " +
        "for another run after a one-run permission was spent. A refusal is not a failure to retry — " +
        "explain in chat what you needed. Never put the secret in the arguments: the value travels on " +
        "stdin only, and putting it in an argument would make it visible in the process list, in shell " +
        "history and in error messages. If you do not have the value (you should not), this is the " +
        "flow that gives it to a program without giving it to you. `purpose` is REQUIRED and is part of " +
        "what the human is deciding with: the window shows it above the command line as `agent says :`. " +
        "Say what the task is AND which program actually receives the value — for ssh/docker, the thing " +
        "on the far side of the connection, because no amount of reading an ssh argument list tells a " +
        "human what a remote script does with a password. It is your claim, attributed as such, and it " +
        "is not part of the permission.")]
    public static async Task<string> AllowAsync(
        [Description("Exact entry path in the main vault, e.g. 'Network/router-admin'. Its PASSWORD field is what would be handed to the command.")] string entryPath,
        [Description("The program to run, e.g. 'ssh' or 'docker'. No shell is involved, so this is a real executable name — the human sees it verbatim before agreeing.")] string command,
        [Description("Required, one line, at most 200 characters: what this is for, and which program ACTUALLY reads the value — for ssh/docker, the program on the far side that receives the standard input. The human reads this before deciding; it is shown attributed as your statement, and it is logged with each run. It does not widen or narrow the permission (that is this entry with this exact command), and rewording it never re-opens a standing yes.")] string purpose,
        [Description("The command's arguments, one array element each, exactly as you would type them (they are not re-parsed by a shell). The secret is NOT one of them; vault_pipe writes it on the command's stdin.")] string[]? args = null,
        [Description("true = deliberately revisit a decision that CAN change: a refusal, or a one-run permission whose run has happened. A yes that still stands is never re-asked — the existing answer is returned and the human is not interrupted. Default false.")] bool again = false)
    {
        var bad = VaultTools.Check(entryPath, command, args) ?? VaultTools.CheckPurpose(purpose, required: true,
            "what this is for and which program actually receives the value (for ssh/docker, the thing on the far side)");
        if (bad is not null) return bad;

        var path = entryPath.Trim();
        var commandLine = ValuePipe.Display(command.Trim(), args ?? []);

        // The reader owns the decision and the prompt, so the wait is its prompt timeout plus room
        // for the round trip — same rule as the clipboard ask.
        var result = await ReaderClient.SendAsync(VaultContext.Paths, "pipe-allow", path,
            ReaderProtocol.ConsentPromptTimeout + TimeSpan.FromSeconds(30), reask: again,
            command: command.Trim(), args: args?.ToList(), purpose: purpose.Trim()).ConfigureAwait(false);

        if (!result.Ok)
        {
            var why = Redact.Apply(result.Error ?? "the ask failed", VaultContext.Config.KnownSecrets);
            return "Error: " + why + "\nNothing was allowed, and no command was run.";
        }

        // Same as the clipboard ask: the reader reports whether it prompted, because the grant name
        // cannot tell a standing yes from a no the human has just changed.
        var stands = again && !result.Prompted && ReaderProtocol.StandsWithoutAsking(result.Output)
            ? "You were not asked again, and the human was not interrupted — that permission already " +
              "stands, and re-asking cannot change it (it ends when the reader session ends).\n"
            : "";

        // An unanswered prompt decides nothing — the earlier answer stands, unchanged. Say so, or the
        // agent reads the standing grant name as a fresh decision the human never made.
        var silent = result.Prompted && !result.Answered && ReaderProtocol.SettledWithoutAnAnswer(result.Output)
            ? "Nobody answered that prompt, so it decided nothing — the answer below is the one the human " +
              "gave earlier in this session, unchanged. Ask again when they are at the window.\n"
            : "";

        return stands + silent + (result.Output switch
        {
            "session" => $"Allowed for this session: '{commandLine}' may be run with the password of '{path}' as often as you need, " +
                         "no further asking. Each run is still logged in the reader window and its output comes back masked. Run it with vault_pipe.",
            "once" => $"Allowed once: run '{commandLine}' with the password of '{path}' now, via vault_pipe. After that run the permission is spent " +
                      "— re-ask with again:true if you genuinely need another.",
            "denied" => $"The user refused '{commandLine}' with '{path}' for this session. Nothing will run, and asking again will not change it — " +
                        "explain in chat what you needed it for. (again:true is for when the situation has genuinely changed.)",
            "none" => "Nobody answered in the reader window within the time limit, so nothing is granted and no command ran. " +
                      "Ask the user in chat, or ask again when they are at the window.",
            "used" => $"'{commandLine}' with '{path}' was allowed for one run and that run has happened. Ask with again:true if you need another.",
            // A grant name this build does not recognise: report only what the reader said it did.
            _ => $"Already decided for '{commandLine}' with '{path}': {result.Output} " +
                 $"({(result.Prompted ? "the human was asked again" : "the human was not asked again")}).",
        });
    }
}
