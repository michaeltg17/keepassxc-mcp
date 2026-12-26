using System.ComponentModel;
using System.Text.Json;
using KeePassXC.MCP.Infra;
using ModelContextProtocol.Server;

namespace KeePassXC.MCP.Tools;

/// <summary>Shared input checks for the two F13 tools. Both are label-only inputs, and both are
/// shown to a human verbatim before anything runs, so a control character in any of them is refused
/// rather than passed through: the reader window logs one line per ask and per run, and a value that
/// spans two of those lines is a record a human cannot read.</summary>
internal static class VaultTools
{
    public static string? Check(string entryPath, string command, string[]? args)
    {
        if (string.IsNullOrWhiteSpace(entryPath) || entryPath.Any(char.IsControl))
            return "Error: entryPath must be a non-empty single line — the human is asked about a specific entry.";
        if (string.IsNullOrWhiteSpace(command) || command.Any(char.IsControl))
            return "Error: command must be a non-empty single line (the executable name) — the human is asked about a specific command.";
        if (args is not null && args.Any(a => a.Any(char.IsControl)))
            return "Error: arguments must not contain control characters — the command is shown to the human exactly as it will run.";
        return null;
    }

    /// <summary>The stated purpose, checked at the edge where the agent composes it (#91). It goes into a
    /// window that logs one line per ask and per run, and a value that spans two of those lines is a record
    /// a human cannot read — the same reason the F13 inputs above are checked, and a stronger one here,
    /// because this one is free prose from a model rather than a command line. <paramref name="says"/> names
    /// what a good answer contains, because that differs by flow: a copy needs a destination on the user's
    /// desktop, a command needs the program that really reads the value.</summary>
    public static string? CheckPurpose(string? purpose, bool required, string says)
    {
        var text = purpose ?? "";
        if (string.IsNullOrWhiteSpace(text))
            return required
                ? $"Error: purpose is required — one line saying {says}. The human cannot decide from an " +
                  "entry path or a command line alone, and nothing was asked."
                : null;
        if (text.Any(char.IsControl))
            return "Error: purpose must be one line, with no control characters — the reader window shows it " +
                   "as one line above the thing being approved and logs it per run.";
        if (text.Trim().Length > ReaderProtocol.PurposeLimit)
            return $"Error: purpose must be at most {ReaderProtocol.PurposeLimit} characters — the human is asked to read it " +
                   "before deciding, and a sentence that long is skimmed, not read. Shorten it to the task.";
        return null;
    }
}

/// <summary>F13 — the outbound flow for a task with no paste target: the entry's password becomes a
/// command's standard input (SPEC.md F13). The value is read and handed over inside the reader
/// process; what comes back is that command's exit code and its output with the value masked
/// (SPEC.md E2 / INV-E), so nothing that reaches the model carries the secret. Permission first, per
/// entry AND per exact command: SPEC.md INV-G, SECURITY.md invariant 14.</summary>
[McpServerToolType]
internal static class VaultPipeTool
{
    [McpServerTool(Name = "vault_pipe")]
    [Description(
        "Run one command with one main-vault entry's PASSWORD on its STANDARD INPUT — for the tasks " +
        "where there is nothing to paste into: hashing a password for a login file, feeding a CLI that " +
        "reads a secret from stdin, sending it to a service over ssh. Needs (1) an open reader session " +
        "and (2) the human's permission for THAT entry with THAT exact command, given first with " +
        "vault_pipe_allow. There is no way to run a command that was not allowed, and this tool never " +
        "prompts or waits: without permission it refuses and nothing runs. The value is written to the " +
        "child's stdin by the reader process — never as an argument, never in its environment — so you " +
        "never see it, and the command's stdout/stderr come back with the value masked. This is NOT a " +
        "way to read a password: nothing here returns one, and if a command transforms it (hashes it, " +
        "encodes it) that transformed form can appear in the output — which is the whole point of a " +
        "human approving the command before it runs. Returns the exit code and the masked output. A " +
        "non-zero exit is reported honestly, not hidden: the command ran, and what it said is usually " +
        "the answer. Keep the command simple and read-only where you can; you are running it as the " +
        "user at the reader window, on this machine. State `purpose` when your reason for this run " +
        "differs from the one you asked permission with: the window logs what it says next to the run, " +
        "so the human can see why each run happened. It never changes the permission.")]
    public static async Task<string> PipeAsync(
        [Description("Exact entry path in the main vault, e.g. 'Network/router-admin'. Its PASSWORD field is what the command receives.")] string entryPath,
        [Description("The program to run — must be identical to the one you were given permission for (no shell wrapper).")] string command,
        [Description("The command's arguments, one array element each — identical to what vault_pipe_allow showed the human. The secret is not among them.")] string[]? args = null,
        [Description("Optional: restate in one line what THIS run is for, so the window's record of the run says why it happened. Same rules as the ask (max 200 characters, one line). It changes no permission — the permission is that entry with that exact command — and if you leave it out, the purpose you gave when asking is what gets logged.")] string? purpose = null,
        [Description("How long the command may run, in seconds (default 30, maximum 300). Only raise it for work you expect to be slow; the reader answers one request at a time.")] int timeoutSeconds = 0)
    {
        var bad = VaultTools.Check(entryPath, command, args) ?? VaultTools.CheckPurpose(purpose, required: false,
            "what this run is for");
        if (bad is not null) return bad;

        var path = entryPath.Trim();
        var cmd = command.Trim();
        var argList = args ?? [];
        var shown = ValuePipe.Display(cmd, argList);
        var limit = ReaderProtocol.PipeTimeoutSeconds(timeoutSeconds);

        // The child's own limit is enforced by the reader; this wait is that limit plus the round
        // trip, so a slow command is reported as slow and not as a reader that has gone away.
        var result = await ReaderClient.SendAsync(VaultContext.Paths, "pipe", path,
            ReaderProtocol.PipeResultWindow(limit), command: cmd, args: argList.ToList(),
            timeoutSeconds: timeoutSeconds, purpose: purpose ?? "").ConfigureAwait(false);

        if (!result.Ok)
        {
            var why = Redact.Apply(result.Error ?? "the run failed", VaultContext.Config.KnownSecrets);
            return "Error: " + why + "\nNothing was run.";
        }

        var wire = JsonSerializer.Deserialize<PipeWire>(result.Output, ReaderProtocol.JsonOpts);
        if (wire is null)
            return "Error: the reader returned no result for that command. Nothing can be said about whether it ran.";

        var head = wire.TimedOut
            ? $"'{shown}' did not finish within {wire.TimeoutSeconds} s and was stopped (with anything it had started)."
            : $"'{shown}' exited with code {wire.ExitCode}.";
        var stdinNote = wire.StdinError is null
            ? ""
            : $"\nstdin: {wire.StdinError}";
        var body = (wire.StdOut.Trim().Length == 0 ? "" : "\nstdout (masked):\n" + wire.StdOut.TrimEnd())
                 + (wire.StdErr.Trim().Length == 0 ? "" : "\nstderr (masked):\n" + wire.StdErr.TrimEnd());

        return head + stdinNote + body +
               "\nThe password itself was on that command's standard input only — you never saw it, and it " +
               "is not in the text above (masked where it appears verbatim; a hashed or encoded form is the " +
               "command's own output, not the secret). The reader window logged the run.";
    }
}
