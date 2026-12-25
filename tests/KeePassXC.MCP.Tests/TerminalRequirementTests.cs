using KeePassXC.MCP.Infra;

namespace KeePassXC.MCP.Tests;

/// <summary>The modes that ask a human something need a real terminal — they have one way to answer
/// (ApproverConsole reads keystrokes), so a piped stdin is refused up front instead of quietly
/// switching to a line reader. That refusal is the user-visible half of "the master password and a
/// copy permission are typed by a person", so it is asserted here: an unmistakable message, a usage
/// exit code, and nothing attempted.
///
/// Both halves of that requirement are asserted, because they are the same failure seen from two ends:
/// a piped stdin puts answers in a window that has none, and a redirected transcript
/// (<c>keepassxc-mcp promote 2&gt;log.txt</c>) puts that window's questions in a file, leaving a blank
/// terminal and a process blocked on a key no one can see the question behind (#82). A refusal is the
/// answer for both, and the boundary is asserted too: a stream that is NOT one the human reads from does
/// not remove the window.
///
/// That boundary is also where the channel rule gets its guard (#83): with the human at a real terminal and
/// one output diverted, what appears in the file is the answer to "does this stream carry the interface?" —
/// so the last two tests hold that a result does arrive on stdout, and no prompt ever does.</summary>
public class TerminalRequirementTests
{
    [Fact]
    public async Task PromptingModes_RefuseAPipedStdin_InsteadOfAnsweringThemselves()
    {
        foreach (var verb in new[] { "reader", "promote" })
        {
            var dir = Path.Combine(Path.GetTempPath(), "kpxc-mcp-pipe-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            var configFile = Path.Combine(dir, "config.json");
            File.WriteAllText(configFile, """
                { "mainVaultPath": "unused.kdbx", "stagingVaultPath": "unused-staging.kdbx",
                  "stagingPassword": "unused", "keepassxcCliPath": "keepassxc-cli" }
                """);
            try
            {
                //When the mode is started with its stdin fed from a pipe — a script trying to
                // answer the prompts on a human's behalf
                var psi = new System.Diagnostics.ProcessStartInfo
                {
                    FileName = VaultHarness.ServerExePath,
                    RedirectStandardInput = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                };
                psi.ArgumentList.Add(verb);
                psi.Environment["KEEPASSXC_MCP_CONFIG"] = configFile;

                using var proc = System.Diagnostics.Process.Start(psi)!;
                await proc.StandardInput.WriteAsync("y\nsome-password\n"); // the answers a script would feed
                proc.StandardInput.Close();
                var stdout = await proc.StandardOutput.ReadToEndAsync(TestContext.Current.CancellationToken);
                var stderr = await proc.StandardError.ReadToEndAsync(TestContext.Current.CancellationToken);
                await proc.WaitForExitAsync(TestContext.Current.CancellationToken);

                //Then: it says what is required, in the verb the human typed, and stops: a usage exit, no
                // session, no merge attempted, and no pretend-answer taken from the pipe.
                proc.ExitCode.Should().Be(2, $"`{verb}` with a piped stdin must fail as a usage error");
                stderr.Should().Contain($"keepassxc-mcp {verb}")
                    .And.Contain("real terminal")
                    .And.Contain($"{verb}-window");
                (stdout + stderr).Should().NotContain("some-password",
                    "a password fed down a pipe is not typed by anyone, and must not be used as if it were");
            }
            finally { Directory.Delete(dir, recursive: true); }
        }
    }

    /// <summary>The other half of the same requirement, and the one a person hits by accident: a window
    /// whose OUTPUT is redirected. Everything here that needs an answer is drawn on stderr, so
    /// <c>2&gt;log.txt</c> leaves a blank terminal and a process waiting for a key — the card's words,
    /// "an empty screen and a hung command". The input is a real terminal in this test on purpose: with a
    /// pty for stdin the human is genuinely at a window, so the only thing missing is the transcript, and
    /// the failure being measured (a hang) cannot be confused with the piped-stdin refusal above.</summary>
    [RequiresPtyFact]
    public async Task PromptingModes_RefuseARedirectedTranscript_InsteadOfHangingOnAnInvisibleQuestion()
    {
        foreach (var verb in new[] { "reader", "promote" })
        {
            //Given a bare config and no vault: this is a preflight question, and it is asked before any
            // vault is opened, so reaching it is proof that no vault was needed.
            var (dir, configFile) = BareConfig();
            var paths = new ConfigPaths(dir, configFile);

            //When the mode is started as a shell starts it for someone who typed `2>log.txt` — that real
            // terminal in front of it (a pty: the human is genuinely there and could answer), its narration
            // in a file. The terminal is not incidental: it is what makes this a different failure from the
            // piped-stdin case above, which is why the refusal text is asserted to differ as well.
            var (window, transcriptFile) = await PtyTerminal.StartRedirectingAsync(
                configFile, verb, PtyTerminal.Redirect.Stderr);
            try
            {
                //Then: it ends by itself instead of hanging. This is the assertion with teeth: the defect
                // is that the process reaches Console.ReadKey with nothing on screen and stays there until
                // the terminal is closed, so a window that never exits fails here rather than passing quietly.
                window.WaitForExit(30_000).Should().BeTrue(
                    $"`{verb}` with a redirected transcript must refuse rather than wait for a key at a " +
                    "question nobody can see" + Environment.NewLine + window.Text);
                window.ExitCode.Should().Be(2, $"`{verb}` with a redirected transcript is a usage error");

                //Then: the reason is written where the human sent the window's words — the file — and says
                // both what is missing and the supported way to get a real window. It names the output, not
                // the input: this invocation's stdin is a real terminal.
                var written = await PtyTerminal.ReadRedirectedFileAsync(transcriptFile);
                written.Should().Contain($"keepassxc-mcp {verb}")
                    .And.Contain("real terminal")
                    .And.Contain("redirected")
                    .And.Contain($"{verb}-window");
                written.Should().NotContain("piped in",
                    "the input here is a real terminal — the transcript is what is missing");

                //Then: and nothing was attempted. No password was asked for, in the file or on the screen,
                // and no read session was left for the agent to find.
                written.Should().NotContain(PtyTerminal.PasswordPrompt);
                window.Text.Should().NotContain(PtyTerminal.PasswordPrompt);
                File.Exists(paths.ReaderSessionFile).Should().BeFalse();
            }
            finally
            {
                // The defect this test exists for is a window that never ends, and such a window still
                // holds its working directory and the file it redirected. Ending the whole tree before
                // deleting is what keeps the cleanup from reporting an IOException about a temp folder
                // instead of the assertion that actually failed.
                await PtyTerminal.KillShellTreeAsync(window.Pid);
                window.Dispose();
                await DeleteAsync(dir);
            }
        }
    }

    /// <summary>The boundary of that refusal, because the check is easy to get too eager: what matters is
    /// whether the stream a human reads and answers on is a window. <c>1&gt;diff.txt</c> sends the other
    /// stream to a file and leaves the questions on the screen, so the mode must still ask its question —
    /// refusing that invocation would turn a working command into a false "no terminal".</summary>
    [RequiresPtyFact]
    public async Task Reader_StillAsksWhenOnlyTheOtherStreamIsRedirected()
    {
        //Given the same bare config — what is being asked here is a preflight question, so nothing else is
        // in place.
        var (dir, configFile) = BareConfig();

        //When only stdout goes to a file, while stderr — the stream the banner, the Enter gate and the
        // password prompt are drawn on — stays the terminal, as it does for `keepassxc-mcp reader 1>diff.txt`.
        var (window, stdoutFile) = await PtyTerminal.StartRedirectingAsync(
            configFile, "reader", PtyTerminal.Redirect.Stdout);
        try
        {
            //Then: the window asks as it always has.
            await window.WaitUntilShownAsync(PtyTerminal.EnterGate, "the reader's Enter gate", 60);

            //Then: and it did not refuse. The refusal's own words are absent (both refusals begin by
            // naming the missing terminal), and the process is still waiting for its human rather than
            // having exited with a usage code.
            window.Text.Should().NotContain("needs a real terminal");
            window.HasExited.Should().BeFalse("a redirected stdout leaves the window intact, so nothing is missing");

            //Then: and the redirect really was in effect, so this is not a test that quietly asked for
            // nothing at all.
            File.Exists(stdoutFile).Should().BeTrue("the redirect the shell was asked to make did happen");
        }
        finally
        {
            // The window is deliberately still asking at this point, so the same tree-then-delete order as
            // the other test is what ends it without leaving it holding the scratch directory.
            await PtyTerminal.KillShellTreeAsync(window.Pid);
            window.Dispose();
            await DeleteAsync(dir);
        }
    }

    /// <summary>The control the guard below depends on, and a fact in its own right: a verb's result does
    /// appear on stdout, where a script can capture it. Without this, an empty stdout file in the next test
    /// would only prove the redirect was broken. <c>--version</c> is the smallest result there is — no vault,
    /// no config, no prompt.</summary>
    [RequiresPtyFact]
    public async Task AResult_DoesAppearOnStdout_WhereAScriptCanReadIt()
    {
        //Given the same terminal-and-file setup the guard below measures: same helper, same streams.
        var (dir, configFile) = BareConfig();

        //When `--version` runs there with only its stdout diverted to a file.
        var (window, stdoutFile) = await PtyTerminal.StartRedirectingAsync(
            configFile, "--version", PtyTerminal.Redirect.Stdout);
        try
        {
            //Then: it ends by itself — a result asks nothing of a person.
            window.WaitForExit(30_000).Should().BeTrue("--version has nothing to ask, so it finishes");

            //Then: and the result is in the file, which is what a script reads. Without this fact, the empty
            // stdout file in the next test would only prove the redirect was broken.
            var diverted = await PtyTerminal.ReadRedirectedFileAsync(stdoutFile);
            diverted.Should().Contain("keepassxc-mcp", "stdout is where a script captures a result; the guard " +
                           "below depends on that channel being real");
        }
        finally
        {
            await PtyTerminal.KillShellTreeAsync(window.Pid);
            window.Dispose();
            await DeleteAsync(dir);
        }
    }

    /// <summary>The channel rule as one guard (#83). What replaced the claim "stdout stays reserved for the
    /// dry-run diff" — written for F10's saved copy, which #74 removed — is the narrower rule that is
    /// actually load-bearing: nothing on stdout may need an answer from a person, so answering stays the job
    /// of the window the human is looking at.
    ///
    /// Only one run can observe this: a real terminal with stdout diverted (#82's boundary). With a pipe on
    /// stdin these modes refuse before any prompt is written, and with stderr diverted they refuse now too. So
    /// the human is genuinely at a window, its transcript is on that window, and its stdout is a file — if any
    /// part of the interface went there, it would appear in that file.</summary>
    [RequiresPtyFact]
    public async Task Interface_NeverCrossesIntoStdout_AnsweringStaysTheWindowsJob()
    {
        //Given the same bare config: the Enter gate comes before any vault is opened, so nothing the flow
        // writes here is anything but the interface.
        var (dir, configFile) = BareConfig();

        //When only stdout goes to a file, with the human at a real terminal.
        var (window, stdoutFile) = await PtyTerminal.StartRedirectingAsync(
            configFile, "reader", PtyTerminal.Redirect.Stdout);
        try
        {
            //Then: the interface arrived on the window, where a person can answer it.
            await window.WaitUntilShownAsync(PtyTerminal.EnterGate, "the reader's Enter gate", 60);

            //Then: none of it crossed into stdout — no prompt, no question, no narration. A machine channel
            // may carry a result; what is on it must never need an answer, because a script cannot give one.
            // Read while the shell still holds the file open: the window is deliberately still running here.
            var diverted = await PtyTerminal.ReadRedirectedFileWhileRunningAsync(stdoutFile);
            diverted.Should().NotContain(PtyTerminal.EnterGate,
                    "stdout is the machine channel: the prompts belong to the window, which is where the " +
                    "only possible answer is")
                .And.NotContain("Review and confirm")
                .And.NotContain(PtyTerminal.PasswordPrompt)
                .And.NotContain("(y/n)");

            //Then: and answering is still the window's job — the flow waits for its human instead of having
            // exited because a stream went somewhere a script could read.
            window.HasExited.Should().BeFalse("diverting stdout takes nothing away from the window");
        }
        finally
        {
            await PtyTerminal.KillShellTreeAsync(window.Pid);
            window.Dispose();
            await DeleteAsync(dir);
        }
    }

    /// <summary>Removes the scratch directory, allowing briefly for the last handle to close. A directory
    /// still held afterwards is left alone on purpose: every claim in these tests is read from the window
    /// and the transcript file, and this runs in a <c>finally</c>, where a second exception would replace
    /// the one that matters.</summary>
    private static async Task DeleteAsync(string dir)
    {
        for (var attempt = 0; attempt < 20; attempt++)
        {
            try
            {
                Directory.Delete(dir, recursive: true);
                return;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                await Task.Delay(250).ConfigureAwait(false);
            }
        }
    }

    /// <summary>A config that is enough to reach a prompt and no further: this is a preflight question,
    /// asked before any vault is opened, so the same shape as the piped-stdin case above is the honest one
    /// here — no vault to set up, and proof that none was needed.</summary>
    private static (string Dir, string ConfigFile) BareConfig()
    {
        var dir = Path.Combine(Path.GetTempPath(), "kpxc-mcp-redir-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir, "config.json"), """
            { "mainVaultPath": "unused.kdbx", "stagingVaultPath": "unused-staging.kdbx",
              "stagingPassword": "unused", "keepassxcCliPath": "keepassxc-cli" }
            """);
        return (dir, Path.Combine(dir, "config.json"));
    }
}
