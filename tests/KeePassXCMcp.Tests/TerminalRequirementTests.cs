using KeePassXCMcp.Infra;

namespace KeePassXCMcp.Tests;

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
/// not remove the window.</summary>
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
                var written = await ReadAfterExitAsync(transcriptFile);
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
                await KillTreeAsync(window.Pid);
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
            await KillTreeAsync(window.Pid);
            window.Dispose();
            await DeleteAsync(dir);
        }
    }

    /// <summary>Ends the shell AND the mode it started. The pty's pid is the shell's, and the mode runs as
    /// its child, so closing the window alone can leave a process holding a temp folder — which turns a
    /// cleanup error into the failure a test reports. <c>taskkill /T</c> walks the tree on Windows; on POSIX
    /// the pty child is a process-group leader (forkpty), so a negative pid means "this group". Best effort
    /// either way: a window that already exited has nothing left to end.</summary>
    private static async Task KillTreeAsync(int shellPid)
    {
        var windows = OperatingSystem.IsWindows();
        var psi = new System.Diagnostics.ProcessStartInfo
        {
            FileName = windows ? "taskkill.exe" : "/bin/kill",
            UseShellExecute = false,
            CreateNoWindow = true,
            // taskkill is chatty ("SUCCESS: The process with PID … has been terminated.") and this runs
            // after every one of these tests: its words belong nowhere in the suite's output.
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var a in windows ? new[] { "/T", "/F", "/PID", shellPid.ToString() } : new[] { "-KILL", "-" + shellPid })
            psi.ArgumentList.Add(a);
        try
        {
            using var killer = System.Diagnostics.Process.Start(psi);
            if (killer is not null)
            {
                // The handlers, even empty ones, are what make the redirected streams actually drain.
                killer.OutputDataReceived += (_, _) => { };
                killer.ErrorDataReceived += (_, _) => { };
                killer.BeginOutputReadLine();
                killer.BeginErrorReadLine();
                await killer.WaitForExitAsync(TestContext.Current.CancellationToken).ConfigureAwait(false);
            }
        }
        catch (Exception)
        {
            // Nothing to end, or no kill tool on this image: the window's own Kill() is still what ends it.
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

    /// <summary>The redirected stream's contents, once the child has let go of the file. A Windows sharing
    /// violation here is a race with the child's own handle, not a finding, so it is retried briefly;
    /// text that never arrives is still a finding and says so.</summary>
    private static async Task<string> ReadAfterExitAsync(string path)
    {
        for (var attempt = 0; attempt < 40; attempt++)
        {
            try
            {
                return await File.ReadAllTextAsync(path, TestContext.Current.CancellationToken);
            }
            catch (IOException)
            {
                await Task.Delay(250, TestContext.Current.CancellationToken);
            }
        }
        throw new InvalidOperationException($"the redirected transcript at '{path}' was never readable");
    }
}
