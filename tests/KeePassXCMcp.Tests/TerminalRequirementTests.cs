namespace KeePassXCMcp.Tests;

/// <summary>The modes that ask a human something need a real terminal — they have one way to answer
/// (ApproverConsole reads keystrokes), so a piped stdin is refused up front instead of quietly
/// switching to a line reader. That refusal is the user-visible half of "the master password and a
/// copy permission are typed by a person", so it is asserted here: an unmistakable message, a usage
/// exit code, and nothing attempted.</summary>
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
                // when: the mode is started with its stdin fed from a pipe — a script trying to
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

                // then: it says what is required, in the verb the human typed, and stops: a usage
                // exit, no session, no merge attempted, and no pretend-answer taken from the pipe.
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
}
