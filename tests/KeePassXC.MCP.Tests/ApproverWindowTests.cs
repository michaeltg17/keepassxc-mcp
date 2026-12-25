using KeePassXC.MCP.Infra;

namespace KeePassXC.MCP.Tests;

/// <summary>The promote identity banner: whatever opened the window (human or
/// vault_open_approver), the banner tells the human which binary — path, version,
/// sha256 — is about to prompt for the master password. (vault_open_approver's own
/// behavior is covered over stdio in McpE2ETests.)</summary>
public class ApproverWindowTests
{
    [RequiresPtyFact]
    public async Task Promote_BannerIdentifiesItsOwnExecutable()
    {
        var dir = Path.Combine(Path.GetTempPath(), "kpxc-mcp-apw-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var configFile = Path.Combine(dir, "config.json");
        File.WriteAllText(configFile, """
            { "mainVaultPath": "unused.kdbx", "stagingVaultPath": "unused-staging.kdbx",
              "stagingPassword": "unused", "keepassxcCliPath": "keepassxc-cli" }
            """);
        try
        {
            //Given a config pointing at unused vaults — there will be NO pending request, so promote must
            // refuse when the window is opened anyway, before anyone has typed anything.
            using var window = await PtyTerminal.StartAsync(configFile, "promote");

            //Then: the identity banner prints first, whatever the flow goes on to do — path, version and
            // sha256 of the exact binary that would ask for the master password, so a human at the
            // window always knows what they are authenticating.
            await window.WaitUntilAsync(t => t.Contains("its sha256", StringComparison.Ordinal), "the identity banner with its sha256", 60);
            window.Text.Should().Contain(VaultHarness.ServerExePath)
                .And.Contain($"(v{AppInfo.Version})")
                .And.MatchRegex(@"its sha256\s*: [0-9a-f]{64}");

            //When the human presses Enter at the review gate
            await window.WaitUntilAsync(t => t.Contains(PtyTerminal.EnterGate, StringComparison.Ordinal), "the review gate", 60);
            await window.PressAsync("\r");

            //Then: it refuses clearly, in the same window the banner was read in
            window.WaitForExit(30_000).Should().BeTrue();
            window.ExitCode.Should().Be((int)Promoter.Exit.Error);
            window.Text.Should().Contain("No pending promotion request");
        }
        finally { Directory.Delete(dir, recursive: true); }
    }
}
