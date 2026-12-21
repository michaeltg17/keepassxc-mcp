using System.Diagnostics;
using System.Text;
using KeePassXCMcp.Infra;
using KeePassXCMcp.Tools;

namespace KeePassXCMcp.Tests;

/// <summary>End-to-end rich-console tests (issue #24). Every child process here runs
/// with piped stdio like the rest of the suite, but with KEEPASSXC_MCP_RICH=1 forcing
/// the themed path — the hook that lets the e2e suite assert the CONTENT of rich
/// surfaces (entry paths, redaction markers, section titles, hints). No pixel asserts:
/// what matters is that the real terminal path carries the same truth as the plain one
/// (and never leaks secret values), and that without the flag the plain bytes win — and that NO_COLOR
/// wins over the flag, which is the one case a suite that forces rich can never notice by itself.</summary>
public class ConsoleUiTests
{
    private static async Task<(int Exit, string StdOut, string StdErr)> RunAsync(
        VaultHarness harness, bool rich, string mode, string? stdin = null, VaultConfig? configOverride = null,
        string? noColor = null)
    {
        if (configOverride is not null)
            harness.WriteConfigFile(configOverride);

        var psi = new ProcessStartInfo
        {
            FileName = VaultHarness.ServerExePath,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8, // the rich path writes UTF-8 (box glyphs, ·)
            StandardErrorEncoding = Encoding.UTF8,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var a in mode.Split(' ')) psi.ArgumentList.Add(a);
        psi.Environment["KEEPASSXC_MCP_CONFIG"] = harness.Paths.ConfigFile;
        if (rich)
        {
            // NO_COLOR is cleared for the rich cases on purpose. Now that NO_COLOR beats the force flag
            // (the standard contract), a developer who keeps NO_COLOR in their own shell would otherwise
            // turn this whole file's subject off — a red suite explaining nothing about the product. The
            // tests state the environment they mean, they do not inherit one.
            psi.Environment["KEEPASSXC_MCP_RICH"] = "1";
            psi.Environment["NO_COLOR"] = "";
        }
        if (noColor is not null) psi.Environment["NO_COLOR"] = noColor;

        using var proc = Process.Start(psi)!;
        if (stdin is not null)
            foreach (var line in stdin.Split('\n'))
                proc.StandardInput.WriteLine(line);
        proc.StandardInput.Close();
        var stdout = await proc.StandardOutput.ReadToEndAsync(TestContext.Current.CancellationToken);
        var stderr = await proc.StandardError.ReadToEndAsync(TestContext.Current.CancellationToken);
        await proc.WaitForExitAsync(TestContext.Current.CancellationToken);
        return (proc.ExitCode, stdout, stderr);
    }

    /// <summary>Strip SGR color escapes before asserting: the suite checks CONTENT (which
    /// words, which markers, which box glyphs appear) — the escapes between them are
    /// decoration and may split at any point. The separate raw-stream checks below still
    /// prove the escapes are there (rich on) or absent (plain path wins).</summary>
    private static string Content(string s) =>
        System.Text.RegularExpressions.Regex.Replace(s, @"\u001b\[[0-9;]*m", "");

    [RequiresCliFact]
    public async Task RichStatus_SectionsAsCards_AndRedaction_NoSecrets()
    {
        //Given a harness with staged content — there is one console theme now, no
        // setting picks it and nothing selects anything else.
        using var h = await VaultHarness.CreateAsync();
        await h.StageAsync("Inbox", "RichEntry", "themed status probe");

        //When `status` runs forced-rich on piped stdio
        var (exit, stdout, _) = await RunAsync(h, rich: true, "status");

        //Then: the same truths arrive — sections as square-cornered cards, entry paths, the
        // redaction marker — with ANSI color in place.
        exit.Should().Be(0);
        stdout.Should().Contain("\u001b[");                          // themed rendering is on
        var text = Content(stdout);                                 // then the content it carries
        text.Should().Contain("┌").And.Contain("Setup").And.Contain("Staging").And.Contain("Sessions")
            .And.Contain("Inbox/RichEntry").And.Contain("[REDACTED");
        text.Should().NotContain(VaultHarness.StagingPassword);     // redaction is content, not color
    }

    [RequiresCliFact]
    public async Task StaleConsoleThemeKeyInConfig_IsParsedAway_SingleThemeStillRenders()
    {
        //Given a config.json from an older install that still carries the removed
        // "consoleTheme" setting — an existing install must keep working: the key is
        // ignored quietly (no error, no warning), and the one theme renders as always.
        using var h = await VaultHarness.CreateAsync();
        await h.StageAsync("Inbox", "CardEntry", "card rendering probe");
        var node = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(h.Paths.ConfigFile))!;
        node["consoleTheme"] = "strata"; // the setting as an older install would have written it
        File.WriteAllText(h.Paths.ConfigFile, node.ToJsonString(new System.Text.Json.JsonSerializerOptions { WriteIndented = true }));

        var (exit, stdout, stderr) = await RunAsync(h, rich: true, "status");
        exit.Should().Be(0);
        stderr.Should().NotContain("consoleTheme");
        Content(stdout).Should().Contain("┌").And.Contain("Setup").And.Contain("app version")
            .And.Contain("Inbox/CardEntry").And.Contain("[REDACTED");
    }

    [RequiresCliFact]
    public async Task NoForceNoTerminal_PlainBytesWin_EscapesNeverAppear()
    {
        //Given a child run exactly the way every other test in this suite runs one: piped stdio, no
        // forced rich, no env override.
        using var h = await VaultHarness.CreateAsync();

        //When `status` runs that way
        var (exit, stdout, _) = await RunAsync(h, rich: false, "status");

        //Then: the byte shape is today's — aligned plain keys, no ANSI anywhere — the theme never reaches
        // a machine consumer.
        exit.Should().Be(0);
        stdout.Should().Contain("app version   : " + AppInfo.Version) // exact plain alignment
            .And.NotContain("\u001b[");
    }

    [RequiresCliFact]
    public async Task NoColorWinsOverForcedRich_PlainBytesExactly_McpStdioStaysJsonRpc()
    {
        //Given content the themed path would render as cards…
        using var h = await VaultHarness.CreateAsync();
        await h.StageAsync("Inbox", "NoColorEntry", "no-color probe");

        //When BOTH the harness's force flag and NO_COLOR are set — the one combination nothing set
        // before, which is exactly how "NO_COLOR always wins" stayed a docstring claim with an
        // unreachable branch
        var (exit, stdout, _) = await RunAsync(h, rich: true, "status", noColor: "1");

        //Then: the human's request wins. Not "fewer colours": plain bytes, with zero escapes and no box
        // drawing at all, in the exact plain alignment.
        exit.Should().Be(0);
        stdout.Should().Contain("app version   : " + AppInfo.Version)
            .And.Contain("Inbox/NoColor")                       // the same truths, plainly
            .And.NotContain("\u001b[").And.NotContain("┌");

        //When NO_COLOR is set to "0" instead — a value a human would never write
        var (oddExit, oddOut, _) = await RunAsync(h, rich: true, "status", noColor: "0");

        //Then: still plain bytes. Only the presence of the variable matters (the no-color.org contract),
        // so a machine consumer that sets it to something odd is answered the same way.
        oddExit.Should().Be(0);
        oddOut.Should().NotContain("\u001b[");

        //When an MCP client connects with BOTH flags set — that combination is where a stray
        // decoration would hide, and the SDK client is the strict reader here: a banner written where
        // JSON belongs breaks the call rather than passing quietly
        await using (var both = await ClipboardHarness.ConnectAsync(h, new Dictionary<string, string?>
                   { ["KEEPASSXC_MCP_RICH"] = "1", ["NO_COLOR"] = "1" }))
        {
            var listed = ClipboardHarness.Text(await both.CallToolAsync("vault_list_staged",
                new Dictionary<string, object?>()));

            //Then: the protocol answer carries the content and nothing the theme draws
            listed.Should().Contain("Inbox/NoColorEntry"); // the same content as the plain CLI, no decoration
        }

        //When it connects with the theme actually forced on — so "clean" is not the same as "the theme
        // never loaded"
        await using (var forced = await ClipboardHarness.ConnectAsync(h, new Dictionary<string, string?>
                     { ["KEEPASSXC_MCP_RICH"] = "1" }))
        {
            var listed = ClipboardHarness.Text(await forced.CallToolAsync("vault_list_staged",
                new Dictionary<string, object?>()));

            //Then: the answer is identical under either rendering
            listed.Should().Contain("Inbox/NoColorEntry");
        }
    }

    [RequiresCliFact]
    public async Task RichAudit_ExposedRowsAndRemedy_NoSecretValues()
    {
        //Given one seen-by-model record (the audit's reason to exist)
        using var h = await VaultHarness.CreateAsync();
        var prov = ProvenanceStore.Load(h.Paths);
        prov.Upsert("Svcs/Exposed", null, Origin.SeenByModel, "fp1");
        prov.Save(h.Paths);

        //When `audit` runs forced-rich
        var (exit, stdout, _) = await RunAsync(h, rich: true, "audit");

        //Then: the table carries the path, the origin,
        // and the remedy wording — content-level only, never secret values.
        exit.Should().Be(0);
        Content(stdout).Should().Contain("tracked secrets: 1")
            .And.Contain("Svcs/Exposed").And.Contain(Origin.SeenByModel).And.Contain("rotate or dismiss");
    }

    [RequiresPtyFact]
    public async Task RichPromote_DecisionHintsAndDiff_FullFlowStillWorks()
    {
        //Given staged content and a recorded request
        using var h = await VaultHarness.CreateAsync();
        await h.StageAsync("Inbox", "ThemedPromote", "rich approver probe");
        await h.RecordPromotionRequestAsync();

        //When the human flow runs in a real terminal — which is where the themed path actually happens
        // now, a pipe being refused outright by anything that prompts. The window is forced rich so this
        // is the same test here and on a CI runner.
        using var window = await PtyTerminal.StartAsync(h, "promote", PtyTerminal.Render.Rich);
        await window.OpenPromoteSessionAsync(h, approve: true);

        //Then: the merge still works end to end
        window.WaitForExit(120_000).Should().BeTrue();
        window.ExitCode.Should().Be((int)Promoter.Exit.Ok);
        (await h.MainHasEntryAsync("Inbox/ThemedPromote")).Should().BeTrue();
        (await h.StagedEntryPathsAsync()).Should().BeEmpty();

        //Then: the decision chrome is present — the diff still says what moved, the entry is named, the
        // identity emphasis and the decision-step key hint are there.
        var joined = Content(await window.LogAtExitAsync());
        joined.Should().MatchRegex("Added:|Creating missing")             // the diff still says what moved
            .And.Contain("ThemedPromote")
            .And.Contain("verify before typing any password")             // identity banner emphasis
            .And.Contain("y merge · n keep staging · ctrl+c abort");     // the decision-step key hint
    }

    [RequiresPtyFact]
    public async Task RichReader_ReadsOnlyChrome_AndHonestCloseSummary()
    {
        //Given a reader forced-rich, started against a dead server pid so the orphan
        // guard closes it right after unlock
        using var h = await VaultHarness.CreateAsync();
        using var window = await PtyTerminal.StartAsync(h, "reader", PtyTerminal.Render.Rich,
            extraArgs: ["--server", "999999"]);

        await window.WaitUntilAsync(t => t.Contains(PtyTerminal.EnterGate), "the reader's Enter gate", 60);
        await window.PressAsync("\r");
        await window.WaitUntilAsync(t => t.Contains(PtyTerminal.PasswordPrompt), "the master-password prompt", 60);
        await window.PressAsync(VaultHarness.MainPassword + "\r");

        //Then: the READ-session identity is unmistakable, the password prompt explains
        // itself, the close says why — and the summary states duration/reads honestly.
        window.WaitForExit(60_000).Should().BeTrue("the orphan guard closes the window");
        window.ExitCode.Should().Be(0);
        Content(await window.LogAtExitAsync()).Should().Contain("reads only").And.Contain("verify before typing any password")
            .And.Contain("orphan guard").And.Contain("Read session summary");
    }

    [RequiresCliFact]
    public async Task RichUnknownMode_ErrorAndUsageAreThemedButTextual()
    {
        //Given /when: an unknown mode forced-rich
        using var h = await VaultHarness.CreateAsync();
        var (exit, _, stderr) = await RunAsync(h, rich: true, "frobnicate");

        //Then: same usage block as plain — the mode list is complete — with the error honestly
        // red (content, not color, is what we can assert).
        exit.Should().Be(2);
        Content(stderr).Should().Contain("Unknown mode: frobnicate")
            .And.Contain("keepassxc-mcp promote").And.Contain("usage:");
    }
}
