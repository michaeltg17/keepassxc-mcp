using System.Diagnostics;
using System.Text;
using KeePassXC.MCP.Infra;

namespace KeePassXC.MCP.Tests;

/// <summary>End-to-end rich-console tests (issue #24). Every child process here runs
/// with piped stdio like the rest of the suite, but with KEEPASSXC_MCP_RICH=1 forcing
/// the themed path — the hook that lets the e2e suite assert the CONTENT of rich
/// surfaces (entry paths, redaction markers, section titles, hints). No pixel asserts:
/// what matters is that the real terminal path carries the same truth as the plain one
/// (and never leaks secret values), and that without the flag the plain bytes win — and that NO_COLOR
/// wins over the flag, which is the one case a suite that forces rich can never notice by itself.
/// The standard spelling of the force flag (FORCE_COLOR) is covered here too, because the order of
/// those three switches — NO_COLOR, then a force flag, then the terminal — is a claim about the
/// program's own decision, not about this suite's environment.</summary>
public class ConsoleUiTests
{
    private static async Task<(int Exit, string StdOut, string StdErr)> RunAsync(
        VaultHarness harness, bool rich, string mode, string? stdin = null, VaultConfig? configOverride = null,
        string? noColor = null, Dictionary<string, string>? env = null)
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
        // A case that is about one of the other switches states it here rather than inheriting a
        // developer's shell: the file's rule is that every case says what its child's environment is.
        if (env is not null)
            foreach (var (name, value) in env) psi.Environment[name] = value;

        using var proc = Process.Start(psi)!;
        if (stdin is not null)
            foreach (var line in stdin.Split('\n'))
                proc.StandardInput.WriteLine(line);
        proc.StandardInput.Close();
        var stdout = await proc.StandardOutput.ReadToEndAsync(TestContext.Current.CancellationToken).ConfigureAwait(false);
        var stderr = await proc.StandardError.ReadToEndAsync(TestContext.Current.CancellationToken).ConfigureAwait(false);
        await proc.WaitForExitAsync(TestContext.Current.CancellationToken).ConfigureAwait(false);
        return (proc.ExitCode, stdout, stderr);
    }

    /// <summary>Strip SGR color escapes before asserting: the suite checks CONTENT (which
    /// words, which markers, which box glyphs appear) — the escapes between them are
    /// decoration and may split at any point. The separate raw-stream checks below still
    /// prove the escapes are there (rich on) or absent (plain path wins).</summary>
    private static string Content(string s) =>
        System.Text.RegularExpressions.Regex.Replace(s, @"\u001b\[[0-9;]*m", "");

    /// <summary>How many vertical card borders one line carries. In this console a card draws one left
    /// and one right border on every row it contains, so the count says how many cards a row is inside —
    /// which is what "nested" has to mean before the word means anything.</summary>
    private static int Borders(string line) => line.Count(c => c == '│');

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
    public async Task NestedSections_NestAsOneCard_AndTheRowAfterTheInnerCardStaysInside()
    {
        //Given the probe mode (#46): a card opened inside another card, with a row before the inner
        // card, one inside it, and one after it. Nothing shipped nests today, so this is the only way
        // the case runs in a real process — and the defect it pins renders in the wrong ORDER rather
        // than throwing, which is exactly how it survived review: the inner card printed, then the
        // later row printed loose below it, then the outer card printed LAST holding only the first row.
        using var h = await VaultHarness.CreateAsync();

        //When the probe runs forced-rich on piped stdio
        var (exit, stdout, _) = await RunAsync(h, rich: true, "console-probe");
        exit.Should().Be(0);
        stdout.Should().Contain("\u001b[");
        var text = Content(stdout);

        //Then: both cards exist and the outer one CONTAINS the inner — the outer card's title comes
        // first and its bottom border comes last, with the inner card entirely between them.
        var outerTitle = text.IndexOf("OuterCard", StringComparison.Ordinal);
        var innerTitle = text.IndexOf("InnerCard", StringComparison.Ordinal);
        var innerBottom = text.IndexOf('└', innerTitle, StringComparison.Ordinal);
        var outerBottom = text.LastIndexOf('└', StringComparison.Ordinal);
        outerTitle.Should().BeGreaterThan(-1, "the outer card is drawn");
        innerTitle.Should().BeGreaterThan(outerTitle, "the inner card is drawn inside it, not before it");
        innerBottom.Should().BeInRange(innerTitle, outerBottom);
        outerBottom.Should().BeGreaterThan(innerBottom);

        //Then: the row written after the inner card closed is BACK inside the outer card — that is the
        // reattaching half of the fix. Its line carries the outer card's border (left and right: exactly
        // one card's worth) and it sits between the inner card's bottom border and the outer card's.
        // Before the fix this row printed loose, with no border at all, after the inner card.
        var afterRow = text.Split('\n').Single(l => l.Contains("row-reattached", StringComparison.Ordinal));
        afterRow.TrimStart().Should().StartWith("│", "inside the outer card, not loose output");
        Borders(afterRow).Should().Be(2, "one card's worth of border — the inner card is closed");
        text.IndexOf("row-reattached", StringComparison.Ordinal).Should().BeInRange(innerBottom, outerBottom);

        //Then: the nested row really is inside both cards — two cards' worth of border on its line — so
        // nesting is containment, not two cards printed one after the other.
        var nestedRow = text.Split('\n').Single(l => l.Contains("row-nested", StringComparison.Ordinal));
        Borders(nestedRow).Should().Be(4, "the outer card's border and the inner card's border");

        //Then: nothing was lost on the way — every row that was written is present (SPEC/SECURITY:
        // decoration may degrade, content may not).
        text.Should().Contain("row-outside").And.Contain("row-nested").And.Contain("row-reattached");
    }

    [RequiresCliFact]
    public async Task NestedSections_PlainPath_DrawsNoCards_MovesNotOneByte()
    {
        //Given the same probe, run the way every machine consumer runs it: piped stdio, no force flag
        using var h = await VaultHarness.CreateAsync();

        //When the probe runs plainly
        var (exit, stdout, _) = await RunAsync(h, rich: false, "console-probe");

        //Then: byte for byte, the rows alone — the exact `key<pad>: value` alignment of the plain path,
        // no box drawing, no escapes. `_collecting` stays null here, so a fix to nesting may not reach
        // this stream at all.
        exit.Should().Be(0);
        stdout.ReplaceLineEndings("\n").Should().Be(
            "before  : row-outside\ninside  : row-nested\nafter   : row-reattached\n");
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
        await using (var both = await ClipboardHarness.ConnectAsync(h, new Dictionary<string, string?>(StringComparer.Ordinal)
        { ["KEEPASSXC_MCP_RICH"] = "1", ["NO_COLOR"] = "1" }))
        {
            var listed = ClipboardHarness.Text(await both.CallToolAsync("vault_list_staged",
                new Dictionary<string, object?>(StringComparer.Ordinal)));

            //Then: the protocol answer carries the content and nothing the theme draws
            listed.Should().Contain("Inbox/NoColorEntry"); // the same content as the plain CLI, no decoration
        }

        //When it connects with the theme actually forced on — so "clean" is not the same as "the theme
        // never loaded"
        await using (var forced = await ClipboardHarness.ConnectAsync(h, new Dictionary<string, string?>(StringComparer.Ordinal)
        { ["KEEPASSXC_MCP_RICH"] = "1" }))
        {
            var listed = ClipboardHarness.Text(await forced.CallToolAsync("vault_list_staged",
                new Dictionary<string, object?>(StringComparer.Ordinal)));

            //Then: the answer is identical under either rendering
            listed.Should().Contain("Inbox/NoColorEntry");
        }
    }

    [RequiresCliFact]
    public async Task ForceColor_TheStandardFlagDrawsOnAPipe_NoColorStillOutvotesIt()
    {
        //Given a run whose stdout is a pipe and nothing forcing the themed path — the shape of
        // `keepassxc-mcp status | tee vault.txt`, where the terminal probe alone would answer "plain".
        using var h = await VaultHarness.CreateAsync();
        await h.StageAsync("Inbox", "ForcedEntry", "force-color probe");

        //When that run carries the flag every other CLI understands. NO_COLOR is set to "" on purpose, not
        // left out: the case is about FORCE_COLOR, and a developer's own NO_COLOR would answer first.
        var (exit, stdout, _) = await RunAsync(h, rich: false, "status", env: Env(("FORCE_COLOR", "1"), ("NO_COLOR", "")));

        //Then: the themed path really runs — escapes present, and the same content as the rich case above:
        // a person who pipes the output is not left with a plainer screen than they asked for.
        exit.Should().Be(0);
        stdout.Should().Contain("\u001b[");
        Content(stdout).Should().Contain("┌").And.Contain("Inbox/ForcedEntry");

        //When NO_COLOR stands beside it — the human at the terminal, in the one spelling every tool reads.
        var (plainExit, plainOut, _) = await RunAsync(h, rich: false, "status", env: Env(("FORCE_COLOR", "1"), ("NO_COLOR", "1")));

        //Then: plain bytes, with the same truths and none of the drawing. The order of that decision is the
        // whole claim here, and it is only visible when both flags are set at once.
        plainExit.Should().Be(0);
        plainOut.Should().Contain("Inbox/ForcedEntry")
            .And.NotContain("\u001b[").And.NotContain("┌");

        //When FORCE_COLOR carries a value that does not say yes — asking for plain is what NO_COLOR is for,
        // so this flag only ever turns the themed path on, and an odd value decides nothing.
        var (offExit, offOut, _) = await RunAsync(h, rich: false, "status", env: Env(("FORCE_COLOR", "0"), ("NO_COLOR", "")));

        //Then: the pipe stays plain — and nothing about the plain path's bytes changed.
        offExit.Should().Be(0);
        offOut.Should().Contain("Inbox/ForcedEntry").And.NotContain("\u001b[").And.NotContain("┌");
    }

    private static Dictionary<string, string> Env(params (string Name, string Value)[] values) =>
        values.ToDictionary(v => v.Name, v => v.Value, StringComparer.Ordinal);

    [RequiresCliFact]
    public async Task RichAudit_ExposedRowsAndRemedy_NoSecretValues()
    {
        //Given one seen-by-model record (the audit's reason to exist)
        using var h = await VaultHarness.CreateAsync();
        var prov = ProvenanceStore.Load(h.Paths);
        prov.Upsert("Svcs/Exposed", null, Origin.SeenByModel);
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

        await window.WaitUntilAsync(t => t.Contains(PtyTerminal.EnterGate, StringComparison.Ordinal), "the reader's Enter gate", 60);
        await window.PressAsync("\r");
        await window.WaitUntilAsync(t => t.Contains(PtyTerminal.PasswordPrompt, StringComparison.Ordinal), "the master-password prompt", 60);
        await window.PressAsync(VaultHarness.MainPassword + "\r");

        //Then: the READ-session identity is unmistakable, the password prompt explains
        // itself, the close says why — and the summary states duration/reads honestly.
        window.WaitForExit(60_000).Should().BeTrue("the orphan guard closes the window");
        window.ExitCode.Should().Be(0);
        Content(await window.LogAtExitAsync()).Should().Contain("reads only").And.Contain("verify before typing any password")
            .And.Contain("orphan guard").And.Contain("Read session summary");
    }

    [RequiresPtyFact]
    public async Task RichCopyAsk_DrawsTheAgentsReasonInsideTheDecisionBox()
    {
        // The box is what a person actually reads in a real terminal; the plain prompt bytes are asserted in
        // ConsentKeystrokeTests. #91 put the agent's stated reason in both, so both are checked — content,
        // not colour, which is all this file can see.
        using var h = await VaultHarness.CreateAsync();
        const string entry = "Inbox/RichWhy";
        await ClipboardHarness.AddMainEntryAsync(h, entry, "rich-why-" + Guid.NewGuid().ToString("n"));

        using var window = await PtyTerminal.StartAsync(h, "reader", PtyTerminal.Render.Rich);
        await window.OpenReaderSessionAsync(h);

        //When the agent asks with a stated reason and the human answers no
        var ask = ClipboardHarness.AskAsync(h, entry, purpose: "hash the token for the login file");
        await window.WaitUntilAsync(t => t.Contains("any other key changes nothing", StringComparison.Ordinal),
            "the copy-permission box and its key line", 60);
        await window.PressAsync("n");
        var answer = await ask;
        answer.Ok.Should().BeTrue(answer.Error);

        await ClipboardHarness.CloseAsync(h);
        window.WaitForExit(30_000).Should().BeTrue();
        var drawn = Content(await window.LogAtExitAsync());

        //Then: the reason is drawn, labelled as the agent's statement, and it comes BEFORE the question it is
        // a reason for — a claim printed under the decision reads as a footnote to it.
        var says = drawn.IndexOf("agent says : hash the token for the login file", StringComparison.Ordinal);
        var question = drawn.IndexOf("copy to clipboard: 'Inbox/RichWhy'", StringComparison.Ordinal);
        says.Should().BeGreaterThan(-1, "the box carries the reason the human is deciding with");
        question.Should().BeGreaterThan(-1, "the box still asks its own question");
        says.Should().BeLessThan(question, "the reason is above the question, not after it");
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
