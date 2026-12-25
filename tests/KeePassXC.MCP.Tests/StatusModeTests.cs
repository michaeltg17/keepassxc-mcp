using System.Diagnostics;
using KeePassXC.MCP.Infra;

namespace KeePassXC.MCP.Tests;

/// <summary>`status` mode: shows config + staging + pending, stagingPassword redacted.</summary>
public class StatusModeTests
{
    [Fact]
    public async Task Version_PrintsSemver()
    {
        var psi = new ProcessStartInfo
        {
            FileName = VaultHarness.ServerExePath,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        psi.ArgumentList.Add("--version");

        //When the executable is asked for its version
        using var proc = Process.Start(psi)!;
        var stdout = await proc.StandardOutput.ReadToEndAsync(TestContext.Current.CancellationToken);

        //Then: exit 0 and a semver banner
        await proc.WaitForExitAsync(TestContext.Current.CancellationToken);

        proc.ExitCode.Should().Be(0);
        stdout.Trim().Should().MatchRegex(@"^keepassxc-mcp \d+\.\d+\.\d+");
    }

    /// <summary>The same line at a real terminal — the half a pipe cannot show, and the reason these two
    /// tests exist (#84): the version call site moved from a bare <c>Console.WriteLine</c> to the program's
    /// result channel, so what a person sees there is a claim to measure, not to assume.
    ///
    /// Measured, both halves. With the theme on at a real terminal the line is now wrapped in the theme's
    /// default foreground (<c>ESC[38;2;228;228;228m … ESC[0m</c>) — the old call site bypassed the renderer,
    /// so that is a real, if cosmetic, difference this card introduces, and it is the same treatment every
    /// other result line already gets. With <c>NO_COLOR</c> the program's own bytes for the line are exactly
    /// the line, which is the half that has to stay byte-identical.</summary>
    [RequiresPtyFact]
    public async Task Version_AtARealTerminal_IsStillJustTheLine_NothingIsRenderedAroundIt()
    {
        //Given a real pseudo-terminal with the themed path asked for on purpose — a person's own terminal is
        // where an accident like a card around a banner would be visible.
        using var h = await VaultHarness.CreateAsync();
        using var window = await PtyTerminal.StartAsync(h, "--version", PtyTerminal.Render.Rich);

        //When the version is asked for there and the window's own bytes are read after it closed — the raw
        // screen, not the drawing-stripped text, because the question is what was drawn.
        window.WaitForExit(20_000).Should().BeTrue("`--version` answers and leaves");
        await window.LogAtExitAsync();
        var (drawn, words, after) = ProgramLines(window.Screen);

        //Then: the words are still exactly that line, with the drawing taken out — a colour around a result
        // line is the theme, an extra word or a box would be a change.
        words.Should().Be($"keepassxc-mcp {AppInfo.Version}",
            "#84 moved this line to the result channel; its words are the same as the bare write it replaces");

        //Then: and nothing else is said — after that line the window holds only padding, so no card, frame or
        // hint was rendered around it.
        after.Should().BeEmpty("a result line is one line; #84 must not turn it into a rendered screen");

        //Then: and the drawing really was there to remove — asserted so this test cannot pass by comparing
        // two things that never contained it. (The window's own init bytes come first and are not the
        // program's; see ProgramLines.)
        drawn.Should().Contain("\x1b[",
            "the theme is on in this window, so a plain match here would mean the theme never rendered");
    }

    /// <summary>The byte-identical half: a real terminal with colour off gets exactly the bytes a pipe
    /// gets. The pipe half of this was already asserted by <see cref="Version_PrintsSemver"/>; a terminal is
    /// where a renderer could have been switched on underneath the result, so the claim needs this window too.</summary>
    [RequiresPtyFact]
    public async Task Version_AtAPlainTerminal_IsTheSameBytesAsOnAPipe_NoDrawingInThem()
    {
        //Given a real pseudo-terminal with NO_COLOR set — what a person sets to ask for no colour, and what
        // the CI legs run with.
        using var h = await VaultHarness.CreateAsync();
        using var window = await PtyTerminal.StartAsync(h, "--version", PtyTerminal.Render.Plain);

        //When the version is asked for there, and the raw bytes are read.
        window.WaitForExit(20_000).Should().BeTrue("`--version` answers and leaves");
        await window.LogAtExitAsync();
        var (raw, _, after) = ProgramLines(window.Screen);

        //Then: the program's own bytes for that line need no drawing removed at all — they are the line, and
        // nothing follows it. Unchanged from before #84, on the path that must not change.
        raw.Should().Be($"keepassxc-mcp {AppInfo.Version}",
            "NO_COLOR means plain bytes, whatever the call site looks like");
        after.Should().BeEmpty("and the plain path still says one line and nothing else");
    }

    /// <summary>The program's line in a window's raw bytes, as (the bytes of that line as printed, those
    /// bytes with the drawing removed, whatever came after it with the drawing removed).</summary>
    /// <remarks>Scoped to the line on purpose, and that scoping is a measurement, not caution: the Linux pty
    /// window opens with <c>ESC =</c> (keypad mode) before the child writes a byte, and it does so identically
    /// with <c>NO_COLOR</c> set, where this program has no rendering path at all — so those bytes belong to the
    /// window and no claim about this program can rest on "no escape byte anywhere in the window". Everything
    /// from the program's first letter to its line ending is its own, and that is what is compared.</remarks>
    private static (string AsPrinted, string Words, string After) ProgramLines(string screen)
    {
        var marker = "keepassxc-mcp ";
        var at = screen.IndexOf(marker, StringComparison.Ordinal);
        at.Should().BeGreaterThanOrEqualTo(0, $"the window should show the version line:\n{screen}");

        var rest = screen[at..];
        var end = rest.IndexOfAny(['\r', '\n']);
        var asPrinted = end < 0 ? rest : rest[..end];
        var after = end < 0 ? "" : rest[(end + 1)..];

        var words = PtyTerminal.Undrawn(asPrinted);
        return (asPrinted, words.TrimEnd(), PtyTerminal.Undrawn(after).Trim());
    }
    [RequiresCliFact]
    public async Task Status_PrintsRedactedConfigAndStagingState()
    {
        //Given one staged entry, one recorded promotion request, and a real config
        using var harness = await VaultHarness.CreateAsync();
        await harness.StageAsync("Inbox", "StatusEntry", "body");
        await harness.RecordPromotionRequestAsync();

        //When `status` runs
        var (exit, stdout, _) = await harness.RunVerbAsync("status");

        //Then: it shows the human state — version, staged content,
        // pending request — with the staging password REDACTED, never printed…
        exit.Should().Be(0);
        stdout.Should().Contain("app version   : " + AppInfo.Version)
            .And.Contain("staged entries: 1").And.Contain("StatusEntry")
            .And.Contain("pending request : 1 entries")
            // What a reader window WILL do is stated next to the fact that none is open: the number in
            // the banner when it starts is this number, so status is not quoting a built-in default.
            .And.Contain("it waits " + ReaderProtocol.DefaultIdleMinutes + " min between reads").And.Contain("[REDACTED");
        // …and the one password that must never exist anywhere in this flow: the main
        // vault password is not part of config at all, so status cannot even see it.
        stdout.Should().NotContain(VaultHarness.StagingPassword);
        File.ReadAllText(harness.Paths.ConfigFile).Should().NotContain("mainVaultPassword");
    }
}
