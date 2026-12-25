namespace KeePassXC.MCP.Tests;

/// <summary>The promise the two human windows share (#52): before anything is read from a vault, both
/// say the same thing about themselves — which executable this is, and which vault it will open and how
/// it will be unlocked. The wording around that is deliberately different (a read session is not a
/// review), so this compares only the part that must NOT differ, from two real windows.</summary>
public sealed class HumanWindowTests
{
    [RequiresPtyFact]
    public async Task PromoteAndReaderWindows_TheIdentityBlockIsByteIdentical_OnlyTheirWordingDiffers()
    {
        //Given ONE harness — so the vault paths and the binary are the same bytes for both windows — and
        // both windows driven through a real pseudo-terminal, because the identity block exists only on a
        // real terminal and its gate opens only for a real keystroke. Nothing is staged and no password is
        // typed: the whole promise is made before either of those would matter.
        using var h = await VaultHarness.CreateAsync();

        //When both windows are walked to the end of their intro: read the banner, press Enter, read the
        // vault identity line.
        var promote = await IntroAsync(h, "promote");
        var reader = await IntroAsync(h, "reader");

        //Then: each mode's title is its own, and says what that mode does. This is the line the helper
        // takes as an argument on purpose — a window that reads must not be labelled a review.
        promote.Title.Should().Contain("human approval for staged vault changes");
        reader.Title.Should().Contain("reads only");
        promote.Title.Should().NotBe(reader.Title, "the wording belongs to the mode, not to the shared block");

        //Then: the identity banner is byte-identical in both windows — same executable line, same sha256
        // line. The count is asserted first because it is the positive control: without it, a banner that
        // never printed in either window would satisfy "identical" by being empty twice.
        reader.Banner.Should().HaveCount(2, "the executable line and its hash — one of each, in both windows");
        promote.Banner.Should().Equal(reader.Banner);

        //Then: and the banner says what it exists to say, in full: this binary's own path, its version,
        // and its complete sha256 with the size, so a person can compare the bytes before typing a
        // password into the window that printed them.
        var banner = string.Join("\n", reader.Banner);
        banner.Should().MatchRegex(@"this executable : .+ \(v\d+\.\d+\.\d+\)")
            .And.MatchRegex(@"its sha256    : [0-9a-f]{64} \(\d+ B\)")
            .And.Contain("verify before typing any password");

        //Then: both windows name the same main vault and the same way of unlocking it, byte for byte —
        // and only the mode that WRITES to a staging vault names that file. A reader that named one
        // would promise a file it never opens.
        reader.Identity.Should().ContainSingle("a read session names the main vault and nothing else");
        promote.Identity.Should().HaveCount(2, "the main vault and the staging vault it merges into");
        promote.Identity[0].Should().Be(reader.Identity[0]);
        reader.Identity[0].Should().Be($"main vault : {h.MainPath} (password only)");
        promote.Identity[1].Should().StartWith("staging    : ");

        //Then: no vault password appears anywhere in what either window printed — the intro runs before
        // any vault is opened, so it could not contain one even by accident.
        reader.Text.Should().NotContain(VaultHarness.MainPassword).And.NotContain(VaultHarness.StagingPassword);
        promote.Text.Should().NotContain(VaultHarness.MainPassword).And.NotContain(VaultHarness.StagingPassword);
    }

    /// <summary>One window's intro, split the way the code makes it: its own title line, the shared
    /// identity banner, and the vault identity lines. The gate is answered like a person who has read the
    /// banner: wait for it, press Enter, wait for the identity line.</summary>
    private static async Task<(string Title, IReadOnlyList<string> Banner, IReadOnlyList<string> Identity, string Text)>
        IntroAsync(VaultHarness h, string mode)
    {
        using var window = await PtyTerminal.StartAsync(h, mode).ConfigureAwait(false);
        await window.WaitUntilAsync(t => t.Contains(PtyTerminal.EnterGate, StringComparison.Ordinal), $"the {mode} Enter gate", 90).ConfigureAwait(false);
        await window.PressAsync("\r").ConfigureAwait(false);
        await window.WaitUntilAsync(t => t.Contains("main vault :", StringComparison.Ordinal), $"the {mode} vault identity line", 90).ConfigureAwait(false);

        var text = window.Text;
        var lines = text.Split('\n').Select(l => l.TrimEnd('\r')).ToList();
        window.Kill();

        var identityStart = lines.FindIndex(l => l.StartsWith("main vault :", StringComparison.Ordinal));
        var identity = lines.Skip(identityStart)
            .TakeWhile(l => l.StartsWith("main vault :", StringComparison.Ordinal)
                         || l.StartsWith("staging    :", StringComparison.Ordinal))
            .ToList();
        var banner = lines
            .Where(l => l.StartsWith("this executable :", StringComparison.Ordinal)
                     || l.StartsWith("  its sha256    :", StringComparison.Ordinal))
            .ToList();

        lines.Count.Should().BeGreaterThan(identityStart, "the window printed an intro to read");
        return (lines[0], banner, identity, text);
    }
}
