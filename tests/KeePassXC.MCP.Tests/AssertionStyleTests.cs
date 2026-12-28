using System.Text.RegularExpressions;

namespace KeePassXC.MCP.Tests;

/// <summary>The assertion rule, enforced on the code instead of in review (specs/dotnet.md §3.3, #94).
///
/// A test's deliverable is its failure message, and the two spellings do not produce the same one:
/// <c>Assert.Equal(expected, actual)</c> prints <c>Expected: … Actual: …</c> and invites a silent swap of the
/// two arguments, while <c>actual.Should().Be(expected)</c> names the subject and reads in one direction —
/// subject, claim, expectation. That is also what makes the <c>//Then:</c> labels AGENTS.md asks for worth
/// having: a label over <c>Assert.Equal() Failure</c> carries the structure and none of the information.
///
/// §3.3 says plainly that nothing enforces this at build time: <c>[Fact]</c> needs <c>using Xunit;</c>, so
/// <c>Assert.</c> stays reachable in every test file and the rule cannot be a compiler error without a custom
/// analyzer. The spec verifies it by observation, with two <c>rg</c> commands; this is those two commands
/// inside the gate, so a new <c>Assert.True</c> fails a run instead of waiting for a reader to grep. It is a
/// source scan, not an e2e run, and it says what it is for: whether a claim holds is asserted by the tests
/// themselves; what nothing else can catch is a claim written in the spelling whose report says the opposite
/// about which side is which.</summary>
public partial class AssertionStyleTests
{
    // A claim stated through the framework's static assertions. Uppercase member, because that is what the
    // claim spellings are (True, Equal, Single, Contains, Throws) — and it is the same expression as the
    // verification command in §3.3, so this guard and that command can only ever agree.
    [GeneratedRegex(@"\bAssert\.[A-Z]")]
    private static partial Regex StaticAssert { get; }

    // The two exemptions §3.3 names: they end a test, they assert nothing, and a deliberate skip is a decision
    // a reader should see rather than "fix". Most of the ones in this suite are the host and platform guards
    // AGENTS.md describes (the desktop ConPTY that does not deliver 0x03, the uid-0 write guard in the Linux
    // image), which is exactly why they are exempt rather than deleted.
    [GeneratedRegex(@"\bAssert\.(?:Skip|Fail)\b")]
    private static partial Regex EndsTheTest { get; }

    // The other check in §3.3. AwesomeAssertions is the Apache-2.0 fork of FluentAssertions 7.x; a file
    // importing the numbered package is code copied from another project, not a dialect choice.
    [GeneratedRegex(@"\busing\s+FluentAssertions\s*;")]
    private static partial Regex OtherAssertor { get; }

    // A quoted span is text, not a statement — and this file quotes the very spellings it rules out, because
    // the rule cannot be explained without showing them. Cutting strings is what lets this guard read its own
    // subject without reporting its own examples; the second test checks that the cut cannot hide a claim.
    [GeneratedRegex(@"""(?:[^""\\]|\\.)*""")]
    private static partial Regex QuotedText { get; }

    [Fact]
    public void EveryClaim_IsAShould_NotAStaticAssert_TheFrameworkAssertsStayOutOfTestBodies()
    {
        //Given this project's own test sources. Binaries with no source beside them are a packaging choice, so
        // the guard says so and stops rather than passing quietly — as ChannelOwnershipTests does.
        var tests = SourceScan.FindProjectDir("tests/KeePassXC.MCP.Tests/KeePassXC.MCP.Tests.csproj");
        if (tests is null)
            Assert.Skip("no tests/ tree beside this test binary — the assertion rule cannot be scanned here");

        //When every test file is read with comments set aside (the rule is about what a test does; a comment
        // may NAME Assert.Equal precisely so it can explain the rule), quoted text set aside too, and the two
        // exemptions §3.3 grants removed.
        var files = SourceScan.SourceFiles(tests).ToList();
        var offenders = new List<string>();
        foreach (var file in files)
            foreach (var (line, code) in SourceScan.CodeLines(file))
            {
                var statements = QuotedText.Replace(code, string.Empty);
                if (StaticAssert.IsMatch(statements) && !EndsTheTest.IsMatch(statements))
                    offenders.Add($"{Path.GetFileName(file)}:{line}: {code.Trim()}");
            }

        //Then: no test states a claim through the framework. A failure names the line, because the fix is one
        // edit in place — `x.Ok.Should().BeTrue(x.Error)` — with the old message argument becoming the `because`.
        offenders.Should().BeEmpty(
            "every claim is subject.Should()…; Assert. reports no subject to read the claim from (specs/dotnet.md §3.3)");

        //Then: and the scan really was reading test code, so an empty list above means "no static asserts" and
        // not "found nothing to check". This file is a test source, so a scan that cannot see it is not seeing
        // the suite.
        files.Should().NotBeEmpty("a guard that lost its subject would go green doing nothing");
        files.Should().Contain(f => f.EndsWith("AssertionStyleTests.cs", StringComparison.Ordinal),
            "this file is test source, so a scan blind to it is blind to the suite");
    }

    [Fact]
    public void ThePatterns_MeanWhatTheSpecsCommandsMean_SoThisGuardAndThoseCommandsCanOnlyAgree()
    {
        //Given the spellings the rule is about, as text rather than as code: the claim forms are what a
        // reviewer would otherwise have to find by eye, and the two exemptions are what must NOT be reported.
        string[] claims =
        [
            "Assert.True(add.Success, add.FailureSummary);",
            "var stored = Assert.Single(show.Attachments);",
            "Assert.Equal(\"session\", response.Output);",
            "Assert.Contains(name, values);",
            "Assert.Throws<InvalidOperationException>(act);",
        ];
        string[] exempt =
        [
            "Assert.Skip(\"no tests/ tree beside this test binary\");",
            "Assert.Fail(\"the window should have refused\");",
        ];

        //When each is matched with the same expressions the scan above uses — and a real claim is put through
        // the string cut too, to check the cut only removes quoted text.
        var missed = claims.Where(c => !StaticAssert.IsMatch(c)).ToList();
        var wronglyExempted = claims.Where(c => EndsTheTest.IsMatch(c)).ToList();
        var wronglyReported = exempt.Where(c => StaticAssert.IsMatch(c) && !EndsTheTest.IsMatch(c)).ToList();
        var aRealClaimSurvivesTheCut = StaticAssert.IsMatch(QuotedText.Replace("Assert.True(ok, \"why not\");", string.Empty));
        var quotedExampleIsQuiet = !StaticAssert.IsMatch(QuotedText.Replace("var shown = \"Assert.True(ok);\";", string.Empty));
        var numberedImportIsReported = OtherAssertor.IsMatch("using FluentAssertions;");
        var forkImportIsQuiet = !OtherAssertor.IsMatch("using AwesomeAssertions;");

        //Then: every claim spelling is seen, and neither exemption is. A silent slip in a regex here would make
        // the test above pass or fail for the wrong reason, which is the only thing a grep-shaped guard breaks.
        missed.Should().BeEmpty("each of these is a claim in the spelling §3.3 rules out");
        wronglyExempted.Should().BeEmpty("only Assert.Skip and Assert.Fail end a test without asserting");
        wronglyReported.Should().BeEmpty("the two exemptions stay exempt");

        //Then: the string cut removes text, never a claim — the call is still found, the quotation is not.
        aRealClaimSurvivesTheCut.Should().BeTrue("a claim with a string argument is still a claim");
        quotedExampleIsQuiet.Should().BeTrue("quoting a spelling to explain the rule is not stating a claim");

        //Then: the import check fires on the fork's older name and not on the one this suite uses.
        numberedImportIsReported.Should().BeTrue("a copied `using FluentAssertions;` is the copied code §3.3 names");
        forkImportIsQuiet.Should().BeTrue("this project uses AwesomeAssertions, and that is not a finding");
    }
}
