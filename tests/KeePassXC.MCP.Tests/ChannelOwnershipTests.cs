using System.Text.RegularExpressions;

namespace KeePassXC.MCP.Tests;

/// <summary>The channel rule, enforced on the code instead of in review (#84).
///
/// Which console stream a program writes to is not a style detail here: server mode keeps stdout for
/// JSON-RPC frames, the verbs put a capturable result there and the human's words on the other one, and an
/// entry value belongs to neither. That rule is load-bearing, and it was easy to break by accident while the
/// only names for it were <c>Console.Out</c> / <c>Console.Error</c> — a name says which descriptor, not who
/// reads it, so <c>Console.Error.Write(prompt)</c> in <c>ApproverConsole</c> reads like a bug to every new
/// reader (the first review question this code ever got).
///
/// The names now say the intent — <c>ConsoleUi.ForHuman()</c>, <c>ForScript()</c>, <c>Prompt</c>,
/// <c>PlainHumanLine()</c> — and this test is what stops the old spelling creeping back: exactly one file in
/// <c>src/</c> may name a console output stream, the file that owns the handles. It is a source scan, not an
/// e2e run, and it says what it is for: the behaviour this rule protects is asserted by real child processes
/// elsewhere (<c>SecretFlowsTests</c>, <c>StatusModeTests</c>, <c>PromoteCliTests</c>,
/// <c>TerminalRequirementTests</c>); what nothing else can catch is a call site that quietly opens a second
/// channel, because a channel nobody reads produces no output to assert on.</summary>
public partial class ChannelOwnershipTests
{
    // A stream named by descriptor: the two handles, and any bare Console.Write*/WriteLine* (which goes to
    // stdout, the one channel a prose write would corrupt in server mode). `Spectre.Console.*` is a different
    // library's namespace and does not open anything of ours.
    [GeneratedRegex(@"(?<!Spectre\.)\bConsole\.(?:Out|Error|Write\w*)")]
    private static partial Regex ConsoleStream { get; }

    // The one file allowed to name a stream: the class the whole program writes through.
    private const string Owner = "ConsoleUi.cs";

    [Fact]
    public void OnlyTheChannelOwner_NamesAConsoleStream_EveryOtherFileNamesAnIntent()
    {
        //Given the shipped program's own source. A copy of the test binaries with no source beside them is a
        // packaging choice, not a finding, so it says so and stops rather than passing quietly.
        var src = FindSrcDir();
        if (src is null)
            Assert.Skip("no src/ tree beside this test binary — the channel rule cannot be scanned here");

        //When every shipped file is read and its comments are set aside. The rule is about the code that
        // writes; a comment is allowed to NAME Console.Error precisely so it can explain the rule. Generated
        // files under obj/ and bin/ are not shipped source and are left out — this guards what a person writes.
        var owner = OwnerFile(src);
        var offenders = new List<string>();
        //Ordinal order, so a failure reports the same list on every host.
        foreach (var file in Directory.EnumerateFiles(src, "*.cs", SearchOption.AllDirectories).Order(StringComparer.Ordinal))
        {
            if (string.Equals(file, owner, StringComparison.Ordinal)) continue;
            if (IsGenerated(file)) continue;
            foreach (var (line, code) in CodeLines(file))
                if (ConsoleStream.IsMatch(code))
                    offenders.Add($"{Path.GetFileName(file)}:{line}: {code}");
        }

        //Then: no file outside the owner reaches for a stream. A failure here names the line, because the fix
        // is to name the reader instead: ForHuman, ForScript, Prompt, or a value that belongs on neither.
        offenders.Should().BeEmpty(
            "only ConsoleUi.cs opens console streams; everything else says who reads the words (#84)");
    }

    [Fact]
    public void TheChannelOwner_ReallyIsWhereThoseStreamsAreOpened_TheGuardAboveCannotPassByLosingItsOwner()
    {
        //Given the same source tree.
        var src = FindSrcDir();
        if (src is null)
            Assert.Skip("no src/ tree beside this test binary — the channel rule cannot be scanned here");

        //When the owner file is scanned with the same expression, code lines only.
        var hits = CodeLines(OwnerFile(src)).Where(l => ConsoleStream.IsMatch(l.Code)).ToList();

        //Then: it does name them — for the two channels and for the raw prompt surface. If this ever drops to
        // zero, the first test's empty offender list has stopped meaning anything.
        hits.Should().NotBeEmpty();
        hits.Count.Should().BeGreaterThanOrEqualTo(2, "one stream per channel, and the prompt surface resolves one of them");
    }

    /// <summary>The source of the shipped program, found by walking up from these test binaries to the
    /// repository they were built in — the same tree the build used, so the scan cannot drift from what was
    /// compiled. Null when the binaries have no source beside them.</summary>
    private static string? FindSrcDir()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var src = Path.Combine(dir.FullName, "src", "KeePassXC.MCP");
            if (File.Exists(Path.Combine(src, "KeePassXC.MCP.csproj"))) return src;
            dir = dir.Parent;
        }
        return null;
    }

    /// <summary>The owner file, located rather than assumed. A guard that points at a path which is no longer
    /// there would go green by losing the very file it exists to watch, so a missing owner is a failure.</summary>
    private static string OwnerFile(string src) =>
        Directory.EnumerateFiles(src, Owner, SearchOption.AllDirectories).FirstOrDefault()
        ?? throw new InvalidOperationException($"no {Owner} under {src}: the channel owner is gone, so this guard has nothing to guard");

    /// <summary>obj/ and bin/ hold what the compiler wrote, not what anyone chose to write.</summary>
    private static bool IsGenerated(string path) =>
        path.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
            .Any(segment => string.Equals(segment, "obj", StringComparison.Ordinal)
                || string.Equals(segment, "bin", StringComparison.Ordinal));

    /// <summary>A file's lines with trailing comments removed, as (line number, code). Comment-only lines are
    /// dropped, and a <c>//</c> inside a string or a char literal does not start a comment — the alternative
    /// is a guard that hides real writes behind an apostrophe, or one that fails on prose explaining the rule.
    /// Multi-line raw strings are the one thing this does not track: a stream name written *as text* inside one
    /// would be reported, and that is a false alarm worth having, because shipping source that spells a raw
    /// stream is what this file exists to catch.</summary>
    private static IEnumerable<(int Line, string Code)> CodeLines(string file)
    {
        var number = 0;
        foreach (var raw in File.ReadLines(file))
        {
            number++;
            var code = CutComment(raw);
            if (code.Trim().Length > 0) yield return (number, code);
        }
    }

    private static string CutComment(string line)
    {
        var inString = false;
        var inChar = false;
        for (var i = 0; i < line.Length; i++)
        {
            var c = line[i];
            if (c == '\\' && (inString || inChar)) { i++; continue; }
            if (c == '"' && !inChar) inString = !inString;
            else if (c == '\'' && !inString) inChar = !inChar;
            else if (!inString && !inChar && c == '/' && i + 1 < line.Length && line[i + 1] == '/')
                return line[..i];
        }
        return line;
    }
}
