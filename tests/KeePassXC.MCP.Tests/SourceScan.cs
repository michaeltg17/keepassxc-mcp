namespace KeePassXC.MCP.Tests;

/// <summary>Reading the repository's own C# sources, for the tests that guard how the code is written rather
/// than what it does (<c>ChannelOwnershipTests</c>, <c>AssertionStyleTests</c>).
///
/// Both guards need the same three things — the source tree beside these binaries, a file's lines with the
/// comments cut, and a way to leave out what the compiler wrote — and a scanner duplicated per guard drifts:
/// two definitions of "a line of code" would eventually disagree about a string containing <c>//</c>, and the
/// two guards would report different facts about the same file. Locating walks up from <see
/// cref="AppContext.BaseDirectory"/> to the project that was built here, so a scan cannot drift from what the
/// build just compiled.</summary>
internal static class SourceScan
{
    /// <summary>A project's source directory, found by walking up from these test binaries to the repository
    /// they were built in. Null when the binaries have no source beside them — a packaging choice, not a
    /// finding, and the caller says so and stops rather than passing quietly.</summary>
    internal static string? FindProjectDir(string projectCsproj)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, projectCsproj.Replace('/', Path.DirectorySeparatorChar));
            if (File.Exists(candidate)) return Path.GetDirectoryName(candidate);
            dir = dir.Parent;
        }
        return null;
    }

    /// <summary>obj/ and bin/ hold what the compiler wrote, not what anyone chose to write — including the
    /// partial file a <c>[GeneratedRegex]</c> emits, which quotes the very pattern its guard searches for.</summary>
    internal static bool IsGenerated(string path) =>
        path.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
            .Any(segment => string.Equals(segment, "obj", StringComparison.Ordinal)
                || string.Equals(segment, "bin", StringComparison.Ordinal));

    /// <summary>Every source file a guard should read, in ordinal order, so a failure reports the same list on
    /// every host.</summary>
    internal static IEnumerable<string> SourceFiles(string dir) =>
        Directory.EnumerateFiles(dir, "*.cs", SearchOption.AllDirectories)
            .Where(f => !IsGenerated(f))
            .Order(StringComparer.Ordinal);

    /// <summary>A file's lines with trailing comments removed, as (line number, code). Comment-only lines are
    /// dropped, and a <c>//</c> inside a string or a char literal does not start a comment — the alternative is
    /// a guard that hides real code behind an apostrophe, or one that fails on prose explaining the rule.
    /// Multi-line raw strings are the one thing this does not track: a name written *as text* inside one would
    /// be reported, and that is a false alarm worth having, because writing the thing as text is what these
    /// guards exist to catch.</summary>
    internal static IEnumerable<(int Line, string Code)> CodeLines(string file)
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
