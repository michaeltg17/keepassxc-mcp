using Spectre.Console;
using Spectre.Console.Rendering;
using SpectreMarkup = Spectre.Console.Markup;

namespace KeePassXC.MCP.Infra;

/// <summary>The single choke point for ALL human-facing console output (issue #24), and for the
/// script channel's result lines — the only file in this program that touches the console streams
/// themselves (#84). Which one to use is named by WHO READS it: <see cref="ForHuman"/> is the window,
/// the usage text and the reasons; <see cref="ForScript"/> is what a script may capture.
/// On a real interactive terminal it renders richly with the active theme; piped,
/// redirected, CI or NO_COLOR output is today's exact plain bytes — so every machine
/// consumer (the e2e suite, shells, logs) sees no difference. MCP stdio mode keeps its stdout to
/// JSON-RPC frames: it never writes a result there, and the only thing it may say is one plain line
/// on the human channel (see <see cref="PlainHumanLine"/> and <see cref="Cli.McpCommand"/>).
///
/// Surfaces express content + a semantic <see cref="Tone"/>; the one theme (<see cref="Theme"/>)
/// decides colors, and every section and decision step is drawn as a square-cornered
/// card. Color, glyphs, boxes and hint lines are DECORATION:
/// they exist only on the rich path and never change the plain byte stream.</summary>
internal sealed partial class ConsoleUi
{
    private readonly TextWriter _plain;
    private readonly IAnsiConsole? _ansi; // null == the plain fallback wins
    private List<IRenderable>? _collecting; // rich sections gather children, then draw one titled card

    public bool Rich => _ansi is not null;

    private ConsoleUi(TextWriter plain, IAnsiConsole? ansi)
    {
        _plain = plain;
        _ansi = ansi;
    }

    // The two channels are named for WHO READS them, not for which file descriptor carries them (#84).
    // That is not decoration: the split is a rule the rest of the program depends on, and a name like
    // Console.Error hides it — "why is console.error the first line here?" is the question this answers.
    // The rule, and where it is asserted:
    //   • server mode: stdout carries only JSON-RPC frames, so Cli/McpCommand.cs sends ALL logging to the
    //     human channel (LogToStandardErrorThreshold = Trace) precisely so no call site can corrupt the transport;
    //   • the verbs: what a script may capture goes to the script channel, the reason for a failure and every
    //     word addressed to the human go to the human channel, and the exit code carries control flow —
    //     asserted in SecretFlowsTests and StatusModeTests;
    //   • an entry value belongs to neither (#83, INV-A), and a question never goes to the script channel,
    //     because a question nobody can see is a run that hangs — asserted in
    //     PromoteCliTests.ReviewAndQuestionsStayOnTheWindow_StdoutCarriesTheDiffAndNeverTheValue.
    // Only this file touches Console.Out/Error. The guard that keeps it that way is
    // tests/KeePassXC.MCP.Tests/ChannelOwnershipTests.cs.
    //
    // The live streams are fetched inside Create: if we decide to render richly we first switch the process
    // to UTF-8 output (box glyphs need real bytes), and .NET hands out a NEW Console.Out after that switch —
    // the plain path never takes it.
    public static ConsoleUi ForHuman() => Create(static () => Console.Error, Console.IsErrorRedirected, StdErrorHandle);
    public static ConsoleUi ForScript() => Create(static () => Console.Out, Console.IsOutputRedirected, StdOutputHandle);

    /// <summary>A config error happens before any config can be trusted — red text on a
    /// terminal, the exact message line elsewhere (never on MCP stdout).</summary>
    public static void ConfigError(string message) => ForHuman().Line(message, Tone.Error);

    private static ConsoleUi Create(Func<TextWriter> liveWriter, bool redirected, int stdHandle)
    {
        if (!TerminalWantsRich(redirected))
            return new ConsoleUi(plain: liveWriter(), ansi: null);

        var writer = RichWriterAfterSwitch(liveWriter, stdHandle);

        // We have decided this is a terminal; tell Spectre not to re-detect a pipe away from us.
        var settings = new AnsiConsoleSettings
        {
            Out = new AnsiConsoleOutput(writer),
            Ansi = AnsiSupport.Yes,
            ColorSystem = ColorSystemSupport.TrueColor,
        };
        IAnsiConsole ansi = AnsiConsole.Create(settings);
        ansi.Profile.Width = TerminalWidth(redirected);
        return new ConsoleUi(writer, ansi);
    }

    /// <summary>The writer for a terminal: the process is first switched to UTF-8 output (box glyphs need
    /// real bytes), and .NET hands out a NEW Console.Out/Error after that switch, so the live writer is
    /// fetched only afterwards. The plain path never comes here — its bytes stay exactly as they have
    /// always been.</summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031:Do not catch general exception types", Justification = "the encoding switch may fail on a console this process does not own; glyphs degrade, content is unaffected")]
    private static TextWriter RichWriterAfterSwitch(Func<TextWriter> liveWriter, int stdHandle)
    {
        try { Console.OutputEncoding = new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false); }
        catch { /* a console we may not own: glyphs degrade to '?', content is unaffected */ }

        // Windows: conhost parses SGR sequences only when the output buffer has
        // ENABLE_VIRTUAL_TERMINAL_PROCESSING (0x0004) — Windows Terminal/ConPTY
        // pre-enable it, which hid the omission on modern hosts. Real console handles
        // only: a redirected handle fails the mode query, so forced-rich on a pipe
        // (the e2e hook) is a no-op.
        TryEnableVirtualTerminal();

        // And .NET's Console.Out feeds conhost encoded BYTES via WriteFile, which this
        // conhost stores verbatim — the Part C buffer dump showed real ESC cells and zero
        // parsing on one line while a WriteConsole write on the next line rendered. The
        // rich path therefore writes through WriteConsoleW to the real handle: that IS the
        // parsed path, and it is glyph-correct with no codepage involvement at all.
        // Non-console handles (pipes, CI, forced-rich e2e) keep plain Console.Out bytes.
        return RichWriter(liveWriter, stdHandle);
    }

    // Resolved once on purpose: the caller below is a signal handler, and TerminalWantsRich is deterministic
    // for a process, so this is the SAME writer the flow's own window is using — no second write path joins
    // the middle of a render, and no renderer is built to say one line.
    private static readonly Lazy<TextWriter> HumanPlainWriter = new(() =>
        TerminalWantsRich(Console.IsErrorRedirected)
            ? RichWriterAfterSwitch(static () => Console.Error, StdErrorHandle)
            : Console.Error);

    /// <summary>One plain line on the human channel: no theme, no card, no rendering surface (#84). Only
    /// three places need that exact plainness, and nothing else should use it: the MCP server's own failure
    /// line (its stderr is whatever started it — an agent host's log, where escape codes would be noise),
    /// the config error the server prints instead of the themed one
    /// (<see cref="Cli.Preflight.LoadOrNull"/>), and a Ctrl+C handler, which runs while the flow's own
    /// thread may be mid-render. It shares the flow's writer, so the line still lands in the window's real
    /// order.</summary>
    public static void PlainHumanLine(string text = "") => HumanPlainWriter.Value.WriteLine(text);

    /// <summary>Which rendering this process produces. The precedence, in order:
    /// <c>NO_COLOR</c> always wins → a force flag, either the standard <c>FORCE_COLOR</c> or this program's
    /// own <c>KEEPASSXC_MCP_RICH</c> → a real interactive terminal that is not <c>CI</c>.
    ///
    /// <c>NO_COLOR</c> is checked first and beats both force flags: it is a person saying "no colour" in
    /// the one spelling every tool understands, and the themed path is a presentation the harness asked
    /// for, not a reason to overrule the human standing at that terminal.
    ///
    /// <c>FORCE_COLOR</c> is the standard spelling of "draw it anyway, I am piping" — <c>keepassxc-mcp
    /// status | tee vault.txt</c> keeps the decoration the person sees on their screen, which is what every
    /// other CLI they use does. Like the own flag it deliberately beats <c>CI</c>, because CI=1 is set on
    /// the very runners whose suite asserts that content. Neither flag turns anything the other way: asking
    /// for plain is what <c>NO_COLOR</c> is for, so a value like <c>FORCE_COLOR=0</c> decides nothing here
    /// and the terminal probe answers. It never changes a plain-path byte.</summary>
    private static bool TerminalWantsRich(bool redirected)
    {
        if (!string.IsNullOrEmpty(Environment.GetEnvironmentVariable("NO_COLOR")))
            return false;

        if (ForcesRich(Environment.GetEnvironmentVariable("FORCE_COLOR"))
            || ForcesRich(Environment.GetEnvironmentVariable("KEEPASSXC_MCP_RICH")))
            return true;

        return !redirected && string.IsNullOrEmpty(Environment.GetEnvironmentVariable("CI"));
    }

    /// <summary>The values an environment flag may carry to force themed output: exactly these three,
    /// compared the way every other protocol word in this program is compared. A flag value that is not one
    /// of them changes nothing, which is the safe direction for a variable set by somebody else.</summary>
    private static bool ForcesRich(string? value) =>
        string.Equals(value, "1", StringComparison.Ordinal)
        || string.Equals(value, "true", StringComparison.Ordinal)
        || string.Equals(value, "yes", StringComparison.Ordinal);

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031:Do not catch general exception types", Justification = "the width probe on a handle that is not a console; the fallback width is the contract")]
    private static int TerminalWidth(bool redirected)
    {
        var configured = Environment.GetEnvironmentVariable("KEEPASSXC_MCP_WIDTH");
        if (int.TryParse(configured, out var w) && w is >= 40 and <= 500) return w;
        if (!redirected)
        {
            try { if (Console.WindowWidth >= 40) return Console.WindowWidth; }
            catch { /* redirected after all — the width probe just failed */ }
        }
        return 400; // forced rich on a pipe: wide enough that content is never wrapped mid-assert
    }

    private static void TryEnableVirtualTerminal()
    {
        if (!OperatingSystem.IsWindows()) return;
        TryVt(StdOutputHandle);
        TryVt(StdErrorHandle);
    }

    private const int StdOutputHandle = -11, StdErrorHandle = -12; // STD_OUTPUT_HANDLE, STD_ERROR_HANDLE
    // The OUTPUT-console flag is 0x0004. 0x0020 is an INPUT-only value that makes
    // SetConsoleMode reject the call outright (ERROR_INVALID_PARAMETER), and 0x0010 is
    // a valid-but-unrelated output flag — both shipped as bugs through the beta.1/beta.2
    // Part C drill before the console-buffer dump settled the mechanism.
    private const uint EnableVtProcessing = 0x0004;                 // ENABLE_VIRTUAL_TERMINAL_PROCESSING

    /// <summary>The rich writer for a real Windows console: strings go to the handle via
    /// WriteConsoleW — the input path conhost actually runs its VT parser on. Anything
    /// that is not a console handle (pipe, CI, forced-rich e2e) uses the live
    /// Console.Out/Error unchanged, so no machine-consumed byte ever changes.</summary>
    private static TextWriter RichWriter(Func<TextWriter> fallback, int stdHandle)
    {
        if (!OperatingSystem.IsWindows()) return fallback();
        var h = GetStdHandle(stdHandle);
        if (h == 0 || h == -1 || GetConsoleMode(h, out _) == 0) return fallback();
        return new DirectConsoleWriter(h, fallback());
    }

    // CA2213 asks whether the IDisposable field is disposed. It is deliberately not: _fallback is this
    // process' own Console.Out/Error, borrowed, not owned - ending it would end the window's output.
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Usage", "CA2213:Disposable fields should be disposed", Justification = "the fallback stream belongs to the process; this writer may not close what it did not open")]
    private sealed partial class DirectConsoleWriter : TextWriter
    {
        private readonly nint _handle;
        private readonly TextWriter _fallback;

        internal DirectConsoleWriter(nint handle, TextWriter fallback)
        {
            _handle = handle;
            _fallback = fallback;
        }

        public override System.Text.Encoding Encoding => new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

        public override void Write(char value) => WriteString(value.ToString());
        public override void Write(string? value) => WriteString(value);
        public override void WriteLine() => WriteString(NewLine);
        public override void WriteLine(string? value) => WriteString(value + NewLine);
        public override void Flush() { /* every write lands immediately */ }

        [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031:Do not catch general exception types", Justification = "the WriteConsoleW path degrades to the ordinary stream so content is never lost")]
        private void WriteString(string? s)
        {
            if (string.IsNullOrEmpty(s)) return;
            try
            {
                if (WriteConsoleW(_handle, s, (uint)s.Length, out _, IntPtr.Zero) != 0) return;
            }
            catch { /* fall through to the ordinary stream */ }
            _fallback.Write(s); // content must never be lost — decoration is allowed to degrade
        }

        // Source-generated P/Invoke: the marshalling code for the string is written at build time, so the
        // console writer carries no runtime marshaler for the text it hands to conhost. CharSet.Unicode is
        // the same contract as StringMarshalling.Utf16, now named per declaration; the old
        // SetLastError=true is dropped because nothing in this program reads the Win32 error - the failure
        // path is the false return, which WriteString below already falls back on.
        // DefaultDllImportSearchPaths=System32: the search order is fixed to the system directory, so a DLL
        // dropped beside keepassxc-mcp.exe (a directory the user's config, vault and staging files live in)
        // can never be the kernel32 these calls load.
        [System.Runtime.InteropServices.LibraryImport("kernel32.dll", StringMarshalling = System.Runtime.InteropServices.StringMarshalling.Utf16)]
        [System.Runtime.InteropServices.DefaultDllImportSearchPaths(System.Runtime.InteropServices.DllImportSearchPath.System32)]
        private static partial int WriteConsoleW(nint hConsoleOutput, string lpBuffer,
            uint nNumberOfCharsToWrite, out uint lpNumberOfCharsWritten, nint lpReserved);
    }

    [System.Runtime.InteropServices.LibraryImport("kernel32.dll")]
    [System.Runtime.InteropServices.DefaultDllImportSearchPaths(System.Runtime.InteropServices.DllImportSearchPath.System32)]
    private static partial nint GetStdHandle(int nStdHandle);
    [System.Runtime.InteropServices.LibraryImport("kernel32.dll")]
    [System.Runtime.InteropServices.DefaultDllImportSearchPaths(System.Runtime.InteropServices.DllImportSearchPath.System32)]
    // The Win32 BOOL is modelled as the int it is: a source-generated P/Invoke will not marshal an
    // unmanaged BOOL to a C# bool without being told how (SYSLIB1051), and the honest answer is that the
    // ABI is four bytes with zero for false. Callers test for non-zero.
    private static partial int GetConsoleMode(nint hConsoleHandle, out uint lpMode);
    [System.Runtime.InteropServices.LibraryImport("kernel32.dll")]
    [System.Runtime.InteropServices.DefaultDllImportSearchPaths(System.Runtime.InteropServices.DllImportSearchPath.System32)]
    private static partial int SetConsoleMode(nint hConsoleHandle, uint dwMode);

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031:Do not catch general exception types", Justification = "decoration never breaks a contract")]
    private static void TryVt(int stdHandle)
    {
        try
        {
            var h = GetStdHandle(stdHandle);
            if (h is 0 or -1) return;               // no handle / invalid
            if (GetConsoleMode(h, out var mode) == 0) return; // not a console (pipe / forced-rich)
            _ = SetConsoleMode(h, mode | EnableVtProcessing); // the answer is the attempt: a console that refuses VT processing still gets the text
        }
        catch { /* decoration never breaks a contract */ }
    }

    // ---------- the raw character surface (the prompt path) ----------


    /// <summary>The window's raw character surface — what a keystroke prompt writes to. Deliberately NOT a
    /// logging API: no theme, no card, no newline added, nothing buffered, because a prompt, the <c>*</c> echo
    /// of a masked password and its <c>\b \b</c> redraws must all land on ONE surface or the mask visibly
    /// tears (issue #84). Same writer as everything else this window says, including on the rich path, so the
    /// prompt and the narration around it cannot be reordered by two different write paths.
    ///
    /// The key loop itself stays in <see cref="ApproverConsole"/>: it owns the <c>ReadKey</c> interplay this
    /// surface exists to serve, and its keystroke contract is what the pty tests drive.</summary>
    public PromptWrites Prompt => field ??= new PromptWrites(_plain);

    /// <summary>Raw writes on one window's prompt surface. One instance per window, by design: the question,
    /// the echo and the redraws are one interaction.</summary>
    internal sealed class PromptWrites(TextWriter surface)
    {
        /// <summary>The question, exactly as given, with no newline — a key answers it, not Enter. Also what
        /// shows the <c>*</c> of a masked password and the <c>\b \b</c> that erases one.</summary>
        public void Write(string text) => surface.Write(text);

        /// <summary>Ends the line a key was typed on, or writes a bare line break.</summary>
        public void WriteLine(string text = "") => surface.WriteLine(text);
    }

    // ---------- content lines ----------

    /// <summary>A content line. Plain mode writes the text verbatim — color is
    /// decoration, never content, so these calls are byte-safe everywhere.</summary>
    public void Line(string text = "", Tone tone = Tone.Text)
    {
        if (_ansi is null)
        {
            _plain.WriteLine(text);
            return;
        }
        WriteLine(Tint(text, tone));
    }

    /// <summary>One line built from separately-toned spans (a banner where only one
    /// phrase is emphasized). Plain: the concatenated text, exact bytes.</summary>
    public void Segments(params (string Text, Tone Tone)[] parts)
    {
        if (_ansi is null)
        {
            _plain.Write(string.Concat(parts.Select(p => p.Text)));
            _plain.WriteLine();
            return;
        }
        WriteLine(string.Concat(parts.Select(p => Tint(p.Text, p.Tone))));
    }

    /// <summary>A key/value row in the status shape. Plain: exactly today's
    /// `key&lt;padding&gt;: value` bytes. Rich: muted key, tinted value - padding is a
    /// plain-alignment device, not something a themed terminal needs.</summary>
    public void Kv(string key, string value, int pad, Tone valueTone = Tone.Text)
    {
        if (_ansi is null)
        {
            var k = key.Length >= pad ? key : key.PadRight(pad);
            _plain.WriteLine($"{k}: {value}");
            return;
        }
        WriteLine($"{Tint(key, Tone.Muted)} {Tint(":", Tone.Faint)} {Tint(value, valueTone)}");
    }

    /// <summary>A list item under a count line (staged entries). Plain: the exact
    /// `  - item` bytes of today's output.</summary>
    public void Item(string text, Tone tone = Tone.Text)
    {
        if (_ansi is null)
        {
            _plain.WriteLine($"  - {text}");
            return;
        }
        WriteLine($"{Tint("•", Tone.Faint)} {Tint(text, tone)}");
    }

    // ---------- structure ----------

    /// <summary>A titled group of content, drawn as one square-cornered card on the rich
    /// path; plain: writes nothing — the rows alone are today's whole output. Disposing
    /// closes the card and hands the pen back to the card it was opened inside, so a card
    /// inside a card nests: the inner one becomes a child of the outer one, and the rows
    /// written after it stay inside the outer card. No shipped surface nests today, but the
    /// API accepts it, and an accepted call that renders in the wrong order is the kind of
    /// defect that never announces itself.</summary>
    public SectionScope Section(string title) => new(this, title);

    internal sealed class SectionScope : IDisposable
    {
        private readonly ConsoleUi _ui;
        private readonly string _title;
        private readonly List<IRenderable>? _children;

        /// <summary>The card this one was opened inside (null at the top level). Captured because
        /// Dispose must resume that one, not clear the collection: dropping it to null printed every
        /// later row loose — below the inner card, outside both — and drew the outer card last,
        /// holding only what came before the inner one.</summary>
        private readonly List<IRenderable>? _outer;

        internal SectionScope(ConsoleUi ui, string title)
        {
            _ui = ui;
            _title = title;
            if (ui._ansi is null) return; // plain path: no children, nothing collected, not one byte moves
            _outer = ui._collecting;
            _children = [];
            ui._collecting = _children;
        }

        public void Kv(string key, string value, int pad, Tone valueTone = Tone.Text) => _ui.Kv(key, value, pad, valueTone);
        public void Item(string text, Tone tone = Tone.Text) => _ui.Item(text, tone);
        public void Line(string text = "", Tone tone = Tone.Text) => _ui.Line(text, tone);
        public void Hint(string text) => _ui.Hint(text);

        public void Dispose()
        {
            if (_children is null) return;
            // Back to the enclosing card BEFORE drawing this one: that is what makes the panel a child
            // of the outer card instead of a block printed after it.
            _ui._collecting = _outer;
            var panel = new Panel(new Rows(_children))
            {
                Header = new PanelHeader(Tint(_title, Tone.AccentStructural)),
                Border = BoxBorder.Square,
                Expand = false,
            };
            _ui.Write(panel);
        }
    }

    /// <summary>The merge dry-run. Plain: exactly today's bytes — one WriteLine of the
    /// lines joined with "\n" (not per-line newlines). Rich: read as a diff —
    /// additions and removals get +/- markers and color, so the approver sees exactly
    /// what will move before typing a password.</summary>
    public void Diff(IEnumerable<string> rawLines)
    {
        if (_ansi is null)
        {
            _plain.WriteLine(string.Join('\n', rawLines));
            return;
        }
        foreach (var line in rawLines)
        {
            var (marker, tone) = ClassifyDiff(line);
            WriteLine(Tint($"{marker}{line}", tone));
        }
    }

    private static (string Marker, Tone Tone) ClassifyDiff(string line)
    {
        var t = line.TrimStart();
        if (t.StartsWith("Added", StringComparison.OrdinalIgnoreCase) ||
            t.StartsWith("Creating", StringComparison.OrdinalIgnoreCase) ||
            t.StartsWith("Created", StringComparison.OrdinalIgnoreCase))
            return ("+ ", Tone.Added);
        if (t.StartsWith("Removed", StringComparison.OrdinalIgnoreCase) ||
            t.StartsWith("Deleted", StringComparison.OrdinalIgnoreCase))
            return ("- ", Tone.Removed);
        if (t.Contains("Border", StringComparison.OrdinalIgnoreCase))
            return ("  ", Tone.AccentStructural); // keepassxc merge "Border" conflicts are structural, not +/-
        return ("  ", Tone.Muted);
    }

    /// <summary>A bordered square-cornered box for a decision step (confirm / password) —
    /// the same frame as the section cards. Plain: a no-op — the surface still passes its
    /// exact prompt text to <see cref="ApproverConsole"/>, so the byte stream and the
    /// masked-read contract are untouched.
    ///
    /// <paramref name="says"/> is somebody else's sentence, shown above the question and labelled for
    /// what it is (#91): the agent's stated reason for asking. The question and its key line stay the
    /// thing being answered; a claim is attributed, never merged into the window's own wording.</summary>
    public void PromptBox(string question, string hint = "", string says = "")
    {
        if (_ansi is null) return;
        var items = new List<IRenderable>();
        if (says.Length > 0) items.Add(new SpectreMarkup(Tint("agent says : " + says, Tone.Text)));
        items.Add(new SpectreMarkup(Tint(question, Tone.Accent)));
        if (hint.Length > 0) items.Add(new SpectreMarkup(Tint(hint, Tone.Faint)));
        var panel = new Panel(new Rows(items)) { Border = BoxBorder.Square, Expand = false };
        Write(panel);
    }

    /// <summary>A faint footer hint line (key hints, remedies). Rich only — plain
    /// output never grew hint lines, and plain stays byte-exact.</summary>
    public void Hint(string text)
    {
        if (_ansi is null) return;
        WriteLine(Tint(text, Tone.Faint));
    }

    /// <summary>An aligned table (audit records, the promote manifest). Rich only —
    /// the plain call sites keep writing their own today-verbatim lines.</summary>
    public void Table(string[] columns, IReadOnlyList<string[]> rows, IReadOnlyList<Tone>? rowTones = null)
    {
        if (_ansi is null) return;
        var table = new Table { Border = TableBorder.Square };
        foreach (var col in columns)
            _ = table.AddColumn(new TableColumn(new SpectreMarkup(Tint(col, Tone.AccentStructural))) { NoWrap = true });
        for (var i = 0; i < rows.Count; i++)
        {
            var tone = rowTones is not null && i < rowTones.Count ? rowTones[i] : Tone.Text;
            _ = table.AddRow(rows[i].Select(c => (IRenderable)new SpectreMarkup(Tint(c, tone))).ToArray());
        }
        Write(table);
    }

    // ---------- markup plumbing ----------

    /// <summary>Theme color over escaped content — values are never markup.</summary>
    private static string Tint(string plain, Tone tone)
        => $"[{Theme.Current.For(tone).ToMarkup()}]{SpectreMarkup.Escape(plain)}[/]";

    /// <summary>Line-level rich output: markup text rendered WITH its line terminator.
    /// (Spectre's bare Write(renderable) never ends a line — mixing those up joins the
    /// output.) Inside an open card the markup line is collected instead, and the card
    /// renders as one block when the section closes.</summary>
    private void WriteLine(string markup)
    {
        if (_collecting is not null)
        {
            _collecting.Add(new SpectreMarkup(markup));
            return;
        }
        _ansi!.MarkupLine(markup);
    }

    /// <summary>Block-level rich output (panels, tables): they terminate themselves.</summary>
    private void Write(IRenderable renderable)
    {
        if (_collecting is not null) _collecting.Add(renderable);
        else _ansi!.Write(renderable);
    }
}
