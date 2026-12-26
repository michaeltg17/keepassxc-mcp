using System.Text;

namespace KeePassXC.MCP.Infra;

/// <summary>Terminal interaction for the two human-facing modes (`promote`, `reader`).
///
/// ONE way to answer anything here: a keystroke in a real terminal. There is deliberately no
/// second, line-based flow for a piped stdin — the modes that prompt refuse a pipe before they
/// get here (`Cli/Preflight.HumanAtATerminal`, called by `Cli/PromoteCommand.cs` and
/// `Cli/ReaderVerb.cs`). That is a stance, not a limitation: the master password and a copy
/// permission are things a human types, and a silent fallback that accepted them from a pipe
/// would let a script answer for the human. It also keeps the window honest about what it
/// accepts — the key line it shows IS the interface, in production and in the tests alike
/// (`tests/KeePassXC.MCP.Tests/PtyTerminal.cs` drives the same keystrokes).
///
/// The password is read with echo OFF in a masked ReadKey loop: masking is only meaningful,
/// and only possible, in a real terminal.
///
/// Every word here is written on the window's own surface — `ConsoleUi.ForHuman()`'s
/// <see cref="ConsoleUi.Prompt" />, passed in by the caller that owns the window (#84). This file opens no
/// stream of its own: a question, the <c>*</c> echo of a masked password and the <c>\b \b</c> that
/// erases one are ONE interaction, and they only hold together while they land on the same writer the
/// banner and the diff are landing on. Reading the key stays here (this is the keystroke contract the pty
/// tests drive); naming the channel is ConsoleUi's job.</summary>
internal static class ApproverConsole
{
    /// <summary>The yes/no gate before a merge: ONE key. Only <c>y</c> says yes. <c>n</c>, Enter,
    /// Esc or any other key means no — nobody gets a yes they did not press.</summary>
    public static bool Confirm(ConsoleUi ui, string prompt)
    {
        var window = ui.Prompt;
        window.Write(prompt);
        try
        {
            var key = Console.ReadKey(intercept: true);
            window.WriteLine();
            return char.ToLowerInvariant(key.KeyChar) == 'y';
        }
        catch (InvalidOperationException)
        {
            window.WriteLine();
            return false; // the window is gone: nobody said yes
        }
    }

    /// <summary>Interactive gate: nothing proceeds until the human presses Enter in this window.
    /// Every other key is ignored on purpose — the gate exists so that reading the banner comes
    /// before anything is read from the vault.</summary>
    public static void WaitEnter(ConsoleUi ui, string prompt)
    {
        var window = ui.Prompt;
        window.Write(prompt);
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter)
            {
                window.WriteLine();
                return;
            }
        }
    }

    /// <summary>A one-keystroke decision for a clipboard copy (SPEC.md INV-G). The keys are fixed:
    /// <c>y</c> = yes, this one copy · <c>a</c> = yes for the whole session · <c>n</c> = no.
    /// Anything else does NOTHING — it is not an answer, the question stays open, and the human is
    /// told so. A key that refused by accident (Enter, Esc, a stray letter) would otherwise record a
    /// decision nobody meant to make, and a refusal is sticky by design.</summary>
    internal enum Consent { Once, Session, Denied, NoAnswer }

    /// <summary>The decision table, kept in ONE place: <c>y</c>, <c>a</c>, <c>n</c> decide, anything
    /// else decides nothing. A key that is not an answer (Enter, Esc, a stray letter) must never
    /// record a decision, and a refusal is sticky, so a silent extra rule here could cost a real
    /// human a copy they did not agree to.</summary>
    private static Consent Decide(char key) => char.ToLowerInvariant(key) switch
    {
        'y' => Consent.Once,
        'a' => Consent.Session,
        'n' => Consent.Denied,
        _ => Consent.NoAnswer,
    };

    /// <summary>Asks the human once, in this window, and waits at most <paramref name="timeout"/>.
    ///
    /// ONE key, no line editing and nothing left to type — <c>y</c>, <c>a</c> or <c>n</c>; any
    /// other key is ignored and the question stays open. A timed wait, because a copy request
    /// arrives while the human may be somewhere else entirely, and a reader session that waits
    /// forever answers nothing at all (not even the reads).
    /// <paramref name="repeatHint"/> is the one-line key reminder re-shown after a key that was not
    /// an answer — silence there would read as if the key had been accepted.
    ///
    /// <paramref name="onIdle"/> runs on every tick that finds no key waiting. That is not a convenience
    /// hook: while this method is parked, the caller's whole session is parked with it (one thread, one
    /// request at a time), so this is the ONLY place anything else can be noticed until the human answers.
    /// The reader uses it for a clipboard copy whose deadline passes during the question — the window
    /// promises to say "cleared" when the clipboard went empty, and a clear reported after the answer is a
    /// record that misstates how long a password sat there.</summary>
    public static Consent ReadConsent(ConsoleUi ui, string prompt, string repeatHint, TimeSpan timeout, Action? onIdle = null)
    {
        var deadline = DateTime.UtcNow + timeout;

        var window = ui.Prompt;
        window.Write(prompt);
        while (DateTime.UtcNow < deadline)
        {
            try
            {
                if (Console.KeyAvailable)
                {
                    var key = Console.ReadKey(intercept: true);
                    window.WriteLine();
                    switch (Decide(key.KeyChar))
                    {
                        case Consent.Once: return Consent.Once;
                        case Consent.Session: return Consent.Session;
                        case Consent.Denied: return Consent.Denied;
                        // The fourth thing Decide can return, and the only one left: a key that is not an
                        // answer. The catch-all beside it is for an impossible value of the enum itself.
                        case Consent.NoAnswer:
                        default:
                            // Named, not shown as a control character: an unnoticed Enter or Esc is
                            // exactly the accident this branch exists for.
                            var pressed = char.IsControl(key.KeyChar) ? key.Key.ToString() : $"'{key.KeyChar}'";
                            window.WriteLine($"  {pressed} is not an answer — nothing was recorded, the question is still open.");
                            window.Write(repeatHint);
                            break;
                    }
                }
                else
                {
                    // Nothing was pressed, so this tick is idle: the session gets its one chance to notice
                    // what happened while the question was open. Idempotent by contract — the caller reaps
                    // the same way it does between requests.
                    onIdle?.Invoke();
                }
            }
            catch (InvalidOperationException)
            {
                return Consent.NoAnswer; // no console attached (the window was closed mid-question)
            }
            Thread.Sleep(100);
        }
        window.WriteLine();
        return Consent.NoAnswer;
    }

    /// <summary>Reads a password, masked, one key at a time: Enter submits, Backspace corrects, Esc
    /// gives an empty answer. Null only when the terminal goes away mid-typing — the window was
    /// closed, so nobody typed anything; the caller treats that as "no password", never as a guess.</summary>
    public static string? ReadPassword(ConsoleUi ui, string prompt)
    {
        var window = ui.Prompt;
        window.Write(prompt);
        var sb = new StringBuilder();
        while (true)
        {
            try
            {
                var key = Console.ReadKey(intercept: true);
                switch (key.Key)
                {
                    case ConsoleKey.Enter:
                        window.WriteLine();
                        return sb.ToString();
                    case ConsoleKey.Backspace:
                        if (sb.Length > 0)
                        {
                            sb.Length--;
                            window.Write("\b \b"); // the mask's own erase, on the surface the mask was drawn on
                        }
                        break;
                    case ConsoleKey.Escape:
                        window.WriteLine();
                        return "";
                    default:
                        if (!char.IsControl(key.KeyChar))
                        {
                            sb.Append(key.KeyChar);
                            window.Write("*"); // the echo is a fixed glyph: what a person sees says nothing about the value
                        }
                        break;
                }
            }
            catch (InvalidOperationException)
            {
                window.WriteLine();
                return null; // the window is gone
            }
        }
    }
}
