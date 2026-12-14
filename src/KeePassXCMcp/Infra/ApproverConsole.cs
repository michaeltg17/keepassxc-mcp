using System.Text;

namespace KeePassXCMcp.Infra;

/// <summary>Terminal interaction for the human approver (`promote` mode).
/// Password is read with echo OFF via a masked Console.ReadKey loop.
/// When stdin is redirected (automation/tests only) it falls back to a plain line read —
/// masking is only meaningful — and only possible — in a real terminal.</summary>
public static class ApproverConsole
{
    public static bool Confirm(string prompt)
    {
        Console.Error.Write(prompt);
        var answer = Console.ReadLine();
        return answer is not null && answer.Trim().Equals("y", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Interactive gate: nothing proceeds in a real terminal until the human
    /// presses Enter there. Skipped when stdin is redirected (tests/automation only).</summary>
    public static void WaitEnter(string prompt)
    {
        if (Console.IsInputRedirected) return;
        Console.Error.Write(prompt);
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter)
            {
                Console.Error.WriteLine();
                return;
            }
        }
    }

    /// <summary>A one-keystroke decision for a clipboard copy (SPEC.md INV-G). The keys are fixed:
    /// <c>y</c> = yes, this one copy · <c>a</c> = yes for the whole session · <c>n</c> = no.
    /// Anything else does NOTHING — it is not an answer, the question stays open, and the human is
    /// told so. A key that refused by accident (Enter, Esc, a stray letter) would otherwise record a
    /// decision nobody meant to make, and a refusal is sticky by design.</summary>
    public enum Consent { Once, Session, Denied, NoAnswer }

    /// <summary>Asks the human once, in this window, and waits at most <paramref name="timeout"/>.
    ///
    /// A real terminal: ONE key, no line editing and nothing left to type — <c>y</c>, <c>a</c> or
    /// <c>n</c>; any other key is ignored and the question stays open. A timed wait, because a copy
    /// request arrives while the human may be somewhere else entirely, and a reader session that
    /// waits forever answers nothing at all (not even the reads).
    /// Redirected stdin (tests/automation only): one line per attempt, same three answers; any other
    /// line is ignored the same way, and closed input = nobody answered.
    /// <paramref name="repeatHint"/> is the one-line key reminder re-shown after a key that was not
    /// an answer — silence there would read as if the key had been accepted.</summary>
    public static Consent ReadConsent(string prompt, string repeatHint, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;

        if (Console.IsInputRedirected)
        {
            while (true)
            {
                // ReadLine is blocking, so the timeout is a race, not a cancel: a late answer from a
                // test would land in the buffer and be read by whatever prompt comes next.
                var left = deadline - DateTime.UtcNow;
                if (left.TotalMilliseconds <= 0) return Consent.NoAnswer;
                var read = Task.Run(Console.In.ReadLine);
                if (!read.Wait(left)) return Consent.NoAnswer;
                var line = read.IsCompletedSuccessfully ? read.Result : null;
                if (line is null)
                {
                    Console.Error.WriteLine();
                    return Consent.NoAnswer;
                }
                var answer = line.Trim().ToLowerInvariant();
                switch (answer)
                {
                    case "y": return Consent.Once;
                    case "a": return Consent.Session;
                    case "n": return Consent.Denied;
                    default:
                        Console.Error.WriteLine($"  '{answer}' is not an answer — nothing was recorded.");
                        Console.Error.WriteLine(repeatHint);
                        break;
                }
            }
        }

        Console.Error.Write(prompt);
        while (DateTime.UtcNow < deadline)
        {
            try
            {
                if (Console.KeyAvailable)
                {
                    var key = Console.ReadKey(intercept: true);
                    Console.Error.WriteLine();
                    switch (char.ToLowerInvariant(key.KeyChar))
                    {
                        case 'y': return Consent.Once;
                        case 'a': return Consent.Session;
                        case 'n': return Consent.Denied;
                        default:
                            // Named, not shown as a control character: an unnoticed Enter or Esc is
                            // exactly the accident this branch exists for.
                            var pressed = char.IsControl(key.KeyChar) ? key.Key.ToString() : $"'{key.KeyChar}'";
                            Console.Error.WriteLine($"  {pressed} is not an answer — nothing was recorded, the question is still open.");
                            Console.Error.Write(repeatHint);
                            break;
                    }
                }
            }
            catch (InvalidOperationException)
            {
                return Consent.NoAnswer; // no console attached (window closed, or a redirected handle)
            }
            Thread.Sleep(100);
        }
        Console.Error.WriteLine();
        return Consent.NoAnswer;
    }

    /// <summary>Reads a password; null when stdin is closed (EOF — automation/tests only,
    /// a real terminal ends interaction via Enter/Esc/Ctrl+C instead).</summary>
    public static string? ReadPassword(string prompt)
    {
        Console.Error.Write(prompt);
        if (Console.IsInputRedirected)
        {
            var line = Console.ReadLine();
            Console.Error.WriteLine();
            return line;
        }

        var sb = new StringBuilder();
        while (true)
        {
            var key = Console.ReadKey(intercept: true);
            switch (key.Key)
            {
                case ConsoleKey.Enter:
                    Console.Error.WriteLine();
                    return sb.ToString();
                case ConsoleKey.Backspace:
                    if (sb.Length > 0)
                    {
                        sb.Length--;
                        Console.Error.Write("\b \b");
                    }
                    break;
                case ConsoleKey.Escape:
                    Console.Error.WriteLine();
                    return "";
                default:
                    if (!char.IsControl(key.KeyChar))
                    {
                        sb.Append(key.KeyChar);
                        Console.Error.Write('*');
                    }
                    break;
            }
        }
    }
}
