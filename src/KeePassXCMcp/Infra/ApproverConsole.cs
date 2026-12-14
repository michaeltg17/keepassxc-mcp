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

    /// <summary>A one-keystroke decision for a clipboard copy (SPEC.md INV-G). The wording of the
    /// prompt decides what Enter and 'y' mean; the caller maps them.</summary>
    public enum Consent { Once, Session, Denied, NoAnswer }

    /// <summary>Asks the human once, in this window, and waits at most <paramref name="timeout"/>.
    ///
    /// A real terminal: ONE key, no line editing and nothing left to type — Enter for the first
    /// option, 'y' for the second, any other key to refuse. A timed wait, because a copy request
    /// arrives while the human may be somewhere else entirely, and a reader session that waits
    /// forever answers nothing at all (not even the reads).
    /// Redirected stdin (tests/automation only): one line instead — empty = the first option,
    /// "y" = the second, any other text = refuse, closed input = no answer.</summary>
    public static Consent ReadConsent(string prompt, TimeSpan timeout)
    {
        if (Console.IsInputRedirected)
        {
            // ReadLine is blocking, so the timeout is a race, not a cancel: a late answer from a
            // test would land in the buffer and be read by whatever prompt comes next.
            var read = Task.Run(Console.In.ReadLine);
            if (!read.Wait(timeout)) return Consent.NoAnswer;
            var line = read.IsCompletedSuccessfully ? read.Result : null;
            Console.Error.WriteLine();
            if (line is null) return Consent.NoAnswer;
            var answer = line.Trim();
            if (answer.Length == 0) return Consent.Once;
            return answer.Equals("y", StringComparison.OrdinalIgnoreCase) ? Consent.Session : Consent.Denied;
        }

        Console.Error.Write(prompt);
        var deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            try
            {
                if (Console.KeyAvailable)
                {
                    var key = Console.ReadKey(intercept: true);
                    Console.Error.WriteLine();
                    if (key.Key == ConsoleKey.Enter) return Consent.Once;
                    return key.KeyChar is 'y' or 'Y' ? Consent.Session : Consent.Denied;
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
