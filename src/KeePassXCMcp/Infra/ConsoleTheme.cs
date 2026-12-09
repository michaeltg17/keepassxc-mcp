using Spectre.Console;

namespace KeePassXCMcp.Infra;

/// <summary>Semantic roles for human-facing console output — named after what a piece of
/// output MEANS, never after a color. Surfaces pick a role; the single theme (see
/// <see cref="Theme"/>) decides the color. There is no theme selection: one palette,
/// always.</summary>
public enum Tone
{
    /// <summary>Primary content: paths, values, result text.</summary>
    Text,
    /// <summary>Keys, labels, secondary wording.</summary>
    Muted,
    /// <summary>Hints, footers, "you can safely ignore this" lines.</summary>
    Faint,
    /// <summary>Box borders and rules.</summary>
    Border,
    /// <summary>Interactive / emphasized: prompts, options, things you should act on.</summary>
    Accent,
    /// <summary>Structural markers: section titles, table headers, diff hunk context.</summary>
    AccentStructural,
    /// <summary>Diff additions.</summary>
    Added,
    /// <summary>Diff removals.</summary>
    Removed,
    /// <summary>Successful outcomes (✓).</summary>
    Success,
    /// <summary>Warnings that do not stop the flow (⚠), and safety notices like [REDACTED].</summary>
    Warning,
    /// <summary>Errors and refusals (✗).</summary>
    Error,
}

/// <summary>One palette over the semantic roles. Colors are given as hex so the theme
/// looks the same across terminals; Spectre degrades them automatically on weak ones.
/// Layout is not themed: sections and decision prompts are always drawn as
/// square-cornered cards on the rich path.</summary>
public sealed record ConsoleTheme(
    Color Text, Color Muted, Color Faint, Color Border,
    Color Accent, Color AccentStructural,
    Color Added, Color Removed, Color Success, Color Warning, Color Error)
{
    public Color For(Tone tone) => tone switch
    {
        Tone.Text => Text,
        Tone.Muted => Muted,
        Tone.Faint => Faint,
        Tone.Border => Border,
        Tone.Accent => Accent,
        Tone.AccentStructural => AccentStructural,
        Tone.Added => Added,
        Tone.Removed => Removed,
        Tone.Success => Success,
        Tone.Warning => Warning,
        Tone.Error => Error,
        _ => Text,
    };
}

/// <summary>The ONE theme — grey hierarchy with near-white values, muted keys and faint
/// hints; purple for structure; warm orange reserved for things the human acts on;
/// clear orange for warnings and safety notices. A config that still carries an old
/// "consoleTheme" key simply has it ignored.</summary>
public static class Theme
{
    public static ConsoleTheme Current { get; } = new(
        Text: Color.FromHex("#E4E4E4"), Muted: Color.FromHex("#A0A0A0"), Faint: Color.FromHex("#6A6A6A"),
        Border: Color.FromHex("#585858"),
        Accent: Color.FromHex("#D75F00"), AccentStructural: Color.FromHex("#AF5FD7"),
        Added: Color.FromHex("#5FD75F"), Removed: Color.FromHex("#D75F5F"),
        Success: Color.FromHex("#5FD75F"), Warning: Color.FromHex("#FFAF5F"), Error: Color.FromHex("#D75F5F"));
}
