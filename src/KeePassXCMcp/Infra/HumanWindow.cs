namespace KeePassXCMcp.Infra;

/// <summary>The part of a human-facing window (`promote`, `reader`) that exists before any vault is
/// touched: what this executable is, and which vault it is about to speak for.
///
/// Both modes open this way, with the same words, because the promise is the same: the person at the
/// keyboard is about to type the master password, and they should be able to check WHICH program is
/// asking and WHICH vault it will open first. That shared promise was two copies of the same eleven
/// lines, which is how it started drifting — one mode gained an emphasis, the other didn't.
///
/// The wording stays with the mode. Each method takes its text as an argument on purpose: a promote
/// window says "begin the review (nothing has been read or merged)", a reader window says "begin
/// (nothing has been read yet)" and lists what a read session can never do. Only the shape — banner,
/// gate, vault identity — is shared, so a mode can be honest in its own words without forking the
/// identity check that makes the words worth reading.
///
/// Deliberately NOT part of <see cref="ApproverConsole">: that class is the raw stdin / masked-echo
/// layer and knows nothing about config, file hashing or <see cref="ConsoleUi">. This class is the
/// layer above it — it composes <see cref="ApproverConsole.WaitEnter"> rather than joining it.</summary>
public static class HumanWindow
{
    /// <summary>Who is speaking: the title line for this mode, then this executable's own path, version
    /// and sha256. The hash is the point of the block — a person who was told to trust this window can
    /// compare the bytes before they type a password into it. A self-path the OS did not give us, or a
    /// file that is not there (a deleted binary while the process still runs), prints the path line and
    /// no hash line rather than a hash that would be a guess.</summary>
    public static async Task PrintIdentityBannerAsync(ConsoleUi ui, string title, CancellationToken ct)
    {
        ui.Line(title, Tone.AccentStructural);
        var self = Environment.ProcessPath ?? "";
        ui.Line($"this executable : {self} (v{AppInfo.Version})", Tone.Muted);
        if (self.Length > 0 && File.Exists(self))
        {
            var (selfSha, selfSize) = await Hashing.Sha256FileAsync(self, ct);
            ui.Segments(
                ($"  its sha256    : {selfSha} ({selfSize} B) — ", Tone.Muted),
                ("verify before typing any password", Tone.Accent));
        }
    }

    /// <summary>The gate: nothing is read from any vault until the human presses Enter in this window.
    /// <paramref name="richHint"/> is the small line inside the prompt card (on a plain stream only the
    /// prompt itself is printed) — both say the same thing, because the gate is only a gate if the
    /// person can see that nothing has happened yet.</summary>
    public static void WaitForGoAhead(ConsoleUi ui, string enterPrompt, string richHint)
    {
        ui.PromptBox(enterPrompt, richHint);
        ApproverConsole.WaitEnter(ui.Rich ? "" : enterPrompt);
    }

    /// <summary>Which vault this window is about to open, and how it will be unlocked. The staging file
    /// is named only by the mode that writes to it (<paramref name="includeStaging"/>): a read session
    /// has no staging vault in its contract, and naming one there would promise a file it never opens.</summary>
    public static void ShowVaultIdentity(ConsoleUi ui, VaultConfig cfg, bool includeStaging)
    {
        ui.Line($"main vault : {cfg.MainVaultPath}" + (cfg.MainHasKeyfile ? " (+ keyfile)" : " (password only)"), Tone.Muted);
        if (includeStaging)
            ui.Line($"staging    : {cfg.StagingVaultPath}", Tone.Muted);
    }
}
