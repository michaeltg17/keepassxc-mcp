namespace KeePassXC.MCP.Infra;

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
/// Deliberately NOT part of <see cref="ApproverConsole" />: that class is the raw stdin / masked-echo
/// layer and knows nothing about config, file hashing or <see cref="ConsoleUi" />. This class is the
/// layer above it — it composes <see cref="ApproverConsole.WaitEnter" /> rather than joining it.</summary>
internal static class HumanWindow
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
            var (selfSha, selfSize) = await Hashing.Sha256FileAsync(self, ct).ConfigureAwait(false);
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
        ApproverConsole.WaitEnter(ui, ui.Rich ? "" : enterPrompt);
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

    /// <summary>The words both windows ask the master password with — identical on purpose, because the
    /// question is the same question ("which vault am I unlocking, and how is it hidden?"). Only the
    /// hint inside the prompt card differs, and the caller supplies it: a promote window says nothing is
    /// written until a password passes, a reader window says unlocking reads only.</summary>
    public const string MainVaultPasswordPrompt = "Master password for the main vault (input hidden): ";

    /// <summary>Asks for the main-vault password and checks every typed answer against the vault, in one
    /// loop, until a password passes or the window's input ends. Both human windows go through here; what
    /// stays in each caller is its own credential check (<paramref name="verifyAsync"/>) and its own
    /// words for "the terminal went away", which are honestly different: a promote run keeps staging and
    /// the request, a read session just closes.
    ///
    /// Asking and verifying stay in the SAME loop on purpose. The check is a read-only call against the
    /// current main vault (a <c>merge --dry-run</c>, an <c>ls</c>), so it is simultaneously the credential
    /// probe and the work the human is about to review: nothing touches the main vault until a typed
    /// password has passed it, and a retry re-checks against a vault that may have changed in between. A
    /// separate "collect the password" step would break that, which is why this method owns both halves
    /// rather than just the prompt.
    ///
    /// There is no attempt count, no budget and no give-up of its own (#66): an empty answer (an
    /// accidental Enter or Esc) is reported and costs nothing, because it is never tried against the vault;
    /// a wrong one is reported with its redacted reason and the same prompt comes back. Ctrl+C does not
    /// reach this method — the signal handlers in the verb files own it (<c>Cli/PromoteCommand.cs</c>
    /// exits 130, <c>Cli/ReaderVerb.cs</c> exits 0), so nothing here tries to observe it either, and no
    /// <c>CancellationToken</c> is taken: a
    /// blocked masked read cannot be cancelled mid-keystroke, and passing a token this loop could not act
    /// on would be a parameter that only looks like a guarantee.</summary>
    public static async Task<MainVaultPromptResult> TryMainVaultPasswordAsync(
        ConsoleUi ui, VaultConfig cfg, string richHint, Func<string, Task<CliResult>> verifyAsync)
    {
        while (true)
        {
            ui.PromptBox(MainVaultPasswordPrompt, richHint);
            var entered = ApproverConsole.ReadPassword(ui, ui.Rich ? "" : MainVaultPasswordPrompt);
            if (entered is null)
                return new MainVaultPromptResult.InputClosed();

            if (entered.Length == 0)
            {
                // Not tried against the vault (it would be a wasted unlock), and it spends nothing: there
                // is no budget to run out of. This is the accidental-Enter case the old cap punished.
                ui.Line("Empty password — not tried against the vault.", Tone.Warning);
                continue;
            }

            var probe = await verifyAsync(entered).ConfigureAwait(false);
            if (probe.Success)
                return new MainVaultPromptResult.Accepted(entered, probe);

            // The same words in both windows, because what a person needs is the fact and the reason:
            // this answer was tried, it was refused, and the reason is redacted so nothing the vault
            // knows reaches the screen.
            ui.Line("Attempt failed: " + Redact.Apply(probe.FailureSummary, cfg.KnownSecrets), Tone.Error);
        }
    }
}

/// <summary>How the main-vault password prompt ended: a password the calling mode's own credential check
/// accepted, or the window's input ending first. Two cases, not three (#66) — the prompt does not run out
/// of attempts, and Ctrl+C is handled outside it.
///
/// <c>closed</c> is what makes that sentence checkable rather than a review note. Measured on the pinned
/// SDK (11.0.101, no preview flag): with this base open, a consumer that handles exactly these two cases
/// and writes no default arm is warned (CS8509, not exhaustive); with it closed, that same consumer
/// compiles clean - and adding a third kind anywhere in the program makes it warn again, naming the
/// newcomer. A switch statement is not believed to be closed by its arms alone (CS0161), which is why the
/// two consumers of this result keep their guard clauses rather than pretending to enumerate the set.
/// Such a hierarchy is implicitly abstract: <c>closed abstract</c> and <c>closed sealed</c> are both
/// errors (CS9384, CS9381).</summary>
internal closed record MainVaultPromptResult
{
    /// <summary>A typed password passed the check. <paramref name="LastProbe"/> is that passing result —
    /// for <c>promote</c> it is the dry-run diff the human reviews next, so the probe is never run twice.</summary>
    internal sealed record Accepted(string Password, CliResult LastProbe) : MainVaultPromptResult;

    /// <summary>The window's input ended while the password was being asked for (a terminal that went away).
    /// Nothing was read from or written to the main vault; the mode maps this to its own clean no-op.</summary>
    internal sealed record InputClosed : MainVaultPromptResult;
}
