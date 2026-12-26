using KeePassXC.MCP.Infra;

namespace KeePassXC.MCP.Cli;

/// <summary>`keepassxc-mcp status` — the one screen a person reads before deciding what to do: config (with
/// the staging password redacted by design), staging contents and who is writing them right now, the pending
/// request, whether a reader session
/// is open, the exposure summary, and the last promotion.
///
/// Two things here are promises, not layout: the staging password is printed as `[REDACTED…` and never as a
/// value, and the main vault password is not in config, so this process cannot even see it — the test that
/// pins both also pins the rows a human reads them next to (version, staged entries, the pending request,
/// the idle minutes a reader window will quote). So the rows keep their text and their order, and the
/// rendering is the same ConsoleUi the rest of the CLI uses: piped output is the same content unstyled.
///
/// The one catch in this file is deliberate: an unreachable keepassxc-cli is a row that says so, not a
/// failed command — status is a report about this machine, and a missing CLI is part of the report.</summary>
internal static class StatusCommand
{
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031:Do not catch general exception types", Justification = "status must print even when keepassxc-cli cannot be run, and the probe's failure is shown as the value")]
    internal static int Run()
    {
        if (Preflight.LoadOrNull() is not (var cfg, var paths)) return 2;

        // Same content in the same order always; on a real terminal it arrives as themed
        // cards over the same rows.
        var ui = ConsoleUi.ForScript();
        var cli = new KeePassXCCli(cfg.KeepassxcCliPath);
        var staging = new StagingMaintenance(cli, cfg);

        PrintSetup(ui, cfg, paths, cli);
        PrintStaging(ui, cfg, staging);

        PrintSessions(ui, cfg, paths);
        PrintExposure(ui, paths);
        PrintFlow(ui, cfg, paths);

        ui.Line("main vault password: never in config, never on disk, never in this process - only the interactive `promote` mode reads it from you.", Tone.Faint);
        return 0;
    }

    /// <summary>What this installation is: the config it read, the two vault files it points at, and the
    /// keepassxc-cli it will call. The CLI's own version is part of the report because a broken path or an
    /// incompatible CLI is the most common reason nothing else on this screen works.</summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031:Do not catch general exception types", Justification = "status must print even when keepassxc-cli cannot be run, and the probe's failure is shown as the value")]
    private static void PrintSetup(ConsoleUi ui, VaultConfig cfg, ConfigPaths paths, KeePassXCCli cli)
    {
        using (ui.Section("Setup"))
        {
            ui.Kv("config", paths.ConfigFile, 14);
            ui.Kv("app version", AppInfo.Version, 14);
            ui.Kv("main vault", cfg.MainVaultPath + (cfg.MainHasKeyfile ? " (password + keyfile)" : " (password only)"), 14);
            ui.Kv("staging vault", cfg.StagingVaultPath + (File.Exists(cfg.StagingVaultPath) ? "" : " [not created yet]"), 14);
            ui.Kv("stagingPassword", "[REDACTED — lives in config by design; see SECURITY.md]", 14, Tone.Warning);
            ui.Kv("keepassxc-cli", cfg.KeepassxcCliPath, 14);

            try
            {
                var version = cli.VersionAsync().GetAwaiter().GetResult().StdOut.Trim();
                ui.Kv("cli version", version, 14);
            }
            catch (Exception ex)
            {
                ui.Kv("cli version", $"unreachable ({Redact.Apply(ex.Message, cfg.KnownSecrets)})", 14, Tone.Error);
            }
        }
    }

    /// <summary>Staging is a queue, not a secret: what matters on this screen is whether a session is
    /// writing to it right now, and how much is waiting.</summary>
    private static void PrintStaging(ConsoleUi ui, VaultConfig cfg, StagingMaintenance staging)
    {
        using (ui.Section("Staging"))
        {
            // Which session is writing here, right now (#89): the same claim a refused write names, so a human
            // who sees "staging is in use" in a chat can find out who holds it without asking the agent.
            var claim = StagingClaim.HeldBy(cfg);
            ui.Kv("staging in use", claim is null
                    ? "no - free for the next write (reads never take it)"
                    : $"yes - pid {claim.Pid} running {claim.HeldFor}, since {claim.TakenAtUtc:O}", 14,
                claim is null ? Tone.Muted : Tone.Warning);

            if (File.Exists(cfg.StagingVaultPath))
            {
                var entries = staging.ListEntryPathsAsync().GetAwaiter().GetResult();
                ui.Kv("staged entries", entries.Count.ToString(), 14, entries.Count > 0 ? Tone.Accent : Tone.Muted);
                foreach (var e in entries) ui.Item(e);
            }
        }
    }

    /// <summary>How much of the vault this program has let a model see - the section a person reads before
    /// deciding whether to rotate or dismiss anything (SECURITY.md: exposure is tracked, not assumed).</summary>
    private static void PrintExposure(ConsoleUi ui, ConfigPaths paths)
    {
        var provenance = ProvenanceStore.Load(paths);
        using (ui.Section("Exposure"))
        {
            ui.Kv("provenance", $"{provenance.Records.Count} tracked, {provenance.Exposed.Count} seen-by-model" +
                (provenance.Exposed.Count > 0 ? " (rotate or dismiss — see `keepassxc-mcp audit`)" : ""), 16,
                provenance.Exposed.Count > 0 ? Tone.Warning : Tone.Text);
        }
    }

    /// <summary>What is open on this machine right now: a promotion an agent asked for that nobody has
    /// answered yet, and whether a reader window is serving reads. Both are files beside the config, so this
    /// section says what the files say - including a reader window a crashed session left behind.</summary>
    private static void PrintSessions(ConsoleUi ui, VaultConfig cfg, ConfigPaths paths)
    {
        using (ui.Section("Sessions"))
        {
            var pending = PendingRequest.TryLoad(paths);
            ui.Kv("pending request", pending is null
                    ? "none"
                    : $"{pending.Entries.Count} entries, {pending.Attachments.Count} attachments, requested {pending.RequestedAtUtc:O}", 16,
                pending is null ? Tone.Muted : Tone.Accent);

            if (ReaderProtocol.TryGetLiveSession(paths, out var reader))
                ui.Kv("reader session", $"OPEN (pid {reader.Pid} since {reader.OpenedAtUtc:O}, idle {reader.IdleMinutes} min) - reads only; a clipboard copy needs your OK for that entry", 16, Tone.Success);
            else
                ui.Kv("reader session", "none (start with `keepassxc-mcp reader` - a main-vault READ session; it waits " +
                    $"{cfg.ReaderIdleTimeoutMinutes} min between reads, then closes itself - readerIdleMinutes)", 16, Tone.Muted);
        }
    }

    /// <summary>The promote side of the flow: when the last promotion ran, and whether an agent may open the
    /// approver window at all - the one setting that changes what an agent is allowed to ask a human for.</summary>
    private static void PrintFlow(ConsoleUi ui, VaultConfig cfg, ConfigPaths paths)
    {
        using (ui.Section("Flow"))
        {
            var state = PromoterState.Load(paths);
            ui.Kv("last promote", state.LastPromotedUtc is { } lp
                    ? $"{lp:O} ({state.LastPromotedEntryCount} entries)"
                    : "never", 16);
            ui.Kv("approver window", cfg.AllowApproverWindow
                ? "agent-openable (vault_open_approver / promote-window; disable with \"allowAgentApproverWindow\": false)"
                : "human-only (allowAgentApproverWindow: false)", 16);
        }
    }
}
