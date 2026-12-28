namespace KeePassXC.MCP.Infra;

/// <summary>
/// The HUMAN side (`keepassxc-mcp promote`), run in a real terminal. This is the ONLY
/// code path in the whole product that ever touches the main vault password — and it goes
/// from the masked console prompt straight into keepassxc-cli's stdin. The agent side
/// (MCP stdio server) can neither see, request, nor receive it.
///
/// The run itself lives in <see cref="PromotionRun"/>, one named phase per step; this type is the entry
/// point and the exit-code contract, which is what the rest of the program and the tests speak to. Keeping
/// <see cref="RunAsync"/> a one-line facade is the whole point: nothing outside has to know that the
/// phases have names now.
/// </summary>
internal static class Promoter
{
    /// <summary>The documented exit-code contract of `keepassxc-mcp promote` (see the wiki
    /// "Refusals are no-ops" table). Everything internal speaks this type; ints appear only
    /// at the OS process boundary. (`promote` with an unreadable config exits 2 from
    /// `Cli/Preflight.LoadOrNull` like every other mode — a usage error, outside this contract.)</summary>
    internal enum Exit
    {
        /// <summary>Merged, verified, staging flushed, request cleared.</summary>
        Ok = 0,
        /// <summary>Error: no request, CLI/merge failure, or post-merge verification problems. (A
        /// password that does not match is not an error: the prompt asks again — #66.)</summary>
        Error = 1,
        /// <summary>The human denied or the input closed (EOF) — a clean no-op.</summary>
        Denied = 2,
        /// <summary>Ctrl+C at a terminal prompt.</summary>
        Cancelled = 130,
    }

    /// <summary>Runs one promote in a human window and returns the exit code above. See
    /// <see cref="PromotionRun"/> for the phases and for what each of them keeps in one scope: the
    /// throwaway merge source, the main-vault password's name, and the state file that is loaded before the
    /// human is asked anything and saved only after a verified merge.</summary>
    public static Task<Exit> RunAsync(VaultConfig cfg, ConfigPaths paths, KeePassXCCli cli, CancellationToken ct = default) =>
        new PromotionRun(cfg, paths, cli).RunAsync(ct);
}
