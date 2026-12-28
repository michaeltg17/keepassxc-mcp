using System.Text.Json;
using System.Text.Json.Serialization;

namespace KeePassXC.MCP.Infra;

/// <summary>One session's claim on the staging database (#89).
///
/// Two agent sessions are two processes, and keepassxc-cli takes no lock on the database file — it will not,
/// and this program does not bundle kdbx work, so it cannot be made to. Two staging writes in the same moment
/// therefore both exit cleanly and one entry is simply not in the file afterwards: the human was told it was
/// staged. Detecting that after the fact is not possible from the outside, so the order is reversed —
/// <em>claim, then work</em>. The second session gets an answer it can act on ("staging is in use by session
/// N, nothing was changed, try again") instead of a lost entry.
///
/// The claim is a file next to the staging database — not next to the config, because the resource it guards
/// lives wherever <c>stagingVaultPath</c> points — and taking it is <see cref="File.Move(string, string)"/>
/// without overwrite: an atomic test-and-set on both platforms, which is the same primitive this program's
/// atomic writes already use.
///
/// A claim names its holder's pid. A holder that crashed leaves its claim behind, and the only honest way to
/// notice is to ask the operating system whether that process still exists (<see
/// cref="ReaderProtocol.IsProcessAlive"/>) — the same check a reader session's record relies on. A timeout or
/// an mtime would be guessing: a session that is thinking, or a machine that was asleep, both look like a
/// crash to a clock.
///
/// Nothing here is about secrecy. Staging is not a confidentiality boundary (SECURITY.md), and the file holds
/// a pid, a UTC instant, and the name of the operation being run — a label, never an entry value.</summary>
internal static class StagingClaim
{
    /// <summary>Where the claim for a given staging database lives. Named from the resource it guards, the way
    /// the merge source is (<c>…​.merge-source</c>), so there is one place that knows the name.</summary>
    public static string PathFor(string stagingVaultPath) => stagingVaultPath + ".claim";

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    /// <summary>Takes the claim for as long as the returned scope is alive, or returns null when a LIVE session
    /// already holds it — in which case the caller changes nothing and says so.
    ///
    /// Re-entrant for the process that already holds it: a scope nested inside one of our own (a promote that
    /// claims staging and then runs a staging operation) is not a conflict with ourselves, and the inner scope
    /// does not release the outer one.
    ///
    /// <paramref name="heldFor"/> is the operation's own name — <c>vault_stage_entry</c>, <c>promote</c> — and
    /// it is what makes the refusal actionable for the other session.</summary>
    public static Claim? TryTake(VaultConfig cfg, string heldFor)
    {
        var path = PathFor(cfg.StagingVaultPath);
        // A config may name staging by bare file name (a relative path with no directory part), and then the
        // claim belongs beside it in whatever directory this process runs in - the same way keepassxc-cli would
        // resolve that name. So the directory is only made when the path actually has one.
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);

        for (var attempt = 0; attempt < 2; attempt++)
        {
            var tmp = $"{path}.{Environment.ProcessId}.tmp";
            try
            {
                var mine = new ClaimRecord
                {
                    Pid = Environment.ProcessId,
                    HeldFor = heldFor,
                    TakenAtUtc = DateTimeOffset.UtcNow,
                };
                SidecarFiles.WriteAtomic(tmp, JsonSerializer.Serialize(mine, JsonOpts));
                // No overwrite: this is the test AND the set. If the target exists, someone else holds the
                // claim, and the platform decides that without a lock file or a lock we would have to keep.
                File.Move(tmp, path);
                return new Claim(path);
            }
            catch (IOException)
            {
                // Either the claim was taken (the usual case: decide who holds it below) or this path is
                // briefly locked by someone else's write. Both are answered by looking.
                TryDelete(tmp);
                var holder = Read(path);
                if (holder is null) continue; // no claim, or one too damaged to name a holder: take it
                if (holder.Pid == Environment.ProcessId) return new Claim(path, owned: false);
                if (ReaderProtocol.IsProcessAlive(holder.Pid)) return null; // a live session is working

                // A holder that is gone left its claim behind. Drop it and take the claim ourselves - after
                // checking once more that the claim we are deleting is still the dead one, so a session that
                // took the claim a moment ago does not lose it to us.
                if (Read(path) is { } now && ReaderProtocol.IsProcessAlive(now.Pid)) continue;
                TryDelete(path);
            }
        }
        return null; // the path stayed contested across both attempts: refuse, change nothing, let the caller say why
    }

    /// <summary>Who holds the claim on this config's staging database, or null when no LIVE process does.
    /// <c>status</c> asks this so a human can see which session is working in staging without running anything;
    /// a tool call does not ask - it takes the claim. A claim left by a process that is gone answers "nobody",
    /// which is the same reading <see cref="TryTake"/> acts on.</summary>
    public static ClaimRecord? HeldBy(VaultConfig cfg)
    {
        var holder = Read(PathFor(cfg.StagingVaultPath));
        return holder is not null && ReaderProtocol.IsProcessAlive(holder.Pid) ? holder : null;
    }

    /// <summary>How a refused staging operation says no, in the words a tool returns: the caller throws this and
    /// the tool's own tail turns it into "Error: …". Two things it must get right - that nothing was changed (so
    /// the agent does not wonder whether it staged half an entry), and that trying again is the remedy (which is
    /// what makes this better than the silent loss it replaces).</summary>
    public static InvalidOperationException Refusal(VaultConfig cfg) => new(RefusalText(cfg));

    /// <summary>The same sentence for a caller that prints rather than throws — the promote window, which has its
    /// own exit code contract and its own tone of voice.</summary>
    public static string RefusalText(VaultConfig cfg)
    {
        var holder = Read(PathFor(cfg.StagingVaultPath));
        return holder is null
            ? "Staging is in use by another session at this moment — nothing was changed here. Try again in a moment."
            : $"Staging is in use by another session (pid {holder.Pid}, running {holder.HeldFor}, since {holder.TakenAtUtc:O}) " +
              "— nothing was changed here. Try again once it is done; a session that crashed leaves its claim behind " +
              "and the next caller drops it.";
    }

    private static ClaimRecord? Read(string path)
    {
        var text = SidecarFiles.ReadText(path);
        if (text is null) return null;
        try
        {
            return JsonSerializer.Deserialize<ClaimRecord>(text, JsonOpts);
        }
        catch (JsonException)
        {
            // A claim whose contents cannot be read names no holder, so it holds nothing: the next TryTake
            // replaces it. Silently reading it as "held by nobody" is the honest answer, and unlike a session
            // record it does not end a process.
            return null;
        }
    }

    private static void TryDelete(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); } catch (IOException) { /* someone else got there first */ }
    }

    /// <summary>The claim itself. Disposal removes it only if it still names this process — a claim somebody
    /// else took in the meantime is not ours to delete (the same ownership guard that removes a reader
    /// session's own record).</summary>
    internal sealed class Claim : IDisposable
    {
        private readonly string path;
        private readonly bool owned;
        private bool released;

        internal Claim(string path, bool owned = true)
        {
            this.path = path;
            this.owned = owned;
        }

        public void Dispose()
        {
            if (released || !owned) return; // a nested scope of our own leaves the outer one's claim in place
            released = true;
            if (Read(path)?.Pid == Environment.ProcessId) TryDelete(path);
        }
    }

    /// <summary>What a claim says: which process holds the staging database, what it is doing there, and since
    /// when. A pid, a label and an instant — nothing about any entry's value.</summary>
    internal sealed class ClaimRecord
    {
        public int Pid { get; set; }
        public string HeldFor { get; set; } = "";
        public DateTimeOffset TakenAtUtc { get; set; }
    }
}
