using System.Security.Cryptography;
using System.Text;

namespace KeePassXC.MCP.Infra;

/// <summary>The files beside the config that MORE THAN ONE PROCESS writes: several agent sessions are separate
/// <c>keepassxc-mcp</c> server processes sharing one config dir (#89), and each of them reads one of these
/// documents, changes it, and writes it back. A plain read-modify-write loses the other session's update with
/// no error anywhere — the merge logic in this program is correct and the base it was applied to is stale, so
/// nothing is thrown, nothing is logged, and an entry or a provenance record is simply gone.
///
/// The primitive is the cheap one, deliberately: read the bytes, hash them, and before writing re-read and
/// compare. If the hash moved, someone wrote in the middle — so re-read, re-apply THIS CHANGE to that base,
/// and try again. The change has to be a small operation (upsert this path, remove that path) rather than a
/// finished document, which is what makes re-applying it meaningful.
///
/// A content hash and not an mtime: the modification time's granularity is a second, which is longer than the
/// operation being protected, so a write that landed inside the same second would look unchanged.
///
/// What this does NOT pretend to be: a lock. The compare and the write are two calls, so the window shrinks
/// from the whole operation to milliseconds rather than closing. Nothing about a kdbx file can be protected
/// this way, because its writer is keepassxc-cli and not this program — that one needs a claim taken before
/// the work starts (<see cref="StagingClaim"/>).</summary>
internal static class SidecarFiles
{
    /// <summary>How many times one change is re-applied to a fresher base before the write is refused and said
    /// out loud. Refusing is the point: after that many collisions the honest answer to the agent is "someone
    /// else is writing this file right now, try again", not a write that may have landed on a stale base.
    /// Three collisions in a row means several sessions wrote the same sidecar in the same instant, which is
    /// worth the agent knowing.</summary>
    public const int MergeAttempts = 3;

    /// <summary>The base that means "no file yet". Distinct from the hash of any content, so a first write is
    /// guarded exactly like every later one — including the case where someone else creates the file while we
    /// were composing ours.</summary>
    public const string AbsentBase = "";

    /// <summary>How long a read waits out a path its writer still holds: ~0.1 s, never longer than one poll
    /// interval, and only ever paid on the rare host that holds a destination mid-move.</summary>
    private const int LockedPathRetries = 5;
    private const int LockedPathRetryMs = 25;

    /// <summary>Reads the whole text of a sidecar, or null when it is not there (yet). Two transient states are
    /// part of the contract and must not be read as "absent" — the same rule the reader protocol learned in
    /// #87, where a poll answered "no reader session is open" about a live window: a path another process is
    /// still holding open for the instant its atomic move lands is a file being written, not a missing one. On
    /// Windows that is an <see cref="IOException"/>.</summary>
    public static string? ReadText(string path)
    {
        for (var attempt = 0; attempt < LockedPathRetries; attempt++)
        {
            try
            {
                if (!File.Exists(path)) return null;
                // Opened with the sharing an atomic-replacement writer needs: FileShare.Delete lets the
                // writer's overwrite move land while this read is in flight (without it, Windows refuses
                // the MOVE - this read fails the writer), ReadWrite lets a move that already happened be
                // read as the complete older file it is. What is left is the instant between Exists and
                // the open, which the retry below waits out.
                using var stream = new FileStream(path, FileMode.Open, FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete);
                using var reader = new StreamReader(stream);
                return reader.ReadToEnd();
            }
            catch (IOException)
            {
                // The file is there and someone is finishing writing it. Wait the shortest honest time.
                Thread.Sleep(LockedPathRetryMs);
            }
        }
        return null;
    }

    /// <summary>The base a later write is compared against: the hash of the exact bytes that were just read
    /// (or <see cref="AbsentBase"/> when there were none). Read and hashed together, never separately — a hash
    /// of a re-read would describe different bytes than the document built from them.</summary>
    public static string BaseOf(string? text) => text is null ? AbsentBase : Sha256Of(text);

    public static string Sha256Of(string text) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)));

    /// <summary>Writes a whole document so a reader never sees half of one: write a temp file, then move it
    /// onto the target. The temp name carries this process's pid because two processes writing the same target
    /// must not also collide on the temp path — #87 found that with a shared temp name, one writer's
    /// <c>File.WriteAllText</c> is a sharing violation inside the other's.</summary>
    public static void WriteAtomic(string path, string text)
    {
        var tmp = $"{path}.{Environment.ProcessId}.tmp";
        try
        {
            File.WriteAllText(tmp, text);
            // The move is retried for the same reason the read is: a destination held open by another process
            // for an instant is a file being written, not a path that cannot be written. overwrite:true is what
            // makes the move itself total - an existing target never fails it - so this only ever waits out an
            // open handle (a reader, an indexer, another writer's move). Past the bound the write is said to
            // have failed, which is true and is what the caller's error says.
            for (var attempt = 0; ; attempt++)
            {
                try { File.Move(tmp, path, overwrite: true); break; }
                catch (IOException) when (attempt < LockedPathRetries - 1) { Thread.Sleep(LockedPathRetryMs); }
            }
        }
        finally
        {
            // A failed move leaves a file nothing will ever read; a crashed process leaves one too, and the
            // pid in its name is what makes it identifiable as somebody's leftover.
            try { if (File.Exists(tmp)) File.Delete(tmp); } catch (IOException) { /* already moved, usually */ }
        }
    }

    /// <summary>The compare. Re-reads the target and compares its hash with the base this document was built
    /// from: same → this write is the only one since, so it lands (true). Different → someone else wrote in
    /// the middle; the caller re-reads, re-applies its change to THAT base and tries again (false).</summary>
    public static bool TryWriteIfBase(string path, string baseSha, string text)
    {
        if (!string.Equals(BaseOf(ReadText(path)), baseSha, StringComparison.Ordinal)) return false;
        WriteAtomic(path, text);
        return true;
    }

    /// <summary>The whole read-modify-write, in one place, because all three sidecars need the same loop and
    /// only their merge differs. The callback is given the file's current text (null = no file yet) and returns
    /// the text to write, or null to write nothing at all ("this change matched nothing here").
    ///
    /// On a collision the callback runs AGAIN on the fresher bytes: this is why a caller's change must be an
    /// operation ("upsert this path", "drop that entry") and not a finished document — re-applying the same
    /// operation to a file that grew in the meantime is exactly what keeps the other session's addition.
    ///
    /// Returns true when the file is now in the shape the caller asked for (including "nothing was asked for"),
    /// false when it refused after <see cref="MergeAttempts"/> collisions. Refusing rather than writing is the
    /// point: a caller that gets false says what was not written and what to do, instead of quietly replacing a
    /// base it never saw.</summary>
    public static bool TryApplyText(string path, Func<string?, string?> transform)
    {
        for (var attempt = 1; ; attempt++)
        {
            var onDisk = ReadText(path);
            var next = transform(onDisk);
            if (next is null) return true;
            if (TryWriteIfBase(path, BaseOf(onDisk), next)) return true;
            if (attempt >= MergeAttempts) return false;
        }
    }
}
