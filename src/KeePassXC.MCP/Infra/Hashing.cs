using System.Security.Cryptography;

namespace KeePassXC.MCP.Infra;

internal static class Hashing
{
    /// <summary>sha256 (lowercase hex) + size of a file on disk — file integrity: attachments, the
    /// staging vault file a promotion was promised, this program's own executable in the identity
    /// banner. A corruption check, never a statement about a secret. There is deliberately no hash
    /// of an entry value: see ProvenanceStore for why the sidecar stopped storing one.</summary>
    public static async Task<(string Sha256, long Size)> Sha256FileAsync(string path, CancellationToken ct = default)
    {
        var fs = File.OpenRead(path);
        await using (fs.ConfigureAwait(false))
        {
            using var sha = SHA256.Create();
            var hash = await sha.ComputeHashAsync(fs, ct).ConfigureAwait(false);
            return (Convert.ToHexStringLower(hash), new FileInfo(path).Length);
        }
    }
}
