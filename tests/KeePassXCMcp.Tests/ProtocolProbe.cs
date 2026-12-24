using KeePassXCMcp.Infra;

namespace KeePassXCMcp.Tests;

/// <summary>What the reader's file queue looks like from OUTSIDE the protocol: the requests waiting for a
/// window, and the answers waiting for a client.
///
/// These count files by name rather than asking <c>ReaderProtocol</c> for its own view: the claim being
/// tested (#87) is which files exist on disk while two agent servers share one window, so the witness has
/// to be the directory, not the code under test. Same reasoning as <see cref="ClipboardProbe"/> on the
/// desktop side — the product never looks at either.</summary>
internal static class ProtocolProbe
{
    public static List<string> QueuedRequests(ConfigPaths paths) => Files(paths, ConfigPaths.ReaderCommandPrefix);

    public static List<string> UndeliveredResults(ConfigPaths paths) => Files(paths, ConfigPaths.ReaderResultPrefix);

    /// <summary>Waits until the queue holds <paramref name="count"/> requests. A test needs that moment on
    /// purpose: a window parked at a keyboard question is the only time two servers' requests are really
    /// in the queue together, and the queue holding both is the thing the single-slot protocol lost.</summary>
    public static async Task AssertQueueHoldsAsync(ConfigPaths paths, int count, string what, double seconds = 30)
    {
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(seconds);
        while (DateTime.UtcNow < deadline)
        {
            var queued = QueuedRequests(paths);
            if (queued.Count >= count) return;
            await Task.Delay(100, TestContext.Current.CancellationToken).ConfigureAwait(false);
        }
        // Naming what IS there is the diagnosis: one file where two were expected is the fixed-slot
        // clobber, not a slow test.
        Assert.Fail($"""
            the reader queue never held {count} request(s) within {seconds:0} s — it holds {QueuedRequests(paths).Count}:
            {string.Join(Environment.NewLine, QueuedRequests(paths).Select(Path.GetFileName))}
            expected: {what}
            """);
    }

    private static List<string> Files(ConfigPaths paths, string prefix) =>
        Directory.Exists(paths.Dir)
            ? Directory.GetFiles(paths.Dir)
                .Where(f => Path.GetFileName(f).StartsWith(prefix, StringComparison.Ordinal)
                            && Path.GetFileName(f).EndsWith(".json", StringComparison.Ordinal))
                .ToList()
            : [];
}
