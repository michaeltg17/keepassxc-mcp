using KeePassXC.MCP.Infra;

namespace KeePassXC.MCP.Tests;

/// <summary>What the reader's file queue looks like from OUTSIDE the protocol: the requests waiting for a
/// window, and the answers waiting for a client.
///
/// These count files by name rather than asking the product what it thinks is queued: the claim being
/// tested (#87) is which files exist on disk while two agent servers share one window, so the witness has
/// to be the directory, not the code under test. Same reasoning as <see cref="ClipboardProbe"/> on the
/// desktop side — the product never looks at either.</summary>
internal static class ProtocolProbe
{
    public static List<string> QueuedRequests(TestFiles paths) => Files(paths, TestFiles.ReaderCommandPrefix);

    public static List<string> UndeliveredResults(TestFiles paths) => Files(paths, TestFiles.ReaderResultPrefix);

    /// <summary>Waits until the queue holds <paramref name="count"/> requests. A test needs that moment on
    /// purpose: a window parked at a keyboard question is the only time two servers' requests are really
    /// in the queue together, and the queue holding both is the thing the single-slot protocol lost.</summary>
    public static async Task AssertQueueHoldsAsync(TestFiles paths, int count, string what, double seconds = 30)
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

    /// <summary>Writes a request the way a client would and returns its id, so a test can put in the protocol
    /// something no tool call can name: the pid of the server that is asking (#88's orphan guard), or an id
    /// nobody else is polling. Written directly rather than through a window client because the claim is
    /// about what a window does with a request, not about what the client chooses to send.</summary>
    public static string AskRaw(TestFiles paths, string op, string arg, int serverPid = 0)
    {
        var id = Guid.NewGuid().ToString("N");
        TestProtocol.WriteJson(paths.ReaderCommandFile(id),
            new TestProtocol.TestRequest { Id = id, Op = op, Arg = arg, ServerPid = serverPid });
        return id;
    }

    /// <summary>Waits for the answer to one raw request, read from the file that request's own id names.</summary>
    public static async Task<TestProtocol.TestAnswer?> AnswerAsync(TestFiles paths, string id, double seconds = 60)
    {
        var file = paths.ReaderResultFile(id);
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(seconds);
        while (DateTime.UtcNow < deadline)
        {
            var answer = TestProtocol.ReadJson<TestProtocol.TestAnswer>(file);
            if (answer is not null) return answer;
            await Task.Delay(100, TestContext.Current.CancellationToken).ConfigureAwait(false);
        }
        return null;
    }

    private static List<string> Files(TestFiles paths, string prefix) =>
        Directory.Exists(paths.Dir)
            ? Directory.GetFiles(paths.Dir)
                .Where(f => Path.GetFileName(f).StartsWith(prefix, StringComparison.Ordinal)
                            && Path.GetFileName(f).EndsWith(".json", StringComparison.Ordinal))
                .ToList()
            : [];
}
