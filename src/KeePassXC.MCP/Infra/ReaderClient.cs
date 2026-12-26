namespace KeePassXC.MCP.Infra;

/// <summary>Server-side half of the reader protocol: write this request's command file, poll for
/// this request's result file. Every file on both sides is named by the request's own id (#87), which
/// is what makes one reader window safe to share between several agent servers: neither side can
/// overwrite or delete a request it did not make, and no answer can be read by the wrong server.
///
/// Within one process the requests are still one at a time (the reader is a single human session, and
/// this matches one-at-a-time tool calls). That gate has never been what protected the queue between
/// processes — two servers are two processes — so the naming, not the gate, is the cross-process rule.</summary>
internal static class ReaderClient
{
    private static readonly SemaphoreSlim Gate = new(1, 1);
    private const int PollMs = 150;

    public static async Task<ReaderResult> SendAsync(ConfigPaths paths, string op, string arg,
        TimeSpan? timeout = null, CancellationToken ct = default, int ttlSeconds = 0, bool reask = false,
        string command = "", List<string>? args = null, int timeoutSeconds = 0, string purpose = "")
    {
        if (!ReaderProtocol.TryGetLiveSession(paths, out _))
            return new ReaderResult { Ok = false, Error = "No reader session is open. Ask the user to run `keepassxc-mcp reader`, or (with their agreement) open the window with vault_reader_open." };

        var id = Guid.NewGuid().ToString("N");
        // Both files of this exchange, named by this request's id. Nothing has to be cleared first: an
        // answer in this file name can only have been written for the id that is in it.
        var commandFile = paths.ReaderCommandFile(id);
        var resultFile = paths.ReaderResultFile(id);
        var deadline = DateTime.UtcNow + (timeout ?? TimeSpan.FromSeconds(120));
        await Gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            ReaderProtocol.WriteAtomic(commandFile, new ReaderCommand
            {
                Id = id,
                Op = op,
                Arg = arg,
                TtlSeconds = ttlSeconds,
                Reask = reask,
                Command = command,
                Args = args ?? [],
                TimeoutSeconds = timeoutSeconds,
                Purpose = purpose,
                // The reader re-homes its orphan guard to whoever is actually talking to it (#88), and the
                // process that matters there is the one writing this request — so it is stamped here, not
                // passed in: no caller can name somebody else's liveness.
                ServerPid = Environment.ProcessId,
            });

            while (DateTime.UtcNow < deadline)
            {
                await Task.Delay(PollMs, ct).ConfigureAwait(false);
                var res = ReaderProtocol.TryReadAtomic<ReaderResult>(resultFile);
                if (res is null)
                {
                    if (!ReaderProtocol.TryGetLiveSession(paths, out _))
                        break; // reader died mid-request (idle timeout / closed window)
                    continue;
                }
                File.Delete(resultFile); // my own answer, taken once
                return res;
            }
            // Nothing is coming. Take the request back out of the queue: a later window would otherwise
            // answer it and report the read in a summary nobody is waiting for. Only this client's own
            // file is touched — the name is the id, and the id check says so again.
            // (An answer that arrives just after this point belongs to a client that stopped listening;
            // the next window clears it when it opens.)
            ReaderProtocol.RemoveOwnCommand(paths, id);
            return new ReaderResult
            {
                Id = id,
                Ok = false,
                Error = "The reader did not answer (it may have hit its idle timeout, been closed, or no password has been typed in that window yet). Re-open it with vault_reader_open and retry.",
            };
        }
        finally
        {
            _ = Gate.Release();
        }
    }
}
