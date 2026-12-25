using System.Text;
using KeePassXC.MCP.Infra;

namespace KeePassXC.MCP.Tests;

/// <summary>Issue #23: the reader session travels through JSON files on disk
/// (session / command / result + their .tmp atomic-write leftovers). ReaderTests proves the
/// model never receives a secret value; this closes the raw-byte gap: after a real session,
/// every file in the config dir is scanned for the exact UTF-8 (and UTF-16) bytes of the
/// value — including a result file read straight off disk, mid-exchange. The control proves
/// the test vault is real and whole: raw keepassxc-cli finds every entry by search and
/// prints the value with `show -q`; the protocol files show neither.
///
/// The last case is a different claim about the same files, and it needs no window: these paths are
/// read while another process may still be writing them, and a read failure must not be answered as
/// "no session" (#87).</summary>
public class ReaderProtocolFilesTests
{
    private static bool ContainsSequence(byte[] haystack, byte[] needle)
    {
        for (var i = 0; i + needle.Length <= haystack.Length; i++)
        {
            var hit = true;
            for (var j = 0; j < needle.Length; j++)
                if (haystack[i + j] != needle[j]) { hit = false; break; }
            if (hit) return true;
        }
        return false;
    }

    /// <summary>The raw-bytes assertion: no file in the config dir contains the secret value
    /// in any plausible encoding. Scanning the whole dir (not just the three protocol files)
    /// is deliberate: any stray copy — a .tmp leftover, an error echo written by a future
    /// refactor — lands in the same net. Shared with ClipboardCopyTests: the clipboard flow must
    /// leave these files as empty of the value as every other reader flow does.</summary>
    internal static void AssertNoSecretBytes(ConfigPaths paths, string secret)
    {
        var utf8 = Encoding.UTF8.GetBytes(secret);
        var utf16 = Encoding.Unicode.GetBytes(secret);
        foreach (var file in Directory.GetFiles(paths.Dir))
        {
            var bytes = File.ReadAllBytes(file);
            var name = Path.GetFileName(file);
            Assert.False(ContainsSequence(bytes, utf8), $"{name} contains the secret value (UTF-8)");
            Assert.False(ContainsSequence(bytes, utf16), $"{name} contains the secret value (UTF-16)");
        }
    }

    /// <summary>The value every part of this fixture shares: three entries in one group, one value. With three
    /// entries carrying it, one lookup proves the whole flow ran, and a single leaked byte in any file is
    /// enough to fail the scan. Named here because the fixture, the control and the assertions below must all
    /// name the same string — a value that only exists inside one method body cannot be checked against the
    /// control helper.</summary>
    private const string ProtocolSecret = "protocol-file-bytes-77";

    /// <summary>Builds the fixture: three entries sharing one value in one group.</summary>
    private static async Task AddThreeEntriesSharingOneValueAsync(VaultHarness h)
    {
        await h.Cli.EnsureGroupAsync(h.MainPath, VaultHarness.MainPassword, null, "Inbox").ConfigureAwait(false);
        foreach (var name in new[] { "SecretAlpha", "SecretBeta", "SecretGamma" })
        {
            var add = await h.Cli.AddWithValueAsync(h.MainPath, VaultHarness.MainPassword, null,
                $"Inbox/{name}", new Secret(ProtocolSecret), "shared-value probe", null, null).ConfigureAwait(false);
            Assert.True(add.Success, add.FailureSummary);
        }
    }

    /// <summary>The control, kept separate from the protocol below on purpose: raw keepassxc-cli sees the whole
    /// flow — search finds every entry by path, and a separate CLI child prints the value itself — so the
    /// absence of the value in the protocol files is the protocol's doing, not an empty vault. The value is
    /// read by VaultValueReader rather than by the product's own CLI wrapper: this control is meant to be
    /// independent of the code under test.</summary>
    private static async Task AssertRawCliSeesTheWholeFlowAsync(VaultHarness h)
    {
        var rawSearch = await h.Cli.SearchAsync(h.MainPath, VaultHarness.MainPassword, null, "Secret").ConfigureAwait(false);
        Assert.True(rawSearch.Success, rawSearch.FailureSummary);
        rawSearch.StdOut.Should().Contain("Inbox/SecretAlpha").And.Contain("Inbox/SecretBeta").And.Contain("Inbox/SecretGamma");
        var rawValue = await VaultValueReader.ReadAsync(h.MainPath, VaultHarness.MainPassword, null, "Inbox/SecretBeta").ConfigureAwait(false);
        rawValue.Should().Be(ProtocolSecret);
    }

    [RequiresPtyFact]
    public async Task ReaderProtocolFiles_NeverContainSecrets()
    {
        //Given a main vault with three entries sharing one secret value — one leaked
        // byte in any protocol file is enough to fail the scan.
        using var h = await VaultHarness.CreateAsync();
        await AddThreeEntriesSharingOneValueAsync(h);

        //Then: as a control, raw keepassxc-cli sees the whole flow (every entry by path,
        // the value itself printed by a child outside the product's own wrapper) — so the
        // protocol-file absence below is the protocol's doing, not an empty vault.
        await AssertRawCliSeesTheWholeFlowAsync(h);

        //When a real reader window runs over the exact file protocol the tools use — the
        // master password typed at its prompt, as a human types it
        using var window = await PtyTerminal.StartAsync(h, "reader");
        await window.OpenReaderSessionAsync(h);

        //Then: tool-style search answers with paths only, and a scan of every file in
        // the config dir (session + command files are live here) holds no value bytes
        var search = await ReaderClient.SendAsync(h.Paths, "search", "Secret", TimeSpan.FromSeconds(60), TestContext.Current.CancellationToken);
        Assert.True(search.Ok, search.Error);
        search.Output.Should().Contain("Inbox/SecretAlpha").And.NotContain(ProtocolSecret);
        AssertNoSecretBytes(h.Paths, ProtocolSecret); // mid-session: session + command files on disk

        //When one exchange is performed RAW so the result file's own bytes can be
        // inspected while it is still on disk (ReaderClient deletes it the moment it parses).
        // The names are the ones the protocol uses for one request id (#87) — both sides named by the
        // same id, which is also what this probe is really checking: the answer came back to the id that
        // asked, not to whoever happened to be polling.
        const string probeId = "raw-bytes-probe";
        ReaderProtocol.WriteAtomic(h.Paths.ReaderCommandFile(probeId), new ReaderCommand { Id = probeId, Op = "get", Arg = "Inbox/SecretBeta" });
        var resultFile = h.Paths.ReaderResultFile(probeId);
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(60);
        while (!File.Exists(resultFile) && DateTime.UtcNow < deadline)
            await Task.Delay(100, TestContext.Current.CancellationToken);
        Assert.True(File.Exists(resultFile), "raw protocol exchange timed out");
        var onDisk = await File.ReadAllBytesAsync(resultFile, TestContext.Current.CancellationToken);
        var raw = ReaderProtocol.TryReadAtomic<ReaderResult>(resultFile);
        Assert.NotNull(raw);
        Assert.True(raw.Ok, raw.Error);
        raw.Id.Should().Be(probeId, "the answer names the request it answers");
        raw.Output.Should().Contain("Title: SecretBeta")      // the protocol really fetched the entry…
            .And.Contain("Password: PROTECTED");              // …masked — and the file bytes…
        Assert.False(ContainsSequence(onDisk, Encoding.UTF8.GetBytes(ProtocolSecret)), "the on-disk result file held the value"); // …never did.
        File.Delete(resultFile);

        //When the session is closed
        var close = await ReaderClient.SendAsync(h.Paths, "close", "", TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);

        //Then: clean exit and — after teardown — no file
        // in the config dir holds the value in any encoding.
        Assert.True(close.Ok, close.Error);
        window.WaitForExit(30_000).Should().BeTrue();
        window.ExitCode.Should().Be(0);

        File.Exists(h.Paths.ReaderSessionFile).Should().BeFalse();
        AssertNoSecretBytes(h.Paths, ProtocolSecret);
    }

    /// <summary>A protocol path can be read while its writer still holds it: <see cref="ReaderProtocol.WriteAtomic"/>
    /// lands its temp file with an overwrite move, and on Windows the destination is briefly unopenable by
    /// anyone else. What a poll concludes from that is a claim about a live window, so "I could not open it"
    /// must not become "no session is open". #87's verification run hit exactly this on a Windows desktop host:
    /// a sharing violation on reader-session.json threw out of <see cref="ReaderProtocol.TryGetLiveSession"/>
    /// and a test reported a live reader as dead. Per-request file names do not close this gap - the session
    /// file is one path every client polls - so the read waits the lock out. (On POSIX this hold is not a lock
    /// at all and the first read succeeds; the claim is that either way the answer is the same.)</summary>
    [Fact]
    public void ReaderProtocol_ASessionPathStillHeldByItsWriter_IsNotReadAsNoSession()
    {
        //Given a bare config dir holding a live reader session record - written with the product's own
        // writer, naming a pid that is alive (this process), so "is that window alive?" has one honest
        // answer: yes.
        var dir = Path.Combine(Path.GetTempPath(), "kpxc-mcp-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var paths = new ConfigPaths(dir, Path.Combine(dir, "config.json"));
            ReaderProtocol.WriteAtomic(paths.ReaderSessionFile, new ReaderSession
            {
                Pid = Environment.ProcessId,
                OpenedAtUtc = DateTimeOffset.UtcNow,
                IdleMinutes = ReaderProtocol.DefaultIdleMinutes,
            });

            //Given that path held exclusively by another opener, released a moment later - the shortest
            // honest version of the instant an overwrite move spends holding its destination. The 20 ms hold
            // is well inside the ~100 ms the read waits, so the test measures the waiting, not a tie.
            var hold = new FileStream(paths.ReaderSessionFile, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            _ = Task.Run(() =>
            {
                Thread.Sleep(20);
                hold.Dispose();
            });

            //When a poll asks whether that window is alive while the path is locked.
            ReaderProtocol.TryGetLiveSession(paths, out var session).Should()
                .BeTrue("a path its writer still holds is not a window that closed");

            //Then: it read the record rather than falling back - the window it names is this pid. Without
            // this, an empty default ReaderSession could pass the claim above by accident.
            session.Pid.Should().Be(Environment.ProcessId, "the session that was read is the one on disk");

            //Then: the witness is not simply always-true. With the record gone the same call says no window
            // is open - which is what every client's "no reader session is open" answer depends on.
            File.Delete(paths.ReaderSessionFile);
            ReaderProtocol.TryGetLiveSession(paths, out _).Should().BeFalse("no session file means no session");
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); }
            catch (IOException) { } // an untouched temp dir is nobody's defect
        }
    }
}
