using System.Security.Cryptography;
using System.Text.Json;
using KeePassXC.MCP.Infra;
using KeePassXC.MCP.Tools;

namespace KeePassXC.MCP.Tests;

/// <summary>Throwaway main+staging kdbx pair in a temp dir with a fake config — the plan's
/// integration harness. Cover both main variants: password-only and password+keyfile.
///
/// internal, like every other helper in this project: nothing outside this assembly constructs one. What the
/// runner needs public is the test classes themselves (measured: an internal class with [Fact]s is not
/// discovered at all), and a harness is not one of those.</summary>
internal sealed class VaultHarness : IDisposable
{
    public const string MainPassword = "test-main-pw-123";
    public const string StagingPassword = "test-staging-pw-123";

    public string Dir { get; }
    public string MainPath { get; }
    public string StagingPath { get; }
    public string KeyfilePath { get; }
    // internal on purpose: this is the test project's own view of the file names, and the only readers are
    // in this assembly — a public property whose type is internal would be a hole in the same rule the flip
    // is closing.
    internal TestFiles Paths { get; }
    public VaultConfig Config { get; }

    /// <summary>keepassxc-cli as a child THIS project starts, with its argv spelled out in
    /// <see cref="TestCli"/> — the fixtures and the witnesses of the suite go through here, never through
    /// the application's own CLI runner (#95). A test reading a vault after a merge with the class that
    /// performs merges would cancel out its own mistakes.</summary>
    public TestCli Cli { get; }

    public string AttachmentsSourceDir { get; }

    public static async Task<VaultHarness> CreateAsync(bool mainWithKeyfile = false)
    {
        var dir = Path.Combine(Path.GetTempPath(), "kpxc-mcp-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var harness = new VaultHarness(dir, mainWithKeyfile);
        await harness.Cli.DbCreateAsync(harness.MainPath, MainPassword, harness.MainHasKeyfile ? harness.KeyfilePath : null).ConfigureAwait(false);
        await harness.Cli.DbCreateAsync(harness.StagingPath, StagingPassword).ConfigureAwait(false);
        harness.WriteConfigFile();
        return harness;
    }

    private VaultHarness(string dir, bool mainHasKeyfile)
    {
        Dir = dir;
        MainHasKeyfile = mainHasKeyfile;
        MainPath = Path.Combine(dir, "main.kdbx");
        StagingPath = Path.Combine(dir, "staging.kdbx");
        KeyfilePath = Path.Combine(dir, "main.key");
        AttachmentsSourceDir = Path.Combine(dir, "files");
        Directory.CreateDirectory(AttachmentsSourceDir);
        Paths = new TestFiles(dir);
        Cli = new TestCli(CliProbe.Path);
        ProductCli = new KeePassXCCli(CliProbe.Path);
        ProductStaging = new StagingMaintenance(ProductCli, ConfigPlaceholder);
        Config = ConfigPlaceholder;
        if (MainHasKeyfile) File.WriteAllText(KeyfilePath, GenerateXmlKeyfileContents());
    }

    public bool MainHasKeyfile { get; }

    /// <summary>The last two places this project calls the application's keepassxc-cli runner and staging
    /// helpers: <see cref="StageAsync"/> and <see cref="RecordPromotionRequestAsync"/> below. "Stage an entry"
    /// is one add-vs-collision decision and a snapshot of a kdbx, neither of which this project should
    /// re-implement; #95's next commit replaces both with the tool call an agent makes, after which nothing
    /// in the test project names a type inside the application.</summary>
    private KeePassXCCli ProductCli { get; }
    private StagingMaintenance ProductStaging { get; }

    private VaultConfig ConfigPlaceholder => new(
        MainVaultPath: MainPath,
        MainKeyfilePath: MainHasKeyfile ? KeyfilePath : null,
        StagingVaultPath: StagingPath,
        StagingPassword: StagingPassword,
        KeepassxcCliPath: CliProbe.Path);

    public void WriteConfigFile() => WriteConfigFile(Config);

    public void WriteConfigFile(VaultConfig cfg) =>
        File.WriteAllText(Paths.ConfigFile, JsonSerializer.Serialize(cfg,
            new JsonSerializerOptions { WriteIndented = true, PropertyNamingPolicy = JsonNamingPolicy.CamelCase }));

    /// <summary>Creates a temp attachment file with random-ish content and returns its path.</summary>
    public string CreateAttachmentFile(string name, int size = 1024)
    {
        var bytes = RandomNumberGenerator.GetBytes(size);
        var path = Path.Combine(AttachmentsSourceDir, name);
        File.WriteAllBytes(path, bytes);
        return path;
    }

    public async Task<(string EntryPath, List<(string Name, string Sha256, long Size)> Attachments)> StageAsync(string group, string title, string notes, params string[] attachmentSourcePaths)
    {
        var receipt = await StagingOps.StageEntryAsync(Config, ProductCli, ProductStaging, group, title, notes, attachmentSourcePaths).ConfigureAwait(false);
        return (receipt.Entry, receipt.Attachments.Select(a => (a.Name, a.Sha256, a.Bytes)).ToList());
    }

    /// <summary>Records a promotion request for current staging — the manifest <c>vault_promote</c> writes —
    /// and hands back what the approver's window will read: the document in pending-request.json, read back from
    /// disk. A test that set up "a request exists" from an in-memory object was arranging something the window
    /// never sees; this way the setup and the thing under review are the same file.
    ///
    /// The snapshot itself is still taken by the product (it is kdbx work, and this repo holds no kdbx code), so
    /// what is asserted here is the manifest's content as it lands. Moving this call to the tool itself over a
    /// real server process is the next step of #95.</summary>
    public async Task<TestProtocol.TestPendingRequest> RecordPromotionRequestAsync()
    {
        var snapshot = await StagingOps.SnapshotStagingAsync(Config, ProductCli, ProductStaging).ConfigureAwait(false);
        TestProtocol.WriteJson(Paths.PendingFile, new TestProtocol.TestPendingRequest
        {
            Version = 1,
            RequestedAtUtc = snapshot.SnapshotAtUtc,
            MainVaultPath = Config.MainVaultPath,
            Entries = snapshot.Entries.Select(e => new TestProtocol.TestStagedEntry(e.Path, e.Group, e.Title, e.Notes)).ToList(),
            Attachments = snapshot.Entries.SelectMany(e => e.Attachments)
                .Select(a => new TestProtocol.TestStagedAttachment(a.EntryPath, a.Name, a.SizeBytes, a.Sha256)).ToList(),
        });

        var recorded = TestProtocol.ReadPendingRequest(Paths.PendingFile);
        if (recorded is null)
            throw new InvalidOperationException(
                $"no promotion request could be read back from {Paths.PendingFile} — the window would find nothing to approve");
        return recorded;
    }

    /// <summary>Runs one CLI verb as a real child process against THIS config and hands back what a
    /// human would see: exit code, stdout, stderr. Used by the tests that assert what a verb says
    /// (status, the window launchers) rather than what a tool returns — the two are different
    /// surfaces, and only one of them is a person at a keyboard.</summary>
    public async Task<(int Exit, string StdOut, string StdErr)> RunVerbAsync(params string[] argv) =>
        await RunVerbCapturingPidAsync(null, argv).ConfigureAwait(false);

    /// <summary>Same as <see cref="RunVerbAsync"/>, but reports the child's pid the moment it starts.
    /// The window-launching verbs need this: the window they open is a child of THAT pid, and the verb
    /// itself exits at once, so a test that wants to tidy up the window it caused has to know which one
    /// was its own — and must not go closing some other keepassxc-mcp window on the machine.</summary>
    public async Task<(int Exit, string StdOut, string StdErr)> RunVerbCapturingPidAsync(Action<int>? onStarted, params string[] argv)
    {
        var psi = new System.Diagnostics.ProcessStartInfo
        {
            FileName = ServerExePath,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var a in argv) psi.ArgumentList.Add(a);
        psi.Environment["KEEPASSXC_MCP_CONFIG"] = Paths.ConfigFile;

        using var proc = System.Diagnostics.Process.Start(psi)!;
        onStarted?.Invoke(proc.Id);
        var stdout = await proc.StandardOutput.ReadToEndAsync(TestContext.Current.CancellationToken).ConfigureAwait(false);
        var stderr = await proc.StandardError.ReadToEndAsync(TestContext.Current.CancellationToken).ConfigureAwait(false);
        await proc.WaitForExitAsync(TestContext.Current.CancellationToken).ConfigureAwait(false);
        return (proc.ExitCode, stdout, stderr);
    }

    /// <summary>Runs a verb with a PIPED stdin and returns what it printed. This is the shape of
    /// <c>stage</c> and <c>generate</c>, where standard input carries a *value*, not an answer: the
    /// verbs that ask a human a question (<c>reader</c>, <c>promote</c>) refuse a pipe up front, so a
    /// pipe here is not a shortcut around a prompt — it is the channel that flow actually uses.</summary>
    public async Task<(int Exit, string StdOut, string StdErr)> RunVerbPipingStdinAsync(string? stdin, params string[] argv)
    {
        var psi = new System.Diagnostics.ProcessStartInfo
        {
            FileName = ServerExePath,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var a in argv) psi.ArgumentList.Add(a);
        psi.Environment["KEEPASSXC_MCP_CONFIG"] = Paths.ConfigFile;

        using var proc = System.Diagnostics.Process.Start(psi)!;
        if (stdin is not null) proc.StandardInput.Write(stdin);
        proc.StandardInput.Close();
        var stdout = await proc.StandardOutput.ReadToEndAsync(TestContext.Current.CancellationToken).ConfigureAwait(false);
        var stderr = await proc.StandardError.ReadToEndAsync(TestContext.Current.CancellationToken).ConfigureAwait(false);
        await proc.WaitForExitAsync(TestContext.Current.CancellationToken).ConfigureAwait(false);
        return (proc.ExitCode, stdout, stderr);
    }

    // ---- main-vault assertions (always via keepassxc-cli with the main password) ----

    public async Task<string> ShowMainAsync(string entryPath) =>
        (await Cli.ShowAsync(MainPath, MainPassword, MainHasKeyfile ? KeyfilePath : null, entryPath).ConfigureAwait(false)).StdOut;

    /// <summary>The password a vault entry actually holds, read by a child process the test starts
    /// itself (<see cref="VaultValueReader"/>), NOT through <see cref="Cli"/>. The difference is the
    /// point: <c>KeePassXCCli</c> is the class that owns "no server-side process holds a decrypted
    /// password", so it cannot be the witness for a value that did cross the merge. The staging
    /// vault never has a keyfile — the config gives it a password only.</summary>
    public Task<string> ReadStagedValueAsync(string entryPath) =>
        VaultValueReader.ReadAsync(StagingPath, StagingPassword, null, entryPath);

    public Task<string> ReadMainValueAsync(string entryPath) =>
        VaultValueReader.ReadAsync(MainPath, MainPassword, MainHasKeyfile ? KeyfilePath : null, entryPath);

    public async Task<bool> MainHasEntryAsync(string entryPath) =>
        (await Cli.ShowRawAsync(MainPath, MainPassword, MainHasKeyfile ? KeyfilePath : null, entryPath).ConfigureAwait(false)).Success;

    /// <summary>The entries a staging file holds — every entry except the ones its Recycle Bin parks. That
    /// exclusion is the application's rule about what "staged" means (a discarded entry is not staged, and a
    /// merge never delivers it), and the cases that pin that rule drive <c>vault_list_staged</c> and the
    /// discard flow. The harness repeats it here so that a test asking "is it still staged?" asks about the
    /// live listing; <see cref="StagedEntryPathsIncludingBinAsync"/> is the raw view for the cases that need it.</summary>
    public async Task<IReadOnlyList<string>> StagedEntryPathsAsync()
    {
        var all = await Cli.EntryPathsAsync(StagingPath, StagingPassword, null).ConfigureAwait(false);
        return all.Where(p => !IsRecycled(p)).ToList();
    }

    /// <summary>The same listing with the Recycle Bin's copies left in.</summary>
    public Task<IReadOnlyList<string>> StagedEntryPathsIncludingBinAsync() =>
        Cli.EntryPathsAsync(StagingPath, StagingPassword, null);

    /// <summary>A path inside the staging database's Recycle Bin. keepassxc-cli names that group this; the
    /// listing shows no group UUID, so the name is the only thing to compare.</summary>
    private static bool IsRecycled(string path) =>
        path.StartsWith("Recycle Bin/", StringComparison.OrdinalIgnoreCase);

    public static string ServerExePath => Path.Combine(
        AppContext.BaseDirectory, "serverapp",
        OperatingSystem.IsWindows() ? "keepassxc-mcp.exe" : "keepassxc-mcp");

    /// <summary>Starts a real child process of this product and waits for it to exit, to get a pid the operating
    /// system says is gone. A made-up number would pass too, but it would be testing this program's guess about
    /// a pid rather than the fact the liveness probes act on.</summary>
    public static async Task<int> ExitedChildPidAsync()
    {
        var psi = new System.Diagnostics.ProcessStartInfo
        {
            FileName = ServerExePath,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        psi.ArgumentList.Add("--no-such-verb");
        using var child = System.Diagnostics.Process.Start(psi)!;
        await child.StandardOutput.ReadToEndAsync(TestContext.Current.CancellationToken).ConfigureAwait(false);
        await child.WaitForExitAsync(TestContext.Current.CancellationToken).ConfigureAwait(false);
        return child.Id;
    }

    private static string GenerateXmlKeyfileContents()
    {
        var b64 = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        return $"""
            <?xml version="1.0" encoding="UTF-8"?>
            <KeyFile>
                <Key>
                    <Version>2.0</Version>
                    <Data>
                        {b64}
                    </Data>
                </Key>
            </KeyFile>
            """;
    }

    public void Dispose()
    {
        try { Directory.Delete(Dir, recursive: true); } catch (IOException) { }
    }
}
