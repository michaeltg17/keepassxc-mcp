using System.Security.Cryptography;
using System.Text.Json;
using KeePassXC.MCP.Infra;
using KeePassXC.MCP.Tools;

namespace KeePassXC.MCP.Tests;

/// <summary>Throwaway main+staging kdbx pair in a temp dir with a fake config — the plan's
/// integration harness. Cover both main variants: password-only and password+keyfile.</summary>
public sealed class VaultHarness : IDisposable
{
    public const string MainPassword = "test-main-pw-123";
    public const string StagingPassword = "test-staging-pw-123";

    public string Dir { get; }
    public string MainPath { get; }
    public string StagingPath { get; }
    public string KeyfilePath { get; }
    public ConfigPaths Paths { get; }
    public VaultConfig Config { get; }
    public KeePassXCCli Cli { get; }
    public StagingMaintenance Staging { get; }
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
        Paths = new ConfigPaths(dir, Path.Combine(dir, "config.json"));
        Cli = new KeePassXCCli(CliProbe.Path);
        Staging = new StagingMaintenance(Cli, ConfigPlaceholder);
        Config = ConfigPlaceholder;
        if (MainHasKeyfile) File.WriteAllText(KeyfilePath, GenerateXmlKeyfileContents());
    }

    public bool MainHasKeyfile { get; }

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
        var receipt = await StagingOps.StageEntryAsync(Config, Cli, Staging, group, title, notes, attachmentSourcePaths).ConfigureAwait(false);
        return (receipt.Entry, receipt.Attachments.Select(a => (a.Name, a.Sha256, a.Bytes)).ToList());
    }

    /// <summary>Records a PendingRequest from current staging (what vault_promote does).</summary>
    public async Task<PendingRequest> RecordPromotionRequestAsync()
    {
        var snapshot = await StagingOps.SnapshotStagingAsync(Config, Cli, Staging).ConfigureAwait(false);
        var request = new PendingRequest
        {
            RequestedAtUtc = snapshot.SnapshotAtUtc,
            MainVaultPath = Config.MainVaultPath,
            Entries = snapshot.Entries.Select(e => new StagedEntryInfo(e.Path, e.Group, e.Title, e.Notes)).ToList(),
            Attachments = snapshot.Entries.SelectMany(e => e.Attachments).ToList(),
        };
        PendingRequest.Save(Paths, request);
        return request;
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

    public async Task<IReadOnlyList<string>> StagedEntryPathsAsync() => await Staging.ListEntryPathsAsync().ConfigureAwait(false);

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
