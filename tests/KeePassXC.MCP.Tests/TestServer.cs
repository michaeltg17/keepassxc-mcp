using System.Diagnostics;
using System.Text;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;

namespace KeePassXC.MCP.Tests;

/// <summary>An agent session: the product's `mcp` mode as a real child process, pointed at one harness
/// config, spoken to over stdio JSON-RPC.
///
/// This is the boundary the MCP tools live on (SPEC.md, INV-K), so it is where a test arranges and asks
/// about anything an agent can arrange: staging an entry, recording a promotion request, dismissing a
/// tracked value. A fixture that called the application's staging code directly skipped the parts of the
/// flow that make it a flow — the staging claim, the add-versus-collision answer, the live-listing check
/// after the write — and so proved less than it looked to prove (#95).</summary>
internal static partial class TestServer
{
    // The `--version` line, as a person reads it: `keepassxc-mcp <version>`.
    [System.Text.RegularExpressions.GeneratedRegex(@"^keepassxc-mcp (\S+)\s*$")]
    private static partial System.Text.RegularExpressions.Regex VersionLine { get; }

    internal static async Task<McpClient> ConnectAsync(VaultHarness harness)
    {
        var transport = new StdioClientTransport(new StdioClientTransportOptions
        {
            Name = "keepassxc-mcp",
            Command = VaultHarness.ServerExePath,
            Arguments = ["mcp"],
            EnvironmentVariables = new Dictionary<string, string?>(StringComparer.Ordinal) { ["KEEPASSXC_MCP_CONFIG"] = harness.Paths.ConfigFile },
        });
        return await McpClient.CreateAsync(transport).ConfigureAwait(false);
    }

    /// <summary>The version this suite's built executable reports for itself: the number on its own
    /// <c>--version</c> line, read by running it.</summary>
    ///
    /// <remarks>
    /// Banner, <c>status</c> and <c>--version</c> are the three places where this program names itself, and
    /// they have to say the same thing — that is the promise the identity banner exists for ("check WHICH
    /// keepassxc-mcp is running"), and it is what these assertions compare. So the expected number comes from
    /// one of those places, asked the way a person would ask it: an argv verb of the shipped artifact. Neither
    /// the number nor a type inside the application is written down in the test project, so a version bump
    /// changes no test.
    ///
    /// Two ways this was tried before, and both are measured. Reading the product type is what these cases did
    /// until #95 step 1. Reading <c>FileVersionInfo</c> of the apphost looked equivalent, and it passed on
    /// Windows; on the Linux leg that file is an ELF with no version resource, so it read nothing, the fallback
    /// turned it into <c>dev</c>, and seven banner and version cases failed in CI (runs 51919254104 and
    /// 51923907193). Asking the process is the only one of the three that is the same question everywhere.
    /// </remarks>
    internal static string ServedVersion => CachedVersion.Value;

    private static readonly Lazy<string> CachedVersion = new(() =>
    {
        var psi = new ProcessStartInfo
        {
            FileName = VaultHarness.ServerExePath,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardOutputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
        };
        psi.ArgumentList.Add("--version");
        using var proc = Process.Start(psi)
            ?? throw new InvalidOperationException("the built executable would not start");
        var firstLine = proc.StandardOutput.ReadLine() ?? string.Empty;
        if (!proc.WaitForExit(10_000))
        {
            try { proc.Kill(entireProcessTree: true); }
            catch (InvalidOperationException) { }
        }

        var match = VersionLine.Match(firstLine);
        if (!match.Success)
        {
            throw new InvalidOperationException(
                $"the built executable did not name its version (first line of --version: '{firstLine}') — " +
                "every case that checks an identity banner needs that line to exist");
        }

        return match.Groups[1].Value;
    });

    /// <summary>What a tool answered, as one string — the text an agent reads.</summary>
    internal static string Text(CallToolResult result) =>
        string.Join('\n', result.Content.OfType<TextContentBlock>().Select(c => c.Text));

    /// <summary>Calls one tool and returns its answer text, with the arguments spelled as the agent spells
    /// them.</summary>
    internal static async Task<string> CallAsync(McpClient client, string tool, params (string Name, object? Value)[] args)
    {
        var arguments = new Dictionary<string, object?>(StringComparer.Ordinal);
        foreach (var (name, value) in args)
            if (value is not null) arguments[name] = value;
        return Text(await client.CallToolAsync(tool, arguments).ConfigureAwait(false));
    }

    /// <summary>A receipt a tool printed: the JSON document after its lead-in sentence.
    ///
    /// Read case-insensitively because a receipt is the application's own type serialised with no naming
    /// policy — its property names are PascalCase on the wire, and the test project's sidecar documents are
    /// camelCase. That difference is the product's, not a mistake here, so it is stated rather than hidden by
    /// one shared option set.</summary>
    private static readonly System.Text.Json.JsonSerializerOptions ReceiptOpts = new() { PropertyNameCaseInsensitive = true };

    internal static T ReadReceipt<T>(string toolText)
    {
        var start = toolText.IndexOf('{', StringComparison.Ordinal);
        if (start < 0)
            throw new InvalidOperationException($"a tool answered without a JSON receipt: {toolText}");
        var obj = System.Text.Json.JsonSerializer.Deserialize<T>(toolText[start..], ReceiptOpts);
        return obj ?? throw new InvalidOperationException($"the receipt did not parse as the shape the tool documents: {toolText}");
    }

    /// <summary>`vault_stage_entry`'s receipt: the entry it wrote, whether that path was already taken, and
    /// per attachment its name, its size and its sha256 AS STORED in the staging database.</summary>
    internal sealed record TestStageReceipt(
        string Entry,
        bool EntryPreexisted,
        IReadOnlyList<TestAttachmentReceipt> Attachments,
        string StagedAtUtc,
        bool ReplacedRecycledCopy);

    internal sealed record TestAttachmentReceipt(string Name, long Bytes, string Sha256, bool SourceMatches);
}
