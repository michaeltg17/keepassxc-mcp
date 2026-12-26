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
internal static class TestServer
{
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

    /// <summary>The version the built executable this suite talks to carries.
    ///
    /// <c>--version</c>, <c>status</c> and the window banners print the assembly's informational version of
    /// THIS file (with any <c>+&lt;source revision&gt;</c> suffix dropped), so that is what these assertions
    /// expect: read from the artifact a person would run, not from a constant in this repo's source. The two
    /// agree by construction — the same attribute of the same file — and neither is written down here, so a
    /// version bump changes no test.</summary>
    internal static string ServedVersion { get; } =
        (System.Diagnostics.FileVersionInfo.GetVersionInfo(VaultHarness.ServerExePath).ProductVersion ?? "dev")
        .Split('+')[0];

    /// <summary>What a tool answered, as one string — the text an agent reads.</summary>
    internal static string Text(CallToolResult result) =>
        string.Join("\n", result.Content.OfType<TextContentBlock>().Select(c => c.Text));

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
    internal static T ReadReceipt<T>(string toolText)
    {
        var start = toolText.IndexOf('{', StringComparison.Ordinal);
        if (start < 0)
            throw new InvalidOperationException($"a tool answered without a JSON receipt: {toolText}");
        var obj = System.Text.Json.JsonSerializer.Deserialize<T>(toolText[start..], new System.Text.Json.JsonSerializerOptions
        {
            PropertyNameCaseInsensitive = true,
        });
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
