using System.Security.Cryptography;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;

namespace KeePassXC.MCP.Tests;

/// <summary>End-to-end MCP protocol test: launches the built exe in mcp mode, speaks
/// stdio JSON-RPC through the official SDK client — initialize, tools/list, tools/call.</summary>
public class McpE2ETests
{
    private static string Text(CallToolResult result) =>
        string.Join('\n', result.Content.OfType<TextContentBlock>().Select(c => c.Text));

    [RequiresCliFact]
    public async Task Initialize_ListTools_Stage_List_Promote()
    {
        //Given a throwaway main+staging pair and a real MCP server on stdio
        using var harness = await VaultHarness.CreateAsync();
        var attachment = harness.CreateAttachmentFile("note.md", 900);

        var transport = new StdioClientTransport(new StdioClientTransportOptions
        {
            Name = "keepassxc-mcp",
            Command = VaultHarness.ServerExePath,
            Arguments = ["mcp"],
            EnvironmentVariables = new Dictionary<string, string?>(StringComparer.Ordinal) { ["KEEPASSXC_MCP_CONFIG"] = harness.Paths.ConfigFile },
        });
        await using var client = await McpClient.CreateAsync(transport);

        //When the agent asks what tools exist
        var tools = await client.ListToolsAsync();

        //Then: the four staging-flow tools are live (the exact full surface is asserted in
        // McpSecretToolsTests)
        // one array, not four arguments: the params overload reads its second argument as a `because`
        // string, which is what CA2241 was pointing at
        tools.Select(t => t.Name).Should()
            .Contain(["vault_stage_entry", "vault_list_staged", "vault_promote", "vault_open_approver"]);

        //When an entry with an attachment is staged over MCP
        var stage = await client.CallToolAsync("vault_stage_entry", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["group"] = "Inbox/Mcp",
            ["title"] = "McpEntry",
            ["notes"] = "staged over stdio",
            ["files"] = new[] { attachment },
        });
        var stageText = Text(stage);
        var expectedSha = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(attachment)));

        //Then: the receipt carries its sha256 and size
        stageText.Should().Contain("Staged into sandbox").And.Contain(expectedSha).And.Contain("900");

        //When staged content is listed
        var list = await client.CallToolAsync("vault_list_staged", new Dictionary<string, object?>(StringComparer.Ordinal));

        //Then: the entry and its attachment appear
        Text(list).Should().Contain("Inbox/Mcp/McpEntry").And.Contain("note.md");

        //When vault_promote records the request
        var promote = await client.CallToolAsync("vault_promote", new Dictionary<string, object?>(StringComparer.Ordinal));

        //Then: it promises review — and merges nothing itself, with the manifest holding exactly the
        // staged content
        Text(promote).Should().Contain("Promotion request recorded").And.Contain("can never merge");

        var pending = TestProtocol.ReadPendingRequest(harness.Paths.PendingFile);
        pending.Should().NotBeNull();
        var entry = pending.Entries.Should().ContainSingle().Subject;
        entry.Path.Should().Be("Inbox/Mcp/McpEntry");
        var att = pending.Attachments.Should().ContainSingle().Subject;
        att.Name.Should().Be("note.md");
        att.SizeBytes.Should().Be(900);
        att.Sha256.Should().Be(expectedSha);

        //Then: the main vault is still untouched — approval is a separate terminal process
        (await harness.MainHasEntryAsync("Inbox/Mcp/McpEntry")).Should().BeFalse();
    }

    [RequiresCliFact]
    public async Task StageEntry_BadTitle_ReturnsError_NotCrash()
    {
        //Given a connected MCP server
        using var harness = await VaultHarness.CreateAsync();
        await using var client = await ConnectAsync(harness);

        //When an agent stages an entry whose title contains a path separator
        var result = await client.CallToolAsync("vault_stage_entry", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["title"] = "Evil/Path",
        });

        //Then: the answer is a clean tool error over the protocol — not a crash
        Text(result).Should().Contain("Error");
    }

    /// <summary>The null-argument question (CA1062) at the one boundary where an argument arrives from
    /// outside this process: the F13 tools share one input check, and it answers a missing input with the
    /// same one-line refusal an empty input gets — so the guard exists, in the place that can see the
    /// agent's JSON, and no exception path is added where a message already answers.</summary>
    [RequiresCliFact]
    public async Task PipeTools_ANullInput_IsRefusedLikeAnEmptyOne_AndNothingIsAsked()
    {
        //Given a connected MCP server and no reader session: the input check has to answer before the
        // window is ever contacted, so a session complaint here would mean the check did not run
        using var harness = await VaultHarness.CreateAsync();
        await using var client = await ConnectAsync(harness);

        //When the agent calls vault_pipe_allow with an entryPath that is null
        var allow = Text(await client.CallToolAsync("vault_pipe_allow", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["entryPath"] = null,
            ["command"] = "ssh",
            ["purpose"] = "hash the router password for the config file",
        }));

        //Then: the refusal names that input in the words the tool documents
        allow.Should().Contain("entryPath must be a non-empty single line");
        // and: it is not the reader refusing — no window was asked, so no session appears in the answer
        allow.Should().NotContain("session");

        //When the agent calls vault_pipe with a command that is null
        var run = Text(await client.CallToolAsync("vault_pipe", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["entryPath"] = "Network/router-admin",
            ["command"] = null,
        }));

        //Then: the same shape of answer, and no command ran
        run.Should().Contain("command must be a non-empty single line").And.NotContain("session");
    }

    /// <summary>vault_open_approver over stdio: refuses without a request, refuses when
    /// config disables it, and otherwise launches a window or says so honestly (headless
    /// runners take the fallback path).</summary>
    [RequiresCliFact]
    public async Task OpenApprover_Stdio_RefusalsAndLaunchAttempt()
    {
        //Given a throwaway vault pair and three configurations of the same tool: no request, a request
        // with the tool disabled, and a request with it enabled.
        using var harness = await VaultHarness.CreateAsync();

        //When (a) the agent asks with no pending request at all
        {
            await using var client = await ConnectAsync(harness);
            var reply = Text(await client.CallToolAsync("vault_open_approver", new Dictionary<string, object?>(StringComparer.Ordinal)));

            //Then: the refusal arrives over the real protocol
            reply.Should().Contain("no pending promotion request");
        }

        await harness.StageAsync("Inbox", "Windowed", "body");
        await harness.RecordPromotionRequestAsync();

        //When (b) a request exists but the config disables the tool
        harness.WriteConfigFile(harness.Config with { AllowAgentApproverWindow = false });
        {
            await using var client = await ConnectAsync(harness);
            var reply = Text(await client.CallToolAsync("vault_open_approver", new Dictionary<string, object?>(StringComparer.Ordinal)));

            //Then: it refuses, naming the setting — and the request survives the refusal
            reply.Should().Contain("allowAgentApproverWindow is false");
            TestProtocol.ReadPendingRequest(harness.Paths.PendingFile).Should().NotBeNull(); // refusal never consumes the request
        }

        //When (c) the tool is enabled and a request is pending
        harness.WriteConfigFile();
        string enabledReply;
        {
            await using var client = await ConnectAsync(harness);
            enabledReply = Text(await client.CallToolAsync("vault_open_approver", new Dictionary<string, object?>(StringComparer.Ordinal)));
            if (enabledReply.Contains("opened via", StringComparison.Ordinal))
                await ApproverWindowCloser.CloseOpenedWindowAsync(VaultHarness.ServerExePath, TestContext.Current.CancellationToken);
        }

        //Then: a real window or the honest manual fallback — never a silent nothing — and the launcher
        // never consumed the request it was only opening a window about
        enabledReply.Should().MatchRegex("Approver window opened via|Could not open an approver window",
            "expected a launched window or the honest manual fallback");
        TestProtocol.ReadPendingRequest(harness.Paths.PendingFile).Should().NotBeNull(); // the launcher never consumes the request
    }

    private static async Task<McpClient> ConnectAsync(VaultHarness harness)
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
}
