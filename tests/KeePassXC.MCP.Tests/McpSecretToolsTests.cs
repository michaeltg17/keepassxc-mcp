using System.Text.RegularExpressions;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;

namespace KeePassXC.MCP.Tests;

/// <summary>MCP-protocol e2e for the new 0.3.0 tools: tool list — and that every tool on it is a name
/// SPEC.md justifies — value-free receipts,
/// seen-by-model tagging, rotation clearing the audit, and reader-session guidance when
/// no read session exists.</summary>
public class McpSecretToolsTests
{
    /// <summary>The tool surface this program contracts, as one list. Order is transport-defined, so set
    /// equality is the strongest true statement about it. This is also the guard for SECURITY.md invariant
    /// 12: no clipboard-READ tool may ever appear here — vault_copy writes the desktop clipboard and
    /// nothing in this server reads it back. The F13 pair (vault_pipe_allow / vault_pipe) is a pair on
    /// purpose: the ask and the run, with no third form (invariant 14). The list is kept as a field
    /// because the same names are checked against SPEC.md below.</summary>
    private static readonly string[] ContractedToolSurface =
    [
        "vault_generate", "vault_stage_value", "vault_rotate",
        "vault_audit", "vault_audit_dismiss",
        "vault_reader_open", "vault_reader_close", "vault_search", "vault_get",
        "vault_copy_allow", "vault_copy",
        "vault_pipe_allow", "vault_pipe",
        // pre-existing tools stay:
        "vault_stage_entry", "vault_list_staged", "vault_staged_remove", "vault_promote", "vault_open_approver",
    ];

    private static string Text(CallToolResult result) =>
        string.Join('\n', result.Content.OfType<TextContentBlock>().Select(c => c.Text));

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

    [RequiresCliFact]
    public async Task ToolList_IncludesNewFlowTools()
    {
        //Given the built server speaking real MCP over stdio, with a throwaway vault pair — and this
        // repository's SPEC.md, the document that has to justify every entry in that list (INV-K). A copy
        // of the test binaries with no source beside them is a packaging choice, not a finding, so it says
        // so and stops rather than passing quietly.
        var spec = FindSpecText();
        if (spec is null)
            Assert.Skip("no SPEC.md beside these test binaries — the tool list cannot be read against its flows");
        using var harness = await VaultHarness.CreateAsync();
        await using var client = await ConnectAsync(harness);

        //When the agent enumerates tools
        var names = (await client.ListToolsAsync()).Select(t => t.Name).ToList();

        //Then: the surface is exactly the contracted set — no accidental extra or silently
        // dropped tool. (Order is transport-defined, so set equality is the strongest true
        // statement about the list. It is also the guard for SECURITY.md invariant 12: no
        // clipboard-READ tool may ever appear here — vault_copy writes the desktop
        // clipboard and nothing in this server reads it back.)
        names.Should().BeEquivalentTo(ContractedToolSurface);

        //Then: every name in that list appears in SPEC.md **as itself** — delimited on both sides by
        // something that cannot continue an identifier, so a row that writes `vault_audit_dismiss(entryPath?)`
        // counts, while the substring inside it does not let one flow stand in for two tools. INV-K admits a
        // tool only "if a flow in this document justifies it", and three of these names shipped for a year
        // without ever being named in that document: vault_promote and vault_open_approver (0.2.0) and
        // vault_audit_dismiss (0.3.0) — found only when the 0.5.0 docs were written against the code (#92).
        var unnamed = names
            .Where(n => !Regex.IsMatch(spec, "(?<![A-Za-z0-9_])" + Regex.Escape(n) + "(?![A-Za-z0-9_])"))
            .ToList();
        unnamed.Should().BeEmpty(
            "SPEC.md is where a tool is justified; a tool this document does not name is a tool it does not allow (INV-K)");
    }

    [RequiresCliFact]
    public async Task Generate_Then_Rotate_ReplacesValue_ClearsExposure()
    {
        //Given a connected MCP server (value never in any of its parameters here)
        using var harness = await VaultHarness.CreateAsync();
        await using var client = await ConnectAsync(harness);

        //When vault_generate creates a staged entry
        var gen = Text(await client.CallToolAsync("vault_generate", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["label"] = "Svcs/toolgen",
            ["length"] = 24,
        }));

        //Then: the receipt identifies the entry and carries nothing derived from the value — no value,
        // no "Length" key, no "FingerprintSha256" key — while the value really does exist in staging,
        // 24 chars. (One chained contract: markers in, value out — a leak fails the same assertion that
        // verifies the receipt, not a detached follow-up. The key names are asserted because the receipt
        // is serialized from the record's properties: an omitted field is invisible, an empty one is not.)
        gen.Should().Contain("Generated by keepassxc-cli").And.Contain("Svcs/toolgen");

        var value1 = await harness.ReadStagedValueAsync("Svcs/toolgen");
        value1.Should().HaveLength(24);
        gen.Should().NotContain(value1).And.NotContain("\"Length\"").And.NotContain("\"FingerprintSha256\"");

        //Then: provenance records it as generated, with the entry's UUID — identity is what keeps a
        // renamed or promoted entry findable, and it is the only content-free fact the record keeps
        var rec = TestProtocol.ReadProvenance(harness.Paths.ProvenanceFile).Records.Should().ContainSingle().Subject;
        rec.Path.Should().Be("Svcs/toolgen");
        rec.Origin.Should().Be("generated");
        var uuidAfterGen = rec.Uuid;
        uuidAfterGen.Should().NotBeNullOrEmpty();

        //When vault_rotate regenerates the same label at 40 chars
        var rot = Text(await client.CallToolAsync("vault_rotate", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["label"] = "Svcs/toolgen",
            ["length"] = 40,
        }));

        var value2 = await harness.ReadStagedValueAsync("Svcs/toolgen");

        //Then: a different value in the vault, and the rotation receipt is empty of it too
        value2.Should().NotBe(value1).And.HaveLength(40);
        rot.Should().Contain("regenerated").And.NotContain(value2)
            .And.NotContain("\"Length\"").And.NotContain("\"FingerprintSha256\"");

        //Then: provenance still says "generated" and left ONE record for that path — updated in place,
        // not a second row. The record holds no value hash to retire, so what a rotation IS here is
        // that origin tag plus the entry's unchanged UUID: the same entry, with a value no model saw.
        rec = TestProtocol.ReadProvenance(harness.Paths.ProvenanceFile).Records.Should().ContainSingle().Subject;
        rec.Path.Should().Be("Svcs/toolgen");
        rec.Origin.Should().Be("generated");
        rec.Uuid.Should().Be(uuidAfterGen,
            "the rotation changed a field, not the entry; the UUID is how the record survives a rename or promote");

        //Then: the ledger on disk holds nothing about either value. It used to store sha256(value) for
        // both, plus the older one in a retired list — an offline oracle over values nothing could query
        // again. Asserted on the file, because that file is the thing that gets backed up and synced.
        var sidecar = await File.ReadAllTextAsync(harness.Paths.ProvenanceFile, TestContext.Current.CancellationToken);
        sidecar.Should().NotContain(value1).And.NotContain(value2)
            .And.NotContain("fingerprint").And.NotContain("Sha256");

        var audit = Text(await client.CallToolAsync("vault_audit", new Dictionary<string, object?>(StringComparer.Ordinal)));
        audit.Should().Contain("exposed to a model: 0").And.NotContain("ROTATE or dismiss");
    }

    [RequiresCliFact]
    public async Task StageValue_Tool_Tags_SeenByModel_AppearsInAudit_NotEchoed()
    {
        //Given a value the model has already seen (it arrives as a tool argument)
        using var harness = await VaultHarness.CreateAsync();
        await using var client = await ConnectAsync(harness);
        const string value = "tool-seen-value-77aa";

        //When vault_stage_value stages it
        var staged = Text(await client.CallToolAsync("vault_stage_value", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["label"] = "Svcs/deploy",
            ["value"] = value,
            ["username"] = "svc",
            ["notes"] = "printed by service once",
        }));

        //Then: the receipt tags the exposure honestly, carries no value and no field derived from
        // one — and the vault holds exactly what was passed
        staged.Should().Contain("seen-by-model").And.NotContain(value)
            .And.NotContain("\"Length\"").And.NotContain("\"FingerprintSha256\"");

        var stored = await harness.ReadStagedValueAsync("Svcs/deploy");
        stored.Should().Be(value);

        //When the audit is read
        var audit = Text(await client.CallToolAsync("vault_audit", new Dictionary<string, object?>(StringComparer.Ordinal)));

        //Then: the entry is listed with the rotate-or-dismiss remedy
        audit.Should().Contain("Svcs/deploy").And.Contain("ROTATE or dismiss");

        //When the staged entry is rotated (the intended remedy)
        var rot = Text(await client.CallToolAsync("vault_rotate", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["label"] = "Svcs/deploy",
        }));

        //Then: the exposure clears
        rot.Should().Contain("regenerated");
        audit = Text(await client.CallToolAsync("vault_audit", new Dictionary<string, object?>(StringComparer.Ordinal)));
        audit.Should().Contain("exposed to a model: 0");
    }

    [RequiresCliFact]
    public async Task StageValue_ValueFile_StagesUnseen_TagsImported_NotInExposureList()
    {
        //Given a single-line secret that exists only as a file on disk (the WG re-key
        // shape), written with a trailing CRLF the reader must strip
        using var harness = await VaultHarness.CreateAsync();
        await using var client = await ConnectAsync(harness);
        const string value = "wg-fs9Kd0mZq3xT7pLc2vB8nHs1";
        var file = Path.Combine(Path.GetTempPath(), $"mcp-valuefile-{Guid.NewGuid():N}.key");
        try
        {
            await File.WriteAllTextAsync(file, value + "\r\n", TestContext.Current.CancellationToken);

            //When vault_stage_value gets only the PATH
            var staged = Text(await client.CallToolAsync("vault_stage_value", new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["label"] = "Net/server-key",
                ["valueFile"] = file,
            }));

            //Then: the receipt names the imported-from-file channel and carries neither the value, its
            // length, nor a hash of it. This is the channel where a length used to be REAL — the other
            // two echoed the caller's own `length` argument — so it is the one a length could leak.
            staged.Should().Contain("imported-from-file").And.NotContain(value)
                .And.NotContain("\"Length\"").And.NotContain("\"FingerprintSha256\"");

            //Then: staging holds EXACTLY the file's bytes minus the line ending —
            // the flow is faithful, not just clean
            var stored = await harness.ReadStagedValueAsync("Net/server-key");
            stored.Should().Be(value);

            //Then: provenance records the honest channel, and keeps identity while dropping
            // everything value-derived: path and UUID survive, the file holds no hash of the value.
            var prov = TestProtocol.ReadProvenance(harness.Paths.ProvenanceFile);
            var rec = prov.Records.Should().ContainSingle().Subject;
            rec.Path.Should().Be("Net/server-key");
            rec.Origin.Should().Be("imported-from-file");
            rec.Uuid.Should().NotBeNullOrEmpty("the UUID is how a renamed or promoted entry stays findable");

            var sidecar = await File.ReadAllTextAsync(harness.Paths.ProvenanceFile, TestContext.Current.CancellationToken);
            sidecar.Should().NotContain(value).And.NotContain("fingerprint");

            //Then: the audit reports nothing to rotate — no model ever saw the value
            var audit = Text(await client.CallToolAsync("vault_audit", new Dictionary<string, object?>(StringComparer.Ordinal)));
            audit.Should().Contain("Net/server-key").And.Contain("exposed to a model: 0")
                 .And.NotContain("ROTATE or dismiss");

            //Then: the file on disk was left untouched (we never consume user files)
            (await File.ReadAllTextAsync(file, TestContext.Current.CancellationToken)).Should().Be(value + "\r\n");
        }
        finally { File.Delete(file); }
    }

    [RequiresCliFact]
    public async Task StageValue_ValueFile_Errors_NeverEchoContent_LeaveNothingStaged()
    {
        //Given the error shapes that must never turn into a half-staged entry or a
        // receipt that leaks the value: multi-line file, missing file, both/neither channel
        using var harness = await VaultHarness.CreateAsync();
        await using var client = await ConnectAsync(harness);
        var multi = Path.Combine(Path.GetTempPath(), $"mcp-valuefile-{Guid.NewGuid():N}.pem");
        await File.WriteAllTextAsync(multi, "first-secret-line\nsecond-secret-line\n", TestContext.Current.CancellationToken);
        try
        {
            // a multi-line file is rejected outright — staging its first line would
            // silently store the wrong bytes
            var multiline = Text(await client.CallToolAsync("vault_stage_value", new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["label"] = "Net/bad",
                ["valueFile"] = multi,
            }));
            multiline.Should().Contain("more than one line").And.NotContain("first-secret-line");

            var missing = Text(await client.CallToolAsync("vault_stage_value", new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["label"] = "Net/bad",
                ["valueFile"] = Path.Combine(Path.GetTempPath(), $"nope-{Guid.NewGuid():N}"),
            }));
            missing.Should().Contain("No file at");

            // exactly-one-channel guard: both parameters, and neither
            var both = Text(await client.CallToolAsync("vault_stage_value", new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["label"] = "Net/bad",
                ["value"] = "inline",
                ["valueFile"] = multi,
            }));
            var neither = Text(await client.CallToolAsync("vault_stage_value", new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["label"] = "Net/bad",
            }));
            both.Should().Contain("exactly one of");
            neither.Should().Contain("exactly one of");
        }
        finally { File.Delete(multi); }

        //Then: nothing was staged and no half-written provenance record exists
        (await harness.StagedEntryPathsAsync()).Should().BeEmpty();
        TestProtocol.ReadProvenance(harness.Paths.ProvenanceFile).Records.Should().BeEmpty();
    }

    [RequiresCliFact]
    public async Task AuditDismiss_SingleAndAll()
    {
        //Given two seeded seen-by-model records
        using var harness = await VaultHarness.CreateAsync();
        await using var client = await ConnectAsync(harness);

        TestProtocol.SeedProvenance(harness.Paths,
            ("A/one", null, "seen-by-model"),
            ("A/two", null, "seen-by-model"));

        //When one entry is dismissed
        var one = Text(await client.CallToolAsync("vault_audit_dismiss", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["entryPath"] = "A/one",
        }));

        //Then: exactly that record is gone
        one.Should().Contain("Dismissed");
        TestProtocol.ReadProvenance(harness.Paths.ProvenanceFile).Records.Should().ContainSingle();

        //When dismiss-all runs
        var all = Text(await client.CallToolAsync("vault_audit_dismiss", new Dictionary<string, object?>(StringComparer.Ordinal)));

        //Then: the sidecar is empty — an honest zero, not a guess
        all.Should().Contain("discarded");
        TestProtocol.ReadProvenance(harness.Paths.ProvenanceFile).Records.Should().BeEmpty();
    }

    [RequiresCliFact]
    public async Task SearchWithoutSession_GuidesToReader()
    {
        //Given no reader session is open
        using var harness = await VaultHarness.CreateAsync();
        await using var client = await ConnectAsync(harness);

        //When vault_search is called anyway
        var reply = Text(await client.CallToolAsync("vault_search", new Dictionary<string, object?>(StringComparer.Ordinal) { ["term"] = "x" }));

        //Then: guidance to open a reader session —
        // not a stack trace or an empty result pretending success
        reply.Should().Contain("No reader session").And.Contain("keepassxc-mcp reader");
    }

    /// <summary>The specification these binaries were built against, found by walking up from the test
    /// assembly to the directory that holds both SPEC.md and the project that produced this assembly —
    /// the same tree the build used, so the check cannot drift from what was compiled. Null when the
    /// binaries have no source beside them.</summary>
    private static string? FindSpecText()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var spec = Path.Combine(dir.FullName, "SPEC.md");
            var project = Path.Combine(dir.FullName, "src", "KeePassXC.MCP", "KeePassXC.MCP.csproj");
            if (File.Exists(spec) && File.Exists(project)) return File.ReadAllText(spec);
            dir = dir.Parent;
        }
        return null;
    }
}
