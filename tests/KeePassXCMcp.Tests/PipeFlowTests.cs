using KeePassXCMcp.Infra;

namespace KeePassXCMcp.Tests;

/// <summary>F13 end-to-end (SPEC.md F13, SECURITY.md invariant 14): a real reader process reads one
/// entry's password and runs a real command with it on standard input. Two claims have to hold at the
/// same time, and they are asserted together — the value really does reach the child (its own output
/// proves it: an echo of stdin can only print what it was handed), and nothing the agent can read
/// carries it (not the tool receipt, not the reader protocol files, not the window's log).
///
/// The permission is granted by typing `y`/`a` in the reader window (PtyTerminal), like a person
/// answering. The rule being tested here beyond the grant itself is the narrower one F13 adds: the
/// permission is for that entry WITH that exact command, so a different command is a new ask.</summary>
public class PipeFlowTests
{
    private static string Text(ModelContextProtocol.Protocol.CallToolResult result) =>
        string.Join("\n", result.Content.OfType<ModelContextProtocol.Protocol.TextContentBlock>().Select(c => c.Text));

    private static Dictionary<string, object?> Args(string entryPath, string command, string[] args,
        bool again = false, int timeoutSeconds = 0) => new(StringComparer.Ordinal)
    {
        ["entryPath"] = entryPath,
        ["command"] = command,
        ["args"] = args,
        ["again"] = again,
        ["timeoutSeconds"] = timeoutSeconds,
    };

    [RequiresPipeFact]
    public async Task VaultPipe_RunsOnlyWhatTheHumanAllowed_MasksTheValue_AndANewCommandIsANewAsk()
    {
        //Given one main-vault entry, and a command that can only echo what it is handed
        using var h = await VaultHarness.CreateAsync();
        var secret = "pipe-flow-" + Guid.NewGuid().ToString("n");
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/PipeSvc", secret);

        using var reader = ClipboardHarness.StartReader(h, ["a"]); // the human allows THIS command, for the session
        await ClipboardHarness.WaitSessionOpenAsync(h);
        await using var client = await ClipboardHarness.ConnectAsync(h);

        //When the agent asks for a run with no permission
        var refused = Text(await client.CallToolAsync("vault_pipe", Args("Inbox/PipeSvc", StdinEchoProbe.Command, StdinEchoProbe.Args)));

        //Then: it refuses and nothing runs. "Nothing ran" is proven below by the absence of any
        // pipe run line until the ask happens.
        refused.Should().Contain("not allowed").And.Contain("vault_pipe_allow").And.NotContain(secret);

        //Then: permission for that entry with that command — the ask names the command, which is the
        // whole point of gating this flow at all.
        var allow = Text(await client.CallToolAsync("vault_pipe_allow", Args("Inbox/PipeSvc", StdinEchoProbe.Command, StdinEchoProbe.Args)));
        allow.Should().Contain("Allowed for this session").And.Contain(StdinEchoProbe.Command).And.NotContain(secret);

        //When the run happens
        var ran = Text(await client.CallToolAsync("vault_pipe", Args("Inbox/PipeSvc", StdinEchoProbe.Command, StdinEchoProbe.Args)));

        //Then: the child received the value (its echo proves it) and the
        // masking caught it — the receipt shows an output section with the value replaced.
        ran.Should().Contain("exited with code 0")
           .And.Contain("stdout").And.Contain(Redact.Marker)
           .And.NotContain(secret);

        //Then: the protocol files, which carry the whole exchange including the child's output,
        // still hold none of the value's bytes. This is the claim that masking is load-bearing:
        // without it the answer would be sitting in a plaintext file on disk.
        ReaderProtocolFilesTests.AssertNoSecretBytes(h.Paths, secret);

        //Then: a session permission covers THIS command. Adding one argument is a different command, and
        // a different command is a different question — the narrower half of INV-G for this flow.
        var changed = Text(await client.CallToolAsync("vault_pipe",
            Args("Inbox/PipeSvc", StdinEchoProbe.Command, [.. StdinEchoProbe.Args, "extra"])));
        changed.Should().Contain("no permission for").And.Contain("different command").And.NotContain(secret);

        //Then: close the window and read its log. Every ask, grant and run is there, with the exact
        // command a human agreed to — and never the value itself.
        await client.CallToolAsync("vault_reader_close", new Dictionary<string, object?>(StringComparer.Ordinal));
        await reader.WaitForExitAsync(TestContext.Current.CancellationToken);
        (await reader.Window)
            .Should().Contain("pipe NO").And.Contain("pipe ask").And.Contain("pipe allow").And.Contain("pipe run")
            .And.Contain("Inbox/PipeSvc").And.Contain(StdinEchoProbe.Command)
            .And.NotContain(secret);
    }

    [RequiresPipeFact]
    public async Task OneRunPermission_IsSpentByTheRun_AndOnlyAReaskOpensItAgain()
    {
        //Given the human answers `y` (this one run), and only later `a` (the session), at the
        // second prompt — the first answer must not be reused silently for a second run.
        using var h = await VaultHarness.CreateAsync();
        var secret = "pipe-oncerun-" + Guid.NewGuid().ToString("n");
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/PipeOnce", secret);

        using var reader = ClipboardHarness.StartReader(h, ["y", "a"]);
        await ClipboardHarness.WaitSessionOpenAsync(h);
        await using var client = await ClipboardHarness.ConnectAsync(h);

        var once = Text(await client.CallToolAsync("vault_pipe_allow", Args("Inbox/PipeOnce", StdinEchoProbe.Command, StdinEchoProbe.Args)));
        once.Should().Contain("Allowed once");

        var first = Text(await client.CallToolAsync("vault_pipe", Args("Inbox/PipeOnce", StdinEchoProbe.Command, StdinEchoProbe.Args)));
        first.Should().Contain("exited with code 0");

        //When the same run is requested again without re-asking
        var second = Text(await client.CallToolAsync("vault_pipe", Args("Inbox/PipeOnce", StdinEchoProbe.Command, StdinEchoProbe.Args)));

        //Then: it is refused, and the refusal says why in a way the agent can act on (the permission
        // spent itself).
        second.Should().Contain("one-time permission").And.Contain("already used").And.NotContain(secret);

        //Then: checking without `again` does not interrupt the human again — it reports the spent
        // state, which is also how an agent avoids asking twice by accident.
        var check = Text(await client.CallToolAsync("vault_pipe_allow", Args("Inbox/PipeOnce", StdinEchoProbe.Command, StdinEchoProbe.Args)));
        check.Should().Contain("allowed for one run").And.Contain("again:true");

        //When the agent re-asks on purpose
        var again = Text(await client.CallToolAsync("vault_pipe_allow",
            Args("Inbox/PipeOnce", StdinEchoProbe.Command, StdinEchoProbe.Args, again: true)));

        //Then: the human is asked (the second `a`), and the run
        // is allowed for the rest of the session.
        again.Should().Contain("Allowed for this session");

        var third = Text(await client.CallToolAsync("vault_pipe", Args("Inbox/PipeOnce", StdinEchoProbe.Command, StdinEchoProbe.Args)));
        third.Should().Contain("exited with code 0").And.NotContain(secret);

        ReaderProtocolFilesTests.AssertNoSecretBytes(h.Paths, secret);
        await ClipboardHarness.CloseAndKillAsync(h, reader);
    }

    [RequiresPipeFact]
    public async Task AnEntryPathWithASpaceAndNoGroup_IsTheSameFlow()
    {
        //Given a main vault entry that sits at the top level and is called "Docker UI": real vaults name
        // entries like people, not like identifiers, and a flow that only works for `a/b/c` would fail
        // the first real entry the operator reaches for. The path travels as ONE argv element to
        // keepassxc-cli (`show -q -s -a Password`) and as one JSON string over the reader protocol, so a
        // space and an empty group must be ordinary.
        using var h = await VaultHarness.CreateAsync();
        var secret = "pipe-space-" + Guid.NewGuid().ToString("n");
        var added = await h.Cli.AddWithValueAsync(h.MainPath, VaultHarness.MainPassword, null,
            "Docker UI", new Secret(secret), "root-level entry, spaced name", "svc-user", "https://example.test");
        Assert.True(added.Success, added.FailureSummary);

        using var reader = ClipboardHarness.StartReader(h, ["a"]);
        await ClipboardHarness.WaitSessionOpenAsync(h);
        await using var client = await ClipboardHarness.ConnectAsync(h);

        //When the agent is given permission for that path
        const string path = "Docker UI";
        var allow = Text(await client.CallToolAsync("vault_pipe_allow", Args(path, StdinEchoProbe.Command, StdinEchoProbe.Args)));

        //Then: the ask is answered for the path exactly as spelled, space included
        allow.Should().Contain("Allowed for this session").And.Contain(path);

        //When the value is then piped to a child
        var ran = Text(await client.CallToolAsync("vault_pipe", Args(path, StdinEchoProbe.Command, StdinEchoProbe.Args)));

        //Then: the child runs, its output is masked, and the value reaches neither receipt
        ran.Should().Contain("exited with code 0").And.Contain(Redact.Marker).And.NotContain(secret);

        //Then: the entry was found by that name — a missing entry answers as a missing entry, and this
        // did not — and no protocol file carries the value either
        await ClipboardHarness.CloseAndKillAsync(h, reader);
        ReaderProtocolFilesTests.AssertNoSecretBytes(h.Paths, secret);
    }

    [RequiresPipeFact]
    public async Task CommandThatDoesNotExist_IsAnsweredHonestly()
    {
        //Given a main vault entry and a reader session. This one goes through the reader protocol
        // directly rather than MCP because the claim is about the answer the reader gives, and no
        // client is needed to see it.
        using var h = await VaultHarness.CreateAsync();
        var secret = "pipe-nosuch-" + Guid.NewGuid().ToString("n");
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/PipeMissing", secret);

        using var reader = ClipboardHarness.StartReader(h, ["y"]);
        await ClipboardHarness.WaitSessionOpenAsync(h);

        //When the human grants a pipe to a program that does not exist anywhere
        const string missing = "definitely-not-a-command-anywhere";
        var allow = await ReaderClient.SendAsync(h.Paths, "pipe-allow", "Inbox/PipeMissing",
            ReaderProtocol.ConsentPromptTimeout + TimeSpan.FromSeconds(30),
            TestContext.Current.CancellationToken, command: missing);

        //Then: the ask itself is answered normally
        Assert.True(allow.Ok, allow.Error ?? "the ask failed");
        Assert.Equal("once", allow.Output);

        //When the pipe runs anyway
        var ran = await ReaderClient.SendAsync(h.Paths, "pipe", "Inbox/PipeMissing",
            ReaderProtocol.PipeResultWindow(0), TestContext.Current.CancellationToken, command: missing);

        //Then: a missing program is an ordinary answer, not a crash — the protocol replies, the child
        // exit code is nonzero, stderr names the command that could not start, and the value is not in
        // any of it, so the agent can read it and fix the name.
        Assert.True(ran.Ok, ran.Error ?? "the run failed"); // the protocol answered; the command did not exist
        var wire = System.Text.Json.JsonSerializer.Deserialize<PipeWire>(ran.Output,
            new System.Text.Json.JsonSerializerOptions { PropertyNameCaseInsensitive = true })!;
        Assert.NotEqual(0, wire.ExitCode);
        wire.StdErr.Should().Contain("could not start").And.Contain(missing).And.NotContain(secret);

        await ClipboardHarness.CloseAndKillAsync(h, reader);
    }

    [Fact]
    public void ThePayloadIsTheValueAndOneLineFeed_OnEveryPlatform()
    {
        //Given what the first real use of F13 showed: a value was piped over ssh into a command that read
        // stdin and built a JSON body with it; the endpoint answered 400 — a raw CR is not legal
        // inside a JSON string, and `WriteLine` puts Environment.NewLine there, which on Windows is
        // CRLF. The consumer that had worked did so by accident: `--hash-password` trims trailing
        // newlines itself. This is asserted here, and not only through a child, because the child
        // witness that sees a line ending at all is a raw echo (`cat`), which exists on the leg
        // where the line ending was already LF. Windows is where the defect lived and has no such
        // witness, so the contract is named (ValuePipe.StdinPayload) and checked where it is
        // written.
        var value = "pipe-payload-" + Guid.NewGuid().ToString("n");

        //When the stdin payload for that value is built
        var payload = ValuePipe.StdinPayload(value);

        //Then: it is the value and one line feed — no carriage return anywhere, on any platform, and the
        // framing is exactly one byte
        payload.Should().Be(value + "\n");
        payload.Should().NotContain("\r");
        payload.Length.Should().Be(value.Length + 1); // one byte of framing: the line feed, nothing else
    }

    [RequiresRawEchoFact]
    public async Task TheChildReceivesTheValueThenOneLineFeed_NotThePlatformsLineBreak()
    {
        //Given a raw echo child (`cat`): its output IS its input, byte for byte, so after masking exactly
        // one marker and one newline may come back. Where only a line reader exists (findstr writes
        // its own terminator and cannot tell LF from CRLF) this test skips — the platform half is
        // covered by the payload test above.
        var secret = "pipe-bytes-" + Guid.NewGuid().ToString("n");

        //When a value is piped to that child
        var outcome = await ValuePipe.RunAsync("cat", [], secret, TimeSpan.FromSeconds(30), []);

        //Then: the child really received the value and one line feed — not the platform's line break
        outcome.Ran.Should().BeTrue(outcome.StdinError ?? "the child took the value");
        outcome.ExitCode.Should().Be(0);
        outcome.StdOut.Should().Be(Redact.Marker + "\n");
        outcome.StdErr.Should().BeEmpty();
    }
}
