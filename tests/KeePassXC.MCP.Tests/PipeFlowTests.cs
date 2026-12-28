
namespace KeePassXC.MCP.Tests;

/// <summary>F13 end-to-end (SPEC.md F13, SECURITY.md invariant 14): a real reader process reads one
/// entry's password and runs a real command with it on standard input. Two claims have to hold at the
/// same time, and they are asserted together — the value really does reach the child (its own output
/// proves it: an echo of stdin can only print what it was handed), and nothing the agent can read
/// carries it (not the tool receipt, not the reader protocol files, not the window's log).
///
/// The permission is granted by typing `y`/`a` in the reader window (PtyTerminal), like a person
/// answering. The rule being tested here beyond the grant itself is the narrower one F13 adds: the
/// permission is for that entry WITH that exact command, so a different command is a new ask.</summary>
public partial class PipeFlowTests
{
    private static string Text(ModelContextProtocol.Protocol.CallToolResult result) =>
        string.Join('\n', result.Content.OfType<ModelContextProtocol.Protocol.TextContentBlock>().Select(c => c.Text));

    /// <summary>One F13 call's arguments. The purpose is here by default because the ask now requires it:
    /// a test that never states why it is asking would be asserting a prompt the human could not answer
    /// (#91), and every call would have to remember to say it. Pass `purpose` to change the stated reason —
    /// which is how the drift case stays honest about being the same grant. Kept short like every phrase
    /// asserted in a window: the record line already names a whole command.</summary>
    private static Dictionary<string, object?> Args(string entryPath, string command, string[] args,
        string purpose = "set the svc password", bool again = false, int timeoutSeconds = 0) => new(StringComparer.Ordinal)
        {
            ["entryPath"] = entryPath,
            ["command"] = command,
            ["purpose"] = purpose,
            ["args"] = args,
            ["again"] = again,
            ["timeoutSeconds"] = timeoutSeconds,
        };

    /// <summary>The window is a 200-column terminal and soft-wraps a long record line at a word boundary,
    /// so a line that carries a whole command plus its reason arrives split across two lines. The claim is
    /// about the record, not about the terminal's width, so the assertion re-joins the whitespace.</summary>
    private static string Flat(string window) => Whitespace.Replace(window, " ");

    [System.Text.RegularExpressions.GeneratedRegex(@"\s+")]
    private static partial System.Text.RegularExpressions.Regex Whitespace { get; }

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
           .And.Contain("stdout").And.Contain(TestProtocol.MaskedValueText)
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

        //Then: #91 — the reason the agent gave is in front of the human at the ask and next to the run
        // afterwards, so the window's record says why each run happened. It is the agent's own sentence,
        // attributed as such, and still no value.
        Flat(await reader.Window).Should().Contain("agent says : set the svc password")
            .And.Contain("for: set the svc password");
    }

    [RequiresPipeFact]
    public async Task Purpose_IsRequiredToAsk_ButChangingItDecidesNothing_AndTheWindowShowsTheChange()
    {
        //Given one entry and a window whose human answers `a` for the command they are shown. The
        // property under test is #91's boundary: a stated reason informs the human, it is never part of
        // the permission, so re-wording it must not open a new question or a new decision.
        using var h = await VaultHarness.CreateAsync();
        var secret = "pipe-purpose-" + Guid.NewGuid().ToString("n");
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/PipeWhy", secret);

        using var reader = ClipboardHarness.StartReader(h, ["a"]);
        await ClipboardHarness.WaitSessionOpenAsync(h);
        await using var client = await ClipboardHarness.ConnectAsync(h);

        //When the agent asks with no stated reason at all
        var noPurpose = Text(await client.CallToolAsync("vault_pipe_allow",
            new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["entryPath"] = "Inbox/PipeWhy",
                ["command"] = StdinEchoProbe.Command,
                ["args"] = StdinEchoProbe.Args,
            }));

        //Then: refused, at whichever layer notices — the schema makes the parameter required, and an empty
        // reason reaches the tool's own check and says what to add. Either way nothing reaches the queue:
        // the human is never interrupted by a question they cannot answer.
        noPurpose.Should().Contain("vault_pipe_allow").And.NotContain("Allowed");
        var blank = Text(await client.CallToolAsync("vault_pipe_allow",
            new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["entryPath"] = "Inbox/PipeWhy",
                ["command"] = StdinEchoProbe.Command,
                ["purpose"] = "",
                ["args"] = StdinEchoProbe.Args,
            }));
        blank.Should().StartWith("Error:").And.Contain("purpose is required")
            .And.Contain("far side").And.Contain("nothing was asked");

        //When the same ask carries a reason
        var allowed = Text(await client.CallToolAsync("vault_pipe_allow",
            Args("Inbox/PipeWhy", StdinEchoProbe.Command, StdinEchoProbe.Args, purpose: "hash it for the login file")));

        //Then: that is the whole flow — one prompt, one session grant for that entry with that command
        allowed.Should().Contain("Allowed for this session").And.NotContain(secret);

        //When a run restates its reason differently, and the standing answer is then checked with a third wording
        var ran = Text(await client.CallToolAsync("vault_pipe",
            Args("Inbox/PipeWhy", StdinEchoProbe.Command, StdinEchoProbe.Args, purpose: "the login file needs it now")));
        var recheck = Text(await client.CallToolAsync("vault_pipe_allow",
            Args("Inbox/PipeWhy", StdinEchoProbe.Command, StdinEchoProbe.Args, purpose: "same task, different words", again: true)));

        //Then: the run needed no new permission — the grant is entry + exact command — and the receipt
        // for the re-check says the human was not asked again.
        ran.Should().Contain("exited with code 0").And.NotContain(secret);
        recheck.Should().Contain("You were not asked again");

        //Then: close the window. One ask happened in the whole run, so a changed reason never minted a
        // second question, and the human who was not interrupted can still read what the agent now claims.
        await client.CallToolAsync("vault_reader_close", new Dictionary<string, object?>(StringComparer.Ordinal));
        await reader.WaitForExitAsync(TestContext.Current.CancellationToken);
        var window = await reader.Window;
        Flat(window).Should().Contain("agent says : hash it for the login file")
            .And.Contain("for: the login file needs it now")
            .And.Contain("(the reason it says now: same task, different words)");
        Count(window, "pipe ask").Should().Be(1, "a re-worded reason is not a new question about the same entry and command");

        //Then: the reason is not a value channel. The agent's own words went through the protocol file
        // for the moment that request was queued, and this scan of the config dir is the claim that
        // nothing this program keeps holds any of it.
        ReaderProtocolFilesTests.AssertNoSecretBytes(h.Paths, secret);
    }

    private static int Count(string haystack, string needle)
    {
        var n = 0;
        for (var i = haystack.IndexOf(needle, StringComparison.Ordinal); i >= 0; i = haystack.IndexOf(needle, i + needle.Length, StringComparison.Ordinal))
            n++;
        return n;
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
        var added = await h.Cli.AddWithValueAsync(h.MainPath, VaultHarness.MainPassword, keyfilePath: null,
            "Docker UI", secret, "root-level entry, spaced name", "svc-user", "https://example.test");
        added.Success.Should().BeTrue(added.FailureSummary);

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
        ran.Should().Contain("exited with code 0").And.Contain(TestProtocol.MaskedValueText).And.NotContain(secret);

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
        var allow = await TestProtocol.AskAsync(h.Paths, "pipe-allow", "Inbox/PipeMissing",
            TimeSpan.FromMinutes(4),
            TestContext.Current.CancellationToken, command: missing);

        //Then: the ask itself is answered normally
        allow.Ok.Should().BeTrue(allow.Error ?? "the ask failed");
        allow.Output.Should().Be("once");

        //When the pipe runs anyway
        // Waited past the child's own limit (30 s by default) plus the round trip, so a slow answer cannot be
        // mistaken for the missing program this case is about.
        var ran = await TestProtocol.AskAsync(h.Paths, "pipe", "Inbox/PipeMissing",
            TimeSpan.FromSeconds(30 + 20), TestContext.Current.CancellationToken, command: missing);

        //Then: a missing program is an ordinary answer, not a crash — the protocol replies, the child
        // exit code is nonzero, stderr names the command that could not start, and the value is not in
        // any of it, so the agent can read it and fix the name.
        ran.Ok.Should().BeTrue(ran.Error ?? "the run failed"); // the protocol answered; the command did not exist
        var wire = TestProtocol.ReadPipeResult(ran.Output);
        wire.ExitCode.Should().NotBe(0);
        wire.StdErr.Should().Contain("could not start").And.Contain(missing).And.NotContain(secret);

        await ClipboardHarness.CloseAndKillAsync(h, reader);
    }

    [RequiresByteCountFact]
    public async Task TheChildReceivesTheValueAndExactlyOneByteOfLineEnding_OnEveryPlatform()
    {
        //Given what the first real use of F13 showed: a value was piped over ssh into a command that read
        // stdin and built a JSON body with it; the endpoint answered 400 — a raw CR is not legal inside a
        // JSON string, and `WriteLine` puts Environment.NewLine there, which on Windows is CRLF. The
        // consumer that had worked did so by accident: `--hash-password` trims trailing newlines itself.
        //
        // The witness is a child that reports how many BYTES its standard input held. It used to be an
        // in-process check of the payload string, kept because the only byte-exact witness — a raw echo —
        // exists on the leg where the line ending was already LF. A byte count works on either leg and needs
        // no echo: the value is ASCII here, so the payload is legal only at exactly its length plus one
        // byte — a carriage return would make it one longer, no framing one shorter. And a count is not a
        // value, so it can come back in a tool result without weakening INV-A/INV-E.
        using var h = await VaultHarness.CreateAsync();
        var secret = "pipe-bytes-" + Guid.NewGuid().ToString("n"); // ASCII on purpose: bytes == characters
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/ByteCount", secret);

        using var reader = ClipboardHarness.StartReader(h, ["a"]);
        await ClipboardHarness.WaitSessionOpenAsync(h);
        await using var client = await ClipboardHarness.ConnectAsync(h);

        //When the human allows that command for the session and the agent runs it
        Text(await client.CallToolAsync("vault_pipe_allow",
            Args("Inbox/ByteCount", StdinByteCounterProbe.Command, StdinByteCounterProbe.Args)));
        var ran = Text(await client.CallToolAsync("vault_pipe",
            Args("Inbox/ByteCount", StdinByteCounterProbe.Command, StdinByteCounterProbe.Args)));

        //Then: the child counted the value and one byte of framing — nothing else arrived, and the framing is
        // not the platform's line break.
        ran.Should().Contain("exited with code 0", "the counting command ran");
        ran.Should().Contain("bytes=" + (secret.Length + 1),
            $"the child was given its {secret.Length} bytes of value plus exactly one byte of line ending");

        //Then: the answer still carries none of the value's bytes, and neither do the protocol files that
        // held the whole exchange — the count is what travelled, not the secret.
        ran.Should().NotContain(secret);
        ReaderProtocolFilesTests.AssertNoSecretBytes(h.Paths, secret);

        await ClipboardHarness.CloseAndKillAsync(h, reader);
    }
}
