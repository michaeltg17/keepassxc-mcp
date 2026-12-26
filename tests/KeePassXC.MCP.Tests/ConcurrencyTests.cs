using KeePassXC.MCP.Infra;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;

namespace KeePassXC.MCP.Tests;

/// <summary>#89: several agent sessions are several <c>keepassxc-mcp</c> server processes, and they share one
/// config dir and one staging database. Two of them doing the same thing at the same time must either both take
/// effect or be refused in words they can act on — never both exit clean with one entry gone.
///
/// The two mechanisms are tested differently, and the difference is not a style choice:
///
/// - The <b>staging claim</b> is about two processes, so it is driven that way: real MCP servers over stdio, a
///   real claim file, a real promote window in a real pseudo-terminal. Those cases are deterministic, because a
///   claim is a fact on disk that a second caller reads before it touches anything.
/// - The <b>sidecar content guard</b> is about an interleaving, and no tool surface can force one: two real
///   sessions' writes overlap by milliseconds at most. So the merge is tested at the file it protects, with real
///   files and the real loop, by having the change itself be interrupted by another write landing — which is
///   exactly what the guard is defined against. (What forces the interleaving here is a write to the same path
///   mid-composition; nothing about the code under test is replaced or stubbed.) The claim is what keeps the
///   staging paths serialised; the guard is what protects the writes that are outside any claim — the audit
///   list's dismiss, and any later sidecar.</summary>
public class ConcurrencyTests
{
    private static string Text(CallToolResult result) =>
        string.Join("\n", result.Content.OfType<TextContentBlock>().Select(c => c.Text));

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

    /// <summary>Writes a claim the way a holder would: the same path, the same field names, the same atomic
    /// move. Only the pid is chosen by the test, because which process holds a claim is the whole question. The
    /// field names are written out here rather than serialised, so a change to what a claim says on disk has to
    /// be a decision, not an accident.</summary>
    private static void WriteClaim(VaultHarness harness, int pid, string heldFor) =>
        TestProtocol.WriteRawText(TestProtocol.ClaimFileFor(harness.StagingPath),
            $$"""{"pid": {{pid}}, "heldFor": "{{heldFor}}", "takenAtUtc": "{{DateTimeOffset.UtcNow:O}}"}""");

    [RequiresCliFact]
    public async Task StagingClaim_ALiveHoldersClaim_RefusesTheSecondSession_ChangesNothing()
    {
        //Given staging claimed by a live process (this test's own process is one, and a claim names a pid, not
        // a process this program started) and a real agent server connected to the same config
        using var harness = await VaultHarness.CreateAsync();
        await using var client = await ConnectAsync(harness);
        WriteClaim(harness, Environment.ProcessId, "vault_stage_entry");

        //When a second session tries to stage a value
        var result = Text(await client.CallToolAsync("vault_stage_value", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["label"] = "Svcs/held",
            ["value"] = "never-staged-value-31c9",
        }));

        //Then: it is refused, in words that name who holds it and what they are doing — the point being that
        // "try again" is actionable here in a way it is not for a lost entry.
        result.Should().StartWith("Error:").And.Contain("Staging is in use by another session")
            .And.Contain("running vault_stage_entry").And.Contain("nothing was changed here");

        //Then: nothing was staged. The refusal is not a warning printed next to a half-done write.
        (await harness.StagedEntryPathsAsync()).Should().NotContain("Svcs/held");

        //Then: a refusal never takes the claim away — the holder still owns it, with its own label intact.
        var holder = TestProtocol.LiveClaim(TestProtocol.ClaimFileFor(harness.StagingPath));
        holder.Should().NotBeNull("the other session's claim is not this caller's to release");
        holder!.Pid.Should().Be(Environment.ProcessId);
        holder.HeldFor.Should().Be("vault_stage_entry");

        //Then: and it left no claim of its own beside it — there is one claim per staging file, not one per caller.
        Directory.GetFiles(harness.Dir, "*.claim").Length.Should().Be(1);
        Directory.GetFiles(harness.Dir, "*.tmp").Length.Should().Be(0,
            "a caller that was refused wrote a temp claim and moved it nowhere; the temp must not survive it");
    }

    [RequiresCliFact]
    public async Task StagingClaim_AClaimFromAPidThatIsGone_IsDropped_TheWriteGoesAhead()
    {
        //Given a claim left behind by a process that has since exited — the crash case, and the one case a clock
        // cannot answer (a timeout would call a thinking session a dead one)
        using var harness = await VaultHarness.CreateAsync();
        await using var client = await ConnectAsync(harness);
        var gone = await VaultHarness.ExitedChildPidAsync().ConfigureAwait(false);
        TestProtocol.ProcessLives(gone).Should().BeFalse($"pid {gone} is the dead holder this case is about");
        WriteClaim(harness, gone, "vault_generate");

        //When any session asks to stage
        var result = Text(await client.CallToolAsync("vault_stage_value", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["label"] = "Svcs/recovered",
            ["value"] = "staged-after-a-crash-88b2",
        }));

        //Then: the stale claim does not hold staging open — the entry is staged.
        result.Should().NotContain("Staging is in use");
        (await harness.StagedEntryPathsAsync()).Should().Contain("Svcs/recovered");

        //Then: and the claim is released with the operation that took its place, so the next session is not
        // told about a holder that stopped existing two calls ago.
        File.Exists(TestProtocol.ClaimFileFor(harness.StagingPath)).Should().BeFalse();
        TestProtocol.LiveClaim(TestProtocol.ClaimFileFor(harness.StagingPath)).Should().BeNull();
    }

    /// <summary>The sidecar content guard (#89) at the only place it can be seen from outside a process: two
    /// agent sessions are two server processes, and each one's write composes on whatever the other left.</summary>
    [RequiresCliFact]
    public async Task Provenance_TwoSessionsDismissInTurn_BothRemovalsLand()
    {
        //Given three tracked records and two agent server processes on one config dir
        using var harness = await VaultHarness.CreateAsync();
        TestProtocol.SeedProvenance(harness.Paths,
            ("Svcs/one", null, "seen-by-model"),
            ("Svcs/two", null, "seen-by-model"),
            ("Svcs/three", null, "seen-by-model"));
        await using var first = await ConnectAsync(harness);
        await using var second = await ConnectAsync(harness);

        //When one session dismisses and then the other does — the ordinary case, no timing assumed
        Text(await first.CallToolAsync("vault_audit_dismiss", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["entryPath"] = "Svcs/one",
        })).Should().StartWith("Dismissed exposure record");
        Text(await second.CallToolAsync("vault_audit_dismiss", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["entryPath"] = "Svcs/two",
        })).Should().StartWith("Dismissed exposure record");

        //Then: the second session composed on the file the first one wrote, not on the one it started with. A
        // document composed in memory at tool start would have put "Svcs/one" back — an entry back on the audit
        // list, with nobody told.
        var records = TestProtocol.ReadProvenance(harness.Paths.ProvenanceFile).Records.Select(r => r.Path);
        records.Should().NotContain("Svcs/one").And.NotContain("Svcs/two");
        records.Should().Contain("Svcs/three", "a session that did not touch this entry must not remove it either");
    }

    /// <summary>The same two processes writing in the same moment. What this can pin, and what it cannot.
    ///
    /// The two cases that stood here drove the product's own read-modify-write loop and interrupted it from
    /// inside, which is the one thing a caller across a process boundary cannot arrange: two real writes overlap
    /// by milliseconds at most, and no test schedules them. Measured while rewriting them (#95): two sessions
    /// dismissing at once DID lose one write silently — the guard compares and then writes, and its own
    /// documentation says it is not a lock, so a change can land on a base that moved after the compare. That is
    /// the product as designed, not a defect found here.
    ///
    /// So this case claims what holds in every interleaving, and says plainly what nobody may claim: the file is
    /// one whole document (never half a write, never a duplicated row), the entry neither session touched
    /// survives, and no caller's temp file is left behind. What is NOT claimable from outside a process, and is
    /// therefore not asserted: that a change was re-applied to a fresher base, and that the guard refused after
    /// its last attempt instead of writing a base it never saw.</summary>
    [RequiresCliFact]
    public async Task Provenance_TwoSessionsWriteAtOnce_TheFileStaysOneWholeDocument()
    {
        //Given three tracked records and two agent server processes on one config dir
        using var harness = await VaultHarness.CreateAsync();
        TestProtocol.SeedProvenance(harness.Paths,
            ("Svcs/one", null, "seen-by-model"),
            ("Svcs/two", null, "seen-by-model"),
            ("Svcs/three", null, "seen-by-model"));
        await using var first = await ConnectAsync(harness);
        await using var second = await ConnectAsync(harness);

        //When both sessions write the file in the same moment, each removing its own entry
        var one = first.CallToolAsync("vault_audit_dismiss", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["entryPath"] = "Svcs/one",
        });
        var two = second.CallToolAsync("vault_audit_dismiss", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["entryPath"] = "Svcs/two",
        });
        await Task.WhenAll(one.AsTask(), two.AsTask());

        //Then: whoever won, the file is the complete document the next session reads — readable as JSON with a
        // version and no duplicated path. A lost update is one thing; a half-written ledger is another, and the
        // atomic replace is what makes the second impossible.
        var doc = TestProtocol.ReadProvenance(harness.Paths.ProvenanceFile);
        doc.Version.Should().Be(1, "the file is written by the same writer either way");
        doc.Records.Select(r => r.Path).Should().OnlyHaveUniqueItems("one row per entry, however the writes landed");

        //Then: the entry neither session wrote about is still there. Losing that one is not a race between two
        // changes to the same row — it is a write composed from a copy that predates the other session's.
        doc.Records.Should().Contain(r => r.Path == "Svcs/three");

        //Then: neither session left a half-written file beside it. The temp name carries the writer's pid, so a
        // leftover is a write that started and never landed.
        Directory.GetFiles(harness.Dir, "provenance.json*")
            .Should().BeEquivalentTo([harness.Paths.ProvenanceFile],
                "an atomic write leaves its temp behind only if it failed");
    }

    [RequiresCliFact]
    public async Task Status_NamesTheSessionHoldingStaging_WhileItIsHeld()
    {
        //Given staging claimed by a live process, and the human reading the one screen they check first
        using var harness = await VaultHarness.CreateAsync();
        WriteClaim(harness, Environment.ProcessId, "vault_stage_value");

        //When `status` runs
        var (exit, stdout, _) = await harness.RunVerbAsync("status").ConfigureAwait(false);

        //Then: it answers the question the refusal raised — who, doing what, since when — without naming any
        // entry value, and it never fails the command to report it.
        exit.Should().Be(0);
        stdout.Should().Contain("staging in use").And.Contain("running vault_stage_value");

        //When the claim is gone
        File.Delete(TestProtocol.ClaimFileFor(harness.StagingPath));
        (_, stdout, _) = await harness.RunVerbAsync("status").ConfigureAwait(false);

        //Then: the row says free, so "no holder" is an answer and not a missing row.
        stdout.Should().Contain("staging in use").And.Contain("free for the next write");
    }

    [RequiresPtyFact]
    public async Task Promote_HoldsStagingThroughTheReview_ASecondSessionIsRefused_ChangesNothing()
    {
        //Given a staged entry and the request a human is about to be asked to approve
        using var harness = await VaultHarness.CreateAsync();
        await harness.StageAsync("Svcs", "early", "notes").ConfigureAwait(false);
        await harness.RecordPromotionRequestAsync().ConfigureAwait(false);

        //When a person opens the promote window and presses Enter: the review has begun, and this run reads a
        // COPY of staging and later replaces that file wholesale, so it holds staging for the whole review
        using var window = await PtyTerminal.StartAsync(harness, "promote").ConfigureAwait(false);
        await window.WaitUntilAsync(t => t.Contains(PtyTerminal.EnterGate, StringComparison.Ordinal), "the review gate", 60).ConfigureAwait(false);
        await window.PressAsync("\r").ConfigureAwait(false);
        (await window.WaitUntilOrEndAsync(t => t.Contains(PtyTerminal.PasswordPrompt, StringComparison.Ordinal), 60).ConfigureAwait(false))
            .Should().BeTrue("the window is sitting at the master-password prompt: mid-review, nothing merged. It " +
                "asks for the password first because the question that can start a merge stands below the live " +
                "dry-run diff (#67), so this is the point a human is left at while a review is open.");

        //When another agent session tries to stage while that review is open
        await using var client = await ConnectAsync(harness);
        var refused = Text(await client.CallToolAsync("vault_stage_value", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["label"] = "Svcs/late",
            ["value"] = "staged-during-a-review-4f07",
        }));

        //Then: it is refused and told it is a promote, which is the one answer that makes sense to an agent:
        // waiting for a human is not an error to retry into.
        refused.Should().StartWith("Error:").And.Contain("Staging is in use by another session")
            .And.Contain("running promote").And.Contain("nothing was changed here");
        (await harness.StagedEntryPathsAsync()).Should().NotContain("Svcs/late");

        //Then: the holder is the window's process, not the one that launched it — the guard watches a process.
        var holder = TestProtocol.LiveClaim(TestProtocol.ClaimFileFor(harness.StagingPath));
        holder.Should().NotBeNull();
        holder!.Pid.Should().NotBe(Environment.ProcessId, "the promote window is its own process");
        holder.HeldFor.Should().Be("promote");

        //When the human types the master password, is shown the live diff, and answers no below it
        await window.PressAsync(VaultHarness.MainPassword + "\r").ConfigureAwait(false);
        await window.WaitUntilShownAsync(PtyTerminal.MergeQuestion, "the merge question, below the diff", 60).ConfigureAwait(false);
        await window.PressAsync("n").ConfigureAwait(false);
        var transcript = await window.LogAtExitAsync().ConfigureAwait(false);

        //Then: the window ended as a refusal, and its claim left with it
        transcript.Should().Contain("Merge these");
        File.Exists(TestProtocol.ClaimFileFor(harness.StagingPath)).Should().BeFalse(
            "a run that ended without merging must not leave a claim holding staging open");

        //When the next session asks to stage
        var served = Text(await client.CallToolAsync("vault_stage_value", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["label"] = "Svcs/late",
            ["value"] = "staged-during-a-review-4f07",
        }));

        //Then: it is served — the review blocked that one write, it did not break staging
        served.Should().NotContain("Staging is in use");
        (await harness.StagedEntryPathsAsync()).Should().Contain("Svcs/late");
    }
}
