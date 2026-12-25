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
        SidecarFiles.WriteAtomic(StagingClaim.PathFor(harness.StagingPath),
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
        var holder = StagingClaim.HeldBy(harness.Config);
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
        var gone = await ExitedChildPidAsync().ConfigureAwait(false);
        ReaderProtocol.IsProcessAlive(gone).Should().BeFalse($"pid {gone} is the dead holder this case is about");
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
        File.Exists(StagingClaim.PathFor(harness.StagingPath)).Should().BeFalse();
        StagingClaim.HeldBy(harness.Config).Should().BeNull();
    }

    [RequiresCliFact]
    public async Task Provenance_AnotherSessionWritesMidChange_BothRecordsSurvive()
    {
        //Given a record this program wrote earlier, and a change being composed on top of it
        using var harness = await VaultHarness.CreateAsync();
        var seeded = new ProvenanceStore();
        seeded.Upsert("Svcs/first", "uuid-first", Origin.Generated);
        seeded.Save(harness.Paths);

        //When another session writes that very file while this change is being composed — once, so the
        // re-apply has a fresher base to be applied to
        var interrupted = false;
        var written = ProvenanceStore.TryApply(harness.Paths, store =>
        {
            store.Upsert("Svcs/second", "uuid-second", Origin.SeenByModel);
            if (!interrupted)
            {
                interrupted = true;
                var other = ProvenanceStore.Load(harness.Paths);
                other.Upsert("Svcs/third", "uuid-third", Origin.Piped);
                other.Save(harness.Paths);
            }
            return true;
        });

        //Then: the write landed, and it landed on the newer file rather than over it — three records, no
        // duplicate, and none of them is the one that "lost".
        written.Should().BeTrue();
        var records = ProvenanceStore.Load(harness.Paths).Records;
        records.Select(r => r.Path).Should().BeEquivalentTo("Svcs/first", "Svcs/second", "Svcs/third");
        records.Single(r => r.Path == "Svcs/second").Origin.Should().Be(Origin.SeenByModel,
            "the change was re-applied as written, not rewritten from a stale copy");
    }

    [RequiresCliFact]
    public async Task Provenance_ChangingTheSameFileKeepsColliding_Refuses_WritesNothing()
    {
        //Given a file that changes again on every attempt — the pathological case: three sessions, same instant
        using var harness = await VaultHarness.CreateAsync();
        var attempts = 0;

        //When a change is applied through the guard
        var written = ProvenanceStore.TryApply(harness.Paths, store =>
        {
            store.Upsert($"Svcs/attempt-{attempts}", "uuid", Origin.Generated);
            attempts++;
            var other = ProvenanceStore.Load(harness.Paths);
            other.Upsert($"Svcs/other-{attempts}", "uuid", Origin.Generated);
            other.Save(harness.Paths);
            return true;
        });

        //Then: it refuses rather than writing a base it never saw, and it tried MergeAttempts times before
        // doing that.
        written.Should().BeFalse();
        attempts.Should().Be(SidecarFiles.MergeAttempts);

        //Then: the change is NOT in the file — a refusal that quietly left half the change applied would be
        // the same silent loss with better manners.
        ProvenanceStore.Load(harness.Paths).Records.Should().NotContain(r => r.Path == "Svcs/attempt-0");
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
        File.Delete(StagingClaim.PathFor(harness.StagingPath));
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
        var holder = StagingClaim.HeldBy(harness.Config);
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
        File.Exists(StagingClaim.PathFor(harness.StagingPath)).Should().BeFalse(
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

    /// <summary>Starts a real child process and waits for it to exit, to get a pid the operating system says is
    /// gone. A made-up number would pass too, but it would be testing this program's guess about a pid rather
    /// than the fact the claim guard acts on.</summary>
    private static async Task<int> ExitedChildPidAsync()
    {
        var psi = new System.Diagnostics.ProcessStartInfo
        {
            FileName = VaultHarness.ServerExePath,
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
}
