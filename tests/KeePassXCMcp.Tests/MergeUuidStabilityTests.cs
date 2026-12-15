using KeePassXCMcp.Infra;

namespace KeePassXCMcp.Tests;

/// <summary>SPEC.md open question 1, tested: entry UUIDs survive staging → merge. The
/// provenance sidecar's corroborating UUID key relies on this.</summary>
public class MergeUuidStabilityTests
{
    [RequiresPtyFact]
    public async Task Promote_PreservesEntryUuid()
    {
        // given: a staged entry whose UUID is visible in the staging database, and a
        // promotion request for it
        using var h = await VaultHarness.CreateAsync();
        await h.StageAsync("Inbox", "UuidCheck", "note body");
        var stagingShow = ShowParser.Parse(
            (await h.Cli.ShowAsync(h.StagingPath, VaultHarness.StagingPassword, null, "Inbox/UuidCheck")).StdOut);
        stagingShow.Uuid.Should().NotBeEmpty();

        await h.RecordPromotionRequestAsync();

        // when: the real promote flow runs end to end — a human at a real window saying y and
        // typing the master password one key at a time

        using var window = await PtyTerminal.StartAsync(h, "promote");
        await window.OpenPromoteSessionAsync(h, approve: true);
        window.WaitForExit(120_000).Should().BeTrue();
        // then: the merged entry in MAIN keeps the exact same UUID — SPEC.md open
        // question 1 confirmed, and the provenance sidecar's corroborating UUID key
        // survives promote
        window.ExitCode.Should().Be((int)Promoter.Exit.Ok);

        var mainShow = ShowParser.Parse(await h.ShowMainAsync("Inbox/UuidCheck"));
        mainShow.Uuid.Should().Be(stagingShow.Uuid);
    }
}
