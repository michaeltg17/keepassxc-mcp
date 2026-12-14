using KeePassXCMcp.Infra;

namespace KeePassXCMcp.Tests;

/// <summary>INV-G — the permission rules for the clipboard, asserted against a real reader process
/// with the human's keystrokes pre-fed on stdin (SPEC.md INV-G, SECURITY.md invariant 12).
///
/// The rules are the point of the feature, so each one gets its own test: an allow is for ONE
/// entry, never for "any entry"; Enter spends itself; `y` lasts for the session; a refusal sticks;
/// a deliberate re-ask can take a grant back; nobody answering grants nothing; and a human is
/// never asked about something that does not exist.</summary>
public class CopyConsentTests
{
    [RequiresClipboardFact]
    public async Task Enter_AtThePromptAllowsExactlyOneCopy()
    {
        using var h = await VaultHarness.CreateAsync();
        var secret = "consent-once-" + Guid.NewGuid().ToString("n");
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/OneEntry", secret);

        using var reader = ClipboardHarness.StartReader(h, [""]); // "" = the human pressed Enter
        await ClipboardHarness.WaitSessionOpenAsync(h);

        var ask = await ClipboardHarness.AskAsync(h, "Inbox/OneEntry");
        ask.Ok.Should().BeTrue(ask.Error);
        ask.Output.Should().Be("once");

        // the grant is real — the value reaches the desktop…
        var first = await ClipboardHarness.CopyAsync(h, "Inbox/OneEntry");
        Assert.True(first.Ok, first.Error);
        (await ClipboardHarness.WaitClipboardAsync(t => t == secret, 5)).Should().BeTrue("the copy never landed");

        // …and it is exactly one: the second copy is refused, with the reason the agent can act on.
        var second = await ClipboardHarness.CopyAsync(h, "Inbox/OneEntry");
        second.Ok.Should().BeFalse("a one-time permission must not cover a second copy");
        second.Error.Should().Contain("already used");

        await ClipboardHarness.CloseAndKillAsync(h, reader.Proc);
        var log = await reader.Window;
        log.Should().Contain("clipboard allow").And.Contain("Inbox/OneEntry").And.NotContain(secret);
    }

    [RequiresClipboardFact]
    public async Task y_AtThePromptAllowsThatEntryForTheWholeSession()
    {
        using var h = await VaultHarness.CreateAsync();
        var secret = "consent-session-" + Guid.NewGuid().ToString("n");
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/ManyEntries", secret);

        using var reader = ClipboardHarness.StartReader(h, ["y"]);
        await ClipboardHarness.WaitSessionOpenAsync(h);

        (await ClipboardHarness.AskAsync(h, "Inbox/ManyEntries")).Output.Should().Be("session");
        Assert.True((await ClipboardHarness.CopyAsync(h, "Inbox/ManyEntries")).Ok);
        (await ClipboardHarness.WaitClipboardAsync(t => t == secret, 5)).Should().BeTrue();

        // Checking is not asking: the agent may verify what it is allowed, and the human is not
        // interrupted twice for the same entry.
        var check = await ClipboardHarness.AskAsync(h, "Inbox/ManyEntries");
        check.Ok.Should().BeTrue(check.Error);
        check.Output.Should().Be("session");

        // …and the session grant really does cover a second copy.
        var again = await ClipboardHarness.CopyAsync(h, "Inbox/ManyEntries");
        Assert.True(again.Ok, again.Error);

        await ClipboardHarness.CloseAndKillAsync(h, reader.Proc);
        var log = await reader.Window;
        Count(log, "clipboard ask").Should().Be(1, "a session grant must not interrupt the human again");
        log.Should().Contain("clipboard check");
    }

    [RequiresClipboardFact]
    public async Task ARefusalSticks_AndOnlyADeliberateReAskCanReopenIt()
    {
        using var h = await VaultHarness.CreateAsync();
        var secret = "consent-denied-" + Guid.NewGuid().ToString("n");
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/RefusedEntry", secret);

        using var reader = ClipboardHarness.StartReader(h, ["n", "y"]); // refuse, then reconsider: yes
        await ClipboardHarness.WaitSessionOpenAsync(h);

        (await ClipboardHarness.AskAsync(h, "Inbox/RefusedEntry")).Output.Should().Be("denied");

        var copy = await ClipboardHarness.CopyAsync(h, "Inbox/RefusedEntry");
        copy.Ok.Should().BeFalse();
        copy.Error.Should().Contain("the human said no");

        // Wearing the human down is not allowed: asking again without meaning it does not prompt.
        (await ClipboardHarness.AskAsync(h, "Inbox/RefusedEntry")).Output.Should().Be("denied");

        // A deliberate re-ask is how a decision is revisited — and how a grant is taken back.
        (await ClipboardHarness.AskAsync(h, "Inbox/RefusedEntry", reask: true)).Output.Should().Be("session");
        Assert.True((await ClipboardHarness.CopyAsync(h, "Inbox/RefusedEntry")).Ok);

        await ClipboardHarness.CloseAndKillAsync(h, reader.Proc);
    }

    [RequiresCliFact]
    public async Task AReAsk_NamesTheAnswerItIsChanging_AFirstAskDoesNot()
    {
        // What the human sees is the point: a second prompt that looks exactly like the first
        // hides that a plain keypress takes back a permission they already gave. Asserted on the
        // window's ask line, which is the part of the prompt the window also records.
        using var h = await VaultHarness.CreateAsync();
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/ReAsked", "consent-reask-" + Guid.NewGuid().ToString("n"));

        using var reader = ClipboardHarness.StartReader(h, ["y", "n"]); // session grant, then take it back
        await ClipboardHarness.WaitSessionOpenAsync(h);

        (await ClipboardHarness.AskAsync(h, "Inbox/ReAsked")).Output.Should().Be("session");
        (await ClipboardHarness.AskAsync(h, "Inbox/ReAsked", reask: true)).Output.Should().Be("denied");

        await ClipboardHarness.CloseAndKillAsync(h, reader.Proc);
        var asks = (await reader.Window)
            .Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Where(l => l.Contains("clipboard ask"))
            .ToList();
        asks.Should().HaveCount(2);
        asks[0].Should().NotContain("re-ask", "a first ask has no earlier answer to change");
        asks[1].Should().Contain("re-ask").And.Contain("whole session",
            "the window must tell the human this answer replaces the session grant they gave");
    }

    [RequiresCliFact]
    public async Task AHumanIsNeverAskedAboutAnEntryThatDoesNotExist()
    {
        using var h = await VaultHarness.CreateAsync();
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/TargetA", "consent-target-" + Guid.NewGuid().ToString("n"));

        using var reader = ClipboardHarness.StartReader(h);
        await ClipboardHarness.WaitSessionOpenAsync(h);

        // a path that is simply wrong: no prompt, and no pretend-yes
        var bogus = await ClipboardHarness.AskAsync(h, "Inbox/NoSuchEntry");
        bogus.Ok.Should().BeFalse();
        bogus.Error.Should().Contain("no entry at that path");

        // a path that ALMOST matches: the answer says what is actually there, so the agent fixes
        // it instead of asking the human to approve a typo.
        var almost = await ClipboardHarness.AskAsync(h, "TargetA");
        almost.Ok.Should().BeFalse();
        almost.Error.Should().Contain("close names:").And.Contain("Inbox/TargetA");

        await ClipboardHarness.CloseAndKillAsync(h, reader.Proc);
        var log = await reader.Window;
        Count(log, "clipboard ask").Should().Be(0, "the human was never asked about a wrong path");
    }

    [RequiresCliFact]
    public async Task NobodyAnswering_GrantsNothing_AndTheSessionSurvives()
    {
        using var h = await VaultHarness.CreateAsync();
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/Unanswered", "consent-unanswered-" + Guid.NewGuid().ToString("n"));

        // stdin closed = nobody at the window to answer
        using var reader = ClipboardHarness.StartReader(h, closeStdin: true);
        await ClipboardHarness.WaitSessionOpenAsync(h);

        var ask = await ClipboardHarness.AskAsync(h, "Inbox/Unanswered");
        ask.Ok.Should().BeTrue("no answer is an answer, not a failed request");
        ask.Output.Should().Be("none");

        var copy = await ClipboardHarness.CopyAsync(h, "Inbox/Unanswered");
        copy.Ok.Should().BeFalse("nothing was granted, so nothing may be copied");
        copy.Error.Should().Contain("no permission");

        // and the session is not damaged by an unanswered question
        var still = await ReaderClient.SendAsync(h.Paths, "search", "Unanswered",
            TimeSpan.FromSeconds(60), TestContext.Current.CancellationToken);
        Assert.True(still.Ok, still.Error);
        still.Output.Should().Contain("Inbox/Unanswered");

        await ClipboardHarness.CloseAndKillAsync(h, reader.Proc);
        var log = await reader.Window;
        log.Should().Contain("nothing granted");
    }

    private static int Count(string text, string needle) => text.Split(needle).Length - 1;
}
