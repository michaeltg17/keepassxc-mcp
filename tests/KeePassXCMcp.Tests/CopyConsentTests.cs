using KeePassXCMcp.Infra;
using ModelContextProtocol.Client;

namespace KeePassXCMcp.Tests;

/// <summary>INV-G — the permission rules for the clipboard, asserted against a real reader window
/// whose prompts are answered by real keystrokes (SPEC.md INV-G, SECURITY.md invariant 12).
///
/// The rules are the point of the feature, so each one gets its own test: an allow is for ONE
/// entry, never for "any entry"; `y` spends itself; `a` lasts for the session; `n` sticks until a
/// deliberate re-ask; a key that is none of those three decides nothing; a yes that still stands is
/// never asked about again; a spent permission can be re-asked, and the prompt says what it
/// replaces; nobody answering grants nothing; and a human is never asked about something that does
/// not exist; the agent's receipt says whether the human was really asked, because the grant name
/// alone cannot tell a standing answer from a changed one; and silence at a prompt is not a second
/// answer — an unanswered question leaves the earlier decision standing, exactly as sticky.</summary>
public class CopyConsentTests
{
    [RequiresClipboardFact]
    public async Task y_AtThePromptAllowsExactlyOneCopy()
    {
        using var h = await VaultHarness.CreateAsync();
        var secret = "consent-once-" + Guid.NewGuid().ToString("n");
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/OneEntry", secret);

        using var reader = ClipboardHarness.StartReader(h, ["y"]); // y = yes, this one copy
        await ClipboardHarness.WaitSessionOpenAsync(h);

        var ask = await ClipboardHarness.AskAsync(h, "Inbox/OneEntry");
        ask.Ok.Should().BeTrue(ask.Error);
        ask.Output.Should().Be("once");

        // the grant is real — the value reaches the desktop…
        var first = await ClipboardHarness.CopyAsync(h, "Inbox/OneEntry");
        Assert.True(first.Ok, first.Error);
        await ClipboardHarness.AssertClipboardShowsAsync(reader, t => t == secret, "the one allowed copy", 5);

        // …and it is exactly one: the second copy is refused, with the reason the agent can act on.
        var second = await ClipboardHarness.CopyAsync(h, "Inbox/OneEntry");
        second.Ok.Should().BeFalse("a one-time permission must not cover a second copy");
        second.Error.Should().Contain("already used");

        await ClipboardHarness.CloseAndKillAsync(h, reader);
        var log = await reader.Window;
        log.Should().Contain("clipboard allow").And.Contain("Inbox/OneEntry").And.NotContain(secret);
    }

    [RequiresClipboardFact]
    public async Task a_AtThePromptAllowsThatEntryForTheWholeSession()
    {
        using var h = await VaultHarness.CreateAsync();
        var secret = "consent-session-" + Guid.NewGuid().ToString("n");
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/ManyEntries", secret);

        using var reader = ClipboardHarness.StartReader(h, ["a"]); // a = this entry, whole session
        await ClipboardHarness.WaitSessionOpenAsync(h);

        (await ClipboardHarness.AskAsync(h, "Inbox/ManyEntries")).Output.Should().Be("session");
        var copy = await ClipboardHarness.CopyAsync(h, "Inbox/ManyEntries");
        Assert.True(copy.Ok, copy.Error);
        await ClipboardHarness.AssertClipboardShowsAsync(reader, t => t == secret,
            "the session-allowed copy", 5);

        // Checking is not asking: the agent may verify what it is allowed, and the human is not
        // interrupted twice for the same entry.
        var check = await ClipboardHarness.AskAsync(h, "Inbox/ManyEntries");
        check.Ok.Should().BeTrue(check.Error);
        check.Output.Should().Be("session");

        // …and the session grant really does cover a second copy.
        var again = await ClipboardHarness.CopyAsync(h, "Inbox/ManyEntries");
        Assert.True(again.Ok, again.Error);

        await ClipboardHarness.CloseAndKillAsync(h, reader);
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

        using var reader = ClipboardHarness.StartReader(h, ["n", "a"]); // n = refuse, then reconsider: a
        await ClipboardHarness.WaitSessionOpenAsync(h);

        (await ClipboardHarness.AskAsync(h, "Inbox/RefusedEntry")).Output.Should().Be("denied");

        var copy = await ClipboardHarness.CopyAsync(h, "Inbox/RefusedEntry");
        copy.Ok.Should().BeFalse();
        copy.Error.Should().Contain("the human said no");

        // Wearing the human down is not allowed: asking again without meaning it does not prompt.
        (await ClipboardHarness.AskAsync(h, "Inbox/RefusedEntry")).Output.Should().Be("denied");

        // A deliberate re-ask is how a NO is revisited. (A yes that still stands is never re-asked.)
        (await ClipboardHarness.AskAsync(h, "Inbox/RefusedEntry", reask: true)).Output.Should().Be("session");
        Assert.True((await ClipboardHarness.CopyAsync(h, "Inbox/RefusedEntry")).Ok);

        await ClipboardHarness.CloseAndKillAsync(h, reader);
    }

    [RequiresPtyFact]
    public async Task AStandingYes_IsNeverAskedAgain_notEvenOnPurpose()
    {
        // INV-G: a yes that still stands is not a question. Re-asking it — with again:true, which
        // is the flag meant for reconsidering — would interrupt the human over a decision they
        // already made, so the earlier answer is returned and only the window records the ask.
        using var h = await VaultHarness.CreateAsync();
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/AlreadyYes", "consent-yes-" + Guid.NewGuid().ToString("n"));
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/AlreadyOnce", "consent-onceset-" + Guid.NewGuid().ToString("n"));

        // Two lines = exactly two prompts in this whole test. A third prompt would answer from a
        // wrong line and change a state below.
        using var reader = ClipboardHarness.StartReader(h, ["a", "y"]); // session yes, then one-copy yes
        await ClipboardHarness.WaitSessionOpenAsync(h);

        (await ClipboardHarness.AskAsync(h, "Inbox/AlreadyYes")).Output.Should().Be("session");
        (await ClipboardHarness.AskAsync(h, "Inbox/AlreadyYes", reask: true)).Output.Should().Be("session");

        (await ClipboardHarness.AskAsync(h, "Inbox/AlreadyOnce")).Output.Should().Be("once");
        (await ClipboardHarness.AskAsync(h, "Inbox/AlreadyOnce", reask: true)).Output.Should().Be("once");

        await ClipboardHarness.CloseAndKillAsync(h, reader);
        var log = await reader.Window;
        Count(log, "clipboard ask").Should().Be(2, "one ask per entry: a standing yes is never asked again");
        log.Should().Contain("your earlier answer stands", "the window still records that the agent asked twice");
    }

    [RequiresClipboardFact]
    public async Task ASpentPermission_CanBeReAsked_AndSaysWhatItReplaces()
    {
        // The one thing a yes DOES leave open: a one-time permission spent itself, so the next copy
        // needs a new decision — and the prompt says which answer it is replacing.
        using var h = await VaultHarness.CreateAsync();
        var secret = "consent-spent-" + Guid.NewGuid().ToString("n");
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/SpentOnce", secret);

        using var reader = ClipboardHarness.StartReader(h, ["y", "y"]); // yes, then yes again
        await ClipboardHarness.WaitSessionOpenAsync(h);

        (await ClipboardHarness.AskAsync(h, "Inbox/SpentOnce")).Output.Should().Be("once");
        var copy = await ClipboardHarness.CopyAsync(h, "Inbox/SpentOnce");
        Assert.True(copy.Ok, copy.Error);
        await ClipboardHarness.AssertClipboardShowsAsync(reader, t => t == secret,
            "the copy that spends the one-time permission", 5);

        (await ClipboardHarness.AskAsync(h, "Inbox/SpentOnce", reask: true)).Output.Should().Be("once");

        await ClipboardHarness.CloseAndKillAsync(h, reader);
        var asks = (await reader.Window)
            .Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Where(l => l.Contains("clipboard ask"))
            .ToList();
        asks.Should().HaveCount(2);
        asks[0].Should().NotContain("re-ask", "a first ask has no earlier answer to replace");
        asks[1].Should().Contain("re-ask").And.Contain("has been used");
    }

    [RequiresPtyFact]
    public async Task AReAskOfARefusal_NamesTheAnswerItReplaces_AFirstAskDoesNot()
    {
        // What the human sees is the point: a re-ask that looks exactly like the first prompt hides
        // that they are being asked to change their own earlier no. Asserted on the window's ask
        // line, which is the part of the prompt the window also records.
        using var h = await VaultHarness.CreateAsync();
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/ReAsked", "consent-reask-" + Guid.NewGuid().ToString("n"));

        using var reader = ClipboardHarness.StartReader(h, ["n", "a"]); // n = refuse, then reconsider: a
        await ClipboardHarness.WaitSessionOpenAsync(h);

        (await ClipboardHarness.AskAsync(h, "Inbox/ReAsked")).Output.Should().Be("denied");
        (await ClipboardHarness.AskAsync(h, "Inbox/ReAsked", reask: true)).Output.Should().Be("session");

        await ClipboardHarness.CloseAndKillAsync(h, reader);
        var asks = (await reader.Window)
            .Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Where(l => l.Contains("clipboard ask"))
            .ToList();
        asks.Should().HaveCount(2);
        asks[0].Should().NotContain("re-ask", "a first ask has no earlier answer to change");
        asks[1].Should().Contain("re-ask").And.Contain("you said no to this entry earlier in this session",
            "the window must tell the human this answer replaces the no they gave");
    }

    [RequiresPtyFact]
    public async Task TheAgentIsToldWhetherTheHumanWasActuallyAsked()
    {
        // The agent decides whether to act on a grant from the receipt it gets, and the two cases read
        // identically at the protocol level: "session" is what a standing answer returns AND what a
        // reconsidered no becomes. So the receipt has to carry the difference. Asserted through real
        // MCP — this is the sentence the agent acts on, not an internal flag.
        using var h = await VaultHarness.CreateAsync();
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/ChangedMyMind", "consent-receipt-" + Guid.NewGuid().ToString("n"));
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/Stands", "consent-receipt2-" + Guid.NewGuid().ToString("n"));

        using var reader = ClipboardHarness.StartReader(h, ["n", "a", "a"]); // refuse, then reconsider; then a session yes
        await ClipboardHarness.WaitSessionOpenAsync(h);
        await using var client = await ClipboardHarness.ConnectAsync(h);

        // a refusal, answered by the tool the agent actually calls
        var refused = ClipboardHarness.Text(await client.CallToolAsync("vault_copy_allow",
            new Dictionary<string, object?> { ["entryPath"] = "Inbox/ChangedMyMind" }));
        refused.Should().Contain("The user refused");

        // re-asked on purpose, and the human CHANGED their answer: this is a new permission, so the
        // receipt must not say the earlier one was merely standing.
        var reconsidered = ClipboardHarness.Text(await client.CallToolAsync("vault_copy_allow", new Dictionary<string, object?>
        {
            ["entryPath"] = "Inbox/ChangedMyMind",
            ["again"] = true,
        }));
        reconsidered.Should().Contain("Allowed for this session")
            .And.NotContain("You were not asked again",
                "the human was asked again and answered — a new grant is not an existing one");

        // a session yes, then re-asked on purpose: the answer was returned without interrupting the
        // human, and the agent has to be told that, or it keeps trying.
        var granted = ClipboardHarness.Text(await client.CallToolAsync("vault_copy_allow",
            new Dictionary<string, object?> { ["entryPath"] = "Inbox/Stands" }));
        granted.Should().Contain("Allowed for this session");
        var held = ClipboardHarness.Text(await client.CallToolAsync("vault_copy_allow", new Dictionary<string, object?>
        {
            ["entryPath"] = "Inbox/Stands",
            ["again"] = true,
        }));
        held.Should().Contain("You were not asked again");

        await ClipboardHarness.CloseAndKillAsync(h, reader);
        var log = await reader.Window;
        // The only honest witness that the second half asked nothing: three prompts in this whole run.
        Count(log, "clipboard ask").Should().Be(3, "a standing yes is never asked again — not even when asked for");
        log.Should().Contain("your earlier answer stands");
    }

    [RequiresPtyFact]
    public async Task AnyOtherKey_IsNotAnAnswer_TheQuestionStaysOpen()
    {
        // Only y / a / n decide anything. A stray Enter, Esc or wrong letter must not be read as a
        // refusal: a refusal is sticky for the session, so a key nobody meant would lock an entry
        // out by accident. The prompt says so and keeps waiting instead.
        using var h = await VaultHarness.CreateAsync();
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/StrayKey", "consent-stray-" + Guid.NewGuid().ToString("n"));

        using var reader = ClipboardHarness.StartReader(h, ["", "x", "y"]); // two keys that mean nothing, then yes
        await ClipboardHarness.WaitSessionOpenAsync(h);

        var ask = await ClipboardHarness.AskAsync(h, "Inbox/StrayKey");
        ask.Ok.Should().BeTrue(ask.Error);
        ask.Output.Should().Be("once", "the question waited for a real key instead of answering itself");

        await ClipboardHarness.CloseAndKillAsync(h, reader);
        var log = await reader.Window;
        Count(log, "clipboard ask").Should().Be(1, "an ignored key does not re-ask — the same question stays open");
        log.Should().Contain("is not an answer").And.Contain("nothing was recorded");
    }

    [RequiresPtyFact]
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

        await ClipboardHarness.CloseAndKillAsync(h, reader);
        var log = await reader.Window;
        Count(log, "clipboard ask").Should().Be(0, "the human was never asked about a wrong path");
    }

    [RequiresClipboardFact]
    public async Task NobodyAnswering_GrantsNothing_AndTheSessionSurvives()
    {
        using var h = await VaultHarness.CreateAsync();
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/Unanswered", "consent-unanswered-" + Guid.NewGuid().ToString("n"));

        // Nobody is at the window: not one key is ever pressed, so the question sits there until the
        // reader's own prompt timeout answers it. This one really does take the two minutes the docs
        // promise (ReaderProtocol.ConsentPromptTimeout) — that IS the contract, and there is no
        // shorter honest way to test silence: closing the window instead would test a different thing
        // (and is covered as itself in ConsentKeystrokeTests).
        using var reader = ClipboardHarness.StartReader(h);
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

        await ClipboardHarness.CloseAndKillAsync(h, reader);
        var log = await reader.Window;
        log.Should().Contain("nothing granted");
    }

    [RequiresPtyFact]
    public async Task NobodyAnsweringAReAsk_LeavesTheEarlierRefusalStanding()
    {
        // Silence is not a second answer. A human who never came to the window must not undo the no
        // they gave there: the refusal stays sticky, the window records an UNANSWERED question rather
        // than a decision, and the agent is told the human was asked and absent — not that they
        // reconsidered. Waits out the product's prompt timeout for the same reason as
        // NobodyAnswering_GrantsNothing_AndTheSessionSurvives: there is no shorter honest silence.
        using var h = await VaultHarness.CreateAsync();
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/SilentReAsk", "consent-silent-" + Guid.NewGuid().ToString("n"));

        using var reader = ClipboardHarness.StartReader(h, ["n"]); // one real answer, then nobody is at the window
        await ClipboardHarness.WaitSessionOpenAsync(h);
        (await ClipboardHarness.AskAsync(h, "Inbox/SilentReAsk")).Output.Should().Be("denied");

        await using var client = await ClipboardHarness.ConnectAsync(h);
        var reask = ClipboardHarness.Text(await client.CallToolAsync("vault_copy_allow", new Dictionary<string, object?>
        {
            ["entryPath"] = "Inbox/SilentReAsk",
            ["again"] = true,
        }));
        reask.Should().Contain("Nobody answered that prompt")
            .And.Contain("The user refused")
            .And.NotContain("Allowed", "an unanswered prompt grants nothing new");

        // and the refusal is exactly as sticky as it was: no copy, and no new prompt for asking.
        var copy = await ClipboardHarness.CopyAsync(h, "Inbox/SilentReAsk");
        copy.Ok.Should().BeFalse();
        copy.Error.Should().Contain("the human said no");
        (await ClipboardHarness.AskAsync(h, "Inbox/SilentReAsk")).Output.Should().Be("denied");

        await ClipboardHarness.CloseAndKillAsync(h, reader);
        var log = await reader.Window;
        Count(log, "clipboard ask").Should().Be(2, "the refusal and the re-ask — nothing else was asked");
        log.Should().Contain("clipboard none").And.Contain("nobody answered")
            .And.Contain("your earlier answer still stands",
                "the window shows an unanswered question, not a decision the human never made");
        // Only the one refusal is recorded as an answer: silence must not add a second one.
        Count(log, "  clipboard allow:").Should().Be(1);
    }

    private static int Count(string text, string needle) => text.Split(needle).Length - 1;
}
