using KeePassXC.MCP.Infra;

namespace KeePassXC.MCP.Tests;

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
        //Given a main vault entry and a reader window whose prompt will be answered with one keystroke.
        using var h = await VaultHarness.CreateAsync();
        var secret = "consent-once-" + Guid.NewGuid().ToString("n");
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/OneEntry", secret);

        using var reader = ClipboardHarness.StartReader(h, ["y"]); // y = yes, this one copy
        await ClipboardHarness.WaitSessionOpenAsync(h);

        //When the agent asks about that entry and the human presses `y`
        var ask = await ClipboardHarness.AskAsync(h, "Inbox/OneEntry");

        //Then: the answer is a permission for exactly one copy
        ask.Ok.Should().BeTrue(ask.Error);
        ask.Output.Should().Be("once");

        //When the agent copies the entry once
        var first = await ClipboardHarness.CopyAsync(h, "Inbox/OneEntry");

        //Then: the grant is real — the value reaches the desktop
        Assert.True(first.Ok, first.Error);
        await ClipboardHarness.AssertClipboardShowsAsync(reader, t => string.Equals(t, secret, StringComparison.Ordinal), "the one allowed copy", 5);

        //When it copies the same entry a second time
        var second = await ClipboardHarness.CopyAsync(h, "Inbox/OneEntry");

        //Then: it is refused, with the reason the agent can act on — `y` spent itself
        second.Ok.Should().BeFalse("a one-time permission must not cover a second copy");
        second.Error.Should().Contain("already used");

        //Then: the window records the allow and the entry's path, never the value itself
        await ClipboardHarness.CloseAndKillAsync(h, reader);
        var log = await reader.Window;
        log.Should().Contain("clipboard allow").And.Contain("Inbox/OneEntry").And.NotContain(secret);
    }

    [RequiresClipboardFact]
    public async Task a_AtThePromptAllowsThatEntryForTheWholeSession()
    {
        //Given a main vault entry and a reader window that will be answered with `a` — this entry, for
        // the whole session.
        using var h = await VaultHarness.CreateAsync();
        var secret = "consent-session-" + Guid.NewGuid().ToString("n");
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/ManyEntries", secret);

        using var reader = ClipboardHarness.StartReader(h, ["a"]);
        await ClipboardHarness.WaitSessionOpenAsync(h);

        //When the agent asks about that entry
        var ask = await ClipboardHarness.AskAsync(h, "Inbox/ManyEntries");

        //Then: the answer is a grant for the whole session
        ask.Output.Should().Be("session");

        //When it copies the entry
        var copy = await ClipboardHarness.CopyAsync(h, "Inbox/ManyEntries");

        //Then: the session grant is real — the value reaches the desktop
        Assert.True(copy.Ok, copy.Error);
        await ClipboardHarness.AssertClipboardShowsAsync(reader, t => string.Equals(t, secret, StringComparison.Ordinal),
            "the session-allowed copy", 5);

        //When the agent asks about the same entry again, only to check what it is allowed
        var check = await ClipboardHarness.AskAsync(h, "Inbox/ManyEntries");

        //Then: checking is not asking — the standing answer is returned and the human is not
        // interrupted twice for the same entry.
        check.Ok.Should().BeTrue(check.Error);
        check.Output.Should().Be("session");

        //When it copies the entry again
        var again = await ClipboardHarness.CopyAsync(h, "Inbox/ManyEntries");

        //Then: the session grant really does cover a second copy
        Assert.True(again.Ok, again.Error);

        //Then: the window asked once, and recorded the second call as a check, not a prompt
        await ClipboardHarness.CloseAndKillAsync(h, reader);
        var log = await reader.Window;
        Count(log, "clipboard ask").Should().Be(1, "a session grant must not interrupt the human again");
        log.Should().Contain("clipboard check");
    }

    [RequiresClipboardFact]
    public async Task ARefusalSticks_AndOnlyADeliberateReAskCanReopenIt()
    {
        //Given a main vault entry and a reader window that will answer `n` (refuse) and, later, `a`
        // (reconsider).
        using var h = await VaultHarness.CreateAsync();
        var secret = "consent-denied-" + Guid.NewGuid().ToString("n");
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/RefusedEntry", secret);

        using var reader = ClipboardHarness.StartReader(h, ["n", "a"]);
        await ClipboardHarness.WaitSessionOpenAsync(h);

        //When the agent asks about the entry and the human refuses
        var ask = await ClipboardHarness.AskAsync(h, "Inbox/RefusedEntry");

        //Then: the answer is the refusal
        ask.Output.Should().Be("denied");

        //When the agent then tries to copy that entry
        var copy = await ClipboardHarness.CopyAsync(h, "Inbox/RefusedEntry");

        //Then: the copy is refused, and the reason names the human's no
        copy.Ok.Should().BeFalse();
        copy.Error.Should().Contain("the human said no");

        //When the agent asks again without meaning it
        var askedAgain = await ClipboardHarness.AskAsync(h, "Inbox/RefusedEntry");

        //Then: the refusal still stands — wearing the human down is not allowed, and no second prompt was
        // raised.
        askedAgain.Output.Should().Be("denied");

        //When the agent re-asks deliberately — the only way a NO is revisited (a yes that still stands
        // is never re-asked)
        var reconsidered = await ClipboardHarness.AskAsync(h, "Inbox/RefusedEntry", reask: true);

        //Then: the human gets the question again and may change their answer
        reconsidered.Output.Should().Be("session");
        Assert.True((await ClipboardHarness.CopyAsync(h, "Inbox/RefusedEntry")).Ok);

        await ClipboardHarness.CloseAndKillAsync(h, reader);
    }

    [RequiresPtyFact]
    public async Task AStandingYes_IsNeverAskedAgain_notEvenOnPurpose()
    {
        //Given a main vault entry that will get a session yes and one that will get a one-copy yes.
        // INV-G: a yes that still stands is not a question — re-asking it, even with again:true, the
        // flag meant for reconsidering, would interrupt the human over a decision they already made.
        using var h = await VaultHarness.CreateAsync();
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/AlreadyYes", "consent-yes-" + Guid.NewGuid().ToString("n"));
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/AlreadyOnce", "consent-onceset-" + Guid.NewGuid().ToString("n"));

        //Given a window that will be asked exactly two prompts in this whole test — a third prompt
        // would answer from the wrong line and change a state asserted below.
        using var reader = ClipboardHarness.StartReader(h, ["a", "y"]); // session yes, then one-copy yes
        await ClipboardHarness.WaitSessionOpenAsync(h);

        //When a standing session yes is asked for
        var standing = await ClipboardHarness.AskAsync(h, "Inbox/AlreadyYes");

        //Then: it is answered with the session grant that already stands
        standing.Output.Should().Be("session");

        //When that standing yes is re-asked on purpose
        var reaskedYes = await ClipboardHarness.AskAsync(h, "Inbox/AlreadyYes", reask: true);

        //Then: the same answer comes back — a yes that still stands is not a question, so the human is
        // not interrupted over a decision they already made
        reaskedYes.Output.Should().Be("session");

        //When a standing one-copy yes is asked for, and then re-asked on purpose
        var once = await ClipboardHarness.AskAsync(h, "Inbox/AlreadyOnce");
        var reaskedOnce = await ClipboardHarness.AskAsync(h, "Inbox/AlreadyOnce", reask: true);

        //Then: both calls answer with the permission that already stands
        once.Output.Should().Be("once");
        reaskedOnce.Output.Should().Be("once");

        //Then: the earlier answer is returned both times, and the window asked nothing more — one ask
        // per entry, so the second call is recorded as the agent asking twice, never as a prompt
        await ClipboardHarness.CloseAndKillAsync(h, reader);
        var log = await reader.Window;
        Count(log, "clipboard ask").Should().Be(2, "one ask per entry: a standing yes is never asked again");
        log.Should().Contain("your earlier answer stands", "the window still records that the agent asked twice");
    }

    [RequiresClipboardFact]
    public async Task ASpentPermission_CanBeReAsked_AndSaysWhatItReplaces()
    {
        //Given a main vault entry and a window that will answer `y` twice. The one thing a yes DOES
        // leave open: a one-time permission spent itself, so the next copy needs a new decision — and
        // the prompt must say which answer it is replacing.
        using var h = await VaultHarness.CreateAsync();
        var secret = "consent-spent-" + Guid.NewGuid().ToString("n");
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/SpentOnce", secret);

        using var reader = ClipboardHarness.StartReader(h, ["y", "y"]); // yes, then yes again
        await ClipboardHarness.WaitSessionOpenAsync(h);

        //When the entry is allowed once
        var ask = await ClipboardHarness.AskAsync(h, "Inbox/SpentOnce");

        //Then: the answer is a one-time permission
        ask.Output.Should().Be("once");

        //When the copy that permission allows happens
        var copy = await ClipboardHarness.CopyAsync(h, "Inbox/SpentOnce");

        //Then: the copy reaches the desktop, and the permission is used up
        Assert.True(copy.Ok, copy.Error);
        await ClipboardHarness.AssertClipboardShowsAsync(reader, t => string.Equals(t, secret, StringComparison.Ordinal),
            "the copy that spends the one-time permission", 5);

        //When the agent re-asks deliberately
        var reask = await ClipboardHarness.AskAsync(h, "Inbox/SpentOnce", reask: true);

        //Then: the human is asked again and grants a fresh one-time permission
        reask.Output.Should().Be("once");

        //Then: the window asked twice, and the second prompt says it replaces a permission that has
        // been used — a first ask has no earlier answer to replace, so it says nothing of the kind
        await ClipboardHarness.CloseAndKillAsync(h, reader);
        var asks = (await reader.Window)
            .Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Where(l => l.Contains("clipboard ask", StringComparison.Ordinal))
            .ToList();
        asks.Should().HaveCount(2);
        asks[0].Should().NotContain("re-ask", "a first ask has no earlier answer to replace");
        asks[1].Should().Contain("re-ask").And.Contain("has been used");
    }

    [RequiresPtyFact]
    public async Task AReAskOfARefusal_NamesTheAnswerItReplaces_AFirstAskDoesNot()
    {
        //Given a main vault entry and a window that will answer `n` (refuse) and then, on a re-ask, `a`.
        // What the human sees is the point: a re-ask that looks exactly like the first prompt hides
        // that they are being asked to change their own earlier no.
        using var h = await VaultHarness.CreateAsync();
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/ReAsked", "consent-reask-" + Guid.NewGuid().ToString("n"));

        using var reader = ClipboardHarness.StartReader(h, ["n", "a"]);
        await ClipboardHarness.WaitSessionOpenAsync(h);

        //When the entry is refused
        var refused = await ClipboardHarness.AskAsync(h, "Inbox/ReAsked");

        //Then: the answer is the refusal
        refused.Output.Should().Be("denied");

        //When it is re-asked deliberately
        var reconsidered = await ClipboardHarness.AskAsync(h, "Inbox/ReAsked", reask: true);

        //Then: the human may change their answer
        reconsidered.Output.Should().Be("session");

        //Then: the window's two ask lines differ where it matters — the first names no earlier answer,
        // because there is none, and the second says the answer it replaces is the no the human gave
        // in this session.
        await ClipboardHarness.CloseAndKillAsync(h, reader);
        var asks = (await reader.Window)
            .Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Where(l => l.Contains("clipboard ask", StringComparison.Ordinal))
            .ToList();
        asks.Should().HaveCount(2);
        asks[0].Should().NotContain("re-ask", "a first ask has no earlier answer to change");
        asks[1].Should().Contain("re-ask").And.Contain("you said no to this entry earlier in this session",
            "the window must tell the human this answer replaces the no they gave");
    }

    [RequiresPtyFact]
    public async Task TheAgentIsToldWhetherTheHumanWasActuallyAsked()
    {
        //Given two main vault entries and a window that will answer: refuse, reconsider, then a session
        // yes. The agent decides whether to act on a grant from the receipt it gets, and two cases read
        // identically at the protocol level — "session" is what a standing answer returns AND what a
        // reconsidered no becomes — so the receipt has to carry the difference. Asserted through real
        // MCP: this is the sentence the agent acts on, not an internal flag.
        using var h = await VaultHarness.CreateAsync();
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/ChangedMyMind", "consent-receipt-" + Guid.NewGuid().ToString("n"));
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/Stands", "consent-receipt2-" + Guid.NewGuid().ToString("n"));

        using var reader = ClipboardHarness.StartReader(h, ["n", "a", "a"]);
        await ClipboardHarness.WaitSessionOpenAsync(h);
        await using var client = await ClipboardHarness.ConnectAsync(h);

        //When the agent asks through the tool it actually calls and the human refuses
        var refused = ClipboardHarness.Text(await client.CallToolAsync("vault_copy_allow",
            new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["entryPath"] = "Inbox/ChangedMyMind",
                ["purpose"] = "sign in to the test site once",
            }));

        //Then: the receipt says the human refused
        refused.Should().Contain("The user refused");

        //When the same entry is re-asked on purpose and the human CHANGES their answer
        var reconsidered = ClipboardHarness.Text(await client.CallToolAsync("vault_copy_allow", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["entryPath"] = "Inbox/ChangedMyMind",
            ["purpose"] = "sign in to the test site once",
            ["again"] = true,
        }));

        //Then: it is a new permission, so the receipt must not present it as a standing one
        reconsidered.Should().Contain("Allowed for this session")
            .And.NotContain("You were not asked again",
                "the human was asked again and answered — a new grant is not an existing one");

        //When a session yes is asked for
        var granted = ClipboardHarness.Text(await client.CallToolAsync("vault_copy_allow",
            new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["entryPath"] = "Inbox/Stands",
                ["purpose"] = "several logins in this task",
            }));

        //Then: it is allowed for the session
        granted.Should().Contain("Allowed for this session");

        //When that standing answer is re-asked on purpose
        var held = ClipboardHarness.Text(await client.CallToolAsync("vault_copy_allow", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["entryPath"] = "Inbox/Stands",
            ["purpose"] = "the same logins as before",
            ["again"] = true,
        }));

        //Then: the answer is returned without interrupting the human, and the agent is TOLD that — or it
        // keeps trying.
        held.Should().Contain("You were not asked again");

        //Then: the window is the only honest witness that the second half asked nothing: three prompts
        // in this whole run, and the fourth ask recorded as an answer that stands
        await ClipboardHarness.CloseAndKillAsync(h, reader);
        var log = await reader.Window;
        // The only honest witness that the second half asked nothing: three prompts in this whole run.
        Count(log, "clipboard ask").Should().Be(3, "a standing yes is never asked again — not even when asked for");
        log.Should().Contain("your earlier answer stands");

        //Then: #91 — what the agent says is part of what the human decided with, so it is in front of them
        // at the ask and in the record afterwards. The fourth ask changed the reason but not the
        // permission, and a human who was not interrupted can still see the drift in this log.
        log.Should().Contain("agent says : sign in to the test site once");
        log.Should().Contain("(the reason it says now: the same logins as before)");
    }

    [RequiresPtyFact]
    public async Task AnyOtherKey_IsNotAnAnswer_TheQuestionStaysOpen()
    {
        //Given a main vault entry and a window that will be given two keys that mean nothing (an empty
        // line and `x`) before a real `y`. Only y / a / n decide anything: a stray Enter, Esc or wrong
        // letter must not be read as a refusal, because a refusal is sticky for the session and a key
        // nobody meant would lock an entry out by accident.
        using var h = await VaultHarness.CreateAsync();
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/StrayKey", "consent-stray-" + Guid.NewGuid().ToString("n"));

        using var reader = ClipboardHarness.StartReader(h, ["", "x", "y"]);
        await ClipboardHarness.WaitSessionOpenAsync(h);

        //When the agent asks while the question has only been answered with keys that mean nothing
        var ask = await ClipboardHarness.AskAsync(h, "Inbox/StrayKey");

        //Then: the prompt waited for a real key instead of answering itself, so the answer is the `y`
        // that finally came
        ask.Ok.Should().BeTrue(ask.Error);
        ask.Output.Should().Be("once", "the question waited for a real key instead of answering itself");

        //Then: it stayed the SAME question — an ignored key does not re-ask, there is still one prompt
        await ClipboardHarness.CloseAndKillAsync(h, reader);
        var log = await reader.Window;
        Count(log, "clipboard ask").Should().Be(1, "an ignored key does not re-ask — the same question stays open");

        //Then: the window says plainly that the key was not an answer and nothing was recorded
        log.Should().Contain("is not an answer").And.Contain("nothing was recorded");
    }

    [RequiresPtyFact]
    public async Task AHumanIsNeverAskedAboutAnEntryThatDoesNotExist()
    {
        //Given one main vault entry and a reader window that will never be answered.
        using var h = await VaultHarness.CreateAsync();
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/TargetA", "consent-target-" + Guid.NewGuid().ToString("n"));

        using var reader = ClipboardHarness.StartReader(h);
        await ClipboardHarness.WaitSessionOpenAsync(h);

        //When the agent asks about a path that is simply wrong
        var bogus = await ClipboardHarness.AskAsync(h, "Inbox/NoSuchEntry");

        //Then: the answer is an error, not a pretend yes
        bogus.Ok.Should().BeFalse();
        bogus.Error.Should().Contain("no entry at that path");

        //When it asks with a path that ALMOST matches
        var almost = await ClipboardHarness.AskAsync(h, "TargetA");

        //Then: the answer says what is actually there, so the agent fixes it instead of asking the human
        // to approve a typo.
        almost.Ok.Should().BeFalse();
        almost.Error.Should().Contain("close names:").And.Contain("Inbox/TargetA");

        //Then: the human was never asked about a wrong path
        await ClipboardHarness.CloseAndKillAsync(h, reader);
        var log = await reader.Window;
        Count(log, "clipboard ask").Should().Be(0, "the human was never asked about a wrong path");
    }

    [RequiresClipboardFact]
    public async Task NobodyAnswering_GrantsNothing_AndTheSessionSurvives()
    {
        //Given one main vault entry, and a reader window where nobody is ever at the prompt: not one key
        // is pressed, so the question sits there until the reader's own prompt timeout answers it. This
        // one really does take the two minutes the docs promise (ReaderProtocol.ConsentPromptTimeout) —
        // that IS the contract, and there is no shorter honest way to test silence: closing the window
        // instead would test a different thing (and is covered as itself in ConsentKeystrokeTests).
        using var h = await VaultHarness.CreateAsync();
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/Unanswered", "consent-unanswered-" + Guid.NewGuid().ToString("n"));

        using var reader = ClipboardHarness.StartReader(h);
        await ClipboardHarness.WaitSessionOpenAsync(h);

        //When the agent asks and the prompt times out unanswered
        var ask = await ClipboardHarness.AskAsync(h, "Inbox/Unanswered");

        //Then: silence is an answer, not a failed request — and it grants nothing
        ask.Ok.Should().BeTrue("no answer is an answer, not a failed request");
        ask.Output.Should().Be("none");

        //When the agent then tries to copy that entry
        var copy = await ClipboardHarness.CopyAsync(h, "Inbox/Unanswered");

        //Then: nothing may be copied, and the reason says no permission was given
        copy.Ok.Should().BeFalse("nothing was granted, so nothing may be copied");
        copy.Error.Should().Contain("no permission");

        //When the session is used again afterwards
        var still = await ReaderClient.SendAsync(h.Paths, "search", "Unanswered",
            TimeSpan.FromSeconds(60), TestContext.Current.CancellationToken);

        //Then: an unanswered question did not damage the session
        Assert.True(still.Ok, still.Error);
        still.Output.Should().Contain("Inbox/Unanswered");

        //Then: the window recorded the timeout as nothing granted
        await ClipboardHarness.CloseAndKillAsync(h, reader);
        var log = await reader.Window;
        log.Should().Contain("nothing granted");
    }

    [RequiresPtyFact]
    public async Task NobodyAnsweringAReAsk_LeavesTheEarlierRefusalStanding()
    {
        //Given an entry whose first prompt the human answered `n`, and a re-ask nobody comes to the
        // window for. Silence is not a second answer: a human who never came to the window must not undo
        // the no they gave there. Waits out the product's prompt timeout for the same reason as
        // NobodyAnswering_GrantsNothing_AndTheSessionSurvives: there is no shorter honest silence.
        using var h = await VaultHarness.CreateAsync();
        await ClipboardHarness.AddMainEntryAsync(h, "Inbox/SilentReAsk", "consent-silent-" + Guid.NewGuid().ToString("n"));

        using var reader = ClipboardHarness.StartReader(h, ["n"]); // one real answer, then nobody is at the window
        await ClipboardHarness.WaitSessionOpenAsync(h);
        (await ClipboardHarness.AskAsync(h, "Inbox/SilentReAsk")).Output.Should().Be("denied");

        //When the agent re-asks through the tool and nobody answers the prompt
        await using var client = await ClipboardHarness.ConnectAsync(h);
        var reask = ClipboardHarness.Text(await client.CallToolAsync("vault_copy_allow", new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["entryPath"] = "Inbox/SilentReAsk",
            ["purpose"] = "checking whether the refusal still stands",
            ["again"] = true,
        }));

        //Then: the receipt says what really happened — nobody answered, the refusal still stands, and
        // nothing new was allowed.
        reask.Should().Contain("Nobody answered that prompt")
            .And.Contain("The user refused")
            .And.NotContain("Allowed", "an unanswered prompt grants nothing new");

        //When the entry is copied and asked about again afterwards
        var copy = await ClipboardHarness.CopyAsync(h, "Inbox/SilentReAsk");
        var asked = await ClipboardHarness.AskAsync(h, "Inbox/SilentReAsk");

        //Then: the refusal is exactly as sticky as it was — no copy, and no new prompt for asking
        copy.Ok.Should().BeFalse();
        copy.Error.Should().Contain("the human said no");
        asked.Output.Should().Be("denied");

        //Then: the window shows an unanswered question, not a decision the human never made
        await ClipboardHarness.CloseAndKillAsync(h, reader);
        var log = await reader.Window;
        Count(log, "clipboard ask").Should().Be(2, "the refusal and the re-ask — nothing else was asked");
        log.Should().Contain("clipboard none").And.Contain("nobody answered")
            .And.Contain("your earlier answer still stands",
                "the window shows an unanswered question, not a decision the human never made");

        //Then: only the one refusal is recorded as an answer — silence must not add a second one
        Count(log, "  clipboard allow:").Should().Be(1);
    }

    private static int Count(string text, string needle) => text.Split(needle).Length - 1;
}
