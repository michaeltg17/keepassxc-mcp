using KeePassXC.MCP.Infra;

namespace KeePassXC.MCP.Tests;

/// <summary>The two window-launching CLI verbs, <c>promote-window</c> and <c>reader-window</c>. They
/// carry no data (SPEC.md: the launcher passes nothing; a human still types y and the password in the
/// window they open), and until now nothing exercised them: the flows they host are driven through a pty
/// and over stdio elsewhere, but the verbs themselves were unproven. What they owe is narrow and has to
/// be exact — either a window is open and the answer says so, or none could open and the reason is said.
/// A silent success is the failure this pins, because it is indistinguishable from a window that opened
/// somewhere nobody is looking. Driven with <c>RequiresCliFact</c>: the verbs never call keepassxc-cli
/// themselves, but the harness gives them a real vault and a real request to open a window about, and
/// building that is CLI work.
///
/// One limit, measured while changing how that start is asked for (#31): on this Windows desktop host, a
/// verb started the way this suite starts every verb — with no console of its own — prints the success line
/// while no window process exists anywhere (searched by parent pid and by command line). Started where it
/// does have a console, the same binary really does open one: the cmd child and the <c>promote</c> it
/// hosted were found, and closed, by the closer below. So these cases pin the answer the human and the
/// agent are given; they cannot prove a window appeared. That the launcher never checks its own claim is a
/// finding for a card of its own, and the window steps in MANUAL_TEST.md remain the only check of the
/// visible window itself.</summary>
public class WindowVerbTests
{
    [RequiresCliFact]
    public async Task PromoteWindow_EitherAWindowOrTheReason_NeverConsumesTheRequest()
    {
        //Given a staged entry and a real promotion request — the thing the window exists to ask about
        using var h = await VaultHarness.CreateAsync();
        await h.StageAsync("Inbox", "WindowVerb", "body");
        await h.RecordPromotionRequestAsync();

        int? verbPid = null;
        try
        {
            var (exit, stdout, stderr) = await h.RunVerbCapturingPidAsync(pid => verbPid = pid, "promote-window");
            if (exit == 0)
            {
                //Then: it says a window is open, in words the human can act on — the typing happens
                // THERE, and this process never sees the password. The order named in that sentence is the
                // flow's (#67): the master password first, and the `y` only after the live diff.
                stdout.Should().Contain("Approver window opened")
                    .And.Contain("Type the master password")
                    .And.Contain("in that window");
            }
            else
            {
                // or: no window could be opened (a headless runner takes this path), and the reason is
                // said out loud with a failing exit — never an empty success.
                exit.Should().Be(1);
                stderr.Should().Contain("Could not open an approver window");
            }
        }
        finally
        {
            if (verbPid is int pid)
                await ApproverWindowCloser.CloseWindowOpenedByAsync(pid, TestContext.Current.CancellationToken);
        }

        //Then: neither outcome touched the request or staging. This verb only opens a window; the yes and
        // the master password are given in that window, so the request must still be waiting for the
        // flow that actually consumes it.
        TestProtocol.ReadPendingRequest(h.Paths.PendingFile).Should().NotBeNull("opening a window is not an answer");
        (await h.StagedEntryPathsAsync()).Should().ContainSingle();
    }

    [RequiresCliFact]
    public async Task ReaderWindow_EitherAWindowOrTheReason_AndNoSessionWithoutAPassword()
    {
        //Given a real config with a real main vault, and no reader open
        using var h = await VaultHarness.CreateAsync();
        TestProtocol.TryLiveSession(h.Paths, out _).Should().BeFalse();

        int? verbPid = null;
        try
        {
            var (exit, stdout, stderr) = await h.RunVerbCapturingPidAsync(pid => verbPid = pid, "reader-window");
            if (exit == 0)
                stdout.Should().Contain("Reader window opened")
                    .And.Contain("Type the master password once in that window");
            else
            {
                exit.Should().Be(1);
                stderr.Should().Contain("Could not open a reader window");
            }
        }
        finally
        {
            if (verbPid is int pid)
                await ApproverWindowCloser.CloseWindowOpenedByAsync(pid, TestContext.Current.CancellationToken);
        }

        //Then: a window nobody typed a password into is not a read session — no session file is left for
        // the agent to mistake for one, and the one-reader-per-config rule must not be blocked by a ghost.
        TestProtocol.TryLiveSession(h.Paths, out _).Should().BeFalse();
        File.Exists(h.Paths.ReaderSessionFile).Should().BeFalse("no password was ever typed");

        //Then: the human-facing view agrees (a stale file and a lying status line would be the same bug
        // seen from the other side).
        var (statusExit, statusOut, _) = await h.RunVerbAsync("status");
        statusExit.Should().Be(0);
        statusOut.Should().Contain("reader session  : none");
    }
}
