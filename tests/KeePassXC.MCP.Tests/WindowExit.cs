namespace KeePassXC.MCP.Tests;

/// <summary>The numbers a window leaves in a person's shell when it closes.
///
/// Written out here, in the words a person would use, because that number IS the answer a terminal gets:
/// `keepassxc-mcp promote` ends, and the shell reports one of these. Asked of the product instead
/// (`WindowExit.Merged`), the test would agree with whatever the code returns today even if the meaning moved —
/// and a window that "succeeded" while nothing merged would still pass. Asserting the number is what makes a
/// changed contract a failed test.
///
/// The four cases are the ones a human can produce at a window: it merged, it could not go on, the person said
/// no, the person pressed Ctrl+C. `stage`/`status`/`audit` are asserted as plain numbers in their own verb
/// tests (0/1/2), which is the same rule without a name.</summary>
internal static class WindowExit
{
    /// <summary>Merged, verified afterwards, staging flushed, the request cleared.</summary>
    internal const int Merged = 0;

    /// <summary>It stopped without merging: no request to approve, the CLI failed, or the check after the merge
    /// found something. A wrong master password is NOT this — the window asks again (#66).</summary>
    internal const int Stopped = 1;

    /// <summary>The human said no, or the window's input closed at a prompt. A clean no-op: nothing was merged,
    /// nothing was staged away, the request is still there to be approved later.</summary>
    internal const int HumanSaidNo = 2;

    /// <summary>Ctrl+C at a prompt — the person gave up on the window. Same no-op as a no, and the copy timer
    /// and the session record of that window are finished before it goes.</summary>
    internal const int CtrlC = 130;
}
