# Manual verification against a real vault

The automated suite (see `AGENTS.md`) fakes nothing, but it runs against throwaway test
vaults — never the user's real one, and never a real human typing a real password into a
real terminal window. This drill covers exactly that residue. Run it:

- after each release (PR merged, release published) and after updating the installed binary;
- whenever `promote`, the merge/verification flow, or the approver-window launcher changes;
- whenever the `reader` mode, its file protocol, the provenance sidecar, or the
  generate/stage/rotate flows change (Part B below);
- whenever the console rendering changes (Part C below).

What the automated suite proves by itself, so this drill does not spend a human re-checking it: every
window flow is driven by real keystrokes in a real pseudo-terminal (`tests/KeePassXCMcp.Tests/
PtyTerminal.cs`, see `AGENTS.md`) — opening a reader by typing the master password, the one-key copy
prompts (`y`/`a`/`n` with no Enter) and keys that are not answers, the approve/deny gate and the
three password attempts in `promote`, a window that goes away mid-question, and a window that is
refused when its stdin is a pipe. What only this drill can do is the human half: whether the prompt
reads as intended, whether the paste really landed on your desktop, and what a REAL terminal
emulator does with Ctrl+C — a test pty is not one: the Windows one was measured not to deliver that
interrupt at all, which is exactly why step 8 exists — and what your real vault looks like
afterwards.

Rules that hold throughout: the main vault password is typed only by the human, only into
the window — never shown here, never in any tool the agent uses. The window banner is the
proof of WHICH binary you are testing.

## Setup

1. Installed binary: `%LOCALAPPDATA%\Programs\keepassxc-mcp\keepassxc-mcp.exe`.
   Confirm it is the release under test: `keepassxc-mcp version`, and `status` shows
   `app version` + a reachable `keepassxc-cli`. (For pre-release verification, install a
   Beta first: `KEEPASSXC_MCP_PRERELEASE=1` before the installer; `version` then reports
   `0.3.0-beta.N` and the prerelease page names the exact target commit.
   On Windows the installer only needs the `keepassxc-mcp` process stopped: disabling the
   MCP server in the agent's settings is enough (no need to close the agent); re-enabling
   it starts the new binary.)
2. Agent side: the MCP server connected to that same binary (check with
   `vault_list_staged` — it must answer).
3. Pick a marker name for the test entry, e.g. `ManualTest-<version>` — its notes must say
   it is a test entry, safe to delete. Pick a small file with NO secret in it as the
   attachment, and precompute its hash: `Get-FileHash -Algorithm SHA256 <file>`.

## Part A — the promote flow drill

1. `vault_stage_entry` the marker entry + attachment → the receipt's sha256/size must
   match the precomputed hash.
2. `vault_list_staged` → entry path and attachment name/size/sha256 shown.
3. `vault_promote` → "Promotion request recorded"; nothing merged (main vault untouched).
4. Ask the human for consent, then `vault_open_approver` → a real window opens.
   **Verify the banner**: `this executable : <installed path> (v<version>)` and its sha256
   match `Get-FileHash` of the installed exe. This step is the whole point of the drill —
   it proves the human is about to type the password into the binary you released.
5. In the window, walk the flow deliberately:
   Enter → manifest matches what was staged → `y` →
   **a wrong password on purpose** → must print `Attempt failed: …` and re-prompt
   `attempt 2/3` with NOTHING written →
   **empty Enter** → must print `Empty password — not tried…` and re-prompt `attempt 3/3` →
   the real password → live `merge --dry-run` diff → `y` → merge + `Verifying promoted
   entries…` → `OK: 1 entries promoted … staging flushed; pending request cleared.`
   Exit code of the window process: 0.

## Success checklist

- [ ] banner path/version/sha256 = the installed release binary
- [ ] wrong + empty password consumed attempts, wrote nothing, re-prompted correctly
- [ ] promote ended `OK`, its own post-merge verification passed (that IS the byte-check —
      it re-exports and compares hashes inside the flow)
- [ ] `keepassxc-mcp status`: `staged entries: 0`, `pending request : none`,
      `last promote` updated to now
- [ ] with removed staged entries present (e.g. Part B cleanups via `vault_staged_remove`):
      promote prints the `Excluded removed (Recycle Bin) copies` line and the dry-run diff
      shows ONLY manifest entries — no `Recycle Bin` lines; after promote the main vault
      has no Recycle Bin group and no entries under one
- [ ] the human sees the marker entry in the vault GUI (optional but convincing)
- [ ] no vault paths, secrets, or machine-specific values were written to the repo

## Failure probes (rotate one per release — they exercise the exit contract)

| probe | expected |
|---|---|
| 3 wrong passwords at the prompt | `3 password attempts failed…`, exit 1, staging+request kept |
| `n` at the confirm prompt | `Denied.`, exit 2, nothing changed |
| Ctrl+C in the window | `Aborted (Ctrl+C).`, exit 130, nothing changed |
| delete the pending request, rerun promote | refuses with "No pending promotion request", exit 1 |

## Part B — the secret-flow drill (reader, generate, ingest, clipboard, audit)

Run this instead of/in addition to Part A when the reader or secret flows changed.
The whole part is about one fact: **no secret value ever appears in the agent's
conversation or in any tool output** — you verify that with your own eyes in the vault GUI.
The clipboard step is the other half of the same fact: a value CAN reach your desktop and still
never reach the conversation, and the agent must not go looking for it there.

1. `vault_generate` a marker secret, e.g. `ManualTest-<version>-gen` (length 20).
   Receipt shows path/UUID/fingerprint/length — and no value. `keepassxc-mcp audit`
   (or `vault_audit`) shows it as `generated`, exposed: 0.
2. Piped ingest: `'piped-test-value' | keepassxc-mcp stage --label ManualTest-<version>-piped`.
   The value must never appear in the command's output. Audit shows it as `piped`.
3. File ingest: put a one-line throwaway value in a temp file (e.g.
    `'file-test-value' | Out-File $env:TEMP\mt.key`), then `vault_stage_value` with label
    `ManualTest-<version>-file` and ONLY `valueFile` → receipt tags `imported-from-file`,
    the value appears nowhere in the output, the file stays untouched on disk. Audit keeps
    exposed: 0. (CLI form: `keepassxc-mcp stage --label … --file …` — same tag, no stdin.)
    Remove/re-stage follow-up (the 0.4.0 parked-copy fix): `vault_staged_remove` that entry
    → receipt says RECYCLED and `vault_list_staged` no longer lists it; then re-stage the
    same label with the same `--file`/`valueFile` → it must succeed AND the entry must
    appear in the listing again — a live entry, no GUI restore, no ghost under Recycle Bin.
    AND it must SAY so: the text names the superseded copy (`ReplacedRecycledCopy: true` plus the
    sentence about it). Until 0.5.0 the value flows did the right thing and stayed silent about it
    (0.4.0-beta.7 drill) — a silent success is how a re-created entry read like an updated one.
4. `vault_stage_value` with an obvious throwaway value → tagged `seen-by-model`;
   `vault_audit` now flags it `<-- ROTATE or dismiss`. Then `vault_rotate` that entry →
   audit is clean again (old fingerprint retired). Open the vault GUI: the entries exist
   with real passwords you never saw.
5. Ask the human for consent, then `vault_reader_open` → a reader window opens.
   **Verify the banner** (path/version/sha256 = the installed binary, same as Part A step 4).
   In the window: Enter → **a wrong password on purpose** → `Attempt failed`, re-prompt
   `attempt 2/3` → the real password → `Reader session open`.
6. `vault_search <term>` → entry PATHS only. `vault_get` on the marker entry → title/
   username/URL/UUID/notes and `Provenance:` — there is **no password line at all**: the output
   ends with `The password value is intentionally absent — this tool cannot expose it.` and
   names `vault_copy_allow`/`vault_copy` as the way to get the value to a paste. The real value
   appears nowhere. `status` shows `reader session : OPEN (pid …)`.
7. Clipboard copy (F6, `vault_copy_allow` + `vault_copy`, INV-G). Use a real entry you could log in
   with — open it in the GUI first so you know the value you are about to see **only** on the
   clipboard. Ask the agent to copy it, and check the four rules in the **reader window**:
   - **No ask, no copy.** Before you are asked, a `vault_copy` must be refused: the receipt says
     there is no permission and names `vault_copy_allow`; the window logs
     `clipboard NO   : <path> — no permission …`. Nothing lands on the clipboard.
   - **The keys are y / a / n.** The prompt names the entry, says it replaces your clipboard and
     clears in ~10 s, and lists them. Press `y` → `clipboard allow: '<path>' — allowed: this entry,
     one copy`. The copy works once; a second copy of the same path is refused and the window says
     the permission is spent.
   - **a = this entry, for the session.** Ask about another entry and press `a` → `allowed: this
     entry, for the whole session`. Now several copies in a row work with **no further prompt** — and
     `vault_copy_allow` on a decided entry answers without interrupting you (`clipboard check:` in the
     window).
   - **n = no — and no other key answers anything.** The refusal sticks: a copy is refused with "the
     human said no", and asking again does not prompt you; only a deliberate `again:true` re-opens
     it. Try a stray key at a prompt (Enter, Esc, any other letter): it must say
     `'<key>' is not an answer — nothing was recorded`, re-show the key line, and leave the question
     open. Nothing may be granted or refused by accident.
   - **A yes that still stands is never asked again.** After `a`, ask about that entry again with
     `again:true`, and do the same for an entry whose one-copy grant has not been used: **no prompt
     may appear at all**. The answer comes back unchanged and the window records the attempt:
     `clipboard check: <path> — allowed: … (asked again — your earlier answer stands)`. A session
     permission ends when the window ends, never by re-asking.
   - **A re-ask that IS asked names what it replaces.** Only two cases come back to you: a no you
     are reconsidering, and a one-time permission whose copy is spent. That prompt opens with
     `you said no to this entry earlier in this session — this answer replaces it` (or `the one copy
     you allowed … has been used`), and the window logs `clipboard ask  : <path> — re-ask: …`. A
     first ask never says "re-ask".
   - **Silence at a prompt decides nothing.** Ignore one and let it time out (the prompt states how
     long it waits). Re-ask a refusal with `again:true` and stay away from the window: it logs
     `clipboard none : <path> — nobody answered: your earlier answer still stands (you refused this
     entry for this session)` — no `clipboard allow` line, nothing granted — and the refusal is still
     sticky, so a copy is still refused and asking again does not prompt you. A question you never saw
     must not undo a decision you made, and the agent must be told you were not there rather than that
     you reconsidered. The same rule holds for `vault_pipe_allow` (`pipe silent  : …`).
   Then the F6 mechanics, as before: the receipt names the path and the ~10 s deadline and carries
   no value; in the window you see `clipboard copy : <path> → your clipboard (clears in 10 s)` and
   about ten seconds later `clipboard clear: <path> — the 10 s timer ended`. Paste somewhere you can
   look (Ctrl+V into Notepad, or a login box): the real password is there, and it goes away by
   itself. Confirm the value appeared nowhere else — not in the tool result, not in the window, not
   in `status`. Then copy a second entry immediately after: the **second** value must still be on
   the clipboard past the first copy's timeout (the newest copy owns the timer), then clear on its
   own. Doing this checking is *your* job, not the agent's: it must not read the clipboard to
   verify its own copy (SECURITY.md invariant 12) — that is exactly what this step is testing.
7b. One reader at a time (new since the 0.5.0-beta.1 drill, where two open windows made an allowed
   entry look un-permitted): with a reader session already open, run `keepassxc-mcp reader` in a
   real terminal. It must refuse *before* asking for a password, name the other pid, and tell you
   how to close it.
7c. Pipe to a command (F13, `vault_pipe_allow` + `vault_pipe`, INV-H). Pick a throwaway command that
   echoes its standard input — `cat` on a POSIX box, `findstr /r .` on Windows — and check this flow's
   rules in the **reader window**:
   - **No ask, no run.** A `vault_pipe` before you are asked must be refused, and the window logs
     `pipe NO      : <path> → <command> — no permission …`. Nothing ran.
   - **The prompt shows the whole command line**, not just the entry: `command  : cat`, plus the lines
     saying the password goes on that command's standard input only and its output comes back masked.
     Press `y` → `pipe allow   : '<path>' → cat — allowed: this command, one run`; `a` instead gives
     `allowed: this command, for the whole session`.
   - **The value reached the command, and the mask held.** The receipt must show `exited with code 0`
     and a `stdout` section where your password reads `[REDACTED]` — the echo proves the child really was
     handed it, the marker proves it was masked. The password appears nowhere else: not in the receipt,
     not in the window, not in `status`, not in the reader's protocol files. (Check the output really is
     the masked echo rather than an empty result — an empty `stdout` would pass the same check by
     accident.)
   - **The permission is for that exact command.** With a session grant for `cat`, ask the agent to run
     `cat` with one extra argument: it must be refused, and the reason must name the command you did
     allow and say this is a different one. A permission that widened itself is the bug this checks.
   - **A run spends the permission, and a bad command is answered honestly.** After `y`, a second run is
     refused with the one-time permission spent. A program that does not exist comes back as
     `could not start '<name>'` with a non-zero exit — an ordinary answer, not a crash.
   - Then close the window and read the summary: `pipe asks : N` and `commands run : N` must be
     truthful and counted **apart from** `copy asks` / `clipboard copies`.
8. `vault_reader_close` → `status` shows `reader session : none`. Also test the human
   path once: run `keepassxc-mcp reader` yourself in a real terminal, close with Ctrl+C.
   (Ctrl+C must be tested in a REAL terminal: an embedded terminal — an agent pane, an xterm/conpty host, or the
   test suite's own Windows ConPTY, which was measured not to pass that interrupt on at
   all — may not deliver the interrupt to the app; that is the host,
   not the reader. Seen in the 0.3.0 beta drill.) The close summary must state
   `vault writes : 0` and `clipboard copies : N` (and, if you ran one, `commands run : N`) honestly,
   and say it never read the clipboard.
    **Close it while a copy is still counting down** (copy an entry, then close within its 10 s): the
    window must print `clipboard      : this session is ending — clearing that copy now, instead of
    leaving a timer running`, the reader must exit within a second or two, and pasting afterwards must
    give nothing. A copy left standing on your desktop — or being cleared minutes later by a process
    you can no longer see — is the bug this checks.
9. The idle close, at a timeout **you chose** — the case the built-in 10 minutes hides. Put
   `"readerIdleMinutes": 1` in the config, open a reader window (step 5), ask for one read so you know it works,
   then ask it for **nothing** for a minute. Then:
   - the window's banner said `idle timeout 1 min` when it started — the number you wrote, not the default 10 — and
     `status`, while no session was open, named that same number;
   - after the quiet minute the window says it is closing itself and exits: your main-vault password leaves memory
     without anyone pressing Ctrl+C;
   - the next read answers plainly (no session is open) instead of hanging, and `status` agrees;
   - remove the key and the window says `idle timeout 10 min` again; write a number outside 1-240 (say `0`) and the
     config is **refused**, with the range named — not quietly corrected.

   Until 0.5.0 this step could not be run at all: the timeout was fixed and no test could wait out 10 minutes, so
   the whole path — banner, timer, close, the read afterwards — had never been seen by anything.
10. End the task the way the tool contract demands: `vault_audit`, and confirm you would
   surface anything flagged. Then `keepassxc-mcp status`: provenance summary consistent
   with the audit (tracked = 4, exposed = 0 after the rotate).

Part B checklist:

- [ ] reader banner path/version/sha256 = the installed release binary
- [ ] wrong password in the reader window consumed an attempt, opened nothing
- [ ] no secret VALUE appeared in any tool result, window output, or `status`
- [ ] `vault_generate` + rotate kept provenance straight (generated/piped/imported-from-file/
      seen-by-model, rotate clears exposure)
- [ ] reader closes by request, by Ctrl+C, and disappears from `status`
- [ ] no copy happened without a permission you gave in the window: refusal before asking; `y` =
      exactly one copy; `a` = that entry for the session with no further prompts; `n` = refused
      without a new prompt; `again:true` re-opens a no
- [ ] a key that is not y/a/n decided nothing: the window said "is not an answer", re-showed the key
      line, and the same question stayed open (no second `clipboard ask` for it)
- [ ] a standing yes was never re-asked: `again:true` on it produced no prompt and the window logged
      "your earlier answer stands"; the only re-asks that appeared were a no being reconsidered and a
      spent one-time permission, and each named the answer it replaced
- [ ] the prompt named the entry and warned it replaces your clipboard; a wrong path never produced
      a prompt
- [ ] `vault_copy` put the real password on the clipboard and cleared it by itself; the reader
      window logged the ask, the grant, the copy AND the timer end; no value appeared in any tool
      result, window line or `status`
- [ ] two copies in a row: the newer value survived the older copy's timeout, then cleared on its
      own (the newest copy owns the clear-timer)
- [ ] closing the reader while a copy was still counting down ended that copy: the window said
      "this session is ending — clearing that copy now", the reader exited at once, and pasting
      afterwards gave nothing
- [ ] a second `reader` window refuses to open while one is live, naming the pid
- [ ] no command ran without a permission you gave for **that command**: refusal before asking; the
       prompt showed the full command line; `y` = one run; `a` = that command for the session
- [ ] `vault_pipe` ran the command and returned its exit code and output with the value masked
       (`[REDACTED]` where the echo of your password should be); the real value appeared nowhere
- [ ] a session permission did not widen: the same command with one extra argument was refused, with a
       reason naming the command you had allowed
- [ ] an unknown program came back as an honest `could not start '<name>'` with a non-zero exit, not a
       crash
- [ ] the close summary says `vault writes : 0`, `copy asks : N`, `clipboard copies : N` and
       `commands run : N` with the per-entry and per-command lines, and says it never read the clipboard
- [ ] remove → re-stage: the entry vanished from the listing, then came back live (the
       re-stage receipt reports it superseded the discarded copy; nothing parked remains)
- [ ] clean up: remove the four `ManualTest-…-gen/piped/file/seen` entries from staging before
      promoting anything for real (or promote one on purpose and delete it in the GUI)

## Part C — the console-rendering drill (issue #24)

Run this when the console rendering changed. The automated suite proves the CONTENT of the
rich path; this part is the part no test can do — how a real terminal LOOKS, and that a
pipe still gets today's exact plain bytes. There is exactly one console theme: every
section and every decision prompt is a titled square-corner card. There is no theme
setting — an old config that still carries a `"consoleTheme"` key simply has it ignored.

1. Plain path first (the machine contract): `keepassxc-mcp status | Out-File check.txt`,
   and with `$env:NO_COLOR="1"` / `$env:CI="1"` set. All of these must show the same
   aligned plain text as before — no ANSI junk, no boxes, no glyphs. (MCP stdio mode is
   untouched either way: its stdout is JSON-RPC.)
2. Real terminal: run `keepassxc-mcp status`, `audit`, `help` directly (no pipe) in
   Windows Terminal / conhost. Expect: each section in its own titled card (┌─ corners),
   purple card titles, grey borders, dim keys, values readable, `[REDACTED` orange-red,
   warnings orange-red, errors red. Nothing may look garbled (box glyphs = the terminal
   is fine; literal `[38;2;` text = it is not).
3. The decision windows, in a real window: `keepassxc-mcp promote-window` (with a staged
   request) and `keepassxc-mcp reader-window`. Prompts must sit in visible boxes with key
   hints (`y merge · n keep staging · ctrl+c abort`), the identity banner must emphasize
   `verify before typing any password`, and the dry-run diff must read as `+`/`-` lines.
   The reader window's close must show the honest session summary (duration, reads served,
   writes: 0). Type `y` + a password exactly as in Part A — the boxes must NOT change how
   input is read (masked password, Ctrl+C still aborts cleanly).

Part C checklist:

- [ ] piped / NO_COLOR / CI output is byte-identical plain text (no escapes at all)
- [ ] one rendering in a real terminal: sections and prompts as square-corner cards,
      correctly colored, no literal escape sequences or garbling
- [ ] prompts, diff colors and hints are decoration: the flow works exactly as in Part A/B
- [ ] no secret value appears in any themed surface

## Leave-behinds

The marker entry stays in the real vault on purpose (its notes say it is safe to delete —
the human removes it whenever). Delete any plaintext copies you made of the attachment file.
Never commit vault paths or anything secret.
