# Manual verification against a real vault

The automated suite fakes nothing (see `AGENTS.md`), but it runs against throwaway test vaults, in a
test terminal, on a build output — never your vault, never your terminal, never the binary you
installed. This file is only what that cannot prove. Everything else it used to ask a human to walk
is listed at the bottom with the test that proves it, so nobody re-adds a manual step that is already
covered.

Run it after each release (PR merged, release published) and after updating the installed binary, and
whenever the window launcher, the keystroke/terminal handling, or the console rendering changes.

Two rules hold throughout:

- The main vault password is typed only by the human, only into the window — never shown in a doc,
  never in a tool the agent uses.
- The window's identity banner is the proof of WHICH binary you are testing. Everything below assumes
  that check passed.

## Setup

1. Installed binary: `%LOCALAPPDATA%\Programs\keepassxc-mcp\keepassxc-mcp.exe`.
   Confirm it is the release under test: `keepassxc-mcp version`, and `status` shows
   `app version` + a reachable `keepassxc-cli`. (For pre-release verification, install a
   Beta first: `KEEPASSXC_MCP_PRERELEASE=1` before the installer; `version` then reports
   `<version>-beta.N` and the prerelease page names the exact target commit.
   On Windows the installer only needs the `keepassxc-mcp` process stopped: disabling the
   MCP server in the agent's settings is enough (no need to close the agent); re-enabling
   it starts the new binary.)
2. Agent side: the MCP server connected to that same binary (check with
   `vault_list_staged` — it must answer).
3. Pick a marker name for the test entry, e.g. `ManualTest-<version>` — its notes must say
   it is a test entry, safe to delete. Pick a small file with NO secret in it as the
   attachment, and precompute its hash: `Get-FileHash -Algorithm SHA256 <file>`.

## 1. Which binary you are actually testing

Stage the marker entry (`vault_stage_entry`) and record a promotion request (`vault_promote`), then
open **both** decision windows — the approver (`vault_open_approver`, or `keepassxc-mcp
promote-window`) and a reader (`vault_reader_open`, or `keepassxc-mcp reader-window`) — and compare
each banner against the installed file:

- `this executable : <path> (v<version>)` names `%LOCALAPPDATA%\Programs\keepassxc-mcp\…` and the
  version under test, not a build directory;
- `its sha256    : …` equals `Get-FileHash -Algorithm SHA256` of that installed `.exe` — computed
  separately, not read from the app.

This is the point of the drill: it is the only check that the human is about to type a real password
into the binary you released. Every automated test runs the build output, so no test can ever make
this claim. Do it in **both** windows: each one is where a human types the main vault's master
password.

## 2. The human path, walked once

For feel, not for measurement. In the approver window: Enter → the manifest matches what was staged →
the master-password prompt draws a star per key, never the characters, and asks again after a
wrong one — it never counts the tries and it does not stop on its own → the live `merge
--dry-run` diff reads as `+`/`-` lines you can follow → only now the window asks `Merge these N
entries into …? [y/N]`, ONE key, and you press `y` → merge, `Verifying promoted entries…`,
then `OK: 1 entries promoted …`. One question per promote, asked where it can be answered: nothing is
asked of you before the password, and typing the password only ever opens the vault for a read-only
dry-run — so `n` at that question, or Ctrl+C instead of answering it, changes nothing anywhere. Ask
yourself only: would a person know what to press, and would they trust the diff?

The mechanics of that flow — the password prompt re-asking until a password matches, exit codes,
denial, the post-merge verification, the staging flush, the merge-source exclusion (the Recycle-Bin
copies and the empty folders a discarded entry leaves behind) — are `PromoteCliTests`' job, not
yours. Do not re-check them here.

## 3. The paste, on your own desktop

Open a reader for an entry you could actually log in with, let the agent ask (`vault_copy_allow`),
press `y`, then paste somewhere you can look — Notepad, or a real login box. The value is there, it
appeared nowhere the agent can read (not the tool result, not the window, not `status`), and it clears
itself after ~10 s. Then copy a second entry and close the reader while that copy is still counting
down: the window says it is ending the copy rather than leaving a timer running, and pasting afterwards
gives nothing.

The whole permission contract is `CopyConsentTests`/`ConsentKeystrokeTests`' job (`y`/`a`/`n`, keys
that are not answers, a standing yes never re-asked, silence granting nothing), and the clipboard
mechanics are `ClipboardCopyTests`'. What only you can do is confirm the value landed on **your**
desktop and disappeared — and do the looking yourself: the agent must not read the clipboard to verify
its own copy (SECURITY.md invariant 12).

Read the ask itself while you are there. Above the copy question the window shows an
`agent says :` line — the reason the agent gave for asking — and the copy line in the log repeats it.
The suite proves that line is present, attributed, one line and value-free; it cannot tell you whether it
is *worth reading*. So judge it as the person being interrupted: does it say what this is for and which
program receives the value ("the router's admin login page", not "use the password")? A reason that reads
like filler is a thing to say about the agent, not about the window: the window's job is to make the claim
visible and attributed, and yours is to decide with it.

## 4. Your eyes in the vault GUI

Open the real vault in KeePassXC. The marker entry (and any test values you staged along the way) is
there with a real password you have never seen and the agent never had. After a promote, the main vault
has **no Recycle Bin group** and no entries under one — a removed staged copy must not follow the
entry home — and **no folders that hold nothing**: a group appears in the main vault only because a
promoted entry landed in it. Discarding a staged entry and promoting something else is the case to
look at; before v0.5.0-beta.7 that left empty folders at the top level of a real vault.

## 5. Closing the window

Close a reader both ways, and close an approver window mid-flow: each route owes something different.

- **A reader closed politely** (`vault_reader_close`, or the reader's own close): the summary must be
  honest - `vault writes : 0`, the copy and command counts matching what actually happened, the line
  saying it never read the clipboard, and the `looked at:` list naming every search term and entry path
  it answered (a count with no names is not a record you can check, and the entry you never asked for
  must not be on it);
- **A reader window closed by closing the window/tab** (the OS-level route, which is what an
  agent-launched window always is): no summary is expected, but nothing may be left that looks like a
  live session — `status` afterwards says `reader session  : none`, and the next read answers plainly
  instead of waiting out its caller's deadline.
- **The approver window, closed mid-flow** (at the password prompt, or at the `Merge these …` question
  below the diff — both are before anything has been written): it must answer
  nothing — staging and the pending request stay exactly as they were, and `keepassxc-mcp status` still
  shows both.

- **A second reader while one is live**: with a reader window open, run `keepassxc-mcp reader` in a
  terminal you opened. It must refuse **before** asking for a password, name the other window's pid, and
  say how to close it: one config, one reader. (The suite proves the other half — a window that died
  never keeps refusing new ones — but nothing proves this refusal yet, so it is yours to look at.)
- **Two agent sessions on that one reader**: with one reader window open, have two agent sessions (two
  `keepassxc-mcp` servers) ask for reads at the same time — best while the window is holding a copy
  question you have not answered yet, since that is when requests really do queue. Every one of them must
  come back with its own answer; none may say the reader did not answer. What you are looking for is that
  your question is never the one that got skipped, and that the window serves them one at a time, oldest
  first, in front of you. The suite drives this exactly (`ReaderQueueTests`), so this is only worth your
  attention if a real second session behaves differently from that.
- **Ending one agent session does not end the window**: with two agent sessions using one reader (the setup
  just above), quit one of them — close that chat or editor, so its `keepassxc-mcp` server really exits. The
  window must stay open and keep answering the session that is left; it closes only when the last one is gone
  (or when it idles out, which is unchanged). If it does close, the other session has to ask you to press
  Enter and type the master password again — that is the failure this guards. The suite drives both halves
  (`ReaderTests.Reader_OrphanGuard_…`), including that a window you started yourself stays open after every
  agent that used it went away.

**Closing the window is the fallback to reach for first**, and the thing to name in any help text: an
agent-launched or elevated terminal delivers no Ctrl+C to any process at all (measured in the 0.5.0
beta drill), so "press Ctrl+C" is not a promise you can make about someone else's window.

Ctrl+C stays as a probe, in **a terminal you opened yourself** — not merely a detached window:

- at a `promote` prompt: `Aborted (Ctrl+C). Staging and vault untouched.` — nothing changes, and
  staging and the pending request are still there afterwards;
- at a `promote` **password** prompt, after typing it wrong as many times as you like: the window is
  still asking (it never numbers the tries and it never gives up by itself), and Ctrl+C there ends the
  run — exit 130, staging, the pending request and the vault exactly as they were;
- in a `reader` window **still at its password prompt**: `Closed (Ctrl+C). Nothing was ever read or
  written.`, exit 0, and afterwards `status` says `reader session  : none`;
- in a `reader` window **that has served reads**: the sentence must match what the session did —
  `Closed (Ctrl+C). The read session is over; nothing was ever written to your main vault.` — and
  nothing may be left that looks like a session: not in `status`, not to the next read, not as a file.
  (Before `#86` this state printed the first sentence, which was false, and left its session record on
  disk);
- in a `reader` window **with a copy still counting down on your clipboard**: it must say it is clearing
  that copy now, and once it is gone the clipboard must not still hold that value and nothing that
  session started may still be running to change your desktop afterwards.

The suite drives all three (`ReaderTests.Reader_CtrlC…`) on any terminal that hands the interrupt to the
child — a POSIX pty does, and so does the GitHub Windows runner's ConPTY. If Ctrl+C does nothing at all
in *your* window, that is the terminal, not the app: an embedded pane, an elevated console, or a Windows
desktop ConPTY (measured) may not deliver the interrupt. What stays yours to check is the delivery itself
and the sentence in front of you: does it match the session you just had?

## 6. How it looks, in a real terminal

Run `keepassxc-mcp status`, `audit`, `help` with no pipe, in Windows Terminal and in conhost. Every
section is a titled square-cornered card; card titles purple, borders grey, keys dim, `[REDACTED`
orange-red, errors red; box glyphs render as boxes, and nowhere do you see literal `[38;2;` text or
mojibake. There is one rendering and no theme setting.

The decision windows in a real window (`keepassxc-mcp promote-window`, `keepassxc-mcp reader-window`)
must put each prompt in a visible box with its key hints and the emphasized `verify before typing any
password` — and the boxes must not change how input is read: the password is still masked, closing the
window still ends it cleanly. `NO_COLOR=1` at your own terminal gives plain aligned text with no
escape sequences at all; that is the one spelling a person can use to ask for no colour, and it wins
over any flag that asks for the opposite (`FORCE_COLOR=1`, this program's own `KEEPASSXC_MCP_RICH=1`).

The CONTENT of all of this — section titles, entry paths, redaction markers, hints, and that a pipe
gets byte-identical plain text — is `ConsoleUiTests`' job. Here you are looking for pixels only.

## 7. Two agent sessions on one vault

Open two agent chats on the same config: two `keepassxc-mcp` server processes, one staging file. That is the
normal state of a machine with more than one project open, and nothing here asks them to take turns.

- Start a promotion review from one of them (`vault_open_approver`, or run `keepassxc-mcp promote` yourself),
  press Enter, and leave the window sitting at its master-password prompt — that is where a review is open
  now: the question that can start a merge stands lower down, below the live diff.
- In the other chat, ask it to stage a value. It must answer that staging is in use by another session — the one
  running `promote` — and that nothing was changed; `vault_list_staged` in that same chat must not show the
  entry. It must not half-stage it, and it must not quietly succeed.
- `keepassxc-mcp status` in a terminal names the same holder: the `staging in use` row says which pid, what it is
  running, and since when. That row is who you check when a chat says it was blocked.
- Answer the review: type the master password, read the diff, then `n` at the question below it. Staging from
  the second chat now works.
- If you staged from both chats at about the same moment, check `keepassxc-mcp audit`: both records are there. A
  provenance record disappearing because two sessions wrote the file is the failure this is guarding, and it is
  the one that used to carry no error at all.
- Kill one of the agent sessions (or let it crash) and try a stage in the other: it must simply work. A claim
  left by a process that no longer exists never holds staging open — that judgement is about your process table,
  which is the part of this drill a machine cannot lend you.

## Checklist

- [ ] both windows' banner path/version/sha256 = the installed release binary, sha verified with an
      independent `Get-FileHash`
- [ ] the flow reads to a person: manifest, masked password, a diff that reads as `+`/`-`, then the ONE
      `y`, asked below that diff
- [ ] a copied value reached your desktop, appeared nowhere else, and cleared itself; closing mid
      countdown ended the copy
- [ ] the marker entry is in the real vault with a password that never appeared in the conversation; no
      Recycle Bin group after a promote
- [ ] every close route was answered honestly: a polite reader close prints a true summary, a killed
      window leaves nothing that looks like a session, a mid-flow approver close changes nothing; the
      Ctrl+C probe was run in a terminal you opened, in all three reader states: at the password prompt,
      after it served reads, and with a copy still counting down
- [ ] a window whose transcript you redirected (`keepassxc-mcp reader 2>transcript.txt`) hands your prompt
      back at once with the reason in that file — not a blank screen holding a cursor for a question that
      went to the file (`#82`; the suite proves the exit code and the words, you are looking at your screen)
- [ ] two sessions, one vault: the second was told staging is in use and changed nothing, `status` named the
      holder, staging worked again when the review ended, and a killed session's leftover claim did not hold it
      open (#89)
- [ ] at a real ask, the `agent says :` line above the question told you what the value is for and which
      program receives it — in words you could act on, not a filler sentence — and the copy/run line in the
      log carried that reason (#91)
- [ ] cards, colors and glyphs look right in Windows Terminal and conhost; no literal escape text
- [ ] `keepassxc-mcp --version` in a real terminal draws like the program's other result lines (before `#84`
      it bypassed the renderer): same colour, legible on your background — including whether the theme's light
      default foreground is readable on a light one — and with `NO_COLOR=1` it is the plain line, no escape text
- [ ] no vault paths, secrets, or machine-specific values were written to the repo

## Do not test these by hand — the suite asserts them

| you might re-check | already proven by |
|---|---|
| stage/list/promote receipts, the manifest, the dry-run diff, merge + post-merge verification (including the merged entry's password arriving byte-for-byte, read back through a second keepassxc-cli child), the staging flush, the exit contract (a password typed wrong as often as the human likes, closed input at the password prompt, `n` at the confirm — and that the confirm is asked once, below the live diff, never before the password — no pending request, Ctrl+C as a no-op both at the password prompt and at that question), external-edit warnings, entry UUIDs surviving a promote | `PromoteCliTests`, `McpE2ETests`, `MergeUuidStabilityTests` |
| remove → re-stage: the entry really vanishes — the discard clears the staging Recycle Bin, so no copy is parked anywhere — and the same path comes back live, with no supersede claimed, both at a group path and at the **vault root with no group**; what the CLI does with a copy a raw `keepassxc-cli rm` leaves in the bin (a single-segment name at the root resolves to it — the create is refused, and `edit` writes the value into the parked copy — while a group-qualified name never reaches it), and the one answer that changed under `#63`: re-staging a **root-level** name that has such a parked copy now ends in an error naming the path, not a silent delete-and-recreate (`#64` and `#63`) | `StagedRemoveTests` |
| the four ingest origins and their provenance tags, generate/rotate, exposure counts, `audit` and its dismiss, and receipts and `provenance.json` carrying no value, length or hash of one | `SecretFlowsTests`, `McpSecretToolsTests` |
| two sessions on one config dir: staging is claimed before the work, so a second one is refused and changes nothing (a live holder refused, a claim left by a dead pid dropped, the claim gone when its owner ends, `status` naming who holds it), a `promote` review holds staging from the human's Enter to the window's end, and a sidecar write is re-applied to the newer file instead of over it — or refused, with the reason, when it keeps colliding | `ConcurrencyTests` |
| the reader session: search returning paths only, no password line, protocol files value-free, the close summary naming every search and entry it answered, the password prompt asking again after every wrong answer (no cap, no counter) and closed input leaving no session, the identity banner, a window killed at the OS level leaving a stale session file, that a dead window never blocks a new one, the idle timeout and an out-of-range `readerIdleMinutes`, the Ctrl+C exit in all three states (at the password prompt, after real reads, and with a copy still counting down: exit 0, no session record left, and a running copy ended by the window itself), and two agent servers on one window — both requests served and each answer read only by the server that asked, a client that gives up taking back only its own request, and a new window clearing answers nobody collected while still serving the requests it finds, and the orphan guard that follows every agent session using the window (a window ends with the last of them, never with the one that happened to open it, and a window a person opened themselves is never put under that watch) | `ReaderTests`, `ReaderQueueTests`, `ReaderProtocolFilesTests`, `WindowVerbTests`, `ConsentKeystrokeTests` |
| the copy and pipe permission contract at the prompt: no ask no copy, `y`/`a`/`n`, keys that are not answers, a standing yes never re-asked, a re-ask naming what it replaces, silence deciding nothing — and the reason the agent states with an ask: required before the human is interrupted at all (the tool schema refuses the missing property, the tool's own check refuses a blank, two-line or over-long one), shown as `agent says :` above the thing being approved, logged with the copy and with the run, redacted when it repeats the master password, folded to one line and cut with the cut shown, and never part of what a permission covers: a re-worded reason opens no new question, and the window's check line says what the reason now claims | `CopyConsentTests`, `ConsentKeystrokeTests`, `ClipboardCopyTests`, `PipeFlowTests` |
| the clipboard mechanics: the value on the real clipboard and nowhere the agent can read, the newest copy owning the clear timer, a close ending a running copy, and a clear whose deadline passes while a permission question is open being logged at that moment rather than after the answer (`#85`) | `ClipboardCopyTests` |
| the pipe flow: permission for that exact command, the value masked in the child's output, a run spending a one-time permission, an unknown program answered honestly | `PipeFlowTests` |
| `status` and `audit` text, including `status` after a successful promote, and the staging password never being printed | `StatusModeTests`, `ConsoleUiTests` |
| the CONTENT of the rendered surfaces — cards, titles, redaction markers, hints — plain bytes on a pipe, the standard `FORCE_COLOR` drawing that same content into a pipe while `NO_COLOR` beats it and a value that is not a yes forces nothing | `ConsoleUiTests` |
| the window-launching verbs: a window or the reason it could not open, never a silent success; a window opening consuming no request and faking no session | `WindowVerbTests`, `ApproverWindowTests` |
| `reader`/`promote` refusing a piped stdin instead of answering themselves, and the same refusal for a window whose transcript is redirected (`2>log.txt`) instead of hanging on a question nobody can see — while a redirect of the *other* stream still asks normally (`#82`) | `TerminalRequirementTests` |

## Leave-behinds

The marker entry stays in the real vault on purpose (its notes say it is safe to delete —
the human removes it whenever). Delete any plaintext copies you made of the attachment file.
Never commit vault paths or anything secret.
