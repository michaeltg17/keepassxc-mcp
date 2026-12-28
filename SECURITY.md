# SECURITY.md — threat model

keepassxc-mcp's design goal is one sentence: **the agent may write to a sandbox; only a
human holding the main vault password may write to the vault.** Everything below follows
from that.

## Actors

| Actor                        | Assumed capability                                             |
| ---------------------------- | -------------------------------------------------------------- |
| The AI agent (MCP client)    | Untrusted by design. Runs `keepassxc-mcp` (mcp mode) as your OS user. May stage, list, request. |
| The human                    | Runs `keepassxc-mcp promote` in a real terminal — possibly a window the agent opened *for them* (`vault_open_approver`) after they agreed in chat; they still type everything in it. Knows the main vault password. |
| The reader process           | `keepassxc-mcp reader`: separate process, own terminal window, same identity-banner rule as the approver. Holds the master password in memory only; performs main-vault **reads** over a file protocol that carries metadata only. Never merges, never writes the vault. Two outward side effects, both gated per entry by your keystroke: `vault_copy` has keepassxc-cli place a password on your **clipboard** (in the CLI's own process, auto-clearing), and `vault_pipe` runs **one command you approved** with the password on its standard input — the only flow that reads a password at all, held for that one call, never crossing the file protocol, its output returned masked. It never reads the clipboard back and never touches the vault. |
| keepassxc-cli                | Trusted dependency (official KeePassXC binary) — all kdbx crypto and writes. |
| Local malware / other apps   | Same-OS-user code can read anything the user can read (config, staging file, keylogger the password you type). Out of scope; nothing this tool does makes that worse. |

## Security invariants (enforced in code)

1. **The main vault password never exists in config, on disk, or in any process the
   agent can reach.** It is read interactively (masked `Console.ReadKey` loop) in
   `promote` mode only, and goes straight into keepassxc-cli's stdin. It is never
   returned from any function, never logged, and `finally`-cleared at the end of the
   approval flow. The invariant is about who **types**, not who launches the window
   (see "The approver window" below).
2. **The MCP server process cannot merge.** It has no tool that unlocks the main vault;
   the merge diff is computed by the approver process at approval time (the agent cannot
   pre-seed or fake a diff).
3. **Config-only vault paths.** `mainVaultPath` / `stagingVaultPath` are read at startup;
   no tool accepts a database path argument. Agents cannot point the tools at arbitrary
   kdbx files.
4. **Passwords travel via stdin only** — never argv (argv is visible to process lists).
   Process launch uses argv arrays, never shell strings, so no quoting/injection surface.
5. **Staging is flushed after every successful merge** (delete + re-create with the
   config password) — no re-merging stale entries, no merge-history bloat in the vault.
6. **Redaction filter**: any exception/log text in agent-facing paths passes through
   `Redact` for config-known secrets (currently `stagingPassword`). The main password is
   never in scope of the redactor because it is never in scope of the code.
7. **Post-merge verification**: every promoted entry and attachment is re-read from the
   main vault and its sha256/size compared against the request. Mismatch → staging is
   kept, the request is kept, and the human is told.
8. **Stale-mtime warning**: if the main kdbx changed since the last promote (edited by
   the GUI or a sync tool outside this flow), the approver is warned before anything is
   merged.
9. **The reader session keeps the "who types" rule.** `keepassxc-mcp reader` (opened by
   a human, or by the agent via `vault_reader_open` after asking in chat) prompts for the
   master password once, masked, in its own terminal window with the same identity banner
   as the approver. The password lives only in that process's memory, is never written to
   a pipe this server owns (reader commands/results travel as files), is redacted from
   every reader result as belt-and-braces. When the session ends — explicit close, idle
   timeout, or the orphan guard when no agent session that was talking to it is alive any more (it follows every session
    using the window, not only the one that opened it: one reader is shared by all of them) — the process that held the password
   ends with it. There is no "zeroed on close" claim: a .NET string cannot be erased and
   the value had already been copied into the CLI child's stdin, so the guarantee is
   process lifetime, not a memory wipe — which is what the idle timeout bounds. That idle timeout is the
   user's own setting (`readerIdleMinutes`, default 10 minutes, refused outside 1–240): how long a
   process may hold the main vault unlocked is their decision, and the window that prints the number is
   the window that acts on it.
10. **Main-vault reads are label-only.** `vault_search` returns entry paths; `vault_get`
    returns title/username/URL/UUID/notes/attachment names. The password field is never
    printable through this path: keepassxc-cli `show` masks it as `PROTECTED`, and no
    read tool asks for it — see "Field visibility" below for the full contract. A vault
    secret value never enters model context at all: the only way a value gets there is an
    ingest you chose (`vault_stage_value value:` tags it `seen-by-model`) — a value the agent
    already had, never one read back out of the vault. There is no reveal verb and none is
    planned (SPEC.md section C). Generation (`vault_generate`, `keepassxc-mcp generate`),
    piped ingest (`keepassxc-mcp stage`) and file ingest (`vault_stage_value valueFile:`,
    `keepassxc-mcp stage --file`) put values into staging without ever printing them.
11. **Exposure tracking holds no secrets, and nothing derived from one.** `provenance.json`
    records paths/UUIDs, origin tags (`generated`/`piped`/`imported-from-file`/`seen-by-model`)
    and timestamps — never values, and no length or hash of a value either. A stored
    `sha256(value)` was a one-way door: whoever held that file (a backup, a sync folder, a
    support attachment) could test guesses against it, while nothing in this program could check
    it again — no flow reads a main-vault password back. A rotation's history is the origin flip
    plus `LastChangedUtc`, which is what the audit list and the rotate remedy act on. The file is
    disposable by design: `keepassxc-mcp audit`/`vault_audit` list what was exposed, and
    if the file is gone the fallback is simply "rotate manually". Tool descriptions make
    the end-of-task `vault_audit` call part of the contract.
12. **The clipboard is write-only (SPEC.md INV-F).** `vault_copy` asks keepassxc-cli to put an
    entry's password on the desktop clipboard *inside keepassxc-cli's own process*; the value
    never travels the reader's file protocol, never appears in a tool result, and nothing in this
    program ever reads the clipboard back. The agent must not read it either — not with a vault
    tool, not with a shell command, not at the user's request — because a clipboard read would
    put a value in model context with no provenance record and no rotation prompt, and this
    project's guarantee is that exposure is *recorded* (invariant 11). There is deliberately no
    clipboard-read tool, and the tool-list test in `McpSecretToolsTests` fails if one ever
    appears. Nor is there a flow that hands a vault value to the model some other way: there is no
    reveal verb, and none is planned (SPEC.md section C). A password may be given to a **human** (the
    clipboard, invariant 12) or to **one command you approved** (invariant 14) — never to the
    conversation. If a task genuinely needs the value itself rather than a paste or a run, the agent
    says so
    and asks you — reading it out in the KeePassXC GUI is your action, not the agent's.
    The value clears itself after a fixed short TTL (10 s today), and the reader window logs every
    copy and every expiry so a human can see whether the paste landed in time. Closing the session
    ends a copy that is still counting down: the reader stops the timer and clears the value before
    it exits, so no password is left on your desktop by a process you can no longer see.
13. **A copy needs your permission for that entry (SPEC.md INV-G).** The reader session makes a
    copy *possible*; only you make it *allowed*. `vault_copy_allow(entryPath)` asks once per entry,
    in your reader window — one key: `y` for that entry once, `a` for that entry for the rest of the
    session, `n` for no; **no other key answers anything**, so a stray Enter or Esc cannot refuse an
    entry by accident (the prompt says the key was not an answer and waits). `vault_copy` checks that
    answer instead of asking: it never
    prompts, never waits, and refuses with the reason. There is **no** permission for "any entry",
    and never will be: one entry, one decision. **Your answer is final for what it covers.** A no
    stands for the whole session; only you can re-open it, by asking again on purpose
    (`again: true`). A one-time yes is used up by the one copy it allowed, and asking for another
    copy is a new question. A session yes is never asked about again — not by the agent, not with
    `again: true` — so the only way to take a session permission back is to close the window. When
    a question does come back, it names the answer it replaces, so it never looks like a fresh
    request. Every grant is held in the reader's memory only — never written to disk, never valid in
    another session. Why this exists alongside the logging: putting a password on the clipboard
    **replaces what you had there**, and invariant 12 means nothing in this program can put it back.
    The log tells you afterwards; this asks you first. The window still records every ask, grant,
    refusal, copy and expiry, and the close summary counts copies per entry — the gate is not a
    replacement for being told, it is the step before it.
14. **Running a command with a password needs your permission for that command (SPEC.md INV-H).**
    `vault_pipe_allow(entryPath, command, args)` asks in your reader window and shows the whole command
    line; `vault_pipe` only ever checks that answer — it never prompts and never waits. The rules are
    the ones invariant 13 already describes (`y` once / `a` for the session / `n` no; no other key
    answers anything; a no sticks; a yes is final for what it covers; nothing written to disk). What is
    narrower is what a yes covers: that entry **with that exact command**, its name and every one of
    its arguments. `a` means "you may keep running *this* command with this password" — which is what
    rotating a credential repeats — and a command that differs by one argument is a new question. The
    stricter scope is because the exposure is different: a paste lands in a field you are looking at,
    while a command can send the value to another machine, write it into a file, or transform it.
    The value is handed to that command on **standard input** only — the value and one line feed, nothing
    else, never a carriage return, so a program that reads a line gets exactly the value and not the
    platform's line break — never as an argument (arguments
    are visible in the process list, in shell history, in crash dumps, and in any error that echoes the
    command line) and never in its environment (readable for the child's whole lifetime by anything that
    can read its `/proc/<pid>/environ`, and `ps e` shows it). The reader reads the password out of the
    vault for the length of that one call, holds no copy afterwards, and answers with the command's exit
    code plus its output **with the value masked**: a program's own output is the one place a secret can
    ride back into the conversation unnoticed, and that is exactly what this prevents (SPEC.md E2). No
    shell is involved, so an argument you approved cannot quietly become a different command. Every run
    is bounded (30 s by default, 300 s ceiling) and on a timeout the command's whole process tree is
    stopped, so nothing you allowed keeps running out of sight. Every ask, grant, refusal and run is
    logged in your window with the command line, and the close summary counts commands run separately
    from clipboard copies. What you are granting, plainly: that command runs as you, on this machine,
    with your normal permissions.

15. **No update is lost in silence (SPEC.md INV-I).** Several agent sessions on one config are separate
    processes, and the two ways that could quietly lose something are each refused out loud. Staging is claimed
    for one operation at a time: a `.claim` file beside the staging database names the holder's pid and what it
    is running, is taken by an atomic move before any work starts, and is dropped by the next caller when that
    pid has exited (a clock cannot tell a crashed session from a thinking one, so there is no timeout). The
    second session is told staging is in use and that nothing was changed - instead of an entry disappearing
    while both writers exited cleanly, which is what happens when nothing coordinates them, because
    keepassxc-cli takes no file lock and this program never re-implements kdbx work. The sidecars
    (`provenance.json`, `state.json`, the pending request) are written as a change re-applied to the bytes on
    disk, guarded by their content hash, and refused if they moved mid-write. This is a security invariant and
    not only a data one: a `seen-by-model` value whose provenance record vanished silently is a secret no prompt
    will ever ask you to rotate (invariant 11), and an entry the agent was told is staged and is not in the
    file is a vault that disagrees with its own audit. Reads never take the claim and never wait for one; the
    claim holds a pid, an operation name and an instant, never an entry value.

16. **Every permission ask tells you what the agent says it is for (SPEC.md INV-J).**
    `vault_copy_allow` and `vault_pipe_allow` require a `purpose`: one line, at most 200 characters, saying
    what the task is and which program actually receives the value. The window prints it above the entry path
    or command line you are being asked about, labelled `agent says :` because it is the agent's claim and not
    something this program verified. The reason it exists: an entry path tells you *which* password and a
    command line tells you *what will run*, and neither tells you what a script on the far side of an ssh
    connection does with your password — which is the thing you are deciding about. Each copy and each run is
    logged with the reason on record, so the window's record explains itself afterwards. It is **not** part of
    any permission: the decision stays that entry, that exact command, that session, so a re-worded reason
    never asks you the same question twice; and when an agent re-checks a grant you already gave while claiming
    something different, the window's line names the new reason, so a change you were deliberately not
    interrupted about is still something you can see. Nothing it displays is trusted as a fact: the reason goes
    through the same redaction filter as everything else this program prints (invariant 6), and a reason too
    long for one line is cut with the cut shown, because the log is one event per line.

## The approver window: who launches vs who types

By default (`"allowAgentApproverWindow": true`, omitting the key = true) the agent may
open the approver for the human via the `vault_open_approver` MCP tool (or the
`keepassxc-mcp promote-window` CLI verb). What that does — and does not — do:

- It launches *this same executable* in `promote` mode in a **new visible OS terminal
  window** (cmd /k on Windows, Terminal.app via osascript on macOS, the first available
  terminal emulator on Linux; headless systems get an honest "open a terminal yourself"
  fallback). The launcher pipes **no** stdin, passes **no** secrets, and receives no
  result back — a fresh, independent process tree with its own console input buffer.
- The window prints an **identity banner** (own path + own sha256) and then waits for the
  human to press **Enter in that window** before showing anything or prompting.
- The tool refuses without a recorded pending request, refuses outright when
  `allowAgentApproverWindow` is `false`, and its description obligates the agent to have
  asked the user in chat first ("task is done — want me to open the approval prompt?").

**What it weakens, honestly:** the human no longer exclusively initiates *when* a
credential prompt can appear. A steered agent (prompt injection from content it read)
could pop approval windows unprompted; the human must still type `y` and the password,
and should verify the identity banner path matches the installed binary before typing.
Set `"allowAgentApproverWindow": false` to restore strict human-launch mode — then the
tool refuses and only manual `keepassxc-mcp promote` exists.

## Field visibility: what counts as "the secret"

The kdbx **file** is encrypted as a whole — at rest, every field of every entry is
protected by the master key. The interesting question is what is visible *once a
process holding the vault can talk to the agent*, and there our contract is deliberate
and simple:

> **The entry's password field is the secret.** Everything else about an entry is a
> label, visible to the agent by design. If you want a value kept from the agent,
> put it in the password field — anything you write into notes is agent-visible.

| What                                   | At rest (kdbx) | To the agent, through our tools |
| -------------------------------------- | -------------- | ------------------------------- |
| Main vault master password             | required to open | **never** — typed at a keyboard into another process (invariant 1) |
| Entry **password field**               | encrypted | **never to the agent** — `show` reports it as `PROTECTED`; no tool returns it to the conversation; flows that move values (generate/stage/rotate) report only the entry path, its UUID and the provenance tag — no value, no length, no hash of it. Two channels exist to the user's side, both needing your keystroke first: `vault_copy` may place it on **your** clipboard for ~10 s (a channel to you, never read back — invariant 12), and `vault_pipe` may hand it to **one approved command's standard input**, with that command's output returned masked (invariant 14) |
| Attachment **contents**                | encrypted | **never fetched** — tools handle only name, size and sha256 (integrity receipts). Note: a sha256 of a tiny, guessable file is a commitment; contents stay unseen, but don't attach 20-byte "secret" text files as if they were passwords |
| Entry paths / groups / titles          | encrypted | visible — these are the labels the design is built to expose |
| Username, URL, notes                   | encrypted | visible — treat any text you stage or any notes you write as agent-readable |
| UUIDs, provenance records, pending-request, state | plaintext metadata files | visible by design; they hold paths/UUIDs/origin tags/timestamps, never values and nothing derived from one (invariant 11) |

Staging entries follow the same rule: `vault_list_staged` prints their notes and
attachment metadata, never the password field. In short: **values in, receipts out —
the only value that stays invisible is the one in the password field.**

## What agents CAN do

- Create/edit entries (title, notes) and import file attachments **into `staging.kdbx` only**.
- List everything staged, with per-attachment name/size/sha256 from the staging database.
- Write a `pending-request.json` describing staged intent.
- Open the approver's terminal window (`vault_open_approver`, if enabled in config) or the
  reader's terminal window (`vault_reader_open`) — in both cases it can open the window but
  can never complete it: `y` and the password are keyboard input to another process's console.
- Put secrets into staging *without printing them*: `vault_generate` (value generated inside
  keepassxc-cli), the piped CLI verb `keepassxc-mcp stage`, or `keepassxc-mcp stage --file`
  / `vault_stage_value valueFile:` (server reads a one-line file — tagged `imported-from-file`,
  never in a conversation). `vault_stage_value value:` stages a value already in model context
  → honestly tagged `seen-by-model`. Rotate a staged secret with
  `vault_rotate` (regenerated inside keepassxc-cli). Receipts carry paths, UUIDs, origin tags
  and timestamps — never the value, never its length, never a hash of it.
- Read main-vault entry **paths and metadata only** (`vault_search`, `vault_get`), and only
  while a human-typed reader session is open. Secret values never travel this path.
- Put one entry's password on the user's **clipboard** for ~10 s (`vault_copy`) so that it can be
  *pasted* into a login box, a web form or a human's hands. keepassxc-cli writes it; the agent
  never receives it and may not read the clipboard afterwards (invariant 12). Needs the same
  reader session as the reads, **and your permission for that exact entry** (`vault_copy_allow`,
  invariant 13) — no permission, no copy. The ask must also say what the copy is for and where the value is
  going, and the window shows that statement above the question (invariant 16). Every ask, grant, copy and
  clear is logged in that window.
- Run one command the human approved with one entry's password on its **standard input**
  (`vault_pipe_allow` + `vault_pipe`): the reader reads the password for that one call, starts the
  command from an argument list (no shell), writes the value to its stdin, and returns the exit code and
  that command's output **masked against the value**. Never argv, never the environment, and never the
  value itself in the answer (invariant 14, SPEC.md F13/E2). The permission is for that entry with that
  exact command line; every run is bounded and logged in the same window, and the ask states what the agent
  says the task is and which program will read the value (invariant 16).
- Read/write `provenance.json` (and `pending-request.json`, `state.json`) — non-secret
  metadata files, agent-visible by design. Each write is applied to the file as it is now, so one session cannot
  overwrite another's change (invariant 15).
- Hold staging while it is writing there: a `<staging-vault>.claim` file naming its own process, the operation
  and the instant (never an entry value), so a second session is told to wait instead of losing an entry
  (invariant 15). Reads never take that claim.

## What agents CANNOT do

- **Write** to the main vault: no tool unlocks it for writing, and the merge needs the
  terminal approver. It can see entry paths and metadata — never secret values — and only
  through a reader session a human typed into.
- Ever read or hear the master password: both the approver's and the reader's prompts are
  keyboard input to other processes' consoles; the reader's file protocol carries commands
  and metadata results, never the password.
- Read the clipboard back. `vault_copy` **writes** it; no tool in this server reads it, no
  clipboard-read tool may ever exist (the tool-list test enforces that), and the agent is
  obligated not to read it by any other route either. That last part is contractual — the harness
  still has a shell, and `Get-Clipboard` is its tool, not ours — so the honest statement is: this
  program never creates that path, and an agent that goes looking for one is breaking the contract
  in its tool description and invariant 12.
- See a password in what a command printed. `vault_pipe` masks that command's stdout and stderr against
  the value before anything is returned (SPEC.md E2 / invariant 14), because a program's own output is
  where a secret would otherwise ride into the conversation unnoticed. A command that *transforms* the
  value — hashes it, encodes it — can legitimately return that transformed form, which is exactly why
  the human reads the command line before it runs, and why this flow does not write values into files
  nobody reviews (SPEC.md section C, F8).
- Merge, promote, or delete anything in the main vault. Only the terminal approver can.
- Target vaults other than the configured ones.
- Persist anything to the vault without an explicit `y` + master password from a human
  sitting at a terminal.

## What this does NOT protect against (read this)

- **Staging is not a confidentiality boundary.** `stagingPassword` lives in config and
  `staging.kdbx` is a file the same-OS-user (and therefore the agent) can read. The
  password exists because kdbx format-mandates one and because the file should stay
  encrypted if copied. Do not stage secrets you wouldn't want local user-level code to
  read; attachments are chosen by the agent from local paths, so treat staged content as
  already-public at that trust level.
- **Your main vault must have a master password** (keyfile optional on top). A
  keyfile-only vault is agent-readable (same OS user can read the keyfile), so the
  approval gate would be the only line of defense. Password + optional keyfile keeps the
  secret human-only.
- **Exposure tracking is best-effort.** `provenance.json` only records values that moved
  through this tool's flows. If a secret was pasted into a chat outside keepassxc-mcp, or
  typed on a keyboard near a keylogger, no tool here knows. `vault_audit` is a hygiene
  aid, not a proof; rotation of anything uncertain is the safe default. The ledger holds no hash
  of any value — there is nothing there for an offline guess to be checked against — so what it
  can say is which entries were exposed and when their values last changed.
- **The staging claim coordinates this program, nothing else** (invariant 15). It says another
  `keepassxc-mcp` session is writing; it cannot stop the KeePassXC GUI, a sync tool or your own
  `keepassxc-cli` command from writing `staging.kdbx` in the same moment, because that write never asks for
  the claim. The sidecar guard is the same kind of promise: it notices a file that changed under it and says
  so, it does not hold a lock across the change. Both turn a silent loss into a loud one; neither makes
  concurrent editing by other programs safe. For the main vault, that outside-edit case is answered the same
  way it always was — the stale-mtime warning (invariant 8).
- **The reader window weakens timing, like the approver window:** a steered agent can ask
  to pop a password prompt (`vault_reader_open`); the human still types, should verify the
  identity banner, and should close the session when done (`vault_reader_close`) instead
  of letting it idle out. Reads it enables are metadata-only; the one flow that reads a password at all
  (`vault_pipe`) needs your permission for that exact command, holds the value for that single run, and
  returns its output masked (invariant 14).
- **The reason an agent states is its own sentence, not a checked fact (invariant 16).** The ask cannot be
  made without one, it is shown labelled as the agent's claim, and it can never widen what you agreed to — but
  nothing here compares it to what the command really does. A vague or wrong reason is possible, and reading it
  is still your judgement, not a verification this program performed.
- **The clipboard is shared with your OS and other apps — and that risk is yours, unchanged by
  this tool.** `vault_copy` opens no new trust boundary: you typed the master key yourself into a
  window the agent cannot read, and the value lands on the same system clipboard a manual Ctrl+C
  in the KeePassXC desktop app would have used. Whatever else reads that clipboard (clipboard
  history, cloud sync, another app) is the exposure you already accept when you copy a password by
  hand. The differences are that ours clears itself in ~10 s, logs every copy and every expiry in
  the reader window, and never reads it back (invariant 12).
- **Pasting can bring a value back through a side door.** If the agent pastes into a field that
  renders as plaintext, and a browser tool then returns page text or a screenshot of it, the value
  is in model context — recorded nowhere. The tool description therefore limits the paste to
  masked/password inputs and forbids reading back that part of the page afterwards.
- **A command you allowed runs with your permissions, and it can do more than hold the value.** It may
  write a file, open a network connection, or print something you did not expect; the process runs as
  you, on the machine the reader window is open on. That is the trust `vault_pipe_allow` asks for, and
  it is why the prompt shows the exact command line before anything starts, why the value goes on stdin
  rather than an argument or the environment (nothing about it stays addressable once the pipe closes),
  why a run is time-bounded and its whole process tree stopped on a timeout, why its output comes back
  masked, and why the reader window records every run. Reading the command and pressing `a` is the
  review — the tool deliberately keeps no allow-list you could be asked to trust instead.
- A compromised *terminal* (keylogger) or a human who approves without reading the
  dry-run diff defeats the flow — that is the human gate's trust, by definition.
- keepassxc-cli bugs, KeePassXC format weaknesses, and OS-level credential theft are out
  of scope.
- Ctrl+C after the final confirm can interrupt between merge and staging-flush; the
  worst case is a re-runnable state (staging kept, request kept, duplicate-safe merge),
  never a vault write the human didn't confirm.

## If you think you found a vulnerability

Open a [GitHub security advisory](https://github.com/michaeltg17/keepassxc-mcp/security/advisories/new)
rather than a public issue.
