# SPEC.md — secret flows and tool contract

Status: **every flow listed here is implemented** — the 0.3.0 flows, and F6 clipboard copy plus
F13 pipe-to-a-command on the 0.5.0 line (F13 first appears in `v0.5.0-beta.6`; no stable 0.5.0 has
been published yet). Flows that were considered and are deliberately not
built are listed once, in **section C**, with the reason for each. This file is the complete
inventory of flows and tools the program handles. The threat model (who may touch what,
and why) lives in [SECURITY.md](SECURITY.md); the invariants named INV-x below are
amendments to that file's list. The reader session (main-vault reads) is reflected in
SECURITY.md as part of the implementation, not silently.

The design copies 1Password's agent story — references in, values never out — adapted to
KeePassXC via keepassxc-cli, while keeping this repo's differentiator: the staging →
human-promote gate for all vault writes.

## P. Principles

- **P1 — Security before automation.** A flow that cannot run without a secret entering
  model context may still proceed — but the exposure is then *recorded* (E3,
  `seen-by-model`) so the task's final `vault_audit` surfaces every flagged entry for
  rotation. That record-and-surface guarantee is the requirement; a tool additionally
  *stopping and warning* where a value-free alternative exists (e.g. F1 generate instead
  of pasting a value) is its preference, never a silent degradation. The user keeps the
  last word on every listed entry.
- **P2 - Labels only.** Tool inputs and outputs are entry paths (`Services/webhook`),
  UUIDs, provenance tags and yes/no answers - never secret values, and never a length or
  a hash of one. The one exception is the direct ingest of a value the agent already
  holds (F2.3/F3); pipe and file ingest (F2.1, F2.2) deliberately carry no value into context.
- **P3 — Values move through channels the model composes but never reads:** a shell pipe into
  a CLI ingest command (`gh api … | keepassxc-mcp stage --label x`), or a one-line file the
  server reads (F2.2). Out of the vault there are two, and neither is readable back into context:
  the desktop clipboard (F6, a paste target — INV-F), and the standard input of one command the
  human approved (F13, an execution target — INV-H). Both hand the value to something on the
  user's side; the agent's part is to compose the channel, never to read it.
- **P4 — Exposure is recorded, not denied.** A secret that passed through model context
  is tagged `seen-by-model` (see E3); the response is rotation advice, never amnesia.

## INV. Invariants (amendments to SECURITY.md)

- **INV-A** A value that is already in the vault **never** enters model context: no read flow
  returns one (F4 is label-only by construction, and the reveal escape hatch is cut — see section C
  below). What can enter context are values that were never in the vault — a key a service
  showed the agent — and those arrive through F2.3/F3, which tag them `seen-by-model`.
  Handing a value to a *program* (F13) does not contradict this: what comes back is that program's
  output, masked against the value (INV-E), never the value itself.
- **INV-B** The master password remains human-typed-only (SECURITY.md inv. 1 unchanged):
  typed once per reader session (E1), in a terminal the MCP server can never read.
- **INV-C** All main-vault **writes** still go staging → human promote (SECURITY.md
  unchanged). New in 0.3.0: the reader process performs main-vault **reads**; it still
  never merges.
- **INV-D** The provenance sidecar (`provenance.json`, app-data dir) contains **no secret
  values** and nothing derived from one - only paths/UUIDs, origin tags and timestamps. It is
  disposable by design (E3): nothing else depends on it.
- **INV-E** Output of any child process spawned by a value-injecting flow is masked
  against the values it injected before the harness sees it (extends `Redact`).
- **INV-F (new in 0.5.0)** The clipboard is **write-only**. No flow in this program reads the
  clipboard, and the agent must not read it after a copy — not with a vault tool, not with a
  shell command, not at the user's request. Its only permitted use is to place a value where a
  human hand or a paste keystroke can pick it up. There is no flow that puts a vault value *in
  model context*, and none is planned: what a password may be given to is a human (the clipboard,
  F6) or one approved program's standard input (F13) — never the conversation (the reveal escape
  hatch is cut — see section C). If a task genuinely needs the value itself rather
  than a paste or a run, the agent says so and asks the human, who can read it in KeePassXC.
  The reason this is a ban and not a preference: a clipboard read would
  leak a value into model context with **no provenance record and no rotation prompt**, which is
  exactly the guarantee E3 exists to keep. The same reasoning is why F13 masks the child's output
  (INV-E) instead of returning it as it came: reading back what a command did with the password is
  the clipboard-read problem wearing a different hat.
- **INV-G (new in 0.5.0)** A clipboard copy needs the human's permission **for that entry, in
  that session** — `vault_copy_allow(entryPath)` asks, `vault_copy` only ever checks. There is no
  "any entry" permission, and no way to copy something that was not allowed. The grant lives in
  the reader process, never on disk, and dies with the session. **A yes is final for what it
  covers.** A refusal sticks: asking again does not prompt the human; only a deliberate
  `again: true` re-opens it. A one-time permission can be re-asked once its copy is spent —
  another copy is another decision. A yes that still stands (a pending one-copy grant, or a session
  grant) is never asked about again at all: `again: true` on it is answered from the earlier
  decision and only logged in the window, because a second prompt could not change the answer
  without asking the human to re-decide what they decided. So a session permission ends when the
  session ends, never by re-asking. **Silence is not an answer.** A prompt that closes with no key
  changes nothing: whatever the human decided earlier keeps standing, exactly as sticky, and the window
  records an unanswered question rather than a decision — a human must not lose a "no" they gave just
  because nobody was at the window, and an agent must not be told "nothing is granted" about a question
  nobody saw. So the reader reports, for each ask, whether it prompted at all and whether a key came;
  the receipt says which of the three happened (asked and answered, asked and ignored, or answered from
  the earlier decision without interrupting anyone). When a re-ask DOES appear, it names the answer it
  replaces — a prompt identical to the first hides what the key does (found by hand-testing the gate).
  Why a *gate* on top of the logging: a copy destroys whatever the human already had on their clipboard,
  and INV-F means we can never put it back. The ask happens once per entry, at a moment the agent
  chooses, so it costs one interruption and never blocks a plan mid-flight — `vault_copy` itself
  never prompts and never waits. An entry the human has not been asked about cannot be copied, full
  stop. The human's answer is a **keystroke in that window**, and nothing else can give it: the
  prompt modes refuse a piped stdin, so no script, tool or test answers a copy permission on a
  human's behalf (the line-reading fallback for a redirected stdin is gone).
- **INV-H (new in 0.5.0, first in `v0.5.0-beta.6`)** Running a command with a vault value needs the human's permission **for
  that entry with that exact command, in that session** — `vault_pipe_allow(entryPath, command, args)`
  asks, `vault_pipe` only ever checks. The state machine is INV-G's (one entry, one keystroke, a
  refusal that sticks, a yes that is final for what it covers, in-memory only, dead with the window);
  what is narrower is the scope of the yes, because the exposure is different. A paste lands in a
  field a human is looking at; a command may send the value across a network, write it into a file,
  or hash it. So the prompt shows the whole command line before anyone agrees, `a` covers repeating
  *that* command (that is what a rotation repeats), and a different command — even one argument
  different — is a new question. The channel is standard input, never argv and never the environment:
  an argument is visible in the process list, in shell history, in crash dumps, and in any error that
  echoes the command line, while an environment block stays readable through `/proc/<pid>/environ` for
  the child's whole lifetime. stdin is written once, read once, and leaves no addressable copy behind.
  The child's output comes back masked (INV-E), and no shell is involved, so nothing the agent wrote
  can be re-read as a second command.

- **INV-I** Several agent sessions are several `keepassxc-mcp` server processes sharing one config dir and one
  staging database, and an operation that cannot be applied safely is **refused and said out loud**, never
  applied to a base nobody saw. Two mechanisms, one per kind of silent loss:
  - **Staging is claimed for the duration of one operation.** A `<staging-vault>.claim` file next to the staging
    database names the holder's pid and what it is running; taking it is an atomic move, releasing it is its
    owner's alone. A second session hears "staging is in use by session N — nothing was changed here, try again"
    instead of watching an entry vanish with a clean exit code from both writers. The lock would have to live in
    keepassxc-cli, and kdbx work is never bundled here, so the claim is taken *before* the work: after the fact
    there is nothing to detect.
  - **The JSON sidecars (`provenance.json`, `state.json`, the pending request) are written as an operation, not a
    document.** The change is applied to the bytes actually on disk, the file's content hash is the base, and if
    those bytes moved while the change was being composed, the change is re-applied to that newer base and tried
    again — and refused, and said, if it keeps colliding. The merge logic was already correct; the base was not,
    which is exactly why the loss was invisible.
  Claiming belongs to writes: no read (`vault_search`, `vault_get`, `vault_list_staged`, `vault_audit`,
  `status`) takes the claim or waits for one. A claim names a **process**, and a holder that has exited is
  replaced by the next caller — the same liveness question the reader's orphan guard asks (E1), deliberately not
  a timeout, because a clock cannot tell a crashed session from a thinking one. The claim file holds a pid, an
  operation name and an instant: never an entry value (INV-D's rule extended to a new file). The cost, chosen
  with its eyes open: a `promote` review holds staging from the moment a human presses Enter until that window
  ends, so an agent staging during someone's review is asked to wait — and `status` names who holds it, so the
  reason is never a mystery.

- **INV-J (new in 0.5.0)** An ask says **why the agent is asking**. `vault_copy_allow` and `vault_pipe_allow`
  require `purpose`: one line (max 200 characters, no control characters) stating what the task is and which
  program actually receives the value; `vault_copy` and `vault_pipe` accept an optional restatement for the
  record. The window prints it **attributed** — `agent says :`, never merged into the window's own wording,
  because it is a claim by the agent and not a fact this program checked — above the entry or command line
  being approved, and logs it with the copy or the run. Why this is a rule and not a nicety: an entry path
  answers *"which password?"* and a command line answers *"what will run?"*, and neither answers *"what is
  this for, and which program reads the value?"* — for `ssh host "bash x.sh"`, that last question cannot be
  answered from the arguments at all, and the human is the one deciding.
  What it does **not** do is change a permission: the decision stays that entry, that exact command, that
  session (INV-G/INV-H). `purpose` is never part of a permission key, so re-wording it mints no new ask and
  re-opens no standing yes; what a standing answer's re-check shows instead is the **drift** — the window's
  line names the reason it states now, because a human who was deliberately not interrupted cannot otherwise
  see that the thing they agreed to is being used for something else. The text is redacted before display or
  logging, like anything else that reaches a terminal from a process holding the vault password (a model
  repeats what a human typed at it, including that password), and is folded to one line and cut with the cut
  shown, because the window's record is one event per line. It is never written to a permission file, and its
  only homes are that request's file while it is queued and that window's log.

- **INV-K** Nothing is outside this program except a **process boundary**, and the code's visibility follows
  that line rather than leading it. The boundary has three surfaces: the **argv verbs** (`mcp`, `reader`,
  `reader-window`, `promote`, `promote-window`, `stage`, `generate`, `audit`, `status`, `console-probe`,
  `version`, `help`), the **MCP tools** — what `tools/list` answers: that set is pinned by set equality in
  `McpSecretToolsTests.ToolList_IncludesNewFlowTools`, and a tool belongs in it only if a flow in this document
  justifies it — and the **keys a human types at a window**. A type that is not on one of those three
  is an implementation detail and is `internal`; a public type that is not on them is a hole in this
  invariant, not a style preference. Note what the boundary is *not*: the reader's queue and sidecar files do
  cross a process boundary, but both sides of them are this same binary, so the wire types are implementation
  detail too — a window is reached with a tool call, not with a wire type.
  Testing is the same rule applied by the other direction: behaviour is asserted **only** through those three
  surfaces — a real `keepassxc-cli`, real child processes, real stdio JSON-RPC, real keystrokes through a
  pseudo-terminal. No mocks, no unit tests of internal methods, and **`InternalsVisibleTo` is forbidden**: if a
  test cannot reach an assertion through a boundary, that assertion is not something this program promises, and
  the test is what changes. What this costs, accepted with its eyes open: the test project keeps its own small
  `keepassxc-cli` invoker and reads those files as JSON itself, so renaming a wire field fails a test at runtime
  instead of failing the build, and a test that checks a limit checks the number a human sees, not a code
  constant. What it buys: the public surface of this assembly *is* the documented API, so "what can an agent do
  here?" has exactly one answer — the tool list — and that same pin is the guard which keeps a tool class from
  being made `internal` by an analyzer that cannot see the contract.

## A. Flows INTO the vault

- **F1 Generate new secret** — `vault_generate(label, profile)`. Value produced by
  `keepassxc-cli generate` (or `diceware`), stored straight into staging, strength
  checkable with `analyze`/`estimate`. Returns the label, the entry's UUID and the
  provenance tag - never the value, never its length or a hash of it.
  Model never sees the value. Provenance: `generated`. ✅ preferred birth path.
- **F2 Capture service-generated secret** — a service (GitHub, Stripe…) mints a key shown
  once. In priority order:
  1. **Piped ingest (best):** `keepassxc-mcp stage --label X` in a shell pipeline (the
     value is read from stdin, exactly one line). Value flows service → child stdout →
     CLI stdin → staging; the model sees only the exit code. Provenance: `piped`.
  2. **File ingest:** the value already exists as a one-line file on disk (a generated
     WireGuard key, a service credential file): `vault_stage_value(label, valueFile)` or
     `keepassxc-mcp stage --label X --file <path>`. The SERVER reads the file (one
     trailing newline stripped; multi-line content is an error, never a silently
     truncated first line); the value never enters any conversation. Provenance:
     `imported-from-file`. The file itself is left untouched.
  3. **Direct ingest:** `vault_stage_value(label, value)` when the value is already in
     the agent's context. Provenance: `seen-by-model`.
- **F3 Store existing secret** — same as F2.3 for anything the agent already holds.
  Provenance: `seen-by-model`.

## B. Flows OUT of the vault

- **F4 Look up / describe (default)** — `vault_search(term)`, `vault_get(path)` return
  paths, titles, usernames, URLs, groups, the provenance tag - **never** the
  password/OTP fields, and nothing derived from them (no length, no hash).
  What a read session looked **at** is part of its record: the reader's close summary lists each
  search term and each entry path it was asked for, how often, and which of those answers came
  back an error. A count on its own ("reads served: 4") is not something a human can check after
  the fact. Terms and paths are metadata the agent already has; a value never enters this window,
  so the list cannot carry one (INV-A/INV-F). Repeats merge into one counted line and the list is
  bounded — the protocol files remain the complete record.
- **F6 Copy to clipboard** ✅ *(implemented in 0.5.0)* — `vault_copy_allow(entryPath)` then
  `vault_copy(entryPath)`: the reader
  process runs `keepassxc-cli clip`, which puts the entry's **password** on the desktop clipboard
  inside its own process and clears it after the TTL. The value never enters this program's
  channels: not the reader's file protocol, not the tool receipt, not the window log.
  For GUI/browser logins, desktop dialogs and human handoff — any task where a value has to be
  *typed by a paste* rather than read. The agent's part is the keystroke, never the read:
  **paste-only channel, INV-F**, and the entry must be one the human allowed: **INV-G** (the old
  "the agent can always read the clipboard" is withdrawn, and so is "the session authorises every
  copy" — see the last bullet below).
  Design facts established against the real CLI (see "Verified CLI capabilities" below), and
  encoded in `KeePassXCCli.StartClipboardCopy` / `ReaderRunner`:
  - `clip <db> <entry> <ttl>` **blocks for the whole TTL** and has already cleared the clipboard
    when it exits — so the reader starts it detached. Confirmation is by liveness: the CLI fails
    within ~100 ms when the path is missing or no clipboard provider exists; being alive past the
    confirm window means the value is written.
  - The newest copy owns the clear-timer: a new copy stops the previous child, otherwise an older
    timer would wipe the newer value early.
  - **A copy never outlives its session.** Closing the session (close request, idle timeout, orphan
    guard, Ctrl+C) stops the timer child and then clears the value with one *awaited* 1 s `clip`,
    and only then exits. Killing the child alone would leave the value standing on the desktop on
    Windows with nothing left to clear it; waiting out the deadline would hold the vault password in
    memory for it; leaving it running would let an unowned process change the desktop after the
    window that logged the copy had closed. The clear stays keepassxc-cli's — this program holds no
    clipboard code of its own, and INV-F means it cannot check what the desktop holds, so it clears
    as the timer would have. The answer to `vault_reader_close` is written first, so the agent is not
    kept waiting; the cost is about a second of exit time.
  - The TTL is a product constant (`ReaderProtocol.DefaultClipboardTtlSeconds` = 10 s, passed
    explicitly so a KeePassXC upgrade cannot change our contract), not a tool parameter — the
    agent does not get to choose how long its own secret stays on the desktop.
  - Every ask, every grant, every copy and every timer expiry is **logged in the reader window**,
    with timestamps, and the close summary counts copies per entry: the human can see whether a
    paste landed in time.
  - **Permission is per entry, not per session (INV-G).** `beta.1` of 0.5.0 let the session
    authorise every copy and relied on the log alone; the first human drill showed what that
    misses — a copy *destroys the clipboard the human was using*, and INV-F forbids restoring it.
    So the session is only what makes a copy possible at all; the per-entry grant is what makes it
    allowed. The prompt takes one key — `y` (this entry, once) / `a` (this entry, for the session) /
    `n` (no) — and **no other key answers anything**: a stray Enter or Esc is named as not-an-answer
    and the question stays open, because a refusal is sticky and must never be typed by accident. It
    validates the path first so no human is asked to approve a typo, and times out honestly. A prompt
    is never repeated for an entry whose yes still stands — `again: true` only re-opens a no, or a
    one-time permission whose copy has been spent (INV-G above).
  - **The ask carries the agent's stated reason (INV-J).** `vault_copy_allow` requires `purpose`: one line
    saying what the copy is for and where the value is going — which login box, form or machine. The window
    shows it above the copy question as `agent says :` (attributed: it is the agent's claim) and puts the
    reason on record next to the copy in its log. A path like `Network/router-admin` names the entry, not what
    is about to happen to its password on the human's desktop, and the human decides with both. Rewording it
    changes nothing about the permission; a standing grant's re-check prints the new reason in parentheses so
    the drift is still visible to the person who was not interrupted.
  - **One reader session per config.** Two live windows would share one request queue while each
    held its own permissions — an entry allowed in one reads as "no permission" from the other
    (seen in the 0.5.0-beta.1 drill). `reader` mode now refuses to open while a live session
    exists.
- **F13 Pipe to a command (stdin injection)** ✅ *(implemented on the 0.5.0 line, first in
  `v0.5.0-beta.6`)* —
  `vault_pipe_allow(entryPath, command, args, purpose)` then `vault_pipe(entryPath, command, args)`: the reader
  process reads the entry's password (`keepassxc-cli show -q -s -a Password`), starts that command from
  an argument list (never a shell), writes the password to its **standard input**, closes the pipe, and
  answers with the exit code plus stdout and stderr **masked against the value** (E2). This is for the
  tasks F6 cannot serve, where there is no field to paste into: hashing a password into a service's
  secrets file, feeding a CLI that reads its secret from stdin (`docker run -i <image> --hash-password`
  over ssh), handing a token to a tool that posts it somewhere. **The channel is stdin, never argv,
  never the environment (INV-H)** — see that invariant for why. Permission is per entry AND per exact
  command (INV-H): the human reads the whole command line in the reader window and answers with the
  same `y`/`a`/`n` contract as a copy. **The ask also carries the agent's stated reason (INV-J)**, because the
  command line is not the question: `ssh host "bash /tmp/x.sh"` says which program starts, not which program
  reads the standard input or what it does with a password, and `purpose` is where the agent says that. The
  window shows it above the command line as `agent says :`, and every run line in its log names the reason
  that was on record. The permission is still entry + exact command: a re-worded reason never reopens the
  question, and what a standing answer's re-check shows is the drift. Design facts established against the real thing:
  - `show -s -a Password` is the only way to get a password out of keepassxc-cli at all (plain `show`
    and `--all` print `Password: PROTECTED`; `-a Password` without `-s` prints an empty value). So the
    value exists in one process's memory for the length of one call — it is not written to a file, not
    put on the clipboard, and not held after the run.
  - **Masking happens in the reader**, because only the process that injected the value can mask for it
    (INV-E). The server never sees the value, so it could not do this on the way past.
  - **The stdin contract is bytes: the value, one line feed, then the pipe closes.** Not `WriteLine` —
    `Environment.NewLine` is CRLF on Windows, and a consumer that reads a line keeps the carriage
    return. The first real use caught it: the value was piped over ssh into a command that built a JSON
    body from what it read, and the endpoint answered **400**, because a raw CR is not legal inside a
    JSON string. The one consumer that had worked did so by accident (`--hash-password` trims trailing
    newlines itself). A byte-exact test holds the contract; it needs a raw byte echo (`cat`), so the
    Linux leg is the one that can run it — a line reader like `findstr` writes its own terminator and
    cannot tell LF from CRLF, which is the whole difference.
  - Both output pipes are drained from the start — a child that writes more than the OS pipe buffer
    would otherwise sit blocked in a write and look exactly like a timeout — and the output is capped
    (`ValuePipe.MaxOutputChars`), because a long output is where an unmasked value would hide.
  - The run is bounded by a product constant (30 s default, 300 s ceiling: `ReaderProtocol.PipeTimeoutSeconds`) —
    the reader services one request at a time, so an unbounded child is a reader that stopped answering.
    On timeout the whole process tree is stopped, so nothing the command started can outlive the run
    holding a copy of the value.
  - **A run spends its permission when the command actually took the value**, whether that command then
    succeeded or not: the exposure is the handover, not the exit code. A child that closed stdin before
    reading it was given nothing, so its permission stands and the answer says so.
  - Every ask, grant and run is logged in the reader window with the exact command line, and the close
    summary counts pipe asks and commands run separately from clipboard copies — handing a password to a
    program is a different event from pasting one, and the human's record has to tell them apart.
  - Why a cut flow came back: F7 and F8 were closed with the reason "no task that actually happened
    needed them, because the clipboard covered every case where a password had to reach an app". A real
    task falsified that — writing an Argon2 verifier into a service's secrets file, where nothing can be
    pasted and the value has to become the stdin of a command on another machine. What was built is
    narrower than F7 was (one command, stdin only, permission per command), and F8 stays cut: writing
    real values into a config file is still a channel nobody reviews afterwards.

## C. Cut — considered, and not built

Not a roadmap: these are closed. Their old numbers (F5, F7, F8, F9, F11) are **not reused**, so
older commits, release notes and wiki pages that cite them still resolve here. The reason is one
sentence: every one of them would need this program to *hold* a vault value first, and that is
exactly the property F6 and INV-A keep — and no task that actually happened needed them, because
the clipboard covered every case where a password had to reach an app. One of those cases turned out
to be real (F13, first in `v0.5.0-beta.6`): it was built as a new, narrower flow rather than by resurrecting F7's number,
and the "hold a value" property it needs is now bounded and named (see the F13 facts above and INV-H),
not assumed away.

- **Reveal a vault value into model context** (was F5, `vault_get(path, reveal:)`) — cut. With
  F6 there is no task that needs a password *read*; "I need the value itself" means either
  "paste it" or "ask the human". It also contradicted the published scope, which already lists
  reading main-vault secrets from the agent as out of scope (wiki: Out of scope).
- **Inject-exec** (was F7, the `op run` analog: spawn a child with vault values in its env) —
  cut. The CLI cases it was meant for are served from the other side — `keepassxc-mcp stage`
  with stdin or `--file`, plus the agent's own shell — and a login that hashes the password
  (a router's `md5(pass + ":" + sid)`) is answered with a paste or by asking the human, not
  with a tool that holds the value.
  *Superseded in part by F13 (0.5.0 line, first in `v0.5.0-beta.6`), and still cut as designed:* the task that finally needed an
  executing flow got a **narrower one** — value on stdin, not in the environment, one command at a
  time, permission per exact command. Env injection specifically remains out: a value in an
  environment block is readable for the child's whole lifetime by anything that can read its
  `/proc/<pid>/environ`, and the agent did not need that reach.
- **File substitution** (was F8, the `.env`/Environments analog) — cut: writing real values
  into a config file is a channel nobody reviews afterwards, and nothing here needed it. F13 does not
  change that: it runs a command the human read before it ran, which is the opposite of silently
  materialising secrets into a file nobody reads.
- **Verify / fingerprint comparison** (was F9, `vault_check_file`, `vault_fingerprint`) - cut:
  a file-vs-vault check had no use case to justify it. The value comparisons it would have
  shared with `SecretOps`/`vault_get` are gone as well - nothing stores a hash of a value any
  more (INV-D), so no flow of this program compares values at all.
- **Delete / revoke in the main vault** (was F11, a tombstone staged for the promote diff) —
  cut: deleting an entry stays a human action in the KeePassXC GUI. F12a already covers the
  case that actually came up (discarding a staged entry before promote), and `rm` + merge's
  recycle-bin behaviour is the one write path this repo cannot verify end-to-end.

## D. Lifecycle flows

- **F10 Rotate** — `vault_rotate(path)`: in-place regeneration of the **staged** entry via
  `keepassxc-cli edit -g …` (staging's key is config-derived, so no main-vault password is
  involved; the rotated copy goes through the human promote). Provenance updated: the origin
  flips to `generated` and `LastChangedUtc` moves - that pair is the whole rotation record.
  Drives the E3 audit list to zero.
- **F12 Promote** — existing staging → main gate. One thing about its shape is fixed here rather than
  inherited (#67): the confirmation stands **after** the live diff, as the paragraph below now says —
  the card that records it is #67, and `MANUAL_TEST.md` Part A had always narrated that order.
  Three names drive this gate, and INV-K
  says this document has to carry them ("a tool belongs in it only if a flow in this document justifies
  it"): **`vault_promote`** records the promotion *request* — it snapshots staging's
  entries and attachment hashes into the pending-request file and performs **no merge**, because this
  server neither has nor can obtain the main vault password (INV-B); **`vault_open_approver`** launches
  this same executable in promote mode as an independent window on the user's machine, belongs to that
  flow only after staging is complete, a request is recorded and the human has agreed in chat, and
  refuses — launching nothing — when no pending request exists or when `"allowAgentApproverWindow": false`
  in config, the setting that keeps the window human-launched only;
  **`keepassxc-mcp promote`** is the verb that asks the human for the master password, shows the live
  `merge --dry-run` of exactly this merge, and takes **ONE** confirmation below that diff before it merges:
  `y` merges; `n` (or Enter, Esc, any other key) keeps staging, the vault and the request exactly as they
  were and exits 2; Ctrl+C aborts with the same nothing-changed result and exits 130. Nothing is asked
  before the password prompt, and there is no second prompt (#67, decided 2026-12-25): the password prompt
  already doubles as the read-only credential probe — every attempt there is a `merge --dry-run` — so a
  confirmation standing above it asked the human to commit to a merge before anything that describes it was
  on the screen. The prompt order is therefore: identity banner, manifest, master password (re-asked after
  a wrong answer, never counted), live diff, the one confirmation, merge, verification, staging flush.
  Typed by the human at their own terminal, or run inside the window
  `vault_open_approver` opened (that tool starts a process running this same verb from scratch and hands
  it nothing). Either way the merge happens in that process, never in this server: what crosses from here
  to that window is only the request file, and the window is an independent process — it keeps running,
  and a human can still finish the review in it, whether or not this server is still alive.
  One hardening added in 0.4.0 (field anomaly: merge had carried the staging Recycle Bin — group +
  its removed copies — into the main vault): promote copies the staging file to a throwaway
  `staging.kdbx.merge-source` and sanitizes it in **two steps, in this order**: every group with
  no entry anywhere under it is pruned (`rmdir`, topmost group of each chain only, since `rmdir`
  is recursive — the 0.5.0-beta.7 field anomaly: promoting one entry also created
  `/Passwords/Services` and `/Passwords/Services/infra`, each shown in the dry-run as
  `(Number of entries in group: 0)`, because staging `mkdir`s the whole group chain and a
  discarded entry leaves that skeleton standing), then the Recycle Bin group is cleared (`rmdir`
  removes a group WITH its entries — verified; an absent bin is a no-op). Both steps call
  `rmdir`, and `rmdir` parks what it removes in *that database's own* bin, so the order is part
  of the contract: with a pruned group still alive in the copy's bin and the same group UUID
  already in main, merge moves **main's** group into main's bin
  (`Moved: '/Passwords/Recycle Bin/Services'` — measured). The invariant this installs:
  **promote creates a folder in the main vault only when a promoted entry lands in it** — a group
  that holds a promoted entry is never entry-less, so the prune cannot remove structure the
  promotion needs and `group` stays the placement channel for the staging tools. Both the dry-run
  and the real merge then run from that copy. The human's diff therefore equals exactly
  what merges; real staging is untouched on every failure path (the 0.3.0
  verification-failure contract: request + parked copies all kept) and is flushed only
  on success. A post-merge delta check (fail on any NEW main-vault path under a
  `Recycle Bin` segment) was removed: it could only report damage after the merge had
  already written the vault, and the clean merge source above is the protection — its
  outcome is asserted end-to-end by `RecycledStagedEntries_AreNeitherListedNorPromoted`;
   the prune by `DiscardedStagedEntry_LeavesNoEmptyFolderInTheMainVault` (the field shape,
   including the window's own "Excluded N folder(s)" line), the "groups stay a feature" half by
   `PromotedEntryInANewGroup_TakesThatGroupIntoTheMainVault`, and the step order by
   `PruningAnEmptyGroup_AboveAGroupMainAlreadyHas_IsANoOp_AndNeverParksItInTheBin`.
  Both matched the bin by its literal name, so a renamed or localized bin escaped either:
  kdbx identifies the bin by group UUID while keepassxc-cli exposes only the name — the
  same limit `StagingMaintenance.IsRecycled` shares.
- **F12a Staging delete** — `vault_staged_remove(entryPath, confirm)` discards a STAGED
  entry before promote. Pure label operation (no secret value in the flow):
  `keepassxc-cli rm -q` on the staging DB (password via stdin) parks it in the staging
  database's Recycle Bin — CLI 2.8 has no purge *flag*, so the discard itself is
  recycle-only and GUI recovery is safe by design (staging is not a confidentiality
  boundary); `rm` on a bin path, however, deletes for good (verified) — the write
  paths use that as the recovery primitive. `confirm` must equal `entryPath` exactly.
  Post-removal verification: rm exit 0 AND gone from the active listing. Sidecars on
  success: the promotion-manifest record is dropped and the provenance record removed.
  Never touches the main vault: this program never deletes from the main vault — a main-vault
  delete is a human action in the KeePassXC GUI (see Cut).
- **F12b Write-after-remove (verify-live)** — every staging write (`vault_stage_entry`,
  `vault_stage_value` / `stage --file`, `vault_generate`, `vault_rotate`) ends by
  verifying the entry appears in the LIVE listing — the same oracle F12a uses — and
  supersedes any same-title copy parked in the Recycle Bin (bin paths hold titles only;
  the group path is lost — verified). A write the listing cannot see is an error, never
  a success receipt. Field anomaly this fixes: stage → remove → re-stage reported two
  successes but the entry stayed parked, because every check used `show`, which resolved
  the invisible copy. Re-staging a removed path now recreates it live and the receipt
  says so (`ReplacedRecycledCopy: true`) — on every write listed above, the value flows
  included, and the human-facing line says it in words too, not only as the JSON flag: the flag
  alone left a caller unable to tell a re-created entry from an updated one. *(Added in 0.4.0; the
  value-ingest receipts and that wording closed in 0.5.0, found in this release's beta drill.)*

## E. Enablers (mechanisms, not flows)

- **E1 Reader session** — `vault_reader_open` pops a terminal window (same identity-banner
  pattern as the approver): the human presses Enter, verifies the binary, and types the master
  password (masked; the window asks again after every answer that does not unlock it — there is
  no attempt cap, and Ctrl+C in that window is the only give-up, #66). A separate **reader
  process** holds it in memory and services main-vault reads (F4 only) over a file protocol — never a
  pipe this server owns, so the password has no channel to travel on. That protocol is **one file per
  request, both sides named by the request's id**: several agent servers share one reader window (one
  reader per config), and a shared request/result slot loses a request to the last writer and lets one
  server read away another's answer (#87). Agent-openable
  unconditionally: no config gate (there are no existing users to protect from the new
  capability). The session ends on `vault_reader_close`, after its idle timeout — the user's
  `readerIdleMinutes` setting, default 10 min, refused outside 1–240 rather than clamped, because the
  banner and `status` advertise exactly that number — or when the last agent session that was talking to it exits (orphan
  guard). That guard follows the sessions which use the window, not the one that opened it (#88): every request
  names its sender's pid, the window stays alive while any of them is alive, and the pid in the session record
  moves to the newest live one - one reader per config is the rule, so a window must not die because whichever
  session happened to open it closed. The property being protected is unchanged: no process holds the master
  password with nobody able to ask it anything. A window a human opened (`--server 0`) is never put under that
  watch by an agent's requests. The human can always run `keepassxc-mcp reader` themselves instead.
  That window has one way to answer: keystrokes. `reader` and `promote` refuse a piped
  stdin (usage error, exit 2) instead of falling back to a line reader — the Enter gate, the
  master password, the merge confirmation and a copy permission belong to the human at that
  keyboard, and a script must not be able to supply them.
- **E2 Masking pipeline** — INV-E machinery: the reader/exec hosts remember injected values
  and rewrite them in captured output as `<secret redacted>`.
- **E3 Provenance sidecar** - `provenance.json` beside `state.json`:
  `{path, uuid, origin: generated|piped|imported-from-file|seen-by-model, created, changed}`.
  Nothing value-derived is in it (INV-D): a rotation is the origin flip plus a new `changed`.
  `vault_audit` answers: *which of my vault secrets have ever been visible to a model?* The other half of
  the flow is a write: `vault_audit_dismiss(entryPath?)` drops one record, or with no path the whole
  tracking file — the verb for the choices E3's lifecycle lists below ("dismiss specific entries, or
  discard the whole file"), and the only one justified for a *dismissal*, because a dismissal decides
  nothing about the value: rotating is `vault_rotate`, and deleting an entry stays a GUI action.
  The `keepassxc-mcp audit` verb reads the same ledger and never writes it — the dismiss half has no
  argv surface, so an agent that was told to dismiss acts through the tool, never through a window.

  Several agent sessions write this one file, so a write is an **operation applied to the bytes that are
  actually on disk** — upsert this path, drop that one — and never a document composed in memory and saved
  over somebody else's (INV-I, #89). That is not a robustness detail: an upsert-by-path applied to a stale
  base is a correct merge with the wrong input, so the lost record carried no error, and what it costs is the
  rotation prompt below — a value a model has seen only comes back into this conversation because a row here
  says it did.

  **Task-bound lifecycle (P1 in practice):** exposure tracking is scoped to one agent
  task. The tool descriptions make the end-of-task duty part of the contract — an agent
  that used vault tools finishes by calling `vault_audit` and, if the list is non-empty,
  warning the user which entries to rotate. The user then chooses: rotate (F10), dismiss
  specific entries, or discard the whole file. Discarding is a first-class, always-valid
  option: the sidecar is best-effort leak tracking, and its worst case is an empty
  audit list — the user is asked to rotate manually, which is strictly safer than no
  tracking at all. We automate what we can; the human keeps the last word.

## Tool contract (0.3.0 additions)

| Flow | MCP tool | CLI verb |
|---|---|---|
| F1 | `vault_generate` | `keepassxc-mcp generate` |
| F2/F3 | `vault_stage_value` | `keepassxc-mcp stage --label …` (value on stdin, or `--file <path>`) |
| F12a | `vault_staged_remove` | — (discard a staged entry before promote) |
| F4 | `vault_search`, `vault_get` | — (needs a reader session: `keepassxc-mcp reader`) |
| F6 | `vault_copy_allow(entryPath, purpose)`, `vault_copy(entryPath)` | — (needs the same reader session; `keepassxc-cli clip` does the work; per-entry permission required, INV-G; the ask states the agent's reason, INV-J) |
| F13 | `vault_pipe_allow(entryPath, command, purpose, args)`, `vault_pipe(entryPath, command, args)` | — (needs the same reader session; the value goes on the command's stdin; permission required per entry AND per exact command, INV-H; the ask states the agent's reason, INV-J) |
| F10 | `vault_rotate` | — (staged change → promote) |
| F12 (0.2.0) | `vault_promote`, `vault_open_approver` | `keepassxc-mcp promote` — the only one of the three that merges |
| E3 | `vault_audit`, `vault_audit_dismiss(entryPath?)` | `keepassxc-mcp audit` (reads the ledger; dismissing is the tool's) |
| E1 | `vault_reader_open` / `vault_reader_close` | `keepassxc-mcp reader` |

Config changes in 0.3.0: **none.** No new keys, no compat flags — there are no existing
users to protect, so config stays minimal. The reader window is agent-openable
unconditionally, the idle timeout is fixed (10 min); no config key is added for a flow that
does not exist.

Config changes in 0.5.0: **one** — `readerIdleMinutes` (see the paragraph below). Nothing else:
`vault_copy` has no parameters beyond the entry
path, and `vault_copy_allow` only the path plus `again` (re-ask on purpose); the clipboard TTL is
a code constant, and there is no option that turns the write-only-clipboard rule off (INV-F is not
configurable, by design). Neither is the permission gate: **INV-G is not a setting**, because a
switch an agent could reach for would be a switch an agent could get. It is per-session state in
the reader process, not config — no key, no file, nothing that outlives the window.

The one exception, `readerIdleMinutes` (default 10, allowed 1–240): how long a reader **window** waits
for the next read before it closes itself and lets the main-vault password go. It is a setting for one
reason and not a taste: it is the lifetime of a process holding the main vault unlocked, which is the
number the security model already points at ("the session ends on its idle timeout", SECURITY.md), and
the window's banner and `status` already print it. A number that is shown to a human and never
changeable is a number that human never agreed to. **What is advertised is what runs.** Out of range the
config is **refused, not clamped** — a corrected value would put a number on the banner that the user
never wrote, the same disagreement the setting exists to remove. This does not make INV-G configurable:
the permission gate stays per-session state with no key. It does not touch the clipboard TTL, which
stays a code constant: that one is about how long a *value* sits on a clipboard, and it is asserted as
one value across every receipt (F6).

Config changes for F13: **none** — same rule. `vault_pipe` takes the entry path, the command and its
arguments, plus one tunable: how long the command may run (`timeoutSeconds`, defaulting to a code
constant with a ceiling). There is deliberately **no allow-list of commands** in config: the gate is a
human reading the exact command line in the reader window, and a list an agent could widen from its
side would be a weaker version of the thing the gate is for.

Config changes for INV-I: **none**, and one tempting key deliberately not added — a lease length for the
staging claim. A lease would answer "is this session still working?" with a clock, and the question has a
better answer already available in this program: the holder's process either exists or it does not
(the same question the reader's orphan guard asks, E1). A timeout would also be a number a human is
expected to size — how long should a promotion review be allowed to take? — where the truthful answer is
"as long as the person at the window needs". So the claim has no TTL, nothing to tune, and no failure mode
where a slow human is timed out mid-review. `SidecarFiles.MergeAttempts` (3) stays a code constant for the
same reason as the clipboard TTL: it is not a preference, it is the point where retrying stops being honest.

Config changes for INV-J: **none**, and the 200-character ceiling on a stated reason is a code constant
(`ReaderProtocol.PurposeLimit`) for the same reason as that merge-attempt count: it is not a preference. It is
the length of a sentence a person is expected to *read* before deciding, so a setting that let it grow would be
a setting for skimming. There is also deliberately no "show the reason only in the log" option: a reason that
is not in front of the human at the moment of the ask is not part of what they decided with.

## Verified CLI capabilities (2026-12-14, real keepassxc-cli; earlier: 2026-11-22)

- Present and used by this spec: `generate`, `diceware`, `analyze`, `estimate`,
  `edit -g` (in-place regeneration), `clip`, `search`, `show`, `ls`, `rm`, `merge`.
- `clip` — verified on **2.8.0 (Windows)** and **2.7.6 (Ubuntu 24.04)**, the version CI installs:
  - `clip -q <db> <entry> <ttl>` writes the entry's password to the OS clipboard and clears it
    when the TTL expires; the process **blocks for the whole TTL** and the clipboard is already
    empty when it exits (measured 5.2 s for a 5 s TTL). `ttl 0` returns immediately (~55 ms) and
    leaves the value.
  - A **display is not required — a clipboard provider is.** Headless Linux with no provider
    exits 1 at once: `All clipping programs failed`. Under `xvfb-run` with `xclip` present it
    works and the value is readable with `xclip -selection clipboard -o`. So the test capability
    is probed at runtime (never branched on OS), and CI's Linux job runs the suite under
    `xvfb-run -a` with `xclip` + `xvfb` installed.
  - `-a <attribute>` exists (defaults to `password`) and `-t` copies the TOTP; F6 deliberately
    exposes neither yet — one job per tool, until a second one is actually needed.
  - `show -q -s -a Password` prints the entry password in **clear text** (`-s` / `--show-protected`;
    verified 2.8.0 Windows 2026-12-16 - plain `show` and `--all` print `Password: PROTECTED`,
    `-a Password` without `-s` prints an empty value. On the 2.7.6 CI image it is exercised by the
    F13 pipe flow and by the suite's own value witness). F13 depends on this being the only such
    channel in the product, and `KeePassXCCli.ReadPasswordForPipeAsync` is the only place that asks
    for it - the second clear-text read that used to exist fingerprinted a value for the sidecar and
    is gone (INV-D). The test suite reads values with its own CLI child (`VaultValueReader`), so a
    product change cannot be measured with the instrument it is about.
- `edit` supports only title/username/url/notes/password — **no kdbx custom attributes**,
  hence provenance lives in the sidecar (INV-D).
- `rm` = recycle-bin move, and merge propagates recycle moves dependably enough to never
  rely on it (duplicate Recycle Bin groups observed) → the main-vault delete stays a human
  action in the GUI, which is why that flow was cut rather than built on this behaviour.
- Random generation stays in the official binary — this repo still holds no crypto or
  password-generation code of its own.

## 1Password → this spec

| 1Password | here |
|---|---|
| `op://vault/item/field` references | entry paths as labels |
| MCP never returns secret values | F4 default; the only outputs are a paste target (F6) and one approved command's stdin (F13), and neither returns a value |
| Environments / mounted `.env` | not copied (see Cut) |
| `op run` injection | copied as F13, **with the value on stdin instead of in the environment** — and per-command permission (INV-H), which `op run` has no equivalent of |
| desktop-app auth prompt instead of password-in-protocol | E1 reader window |
| output masking (`<concealed …>`) | E2 / `Redact` extension |
| agent can add secrets | F1/F2/F3 → staging |

Not copied: 1Password has no pre-write review gate. The staging → promote human gate
stays and is this project's core. Its `.env` substitution is not copied either — writing
real values into files nobody reviews afterwards was not needed here and is still cut (see
section C). Its `op run` is copied in a deliberately narrower form (F13): `op run` puts
secrets in the environment of a command the caller names; here the value goes on stdin, the
human reads the command first, and the permission is for that command.

## Release plan

- **0.3.0** — implemented: E1 reader session; F4 lookups (label-only); F1 generate;
  F2/F3 ingest (piped stdin + `vault_stage_value`); E3 provenance + `vault_audit` + the
  end-of-task duty; F10 rotate; no new config keys. Docs: SECURITY.md invariants amended,
  reader/audit drills added to MANUAL_TEST.md (wiki update published separately).
- **0.4.x** — implemented: F12a staging delete (discard a staged entry before promote);
  F12b verify-live writes (the field anomaly: a write the live listing cannot see is an error).
  The flows this line used to promise as plans (exec, file substitution, verify, reveal,
  main-vault delete) were never built and are now listed under Cut.
- **0.5.0** *(prereleases only so far: `v0.5.0-beta.1` … `v0.5.0-beta.6`; no stable 0.5.0 published)*
  — ✅ F6 clipboard copy: `vault_copy_allow` + `vault_copy` (reader-side
  `keepassxc-cli clip`, detached timer, newest-copy-wins), INV-F (the clipboard is write-only — no
  read verb exists in this server, and the tool says so) and INV-G (no copy without the human's
  permission for that exact entry, in that session), reader-window logging of every ask, grant,
  copy and expiry, one reader session per config, e2e tests gated by a runtime clipboard probe, CI
  Linux runs under `xvfb-run`. No config keys, no new CLI verb (a human types `keepassxc-cli clip`
  themselves if they want it without the agent).
  — ✅ F13 pipe to a command (first in `v0.5.0-beta.6`): `vault_pipe_allow` + `vault_pipe` (the reader reads the entry
  password with `show -s -a Password`, runs the approved command with it on **stdin**, and answers with
  the exit code and that command's output masked), INV-H (permission for that entry with that exact
  command, in that session — the INV-G state machine, a narrower scope), reader-window logging of every
  ask/grant/run plus a close summary that counts them apart from copies, output masking as a live
  requirement rather than an aspiration (INV-E), a bounded run with the process tree stopped on timeout,
  and `Redact.Marker` shared with the tests. Again no config keys and no new CLI verb.
  The `<Version>` in the csproj still says 0.5.0: both flows ship on that one line, and only a real
  release bumps it (AGENTS.md).

## Open questions

1. ~~UUID stability across staging→promote merge~~ **Resolved:** merge preserves entry
   UUIDs (verified by hand, by the `MergeUuidStabilityTests` e2e test, and by
   `ProvenanceRecordUuidMatchesMainVaultEntry`, which asserts the ledger record itself still
   names the merged main-vault entry) — the sidecar's UUID corroboration is sound.
2. Reader vs. Promoter process sharing one password window vs. two prompts when both are
   pending in one session (prefer one shared reader the Promoter also uses? tests the
   "who types" invariant — decide at design review).
3. Version/release mechanics: 0.3.0 is a feature minor; keep one PR per flow-group to
   keep the `## Changes` release notes legible.
