# Agent notes

Read before making changes in this repo.

Read `specs/` before changing anything — the base rules this project adopted (#94), copied
verbatim. core.md §2: apply a rule only where it fits, and where this repo skips or narrows
one, say why where the next reader will hit it — the list of those places is `## Spec exceptions`.

## Spec exceptions

What core.md §2 asks for: the rules in `specs/` this repo answers differently, and where each reason lives.
Anything not listed here the repo follows as written, and the `Verify` block inside the rule is the check.

- **`.editorconfig` has `end_of_line = lf`, which git.md §1 says changes nothing about git.** It is right, and
  the line is here anyway, for the compiler: `.gitattributes` decides what a clone contains, and only
  `end_of_line` tells Roslyn what the formatter should expect from it. With the attribute and without the
  `.editorconfig` line, a fresh clone on Windows reported 20 `IDE0055` findings in a cold release build (the
  ten sites #61 measured on the other half of the same mismatch); with both, the same build reports 0. Reason
  and both measurements: the note above the `IDE0055` block in `.editorconfig`, and the trap paragraph under
  `## Flow`. Do not delete either half and do not exempt the sites. The general case is pushed back upstream as
  [michaeltg17/specs#3](https://github.com/michaeltg17/specs/issues/3), where the same mismatch is reproduced in
  ten lines of C#.
- **git.md's `*.sh text eol=lf` line is not in this repo's `.gitattributes`.** Under `* text=auto eol=lf` it is
  one of the per-extension repeats the same section calls noise; the hazard it was there for (a CRLF shebang
  inside a Linux container) is stated above the default instead, where a reader still meets it. That file says
  so, because a reader who does not know why a line was deleted puts it back.
- **git.md §1 calls the built-in userdiff drivers "built into git and needing no configuration". True of the
  driver, not of the selection** — measured on git 2.54: with only the default, `git check-attr diff -- Program.cs`
  says `unspecified` and a hunk header names the enclosing type; the member-level header git.md describes needs
  `*.cs text diff=csharp`. That line is in `.gitattributes` with the table, and the wording is pushed back
  upstream as [michaeltg17/specs#1](https://github.com/michaeltg17/specs/issues/1), because that part needs no
  knowledge of this repository to be right.
- **dotnet.md §2.1 governs `src/`; in `tests/` visibility goes the other way.** A test class must stay
  `public`, and this repo is not the one choosing: xunit.v3 makes the spec's answer a build error
  (`error xUnit1000: Test classes must be public`), and with that analyzer silenced the runner discovers
  nothing inside an internal class — measured in a scratch project on xunit.v3 4.0.4: three `[Fact]`s, one each
  in two public classes and one in an internal one, and the run reports `total: 2`. The spec's rule asks which
  surface is the contract, and a test class is not a surface anything outside the process calls, so this is
  not a contradiction of it; the full reasoning (including why `InternalsVisibleTo` stays forbidden) is the
  process-boundary paragraph under `## Flow` and SPEC.md's INV-K. Pushed back upstream as
  [michaeltg17/specs#2](https://github.com/michaeltg17/specs/issues/2), because §2.1 never says what a test
  project is, and that part needs no knowledge of this repository to be right.

## Flow

- Work on `dev`, open PRs to `main` **from `dev` only** (CI runs on dev pushes and
  gates the PR; PRs from other branches have no checks and block safely).
- The gate is **Windows + Linux** (the `test` matrix in `.github/workflows/ci.yml`).
  macOS coverage is **advisory** and separate: `.github/workflows/macos.yml` runs on
  `main` pushes and weekly, never for PRs, and blocks nothing. Keep it that way — do
  not add macOS to the `ci.yml` matrix, and never name a job `test…` unless it is
  meant to gate: both the main ruleset and the Beta workflow match `test*` check-runs.
  (If a job that gates is added, add it to the main ruleset's required checks too, or
  PRs wait for a check that never reports.) A red advisory run is noticed from the
  Actions notification e-mail — nothing in CI files an issue or a board card for it,
  deliberately: what it kept filing was the macOS runner itself being unavailable, which
  is noise a human then decides about. Do not add an issue/board reporter back unless
  the owner asks for one.
  *Why macOS left the gate:* hosted macOS runners are few and often all busy, so a macOS
  job can sit **queued for tens of minutes without starting any test at all** — that blocks
  the PR (and the beta gate, which waits for every `test*` check) on a check that has proven
  nothing. A queue is not a defect in the product, and no amount of waiting turns it into one.
  macOS coverage itself is not doubted: it is what a *hosted macOS runner* cannot promise.
- The Linux leg's environment is `ci/Dockerfile.test`: CI builds that image and runs the suite
  inside it, and `ci/test-linux-docker.ps1` builds the same file against your working tree — one
  definition, two callers, so "green here" and "green in CI" stop being separate claims. It is the
  Linux leg *only*: not local CI, not a new gate, no coverage changed (the gate stays Windows + Linux,
  with the same check-run names). Its whole purpose is that the half only Linux can prove — a POSIX pty
  handing Ctrl+C to the child, xclip under Xvfb — can be run where Windows cannot fake it. Do not move
  the Windows or macOS legs into it: the Windows leg needs a Windows desktop and console.
- The .NET SDK version is pinned **exactly, in one file**: `global.json` (`sdk.version` +
  `rollForward: disable`). Workflows install from it (`setup-dotnet: global-json-file`), the Linux image
  tag is built from it, and the container's entrypoint refuses to run when image and pin disagree. So a
  version bump is one edit in one commit — do not reintroduce `11.0.x` in a workflow or a bare
  `sdk:11.0` tag: an untracked `11.0-preview` once left the Linux leg compiling with a compiler no other
  leg used, and no test could see it. `rollForward: disable` is deliberate: a dev machine missing that
  SDK should fail loudly, and the fix is installing the pinned SDK or bumping the pin.
- A package version is pinned **exactly, in one file**: `Directory.Packages.props` (#94, specs/dotnet.md
  §1.3). A csproj names a package and how it is used — `PrivateAssets` stays there — and never a `Version=`.
  That is not tidiness: #93 measured the alternative, where the same analyzer was named in two project files,
  one was bumped and the other was not, and every build stayed green — because a green build proves each
  project compiles with *an* analyzer and never that two projects agree. So a bump is one edit in one commit,
  the same shape as the SDK pin above.
- A build warning **fails the build** (`TreatWarningsAsErrors` in `Directory.Build.props`, #61). So a new
  warning never lands quietly, and every rule this tree decided not to satisfy is written in `.editorconfig`
  by its own id with what was measured — never by category (MS and Meziantou share category names, so one
  category line would silence the CA10xx argument guards and MA0051 together), and never as a bare
  `severity = none`. Where the right fix is bigger than the change that found it, open an issue and point the
  exemption at it — that is what #98 (`MA0040`, threading `TestContext.Current.CancellationToken` through the
  test harness) is for. Formatting drift is not hand-edited: `dotnet format whitespace KeePassXC.MCP.slnx`
  settles it, and the case-block indentation this repo asked for is what makes that command settle instead of
  churning 341 findings.
  One trap here is about the *tree*, not the code, and it looks like ten defects: the formatter compares a
  line break it finds inside multi-line trivia with the line ending it believes the file uses, so a trailing
  comment continued on the next line is an `IDE0055` error whenever those two disagree — **in either
  direction**. #61 met one direction (a bind-mounted CRLF working tree in front of a Linux compiler, exactly
  10 sites, which is why `ci/test-in-container.sh` normalizes its copy); #94 measured the other one, and it
  is the reason the tree now decides its own endings: with `.gitattributes` (`* text=auto eol=lf`) a fresh
  Windows clone is LF like every other checkout, and an LF tree in front of a Windows compiler reported
  those same 10 sites — 20 log lines — until `.editorconfig` said `end_of_line = lf`. With that line the
  same build reports 0. Do not "fix" those sites and do not add an exemption for them; the answer is the
  pair, and both halves are in the tree. One cost, so it is not a surprise: a working tree older than that
  `.gitattributes` commit is still CRLF and hits the same 20 lines until it is re-checked out — the
  checkout asking to be converged, not a defect.
- Merging a PR that bumps `<Version>` in `src/KeePassXC.MCP/KeePassXC.MCP.csproj`
  publishes the GitHub Release automatically. **Only bump the version when a real
  release is intended** — it changes shipped binaries, not workflow files.
- Every user-visible behavior is tested e2e (real keepassxc-cli, child processes,
  or stdio JSON-RPC). Do not add mock-based unit tests — that is `specs/dotnet.md` §3.1,
  and the same section forbids `InternalsVisibleTo`, which is what lets the visibility
  paragraph below hold. What a window asks a human to *type* is
  driven through a real pseudo-terminal (`tests/KeePassXC.MCP.Tests/PtyTerminal.cs`): a child's
  `Console.IsInputRedirected` follows its real stdin handle, so no in-process fake reaches the
  `Console.ReadKey` branch — a pty is the only way to test the keystroke contract (`y`/`a`/`n`
  with no Enter, masked password entry, the password typed at a prompt). One platform-bound
  exception, and it is about the terminal, not about Windows: writing 0x03 into the ConPTY of a
  Windows *desktop* host (the machine this file was written on, and what `PtyTerminal` measures there)
  reaches the child as neither a key nor a console signal, so on that host the Ctrl+C test says so and
  skips — while the GitHub `windows-latest` runner's ConPTY **does** deliver it, and the Windows leg of
  the gate runs that test and passes it (measured on the run at `f910b48`: that leg runs both Ctrl+C
  cases and passes them, and its two skips are both **closed-input** cases, which that runner's ConPTY does
  not deliver either — this desktop host reports 7 skips and the Linux container 3, and no two of those three
  sets are the same). So never write "it skips on Windows" — name the host. What a real terminal emulator
  sends is MANUAL_TEST.md's closing-the-window step and stays there.
  The mirror of that trap is about the **user**, not the OS: `ci/Dockerfile.test` runs the suite as
  uid 0, and uid 0 is not refused a write by cleared permission bits. A case that denies a write that
  way is not denied on the Linux leg — measured, it reported `Exit.Ok` there while the Windows leg
  reported the refusal. Such a case asks the host whether its own setup holds
  (`PromoteCliTests.WritesAllowedDespiteReadOnly`) and skips with that fact; it does not name a platform.
- The API is the **process boundary**, and C# visibility follows that line rather than leading it (SPEC.md
  INV-K): the argv verbs, the MCP tool list, and a human's keystrokes at a window. **No type under `src/` is
  `public`** — including the `[McpServerToolType]` classes. Measured, not assumed: with every tool class
  internal, `McpSecretToolsTests.ToolList_IncludesNewFlowTools` still asserts the full surface by set
  equality and the tool calls in the suite still answer, so `WithToolsFromAssembly` does not require
  `public` — measured at ModelContextProtocol 2.4.0 and again at the 2.5.0 this tree now references (#93
  re-ran that check on both legs, because it is the check, not a modifier, that holds the surface). What
  protects that surface is that test and SPEC.md's tool table (INV-K), not a C# modifier. The `Cli/` verbs
  are internal because the verb table in `Program.cs` calls them
  in-assembly; a tool class is internal for the same reason — the registration happens inside this process,
  and the caller is an agent's `tools/call` frame arriving on stdin. So a `public` type in `src/` is a hole in
  the invariant, not a style choice. The one analyzer that minds is MA0182 ("internal type is apparently never
  used"), exempt for `Tools/` in `.editorconfig` with that reason and the check it leans on; it still reports
  every other internal type, and it caught genuinely dead code the day this landed. (In `tests/` visibility
  goes the other way: a test class stays `public`, because the runner discovers no other one — measured as
  `Test run summary: Zero tests ran`. Its probes, fixtures and `Requires*Fact` attributes are internal like
  everything else.)
  **`InternalsVisibleTo` is forbidden** — a test that needs it is testing an internal, and an internal carries
  no behaviour this program promises. So when a test reaches a production type today (building a queue file,
  parsing `keepassxc-cli --show`, reading a sidecar through `ProvenanceStore`), the test is rewritten to the
  boundary — tool call over stdio, verb as argv, real file read as JSON, the number a human sees rather than a
  code constant — and visibility is never widened to keep the test as it was. Note one consequence: the
  reader's queue and sidecar wire types stay internal even though a real second process reads those files,
  because both sides of that file are this same binary.
- `reader` and `promote` have ONE way to answer: a keystroke in a real terminal
  (`ApproverConsole`), and they refuse a piped stdin up front. Do not add a line-reading fallback
  back: it would be a second flow no human uses, and it would let a script type a master password
  or grant a copy on a human's behalf (INV-G). `stage` is the opposite case on purpose — its stdin
  is a *value* channel, not a prompt, and stays a pipe. The window's OUTPUT belongs to the same
  contract: `Console.IsErrorRedirected` is refused beside the stdin check (#82), because that stream
  carries the narration and the prompts, so a redirected transcript leaves nothing to answer — and
  only the prompt stream decides this, since a redirect of stdout leaves the window on screen.
 - A window's **Ctrl+C is answered inside the mode's own run**, where the state that decides the answer lives:
   which closing sentence is true (a reader that served reads must not say nothing was ever read), and what
   has to be finished first (that session's copy timer, its own session record). The exit stays immediate — a
   window blocked at a password prompt cannot observe a cancellation token, the prompt loop keeps its own
   contract — but an immediate `Environment.Exit` in a CLI verb is how this went wrong once (#86, found by the
   pty tests): it works from every state and skips the shutdown every other exit path runs. Keep the handler
   in the run.
- The reader's request queue is **one file per request, named by that request's id** (#87). Several agent
  servers share one reader window by design (one reader per config), and the single shared command/result
  pair lost the second server's request - last writer wins - and let one server delete an answer meant for
  another. Do not add a claim/lock protocol, an in-flight directory, or a queue subdirectory: the file name
  IS the ownership rule, the reader serves one request at a time because it is one human at a keyboard, and
  the ordering it provides only decides which agent reads its own answer first. When a window opens it
  clears the *answers* nobody can collect; requests it finds are still answered. Reading one of these files
  never treats a path its writer still holds as "absent": `TryReadAtomic` opens with the sharing an
  overwrite-move needs and waits the instant out, because "I could not open it" answered as *no session* is a
  claim that a live window closed.
- A reader window's **orphan guard follows every agent session that talks to it** (#88), not the pid it was
  launched with: each request names its sender's pid, the window stays alive while any of those processes
  lives, and the pid written in `reader-session.json` moves to the newest live one. Do not simplify that back
  to the launch argument - one reader per config is shared by every agent server, so a guard tied to the
  opener ends a window another session is using, and a human types the master password again. The property
  being protected is unchanged: no process holds the master password with nobody able to ask it anything. A
  window a person opened themselves (`--server 0`) is never put under that watch by an agent's request, and a
  pid that is already dead is never adopted - the guard watches processes, not numbers.
- **An ask carries the agent's stated reason, and that reason decides nothing** (#91). `vault_copy_allow` and
  `vault_pipe_allow` require `purpose` (one line, at most `ReaderProtocol.PurposeLimit` characters, refused at the
  tool edge by `VaultTools.CheckPurpose`); the window shows it as `agent says :` above the entry path or command
  line and logs it with the copy or the run (`· for: …`), because a path names an entry and a command line names
  a program, and neither says what the value is for or which program on the far side of an ssh connection reads
  it. Keep it out of every permission key (`ValuePipe.KeyOf`, `CopyConsent.Key`): the decision is that entry with
  that exact command (INV-G/INV-H), so re-wording it must never mint a new ask or re-open a standing yes - what
  the check line shows instead is the drift, in parentheses, which is the only way a human who was deliberately
  not interrupted can see it. Render it only through `StatedPurpose` (redacted, control characters folded, cut
  with an ASCII `...` because a marker that degrades hides the cut) - never print `cmd.Purpose` raw - and never
  fold it into the window's own sentence: it is the agent's claim, and the label is what says so.
- **Staging has one writer at a time, and a sidecar write is re-applied, never overwritten** (#89). Several
  agent sessions are separate server processes on one config dir, and keepassxc-cli takes no lock on the kdbx, so
  a staging operation claims it first: `StagingClaim.TryTake` writes `<staging-vault>.claim` (pid + operation +
  instant) and takes it with `File.Move` without overwrite - the test and the set in one call - while a second
  caller changes nothing and says who holds it. Do not replace the liveness question with a timeout or an mtime:
  the claim asks whether a *process* lives, the same question the orphan guard above asks, and a clock calls a
  thinking session dead. Do not put a claim around reads (`vault_list_staged`, `vault_audit`, `status`): a
  question must never wait for a writer. JSON sidecars go through `SidecarFiles.TryApplyText` (hash the bytes,
  apply the change to them, re-apply to a fresher base, refuse after `MergeAttempts`); do not add a
  `Load`-then-`Save` back to any path two sessions can write - the merge logic is already correct and the *base*
  is what was wrong, which is why the loss carried no error. `promote` holds the claim from the human's Enter
  to the window's end, so staging is frozen during a review on purpose: the review reads a copy of that file and
  the commit replaces it.
- After each release and after updating the installed binary, run the real-vault manual
  verification in `MANUAL_TEST.md` — the automated suite never touches a real vault or a
  real human at a password prompt; that drill does.
- Pre-release verification without touching the release machinery: run the **Beta**
  workflow (Actions → Run workflow, or `gh workflow run beta.yml --ref dev`). It publishes a
  GitHub *prerelease* `v<csproj-version>-beta.N` built from that exact ref (N
  auto-increments, CI must be green on the commit). It never bumps the csproj — beta
  versions are command-line build inputs only. `releases/latest` skips prereleases, so
  normal installs are unaffected; opt in with `KEEPASSXC_MCP_PRERELEASE=1` in the installer.

## PR description format (this becomes the release notes)

The merged PR's description is appended to the GitHub Release notes. Structure it
so the first section is the changelog:

```markdown
## Changes
- user-visible change, one bullet per change, phrased for someone installing
- say what got fixed/added/removed; omit internal churn

## Why / ## Details        (optional, after Changes)
```

The publish job copies the `## Changes` section into the release notes verbatim
(falls back to the whole description if `## Changes` is missing — so never omit it
in a release PR). Write bullets for users, not for the diff: "wrong vault password
no longer flushes staging", not "fix Promoter.cs exit path".

## Test comments: `//Given` → `//When` → one `//Then:` per checked claim

The dialect is also `specs/dotnet.md` §3.2, which is the same set of rules written out with an example;
that section's §3.3 is the other half of the same goal — every claim is `subject.Should()…`, never
`Assert.True` / `Assert.Equal` / `Assert.Single`, because the report under a `//Then:` label is what makes the
label worth reading. `Assert.Skip` and `Assert.Fail` are the only static asserts allowed (they end a test and
assert nothing). Unlike the dialect, that one is checked: `AssertionStyleTests` runs the two `rg` commands §3.3
names inside the gate, so a new `Assert.True` fails a run instead of waiting for a reader to grep.

Every test body is narrated in one dialect — the one Template.Api uses, whose canonical example is
`tests/IntegrationTests/Tests/Api/Endpoints/Products/CreateProductEndpointTests.cs:26-73` in that repo:
`//Given` sets up the state, `//When` performs the one action, and every independently checked claim
starts its own `//Then: <short label>` group. A block that asserts three things is three `//Then:`
groups: the label is what a reader scanning a failing test is looking for, and it is what makes a
20-assertion test reviewable at all. Text may follow a marker on the same line — comments here say
*why* a fact is worth holding, not only what it checks — but one line never carries two phases, and
`// and:` / `// but` are prose continuations inside a group, never phase markers: a new claim gets a
new `//Then:`. One blank line separates a group from what comes before it; the marker itself sits
directly on the code it describes (that is the reference file's spacing — follow it, do not re-space).

*Why this is written down:* the first attempt at the convention (#21) cited a reference repo that does
not use these markers and shipped a look-alike dialect; the very next commit invented a second one. A
convention nobody can point at gets re-invented per file, so it is pointed at here. If a test body has
no phase to name (a probe, a guard), it gets no marker rather than a decorative one.

## Automatic dev cycle

Applies only when the user asks to start the automatic dev cycle.

- The task board is
  https://github.com/users/michaeltg17/projects/10/views/1.
- Tasks ready for start developing are the ones in the `Ready` column;
  never pick ones in the backlog. Ignore any task assigned to
  `michaeltg17`. Only pick unassigned tasks not in the backlog column.
- Work on exactly one task at a time. Move a card to `In progress` only
  at the moment its implementation starts, never while scouting or
  batching cards; the `In progress` column must reflect what is actually
  being developed right now (at most one card, plus any cards already
  there from before the cycle). If a picked task turns out to be blocked
  or is deferred before its work starts, leave (or move it back to)
  `Ready` instead of `In progress`.
- Do the work, then commit and push on `dev` and open/update the
  `dev` → `main` PR, following the `## Flow` and `## PR description format`
  sections above. Never bump `<Version>` during the cycle — releasing is
  the user's decision.
- A task counts as finished when it is committed, pushed, the PR is
  updated, and CI is green on the pushed commit. If the GitHub CI run is
  cancelled or stuck, do not wait for it: validate locally that CI passes
  (`dotnet build -c Release --no-incremental` then `dotnet test -c Release
  --no-build` — the real keepassxc-cli suite), then treat the task as done and go to
  the next one. The forced rebuild is not ceremony: `specs/dotnet.md` §1.2 measures that an
  up-to-date tree built with plain `dotnet build` reports `0 Warning(s)` while that same tree
  rebuilt reports what the analyzers actually found — and every finding count this repo has
  (#57, #61, #93) is a count of the second kind.
- Never ask the user questions during the cycle. If clarification or a
  decision is needed, move the card to `In review`, assign it to
  `michaeltg17`, leave a comment on the task describing the open question,
  and continue with the next eligible task.
- On finish, move the card to `Done`. If the work needs user review,
  move it to `In review` instead, assign it to `michaeltg17`, and leave a
  comment on the task describing what was done and what to review.
- Card operations (list / move / assign / comment) are provided by the
  `github-projects` skill — load it when starting the cycle.
- Then pick the next eligible task from the `Ready` column and repeat;
  stop and report a summary when no eligible tasks remain.

## Hard rules

- Never bundle or re-implement kdbx/crypto work: everything goes through the
  external keepassxc-cli.
- The main vault password must never appear in config, on disk, in code, or in
  any process the MCP server can reach — keep it that way.
- An **entry value** has exactly two outbound channels: the desktop clipboard (F6) and the standard input
  of one command the human approved (F13). Never argv, never the child's environment, never a file this
  program writes, never a tool result. Wanting a value somewhere else means changing the spec
  (INV-A/INV-F/INV-H) before writing code — that is the decision F13 was, and it was made narrowly.
- Mask what a value-injecting child prints, in the process that injected it (`ValuePipe`, INV-E). The
  server cannot do this on the way past: it never saw the value. `Redact.Marker` is what the tests
  assert on.
- Console output is named by **who reads it**, never by the descriptor: `ConsoleUi.ForHuman()` (the window —
  narration, prompts, the reason for a failure) or `ConsoleUi.ForScript()` (a result a script may capture);
  keystroke prompts write on the window's own raw surface (`ConsoleUi.Prompt`, because a prompt, its `*` echo
  and its redraws are one interaction), and `ConsoleUi.PlainHumanLine()` is only for the few lines that must
  stay unthemed (the server's own failure, its config error, a Ctrl+C handler). Only `Infra/ConsoleUi.cs` may
  touch `Console.Out`/`Console.Error` — `ChannelOwnershipTests` fails any other file that does. Server mode's
  stdout carries JSON-RPC frames and nothing else, and no entry value goes to either stream (INV-A).
- Commit no machine-specific paths, vault files, or secrets; config lives in the
  user's app-data dir, docs live in the `wiki/` submodule (push it separately).
- README stays minimal; details go in the wiki.
