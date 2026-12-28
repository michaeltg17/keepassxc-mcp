# Core

What this repository is: opinionated defaults for the repositories I own. Not a gate and not a standard to
satisfy — a starting position, so each project does not have to re-decide the same things, and so the reasoning
survives the project that first needed it.

## 1. How a project gets these rules

Copy the files that apply into `specs/` at the project's root — only the ones that apply — and point at them from
that project's agent file (`AGENTS.md`) with one line: read `specs/` before changing anything. Add the copy in its
own commit, unmodified, so the diff says exactly one thing: this project adopted these.

Why a copy and a pointer, instead of a link back here: a rule that lives only in this repository reaches the work
only by being re-stated inside the project's own instructions, and a re-stated rule loses its cost and its
verification, which is the part that makes it holdable. The copy carries all of it; the pointer keeps one source
per rule inside the repository where the work happens.

## 2. Apply them only where they make sense

Check a rule against what this repository actually is before applying it. A rule that does not fit is not a defect
in the repository. Skip it, or narrow it — and write the reason where the next reader will hit it: in the file the
rule concerns, or in the exception list in `AGENTS.md`.

Nothing here is meant to be applied blindly. A rule copied into a project where it does not belong is worse than
no rule, because it makes the wrong thing look required.

## 3. The copy belongs to the project

The copy in a project is that project's authoritative version, and whoever works there — including an AI agent —
may edit it: narrow a rule, widen it, add the project-specific case, or drop it. The change goes in with the work
that needed it, with the reason in the commit message or beside the rule.

Local divergence is expected, not a violation. A project whose copy is byte-identical to upstream is the case to
look at, since either the rules happen to fit exactly or nobody has read them lately.

Where a rule is narrowed or dropped, leave one line saying why. Without that line, the next reader — and the next
agent, which is the more likely reader — "fixes" the deviation and undoes a decision that was made on purpose.

## 4. Push back only what generalizes

When a change to a rule makes sense without this project's specifics, propose it here: an issue or a pull request
with the reasoning, and with the command or measurement that shows it when there is one.

Rule of thumb: if the change needs the project's details to be understood, it stays in the project. If it survives
without them, it belongs upstream. Upstream holds the general case and its cost; the local copy holds the local
case. A local exception is not a failure to comply — it is data that the general rule was too wide.

## 5. Shape of a rule

Sections in these documents follow the same order — as paragraph order, not as fields:

1. **Scope** — what kind of repository it applies to, and what it does not.
2. **Rule** — one imperative statement.
3. **Cost** — what complying costs, and why that price is accepted.
4. **Verify** — the command or observation that shows it holds.

Two consequences of that shape. A rule with **no cost** is a preference, and a preference belongs in the project
that happens to hold it, not here. A rule with **no way to verify it** is a wish: it stays flagged as one until
someone names the observation that would settle it.

## 6. Out of scope

Forked or vendored upstream repositories keep their own conventions; nothing here asks a project to change files
it does not own. And no rule here outranks a project's own safety or product decision: where they conflict, the
project wins, and §2 says write down that it did.
