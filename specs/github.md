# GitHub

Scope: the `.github/**` of a repository — the workflow files themselves (how these specs are adopted:
[core.md](core.md)). A CI gate proves the product; nothing in that gate proves the YAML the product runs on, so
that is a separate audit with its own rules.

## 1. Audit `.github/**` with zizmor, reported as code scanning

Any repository that has a `.github/**` has one workflow whose only job runs `zizmorcore/zizmor-action` over
`.github` and uploads SARIF. It is deliberately **not** a required check.

The reason it exists is that a gate only proves the part of the YAML it executes. In a typical repository much of
the workflow content never runs against a PR: release and packaging jobs are `if: github.ref ==
'refs/heads/main'`, a prerelease workflow runs on `workflow_dispatch`, an advisory leg runs on a schedule. The
one failure mode the gate does catch is the loud one — a workflow file that does not parse produces **no
check-runs at all**, so the required checks never report and the PR cannot merge. Everything else stays
invisible until a run that ships binaries finds it: a wrong `${{ }}` context, a `with:` input that no longer
matches the composite action's `action.yml`, permissions wider than the job needs, an expression expanded into
shell, a credential `checkout` leaves on disk. zizmor is a static audit of exactly those classes, and it also
audits the Dependabot config.

Template — the minimum that actually works:

```yaml
name: Workflow lint

on:
  pull_request:
    paths: ['.github/**']
  push:
    branches: [main]
    paths: ['.github/**']
  workflow_dispatch:

concurrency:
  group: workflow-lint-${{ github.ref }}
  cancel-in-progress: true

# Nothing in the ruleset requires this job, and it must never hold a merge hostage.
permissions: {}

jobs:
  workflow-lint:
    runs-on: ubuntu-latest
    permissions:
      contents: read          # the checkout
      security-events: write  # posts the SARIF to code scanning
    steps:
      - uses: actions/checkout@<pinned-sha> # v7
        with:
          persist-credentials: false
      - uses: zizmorcore/zizmor-action@<pinned-sha> # v0.9.2
        with:
          inputs: .github
```

Four things that are easy to get wrong, each of them checked rather than assumed:

- **Ask for `security-events: write`.** Without it the SARIF has nowhere to go and the job still reports green:
  the workflow exists, runs, and does nothing. A green check that proves nothing is worse than no check, because
  it stops people looking.
- **Pin every `uses:` to a commit SHA.** Pinning the action also pins the zizmor build inside it, so a
  `version: latest` input is not a moving part — and that interior pinning is why zizmor's own
  `unpinned-tools` audit does not flag the action.
- **Do not name the job after a pattern your required checks match.** Where the branch ruleset or a prerelease
  gate matches check-runs named `test*`, a lint job called `test…` silently joins a merge decision it has no
  business making. SARIF sidesteps the naming question entirely.
- **A finding is closed by the next clean upload**, because the alerts live under code scanning category
  `zizmor`. Nothing is filed as an issue or a task for them: a human reads the alert on the diff and decides.
  That is a deliberate choice, not an omission — the alternative is a stream of noise about opinions.

## 2. Two things the API does not tell you the way you expect

**Required checks are not on the list endpoint.** `GET /repos/{owner}/{repo}/rulesets` **omits the `rules`
array**, so a check of "what gates this branch" from that response is a check of nothing. Read the single
ruleset: `GET /repos/{owner}/{repo}/rulesets/{id}` → `rules[]` where `type: required_status_checks` →
`parameters.required_status_checks[].context`. Compare those contexts against the check-runs the workflows
actually produce, and treat any that never reports as a broken gate, not as a broken pull request.

**A code-scanning analysis looks like a job and is not one.** `gh pr checks` lists a line named `zizmor` with a
`/runs/…` URL and a two-second duration. Querying it returns `app: github-advanced-security`: it is the
analysis created when the SARIF is uploaded, not a job, and it cannot be a required check. Do not add it to a
ruleset on the assumption that it gates something.

## 3. What a path filter really matches

`paths:` on a `pull_request` event is evaluated against the **whole pull request diff**, not against the commit
that was just pushed. So a commit that changes nothing under `.github/**` still triggers the audit while the open
pull request's cumulative diff contains any such file, and it re-runs on every later push to that branch.
Consequences, both accepted: the audit costs a few seconds per push for as long as such a PR is open, and the
filter is still correct — it keeps the audit off branches and pull requests that never touch `.github/**`. Do
not "fix" the re-run by deleting the filter, and keep the `push:` trigger on the default branch only.
