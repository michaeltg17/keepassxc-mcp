# .NET

Scope: .NET repositories I own; forks and upstream copies are out of scope (see [core.md](core.md)). Three parts,
in the order a reader needs them: **Core** is what any .NET repository I own carries, **App** is about a program
you run, **Tests** is how a test gets written. App or library — each rule states the cost it accepts, because a
rule with no cost is a preference and gets re-litigated per project.

## 1. Core

Nothing here depends on what the repository is for: the tree, and the compiler, analyzer and package stance every
project shares.

### 1.1 Layout: `src/` and `tests/`

```
repo/
  .gitattributes                 # line endings decided by the repo, not by the clone (git.md §1)
  .editorconfig                  # every finding decided per rule id (§1.2); the endings the compiler expects
  Directory.Build.props          # shared compiler + analyzer settings, both projects
  Directory.Packages.props       # every package version, once
  global.json                    # SDK version pinned (rollForward: disable)
  src/
    <Project>/<Project>.csproj   # the product
  tests/
    <Project>.Tests/             # real-dependency tests only
```

`<Project>.Tests` is an ordinary project reference to the product assembly — the test project may *reference* it,
it just may not reach past its public surface. Anything a test needs that production code does not need (a CLI
invoker, a path resolver, a pseudo-terminal harness, a fixture builder) lives in `tests/`, not in `src/`.

### 1.2 `Directory.Build.props` — required

The compiler and analyzer stance for the whole tree, in one file, so no csproj carries its own version of it:

```xml
<Project>
  <PropertyGroup>
    <AnalysisLevel>latest</AnalysisLevel>
    <AnalysisMode>AllEnabledByDefault</AnalysisMode>
    <EnforceCodeAnalysisInBuild>true</EnforceCodeAnalysisInBuild>
    <EnforceCodeStyleInBuild>true</EnforceCodeStyleInBuild>
    <Nullable>enable</Nullable>
    <ImplicitUsings>enable</ImplicitUsings>
  </PropertyGroup>
</Project>
```

Three rules about it:

- **Each finding is decided per rule id in `.editorconfig`, never by category.** Microsoft and third-party
  analyzer packages use the same category names (`Design`, `Usage`, `Style`, `Naming`), so a category switch
  silences both sets at once and hides the difference. Every exemption carries a one-line reason a reader can
  check.
- **`TreatWarningsAsErrors` is turned on only once the tree is clean, and "clean" is verified with a forced
  rebuild.** An up-to-date tree built with `dotnet build -c Release` reports `0 Warning(s)` while
  `dotnet build -c Release -t:Rebuild` on that same tree reports the real count: analyzers speak when a project
  compiles, and CI compiles from scratch. Any claim that a tree is warning-free, and any verification step that
  says `dotnet build`, must say `-t:Rebuild` (or `dotnet clean` first).
- **`.editorconfig` states the repository's line-ending decision too** (git.md §1 is what decides it). The line it
  does not change is git's: `end_of_line` has no effect on what git stores or checks out. The line it does change
  is the compiler's, because Roslyn reads `end_of_line` and never reads `.gitattributes` — and following git.md §1
  is what makes the two disagree: the checkout becomes LF while the compiler still assumes whatever the platform
  was going to give it. The formatter compares a line break it finds inside a trailing comment's trivia against
  the ending it believes the file uses, and reports the disagreement as `IDE0055` "fix formatting". One file, ten
  lines: a statement with a trailing comment continued on the next line, and a comment that really is misaligned.
  Built with the stance above, `dotnet build -c Release --no-incremental`, findings counted once per file and
  line. In the table, **the severity line** is `dotnet_diagnostic.IDE0055.severity = warning` — that rule is quiet
  in a build by default, so it was named explicitly to be seen, and a tree that carries the formatting options
  `.editorconfig` usually carries may already have it on:

  ```csharp
  internal static class C
  {
      private static void M()
      {
          System.Threading.Thread.Sleep(1); // the wait itself is not cancelled:
                                            // the window must be re-polled, not abandoned.
          M(); // a call
              // and a continuation that is not aligned at all
      }
  }
  ```

  | `.editorconfig` | the file on disk | `IDE0055` findings |
  | --- | --- | --- |
  | none | LF or CRLF | 0 |
  | `end_of_line = lf`, no severity line | LF or CRLF | 0 — the rule never speaks |
  | `end_of_line = lf` **and** the severity line | LF | 1 — `C.cs(8,13)`, the misaligned comment |
  | the same | CRLF | 4 — `(5,79) (6,90) (7,23)` and `(8,61)` |
  | the severity line, **no** `end_of_line` | LF | 4 — the same four |
  | the same | CRLF | 1 — `C.cs(8,13)` again |

  Two agreements, one finding; two disagreements, four; the code never changed between a row and the next. The
  extra findings all point at trailing comments, because that is the only place the formatter compares a line
  break inside trivia with an ending. Ten lines show it; a 120-file tree reported 20 findings at 10 sites, and 0
  once both files stated LF. Neither half of the pair is optional: `end_of_line` without `.gitattributes` leaves
  the working tree per machine (git.md §1), and `.gitattributes` without `end_of_line` leaves the compiler
  guessing. What complying costs is one line in a file this section already requires; what not complying costs is
  an exemption block for a formatting rule that was never broken.

### 1.3 `Directory.Packages.props` — required (central package management)

Package versions live here and nowhere else; a csproj never carries a `Version=` attribute:

```xml
<Project>
  <PropertyGroup>
    <ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally>
    <CentralPackageTransitivePinningEnabled>true</CentralPackageTransitivePinningEnabled>
  </PropertyGroup>
  <ItemGroup>
    <PackageVersion Include="Microsoft.NET.Test.Sdk" Version="18.12.0" />
    <PackageVersion Include="xunit.v3" Version="4.0.3" />
    <PackageVersion Include="AwesomeAssertions" Version="9.6.0" />   <!-- the only way a test states a claim: §3.3 -->
    <!-- an analyzer is a build-time dependency: the version lives here, PrivateAssets stays in the csproj -->
    <PackageVersion Include="Meziantou.Analyzer" Version="3.0.353" />
  </ItemGroup>
</Project>
```

One source of truth per number, same family as pinning the SDK in `global.json` with
`"rollForward": "disable"`: a version bump is one edit in one commit, and a machine missing that SDK fails
loudly instead of quietly compiling with a compiler no other leg of the build uses.

## 2. App — an executable's public surface

This part asks about a program you run. A library does not skip it: the library case is in §2.1, where the
question is the same and only the contract differs.

### 2.1 The API is the process boundary

For an executable, nothing is outside the program except a process boundary, and C# visibility follows that line
rather than leading it. The boundary has three surfaces:

- the **argv verbs** the operator or a script runs,
- the **protocol surface** — for an MCP server the tool list, for an HTTP service the endpoints — whatever
  answers from outside the process,
- the **keys a human types** at a console the program owns.

A type on none of those three is an implementation detail and is `internal`. A public type outside them is a
hole in this rule, not a style preference.

Library exception, stated so it is not guessed: for a NuGet library the public types **are** the contract, so
they stay public — this rule asks which surface is the contract, not that everything be hidden. That distinction
is not only a convention: **CA1515** ("types can be made internal") fires only in an application assembly, and a
`Library` project reports nothing for it.

Test-project exception, stated for the same reason: **a test project's classes are not a surface.** The question
this rule asks is which surface is the contract, and for a test class the answer is "none of yours" — the runner
that discovers it is not a caller crossing a process boundary. So its visibility is whatever the test framework
requires, and xunit.v3 asks twice. A scratch project with three `[Fact]` methods — one each in two `public`
classes and one in an `internal` one — builds with no analyzer configuration of any kind and is refused:

```
Shapes.cs(30,16): error xUnit1000: Test classes must be public.
  Add or change the visibility modifier of the test class to public.
```

Silence that analyzer (`<NoWarn>xUnit1000</NoWarn>`) and the build passes while the run quietly discovers less:
the same assembly reports `total: 2`. Only the class the runner discovers has to be public — helpers, fixtures and
probes in the same project follow this rule and stay `internal`, and §3.1's "if a type cannot be made internal
because a test needs it public, the test is wrong" still governs `src/`.

A fact worth knowing before arguing about the visibility change, reproducible in a scratch project with
`AnalysisMode=AllEnabledByDefault` and `Nullable=enable`: making a type `internal` also silences **CA1062** ("in
externally visible method … validate parameter"), and `[assembly: InternalsVisibleTo("…")]` **does not bring
either rule back** — the analyzer still treats the type as not externally visible. So one visibility change
removes both finding families, and the argument for untestable null-guards on internal types disappears rather
than being exempted.

## 3. Tests

A test asserts through a surface a caller can reach (§2.1), in one narration dialect, with one assertion library.
What these three rules buy is a test that can be reviewed while it is failing, not only while it is passing.
Visibility follows §2.1 in `tests/` as it does in `src/`: every helper, fixture and probe is `internal`, and only
the classes the runner discovers stay `public` — §2.1's test-project exception, and xUnit1000 is the thing that
enforces it.

### 3.1 Tests are e2e: no mocks, no unit tests of internals, no `InternalsVisibleTo`

Behaviour is asserted **only** through the surfaces in §2.1 — a real process, real argv, real stdio JSON-RPC or
HTTP, real files on disk, a real database, real child processes. No mock or stub frameworks, no fake
repositories, no test that calls an internal method to check it.

**`InternalsVisibleTo` is forbidden.** It is the escape hatch that lets a unit test of an internal exist, which
is exactly what this rule excludes. If you reach for it, one of two things is true, and both are fixed in the
test: the assertion belongs on a surface a caller can reach, so move the test there; or it does not, and then it
is not a promise the program makes, so the test is deleted. If a type cannot be made internal because a test
needs it public, the test is wrong.

Read the rule from the **boundary**, not from the size of the test. If the parser is public — it is the
library's API — then feeding it real input and asserting what it returns *is* the end-to-end flow: that is
exactly how a third party crosses the boundary, and it involves no mock of anything. What the rule excludes is
substituting your own collaborator: a fake store standing in for the store your code reads. For an executable,
the same small test on a parser that happens to be internal runs through the verb or tool that calls it, because
that is where the input actually arrives.

What this costs, accepted on purpose:

- **The test project keeps its own small helpers** for what production code already does — invoking an external
  CLI, resolving a config path, parsing a command's output. That duplication is the price of not reaching into
  `src/`, and it is cheap.
- **Wire-format renames fail at runtime, not at build time.** A test that composes a JSON request instead of
  constructing the internal wire type discovers a renamed field as a refusal from the program, not as a compile
  error. Later and louder is acceptable; a compile error is not the only good answer.
- **A test that checks a limit checks the number a user sees**, not the code constant (`400`, not
  `Protocol.Limit`). Deliberate: a constant may change without a build failure, and what must not change silently
  is what the user observes.

One platform-bound fact, because it decides how a keystroke is tested: a child's `Console.IsInputRedirected`
follows its **real stdin handle**, so no in-process fake reaches a `Console.ReadKey` branch. A prompt a human
answers by typing is only testable through a real pseudo-terminal that launches the real executable. On a
Windows *desktop* host, writing 0x03 into a ConPTY may reach the child as neither a key nor a console signal
while a CI runner's ConPTY delivers it — so a skip of that kind names the **host**, never the platform.

### 3.2 Narrating a test body: `//Given` → `//When` → one `//Then:` per checked claim

Every test body is narrated in one dialect, so a failing test can be scanned rather than read. `//Given` sets up
the state, `//When` performs the one action, and each independently checked claim starts its own labelled
`//Then:` group:

```csharp
[Fact]
public async Task DeleteWithoutPermission_RefusesAndNamesTheMissingPermission()
{
    //Given a running server, one item that exists, and a caller that may read but not delete
    using var api = await TestServer.CreateAsync(itemPath: "/reports/q4", role: "reader");

    //When that caller asks for the delete
    var response = await api.DeleteAsync("/reports/q4");

    //Then: the refusal names the permission that is missing, not a missing item
    response.StatusCode.Should().Be(HttpStatusCode.Forbidden);
    (await response.Content.ReadAsStringAsync()).Should().Contain("'delete' required");

    //Then: and the item is still there, so a refusal changed nothing
    (await api.GetAsync("/reports/q4")).StatusCode.Should().Be(HttpStatusCode.OK);

    //Then: the attempt is still logged, because a refusal is an event the owner can audit
    (await api.LogLinesAsync()).Should().Contain(line => line.Contains("denied"));
}
```

The rules that make the dialect worth having:

- **One `//When`.** The action under test is one action; a test that performs two is two tests.
- **A block that checks three things is three `//Then:` groups.** The label is what a reader scanning a failure
  is looking for, and it is what makes a twenty-assertion test reviewable at all.
- **A marker's line never carries two phases.** Text may follow a marker on the same line, and it should say
  *why* the fact is worth holding and not only what it checks — but the next phase starts on a new marker.
- **`// and:` and `// but` are prose continuations inside a group**, never phase markers: a new claim gets a new
  `//Then:`.
- **Spacing follows the code.** One blank line separates a group from what comes before it; the marker itself sits
  directly on the line it describes.
- **No phase to name, no marker.** A probe or a guard gets nothing rather than a decorative `//When` that repeats
  the method name.

Why the rule is written out here instead of pointed at an example file: a convention nobody can point at gets
re-invented per file — the first attempt at this one copied a reference it misread, and the very next commit
invented a second dialect. The example above is the reference.

### 3.3 Assertions: every claim is a `Should()`, never an `Assert.`

Scope: test bodies in `tests/` (§1.1). Every checked claim is written as `subject.Should()…`. The static
assertions the test framework supplies — `Assert.Equal`, `Assert.True`, `Assert.Contains`, `Assert.Throws` — do
not appear in a test, not even next to a fluent one. `Assert.Skip` and `Assert.Fail` are exempt: they end a
test, they assert nothing, and a deliberate skip is a decision a reader should be able to see rather than
"fix". The package is already required in §1.3; this rule asks that it be used.

A test's deliverable is its failure message, and the two forms do not produce the same thing:

```csharp
// Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
//   Assert.Equal() Failure: Values differ
//   Expected: Forbidden
//   Actual:   Unauthorized

response.StatusCode.Should().Be(HttpStatusCode.Forbidden);
//   Expected response.StatusCode to be HttpStatusCode.Forbidden, but found HttpStatusCode.Unauthorized.
```

The second names the subject, states the claim in the words of the check, and reads in one direction: subject,
claim, expectation. `Assert.Equal(expected, actual)` invites a silent swap — the test still fails for the right
reason while the report says the opposite about which side is which. This is also what makes §3.2 worth having:
the `//Then:` label is what a reader scanning a failure looks for, and the message under it is what tells them
what to fix. A label over `Assert.Equal() Failure` carries the structure and none of the information.

Two facts, so the choice is not re-litigated per project:

- **AwesomeAssertions is the Apache-2.0 community fork of FluentAssertions 7.x**; FluentAssertions 8 and later
  changed licensing. Moving back to the numbered package buys a fee and changes nothing else. The namespace is
  `using AwesomeAssertions;` — a file importing `FluentAssertions` is copied code, not a dialect choice.
- **The subject name comes from reading the test's source at the failing stack frame**, which needs debug
  information and does not work with `PathMap`. A test project compiled without debug information keeps the
  assertion and loses the variable name, so this rule quietly asks that test projects stay debuggable.

What this costs, accepted on purpose:

- **Chaining cuts against §3.2.** `.Should().BeOfType<Denied>().Which.Body.Should().Contain("delete")` is two
  claims in one statement, and the first failure hides the second. Chain only while following one subject
  through its parts; a second subject gets its own `//Then:`.
- **An async exception check has to be awaited:** `.Should().ThrowAsync<T>()`, not `.Should().Throw<T>()` on an
  async lambda. An `await` on an assertion line looks wrong in a test body; it is the price of the exception
  arriving after the call returns.
- **Nothing enforces it at build time.** `[Fact]` needs `using Xunit;`, so `Assert.` stays reachable and the rule
  cannot be made a compiler error without a custom analyzer. It is verified by observation, like the `-t:Rebuild`
  claim in §1.2.

Both checks print nothing on a tree that follows the rule:

```
rg -n '\bAssert\.[A-Z]' tests/ | rg -v 'Assert\.(Skip|Fail)'   # prints nothing
rg -n 'using FluentAssertions' tests/                          # prints nothing
```
