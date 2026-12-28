# Git

Scope: repository-level git configuration — the files that make a clone's result independent of the machine that
made it (how these specs are adopted: [core.md](core.md)). The required file is
[`.gitattributes`](.gitattributes); the copy in this repository is the minimal one, because this repository holds
markdown and nothing else.

## 1. Every repository has a `.gitattributes`

Line endings are a repository decision, recorded in the repository. `core.autocrlf` is a **per-machine** setting,
so depending on it means the checkout differs per machine: git stores LF inside the object either way, and what
the setting changes is the file on disk. The symptom of not having the file is a warning from git itself —

```
warning: in the working copy of 'notes.md', LF will be replaced by CRLF the next time Git touches it
```

— and after that, commits whose only content is end-of-line changes.

### What the file guarantees

```sh
git init probe && cd probe
printf '* text=auto eol=lf\n*.sh text eol=lf\n*.sln text eol=crlf\n' > .gitattributes
printf 'a\r\nb\r\n'        > notes.md          # written with CRLF on purpose
printf 'a\r\nb\r\n'        > build.sh
printf 'a\r\nb\r\n'        > App.sln
printf '\211PNG\r\n\032\n' > logo.png          # octal escapes are portable; \xHH is not
git add -A                                    # git warns here: "CRLF will be replaced by LF"
rm notes.md build.sh App.sln && git checkout -- .
git ls-files --eol
```

Expected: `i/lf` for every text file and `i/-text` for the image, whichever way `core.autocrlf` is set — the
index is deterministic — and a fresh checkout puts **no CR bytes** in `notes.md` or `build.sh` while `App.sln`
comes back with CRLF, on a Linux machine and on a Windows machine alike. Those two warnings from `git add` are
git describing what it is about to do: they appear in a repository with no `.gitattributes` too, and there they
are the symptom, while here they are the file working. Note that only files actually re-created follow the
attribute — a file still sitting on disk keeps whatever it had until it is next checked out or edited.

### Writing one

Start with the default and nothing else:

```gitattributes
* text=auto eol=lf
```

Then add a line **only for a format in this repository that needs it**, and put the hazard in the comment above
it. The comment is the part that makes the line maintainable: a reader who does not know why `*.sh` is pinned
will delete it. Hazards that recur:

- **A shell script that leaves this repository.** A CRLF shebang inside a Linux container or on another machine
  fails to exec with an error that never mentions line endings. The `.sh` may be fine here and broken where it
  lands, which is exactly why the pin belongs in the repository that owns the script.
- **A format whose tool rewrites it with fixed endings.** `.sln` is the standing case: Visual Studio writes it
  with CRLF, so pinning it stops a whole-file churn diff. `.cmd`/`.bat` are read by a shell that wants CRLF.
- **A binary format that is committed here.** Declare it `binary` so no merge driver tries to resolve it and
  `git diff` does not print bytes.

Not needed, and usually harmful:

- Pinning `.csproj`/`.vbproj` "because Visual Studio": an SDK-style project file is rewritten by whichever CLI
  touched it last, on whichever OS that ran on. A pin there trades one flip for another.
- Repeating the default per extension. Under `* text=auto eol=lf`, lines like `*.cs text eol=lf` are **no-ops**;
  they read as documentation and behave as noise, and they hide the lines that do something. Keep only lines that
  change the default or name a hazard.
- A catalogue of binary formats the repository does not contain. It looks thorough and is unenforceable; add the
  entry when the format appears.

Optional, and worth having in a code repository: the built-in userdiff drivers make a hunk header name the class
or function instead of starting at an arbitrary line. **The driver is built into git; choosing it is not.** git
does not pick a driver from a file name, so `*.cs` with no `diff` attribute keeps the default header — the type
name, not the member:

```sh
git init probe && cd probe
printf '* text=auto eol=lf\n' > .gitattributes
printf 'internal sealed class Greeter\n{\n    public string Greet()\n    {\n        return "hi";\n    }\n}\n' \
  > Program.cs
git add -A && git commit -qm one
printf 'internal sealed class Greeter\n{\n    public string Greet()\n    {\n        return "hello";\n    }\n}\n' \
  > Program.cs                       # the one edit: inside the method body
git check-attr text eol diff -- Program.cs
git diff --unified=0 | grep '^@@'
```

Expected: `text: auto`, `eol: lf`, `diff: unspecified`, and one hunk headed
`@@ -5 +5 @@ internal sealed class Greeter`. Write `.gitattributes` with `*.cs text diff=csharp` added, commit
**that** too — an uncommitted attribute file appears in the diff as a hunk of its own — make the same edit, and
the same two commands answer `text: set`, `eol: lf`, `diff: csharp` and
`@@ -5 +5 @@ public string Greet()`. That line is not one of the per-extension repeats above: it sets `diff`, not
`eol`, and naming it is all the configuration the built-in driver needs.

### Migrating a repository that already has mixed endings

One commit, containing only `git add --renormalize .` (the working tree converges as files are next checked out
or edited). Nothing else goes in that commit: a diff that is nothing but line endings is only reviewable as
exactly that, and only when it is alone.

### Verify

```powershell
git ls-files --eol                          # i/lf for text, i/-text for binaries
git check-attr text eol diff -- Program.cs  # text: set, eol: lf, diff: csharp
```

The `diff: csharp` answer needs that attribute: with only the default the same command prints `diff: unspecified`,
which is the driver being built in and not being chosen.

Neither of these fixes it instead: setting `core.autocrlf` per machine is the cause, not the fix; and an
`.editorconfig` `end_of_line` entry tells an editor what to insert, and changes nothing about what git stores or
checks out — a repository with only that still has a per-machine working tree.

That is the whole truth about git, and it is only about git. **A second consumer reads `.editorconfig` and decides
from it what the checked-out bytes should be** — for .NET, Roslyn reads `end_of_line` and never reads
`.gitattributes`. So a repository can follow this section exactly and still have a toolchain that believes the
opposite about the same file, and where warnings are errors the symptom is a build with findings in it and no
defect anywhere. Where this section decides the endings, `.editorconfig` states the same decision; the .NET side
of that pair, with its measurement, is dotnet.md §1.2.
