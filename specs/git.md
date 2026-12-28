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
printf '* text=auto eol=lf\n*.sln text eol=crlf\n' > .gitattributes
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

One extension this probe deliberately leaves alone is `.sh`. A line like `*.sh text eol=lf` under that default
changes nothing for a file git detects as text — measured, the same `i/lf`, the same zero CR bytes, and the only
difference is the `attr/` column, where `text=auto` becomes `text`. What forcing text buys is the case detection
gets wrong. In the same probe:

```sh
printf '#!/bin/sh\0echo a\r\nb\r\n' > weird.sh   # a NUL anywhere: git's sniffing calls this binary
git add -A && rm weird.sh && git checkout -- weird.sh
git ls-files --eol weird.sh                      # i/-text, attr/text=auto eol=lf
tr -dc '\r' < weird.sh | wc -c                   # 2 — the CRLF was stored and came back, shebang included
```

Write `*.sh text eol=lf` into `.gitattributes` and run those three lines again: they answer `attr/text eol=lf`
and **0** — measured both ways, with the attribute present before the `git add` and with it added afterwards and
the file re-added, which re-hashes it under the new attribute and stores it normalized. The `i/-text` label does
not change — the NUL is still in the blob — but the ending was normalized on the way in. That is the one thing a
repeated ending answers that the default does not, apart from surviving a later change of the default itself.

### Writing one

Start with the default and nothing else:

```gitattributes
* text=auto eol=lf
```

Then add a line **only for a format in this repository that needs it**, and put the hazard in the comment above
it. The comment is the part that makes the line maintainable: a reader who does not know why `.sln` is pinned
will delete it. Hazards that recur:

- **A script that gets executed somewhere else.** A CRLF shebang makes the interpreter `/bin/sh\r`, and `execve`
  answers "not found" with an error that never mentions line endings. Measured in a Linux container: exec by path
  exits 127, while the same CRLF file handed to a shell as an argument (`sh build.sh`) or on stdin
  (`curl … | bash`) runs, because to a reader of the file the shebang is a comment line. So the hazard is being
  **executed**, not crossing a machine boundary — and an `eol=lf` default already covers it for a script that is
  text. What a `*.sh` line adds is the forced-text case above, or a repository whose default gives some other
  ending; the comment above the line names which of those it is.
- **A format whose tool rewrites it with fixed endings.** `.sln` is the standing case: Visual Studio writes it
  with CRLF, so pinning it stops a whole-file churn diff. `.cmd`/`.bat` are read by a shell that wants CRLF.
- **A binary format that is committed here.** Declare it `binary` so no merge driver tries to resolve it and
  `git diff` does not print bytes.

Not needed, and usually harmful:

- Pinning `.csproj`/`.vbproj` "because Visual Studio": an SDK-style project file is rewritten by whichever CLI
  touched it last, on whichever OS that ran on. A pin there trades one flip for another.
- Repeating the default per extension. Under `* text=auto eol=lf`, lines like `*.cs text eol=lf` and
  `*.sh text eol=lf` are **no-ops** for anything git detects as text; they read as documentation and behave as
  noise, and they hide the lines that do something. Keep only lines that change the default or name a hazard this
  repository has — the forced-text case above is the one thing a repeated ending does answer.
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
