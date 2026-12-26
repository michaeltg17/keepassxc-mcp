#!/bin/sh
# What the Linux container does with your working tree — the SAME commands CI's Linux leg runs, so a
# local run and the gate leg cannot disagree about how the suite is invoked.
#
#   docker run --init -v "<repo>:/src:ro" <image> [extra args → dotnet test]
#
# --init matters: the reader/orphan-guard tests wait on child processes, and a bare PID 1 does not
# reap them.
#
# The tree is COPIED out of /src before building, deliberately:
#  * a build in place would write Linux binaries into the same bin/obj the Windows leg uses, and this
#    repo has already been bitten once by "the next run silently tested a stale binary";
#  * a bind mount's file I/O is slow enough to dominate the build on Docker Desktop.
# So a container run is always cold. That is the same situation a CI checkout has, which is the point.
set -eu

SRC=${SRC:-/src}
WORK=${WORK:-/work}

if [ ! -f "$SRC/KeePassXC.MCP.slnx" ]; then
    echo "no repository at $SRC — mount the working tree read-only:" >&2
    echo "  docker run --init -v \"\$PWD:/src:ro\" <image>" >&2
    exit 2
fi

# The SDK is pinned exactly in global.json, and this image is built from that same number. Say so up
# front if they disagree: a half-bump (workflows moved, image left behind, or the reverse) means the
# Linux leg is compiling with a compiler no other leg uses, and no test in the suite can see that.
PINNED=$(sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$SRC/global.json" | head -n 1)
ACTUAL=$(dotnet --version)
echo "== environment =="
echo "sdk:          $ACTUAL  (global.json pins: ${PINNED:-none})"
echo "keepassxc-cli $(keepassxc-cli --version)"
if [ -n "$PINNED" ] && [ "$ACTUAL" != "$PINNED" ]; then
    echo "ERROR: this image has SDK $ACTUAL but global.json pins $PINNED." >&2
    echo "Rebuild with --build-arg DOTNET_VERSION from global.json (both callers do), or bump the image." >&2
    exit 3
fi
echo

mkdir -p "$WORK"
tar -C "$SRC" --exclude=./.git --exclude=./wiki --exclude=./TestResults -cf - . | tar -C "$WORK" -xf -
# Drop the host's build output rather than pattern-matching it away in tar: a Windows bin/obj carried
# into a Linux build is exactly the "silently tested a stale binary" trap, and `find` states the
# intent without depending on how this tar version matches exclude patterns.
find "$WORK" -type d \( -name bin -o -name obj \) -prune -exec rm -rf {} +
# A Linux checkout of this repo is LF, and since the `.gitattributes` default (`* text=auto eol=lf`, #94)
# so is a Windows one — for any clone made from that commit on. A working tree older than it, or one a tool
# rewrote with CRLF, still arrives here with CR bytes, and then the copy above hands a Linux compiler a tree
# no CI leg builds: the formatter compares the line break it finds in a comment's trivia with
# Environment.NewLine, so a comment at the end of a line inside a multi-line construct is an IDE0055 finding
# on a CRLF copy in a Linux build and clean on both gate legs. Measured: 10 such sites (ClipboardHarness.cs,
# StatusModeTests.cs), same bytes otherwise — after stripping the CRs the same tree builds with 0 errors. This
# is what a Linux checkout does; on CI it matches nothing, and from a fresh clone it matches nothing locally
# either, which is the point of the attribute rather than this line.
find "$WORK" -type f \( -name '*.cs' -o -name '*.csproj' -o -name '*.props' -o -name '*.slnx' \) \
    -exec sed -i 's/\r$//' {} +

cd "$WORK"
dotnet build -c Release
# `--timeout` is the run-level ceiling from #31 (a .NET 11 testing-platform policy, exit code 3 on trip):
# a hung pty or `clip` child ends the run instead of hanging until whatever supervises the container gives
# up. Measured: this leg's test run is 9m 38s on the CI runner and 11m 56s in this same image on a Windows
# desktop host, so 20m is the tighter of those doubled - enough headroom that a slow machine is not a false
# defect, short enough that a hang is a red leg. It is set in the script rather than in ci.yml because the
# script is where this leg's `dotnet test` lives - the same definition serves CI and
# `ci/test-linux-docker.ps1`, and extra args still go through ("$@").
xvfb-run -a dotnet test -c Release --no-build --timeout 20m "$@"
