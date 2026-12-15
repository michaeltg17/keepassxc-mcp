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

if [ ! -f "$SRC/KeePassXCMcp.slnx" ]; then
    echo "no repository at $SRC — mount the working tree read-only:" >&2
    echo "  docker run --init -v \"\$PWD:/src:ro\" <image>" >&2
    exit 2
fi

echo "== environment =="
echo "sdk:          $(dotnet --version)"
echo "keepassxc-cli $(keepassxc-cli --version)"
echo

mkdir -p "$WORK"
tar -C "$SRC" --exclude=./.git --exclude=./wiki --exclude=./TestResults -cf - . | tar -C "$WORK" -xf -
# Drop the host's build output rather than pattern-matching it away in tar: a Windows bin/obj carried
# into a Linux build is exactly the "silently tested a stale binary" trap, and `find` states the
# intent without depending on how this tar version matches exclude patterns.
find "$WORK" -type d \( -name bin -o -name obj \) -prune -exec rm -rf {} +

cd "$WORK"
dotnet build -c Release
xvfb-run -a dotnet test -c Release --no-build "$@"
