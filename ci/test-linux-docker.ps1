#!/usr/bin/env pwsh
<#
.SYNOPSIS
    Runs the suite's LINUX leg locally, in the same image CI's Linux leg runs in.

.DESCRIPTION
    Builds ci/Dockerfile.test and runs its entrypoint against this working tree, which does what ci.yml
    does: copy the tree into the container, build, then `xvfb-run -a dotnet test -c Release`. One
    definition of the Linux environment — the file — and two callers.

    What it is for: the parts of the suite only Linux can execute — a POSIX pty that hands Ctrl+C to
    the app, and keepassxc-cli's clipboard under Xvfb. What it is NOT: the whole gate. The Windows leg
    still runs on Windows (its desktop clipboard, its console), macOS stays the advisory workflow, and
    this gates nothing.

.EXAMPLE
    ./ci/test-linux-docker.ps1                              # the whole Linux leg
    ./ci/test-linux-docker.ps1 -Filter ConsentKeystroke     # fast inner loop: one class
    ./ci/test-linux-docker.ps1 -Shell                       # inside the image, to debug the image
#>
param(
    [string]$Filter,                       # passed through as `dotnet test --filter`
    [switch]$Shell,
    [string]$ImageName = "keepassxc-mcp-test:local"
)
$ErrorActionPreference = 'Stop'

$here = $PSScriptRoot
$repo = Split-Path -Parent $PSScriptRoot
# One SDK pin for every leg: global.json is the source, and the image tag is built from it. The image's
# entrypoint then refuses to run if the two disagree, so a half-bump cannot pass unnoticed.
$sdk = (Get-Content (Join-Path $repo 'global.json') -Raw | ConvertFrom-Json).sdk.version
if (-not $sdk) { throw "no sdk.version in $repo/global.json — the image tag is taken from it" }
# The ISO week is the deps-layer cache key (see the ARG in the Dockerfile): a week's runs reuse it, a new
# week re-resolves apt, so the local run sees the same keepassxc-cli refresh CI sees.
$bust = '{0}-W{1}' -f [Globalization.ISOWeek]::GetYear((Get-Date)), [Globalization.ISOWeek]::GetWeekOfYear((Get-Date))

# Build context is ci/ only — the repo is mounted, never baked in.
docker build -f (Join-Path $here 'Dockerfile.test') -t $ImageName `
    --build-arg "DOTNET_VERSION=$sdk" --build-arg "CACHE_BUST=$bust" $here
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# --init: the reader/orphan-guard tests wait on children, and a bare PID 1 does not reap them.
# /src is read-only and the entrypoint copies out of it, so nothing here touches host bin/obj.
# The nuget volume only makes repeat runs quicker; it is not part of what is being tested.
$src = $repo -replace '\\', '/'
$run = @('run', '--init', '--rm', '-v', "${src}:/src:ro", '-v', 'kpxc-mcp-nuget:/root/.nuget/packages')
if ($Shell) {
    & docker @($run + @('-it', '--entrypoint', '/bin/sh', $ImageName))
} else {
    if ($Filter) { $run += @($ImageName, '--filter', "FullyQualifiedName~$Filter") } else { $run += $ImageName }
    & docker @run
}
exit $LASTEXITCODE
