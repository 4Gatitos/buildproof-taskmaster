[CmdletBinding()]
param(
    [string]$RunId = ("demo-{0}-{1}" -f (Get-Date -Format 'yyyyMMdd-HHmmss'), ([guid]::NewGuid().ToString('N').Substring(0, 8)))
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($RunId -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$') {
    throw 'RunId must be 1-128 safe filename characters and cannot contain path separators.'
}

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$python = Join-Path $repoRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $python -PathType Leaf)) {
    throw "Missing .venv. Follow README.md Fresh local setup first."
}

$fixture = Join-Path $repoRoot 'fixtures\F04_stale_readme_command'
$state = Join-Path $repoRoot ".buildproof\$RunId.sqlite3"
$evidence = Join-Path $repoRoot 'evidence'
$workspaceRoot = Join-Path $repoRoot '.buildproof\workspaces'
$common = @(
    '-m', 'buildproof', 'run',
    '--fixture', $fixture,
    '--run-id', $RunId,
    '--state', $state,
    '--evidence', $evidence,
    '--workspace-root', $workspaceRoot,
    '--planner', 'offline'
)

Write-Host "Run ID: $RunId"
Write-Host 'Phase 1/2: execute until the forced post-checkpoint interruption.'
& $python @common --interrupt-after-task 'task_01_req_inventory'
$firstExit = $LASTEXITCODE
if ($firstExit -ne 75) {
    throw "Expected intentional interruption exit 75; observed $firstExit."
}

Write-Host 'Phase 2/2: redelivery resumes the persisted plan without re-running task 1.'
& $python @common
$resumeExit = $LASTEXITCODE
if ($resumeExit -ne 3) {
    throw "Expected final HOLD exit 3 for F04; observed $resumeExit."
}

Write-Host 'Inspecting the verified hash chain.'
& $python -m buildproof inspect --state $state --run-id $RunId
if ($LASTEXITCODE -ne 0) {
    throw "Ledger inspection failed with exit $LASTEXITCODE."
}
