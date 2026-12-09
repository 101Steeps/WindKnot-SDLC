[CmdletBinding()]
param(
    [string]$Source,
    [string]$InstallRoot = (Join-Path $env:LOCALAPPDATA 'WindKnot'),
    [switch]$NoUserPath
)

$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($Source)) {
    $Source = Split-Path -Parent $PSScriptRoot
}
$sourceRoot = (Resolve-Path -LiteralPath $Source).ProviderPath
$git = (Get-Command git -CommandType Application | Select-Object -First 1).Source
$insideSource = & $git -C $sourceRoot rev-parse --is-inside-work-tree 2>$null
if ($LASTEXITCODE -ne 0 -or $insideSource -ne 'true') {
    throw 'Source must identify a persistent WindKnot Git checkout.'
}
$install = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($InstallRoot)
if (Test-Path -LiteralPath $install) {
    throw 'The WindKnot install directory already exists. Choose a fresh directory and keep the old state.'
}
$ancestor = Split-Path -Parent $install
while (-not (Test-Path -LiteralPath $ancestor)) {
    $ancestor = Split-Path -Parent $ancestor
}
$previousPreference = $ErrorActionPreference
try {
    $ErrorActionPreference = 'Continue'
    $gitLocation = & $git -C $ancestor rev-parse --is-inside-work-tree --is-inside-git-dir 2>$null
} finally {
    $ErrorActionPreference = $previousPreference
}
if ($gitLocation -contains 'true') {
    throw 'Install WindKnot outside Git checkouts so its runtime and private state remain isolated.'
}
$pythonLauncher = (Get-Command py -CommandType Application | Select-Object -First 1).Source
& $pythonLauncher -3.14 -B -E -s -c 'import sys; sys.exit(sys.version_info[:2] != (3, 14))'
if ($LASTEXITCODE -ne 0) {
    throw 'WindKnot requires Python 3.14.'
}

$staging = Join-Path (Split-Path -Parent $install) ('.windknot-install-' + [Guid]::NewGuid().ToString('N'))
$bin = Join-Path $staging 'bin'
New-Item -ItemType Directory -Path $bin | Out-Null
foreach ($name in @('windknot.cmd', 'windknot_runtime.py', 'windknot_store.py', 'lite_mission.py', 'pragmatic_admission.py')) {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination $bin
}
$qualificationRuntime = Join-Path $bin 'qualification-runtime'
New-Item -ItemType Directory -Path $qualificationRuntime | Out-Null
foreach ($name in @('windknot_verification.py', 'lite_hybrid.py', 'lite_literal_acceptance.py',
        'lite_mission.py', 'lite_opencode_consumer.py', 'lite_opencode_github.py',
        'lite_opencode_policy.py', 'lite_opencode_workflow.py', 'lite_profiles.py',
        'lite_usage.py', 'lite_codex_usage.py', 'lite_usage_primitives.py',
        'pragmatic_admission.py', 'windknot_store.py')) {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination $qualificationRuntime
}
$configuration = @{ schema = 1; source = $sourceRoot } | ConvertTo-Json
[IO.File]::WriteAllText((Join-Path $staging 'install.json'), $configuration)
[IO.Directory]::Move($staging, $install)

$commandPath = Join-Path $install 'bin'
if ($commandPath -notin ($env:Path -split ';')) {
    $env:Path = $commandPath + ';' + $env:Path
}
if (-not $NoUserPath) {
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if ($commandPath -notin ($userPath -split ';')) {
        [Environment]::SetEnvironmentVariable('Path', ("$commandPath;$userPath").TrimEnd(';'), 'User')
    }
}
Write-Output 'WindKnot installed. Run windknot status for the selected runtime and blockers.'
