<#
.SYNOPSIS
Adds a `windknot` command to PowerShell that opens the WindKnot terminal UI from WSL.

.DESCRIPTION
`windknot` with no arguments opens the terminal UI for the WSL installation. Any
arguments are passed to that installation's `windknot` command, for example
`windknot run-status <issue-url> --candidate <commit>`. The function is written
between marker lines in the current user's PowerShell profile; running the script
again replaces it, and -Remove deletes it. The profile is backed up first.

The function takes precedence over an older Windows `windknot.cmd` on PATH within
PowerShell; that command remains available as `windknot.cmd`.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$InstallRoot,
    [string]$Distro = 'Ubuntu',
    [string]$Runtime,
    [string]$ProfilePath = $PROFILE.CurrentUserAllHosts,
    [switch]$Remove,
    [switch]$PrintOnly
)
$ErrorActionPreference = 'Stop'
if (-not $InstallRoot.StartsWith('/')) { throw 'InstallRoot must be an absolute path inside WSL.' }
if ($Runtime -and -not $Runtime.StartsWith('/')) { throw 'Runtime must be an absolute path inside WSL.' }
$begin = '# >>> windknot terminal >>>'
$end = '# <<< windknot terminal <<<'

function Quote([string]$value) { "'" + $value.Replace("'", "''") + "'" }

$launcher = "$InstallRoot/bin/windknot"
$ui = if ($Runtime) {
    "@('python3', '-B', '-E', '-s', $(Quote $Runtime), 'tui', '--install-root', $(Quote $InstallRoot))"
} else {
    "@($(Quote $launcher))"
}
$block = @"
$begin
function windknot {
    `$command = if (`$args.Count -eq 0) { $ui } else { @($(Quote $launcher)) + `$args }
    & wsl.exe -d $(Quote $Distro) --cd ~ --exec @command
}
$end
"@

if ($PrintOnly) { $block; return }

$existing = if (Test-Path -LiteralPath $ProfilePath) { Get-Content -LiteralPath $ProfilePath -Raw } else { '' }
if ($null -eq $existing) { $existing = '' }
$pattern = '(?s)\r?\n?' + [regex]::Escape($begin) + '.*?' + [regex]::Escape($end) + '\r?\n?'
$updated = [regex]::Replace($existing, $pattern, "`n").TrimEnd()
if (-not $Remove) { $updated = ($updated + "`n`n" + $block).TrimStart() }

if (Test-Path -LiteralPath $ProfilePath) {
    Copy-Item -LiteralPath $ProfilePath -Destination ($ProfilePath + '.windknot-backup') -Force
} else {
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $ProfilePath) | Out-Null
}
Set-Content -LiteralPath $ProfilePath -Value ($updated + "`n") -Encoding UTF8
if ($Remove) { "Removed the windknot command from $ProfilePath" }
else { "Added the windknot command to $ProfilePath. Open a new PowerShell window and type: windknot" }
