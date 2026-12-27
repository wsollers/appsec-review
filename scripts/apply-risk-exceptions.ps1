<#
.SYNOPSIS
Make a finished review run's reports again without the rules and findings you list.
.DESCRIPTION
Delegates to `python -m appsec_review.reporting exceptions`. No review job or model runs, and the run
directory is only read. See docs/operations/risk-exceptions.md. Give at least one of -SuppressRule,
-SuppressFinding and -Exceptions.

Works from any current directory. Exit status: 0 success, 2 usage or input error.
.PARAMETER Run
Run id (looked up in -RunsDir) or a run directory.
.PARAMETER SuppressRule
Rules to leave out wherever they are reported, for example pe.guard_cf. Separate several with commas.
.PARAMETER SuppressFinding
Findings to leave out, by the id shown in a report or tracker. Separate several with commas.
.PARAMETER Exceptions
File with a [risk_exceptions] table, for example data\local-exclusions.toml.
.PARAMETER AsOf
The date (YYYY-MM-DD) on which expiry is decided, for a file with expiry dates (default: the file's
evaluation_date, else the run's date).
.PARAMETER RunsDir
Directory holding run directories (default: <repo>\runs).
.PARAMETER OutputDir
New or empty directory outside the run (default: <repo>\runs\reports\<run-id>-exceptions[-<as-of>]).
.PARAMETER Wsl
Run the bash twin inside WSL. A run made by the Linux stack needs this: Windows cannot follow its links.
.PARAMETER Distro
WSL distribution for -Wsl (default: the one the checkout or the run lies in, else Ubuntu-24.04).
.PARAMETER Help
Show this help.
.EXAMPLE
scripts\apply-risk-exceptions.ps1 -Run 2026-10-21-0007 -SuppressRule pe.guard_cf -SuppressFinding claim-0123abcd
.EXAMPLE
scripts\apply-risk-exceptions.ps1 -Run 2026-10-21-0007 -Exceptions data\local-exclusions.toml
#>
[CmdletBinding()]
param(
    [string]$Run,
    [string[]]$SuppressRule = @(),
    [string[]]$SuppressFinding = @(),
    [string]$Exceptions,
    [string]$AsOf,
    [string]$RunsDir,
    [string]$OutputDir,
    [switch]$Wsl,
    [string]$Distro,
    [switch]$Help
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Show-Usage {
    @"
Usage: scripts\apply-risk-exceptions.ps1 -Run <run-id|run-dir> <what to leave out> [options]

Make a finished run's reports again without the rules and findings you list.

  -Run <id|dir>        run id (looked up in -RunsDir) or a run directory   (required)

What to leave out (at least one; all can be combined):
  -SuppressRule <rule,...>    everything these rules report, e.g. pe.guard_cf
  -SuppressFinding <id,...>   single findings, by the id shown in a report or tracker
  -Exceptions <toml>          a file with a [risk_exceptions] table

Options:
  -AsOf <YYYY-MM-DD>   the date on which expiry is decided, for a file with expiry dates
                       (default: the file's evaluation_date, else the run's date)
  -RunsDir <dir>       directory holding run directories (default: <repo>\runs)
  -OutputDir <dir>     new or empty directory outside the run
                       (default: <repo>\runs\reports\<run-id>-exceptions[-<as-of>])
  -Wsl                 run inside WSL; needed for a run made by the Linux stack
  -Distro <name>       WSL distribution (default: that of the checkout or run, else Ubuntu-24.04)
  -Help                show this help

Environment: APPSEC_PYTHON selects the Python 3.11+ interpreter.
"@
}

function Stop-Filter([string]$Message, [int]$Code = 2) {
    [Console]::Error.WriteLine("apply-risk-exceptions: $Message")
    exit $Code
}

if ($Help) { Show-Usage; exit 0 }
if (-not $Run) { Show-Usage | ForEach-Object { [Console]::Error.WriteLine($_) }; Stop-Filter '-Run is required' }
if (-not ($Exceptions -or $SuppressRule -or $SuppressFinding)) {
    Stop-Filter 'nothing to leave out: give -SuppressRule, -SuppressFinding or -Exceptions'
}
if ($Exceptions -and -not (Test-Path -LiteralPath $Exceptions -PathType Leaf)) { Stop-Filter "'$Exceptions' is not a file" }
if ($AsOf -and $AsOf -notmatch '^[0-9]{4}-[0-9]{2}-[0-9]{2}$') { Stop-Filter '-AsOf must be a date such as 2026-01-31' }

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$Repo = (Resolve-Path -LiteralPath (Join-Path $ScriptDir '..')).ProviderPath
if (-not $RunsDir) { $RunsDir = Join-Path $Repo 'runs' }
# powershell -File passes "a,b" as one string, so the commas are split here as well.
$listed = @($SuppressRule -split ',' | Where-Object { $_ } | ForEach-Object { '--suppress-rule'; $_.Trim() }) +
    @($SuppressFinding -split ',' | Where-Object { $_ } | ForEach-Object { '--suppress-finding'; $_.Trim() })
if ($AsOf) { $listed += @('--as-of', $AsOf) }

if ($Wsl) {
    . (Join-Path (Join-Path $ScriptDir 'lib') 'common.ps1')
    $places = @($Repo, $Run, $RunsDir) | Where-Object { $_ -match '^\\\\wsl(\.localhost|\$)\\[^\\]+\\' }
    if (-not $Distro) { $Distro = if ($places) { (@($places)[0] -split '\\')[3] } else { 'Ubuntu-24.04' } }
    $paths = @{ RunsDir = $RunsDir }
    if ($Exceptions) { $paths['Exceptions'] = $Exceptions }
    if (Test-Path -LiteralPath (Join-Path $Run 'data') -PathType Container) { $paths['Run'] = $Run }
    if ($OutputDir) { $paths['OutputDir'] = $OutputDir }
    foreach ($name in @($paths.Keys)) {
        $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($paths[$name])
        $paths[$name] = ConvertTo-WslPath -Distro $Distro -Path $full
    }
    $twin = ConvertTo-WslPath -Distro $Distro -Path (Join-Path $ScriptDir 'apply-risk-exceptions.sh')
    $arguments = @('--run', $(if ($paths.ContainsKey('Run')) { $paths['Run'] } else { $Run }),
        '--runs-dir', $paths['RunsDir']) + $listed
    if ($Exceptions) { $arguments += @('--exceptions', $paths['Exceptions']) }
    if ($OutputDir) { $arguments += @('--output-dir', $paths['OutputDir']) }
    $ErrorActionPreference = 'Continue'
    & wsl.exe -d $Distro -e bash $twin @arguments
    exit $LASTEXITCODE
}

$PythonExe = $env:APPSEC_PYTHON
$PythonPrefix = @()
if (-not $PythonExe) {
    $venvPython = if ([IO.Path]::DirectorySeparatorChar -eq '\') { Join-Path $Repo '.venv\Scripts\python.exe' } else { Join-Path $Repo '.venv/bin/python' }
    if (Test-Path -LiteralPath $venvPython -PathType Leaf) { $PythonExe = $venvPython }
}
if (-not $PythonExe) {
    foreach ($name in @('python', 'python3')) {
        $found = Get-Command $name -ErrorAction SilentlyContinue
        if ($found -and $found.CommandType -eq 'Application') { $PythonExe = $found.Source; break }
    }
}
if (-not $PythonExe) {
    $launcher = Get-Command 'py' -ErrorAction SilentlyContinue
    if ($launcher) { $PythonExe = $launcher.Source; $PythonPrefix = @('-3') }
}
if (-not $PythonExe) { Stop-Filter 'no Python interpreter found; set APPSEC_PYTHON' }
$env:PYTHONPATH = if ($env:PYTHONPATH) { (Join-Path $Repo 'src') + [IO.Path]::PathSeparator + $env:PYTHONPATH } else { Join-Path $Repo 'src' }
$env:PYTHONDONTWRITEBYTECODE = '1'

if (Test-Path -LiteralPath (Join-Path $Run 'data') -PathType Container) {
    $RunDir = (Resolve-Path -LiteralPath $Run).ProviderPath
} elseif (Test-Path -LiteralPath (Join-Path (Join-Path $RunsDir $Run) 'data') -PathType Container) {
    $RunDir = (Resolve-Path -LiteralPath (Join-Path $RunsDir $Run)).ProviderPath
} else {
    Stop-Filter "run '$Run' not found: neither '$Run\data' nor '$RunsDir\$Run\data' is a directory"
}
$RunId = Split-Path -Leaf $RunDir.TrimEnd('\', '/')
if (-not $OutputDir) { $OutputDir = Join-Path (Join-Path (Join-Path $Repo 'runs') 'reports') "$RunId-exceptions$(if ($AsOf) { "-$AsOf" })" }

$arguments = $PythonPrefix + @('-m', 'appsec_review.reporting', 'exceptions', '--run', $RunDir,
    '--output-dir', $OutputDir) + $listed
if ($Exceptions) { $arguments += @('--exceptions', $Exceptions) }
$ErrorActionPreference = 'Continue'
& $PythonExe @arguments
exit $LASTEXITCODE
