<#
.SYNOPSIS
Write a finished review run's reports without the findings an active risk exception covers.
.DESCRIPTION
Delegates to `python -m appsec_review.reporting exceptions`. No review job, model or container runs, and
the run directory is only read. See docs/operations/risk-exceptions.md.

Works from any current directory. Exit status: 0 success, 2 usage or input error.
.PARAMETER Run
Run id (looked up in -RunsDir) or a run directory.
.PARAMETER Exceptions
File with a [risk_exceptions] table, for example data\local-exclusions.toml.
.PARAMETER AsOf
The date (YYYY-MM-DD) on which expiry is decided.
.PARAMETER RunsDir
Directory holding run directories (default: <repo>\runs).
.PARAMETER OutputDir
New or empty directory outside the run (default: <repo>\runs\reports\<run-id>-exceptions-<as-of>).
.PARAMETER Wsl
Run the bash twin inside WSL. A run made by the Linux stack needs this: Windows cannot follow its links.
.PARAMETER Distro
WSL distribution for -Wsl (default: the one the checkout or the run lies in, else Ubuntu-24.04).
.PARAMETER Help
Show this help.
.EXAMPLE
scripts\apply-risk-exceptions.ps1 -Run 2026-10-21-0007 -Exceptions data\local-exclusions.toml -AsOf 2026-11-02
#>
[CmdletBinding()]
param(
    [string]$Run,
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
Usage: scripts\apply-risk-exceptions.ps1 -Run <run-id|run-dir> -Exceptions <toml> -AsOf <YYYY-MM-DD> [options]

Write a finished run's reports without the findings an active risk exception covers.

  -Run <id|dir>        run id (looked up in -RunsDir) or a run directory   (required)
  -Exceptions <toml>   file with a [risk_exceptions] table                 (required)
  -AsOf <YYYY-MM-DD>   the date on which expiry is decided                 (required)
  -RunsDir <dir>       directory holding run directories (default: <repo>\runs)
  -OutputDir <dir>     new or empty directory outside the run
                       (default: <repo>\runs\reports\<run-id>-exceptions-<as-of>)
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
if (-not $Exceptions) { Stop-Filter '-Exceptions is required' }
if (-not (Test-Path -LiteralPath $Exceptions -PathType Leaf)) { Stop-Filter "'$Exceptions' is not a file" }
if ($AsOf -notmatch '^[0-9]{4}-[0-9]{2}-[0-9]{2}$') { Stop-Filter '-AsOf must be a date such as 2026-01-31' }

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$Repo = (Resolve-Path -LiteralPath (Join-Path $ScriptDir '..')).ProviderPath
if (-not $RunsDir) { $RunsDir = Join-Path $Repo 'runs' }

if ($Wsl) {
    . (Join-Path (Join-Path $ScriptDir 'lib') 'common.ps1')
    $places = @($Repo, $Run, $RunsDir) | Where-Object { $_ -match '^\\\\wsl(\.localhost|\$)\\[^\\]+\\' }
    if (-not $Distro) { $Distro = if ($places) { (@($places)[0] -split '\\')[3] } else { 'Ubuntu-24.04' } }
    $paths = @{ Exceptions = $Exceptions; RunsDir = $RunsDir }
    if (Test-Path -LiteralPath (Join-Path $Run 'data') -PathType Container) { $paths['Run'] = $Run }
    if ($OutputDir) { $paths['OutputDir'] = $OutputDir }
    foreach ($name in @($paths.Keys)) {
        $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($paths[$name])
        $paths[$name] = ConvertTo-WslPath -Distro $Distro -Path $full
    }
    $twin = ConvertTo-WslPath -Distro $Distro -Path (Join-Path $ScriptDir 'apply-risk-exceptions.sh')
    $arguments = @('--run', $(if ($paths.ContainsKey('Run')) { $paths['Run'] } else { $Run }),
        '--runs-dir', $paths['RunsDir'], '--exceptions', $paths['Exceptions'], '--as-of', $AsOf)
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
if (-not $OutputDir) { $OutputDir = Join-Path (Join-Path (Join-Path $Repo 'runs') 'reports') "$RunId-exceptions-$AsOf" }

$arguments = $PythonPrefix + @('-m', 'appsec_review.reporting', 'exceptions', '--run', $RunDir,
    '--exceptions', $Exceptions, '--as-of', $AsOf, '--output-dir', $OutputDir)
$ErrorActionPreference = 'Continue'
& $PythonExe @arguments
exit $LASTEXITCODE
