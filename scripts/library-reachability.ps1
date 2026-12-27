<#
.SYNOPSIS
Find the known vulnerabilities of the libraries in a finished review run and trace who can reach them.
.DESCRIPTION
Delegates to `python -m appsec_review.library_reachability`. No review job or model runs, and the run
directory is only read. See docs/operations/job_library_reachability.md.

Works from any current directory. Exit status: 0 success, 2 usage or input error.
.PARAMETER Run
Run id (looked up in -RunsDir) or a run directory.
.PARAMETER Shipped
Folder with the binaries that ship, and their PDB files if there are any.
.PARAMETER Environment
CVSS 3 environmental metrics of this product, for example CR:H. Separate several with commas.
.PARAMETER FeedsRoot
Synced vulnerability feeds (default: <repo>\data\feeds).
.PARAMETER Releases
Official library sources as <library>\<version>\ (default: <repo>\data\library-releases).
.PARAMETER Signatures
JSON file with more libraries, in the format of signatures.json.
.PARAMETER DeclaredEntryPoints
TOML file with [[declared_entry_points.entries]]: functions that receive input from outside.
.PARAMETER FixCommits
Other result of refresh-library-fix-commits.ps1 than the one in the repository.
.PARAMETER ProgramStore
Whole-program call store. It can only add reachable results.
.PARAMETER CacheDir
Reusable intermediate files (default: <repo>\data\caches\library-reachability).
.PARAMETER Processes
Worker processes at most (default: what the host allows, up to 8).
.PARAMETER MemoryGb
Memory of all workers together (default: 4).
.PARAMETER RunsDir
Directory holding run directories (default: <repo>\runs).
.PARAMETER OutputDir
New or empty directory outside the run (default: <repo>\runs\reports\<run-id>-libraries).
.PARAMETER Wsl
Run the bash twin inside WSL. A run made by the Linux stack needs this: Windows cannot follow its links.
.PARAMETER Distro
WSL distribution for -Wsl (default: the one the checkout or the run lies in, else Ubuntu-24.04).
.PARAMETER Help
Show this help.
.EXAMPLE
scripts\library-reachability.ps1 -Run 2026-10-21-0007 -Wsl
.EXAMPLE
scripts\library-reachability.ps1 -Run 2026-10-21-0007 -Shipped D:\product\release -Environment CR:H,IR:H
#>
[CmdletBinding()]
param(
    [string]$Run,
    [string]$Shipped,
    [string[]]$Environment = @(),
    [string]$FeedsRoot,
    [string]$Releases,
    [string]$Signatures,
    [string]$DeclaredEntryPoints,
    [string]$FixCommits,
    [string]$ProgramStore,
    [string]$CacheDir,
    [int]$Processes = 0,
    [int]$MemoryGb = 0,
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
Usage: scripts\library-reachability.ps1 -Run <run-id|run-dir> [options]

Find the known vulnerabilities of the libraries in a finished run and trace who can reach them.

  -Run <id|dir>        run id (looked up in -RunsDir) or a run directory   (required)

Options:
  -Shipped <dir>       folder with the binaries that ship, and their PDB files if there are any
  -Environment <metric:value,...>   CVSS 3 environmental metrics of this product, e.g. CR:H
  -FeedsRoot <dir>     synced vulnerability feeds (default: <repo>\data\feeds)
  -Releases <dir>      official library sources as <library>\<version>\ (default: <repo>\data\library-releases)
  -Signatures <json>   file with more libraries, in the format of signatures.json
  -DeclaredEntryPoints <toml>   functions that receive input from outside, as [[declared_entry_points.entries]]
  -FixCommits <jsonl>  other result of refresh-library-fix-commits.ps1 than the one in the repository
  -ProgramStore <sqlite>   whole-program call store; it can only add reachable results
  -CacheDir <dir>      reusable intermediate files (default: <repo>\data\caches\library-reachability)
  -Processes <n>       worker processes at most (default: what the host allows, up to 8)
  -MemoryGb <n>        memory of all workers together (default: 4)
  -RunsDir <dir>       directory holding run directories (default: <repo>\runs)
  -OutputDir <dir>     new or empty directory outside the run (default: <repo>\runs\reports\<run-id>-libraries)
  -Wsl                 run inside WSL; needed for a run made by the Linux stack
  -Distro <name>       WSL distribution (default: that of the checkout or run, else Ubuntu-24.04)
  -Help                show this help

Environment: APPSEC_PYTHON selects the Python 3.11+ interpreter.
"@
}

function Stop-Analysis([string]$Message, [int]$Code = 2) {
    [Console]::Error.WriteLine("library-reachability: $Message")
    exit $Code
}

if ($Help) { Show-Usage; exit 0 }
if (-not $Run) { Show-Usage | ForEach-Object { [Console]::Error.WriteLine($_) }; Stop-Analysis '-Run is required' }
if ($Shipped -and -not (Test-Path -LiteralPath $Shipped -PathType Container)) { Stop-Analysis "'$Shipped' is not a directory" }

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$Repo = (Resolve-Path -LiteralPath (Join-Path $ScriptDir '..')).ProviderPath
if (-not $RunsDir) { $RunsDir = Join-Path $Repo 'runs' }
# powershell -File passes "a,b" as one string, so the commas are split here as well.
$listed = @($Environment -split ',' | Where-Object { $_ } | ForEach-Object { '--environment'; $_.Trim() })
if ($Processes) { $listed += @('--processes', "$Processes") }
if ($MemoryGb) { $listed += @('--memory-gb', "$MemoryGb") }
$options = [ordered]@{ '--shipped' = $Shipped; '--feeds-root' = $FeedsRoot; '--releases' = $Releases
    '--signatures' = $Signatures; '--declared-entry-points' = $DeclaredEntryPoints; '--fix-commits' = $FixCommits
    '--program-store' = $ProgramStore; '--cache-dir' = $CacheDir; '--output-dir' = $OutputDir }

if ($Wsl) {
    . (Join-Path (Join-Path $ScriptDir 'lib') 'common.ps1')
    $places = @($Repo, $Run, $RunsDir) | Where-Object { $_ -match '^\\\\wsl(\.localhost|\$)\\[^\\]+\\' }
    if (-not $Distro) { $Distro = if ($places) { (@($places)[0] -split '\\')[3] } else { 'Ubuntu-24.04' } }
    $options['--runs-dir'] = $RunsDir
    $isPath = Test-Path -LiteralPath (Join-Path $Run 'jobs') -PathType Container
    if ($isPath) { $options['--run'] = $Run }
    $arguments = @($(if (-not $isPath) { '--run'; $Run })) + $listed
    foreach ($name in $options.Keys) {
        if (-not $options[$name]) { continue }
        $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($options[$name])
        $arguments += @($name, (ConvertTo-WslPath -Distro $Distro -Path $full))
    }
    $twin = ConvertTo-WslPath -Distro $Distro -Path (Join-Path $ScriptDir 'library-reachability.sh')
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
if (-not $PythonExe) { Stop-Analysis 'no Python interpreter found; set APPSEC_PYTHON' }
$env:PYTHONPATH = if ($env:PYTHONPATH) { (Join-Path $Repo 'src') + [IO.Path]::PathSeparator + $env:PYTHONPATH } else { Join-Path $Repo 'src' }
$env:PYTHONDONTWRITEBYTECODE = '1'

if (Test-Path -LiteralPath (Join-Path $Run 'jobs') -PathType Container) {
    $RunDir = (Resolve-Path -LiteralPath $Run).ProviderPath
} elseif (Test-Path -LiteralPath (Join-Path (Join-Path $RunsDir $Run) 'jobs') -PathType Container) {
    $RunDir = (Resolve-Path -LiteralPath (Join-Path $RunsDir $Run)).ProviderPath
} else {
    Stop-Analysis "run '$Run' not found: neither '$Run\jobs' nor '$RunsDir\$Run\jobs' is a directory"
}
if (-not $OutputDir) {
    $RunId = Split-Path -Leaf $RunDir.TrimEnd('\', '/')
    $options['--output-dir'] = Join-Path (Join-Path (Join-Path $Repo 'runs') 'reports') "$RunId-libraries"
}
$arguments = $PythonPrefix + @('-m', 'appsec_review.library_reachability', '--run', $RunDir) + $listed
foreach ($name in $options.Keys) { if ($options[$name]) { $arguments += @($name, $options[$name]) } }
$ErrorActionPreference = 'Continue'
& $PythonExe @arguments
exit $LASTEXITCODE
