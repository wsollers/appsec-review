<#
.SYNOPSIS
Read the public fix commits of the supported libraries and pin what they changed.
.DESCRIPTION
Delegates to `python -m appsec_review.library_reachability.fix_commit_refresh`. This goes online: it asks osv.dev by CVE id
and clones the libraries' own public repositories. It always asks for every CVE of every supported library and reads no run,
so nothing about a reviewed product leaves the machine. See docs/operations/job_library_reachability.md.

Works from any current directory. Exit status: 0 success, 2 usage or input error.
.PARAMETER FeedsRoot
Synced vulnerability feeds (default: <repo>\data\feeds).
.PARAMETER CacheDir
Clones and answers, about 1.2 GB (default: <repo>\data\caches\library-fix-commits).
.PARAMETER Output
File to write (default: the pinned file that the library check reads).
.PARAMETER Library
Only these libraries, for a trial; needs -Output. Separate several with commas.
.PARAMETER Offline
Use only what the cache holds.
.PARAMETER Help
Show this help.
.EXAMPLE
scripts\refresh-library-fix-commits.ps1
.EXAMPLE
scripts\refresh-library-fix-commits.ps1 -Library zlib,libpng -Output trial.jsonl
#>
[CmdletBinding()]
param(
    [string]$FeedsRoot,
    [string]$CacheDir,
    [string]$Output,
    [string[]]$Library = @(),
    [switch]$Offline,
    [switch]$Help
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if ($Help) {
    @"
Usage: scripts\refresh-library-fix-commits.ps1 [options]

Read the public fix commits of the supported libraries and pin what they changed.

Options:
  -FeedsRoot <dir>     synced vulnerability feeds (default: <repo>\data\feeds)
  -CacheDir <dir>      clones and answers, about 1.2 GB (default: <repo>\data\caches\library-fix-commits)
  -Output <file>       file to write (default: the pinned file that the library check reads)
  -Library <name,...>  only these libraries, for a trial; needs -Output
  -Offline             use only what the cache holds
  -Help                show this help

Environment: APPSEC_PYTHON selects the Python 3.11+ interpreter.
"@
    exit 0
}

$Repo = (Resolve-Path -LiteralPath (Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) '..')).ProviderPath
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
if (-not $PythonExe) {
    [Console]::Error.WriteLine('refresh-library-fix-commits: no Python interpreter found; set APPSEC_PYTHON')
    exit 2
}
$env:PYTHONPATH = if ($env:PYTHONPATH) { (Join-Path $Repo 'src') + [IO.Path]::PathSeparator + $env:PYTHONPATH } else { Join-Path $Repo 'src' }
$env:PYTHONDONTWRITEBYTECODE = '1'

$arguments = $PythonPrefix + @('-m', 'appsec_review.library_reachability.fix_commit_refresh')
if ($FeedsRoot) { $arguments += @('--feeds-root', $FeedsRoot) }
if ($CacheDir) { $arguments += @('--cache-dir', $CacheDir) }
if ($Output) { $arguments += @('--output', $Output) }
# powershell -File passes "a,b" as one string, so the commas are split here as well.
$arguments += @($Library -split ',' | Where-Object { $_ } | ForEach-Object { '--library'; $_.Trim() })
if ($Offline) { $arguments += '--offline' }
$ErrorActionPreference = 'Continue'
& $PythonExe @arguments
exit $LASTEXITCODE
