<#
.SYNOPSIS
Prove whether the CodeQL C++ extractor opens header paths of 260 or more characters.
.DESCRIPTION
Builds synthetic sources with nested relative includes, creates a CodeQL database from them and
compares the compiler with the extractor at joined path lengths from 250 to 290. Run it inside a
built Windows CodeQL image; README.md has the command.

Exit 0: every length extracted. Exit 3: the compiler opened every header and the extractor did not.
Exit 4, or any other code: the test is not valid and proves nothing.
.PARAMETER VcVars
Path to vcvars64.bat for the compiler the test uses.
.PARAMETER Work
New folder for the sources and the database. It must not exist.
.PARAMETER ApplyFix
First set LongPathsEnabled and copy extractor.exe.manifest beside extractor.exe. This tries the fix
in a container from an image built without it. On a host it changes the CodeQL folder and a
machine-wide setting, and needs an elevated shell.
#>
#requires -Version 5.1
param(
    [string]$CodeqlDir = 'C:\codeql',
    [Parameter(Mandatory = $true)][string]$VcVars,
    [Parameter(Mandatory = $true)][string]$Work,
    [string]$Drive = 'P:',
    [switch]$ApplyFix
)
$ErrorActionPreference = 'Stop'
$lengths = 250, 259, 260, 261, 270, 275, 290
$extractor = Join-Path $CodeqlDir 'cpp\tools\win64\extractor.exe'
$fsKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem'

if ($ApplyFix) {
    if ((Get-ItemProperty $fsKey).LongPathsEnabled -ne 1) {
        Set-ItemProperty $fsKey -Name LongPathsEnabled -Value 1 -Type DWord
    }
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'extractor.exe.manifest') -Destination "$extractor.manifest" -Force
    # Once the exe has run without a manifest, here or in another container on this host, Windows
    # ignores a manifest added later until the exe has a new timestamp.
    $exe = Get-Item -LiteralPath $extractor
    $readOnly = $exe.IsReadOnly
    $exe.IsReadOnly = $false
    $exe.LastWriteTime = Get-Date
    $exe.IsReadOnly = $readOnly
}
"LongPathsEnabled=$((Get-ItemProperty $fsKey).LongPathsEnabled) manifest=$(Test-Path "$extractor.manifest")"

if (Test-Path $Work) { throw "Work folder already exists: $Work" }
New-Item -ItemType Directory -Force "$Work\m\Projects\Sample\code\a" | Out-Null
& subst.exe $Drive "$Work\m"
if ($LASTEXITCODE -ne 0) { throw "subst $Drive failed" }
try {
    $root = "$Drive\Projects\Sample\code"
    # Level k sits at depth k+1. The extractor also searches every parent includer's
    # directory, so equal depths would let a failed open succeed from an ancestor.
    function DirAt($k) { "lv$k/" + ('s/' * $k) }
    $levels = 6
    foreach ($t in $lengths) {
        $joined = "$root\a\../" + (DirAt 1)
        Set-Content "$root\a\c$t.cpp" "#include `"../$(DirAt 1)n$t.h`"`nint after() { return leaf_fn(); }" -Encoding ascii
        for ($k = 1; $k -lt $levels; $k++) {
            $here = "$root\$((DirAt $k).TrimEnd('/'))"
            New-Item -ItemType Directory -Force $here | Out-Null
            $up = '../' * ($k + 1); $next = DirAt ($k + 1); $file = "n$t.h"
            if ($k + 1 -eq $levels) {
                $pad = $t - ($joined.Length + $up.Length + $next.Length + 2)
                if ($pad -lt 5) { throw "chain too long for $t" }
                $file = ("$t" + ('z' * $pad)).Substring(0, $pad) + '.h'
            }
            Set-Content "$here\n$t.h" "#include `"$up$next$file`"" -Encoding ascii
            $joined += "$up$next"
        }
        $leaf = "$root\$((DirAt $levels).TrimEnd('/'))"
        New-Item -ItemType Directory -Force $leaf | Out-Null
        Set-Content "$leaf\$file" 'inline int leaf_fn(){return 1;}' -Encoding ascii
        if (($joined + $file).Length -ne $t) { throw "length mismatch for $t" }
    }

    $cl = ($lengths | ForEach-Object { "cl /nologo /c /Fo$Work\o.obj $root\a\c$_.cpp >nul 2>&1`r`necho CL c$_ exit=%errorlevel%" }) -join "`r`n"
    Set-Content "$Work\build.cmd" "@echo off`r`ncall `"$VcVars`" >nul`r`ncd /d $root\a`r`n$cl`r`nexit /b 0" -Encoding ascii
    $ErrorActionPreference = 'Continue'
    & "$CodeqlDir\codeql.exe" database create "$Work\db" --language=cpp "--source-root=$root" "--command=$Work\build.cmd" *> "$Work\create.txt"
    $createExit = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    "create exit=$createExit"

    $out = [IO.File]::ReadAllText("$Work\create.txt")
    $logDir = "$Work\db\log\extractor"
    $logs = @(if (Test-Path $logDir) {
        Get-ChildItem $logDir -Recurse -Filter *.log | ForEach-Object { [IO.File]::ReadAllText($_.FullName) }
    })
    $failed = 0; $invalid = $createExit -ne 0
    foreach ($t in $lengths) {
        $log = $logs | Where-Object { $_ -match "\\a\\c$t\.cpp" } | Select-Object -First 1
        $compiler = if ($out -match "CL c$t exit=(\d+)") { $Matches[1] } else { '?' }
        if ($compiler -ne '0' -or -not $log) { $invalid = $true }
        $state = if (-not $log) { 'NO LOG' } elseif ($log -match 'catastrophic error: cannot open') { $failed++; 'FAILED' } else { 'extracted' }
        "len=$t compiler=$compiler extractor=$state"
    }
    # The container is usually removed on exit, so show why the test was invalid now.
    if ($invalid) { Get-Content "$Work\create.txt" -Tail 20 }
} finally {
    & subst.exe $Drive /D
}
if ($invalid) { 'RESULT: INVALID TEST'; exit 4 }
if ($failed) { "RESULT: $failed FAILED"; exit 3 }
'RESULT: ALL EXTRACTED'; exit 0
