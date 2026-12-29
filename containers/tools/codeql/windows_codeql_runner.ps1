#requires -Version 5.1
param([string]$RequestPath = 'C:\scratch\request.json')

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Write-AtomicJson {
    param([string]$Path, [object]$Data)
    $tmp = "$Path.tmp.$PID"
    $json = ConvertTo-Json -InputObject $Data -Depth 10
    [System.IO.File]::WriteAllText($tmp, $json, [System.Text.UTF8Encoding]::new($false))
    Move-Item -LiteralPath $tmp -Destination $Path -Force
}

function Stop-ProcessTreeById {
    param([int]$ProcessId)
    if ($ProcessId -gt 0) {
        & "$env:SystemRoot\System32\taskkill.exe" /PID $ProcessId /T /F *> $null
    }
}

function Get-TailLines {
    param([string]$Path, [int]$Count = 20)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return @() }
    try { return @(Get-Content -LiteralPath $Path -Tail $Count -ErrorAction SilentlyContinue | ForEach-Object { [string]$_ }) }
    catch { return @() }
}

function Find-VcVars64 {
    param([string]$Mode, [string]$ExplicitPath)
    if ($Mode -eq 'none') { return '' }
    if ($Mode -eq 'explicit') {
        if ([string]::IsNullOrWhiteSpace($ExplicitPath) -or -not (Test-Path -LiteralPath $ExplicitPath -PathType Leaf)) {
            throw "Explicit vcvars64.bat path does not exist: '$ExplicitPath'"
        }
        return (Resolve-Path -LiteralPath $ExplicitPath).ProviderPath
    }
    $candidates = @(
        'C:\BuildTools\VC\Auxiliary\Build\vcvars64.bat',
        'C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvars64.bat',
        'C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat',
        'C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat',
        'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat'
    )
    foreach ($c in $candidates) { if (Test-Path -LiteralPath $c -PathType Leaf) { return $c } }
    throw "vcvars_mode='auto' requested, but no vcvars64.bat was found inside container."
}

$scratch = 'C:\scratch'
$logsDir = Join-Path $scratch 'logs'
$tempDir = Join-Path $scratch 'temp'
$dbDir = Join-Path $scratch 'codeql-db'
$artifactsOutDir = Join-Path $scratch 'artifacts'
$progressPath = Join-Path $scratch 'progress.json'
$resultPath = Join-Path $scratch 'result.json'
foreach ($dir in @($logsDir, $tempDir, $artifactsOutDir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }

$mappedDrives = [System.Collections.Generic.List[string]]::new()
$startedUtc = [DateTime]::UtcNow

try {
    if (-not (Test-Path -LiteralPath $RequestPath -PathType Leaf)) { throw "Missing request: $RequestPath" }
    $request = [System.IO.File]::ReadAllText($RequestPath, [System.Text.UTF8Encoding]::new($false, $true)) | ConvertFrom-Json
    if ($request.schema -cne 'appsec-review/windows-codeql-build-request/1') { throw "Unsupported schema: $($request.schema)" }

    # Materialize any single staged build script into C:\mounts\drive_<x>\... before subst mapping.
    if ($request.PSObject.Properties.Name -contains 'staged_scripts' -and $null -ne $request.staged_scripts) {
        foreach ($item in $request.staged_scripts) {
            $guestPath = [string]$item.guest_path
            if (-not $guestPath.StartsWith('C:\mounts\', [System.StringComparison]::OrdinalIgnoreCase) -or $guestPath.Contains('..')) {
                throw "Unsafe staged_script guest_path: $guestPath"
            }
            $parentDir = Split-Path -Parent $guestPath
            if ($parentDir) { New-Item -ItemType Directory -Force -Path $parentDir | Out-Null }
            $rawBytes = [System.Convert]::FromBase64String([string]$item.content_b64)
            [System.IO.File]::WriteAllBytes($guestPath, $rawBytes)
        }
    }

    if ($null -ne $request.drive_mappings) {
        foreach ($prop in $request.drive_mappings.PSObject.Properties) {
            $dl = ([string]$prop.Name).Trim().TrimEnd(':').ToUpperInvariant()
            $mt = [string]$prop.Value
            if ($dl -cnotmatch '^[D-Z]$') { throw "Invalid drive letter '$dl'" }
            if (-not (Test-Path -LiteralPath $mt -PathType Container)) { throw "Mount target missing: $mt" }
            & "$env:SystemRoot\System32\subst.exe" "${dl}:" $mt
            if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath "${dl}:\")) { throw "subst ${dl}: -> $mt failed" }
            $mappedDrives.Add($dl)
        }
    }

    $codeqlExe = if ($request.PSObject.Properties.Name -contains 'codeql_executable' -and $request.codeql_executable) { [string]$request.codeql_executable } else { 'C:\codeql\codeql.exe' }
    if (-not (Test-Path -LiteralPath $codeqlExe -PathType Leaf)) { throw "CodeQL CLI missing: '$codeqlExe'" }
    $prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try { $verLines = @(& $codeqlExe version --format=json 2>$null) } finally { $ErrorActionPreference = $prevEap }
    if ($LASTEXITCODE -ne 0) { throw "codeql version --format=json failed ($LASTEXITCODE)" }
    $verDoc = ($verLines -join "`n") | ConvertFrom-Json
    $actualVersion = ([string]$verDoc.version).Trim()
    $expectedVersion = if ($request.expected_codeql_version) { [string]$request.expected_codeql_version } else { '2.27.0' }
    if ($actualVersion -ne $expectedVersion) { throw "CodeQL version mismatch: expected '$expectedVersion', got '$actualVersion'" }

    $sourceRoot = [string]$request.source_root
    if (-not (Test-Path -LiteralPath $sourceRoot -PathType Container)) { throw "source_root missing in container: $sourceRoot" }
    $workingDir = if ($request.working_directory) { [string]$request.working_directory } else { $sourceRoot }
    if (-not (Test-Path -LiteralPath $workingDir -PathType Container)) { throw "working_directory missing in container: $workingDir" }
    $buildScript = [string]$request.build_script
    if (-not [System.IO.Path]::IsPathRooted($buildScript)) { $buildScript = Join-Path $workingDir $buildScript }
    if (-not (Test-Path -LiteralPath $buildScript -PathType Leaf)) { throw "build_script missing in container: $buildScript" }

    $artifactDirs = @()
    if ($request.PSObject.Properties.Name -contains 'artifact_directories' -and $null -ne $request.artifact_directories) {
        foreach ($ad in $request.artifact_directories) {
            $artifactDirs += $(if ([System.IO.Path]::IsPathRooted([string]$ad)) { [string]$ad } else { Join-Path $sourceRoot ([string]$ad) })
        }
    }
    $preSnapshot = @{}
    foreach ($adPath in $artifactDirs) {
        if (Test-Path -LiteralPath $adPath -PathType Container) {
            foreach ($f in Get-ChildItem -LiteralPath $adPath -Recurse -File -Include '*.exe','*.dll','*.pdb' -ErrorAction SilentlyContinue) {
                $preSnapshot[$f.FullName.ToLowerInvariant()] = "$($f.Length):$($f.LastWriteTimeUtc.Ticks)"
            }
        }
    }

    $vcvarsMode = if ($request.vcvars_mode) { [string]$request.vcvars_mode } else { 'none' }
    $vcvarsExplicit = if ($request.PSObject.Properties.Name -contains 'vcvars_path') { [string]$request.vcvars_path } else { '' }
    $vcvarsResolved = Find-VcVars64 -Mode $vcvarsMode -ExplicitPath $vcvarsExplicit
    $maxJobs = if ($request.PSObject.Properties.Name -contains 'max_parallel_compile_jobs') { [int]$request.max_parallel_compile_jobs } else { 0 }

    $cmdLines = [System.Collections.Generic.List[string]]::new()
    $cmdLines.Add('@echo off')
    $cmdLines.Add('setlocal EnableExtensions')
    $cmdLines.Add("set `"TEMP=$tempDir`"")
    $cmdLines.Add("set `"TMP=$tempDir`"")
    $cmdLines.Add('set "MSBUILDDISABLENODEREUSE=1"')
    $cmdLines.Add('set "UseSharedCompilation=false"')
    $cmdLines.Add('set "DOTNET_CLI_DO_NOT_USE_MSBUILD_SERVER=1"')
    if ($maxJobs -gt 0) {
        $cmdLines.Add("set `"CL_MPCount=$maxJobs`"")
        $cmdLines.Add("set `"CMAKE_BUILD_PARALLEL_LEVEL=$maxJobs`"")
    }
    if (-not [string]::IsNullOrWhiteSpace($vcvarsResolved)) {
        $cmdLines.Add("call `"$vcvarsResolved`"")
        $cmdLines.Add('if errorlevel 1 exit /b %ERRORLEVEL%')
    }
    if ($null -ne $request.environment) {
        foreach ($envProp in $request.environment.PSObject.Properties) {
            $ek = [string]$envProp.Name; $ev = [string]$envProp.Value
            if ($ek -cmatch '^[A-Za-z_][A-Za-z0-9_]{0,127}$') { $cmdLines.Add("set `"$ek=$ev`"") }
        }
    }
    if ($workingDir -match '^([A-Za-z]:)') { $cmdLines.Add($Matches[1]) }
    $cmdLines.Add("cd /d `"$workingDir`"")
    $cmdLines.Add('if errorlevel 1 exit /b %ERRORLEVEL%')

    $argTokens = [System.Collections.Generic.List[string]]::new()
    if ($null -ne $request.arguments) {
        foreach ($a in $request.arguments) {
            $s = [string]$a
            if ($s -match '[\s"]') { $argTokens.Add("`"$($s.Replace('"', '\"'))`"") } else { $argTokens.Add($s) }
        }
    }
    $argSuffix = if ($argTokens.Count -gt 0) { ' ' + ($argTokens -join ' ') } else { '' }
    if ($buildScript.ToLowerInvariant().EndsWith('.ps1')) {
        $psExe = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
        $cmdLines.Add("`"$psExe`" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$buildScript`"$argSuffix")
    } else {
        $cmdLines.Add("call `"$buildScript`"$argSuffix")
    }
    $cmdLines.Add('exit /b %ERRORLEVEL%')
    $trampolinePath = Join-Path $scratch 'invoke-build.cmd'
    [System.IO.File]::WriteAllLines($trampolinePath, $cmdLines, [System.Text.Encoding]::ASCII)

    if ($request.PSObject.Properties.Name -contains 'clean_command' -and -not [string]::IsNullOrWhiteSpace([string]$request.clean_command)) {
        $cleanCmdPath = Join-Path $scratch 'invoke-clean.cmd'
        $cleanLines = @('@echo off','setlocal EnableExtensions',$(if ($workingDir -match '^([A-Za-z]:)') { $Matches[1] } else { '' }),"cd /d `"$workingDir`"",[string]$request.clean_command,'exit /b %ERRORLEVEL%') | Where-Object { $_ -ne '' }
        [System.IO.File]::WriteAllLines($cleanCmdPath, $cleanLines, [System.Text.Encoding]::ASCII)
        $cleanProc = Start-Process -FilePath "$env:SystemRoot\System32\cmd.exe" -ArgumentList @('/d','/c',$cleanCmdPath) `
            -NoNewWindow -PassThru -RedirectStandardOutput (Join-Path $logsDir 'clean.stdout.log') -RedirectStandardError (Join-Path $logsDir 'clean.stderr.log')
        # PowerShell 5.1 requires caching .Handle immediately so .ExitCode is populated.
        $null = $cleanProc.Handle
        $cleanProc.WaitForExit()
        if ($null -eq $cleanProc.ExitCode -or [int]$cleanProc.ExitCode -ne 0) {
            throw "Pre-capture clean_command failed ($($cleanProc.ExitCode))"
        }
    }

    $language = if ($request.language) { [string]$request.language } else { 'cpp' }
    $threads = if ($request.PSObject.Properties.Name -contains 'threads') { [int]$request.threads } else { 0 }
    $ramMb = if ($request.PSObject.Properties.Name -contains 'ram_mb') { [int]$request.ram_mb } else { 0 }
    $timeoutSec = if ($request.PSObject.Properties.Name -contains 'timeout_seconds' -and [int]$request.timeout_seconds -gt 0) { [int]$request.timeout_seconds } else { 14400 }
    $stallSec = if ($request.PSObject.Properties.Name -contains 'stall_timeout_seconds' -and [int]$request.stall_timeout_seconds -gt 0) { [int]$request.stall_timeout_seconds } else { 1800 }

    $createArgs = [System.Collections.Generic.List[string]]::new()
    foreach ($x in @('database','create',$dbDir,"--language=$language","--source-root=$sourceRoot",'--overwrite')) { $createArgs.Add($x) }
    if ($threads -gt 0) { $createArgs.Add("--threads=$threads") }
    if ($ramMb -gt 0) { $createArgs.Add("--ram=$ramMb") }
    $createArgs.Add("--command=$trampolinePath")

    $stdoutLog = Join-Path $logsDir 'codeql-create.stdout.log'
    $stderrLog = Join-Path $logsDir 'codeql-create.stderr.log'
    $proc = Start-Process -FilePath $codeqlExe -ArgumentList $createArgs -WorkingDirectory $workingDir `
        -NoNewWindow -PassThru -RedirectStandardOutput $stdoutLog -RedirectStandardError $stderrLog
    # PowerShell 5.1: cache .Handle before polling WaitForExit(ms) so .ExitCode is never $null!
    $null = $proc.Handle

    $compilationStarted = $false; $firstCompilerUtc = $null; $lastActivityUtc = [DateTime]::UtcNow
    $lastTrapScanUtc = [DateTime]::MinValue
    $trapCount = 0; $lastTrapCount = 0; $lastCpuTotal = [double]0.0; $timedOut = $false; $stalled = $false
    $trapRoot = Join-Path $dbDir "trap\$language"

    try {
        while (-not $proc.WaitForExit(5000)) {
            $now = [DateTime]::UtcNow
            $elapsed = ($now - $startedUtc).TotalSeconds
            $compilerProcs = @(Get-Process -ErrorAction SilentlyContinue | Where-Object {
                $_.Id -ne $PID -and $_.ProcessName -match '^(cl|clang-cl|link|lld-link|msbuild|bam|ninja|cmake|extractor|codeql)$'
            })
            $nonCodeql = @($compilerProcs | Where-Object { $_.ProcessName -notmatch '^codeql$' })
            $cpuSum = 0.0
            foreach ($cp in $compilerProcs) { try { $cpuSum += [double]$cp.CPU } catch {} }

            # Recount trap files at most every 15s via lightweight EnumerateFiles (no FileInfo objects).
            if ((($now - $lastTrapScanUtc).TotalSeconds -ge 15.0) -and (Test-Path -LiteralPath $trapRoot -PathType Container)) {
                $lastTrapScanUtc = $now
                try {
                    $cnt = 0
                    foreach ($ignored in [System.IO.Directory]::EnumerateFiles($trapRoot, '*', [System.IO.SearchOption]::AllDirectories)) {
                        $cnt++
                    }
                    $trapCount = $cnt
                } catch {}
            }

            if (-not $compilationStarted -and ($nonCodeql.Count -gt 0 -or $trapCount -gt 0)) {
                $compilationStarted = $true; $firstCompilerUtc = $now.ToString('o')
            }
            if ($trapCount -ne $lastTrapCount -or [Math]::Abs($cpuSum - $lastCpuTotal) -gt 0.05) {
                $lastActivityUtc = $now; $lastTrapCount = $trapCount; $lastCpuTotal = $cpuSum
            }
            $idleSec = ($now - $lastActivityUtc).TotalSeconds
            $activeNames = @($compilerProcs | Select-Object -ExpandProperty ProcessName -Unique | Sort-Object)
            Write-AtomicJson -Path $progressPath -Data ([ordered]@{
                schema = 'appsec-review/windows-codeql-progress/1'
                build_id = [string]$request.build_id; phase = 'capturing'; codeql_pid = $proc.Id; codeql_version = $actualVersion
                compilation_started = $compilationStarted; first_compiler_observed_at = $firstCompilerUtc
                active_processes = $activeNames; active_compiler_count = $nonCodeql.Count
                trap_file_count = $trapCount
                elapsed_seconds = [Math]::Round($elapsed, 1); seconds_since_last_activity = [Math]::Round($idleSec, 1)
                stdout_tail = @(Get-TailLines -Path $stdoutLog -Count 10); stderr_tail = @(Get-TailLines -Path $stderrLog -Count 10)
            })
            if ($elapsed -ge $timeoutSec) { $timedOut = $true; Stop-ProcessTreeById -ProcessId $proc.Id; break }
            if ($idleSec -ge $stallSec) { $stalled = $true; Stop-ProcessTreeById -ProcessId $proc.Id; break }
        }
        if (-not $timedOut -and -not $stalled) {
            $proc.WaitForExit()
        }
    } finally {
        if (-not $proc.HasExited) { Stop-ProcessTreeById -ProcessId $proc.Id }
    }

    if ($timedOut) { throw "CodeQL build capture timed out after $timeoutSec seconds." }
    if ($stalled) { throw "CodeQL build capture stalled for $stallSec seconds." }
    $finalExitCode = if ($null -eq $proc.ExitCode) { -1 } else { [int]$proc.ExitCode }
    if ($finalExitCode -ne 0) {
        $tail = ((Get-TailLines -Path $stderrLog -Count 25) + (Get-TailLines -Path $stdoutLog -Count 25)) -join "`n"
        throw "codeql database create exited ${finalExitCode}: $tail"
    }

    $dbYml = Join-Path $dbDir 'codeql-database.yml'; $srcZip = Join-Path $dbDir 'src.zip'
    if (-not (Test-Path -LiteralPath $dbYml -PathType Leaf)) { throw "Missing codeql-database.yml" }
    if (-not (Test-Path -LiteralPath $srcZip -PathType Leaf)) { throw "Missing src.zip" }
    if ([System.IO.File]::ReadAllText($dbYml) -notmatch '(?m)^finali[sz]ed:\s*true\s*$') { throw "Database not finalised" }

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $srcArchive = [System.IO.Compression.ZipFile]::OpenRead($srcZip)
    $archivedFileCount = 0
    try { foreach ($entry in $srcArchive.Entries) { if (-not [string]::IsNullOrEmpty($entry.Name)) { $archivedFileCount++ } } }
    finally { $srcArchive.Dispose() }
    $minCompiled = if ($request.PSObject.Properties.Name -contains 'min_compiled_files') { [int]$request.min_compiled_files } else { 1 }
    if ($archivedFileCount -lt $minCompiled) { throw "Archived source file count ($archivedFileCount) < min_compiled_files ($minCompiled)" }

    $harvested = [System.Collections.Generic.List[object]]::new()
    foreach ($adPath in $artifactDirs) {
        if (Test-Path -LiteralPath $adPath -PathType Container) {
            foreach ($f in Get-ChildItem -LiteralPath $adPath -Recurse -File -Include '*.exe','*.dll','*.pdb' -ErrorAction SilentlyContinue) {
                $key = $f.FullName.ToLowerInvariant(); $stamp = "$($f.Length):$($f.LastWriteTimeUtc.Ticks)"
                if ((-not $preSnapshot.ContainsKey($key)) -or ($preSnapshot[$key] -ne $stamp)) {
                    $rel = if ($f.FullName.StartsWith($sourceRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
                        $f.FullName.Substring($sourceRoot.Length).TrimStart('\','/').Replace('\','/')
                    } else { $f.Name }
                    $destPath = Join-Path $artifactsOutDir ($rel.Replace('/', '\'))
                    $dp = Split-Path -Parent $destPath; if ($dp) { New-Item -ItemType Directory -Force -Path $dp | Out-Null }
                    Copy-Item -LiteralPath $f.FullName -Destination $destPath -Force
                    $harvested.Add([ordered]@{
                        relative_path = $rel; artifact_path = "artifacts/$rel"; size_bytes = $f.Length
                        sha256 = (Get-FileHash -LiteralPath $destPath -Algorithm SHA256).Hash.ToLowerInvariant()
                    })
                }
            }
        }
    }

    $resultDoc = [ordered]@{
        schema = 'appsec-review/windows-script-build/1'; status = 'SUCCEEDED'; build_id = [string]$request.build_id
        language = $language; codeql_version = $actualVersion; compilation_started = $true
        archived_source_file_count = $archivedFileCount; database_path = 'codeql-db'
        codeql_database_yml_sha256 = (Get-FileHash -LiteralPath $dbYml -Algorithm SHA256).Hash.ToLowerInvariant()
        src_zip_sha256 = (Get-FileHash -LiteralPath $srcZip -Algorithm SHA256).Hash.ToLowerInvariant()
        src_zip_size_bytes = (Get-Item -LiteralPath $srcZip).Length; artifacts = @($harvested)
        elapsed_seconds = [Math]::Round(([DateTime]::UtcNow - $startedUtc).TotalSeconds, 1); completed_at = [DateTime]::UtcNow.ToString('o')
    }
    Write-AtomicJson -Path $resultPath -Data $resultDoc
    Write-AtomicJson -Path $progressPath -Data ([ordered]@{
        schema = 'appsec-review/windows-codeql-progress/1'; build_id = [string]$request.build_id; phase = 'succeeded'
        codeql_version = $actualVersion; compilation_started = $true; archived_source_file_count = $archivedFileCount
        artifact_count = $harvested.Count; elapsed_seconds = $resultDoc.elapsed_seconds
    })
    exit 0
} catch {
    $errMsg = $_.Exception.Message
    Write-AtomicJson -Path $resultPath -Data ([ordered]@{
        schema = 'appsec-review/windows-script-build/1'; status = 'FAILED'; error = $errMsg
        elapsed_seconds = [Math]::Round(([DateTime]::UtcNow - $startedUtc).TotalSeconds, 1); completed_at = [DateTime]::UtcNow.ToString('o')
    })
    Write-AtomicJson -Path $progressPath -Data ([ordered]@{
        schema = 'appsec-review/windows-codeql-progress/1'; phase = 'failed'; error = $errMsg
        elapsed_seconds = [Math]::Round(([DateTime]::UtcNow - $startedUtc).TotalSeconds, 1)
    })
    [Console]::Error.WriteLine("[windows_codeql_runner] FAILED: $errMsg")
    exit 1
} finally {
    for ($idx = $mappedDrives.Count - 1; $idx -ge 0; $idx--) {
        & "$env:SystemRoot\System32\subst.exe" "$($mappedDrives[$idx]):" /D *> $null
    }
}
