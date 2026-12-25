#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$SourceRoot,
    [Parameter(Mandatory = $true)][string]$BuildScript,
    [Parameter(Mandatory = $true)][string]$OutputRoot,
    [string]$BuildId = 'windows-cpp',
    [string[]]$Arguments = @(),
    [string]$WorkingDirectory = '',
    [string]$Language = 'cpp',
    [string]$DockerImage = 'audit-codeql-windows:custom-2.27.0',
    [string]$DockerHost = 'npipe:////./pipe/docker_windows',
    [string]$DockerExecutable = '',
    [ValidateSet('process', 'hyperv')][string]$Isolation = 'process',
    [ValidateSet('none', 'auto', 'explicit')][string]$VcVarsMode = 'none',
    [string]$VcVarsPath = '',
    [string]$CleanCommand = '',
    [hashtable]$Environment = @{},
    [string[]]$ArtifactDirectories = @(),
    [string[]]$MountRoots = @(),
    [int]$Threads = 8,
    [int]$RamMb = 32768,
    [int]$MaxParallelCompileJobs = 8,
    [int]$MinCompiledFiles = 1,
    [int]$TimeoutSeconds = 14400,
    [int]$StallTimeoutSeconds = 1800,
    [int]$MemoryLimitGb = 48,
    [int]$CpuCount = 12
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($BuildId -cnotmatch '^[a-z0-9][a-z0-9_-]{0,62}$') { throw "BuildId '$BuildId' is invalid." }
if ([string]::IsNullOrWhiteSpace($DockerExecutable)) {
    $cmd = Get-Command docker.exe -ErrorAction SilentlyContinue
    if ($cmd) { $DockerExecutable = $cmd.Source }
    elseif (Test-Path 'C:\Program Files\Docker\Docker\resources\bin\docker.exe') { $DockerExecutable = 'C:\Program Files\Docker\Docker\resources\bin\docker.exe' }
    else { throw 'docker.exe not found; supply -DockerExecutable' }
}

$dockerPrefix = if ([string]::IsNullOrWhiteSpace($DockerHost)) { @() } else { @('-H', $DockerHost) }
$osType = (& $DockerExecutable @dockerPrefix info --format '{{.OSType}}').Trim()
if ($LASTEXITCODE -ne 0 -or $osType -ne 'windows') {
    throw "Windows Docker daemon '$DockerHost' is not reachable or not in Windows containers mode."
}
$imageId = (& $DockerExecutable @dockerPrefix image inspect $DockerImage --format '{{.Id}}' 2>$null)
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace([string]$imageId)) {
    throw "Required Windows CodeQL container image '$DockerImage' is not present on '$DockerHost'."
}

$resolvedSourceRoot = (Resolve-Path -LiteralPath $SourceRoot).ProviderPath
$resolvedWorkingDir = if ([string]::IsNullOrWhiteSpace($WorkingDirectory)) { $resolvedSourceRoot } else { (Resolve-Path -LiteralPath $WorkingDirectory).ProviderPath }
$candidateScript = if ([System.IO.Path]::IsPathRooted($BuildScript)) { $BuildScript } else { Join-Path $resolvedWorkingDir $BuildScript }
$resolvedBuildScript = (Resolve-Path -LiteralPath $candidateScript).ProviderPath

New-Item -ItemType Directory -Force -Path $OutputRoot | Out-Null
$resolvedOutputRoot = (Resolve-Path -LiteralPath $OutputRoot).ProviderPath

$pathsToCover = [System.Collections.Generic.List[string]]::new()
$pathsToCover.Add($resolvedSourceRoot)
$pathsToCover.Add($resolvedWorkingDir)
$pathsToCover.Add((Split-Path -Parent $resolvedBuildScript))
foreach ($mr in $MountRoots) { if (-not [string]::IsNullOrWhiteSpace($mr)) { $pathsToCover.Add((Resolve-Path -LiteralPath $mr).ProviderPath) } }
foreach ($ad in $ArtifactDirectories) {
    $adFull = if ([System.IO.Path]::IsPathRooted($ad)) { $ad } else { Join-Path $resolvedSourceRoot $ad }
    if (Test-Path -LiteralPath $adFull) { $pathsToCover.Add((Resolve-Path -LiteralPath $adFull).ProviderPath) }
}

$driveMappings = [ordered]@{}
$bindMounts = [System.Collections.Generic.List[object]]::new()
$seenBindSources = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

foreach ($fullPath in $pathsToCover) {
    if ($fullPath -notmatch '^([A-Za-z]):\\([^\\]+)') {
        throw "Path '$fullPath' must reside inside a subdirectory of a local drive (e.g. D:\Projects\...)."
    }
    $dl = $Matches[1].ToUpperInvariant(); $topSeg = $Matches[2]
    if ($dl -eq 'C') { throw "Source/build path '$fullPath' must be on a non-system data drive (D:..Z:)." }
    $hostTopDir = "${dl}:\${topSeg}"
    $guestDriveRoot = "C:\mounts\drive_$($dl.ToLowerInvariant())"
    $guestTopDir = "$guestDriveRoot\$topSeg"
    $driveMappings[$dl] = $guestDriveRoot
    if ($seenBindSources.Add($hostTopDir)) {
        $bindMounts.Add([pscustomobject]@{ Source = $hostTopDir; Target = $guestTopDir })
    }
}

$envOrdered = [ordered]@{}
foreach ($kv in ($Environment.GetEnumerator() | Sort-Object Name)) { $envOrdered[[string]$kv.Name] = [string]$kv.Value }

$requestDoc = [ordered]@{
    schema = 'appsec-review/windows-codeql-build-request/1'
    build_id = $BuildId; language = $Language; expected_codeql_version = '2.27.0'
    source_root = $resolvedSourceRoot; working_directory = $resolvedWorkingDir; build_script = $resolvedBuildScript
    arguments = @($Arguments); vcvars_mode = $VcVarsMode; vcvars_path = $VcVarsPath
    clean_command = $CleanCommand; environment = $envOrdered; artifact_directories = @($ArtifactDirectories)
    drive_mappings = $driveMappings; threads = $Threads; ram_mb = $RamMb
    max_parallel_compile_jobs = $MaxParallelCompileJobs; min_compiled_files = $MinCompiledFiles
    timeout_seconds = $TimeoutSeconds; stall_timeout_seconds = $StallTimeoutSeconds
}
[System.IO.File]::WriteAllText((Join-Path $resolvedOutputRoot 'request.json'), ($requestDoc | ConvertTo-Json -Depth 10), [System.Text.UTF8Encoding]::new($false))

$containerName = "appsec-wincodeql-$BuildId-$([Guid]::NewGuid().ToString('N').Substring(0, 12))"
$hostProgressPath = Join-Path $resolvedOutputRoot 'host-wrapper.json'
$innerProgressPath = Join-Path $resolvedOutputRoot 'progress.json'
$resultPath = Join-Path $resolvedOutputRoot 'result.json'
Remove-Item -LiteralPath $innerProgressPath, $resultPath -Force -ErrorAction SilentlyContinue

$runArgs = [System.Collections.Generic.List[string]]::new()
foreach ($p in $dockerPrefix) { $runArgs.Add($p) }
foreach ($x in @('run','--rm','--name',$containerName,"--isolation=$Isolation",'--network=none','--storage-opt','size=120G')) { $runArgs.Add($x) }
if ($CpuCount -gt 0) { $runArgs.Add("--cpu-count=$CpuCount") }
if ($MemoryLimitGb -gt 0) { $runArgs.Add("--memory=${MemoryLimitGb}g") }
$runArgs.Add('--mount'); $runArgs.Add("type=bind,source=$resolvedOutputRoot,target=C:\scratch")
foreach ($bm in $bindMounts) { $runArgs.Add('--mount'); $runArgs.Add("type=bind,source=$($bm.Source),target=$($bm.Target)") }
foreach ($x in @($DockerImage,'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe','-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File','C:\appsec\windows_codeql_runner.ps1')) { $runArgs.Add($x) }

$wrapperStdout = Join-Path $resolvedOutputRoot 'docker-run.stdout.log'
$wrapperStderr = Join-Path $resolvedOutputRoot 'docker-run.stderr.log'
$dockerProc = $null

try {
    $dockerProc = Start-Process -FilePath $DockerExecutable -ArgumentList $runArgs `
        -NoNewWindow -PassThru -RedirectStandardOutput $wrapperStdout -RedirectStandardError $wrapperStderr

    $hostMeta = [ordered]@{
        schema = 'appsec-review/windows-codeql-wrapper/1'; build_id = $BuildId
        wrapper_pid = $PID; docker_client_pid = $dockerProc.Id; container_name = $containerName
        docker_image = $DockerImage; docker_image_id = ([string]$imageId).Trim(); docker_host = $DockerHost
        output_root = $resolvedOutputRoot; started_at = [DateTime]::UtcNow.ToString('o')
    }
    [System.IO.File]::WriteAllText($hostProgressPath, ($hostMeta | ConvertTo-Json -Depth 6), [System.Text.UTF8Encoding]::new($false))

    while (-not $dockerProc.WaitForExit(3000)) {
        if (Test-Path -LiteralPath $innerProgressPath -PathType Leaf) {
            try {
                $prog = Get-Content -LiteralPath $innerProgressPath -Raw | ConvertFrom-Json
                Write-Host ("[windows-build-wrapper] [{0}s] phase={1} compiled_started={2} compilers={3} traps={4}" -f `
                    $prog.elapsed_seconds, $prog.phase, $prog.compilation_started, `
                    (($prog.active_processes) -join ','), $prog.trap_file_count)
            } catch {}
        }
    }

    if ($dockerProc.ExitCode -ne 0) {
        $errTail = if (Test-Path -LiteralPath $wrapperStderr) { (Get-Content -LiteralPath $wrapperStderr -Tail 20) -join "`n" } else { '' }
        throw "Container build '$containerName' exited with code $($dockerProc.ExitCode). $errTail"
    }
    if (-not (Test-Path -LiteralPath $resultPath -PathType Leaf)) {
        throw "Container exited 0 but did not produce result.json at $resultPath"
    }
    $finalResult = Get-Content -LiteralPath $resultPath -Raw | ConvertFrom-Json
    if ($finalResult.status -cne 'SUCCEEDED') {
        throw "Container build reported status $($finalResult.status): $($finalResult.error)"
    }
    Write-Host "[windows-build-wrapper] SUCCEEDED: $resultPath (archived_files=$($finalResult.archived_source_file_count), artifacts=$($finalResult.artifacts.Count))"
    exit 0
} finally {
    if ($null -ne $dockerProc -and -not $dockerProc.HasExited) {
        & "$env:SystemRoot\System32\taskkill.exe" /PID $dockerProc.Id /T /F *> $null
    }
    & $DockerExecutable @dockerPrefix rm --force $containerName *> $null
}
