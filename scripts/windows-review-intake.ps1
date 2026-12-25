#requires -Version 5.1
<#
.SYNOPSIS
Pre-Dagster Windows host intake orchestrator with explicit operator flags.
.DESCRIPTION
Prepares and verifies all host-level prerequisites BEFORE launching a review in
Dagster: optional WSL recycling (to reclaim fragmented VmmemWSL RAM and reset HNS),
docker-windows service + appsec-build-offline private network startup, narrow mTLS
context synchronization (127.0.0.1 + current WSL gateway IP), Windows CodeQL/MSVC
image verification, WSL Dagster stack start/reload, Copilot/push-token checks, and
optional review_run.py launch.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$WslDistro,
    [string]$WslCheckout = '~/projects/appsec-review',
    [string]$DataRoot = 'D:\docker-windows',
    [string]$ContextName = 'windows-codeql',
    [string]$OfflineNetwork = 'appsec-build-offline',
    [string]$WindowsImage = 'audit-codeql-windows:custom-2.27.0',
    [int]$TlsPort = 2376,
    [switch]$RecycleWsl,
    [switch]$EnsureDockerWindows,
    [switch]$RefreshMtlsContext,
    [switch]$StartDagster,
    [switch]$ReloadDagster,
    [switch]$VerifyPushToken,
    [switch]$VerifyCopilotAuth,
    [switch]$LaunchReview,
    [switch]$DryRun,
    [string]$Profile = 'copilot-prod-neon',
    [string]$Target = '',
    [string]$Product = '',
    [string]$RunId = '',
    [string]$ReceiptPath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$startedUtc = [DateTime]::UtcNow
$steps = [System.Collections.Generic.List[object]]::new()
$docker = 'C:\Program Files\Docker\Docker\resources\bin\docker.exe'
$pipe   = 'npipe:////./pipe/docker_windows'

function Add-StepRecord([string]$Name, [string]$Status, [string]$Detail) {
    $steps.Add([ordered]@{
        step = $Name
        status = $Status
        detail = $Detail
        timestamp_utc = [DateTime]::UtcNow.ToString('o')
    })
    Write-Host ("[windows-review-intake] [{0}] {1}: {2}" -f $Status, $Name, $Detail)
}

# 1. Optional WSL recycle (stops Dagster cleanly first, runs wsl --shutdown, then wakes distro).
if ($RecycleWsl.IsPresent) {
    $stopCmd = "cd $WslCheckout && if [ -f deploy/dagster/.env ]; then .venv/bin/python deploy/dagster/bin/lifecycle.py stop || true; fi"
    $stopCmd | wsl.exe -d $WslDistro -- bash -e *> $null
    & wsl.exe --shutdown
    Start-Sleep -Seconds 3
    & wsl.exe -d $WslDistro -- true *> $null
    Add-StepRecord -Name 'recycle_wsl' -Status 'SUCCEEDED' -Detail "Stopped stack, ran wsl --shutdown, and woke '$WslDistro'"
} else {
    & wsl.exe -d $WslDistro -- true *> $null
    Add-StepRecord -Name 'wake_wsl' -Status 'SUCCEEDED' -Detail "Confirmed WSL distro '$WslDistro' is responsive"
}

$routeLine = [string](wsl.exe -d $WslDistro -- ip route show default 2>$null | Select-Object -First 1)
$wslGatewayIp = if ($routeLine -match 'via\s+(\d+\.\d+\.\d+\.\d+)') { $Matches[1] } else { '' }
if ($wslGatewayIp -notmatch '^\d+\.\d+\.\d+\.\d+$') {
    throw "Could not determine WSL host gateway IP from '$WslDistro' (route='$routeLine')."
}

# 2. Ensure docker-windows + mTLS context + offline private network.
$needMtlsRefresh = $RefreshMtlsContext.IsPresent -or $RecycleWsl.IsPresent
$daemonCfgPath = Join-Path $DataRoot 'config\daemon.json'
if (-not $needMtlsRefresh -and $EnsureDockerWindows.IsPresent) {
    if (-not (Test-Path -LiteralPath $daemonCfgPath -PathType Leaf)) {
        $needMtlsRefresh = $true
    } else {
        $cfgDoc = Get-Content -LiteralPath $daemonCfgPath -Raw | ConvertFrom-Json
        if ($cfgDoc.hosts -notcontains "tcp://${wslGatewayIp}:$TlsPort") {
            $needMtlsRefresh = $true
        }
    }
}

if ($needMtlsRefresh) {
    $setupScript = Join-Path $PSScriptRoot 'setup-windows-docker-context.ps1'
    if (-not (Test-Path -LiteralPath $setupScript -PathType Leaf)) {
        $setupScript = Join-Path $DataRoot 'scripts\setup-windows-docker-context.ps1'
    }
    & powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass `
        -File $setupScript -WslDistro $WslDistro -ContextName $ContextName `
        -OfflineNetwork $OfflineNetwork -DataRoot $DataRoot -TlsPort $TlsPort
    if ($LASTEXITCODE -ne 0) { throw "setup-windows-docker-context.ps1 failed ($LASTEXITCODE)" }
    Add-StepRecord -Name 'refresh_mtls_context' -Status 'SUCCEEDED' -Detail "Synchronized docker-windows + '$ContextName' on 127.0.0.1 and $wslGatewayIp"
} elseif ($EnsureDockerWindows.IsPresent) {
    $svc = Get-Service -Name 'docker-windows' -ErrorAction Stop
    if ($svc.Status -ne 'Running') {
        Start-Service -Name 'docker-windows'
    }
    $os = (& $docker -H $pipe info --format '{{.OSType}}').Trim()
    if ($LASTEXITCODE -ne 0 -or $os -ne 'windows') { throw "docker-windows is not healthy (OSType='$os')" }
    $drv = (& $docker -H $pipe network inspect $OfflineNetwork --format '{{.Driver}}').Trim()
    if ($LASTEXITCODE -ne 0 -or $drv -notin @('private', 'internal')) {
        throw "Offline network '$OfflineNetwork' missing or invalid driver '$drv'"
    }
    Add-StepRecord -Name 'ensure_docker_windows' -Status 'SUCCEEDED' -Detail "docker-windows running; network '$OfflineNetwork' driver='$drv'"
}

# 3. Verify Windows CodeQL / MSVC container image when named.
if (-not [string]::IsNullOrWhiteSpace($WindowsImage)) {
    $imgId = (& $docker -H $pipe image inspect $WindowsImage --format '{{.Id}}' 2>$null)
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace([string]$imgId)) {
        throw "Windows container image '$WindowsImage' is missing on docker-windows"
    }
    Add-StepRecord -Name 'verify_windows_image' -Status 'SUCCEEDED' -Detail "$WindowsImage -> $($imgId.Trim())"
}

# 4. Verify push token and/or Copilot auth in WSL before starting/launching Dagster.
if ($VerifyPushToken.IsPresent) {
    $tokCheck = @"
set -euo pipefail
cd $WslCheckout
val=`$(sed -n 's/^APPSEC_XBOX_PUSH_TOKEN=//p' deploy/dagster/.env 2>/dev/null | tr -d '"' | tr -d "'" | head -n 1)
if [ -z "`$val" ]; then
    echo "MISSING"
    exit 1
fi
echo "PRESENT"
"@
    $tokOut = ($tokCheck | wsl.exe -d $WslDistro -- bash -e) -join ''
    if ($LASTEXITCODE -ne 0) {
        throw "APPSEC_XBOX_PUSH_TOKEN is missing or empty in $WslCheckout/deploy/dagster/.env"
    }
    Add-StepRecord -Name 'verify_push_token' -Status 'SUCCEEDED' -Detail 'APPSEC_XBOX_PUSH_TOKEN is non-empty in deploy/dagster/.env'
}

if ($VerifyCopilotAuth.IsPresent) {
    $authCheck = @"
set -euo pipefail
cd $WslCheckout
gh auth status >/dev/null 2>&1
"@
    $authCheck | wsl.exe -d $WslDistro -- bash -e
    if ($LASTEXITCODE -ne 0) {
        throw "GitHub CLI (gh auth status) is not authenticated inside WSL '$WslDistro'"
    }
    Add-StepRecord -Name 'verify_copilot_auth' -Status 'SUCCEEDED' -Detail 'gh auth status succeeded in WSL'
}

# 5. Start or reload WSL Dagster stack and verify code-location -> docker-windows mTLS reachability.
if ($StartDagster.IsPresent -and $ReloadDagster.IsPresent) {
    throw 'Pass either -StartDagster or -ReloadDagster, not both.'
}
if ($StartDagster.IsPresent -or $ReloadDagster.IsPresent) {
    $lifecycleVerb = if ($StartDagster.IsPresent) { 'start' } else { 'reload' }
    $stackScript = @"
set -euo pipefail
cd $WslCheckout
.venv/bin/python deploy/dagster/bin/lifecycle.py $lifecycleVerb
docker exec appsec-review-dagster-wsl-code-location-1 docker --context $ContextName info --format '{{.OSType}}'
"@
    $stackOut = ($stackScript | wsl.exe -d $WslDistro -- bash -e) -join "`n"
    if ($LASTEXITCODE -ne 0) {
        throw "Dagster lifecycle $lifecycleVerb or code-location mTLS check failed"
    }
    Add-StepRecord -Name "dagster_$lifecycleVerb" -Status 'SUCCEEDED' -Detail "Stack healthy and code-location verified mTLS to '$ContextName'"
}

# 6. Optional review launch (dry-run or live).
$launchOutput = ''
if ($LaunchReview.IsPresent) {
    if ([string]::IsNullOrWhiteSpace($Target)) {
        throw '-Target is required when -LaunchReview is set.'
    }
    $dryFlag = if ($DryRun.IsPresent) { '--dry-run' } else { '' }
    $runIdArgs = if (-not [string]::IsNullOrWhiteSpace($RunId)) { "--run-id '$RunId'" } else { '' }
    $prodExport = if (-not [string]::IsNullOrWhiteSpace($Product)) { "export APPSEC_REVIEW_PRODUCT='$Product'" } else { ':' }
    $launchCmd = @"
set -euo pipefail
cd $WslCheckout
$prodExport
.venv/bin/python deploy/dagster/bin/review_run.py start --profile '$Profile' --target '$Target' $runIdArgs $dryFlag
"@
    $launchOutput = ($launchCmd | wsl.exe -d $WslDistro -- bash -e) -join "`n"
    if ($LASTEXITCODE -ne 0) {
        throw "review_run.py start failed ($LASTEXITCODE): $launchOutput"
    }
    Add-StepRecord -Name 'launch_review' -Status 'SUCCEEDED' -Detail $(if ($DryRun.IsPresent) { 'Dry-run completed' } else { 'Review launched' })
}

$receipt = [ordered]@{
    schema = 'appsec-review/windows-review-intake/1'
    wsl_distro = $WslDistro
    wsl_gateway_ip = $wslGatewayIp
    docker_context = $ContextName
    offline_network = $OfflineNetwork
    windows_image = $WindowsImage
    steps = @($steps)
    launch_output = $launchOutput
    elapsed_seconds = [Math]::Round(([DateTime]::UtcNow - $startedUtc).TotalSeconds, 1)
    completed_at = [DateTime]::UtcNow.ToString('o')
}
if ([string]::IsNullOrWhiteSpace($ReceiptPath)) {
    $ReceiptPath = Join-Path $DataRoot 'logs\last-intake-receipt.json'
}
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $ReceiptPath) | Out-Null
[System.IO.File]::WriteAllText($ReceiptPath, ($receipt | ConvertTo-Json -Depth 8), [System.Text.UTF8Encoding]::new($false))
Write-Host "[windows-review-intake] Receipt written to $ReceiptPath"
