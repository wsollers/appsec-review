#requires -Version 5.1
<#
.SYNOPSIS
Pre-Dagster Windows host intake orchestrator with explicit operator flags.
.DESCRIPTION
Prepares and verifies host prerequisites BEFORE launching a review in Dagster:
- Upkeep first only when space is short, and only once it was set up with run-upkeep.ps1
  -Schedule; otherwise its hourly task does what is outstanding after the review
- Safe WSL recycling (refuses if an active Dagster review run is STARTED or if
  other non-Docker WSL distros such as lean-work are running on the host)
- WSL keepalive (sleep infinity) + narrow mTLS context sync (127.0.0.1 + WSL IP)
- docker-windows + appsec-build-offline private network + CodeQL/MSVC image check
- APPSEC_COPILOT_HOME login verification (enforcing ExpectedGitHubLogin) and
  APPSEC_XBOX_PUSH_TOKEN check
- WSL Dagster stack start/reload + code-location -> docker-windows mTLS check
- Optional review launch via scripts/review-start.sh (--compiler-target msvc)
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$WslDistro,
    [string]$WslCheckout = '~/projects/appsec-review',
    [string]$DataRoot = 'D:\docker-windows',
    [string]$ContextName = 'windows-codeql',
    [string]$OfflineNetwork = 'appsec-build-offline',
    [string]$WindowsImage = 'audit-codeql-windows:custom-2.27.0',
    [string]$ExpectedGitHubLogin = 'william-sollers_xbox',
    [int]$TlsPort = 2376,
    [switch]$RecycleWsl,
    [switch]$FullWslShutdown,
    [switch]$EnsureDockerWindows,
    [switch]$RefreshMtlsContext,
    [switch]$StartDagster,
    [switch]$ReloadDagster,
    [switch]$VerifyPushToken,
    [switch]$VerifyCopilotAuth,
    [switch]$LaunchReview,
    [switch]$DryRun,
    [switch]$NoProbe,
    [string]$Profile = 'copilot-prod-neon',
    [string]$CompilerTarget = 'msvc',
    [string]$Target = '',
    [string]$Product = '',
    [string]$RunId = '',
    [string]$ReceiptPath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Ensure-WslKeepalive {
    param(
        [Parameter(Mandatory = $true)][string]$Distro,
        [string]$OwnerAccount = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    )
    # Task Scheduler owns wsl.exe so its lifetime never depends on the session that ran this script.
    $taskName = 'AppSec-Review-WSL-Keepalive'
    $keepaliveArgs = "-d $Distro -- sleep infinity"
    $task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    if (-not $task -or $task.Actions[0].Arguments -ne $keepaliveArgs) {
        $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\wsl.exe" -Argument $keepaliveArgs
        $principal = New-ScheduledTaskPrincipal -UserId $OwnerAccount -LogonType S4U -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 `
            -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew -StartWhenAvailable `
            -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
        Register-ScheduledTask -TaskName $taskName -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) `
            -Principal $principal -Settings $settings -Force | Out-Null
    }
    Start-ScheduledTask -TaskName $taskName
    for ($i = 0; $i -lt 15; $i++) {
        if ((Get-ScheduledTask -TaskName $taskName).State -eq 'Running') { return }
        Start-Sleep -Seconds 1
    }
    $result = (Get-ScheduledTaskInfo -TaskName $taskName).LastTaskResult
    throw "WSL keepalive task '$taskName' is not running (LastTaskResult=$result)"
}

function Invoke-NativeCapture {
    param([Parameter(Mandatory = $true)][string]$FilePath, [string[]]$Arguments = @())
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = @(& $FilePath @Arguments 2>$null)
        return [pscustomobject]@{ ExitCode = $LASTEXITCODE; Lines = $out; Text = ($out -join "`n").Trim() }
    } finally {
        $ErrorActionPreference = $prev
    }
}

function Invoke-WslBash {
    param([Parameter(Mandatory = $true)][string]$Script)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        # Windows PowerShell ends piped text with CRLF; the trailing comment absorbs that CR
        # so it never becomes part of the last command's final argument.
        $payload = ($Script -replace "`r", '') + "`n#"
        $all = @($payload | wsl.exe -d $WslDistro -- bash -e 2>&1)
        $exitCode = $LASTEXITCODE
        $err = @($all | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] } | ForEach-Object { $_.ToString() })
        $out = @($all | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] })
        return [pscustomobject]@{
            ExitCode = $exitCode; Lines = $out; Text = ($out -join "`n").Trim(); ErrorText = ($err -join "`n").Trim()
        }
    } finally {
        $ErrorActionPreference = $prev
    }
}

function Test-SpaceIsShort {
    # The limit of the host readiness check, for the system drive and the drive with the WSL disk file.
    $wsl = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss\*' |
        Where-Object { $_.DistributionName -eq $WslDistro }
    $free = @($env:SystemDrive, ($wsl.BasePath -replace '^\\\\\?\\', '')) |
        ForEach-Object { (Get-PSDrive -Name $_.Substring(0, 1)).Free } | Sort-Object | Select-Object -First 1
    $check = Invoke-WslBash -Script @"
cd $WslCheckout
. scripts/lib/common.sh
python="`$(ops_find_python)"
cd deploy/dagster/bin
"`$python" -B -c 'import ops_readiness; print(ops_readiness.windows_drive_warning($free) is not None)'
"@
    if ($check.ExitCode -ne 0) { throw "exit code $($check.ExitCode): $(($check.ErrorText.Trim() -split '\r?\n')[-1])" }
    $check.Text -eq 'True'
}

$startedUtc = [DateTime]::UtcNow
$steps = [System.Collections.Generic.List[object]]::new()
$docker = 'C:\Program Files\Docker\Docker\resources\bin\docker.exe'
$pipe   = 'npipe:////./pipe/docker_windows'

function Add-StepRecord([string]$Name, [string]$Status, [string]$Detail) {
    $steps.Add([ordered]@{
        step = $Name; status = $Status; detail = $Detail; timestamp_utc = [DateTime]::UtcNow.ToString('o')
    })
    Write-Host ("[windows-review-intake] [{0}] {1}: {2}" -f $Status, $Name, $Detail)
}

# 0. A pass can take hours, so it comes first only when space is short; the hourly task does the rest.
# That task is also the owner's standing approval to delete.
$upkeepTask = Get-ScheduledTask -TaskName 'AppSec-Review-Upkeep' -ErrorAction SilentlyContinue
$spaceIsShort = $false
$whyNot = 'space is not short'
if ($upkeepTask -and -not $DryRun.IsPresent) {
    if ($upkeepTask.State -eq 'Running' -and (Test-Path -LiteralPath (Join-Path $env:LOCALAPPDATA 'AppSecReview\upkeep\restarting'))) {
        throw "The task 'AppSec-Review-Upkeep' is compacting the WSL disk, so WSL is off. Start the review when it is done."
    }
    try { $spaceIsShort = Test-SpaceIsShort } catch { $whyNot = "the free space could not be checked ($_)" }
}
if (-not $upkeepTask) {
    Add-StepRecord 'run-upkeep' 'SKIPPED' 'not set up on this host; see docs/operations/run-archive-and-disk-upkeep.md'
} elseif ($DryRun.IsPresent) {
    Add-StepRecord 'run-upkeep' 'DRY_RUN' 'would archive finished runs and compact the WSL disk if space is short'
} elseif (-not $spaceIsShort) {
    Add-StepRecord 'run-upkeep' 'SKIPPED' "$whyNot; outstanding upkeep will be done after this review"
} else {
    $projects = $WslCheckout -replace '/[^/]+/?$', ''
    $restarted = @{}
    $unclear = ''
    if ($RunId) {
        # The run goes on, so its data has to stay. The ID may also be that of a new run, which -Except refuses.
        $places = if ($Product) { "runs/$Product/$RunId" } else { "runs/$RunId runs/*/$RunId" }
        $known = Invoke-WslBash -Script @"
cd $WslCheckout
for place in $places; do if [ -e "`$place" ]; then echo "`$place"; fi; done
"@
        $found = @($known.Text -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        if ($known.ExitCode -ne 0) {
            $unclear = "it could not be checked whether run $RunId exists (exit code $($known.ExitCode): $($known.ErrorText))"
        } elseif ($found.Count -gt 1) {
            $unclear = "run $RunId exists more than once ($($found -join ', ')); name the right one with -Product"
        } elseif ($found) {
            $restarted.Except = "$($WslCheckout.TrimEnd('/') -replace '^.*/', '')/$($found[0] -replace '^runs/', '')"
        }
    }
    if ($unclear) {
        Add-StepRecord 'run-upkeep' 'WARNING' "$unclear. No upkeep was done, although space is short"
    } else {
        Write-Host ('[windows-review-intake] WAITING FOR SPACE: the disk is nearly full, so finished runs are archived and ' +
            'the WSL disk is compacted first. This can take hours; the review starts afterwards by itself.')
        & (Join-Path $PSScriptRoot 'run-upkeep.ps1') -Apply -Unattended -Distro $WslDistro -Projects $projects @restarted
        # A refusal or failure leaves the host usable, so the review may still start.
        $upkeepStatus = switch ($LASTEXITCODE) { 0 { 'OK' } 3 { 'SKIPPED' } default { 'WARNING' } }
        Add-StepRecord 'run-upkeep' $upkeepStatus "run-upkeep.ps1 ended with exit code $LASTEXITCODE"
    }
}

# 1. Safe WSL recycle or wake + keepalive.
if ($RecycleWsl.IsPresent) {
    # Refuse if other non-Docker distros (e.g. lean-work) are running when FullWslShutdown is requested.
    $runningRaw = Invoke-NativeCapture -FilePath 'wsl.exe' -Arguments @('--list', '--running', '--quiet')
    $runningDistros = @($runningRaw.Lines | ForEach-Object { ($_ -replace "`0", '').Trim() } | Where-Object { $_ -ne '' })
    $foreignDistros = @($runningDistros | Where-Object { $_ -ne $WslDistro -and $_ -notlike 'docker-desktop*' })
    if ($FullWslShutdown.IsPresent -and $foreignDistros.Count -gt 0) {
        throw "Refusing -FullWslShutdown while other WSL distros are running on this host: $($foreignDistros -join ', '). Omit -FullWslShutdown to recycle only '$WslDistro'."
    }

    if ($runningDistros -contains $WslDistro) {
        # Refuse if a Dagster run is STARTED, and require clean lifecycle stop!
        # scripts/stack-stop.sh runs ops.py stack-stop -> guard_active_runs across all non-terminal states!
        $guardStop = @"
set -euo pipefail
cd $WslCheckout
if docker ps --format '{{.Names}}' 2>/dev/null | grep -q '^appsec-review-dagster-wsl-'; then
    bash scripts/stack-stop.sh
fi
"@
        $stopRes = Invoke-WslBash -Script $guardStop
        if ($stopRes.ExitCode -ne 0) {
            throw "Refusing -RecycleWsl: scripts/stack-stop.sh refused or failed (exit $($stopRes.ExitCode)): $($stopRes.Text)"
        }
    }

    if ($FullWslShutdown.IsPresent) {
        $null = Invoke-NativeCapture -FilePath 'wsl.exe' -Arguments @('--shutdown')
        $recycleMode = 'wsl --shutdown'
    } else {
        $null = Invoke-NativeCapture -FilePath 'wsl.exe' -Arguments @('--terminate', $WslDistro)
        $recycleMode = "wsl --terminate $WslDistro"
    }
    Start-Sleep -Seconds 3
    $null = Invoke-NativeCapture -FilePath 'wsl.exe' -Arguments @('-d', $WslDistro, '--', 'true')
    Ensure-WslKeepalive -Distro $WslDistro
    Add-StepRecord -Name 'recycle_wsl' -Status 'SUCCEEDED' -Detail "Recycled via '$recycleMode' and started keepalive for '$WslDistro'"
} else {
    $null = Invoke-NativeCapture -FilePath 'wsl.exe' -Arguments @('-d', $WslDistro, '--', 'true')
    Ensure-WslKeepalive -Distro $WslDistro
    Add-StepRecord -Name 'wake_wsl' -Status 'SUCCEEDED' -Detail "Confirmed '$WslDistro' is responsive with keepalive active"
}

$routeRes = Invoke-NativeCapture -FilePath 'wsl.exe' -Arguments @('-d', $WslDistro, '--', 'ip', 'route', 'show', 'default')
$routeLine = if ($routeRes.Lines.Count -gt 0) { [string]$routeRes.Lines[0] } else { '' }
$wslGatewayIp = if ($routeLine -match 'via\s+(\d+\.\d+\.\d+\.\d+)') { $Matches[1] } else { '' }
if ($wslGatewayIp -notmatch '^\d+\.\d+\.\d+\.\d+$') {
    throw "Could not determine WSL host gateway IP from '$WslDistro' (route='$routeLine')."
}

# 2. Ensure docker-windows + narrow mTLS context + offline private network.
$needMtlsRefresh = $RefreshMtlsContext.IsPresent -or $RecycleWsl.IsPresent
$daemonCfgPath = Join-Path $DataRoot 'config\daemon.json'
if (-not $needMtlsRefresh -and $EnsureDockerWindows.IsPresent) {
    if (-not (Test-Path -LiteralPath $daemonCfgPath -PathType Leaf)) {
        $needMtlsRefresh = $true
    } else {
        $cfgDoc = Get-Content -LiteralPath $daemonCfgPath -Raw | ConvertFrom-Json
        if ($cfgDoc.hosts -notcontains "tcp://${wslGatewayIp}:$TlsPort" -or $cfgDoc.hosts -contains "tcp://0.0.0.0:$TlsPort") {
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
    if ($svc.Status -ne 'Running') { Start-Service -Name 'docker-windows' }
    $osRes = Invoke-NativeCapture -FilePath $docker -Arguments @('-H', $pipe, 'info', '--format', '{{.OSType}}')
    if ($osRes.ExitCode -ne 0 -or $osRes.Text -ne 'windows') { throw "docker-windows is not healthy (OSType='$($osRes.Text)')" }
    $drvRes = Invoke-NativeCapture -FilePath $docker -Arguments @('-H', $pipe, 'network', 'inspect', $OfflineNetwork, '--format', '{{.Driver}}')
    if ($drvRes.ExitCode -ne 0 -or $drvRes.Text -notin @('private', 'internal')) {
        throw "Offline network '$OfflineNetwork' missing or invalid driver '$($drvRes.Text)'"
    }
    Add-StepRecord -Name 'ensure_docker_windows' -Status 'SUCCEEDED' -Detail "docker-windows running; network '$OfflineNetwork' driver='$($drvRes.Text)'"
}

# 3. Verify Windows CodeQL / MSVC container image when named.
if (-not [string]::IsNullOrWhiteSpace($WindowsImage)) {
    $imgRes = Invoke-NativeCapture -FilePath $docker -Arguments @('-H', $pipe, 'image', 'inspect', $WindowsImage, '--format', '{{.Id}}')
    if ($imgRes.ExitCode -ne 0 -or [string]::IsNullOrWhiteSpace($imgRes.Text)) {
        throw "Windows container image '$WindowsImage' is missing on docker-windows"
    }
    Add-StepRecord -Name 'verify_windows_image' -Status 'SUCCEEDED' -Detail "$WindowsImage -> $($imgRes.Text)"
}

# 4. Verify APPSEC_XBOX_PUSH_TOKEN and APPSEC_COPILOT_HOME account.
if ($VerifyPushToken.IsPresent) {
    $tokRes = Invoke-WslBash -Script @"
set -euo pipefail
cd $WslCheckout
val=`$(sed -n 's/^APPSEC_XBOX_PUSH_TOKEN=//p' deploy/dagster/.env 2>/dev/null | tr -d '"' | tr -d "'" | head -n 1 || true)
test -n "`$val"
"@
    if ($tokRes.ExitCode -ne 0) {
        throw "APPSEC_XBOX_PUSH_TOKEN is missing or empty in $WslCheckout/deploy/dagster/.env"
    }
    Add-StepRecord -Name 'verify_push_token' -Status 'SUCCEEDED' -Detail 'APPSEC_XBOX_PUSH_TOKEN is non-empty in deploy/dagster/.env'
}

if ($VerifyCopilotAuth.IsPresent) {
    $authRes = Invoke-WslBash -Script @"
set -euo pipefail
cd $WslCheckout
cop_home=`$(sed -n 's/^APPSEC_COPILOT_HOME=//p' deploy/dagster/.env 2>/dev/null | tr -d '"' | tr -d "'" | head -n 1 || true)
if [ -z "`$cop_home" ]; then
    cop_home="`$HOME/.config/appsec-review/copilot"
fi
eval cop_home="`$cop_home"
if [ ! -d "`$cop_home" ]; then
    echo "MISSING_DIR:`$cop_home"
    exit 1
fi
# Copilot CLI stores authenticated user metadata in config.json / hosts.json / apps.json inside APPSEC_COPILOT_HOME
non_log_files=`$(find "`$cop_home" -maxdepth 3 -type f ! -path "*/logs/*" | wc -l)
if [ "`$non_log_files" -eq 0 ]; then
    echo "NO_AUTH_FILES:`$cop_home"
    exit 2
fi
if [ -n '$ExpectedGitHubLogin' ]; then
    if ! grep -Rqi --exclude-dir=logs '$ExpectedGitHubLogin' "`$cop_home" 2>/dev/null; then
        echo "ACCOUNT_MISMATCH:`$cop_home"
        exit 3
    fi
fi
echo "OK:`$cop_home"
"@
    if ($authRes.ExitCode -ne 0) {
        throw "Copilot authentication check failed in APPSEC_COPILOT_HOME (expected '$ExpectedGitHubLogin', detail='$($authRes.Text)')"
    }
    Add-StepRecord -Name 'verify_copilot_auth' -Status 'SUCCEEDED' -Detail "Verified Copilot auth for '$ExpectedGitHubLogin' ($($authRes.Text))"
}

# 5. Start or reload WSL Dagster stack and verify code-location -> docker-windows mTLS reachability.
if ($StartDagster.IsPresent -and $ReloadDagster.IsPresent) {
    throw 'Pass either -StartDagster or -ReloadDagster, not both.'
}
if ($StartDagster.IsPresent -or $ReloadDagster.IsPresent) {
    $lifecycleVerb = if ($StartDagster.IsPresent) { 'start' } else { 'reload' }
    $stackRes = Invoke-WslBash -Script @"
set -euo pipefail
cd $WslCheckout
.venv/bin/python deploy/dagster/bin/lifecycle.py $lifecycleVerb
docker exec appsec-review-dagster-wsl-code-location-1 docker --context $ContextName info --format '{{.OSType}}'
"@
    if ($stackRes.ExitCode -ne 0) {
        throw "Dagster lifecycle $lifecycleVerb or code-location mTLS check failed"
    }
    Add-StepRecord -Name "dagster_$lifecycleVerb" -Status 'SUCCEEDED' -Detail "Stack healthy and code-location verified mTLS to '$ContextName'"
}

# 6. Optional review launch via scripts/review-start.sh (--compiler-target msvc).
$launchOutput = ''
if ($LaunchReview.IsPresent) {
    if ([string]::IsNullOrWhiteSpace($Target)) {
        throw '-Target is required when -LaunchReview is set.'
    }
    $extraFlags = [System.Collections.Generic.List[string]]::new()
    if (-not [string]::IsNullOrWhiteSpace($CompilerTarget)) {
        $extraFlags.Add("--compiler-target '$CompilerTarget'")
    }
    if (-not [string]::IsNullOrWhiteSpace($RunId)) {
        $extraFlags.Add("--run-id '$RunId'")
    }
    if ($NoProbe.IsPresent) {
        $extraFlags.Add('--no-probe')
    }
    if ($DryRun.IsPresent) {
        $extraFlags.Add('--dry-run')
    }
    $flagStr = $extraFlags -join ' '
    $prodExport = if (-not [string]::IsNullOrWhiteSpace($Product)) { "export APPSEC_REVIEW_PRODUCT='$Product'" } else { ':' }
    $launchRes = Invoke-WslBash -Script @"
set -euo pipefail
cd $WslCheckout
$prodExport
bash scripts/review-start.sh --profile '$Profile' --target '$Target' $flagStr
"@
    $launchOutput = $launchRes.Text
    if ($launchRes.ExitCode -ne 0) {
        throw "scripts/review-start.sh failed ($($launchRes.ExitCode)): $launchOutput $($launchRes.ErrorText)"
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
    compiler_target = $CompilerTarget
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
