#requires -Version 5.1
<#
.SYNOPSIS
Configure mutual-TLS access from a local WSL2 Dagster checkout to the host's
docker-windows container engine and provision the offline private network.
Binds strictly to 127.0.0.1 and the local WSL host gateway IP (never 0.0.0.0),
and registers an S4U startup task under the distro owner account so WSL wakes
before docker-windows binds its listener after a reboot.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$WslDistro,
    [string]$WslOwnerAccount = '',
    [string]$ContextName = 'windows-codeql',
    [string]$OfflineNetwork = 'appsec-build-offline',
    [string]$OfflineSubnet = '172.29.11.0/24',
    [string]$DataRoot = 'D:\docker-windows',
    [int]$TlsPort = 2376
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$dockerd = 'C:\Program Files\Docker\Docker\resources\dockerd.exe'
$docker  = 'C:\Program Files\Docker\Docker\resources\bin\docker.exe'
if (-not (Test-Path -LiteralPath $dockerd)) { throw "dockerd.exe not found at $dockerd" }

if ([string]::IsNullOrWhiteSpace($WslOwnerAccount)) {
    $WslOwnerAccount = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
}

& wsl.exe -d $WslDistro -- true *> $null
$routeLine = [string](wsl.exe -d $WslDistro -- ip route show default 2>$null | Select-Object -First 1)
$wslGatewayIp = if ($routeLine -match 'via\s+(\d+\.\d+\.\d+\.\d+)') { $Matches[1] } else { '' }
if ($wslGatewayIp -notmatch '^\d+\.\d+\.\d+\.\d+$') {
    throw "Could not determine WSL host gateway IP from distro '$WslDistro' (got '$routeLine')."
}

$tlsDir  = Join-Path $DataRoot 'tls'
$cfgDir  = Join-Path $DataRoot 'config'
$logsDir = Join-Path $DataRoot 'logs'
New-Item -ItemType Directory -Force -Path $tlsDir, $cfgDir, $logsDir | Out-Null

$genScript = @"
set -euo pipefail
work=`$(mktemp -d)
trap 'rm -rf "`$work"' EXIT
cd "`$work"
openssl genrsa -out ca-key.pem 4096 2>/dev/null
openssl req -new -x509 -days 825 -key ca-key.pem -sha256 -subj "/CN=appsec-review-windows-docker-ca" -out ca.pem 2>/dev/null

openssl genrsa -out server-key.pem 4096 2>/dev/null
openssl req -subj "/CN=localhost" -sha256 -new -key server-key.pem -out server.csr 2>/dev/null
cat > extfile.cnf <<EOC
subjectAltName = DNS:localhost,IP:127.0.0.1,IP:$wslGatewayIp
extendedKeyUsage = serverAuth
EOC
openssl x509 -req -days 825 -sha256 -in server.csr -CA ca.pem -CAkey ca-key.pem -CAcreateserial -out server-cert.pem -extfile extfile.cnf 2>/dev/null

openssl genrsa -out key.pem 4096 2>/dev/null
openssl req -subj "/CN=appsec-review-code-location" -new -key key.pem -out client.csr 2>/dev/null
cat > extfile-client.cnf <<EOC
extendedKeyUsage = clientAuth
EOC
openssl x509 -req -days 825 -sha256 -in client.csr -CA ca.pem -CAkey ca-key.pem -CAcreateserial -out cert.pem -extfile extfile-client.cnf 2>/dev/null

mkdir -p "`$HOME/.config/appsec-review/msvc-docker-certs"
chmod 0700 "`$HOME/.config/appsec-review/msvc-docker-certs"
cp ca.pem cert.pem key.pem "`$HOME/.config/appsec-review/msvc-docker-certs/"
chmod 0600 "`$HOME/.config/appsec-review/msvc-docker-certs/"*.pem

python3 -c 'import json,pathlib; print(json.dumps({n: pathlib.Path(n).read_text() for n in ("ca.pem","server-cert.pem","server-key.pem")}))'
"@

$certJson = ($genScript | wsl.exe -d $WslDistro -- bash -e) -join "`n"
$certs = $certJson | ConvertFrom-Json
$srvKeyPath = Join-Path $tlsDir 'server-key.pem'
if (Test-Path -LiteralPath $srvKeyPath) {
    & icacls.exe $srvKeyPath /grant 'Administrators:(F)' *> $null
}
foreach ($name in @('ca.pem', 'server-cert.pem', 'server-key.pem')) {
    [System.IO.File]::WriteAllText((Join-Path $tlsDir $name), [string]$certs.$name, [System.Text.Encoding]::ASCII)
}
& icacls.exe $srvKeyPath /inheritance:r /grant:r 'SYSTEM:(F)' 'Administrators:(F)' *> $null

$ruleName = 'AppSec-Review-Docker-Windows-mTLS'
Remove-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
New-NetFirewallRule -DisplayName $ruleName -Direction Inbound -Profile Any -Protocol TCP -LocalPort $TlsPort `
    -LocalAddress @('127.0.0.1', $wslGatewayIp) -Action Allow | Out-Null

$wslCreator = Get-NetFirewallHyperVVMCreator -ErrorAction SilentlyContinue | Where-Object { $_.FriendlyName -eq 'WSL' } | Select-Object -First 1
if ($wslCreator) {
    Remove-NetFirewallHyperVRule -Name $ruleName -ErrorAction SilentlyContinue
    New-NetFirewallHyperVRule -Name $ruleName -DisplayName $ruleName -Direction Inbound `
        -VMCreatorId $wslCreator.VMCreatorId -Protocol TCP -LocalPorts $TlsPort -Action Allow | Out-Null
}

$pipe = 'npipe:////./pipe/docker_windows'
$allowedBindIps = @('127.0.0.1', $wslGatewayIp)
$daemonCfg = [ordered]@{
    hosts = @($pipe, "tcp://127.0.0.1:$TlsPort", "tcp://${wslGatewayIp}:$TlsPort")
    tls = $true
    tlsverify = $true
    tlscacert = (Join-Path $tlsDir 'ca.pem')
    tlscert = (Join-Path $tlsDir 'server-cert.pem')
    tlscert_wsl_ip = $wslGatewayIp
    tlskey = (Join-Path $tlsDir 'server-key.pem')
    'data-root' = $DataRoot
    pidfile = (Join-Path $DataRoot 'docker.pid')
    'exec-opts' = @('isolation=process')
}
# Note: dockerd rejects unknown keys in daemon.json; remove our tracking comment key before writing!
$daemonCfg.Remove('tlscert_wsl_ip')
$daemonCfgPath = Join-Path $cfgDir 'daemon.json'
[System.IO.File]::WriteAllText($daemonCfgPath, ($daemonCfg | ConvertTo-Json -Depth 5), [System.Text.UTF8Encoding]::new($false))

$svc = Get-Service -Name 'docker-windows' -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -ne 'Stopped') {
    Stop-Service -Name 'docker-windows' -Force
    Start-Sleep -Seconds 2
}
$binPath = "`"$dockerd`" --run-service --service-name docker-windows --config-file `"$daemonCfgPath`""
if ($svc) {
    $cimSvc = Get-CimInstance Win32_Service -Filter "Name='docker-windows'"
    $chg = Invoke-CimMethod -InputObject $cimSvc -MethodName Change -Arguments @{ PathName = $binPath; StartMode = 'Manual' }
    if ($chg.ReturnValue -ne 0) { throw "Win32_Service.Change failed with code $($chg.ReturnValue)" }
} else {
    New-Service -Name 'docker-windows' -BinaryPathName $binPath -DisplayName 'AppSec Review Windows Docker Engine' -StartupType Manual | Out-Null
}

# Register S4U AtStartup scheduled task under $WslOwnerAccount (WSL cannot run as LocalSystem!).
$bootLogPath = Join-Path $logsDir 'boot-startup.log'
$setupScriptSelf = Join-Path $DataRoot 'scripts\setup-windows-docker-context.ps1'
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $setupScriptSelf) | Out-Null
if ($PSCommandPath -and ($PSCommandPath -ne $setupScriptSelf)) {
    Copy-Item -LiteralPath $PSCommandPath -Destination $setupScriptSelf -Force
}

$bootScriptPath = Join-Path $cfgDir 'start-docker-windows-after-wsl.ps1'
$bootScriptBody = @"
Set-StrictMode -Version Latest
`$ErrorActionPreference = 'Stop'
`$logFile = '$bootLogPath'
function Write-BootLog([string]`$msg) {
    `$line = "[{0}] {1}" -f ([DateTime]::UtcNow.ToString('o')), `$msg
    Add-Content -LiteralPath `$logFile -Value `$line -Encoding UTF8
}
try {
    Write-BootLog "Waking WSL distro '$WslDistro' as `$([Security.Principal.WindowsIdentity]::GetCurrent().Name)..."
    & wsl.exe -d '$WslDistro' -- true *> `$null
    `$route = [string](wsl.exe -d '$WslDistro' -- ip route show default 2>`$null | Select-Object -First 1)
    `$gw = if (`$route -match 'via\s+(\d+\.\d+\.\d+\.\d+)') { `$Matches[1] } else { '' }
    if (`$gw -notmatch '^\d+\.\d+\.\d+\.\d+$') {
        throw "WSL gateway IP missing after wake (route='`$route')"
    }
    `$cfgRaw = Get-Content -LiteralPath '$daemonCfgPath' -Raw | ConvertFrom-Json
    `$expectedHost = "tcp://`${gw}:$TlsPort"
    if (`$cfgRaw.hosts -notcontains `$expectedHost) {
        Write-BootLog "WSL gateway IP changed to `$gw; regenerating TLS cert and context via $setupScriptSelf..."
        & powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File '$setupScriptSelf' `
            -WslDistro '$WslDistro' -WslOwnerAccount '$WslOwnerAccount' -ContextName '$ContextName' `
            -OfflineNetwork '$OfflineNetwork' -OfflineSubnet '$OfflineSubnet' -DataRoot '$DataRoot' -TlsPort $TlsPort
        Write-BootLog "Re-provisioned docker-windows for new WSL gateway `$gw."
        exit 0
    }
    Start-Service -Name 'docker-windows'
    Write-BootLog "Started docker-windows cleanly on 127.0.0.1:$TlsPort and `${gw}:$TlsPort."
} catch {
    Write-BootLog "ERROR: `$(`$_.Exception.Message)"
    exit 1
}
"@
[System.IO.File]::WriteAllText($bootScriptPath, $bootScriptBody, [System.Text.UTF8Encoding]::new($false))

$bootTaskName = 'AppSec-Review-Docker-Windows-Boot'
Unregister-ScheduledTask -TaskName $bootTaskName -Confirm:$false -ErrorAction SilentlyContinue
$bootAction = New-ScheduledTaskAction -Execute 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' `
    -Argument "-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$bootScriptPath`""
$bootTrigger = New-ScheduledTaskTrigger -AtStartup
$bootPrincipal = New-ScheduledTaskPrincipal -UserId $WslOwnerAccount -LogonType S4U -RunLevel Highest
Register-ScheduledTask -TaskName $bootTaskName -Action $bootAction -Trigger $bootTrigger -Principal $bootPrincipal -Force | Out-Null

Start-Service -Name 'docker-windows'
for ($i = 0; $i -lt 20; $i++) {
    $prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try { $os = (& $docker -H $pipe info --format '{{.OSType}}' 2>$null); $rc = $LASTEXITCODE } finally { $ErrorActionPreference = $prevEap }
    if ($rc -eq 0 -and $os -eq 'windows') { break }
    Start-Sleep -Seconds 1
}

$listeners = @(Get-NetTCPConnection -LocalPort $TlsPort -State Listen -ErrorAction Stop)
if ($listeners.Count -eq 0) {
    Stop-Service -Name 'docker-windows' -Force -ErrorAction SilentlyContinue
    throw "docker-windows started without listening on TCP port $TlsPort"
}
foreach ($l in $listeners) {
    if ($l.LocalAddress -notin $allowedBindIps) {
        Stop-Service -Name 'docker-windows' -Force -ErrorAction SilentlyContinue
        throw "SECURITY VIOLATION: docker-windows bound unexpected address '$($l.LocalAddress):$TlsPort'; allowed only $($allowedBindIps -join ', ')"
    }
}

$prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
try {
    $netDriver = (& $docker -H $pipe network inspect $OfflineNetwork --format '{{.Driver}}' 2>$null)
    $inspectRc = $LASTEXITCODE
} finally { $ErrorActionPreference = $prevEap }
if ($inspectRc -ne 0 -or [string]::IsNullOrWhiteSpace([string]$netDriver)) {
    $prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try {
        & $docker -H $pipe network create -d private --subnet $OfflineSubnet $OfflineNetwork *> $null
        $createRc = $LASTEXITCODE
    } finally { $ErrorActionPreference = $prevEap }
    if ($createRc -ne 0) { throw "Failed creating private network '$OfflineNetwork'" }
    $netDriver = 'private'
}
if (([string]$netDriver).Trim() -notin @('private', 'internal')) {
    throw "Docker network '$OfflineNetwork' uses unexpected driver '$netDriver'; expected 'private' or 'internal'."
}

$ctxScript = @"
set -euo pipefail
CFG="`$HOME/.config/appsec-review/msvc-docker"
CERTS="`$HOME/.config/appsec-review/msvc-docker-certs"
mkdir -p "`$CFG"
chmod 0700 "`$CFG"
DOCKER_CONFIG="`$CFG" docker context rm -f $ContextName >/dev/null 2>&1 || true
DOCKER_CONFIG="`$CFG" docker context create $ContextName --docker "host=tcp://${wslGatewayIp}:${TlsPort},ca=`$CERTS/ca.pem,cert=`$CERTS/cert.pem,key=`$CERTS/key.pem" >/dev/null
chmod -R a+rX "`$CFG"
os_type=`$(DOCKER_CONFIG="`$CFG" docker --context $ContextName info --format '{{.OSType}}')
net_drv=`$(DOCKER_CONFIG="`$CFG" docker --context $ContextName network inspect $OfflineNetwork --format '{{.Driver}}')
echo "Verified WSL mTLS context '$ContextName': OSType=`$os_type Network=$OfflineNetwork(`$net_drv) BoundIPs=$($allowedBindIps -join ',') BootTask=S4U($WslOwnerAccount)"
"@
$ctxScript | wsl.exe -d $WslDistro -- bash -e
