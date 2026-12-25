#requires -Version 5.1
<#
.SYNOPSIS
Configure mutual-TLS access from a local WSL2 Dagster checkout to the host's
docker-windows container engine and provision the offline private network.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$WslDistro,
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

$routeLine = [string](wsl.exe -d $WslDistro -- ip route show default 2>$null | Select-Object -First 1)
$wslGatewayIp = if ($routeLine -match 'via\s+(\d+\.\d+\.\d+\.\d+)') { $Matches[1] } else { '' }
if ($wslGatewayIp -notmatch '^\d+\.\d+\.\d+\.\d+$') {
    throw "Could not determine WSL host gateway IP from distro '$WslDistro' (got '$routeLine')."
}

$tlsDir = Join-Path $DataRoot 'tls'
$cfgDir = Join-Path $DataRoot 'config'
New-Item -ItemType Directory -Force -Path $tlsDir, $cfgDir | Out-Null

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

# Allow WSL -> Windows mTLS TCP port in both Windows Firewall (restricted to loopback + WSL IP) and Hyper-V WSL Firewall.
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

# Bind tcp://0.0.0.0:$TlsPort so docker-windows starts cleanly at boot before WSL creates its vEthernet IP,
# while firewall rules + mandatory mTLS client-certificate verification restrict access to loopback and WSL.
$pipe = 'npipe:////./pipe/docker_windows'
$daemonCfg = [ordered]@{
    hosts = @($pipe, "tcp://0.0.0.0:$TlsPort")
    tls = $true
    tlsverify = $true
    tlscacert = (Join-Path $tlsDir 'ca.pem')
    tlscert = (Join-Path $tlsDir 'server-cert.pem')
    tlskey = (Join-Path $tlsDir 'server-key.pem')
    'data-root' = $DataRoot
    pidfile = (Join-Path $DataRoot 'docker.pid')
    'exec-opts' = @('isolation=process')
}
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
    $chg = Invoke-CimMethod -InputObject $cimSvc -MethodName Change -Arguments @{ PathName = $binPath }
    if ($chg.ReturnValue -ne 0) { throw "Win32_Service.Change failed with code $($chg.ReturnValue)" }
} else {
    New-Service -Name 'docker-windows' -BinaryPathName $binPath -DisplayName 'AppSec Review Windows Docker Engine' -StartupType Automatic | Out-Null
}
Start-Service -Name 'docker-windows'
for ($i = 0; $i -lt 20; $i++) {
    $os = (& $docker -H $pipe info --format '{{.OSType}}' 2>$null)
    if ($LASTEXITCODE -eq 0 -and $os -eq 'windows') { break }
    Start-Sleep -Seconds 1
}

# Ensure private offline network exists (avoids Moby #51822 --network=none HNS panic when WSL is running).
$netDriver = (& $docker -H $pipe network inspect $OfflineNetwork --format '{{.Driver}}' 2>$null)
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace([string]$netDriver)) {
    & $docker -H $pipe network create -d private --subnet $OfflineSubnet $OfflineNetwork *> $null
    if ($LASTEXITCODE -ne 0) { throw "Failed creating private network '$OfflineNetwork'" }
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
echo "Verified WSL mTLS context '$ContextName': OSType=`$os_type Network=$OfflineNetwork(`$net_drv)"
"@
$ctxScript | wsl.exe -d $WslDistro -- bash -e
