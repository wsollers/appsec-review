#requires -Version 5.1
<#
.SYNOPSIS
Configure mutual-TLS access from a local WSL2 Dagster checkout to the host's
docker-windows container engine (audit-codeql-windows:custom-2.27.0).
.DESCRIPTION
Generates an operator-private CA, server certificate, and client certificate in
D:\docker-windows\tls using WSL openssl, configures the docker-windows Windows
service with --tlsverify on TCP 2376 (restricted via Windows Firewall to loopback
and the local WSL vEthernet interface), and creates the 'windows-codeql' Docker
context in ~/.config/appsec-review/msvc-docker inside the target WSL distro.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$WslDistro,
    [string]$ContextName = 'windows-codeql',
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
    throw "Could not determine WSL host gateway IP from distro '$WslDistro' (got '$wslGatewayIp')."
}

$tlsDir = Join-Path $DataRoot 'tls'
New-Item -ItemType Directory -Force -Path $tlsDir | Out-Null

# Generate CA + server + client certificates inside WSL tmpfs and export PEMs.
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
foreach ($name in @('ca.pem', 'server-cert.pem', 'server-key.pem')) {
    [System.IO.File]::WriteAllText((Join-Path $tlsDir $name), [string]$certs.$name, [System.Text.Encoding]::ASCII)
}

# Restrict server key ACL to Administrators and SYSTEM.
& icacls.exe (Join-Path $tlsDir 'server-key.pem') /inheritance:r /grant:r 'SYSTEM:(R)' 'Administrators:(R)' *> $null

# Scoped Windows Firewall rule for WSL vEthernet + loopback.
$ruleName = 'AppSec-Review-Docker-Windows-mTLS'
Remove-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
New-NetFirewallRule -DisplayName $ruleName -Direction Inbound -Protocol TCP -LocalPort $TlsPort `
    -LocalAddress @('127.0.0.1', $wslGatewayIp) -Action Allow | Out-Null

# Reconfigure docker-windows service with pipe + mTLS TCP listener.
$pipe = 'npipe:////./pipe/docker_windows'
$svc = Get-Service -Name 'docker-windows' -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -ne 'Stopped') {
    Stop-Service -Name 'docker-windows' -Force
    Start-Sleep -Seconds 2
}
$binPath = "`"$dockerd`" --run-service --service-name docker-windows -H $pipe -H tcp://0.0.0.0:$TlsPort --tlsverify --tlscacert=`"$tlsDir\ca.pem`" --tlscert=`"$tlsDir\server-cert.pem`" --tlskey=`"$tlsDir\server-key.pem`" --data-root `"$DataRoot`" --pidfile `"$DataRoot\docker.pid`" --exec-opt isolation=process"
if ($svc) {
    & sc.exe config docker-windows binPath= $binPath *> $null
} else {
    New-Service -Name 'docker-windows' -BinaryPathName $binPath -DisplayName 'AppSec Review Windows Docker Engine' -StartupType Automatic | Out-Null
}
Start-Service -Name 'docker-windows'
for ($i = 0; $i -lt 20; $i++) {
    $os = (& $docker -H $pipe info --format '{{.OSType}}' 2>$null)
    if ($LASTEXITCODE -eq 0 -and $os -eq 'windows') { break }
    Start-Sleep -Seconds 1
}

# Create dedicated Docker context inside WSL ~/.config/appsec-review/msvc-docker.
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
echo "Verified WSL context '$ContextName' -> OSType=`$os_type (APPSEC_MSVC_CONTEXTS_DIR=`$CFG/contexts)"
"@
$ctxScript | wsl.exe -d $WslDistro -- bash -e
