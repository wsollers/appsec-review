[CmdletBinding()]
param(
    [string]$DockerHost = 'npipe:////./pipe/docker_windows',
    [string]$DockerExecutable = '',
    [string]$DockerNetwork = 'appsec-build-offline',
    [string]$BaseImage = '',
    [string]$LocalTag = 'audit-codeql-windows:local',
    [string]$CustomTag = 'audit-codeql-windows:custom-2.27.0',
    [string]$StageDirectory = '',
    [ValidateSet('process', 'hyperv')][string]$Isolation = 'process',
    [switch]$KeepDownloads
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Here = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($DockerExecutable)) {
    $cmd = Get-Command docker.exe -ErrorAction SilentlyContinue
    if ($cmd) { $DockerExecutable = $cmd.Source }
    elseif (Test-Path 'C:\Program Files\Docker\Docker\resources\bin\docker.exe') { $DockerExecutable = 'C:\Program Files\Docker\Docker\resources\bin\docker.exe' }
    else { throw 'docker.exe not found; supply -DockerExecutable' }
}

$dockerPrefix = if ([string]::IsNullOrWhiteSpace($DockerHost)) { @() } else { @('-H', $DockerHost) }
$osType = (& $DockerExecutable @dockerPrefix info --format '{{.OSType}}').Trim()
if ($LASTEXITCODE -ne 0 -or $osType -ne 'windows') {
    throw "Target Docker daemon is not a running Windows container engine (got '$osType')."
}

# Ensure offline private network exists (avoids Moby #51822 --network=none HNS panic when WSL is running).
$prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
try {
    $netDriver = (& $DockerExecutable @dockerPrefix network inspect $DockerNetwork --format '{{.Driver}}' 2>$null)
    $netRc = $LASTEXITCODE
} finally { $ErrorActionPreference = $prevEap }
if ($netRc -ne 0 -or [string]::IsNullOrWhiteSpace([string]$netDriver)) {
    $prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try {
        & $DockerExecutable @dockerPrefix network create -d private --subnet 172.29.11.0/24 $DockerNetwork *> $null
        $createRc = $LASTEXITCODE
    } finally { $ErrorActionPreference = $prevEap }
    if ($createRc -ne 0) { throw "Failed creating private offline network '$DockerNetwork'" }
    $netDriver = 'private'
}
if (([string]$netDriver).Trim() -notin @('private', 'internal', 'null')) {
    throw "Refusing non-isolated Docker network '$DockerNetwork' (driver='$netDriver')"
}

if ([string]::IsNullOrWhiteSpace($BaseImage)) {
    $buildNum = [System.Environment]::OSVersion.Version.Build
    $BaseImage = if ($buildNum -ge 26100) { 'mcr.microsoft.com/windows/servercore:ltsc2025' } else { 'mcr.microsoft.com/windows/servercore:ltsc2022' }
}

if ([string]::IsNullOrWhiteSpace($StageDirectory)) {
    $StageDirectory = Join-Path $Here 'downloads-win64'
}
New-Item -ItemType Directory -Force -Path $StageDirectory | Out-Null

$BundleUrl = 'https://github.com/github/codeql-action/releases/download/codeql-bundle-v2.27.0/codeql-bundle-win64.tar.gz'
$BundleSha = 'c472bbd03b0f70a468f5b77b16e26bd8248d5c570fca120605eedcdcc3abd3c0'
$PacksUrl  = 'https://github.com/github/codeql-coding-standards/releases/download/v2.62.0/coding-standards-codeql-packs.zip'
$PacksSha  = '775e34cb36e522c30f3c4381c0758a7fbe29e6c9a5428eb6c9ad67ebd145cb0b'
$VcUrl     = 'https://aka.ms/vs/17/release/vc_redist.x64.exe'

function Save-PinnedDownload {
    param([string]$Url, [string]$ExpectedSha256, [string]$Destination)
    if ((Test-Path -LiteralPath $Destination -PathType Leaf) -and
        ((Get-FileHash -LiteralPath $Destination -Algorithm SHA256).Hash.ToLowerInvariant() -eq $ExpectedSha256)) { return }
    & curl.exe -fsSL --retry 3 -o "$Destination.part" $Url
    if ($LASTEXITCODE -ne 0) { throw "Failed to download $Url" }
    $actual = (Get-FileHash -LiteralPath "$Destination.part" -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $ExpectedSha256) {
        Remove-Item -LiteralPath "$Destination.part" -Force -ErrorAction SilentlyContinue
        throw "SHA-256 mismatch for ${Url}: expected $ExpectedSha256, got $actual"
    }
    Move-Item -LiteralPath "$Destination.part" -Destination $Destination -Force
}

Save-PinnedDownload -Url $BundleUrl -ExpectedSha256 $BundleSha -Destination (Join-Path $StageDirectory 'codeql-bundle-win64.tar.gz')
Save-PinnedDownload -Url $PacksUrl  -ExpectedSha256 $PacksSha  -Destination (Join-Path $StageDirectory 'coding-standards-codeql-packs.zip')

$vcDest = Join-Path $StageDirectory 'vc_redist.x64.exe'
if (-not (Test-Path -LiteralPath $vcDest -PathType Leaf)) {
    & curl.exe -fsSL --retry 3 -o "$vcDest.part" $VcUrl
    if ($LASTEXITCODE -ne 0) { throw "Failed to download $VcUrl" }
    $sig = Get-AuthenticodeSignature -LiteralPath "$vcDest.part"
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch '(?:^|, )O=Microsoft Corporation(?:,|$)') {
        Remove-Item -LiteralPath "$vcDest.part" -Force -ErrorAction SilentlyContinue
        throw 'Untrusted Authenticode signature on vc_redist.x64.exe'
    }
    Move-Item -LiteralPath "$vcDest.part" -Destination $vcDest -Force
}

foreach ($name in 'windows_codeql_runner.ps1', 'extractor.exe.manifest') {
    Copy-Item -LiteralPath (Join-Path $Here $name) -Destination (Join-Path $StageDirectory $name) -Force
}

$prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
try { & $DockerExecutable @dockerPrefix image inspect $BaseImage *> $null; $imgRc = $LASTEXITCODE } finally { $ErrorActionPreference = $prevEap }
if ($imgRc -ne 0) {
    & $DockerExecutable @dockerPrefix pull -q $BaseImage
    if ($LASTEXITCODE -ne 0) { throw "Failed to pull $BaseImage" }
}

& $DockerExecutable @dockerPrefix build --isolation=$Isolation --network=$DockerNetwork --pull=false `
    --file (Join-Path $Here 'Dockerfile.windows-bundle') `
    --build-arg "BASE_IMAGE=$BaseImage" `
    --tag $LocalTag $StageDirectory
if ($LASTEXITCODE -ne 0) { throw "Failed building $LocalTag" }

& $DockerExecutable @dockerPrefix build --isolation=$Isolation --network=$DockerNetwork --pull=false `
    --file (Join-Path $Here 'Dockerfile.windows-custom-source') `
    --build-arg "CODEQL_SOURCE_IMAGE=$LocalTag" `
    --tag $CustomTag $StageDirectory
if ($LASTEXITCODE -ne 0) { throw "Failed building $CustomTag" }

if (-not $KeepDownloads.IsPresent) {
    Remove-Item -LiteralPath $StageDirectory -Recurse -Force
}

$imageId = (& $DockerExecutable @dockerPrefix image inspect $CustomTag --format '{{.Id}}').Trim()
Write-Output "$CustomTag $imageId"
