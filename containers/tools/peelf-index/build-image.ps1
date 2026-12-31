# Builds the Windows image with peelf-index for job_linked_binary_index, and prints what the job's settings need.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$ToolZip,
    [Parameter(Mandatory = $true)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ToolZipSha256,
    [string]$DockerHost = 'npipe:////./pipe/docker_windows',
    [string]$DockerExecutable = '',
    [string]$DockerNetwork = 'appsec-build-offline',
    [string]$BaseImage = '',
    [string]$Tag = '',
    [string]$StageDirectory = '',
    [ValidateSet('process', 'hyperv')][string]$Isolation = 'process'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($DockerExecutable)) {
    $cmd = Get-Command docker.exe -ErrorAction SilentlyContinue
    if ($cmd) { $DockerExecutable = $cmd.Source }
    elseif (Test-Path 'C:\Program Files\Docker\Docker\resources\bin\docker.exe') { $DockerExecutable = 'C:\Program Files\Docker\Docker\resources\bin\docker.exe' }
    else { throw 'docker.exe not found; supply -DockerExecutable' }
}
$dockerPrefix = if ([string]::IsNullOrWhiteSpace($DockerHost)) { @() } else { @('-H', $DockerHost) }

$osType = "$(& $DockerExecutable @dockerPrefix info --format '{{.OSType}}')".Trim()
if ($LASTEXITCODE -ne 0 -or $osType -ne 'windows') {
    throw "Target Docker daemon is not a running Windows container engine (got '$osType')."
}
$driver = "$(& $DockerExecutable @dockerPrefix network inspect $DockerNetwork --format '{{.Driver}}')".Trim()
if ($LASTEXITCODE -ne 0 -or $driver -notin @('private', 'internal', 'null')) {
    throw "Docker network '$DockerNetwork' must exist and be isolated (driver='$driver')"
}
if ([string]::IsNullOrWhiteSpace($BaseImage)) {
    # With process isolation the image must have the Windows version of the host.
    $BaseImage = if ([System.Environment]::OSVersion.Version.Build -ge 26100) { 'mcr.microsoft.com/windows/servercore:ltsc2025' } else { 'mcr.microsoft.com/windows/servercore:ltsc2022' }
}
if ([string]::IsNullOrWhiteSpace($Tag)) { $Tag = "audit-peelf-index:$($ToolZipSha256.Substring(0, 12).ToLowerInvariant())" }

$pythonUrl = 'https://www.python.org/ftp/python/3.12.10/python-3.12.10-embed-amd64.zip'
$pythonSha = '4acbed6dd1c744b0376e3b1cf57ce906f9dc9e95e68824584c8099a63025a3c3'

function Assert-Sha256 {
    param([string]$File, [string]$Expected)
    $actual = (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash
    if ($actual -ne $Expected) { throw "SHA-256 mismatch for ${File}: expected $Expected, got $actual" }
}

Assert-Sha256 $ToolZip $ToolZipSha256
$ownStage = [string]::IsNullOrWhiteSpace($StageDirectory)
if ($ownStage) { $StageDirectory = Join-Path ([IO.Path]::GetTempPath()) "peelf-index-$([guid]::NewGuid().ToString('N'))" }
New-Item -ItemType Directory -Force -Path $StageDirectory | Out-Null
try {
    $python = Join-Path $StageDirectory 'python-embed-amd64.zip'
    if (-not (Test-Path -LiteralPath $python -PathType Leaf)) {
        & curl.exe -fsSL --retry 3 -o $python $pythonUrl
        if ($LASTEXITCODE -ne 0) { throw "Failed to download $pythonUrl" }
    }
    Assert-Sha256 $python $pythonSha
    Copy-Item -LiteralPath $ToolZip -Destination (Join-Path $StageDirectory 'peelf-index.zip') -Force
    # The Dockerfile must sit on the same drive as the build context.
    $dockerfile = Join-Path $StageDirectory 'Dockerfile.windows'
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Dockerfile.windows') -Destination $dockerfile -Force

    # The output goes to the console, so that this script returns only the settings.
    & $DockerExecutable @dockerPrefix build --isolation=$Isolation --network=$DockerNetwork --pull=false --file $dockerfile `
        --build-arg "BASE_IMAGE=$BaseImage" --build-arg "PYTHON_EMBED_SHA256=$pythonSha" `
        --build-arg "PEELF_INDEX_ZIP_SHA256=$ToolZipSha256" --tag $Tag $StageDirectory | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "Failed building $Tag" }

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::OpenRead((Join-Path $StageDirectory 'peelf-index.zip'))
    try {
        $entry = $archive.Entries | Where-Object { $_.FullName.Replace('\', '/') -eq 'bin/peelf-index.exe' }
        $stream = $entry.Open()
        try { $toolSha = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($stream)).Replace('-', '').ToLowerInvariant() }
        finally { $stream.Dispose() }
    } finally { $archive.Dispose() }
} finally {
    if ($ownStage) { Remove-Item -LiteralPath $StageDirectory -Recurse -Force -ErrorAction SilentlyContinue }
}

$imageId = "$(& $DockerExecutable @dockerPrefix image inspect $Tag --format '{{.Id}}')".Trim()
if ($LASTEXITCODE -ne 0) { throw "No image $Tag" }
Write-Output "docker_image = `"$Tag`""
Write-Output "docker_image_id = `"$imageId`""
Write-Output "tool_sha256 = `"$toolSha`""
