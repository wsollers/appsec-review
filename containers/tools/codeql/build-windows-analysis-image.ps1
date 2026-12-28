# Builds the native Windows CodeQL analysis image from the Windows CodeQL source image.
[CmdletBinding()]
param(
    [string]$DockerHost = 'npipe:////./pipe/docker_windows',
    [string]$DockerExecutable = '',
    [string]$DockerNetwork = 'appsec-build-offline',
    [string]$SourceImage = 'audit-codeql-windows:custom-2.27.0',
    [string]$Tag = 'audit-codeql-windows-analysis:custom-2.27.0',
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

$downloads = @(
    @{ Name = 'python-embed-amd64.zip'
       Url = 'https://www.python.org/ftp/python/3.12.10/python-3.12.10-embed-amd64.zip'
       Sha = '4acbed6dd1c744b0376e3b1cf57ce906f9dc9e95e68824584c8099a63025a3c3' },
    @{ Name = 'aspnetcore-runtime-win-x64.zip'
       Url = 'https://builds.dotnet.microsoft.com/dotnet/aspnetcore/Runtime/10.0.16/aspnetcore-runtime-10.0.16-win-x64.zip'
       Sha = '860dbfb87414ca8950ada0b482ece4483fe383bf1ff9e34ddf1194bb72ca2e54' }
)

$ownStage = [string]::IsNullOrWhiteSpace($StageDirectory)
if ($ownStage) { $StageDirectory = Join-Path ([IO.Path]::GetTempPath()) "codeql-analysis-$([guid]::NewGuid().ToString('N'))" }
New-Item -ItemType Directory -Force -Path $StageDirectory | Out-Null
try {
    foreach ($download in $downloads) {
        $file = Join-Path $StageDirectory $download.Name
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
            & curl.exe -fsSL --retry 3 -o $file $download.Url
            if ($LASTEXITCODE -ne 0) { throw "Failed to download $($download.Url)" }
        }
        $actual = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $download.Sha) { throw "SHA-256 mismatch for $($download.Url): expected $($download.Sha), got $actual" }
    }
    # The Dockerfile must sit on the same drive as the build context.
    foreach ($name in 'codeql_runner.py', 'Dockerfile.windows-analysis') {
        $source = Join-Path $PSScriptRoot $name
        $staged = Join-Path $StageDirectory $name
        if ([IO.Path]::GetFullPath($source) -ne [IO.Path]::GetFullPath($staged)) {
            Copy-Item -LiteralPath $source -Destination $staged -Force
        }
    }

    & $DockerExecutable @dockerPrefix build --isolation=$Isolation --network=$DockerNetwork --pull=false `
        --file (Join-Path $StageDirectory 'Dockerfile.windows-analysis') `
        --build-arg "CODEQL_SOURCE_IMAGE=$SourceImage" --tag $Tag $StageDirectory
    if ($LASTEXITCODE -ne 0) { throw "Failed building $Tag" }
} finally {
    if ($ownStage) { Remove-Item -LiteralPath $StageDirectory -Recurse -Force -ErrorAction SilentlyContinue }
}

$imageId = "$(& $DockerExecutable @dockerPrefix image inspect $Tag --format '{{.Id}}')".Trim()
Write-Output "$Tag $imageId"
