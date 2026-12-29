<#
.SYNOPSIS
Capture a finalized Windows CodeQL database and write its external import manifest.
.DESCRIPTION
Creates a finalized CodeQL database on a Windows build host (default pinned CodeQL 2.27.0),
verifies codeql-database.yml (finalized: true) and src.zip, writes external-codeql-manifest.json,
and optionally archives and pushes the artifact only to a private repository under
william-sollers_xbox/<repo>.
.EXAMPLE
.\scripts\windows-codeql-capture.ps1 `
    -SourceRoot 'D:\Projects\SampleEngine\code' `
    -BuildCommand 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\justBuildIt.ps1' `
    -OutputDatabaseDir 'D:\CodeQL\engine-client' `
    -DatabaseId 'engine-client'
.EXAMPLE
.\scripts\windows-codeql-capture.ps1 `
    -SourceRoot 'D:\Projects\SampleEngine\code' `
    -BuildCommand 'cmd.exe /c build-server.bat' `
    -OutputDatabaseDir 'D:\CodeQL\engine-server' `
    -DatabaseId 'engine-server' `
    -PushRepository 'william-sollers_xbox/sample-codeql-db'
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$SourceRoot,
    [Parameter(Mandatory = $true)][string]$BuildCommand,
    [Parameter(Mandatory = $true)][string]$OutputDatabaseDir,
    [string]$Language = "cpp",
    [string]$DatabaseId = "windows-cpp",
    [string]$CodeQLExecutable = "codeql",
    [string]$ExpectedCodeQLVersion = "2.27.0",
    [switch]$AllowVersionMismatch,
    [int]$Threads = 0,
    [int]$RamMb = 0,
    [string]$WorkingDirectory = "",
    [string]$CleanCommand = "",
    [hashtable]$Environment = @{},
    [int]$MinCompiledFiles = 0,
    [string]$PushRepository = "",
    [string]$PushBranch = "main",
    [string]$PushTokenEnv = "APPSEC_XBOX_PUSH_TOKEN"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Protect-SecretText {
    param(
        [AllowEmptyString()][string]$Text,
        [string[]]$Secrets
    )
    $sanitized = [string]$Text
    foreach ($secret in $Secrets) {
        if (-not [string]::IsNullOrEmpty($secret)) {
            $sanitized = $sanitized.Replace($secret, "***REDACTED***")
        }
    }
    return $sanitized
}

function Invoke-SafeGit {
    param(
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [AllowEmptyString()][string]$ExtraHeader = "",
        [string[]]$Secrets = @(),
        [string]$WorkingDirectory = ""
    )
    $gitArgs = New-Object System.Collections.Generic.List[string]
    if (-not [string]::IsNullOrEmpty($ExtraHeader)) {
        $gitArgs.Add("-c")
        $gitArgs.Add("http.https://github.com/.extraheader=$ExtraHeader")
    }
    foreach ($arg in $Arguments) {
        $gitArgs.Add($arg)
    }
    $previousLocation = Get-Location
    # Windows PowerShell 5.1 turns redirected native stderr into a terminating error under 'Stop'.
    $previousPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        if (-not [string]::IsNullOrEmpty($WorkingDirectory)) {
            Set-Location -LiteralPath $WorkingDirectory
        }
        $output = & git @gitArgs 2>&1
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previousPreference
        Set-Location -LiteralPath $previousLocation
    }
    if ($exitCode -ne 0) {
        $joined = ($output | ForEach-Object { [string]$_ }) -join "`n"
        $safeMsg = Protect-SecretText -Text $joined -Secrets $Secrets
        throw "git $($Arguments[0]) failed (exit $exitCode): $safeMsg"
    }
    return $output
}

if ($DatabaseId -cnotmatch '^[a-z0-9][a-z0-9_-]{0,62}$') {
    throw "DatabaseId '$DatabaseId' is invalid; expected ^[a-z0-9][a-z0-9_-]{0,62}$."
}
if ($Language -cnotmatch '^[a-z][a-z0-9_-]{0,31}$') {
    throw "Language '$Language' is invalid."
}
if ($Threads -lt 0 -or $RamMb -lt 0) {
    throw "Threads and RamMb must be non-negative integers."
}
if (-not [string]::IsNullOrEmpty($PushRepository)) {
    if ($PushRepository -cnotmatch '^william-sollers_xbox/[A-Za-z0-9._-]+$') {
        throw "Refusing PushRepository '$PushRepository': must match ^william-sollers_xbox/[A-Za-z0-9._-]+$."
    }
    if ([string]::IsNullOrWhiteSpace($PushBranch) -or
        $PushBranch.StartsWith("-") -or
        $PushBranch.Contains("..") -or
        ($PushBranch -cnotmatch '^[A-Za-z0-9._/-]+$')) {
        throw "PushBranch '$PushBranch' is invalid."
    }
}
if (-not (Test-Path -LiteralPath $SourceRoot -PathType Container)) {
    throw "SourceRoot does not exist or is not a directory: $SourceRoot"
}
$resolvedSourceRoot = (Resolve-Path -LiteralPath $SourceRoot).ProviderPath

# Step 2: Verify CodeQL CLI version before running build capture.
$versionOutput = & $CodeQLExecutable version --format=json
if ($LASTEXITCODE -ne 0) {
    throw "Failed to query CodeQL CLI version from '$CodeQLExecutable' (exit $LASTEXITCODE)."
}
$versionDocument = (($versionOutput | ForEach-Object { [string]$_ }) -join "`n") | ConvertFrom-Json
if ($null -eq $versionDocument -or [string]::IsNullOrWhiteSpace([string]$versionDocument.version)) {
    throw "CodeQL version --format=json did not return a valid version field."
}
$actualVersion = ([string]$versionDocument.version).Trim()
if (($actualVersion -ne $ExpectedCodeQLVersion) -and (-not $AllowVersionMismatch.IsPresent)) {
    throw "CodeQL CLI version mismatch: expected '$ExpectedCodeQLVersion', got '$actualVersion'. Pass -AllowVersionMismatch only when intentional."
}

# Step 3: Create finalized CodeQL database.
$outputParent = Split-Path -Parent $OutputDatabaseDir
if (-not [string]::IsNullOrWhiteSpace($outputParent) -and -not (Test-Path -LiteralPath $outputParent -PathType Container)) {
    [void](New-Item -ItemType Directory -Path $outputParent -Force)
}
$resolvedOutputParent = if ([string]::IsNullOrWhiteSpace($outputParent)) {
    (Get-Location).ProviderPath
} else {
    (Resolve-Path -LiteralPath $outputParent).ProviderPath
}
$outputLeaf = Split-Path -Leaf $OutputDatabaseDir
$resolvedOutputDir = Join-Path $resolvedOutputParent $outputLeaf

$createArgs = New-Object System.Collections.Generic.List[string]
$createArgs.Add("database")
$createArgs.Add("create")
$createArgs.Add($resolvedOutputDir)
$createArgs.Add("--language=$Language")
$createArgs.Add("--source-root=$resolvedSourceRoot")
$createArgs.Add("--overwrite")
if ($Threads -gt 0) {
    $createArgs.Add("--threads=$Threads")
}
if ($RamMb -gt 0) {
    $createArgs.Add("--ram=$RamMb")
}
$createArgs.Add("--command=$BuildCommand")

Write-Host "[windows-codeql-capture] Capturing '$DatabaseId' ($Language, CodeQL $actualVersion) from $resolvedSourceRoot"
$savedEnv = @{}
foreach ($kv in $Environment.GetEnumerator()) {
    $k = [string]$kv.Key
    $savedEnv[$k] = [System.Environment]::GetEnvironmentVariable($k, "Process")
    [System.Environment]::SetEnvironmentVariable($k, [string]$kv.Value, "Process")
}
$pushedLocation = $false
try {
    if ($WorkingDirectory) {
        Push-Location -LiteralPath $WorkingDirectory
        $pushedLocation = $true
    }
    if ($CleanCommand) {
        Write-Host "Running pre-capture clean command..."
        & cmd.exe /d /c $CleanCommand
        if ($LASTEXITCODE -ne 0) {
            throw "CleanCommand exited with code $LASTEXITCODE"
        }
    }
    & $CodeQLExecutable @createArgs
} finally {
    if ($pushedLocation) { Pop-Location }
    foreach ($kv in $savedEnv.GetEnumerator()) {
        [System.Environment]::SetEnvironmentVariable($kv.Key, $kv.Value, "Process")
    }
}
if ($LASTEXITCODE -ne 0) {
    throw "codeql database create failed with exit code $LASTEXITCODE."
}

# Step 4: Verify finalized database artifacts and write external-codeql-manifest.json.
$dbYmlPath = Join-Path $resolvedOutputDir "codeql-database.yml"
$srcZipPath = Join-Path $resolvedOutputDir "src.zip"
if (-not (Test-Path -LiteralPath $dbYmlPath -PathType Leaf)) {
    throw "Captured CodeQL database is missing codeql-database.yml: $dbYmlPath"
}
if (-not (Test-Path -LiteralPath $srcZipPath -PathType Leaf)) {
    throw "Captured CodeQL database is missing src.zip: $srcZipPath"
}
$dbYmlText = Get-Content -LiteralPath $dbYmlPath -Raw -Encoding UTF8
if ($dbYmlText -match '(?m)^inProgress\s*:\s*true\s*$') {
    throw "Captured CodeQL database is incomplete (inProgress: true in codeql-database.yml)."
}
if ($dbYmlText -notmatch '(?m)^finali[sz]ed\s*:\s*true\s*$') {
    throw "Captured CodeQL database did not record finalised/finalized: true in codeql-database.yml."
}

$manifestPath = Join-Path $resolvedOutputDir "external-codeql-manifest.json"
if (Test-Path -LiteralPath $manifestPath) {
    Remove-Item -LiteralPath $manifestPath -Force
}

$fileCount = 0
$totalBytes = [int64]0
foreach ($entry in (Get-ChildItem -LiteralPath $resolvedOutputDir -Recurse -Force)) {
    if (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Captured CodeQL database contains an unsupported symlink or reparse point: $($entry.FullName)"
    }
    if (-not $entry.PSIsContainer) {
        $fileCount += 1
        $totalBytes += [int64]$entry.Length
    }
}

$createdAtUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
$manifestObject = [ordered]@{
    schema         = "appsec-review/external-codeql-database/1"
    id             = $DatabaseId
    language       = $Language
    codeql_version = $actualVersion
    created_at_utc = $createdAtUtc
    file_count     = $fileCount
    total_bytes    = $totalBytes
}
if ($MinCompiledFiles -gt 0) {
    $manifestObject['expected_compiled_files'] = $MinCompiledFiles
}
$manifestJson = ($manifestObject | ConvertTo-Json -Depth 4).Replace("`r`n", "`n") + "`n"
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($manifestPath, $manifestJson, $utf8NoBom)
Write-Host "[windows-codeql-capture] Wrote manifest: $manifestPath ($fileCount files, $totalBytes bytes)"

# Step 5: Optional archive and push to private william-sollers_xbox/<repo>.
if (-not [string]::IsNullOrEmpty($PushRepository)) {
    $tokenValue = ""
    if (-not [string]::IsNullOrWhiteSpace($PushTokenEnv)) {
        $envEntry = Get-Item -LiteralPath ("Env:" + $PushTokenEnv) -ErrorAction SilentlyContinue
        if ($null -ne $envEntry -and -not [string]::IsNullOrEmpty([string]$envEntry.Value)) {
            $tokenValue = [string]$envEntry.Value
        }
    }
    $extraHeader = ""
    $secretsToRedact = New-Object System.Collections.Generic.List[string]
    if (-not [string]::IsNullOrEmpty($tokenValue)) {
        $secretsToRedact.Add($tokenValue)
        $basicBytes = [System.Text.Encoding]::ASCII.GetBytes("x-access-token:$tokenValue")
        $basicToken = [System.Convert]::ToBase64String($basicBytes)
        $secretsToRedact.Add($basicToken)
        $extraHeader = "AUTHORIZATION: basic $basicToken"
    }

    $stageRoot = Join-Path $resolvedOutputParent (".codeql-push-stage-" + [System.Guid]::NewGuid().ToString("N"))
    [void](New-Item -ItemType Directory -Path $stageRoot -Force)
    try {
        $archivePath = Join-Path $stageRoot "$DatabaseId.tar.zst"
        $tarCommand = Get-Command "tar.exe" -ErrorAction SilentlyContinue
        $compressed = $false
        if ($null -ne $tarCommand) {
            $previousPreference = $ErrorActionPreference
            try {
                $ErrorActionPreference = 'Continue'
                & $tarCommand.Source -acf $archivePath -C $resolvedOutputParent $outputLeaf 2>$null
            } finally {
                $ErrorActionPreference = $previousPreference
            }
            if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $archivePath -PathType Leaf)) {
                $compressed = $true
            } else {
                if (Test-Path -LiteralPath $archivePath) {
                    Remove-Item -LiteralPath $archivePath -Force
                }
                $archivePath = Join-Path $stageRoot "$DatabaseId.zip"
                & $tarCommand.Source -acf $archivePath -C $resolvedOutputParent $outputLeaf
                if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $archivePath -PathType Leaf)) {
                    $compressed = $true
                }
            }
        }
        if (-not $compressed) {
            $archivePath = Join-Path $stageRoot "$DatabaseId.zip"
            Compress-Archive -LiteralPath $resolvedOutputDir -DestinationPath $archivePath -Force
        }

        $remoteUrl = "https://github.com/$PushRepository.git"
        $repoCloneDir = Join-Path $stageRoot "repo"
        [void](New-Item -ItemType Directory -Path $repoCloneDir -Force)
        [void](Invoke-SafeGit -Arguments @("init") -WorkingDirectory $repoCloneDir -Secrets $secretsToRedact)
        [void](Invoke-SafeGit -Arguments @("remote", "add", "origin", $remoteUrl) -WorkingDirectory $repoCloneDir -Secrets $secretsToRedact)

        $lsRemote = Invoke-SafeGit -Arguments @("ls-remote", "--heads", "origin", $PushBranch) `
            -ExtraHeader $extraHeader -Secrets $secretsToRedact -WorkingDirectory $repoCloneDir
        $hasRemoteBranch = -not [string]::IsNullOrWhiteSpace((($lsRemote | ForEach-Object { [string]$_ }) -join ""))
        if ($hasRemoteBranch) {
            [void](Invoke-SafeGit -Arguments @("fetch", "--depth=1", "origin", $PushBranch) `
                -ExtraHeader $extraHeader -Secrets $secretsToRedact -WorkingDirectory $repoCloneDir)
            [void](Invoke-SafeGit -Arguments @("checkout", "-B", $PushBranch, "FETCH_HEAD") `
                -WorkingDirectory $repoCloneDir -Secrets $secretsToRedact)
        } else {
            [void](Invoke-SafeGit -Arguments @("checkout", "--orphan", $PushBranch) `
                -WorkingDirectory $repoCloneDir -Secrets $secretsToRedact)
        }

        $destSubdir = Join-Path $repoCloneDir $DatabaseId
        if (Test-Path -LiteralPath $destSubdir) {
            Remove-Item -LiteralPath $destSubdir -Recurse -Force
        }
        [void](New-Item -ItemType Directory -Path $destSubdir -Force)
        Copy-Item -LiteralPath $archivePath -Destination (Join-Path $destSubdir (Split-Path -Leaf $archivePath)) -Force
        Copy-Item -LiteralPath $manifestPath -Destination (Join-Path $destSubdir "external-codeql-manifest.json") -Force

        [void](Invoke-SafeGit -Arguments @("add", "--", $DatabaseId) -WorkingDirectory $repoCloneDir -Secrets $secretsToRedact)
        $statusOut = Invoke-SafeGit -Arguments @("status", "--porcelain") -WorkingDirectory $repoCloneDir -Secrets $secretsToRedact
        if (-not [string]::IsNullOrWhiteSpace((($statusOut | ForEach-Object { [string]$_ }) -join ""))) {
            [void](Invoke-SafeGit -Arguments @(
                "-c", "user.name=AppSec CodeQL Capture",
                "-c", "user.email=223556219+Copilot@users.noreply.github.com",
                "commit", "-m", "Update external CodeQL database $DatabaseId ($Language, $actualVersion)"
            ) -WorkingDirectory $repoCloneDir -Secrets $secretsToRedact)
            [void](Invoke-SafeGit -Arguments @("push", "origin", "HEAD:refs/heads/$PushBranch") `
                -ExtraHeader $extraHeader -Secrets $secretsToRedact -WorkingDirectory $repoCloneDir)
            Write-Host "[windows-codeql-capture] Pushed $DatabaseId to https://github.com/$PushRepository ($PushBranch)"
        } else {
            Write-Host "[windows-codeql-capture] Archive unchanged on $PushRepository ($PushBranch); nothing to push."
        }
    } finally {
        if (Test-Path -LiteralPath $stageRoot) {
            Remove-Item -LiteralPath $stageRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
