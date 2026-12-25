# Image construction only; never the review entry point.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. 'C:\msvc-worker\toolchain.ps1'

if ($env:SERVERCORE_BASE -cnotmatch '\Amcr\.microsoft\.com/windows/servercore:ltsc(2022|2025)@sha256:[a-f0-9]{64}\z' -or
    $env:SDK_COMPONENT -cnotmatch '\AMicrosoft\.VisualStudio\.Component\.Windows(10|11)SDK\.([0-9]{5})\z' -or
    $env:LAYOUT_MANIFEST_SHA256 -cnotmatch '\A[a-f0-9]{64}\z') { throw 'Private build requires exact operator inputs' }
$sdkBuild = $env:SDK_COMPONENT.Split('.')[-1]
$manifest = 'C:\msvc-worker\layout.manifest.json'
if ((Get-FileHash -LiteralPath $manifest -Algorithm SHA256).Hash -ine $env:LAYOUT_MANIFEST_SHA256) {
    throw 'Offline manifest hash mismatch'
}
$expected = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($record in (ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($manifest)))) {
    if ($record.sha256 -cnotmatch '\A[0-9a-f]{64}\z') { throw 'Invalid offline file identity' }
    $expected.Add($record.path, $record.sha256)
}
$root = 'C:\layout\'
$files = Get-ChildItem -LiteralPath $root -Recurse -Force
foreach ($file in $files) {
    if (($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Offline layout contains a link' }
    if ($file.PSIsContainer) { continue }
    $name = $file.FullName.Substring($root.Length)
    if (-not $expected.ContainsKey($name) -or
        $expected[$name] -ine (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash) { throw 'Offline file mismatch' }
    [void]$expected.Remove($name)
}
if ($expected.Count -ne 0) { throw 'Incomplete offline layout' }

# Install pinned Microsoft Root CAs from the hash-verified offline layout so offline
# Authenticode and channel verification succeed inside Server Core without internet access.
$pinnedMsRoots = @('3B1EFD3A66EA28B16697394703A72CA340A05BD5','8F43288AD272F3103B6FB1428485EA3014C0BCFE')
if (Test-Path -LiteralPath 'C:\layout\certificates' -PathType Container) {
    $rootStore = [System.Security.Cryptography.X509Certificates.X509Store]::new('Root','LocalMachine')
    $rootStore.Open('ReadWrite')
    try {
        foreach ($certFile in Get-ChildItem -LiteralPath 'C:\layout\certificates' -Filter '*.cer' -File) {
            $certObj = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($certFile.FullName)
            if ($certObj.Thumbprint -notin $pinnedMsRoots) {
                throw "Refusing unpinned layout certificate thumbprint $($certObj.Thumbprint)"
            }
            $rootStore.Add($certObj)
        }
    } finally {
        $rootStore.Close()
    }
}

$bootstrap = 'C:\layout\vs_buildtools.exe'
$sig = Get-AuthenticodeSignature -LiteralPath $bootstrap
if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch '(?:^|, )O=Microsoft Corporation(?:,|$)') {
    throw 'Untrusted Visual Studio bootstrapper'
}
$proc = Start-Process -FilePath $bootstrap -PassThru -ArgumentList @('--quiet','--wait','--norestart','--nocache',
    '--noWeb','--noUpdateInstaller','--installPath','C:\BuildTools',
    '--channelUri','C:\layout\ChannelManifest.json','--installChannelUri','C:\layout\ChannelManifest.json',
    '--add','Microsoft.VisualStudio.Workload.VCTools','--add','Microsoft.VisualStudio.Component.VC.Tools.x86.x64',
    '--add',$env:SDK_COMPONENT)
$null = $proc.Handle
$proc.WaitForExit()
if ($proc.ExitCode -notin @(0,3010)) { throw "Visual Studio setup exit $($proc.ExitCode)" }

$vcs = @(Get-ChildItem -Directory 'C:\BuildTools\VC\Tools\MSVC')
$sdks = @(Get-ChildItem -Directory 'C:\Program Files (x86)\Windows Kits\10\Include' |
    Where-Object { $_.Name -match ('^10\.0\.' + $sdkBuild + '\.[0-9]+$') })
if ($vcs.Count -ne 1 -or $sdks.Count -ne 1) { throw 'Ambiguous or missing x64 toolset/SDK' }
$pins = Get-WorkerToolchain $vcs[0].Name $sdks[0].Name
[IO.File]::WriteAllText('C:\msvc-worker\pins.json', ($pins | ConvertTo-Json), [Text.UTF8Encoding]::new($false))
& 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe' /nologo /noconfig /target:library `
    /reference:System.dll /reference:System.Core.dll /reference:System.Xml.dll /reference:System.Xml.Linq.dll `
    /out:C:\msvc-worker\ProjectInput.dll C:\msvc-worker\ProjectInput.cs
if ($LASTEXITCODE -ne 0) { throw 'Cannot compile image-owned project reader' }
Remove-Item -LiteralPath 'C:\layout' -Recurse -Force

$account = [Security.Principal.NTAccount]::new('ContainerUser')
$sid = $account.Translate([Security.Principal.SecurityIdentifier]).Value
function Set-WorkerDirectoryAcl([string] $tree, [string] $rights) {
    $rules = Get-Acl -LiteralPath $tree
    $rules.SetSecurityDescriptorSddlForm("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;$rights;;;$sid)",
                                        [Security.AccessControl.AccessControlSections]::Access)
    Set-Acl -LiteralPath $tree -AclObject $rules
}
foreach ($tree in @('C:\msvc-worker','C:\BuildTools','C:\Program Files (x86)\Windows Kits\10')) {
    Set-WorkerDirectoryAcl $tree '0x1200a9' # read and execute
    & 'C:\Windows\System32\icacls.exe' "$tree\*" '/reset' '/T' '/Q'
    if ($LASTEXITCODE -ne 0) { throw 'Cannot protect image contents' }
}
if (Test-Path -LiteralPath 'C:\work') { throw 'Base already contains worker input directory' }
[void][IO.Directory]::CreateDirectory('C:\work')
Set-WorkerDirectoryAcl 'C:\work' '0x1301bf' # modify
