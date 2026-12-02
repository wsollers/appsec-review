#requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. 'C:\msvc-worker\toolchain.ps1'
Add-Type -Path 'C:\msvc-worker\ProjectInput.dll'

function Read-Request {
    $f = [ProjectInput]::OpenFile('C:\work\request.json', 65536)
    $r = [IO.StreamReader]::new($f, [Text.UTF8Encoding]::new($false, $true))
    try { $message = ConvertFrom-Json -InputObject $r.ReadToEnd() } finally { $r.Dispose() }
    $keys = @('schema','request_identity','project','project_sha256','configuration','platform',
              'toolset_version','sdk_version','cl_sha256','link_sha256')
    if (@($message.psobject.Properties).Count -ne $keys.Count) { throw 'Unexpected request fields' }
    foreach ($key in $keys) {
        if ($message.psobject.Properties.Name -cnotcontains $key -or $message.$key -isnot [string]) { throw 'Invalid request field' }
    }
    if ($message.schema -cne 'appsec-review/msvc-request/1' -or $message.configuration -cne 'Release' -or
        $message.platform -cne 'x64') { throw 'Unsupported request' }
    foreach ($key in @('request_identity','project_sha256','cl_sha256','link_sha256')) {
        if ($message.$key -cnotmatch '\A[0-9a-f]{64}\z') { throw 'Invalid identity' }
    }
    return $message
}

function Invoke-PinnedBuild([string] $vc, [string] $sdk) {
    $tools = "C:\BuildTools\VC\Tools\MSVC\$vc\bin\Hostx64\x64"
    $kits = 'C:\Program Files (x86)\Windows Kits\10'
    $p = [Diagnostics.ProcessStartInfo]::new()
    $p.UseShellExecute = $false
    $p.FileName = 'C:\BuildTools\MSBuild\Current\Bin\amd64\MSBuild.exe'
    $p.WorkingDirectory = 'C:\work\scratch'
    # Arguments contain no target paths, text, filenames or build options. Only
    # the two version numbers vary; both have already matched the sealed pins.
    $p.Arguments = @('C:\work\scratch\input\worker.vcxproj', '/t:Build', '/nologo', '/noconsolelogger',
        '/noAutoResponse', '/nr:false', '/m:1', '/bl:C:\work\scratch\log\msbuild.binlog;ProjectImports=None',
        '/p:Configuration=Release', '/p:Platform=x64', '/p:PlatformToolset=v143',
        '/p:PreferredToolArchitecture=x64', "/p:VCToolsVersion=$vc", "/p:WindowsTargetPlatformVersion=$sdk",
        "/p:VCToolsInstallDir=C:\BuildTools\VC\Tools\MSVC\$vc\", "/p:UCRTVersion=$sdk",
        '/p:VCTargetsPath=C:\BuildTools\MSBuild\Microsoft\VC\v170\',
        "/p:CLToolPath=$tools", '/p:CLToolExe=cl.exe', "/p:LinkToolPath=$tools", '/p:LinkToolExe=link.exe',
        '/p:UseEnv=false', '/p:UseMultiToolTask=false', '/p:BuildProjectReferences=false',
        '/p:ImportDirectoryBuildProps=false', '/p:ImportDirectoryBuildTargets=false', '/p:VcpkgEnabled=false',
        '/p:OutDir=C:\work\scratch\out\', '/p:IntDir=C:\work\scratch\int\',
        '/p:TargetName=product', '/p:TargetExt=.exe', '/p:LinkIncremental=false') -join ' '
    $p.EnvironmentVariables.Clear()
    $envMap = @{
        SystemDrive = 'C:'; SystemRoot = 'C:\Windows'; windir = 'C:\Windows'
        ComSpec = 'C:\Windows\System32\cmd.exe'; PROCESSOR_ARCHITECTURE = 'AMD64'
        ProgramData = 'C:\ProgramData'; ProgramFiles = 'C:\Program Files'
        'ProgramFiles(x86)' = 'C:\Program Files (x86)'; ProgramW6432 = 'C:\Program Files'
        USERPROFILE = 'C:\Users\ContainerUser'; LOCALAPPDATA = 'C:\Users\ContainerUser\AppData\Local'
        APPDATA = 'C:\Users\ContainerUser\AppData\Roaming'
        TMP = 'C:\work\scratch\temp'; TEMP = 'C:\work\scratch\temp'
        PATH = "$tools;$kits\bin\$sdk\x64;C:\Windows\System32;C:\Windows"
        VSINSTALLDIR = 'C:\BuildTools\'; VCINSTALLDIR = 'C:\BuildTools\VC\'
        WindowsSdkDir = "$kits\"; UniversalCRTSdkDir = "$kits\"
        MSBUILDDISABLENODEREUSE = '1'
    }
    foreach ($key in $envMap.Keys) { $p.EnvironmentVariables[$key] = $envMap[$key] }
    $proc = [Diagnostics.Process]::Start($p)
    try { $proc.WaitForExit(); return $proc.ExitCode } finally { $proc.Dispose() }
}

function Export-Record([string] $Source, [string] $Name) {
    $dest = "C:\work\scratch\export\$Name"
    $file = [ProjectInput]::OpenFile($Source, 64MB)
    try {
        [ProjectInput]::CheckProduct($file, $Name)
        $copy = [IO.File]::Open($dest, 'CreateNew', 'Write', 'None')
        try { $file.CopyTo($copy) } finally { $copy.Dispose() }
    } finally { $file.Dispose() }
    $f = [ProjectInput]::OpenFile($dest, 64MB)
    try {
        $hash = (Get-FileHash -InputStream $f -Algorithm SHA256).Hash.ToLowerInvariant()
        return [ordered]@{ path = $Name; sha256 = $hash; size_bytes = $f.Length }
    } finally { $f.Dispose() }
}

try {
    if ([Security.Principal.WindowsIdentity]::GetCurrent().Name.Split('\')[-1] -ine 'ContainerUser') { throw 'Wrong user' }
    $work = 'C:\work'
    [ProjectInput]::PlainPath("$work\src")
    if (-not [IO.Directory]::Exists("$work\src") -or [IO.Directory]::GetFileSystemEntries($work).Length -ne 2) {
        throw 'Unexpected initial work layout'
    }
    $request = Read-Request
    $scratch = "$work\scratch"
    foreach ($part in @('input','out','int','log','temp','export')) {
        [void][IO.Directory]::CreateDirectory("$scratch\$part")
    }
    $result = [ordered]@{
        schema = 'appsec-review/msvc-result/1'; request_identity = $request.request_identity
        status = 'FAILED'; gaps = @(); outputs = @(); binlog = $null
    }
    $gap = 'windows_msvc_toolchain_pin_mismatch'
    $ran = $false
    try {
        $pins = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText('C:\msvc-worker\pins.json'))
        $measured = Get-WorkerToolchain $request.toolset_version $request.sdk_version
        foreach ($key in $measured.Keys) {
            if ($request.$key -cne $pins.$key -or $request.$key -cne $measured[$key]) { throw 'Pin mismatch' }
        }
        $gap = 'windows_msvc_unsupported_or_changed_project'
        [ProjectInput]::Prepare("$work\src", $request.project, $request.project_sha256, $request.sdk_version, "$scratch\input")
        $gap = 'windows_msvc_build_layout_invalid'
        foreach ($part in @('out','int','log','export')) {
            [ProjectInput]::PlainPath("$scratch\$part")
            if ([IO.Directory]::GetFileSystemEntries("$scratch\$part").Length -ne 0) { throw 'Nonempty build directory' }
        }
        $gap = 'windows_msvc_build_failed'
        $code = Invoke-PinnedBuild $request.toolset_version $request.sdk_version
        $ran = $true
        if ($code -ne 0) { throw 'MSBuild failed' }
        $gap = 'windows_msvc_product_or_binlog_invalid'
        $result.binlog = Export-Record "$scratch\log\msbuild.binlog" 'msbuild.binlog'
        $result.outputs = @(
            Export-Record "$scratch\out\product.exe" 'product.exe'
            Export-Record "$scratch\out\product.pdb" 'product.pdb'
        )
        $result.status = 'SUCCEEDED'
        $result.gaps = @('windows_msvc_compile_command_capture_incomplete')
    } catch {
        $result.outputs = @()
        $result.gaps = @($gap)
        # A partial product copy is never a failure deliverable.
        foreach ($name in @('product.exe','product.pdb')) { [IO.File]::Delete("$scratch\export\$name") }
        if ($ran -and $null -eq $result.binlog) {
            [IO.File]::Delete("$scratch\export\msbuild.binlog")
            try { $result.binlog = Export-Record "$scratch\log\msbuild.binlog" 'msbuild.binlog' }
            catch { [IO.File]::Delete("$scratch\export\msbuild.binlog") }
        }
    }
    [IO.File]::WriteAllText("$scratch\export\result.json", ($result | ConvertTo-Json -Depth 4 -Compress),
                            [Text.UTF8Encoding]::new($false))
    [IO.Directory]::Move("$scratch\export", "$work\result")
    [ProjectInput]::PlainPath("$work\result")
    $expected = @( 'result.json'; $result.outputs | ForEach-Object { $_.path }; if ($null -ne $result.binlog) { 'msbuild.binlog' })
    $entries = [IO.Directory]::GetFileSystemEntries("$work\result")
    if ($entries.Length -ne $expected.Count) { throw 'Unexpected result tree' }
    foreach ($entry in $entries) {
        if ($expected -cnotcontains [IO.Path]::GetFileName($entry)) { throw 'Unexpected result file' }
        ([ProjectInput]::OpenFile($entry, 64MB)).Dispose()
    }
    exit 0
} catch {
    [Console]::Error.WriteLine('MSVC worker protocol failure; no accepted result.')
    exit 1
}
