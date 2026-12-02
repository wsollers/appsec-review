# Windows PowerShell 5.1; measure files, never run a compiler or a target.
function Get-WorkerToolchain([string] $Toolset, [string] $Sdk) {
    if ($Toolset -cnotmatch '\A14\.[0-9]{1,3}\.[0-9]{1,6}\z' -or
        $Sdk -cnotmatch '\A10\.0\.[0-9]{1,6}\.[0-9]{1,6}\z') { throw 'Invalid version pin' }
    $vc = "C:\BuildTools\VC\Tools\MSVC\$Toolset"
    $kits = 'C:\Program Files (x86)\Windows Kits\10'
    $tools = "$vc\bin\Hostx64\x64"
    foreach ($file in @('C:\BuildTools\MSBuild\Current\Bin\amd64\MSBuild.exe',
        'C:\BuildTools\MSBuild\Microsoft\VC\v170\Microsoft.Cpp.targets',
        "$tools\cl.exe", "$tools\c1xx.dll", "$tools\link.exe", "$vc\include\vector", "$vc\lib\x64\libcmt.lib",
        "$kits\Include\$Sdk\um\Windows.h", "$kits\Include\$Sdk\shared\winerror.h", "$kits\Include\$Sdk\ucrt\stdio.h",
        "$kits\Lib\$Sdk\um\x64\kernel32.lib", "$kits\Lib\$Sdk\ucrt\x64\ucrt.lib",
        "$kits\bin\$Sdk\x64\rc.exe", "$kits\bin\$Sdk\x64\mt.exe")) {
        if (-not [IO.File]::Exists($file)) { throw 'Incomplete pinned x64 Build Tools/SDK installation' }
    }
    [ordered]@{
        toolset_version = $Toolset
        sdk_version = $Sdk
        cl_sha256 = (Get-FileHash -LiteralPath "$tools\cl.exe" -Algorithm SHA256).Hash.ToLowerInvariant()
        link_sha256 = (Get-FileHash -LiteralPath "$tools\link.exe" -Algorithm SHA256).Hash.ToLowerInvariant()
    }
}
