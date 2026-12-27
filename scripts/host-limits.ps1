<#
.SYNOPSIS
Print the memory limits and CodeQL settings that fit this machine, next to the current ones. Changes nothing.
.DESCRIPTION
PowerShell twin of scripts/host-limits.sh with the same options (-PascalCase). The review host is WSL, so on
Windows this always runs the bash twin inside WSL (-Wsl is implied; the distribution comes from -Distro,
default Ubuntu-24.04) and passes it the computer's whole memory, which WSL cannot see; under pwsh on Linux it
runs the bash twin directly. -Help prints the option list.
.EXAMPLE
.\scripts\host-limits.ps1
.EXAMPLE
.\scripts\host-limits.ps1 -PhysicalMemoryGb 32
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 65536)][int]$PhysicalMemoryGb,
    [switch]$Wsl,
    [string]$Distro = 'Ubuntu-24.04',
    [switch]$Help
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path (Join-Path $PSScriptRoot 'lib') 'common.ps1')

$onLinux = (Test-Path variable:IsLinux) -and $IsLinux
$arguments = New-Object System.Collections.Generic.List[string]
if ($Help) {
    $arguments.Add('--help')
} else {
    if (-not $PhysicalMemoryGb -and -not $onLinux) {
        $bytes = (Get-CimInstance -ClassName Win32_ComputerSystem).TotalPhysicalMemory
        $PhysicalMemoryGb = [int][math]::Round($bytes / 1GB)
    }
    if ($PhysicalMemoryGb) { $arguments.Add('--physical-memory-gb'); $arguments.Add([string]$PhysicalMemoryGb) }
}

Write-Host "[host-limits] repository: $($script:OpsRoot) (from $($script:OpsRootSource))"
$bashTwin = Join-Path (Join-Path $script:OpsRoot 'scripts') 'host-limits.sh'
if ($onLinux) {
    & bash $bashTwin @arguments
    exit $LASTEXITCODE
}
# Windows: the host is WSL, always.
$bashScript = ConvertTo-WslPath -Distro $Distro -Path $bashTwin
& wsl.exe -d $Distro -- bash $bashScript @arguments
exit $LASTEXITCODE
