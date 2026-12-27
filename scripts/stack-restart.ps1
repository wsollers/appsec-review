<#
.SYNOPSIS
Stop and start the stack, or (-CodeLocationOnly) reload every Dagster image service, keeping PostgreSQL.
.DESCRIPTION
PowerShell twin of scripts/stack-restart.sh with the same options (-PascalCase). -Wsl re-runs the bash
twin inside the WSL distribution named by -Distro (default Ubuntu-24.04) with translated paths; use it
when the Dagster stack runs in WSL. -Help prints the option list. Details: docs/operations/operator-scripts.md.
#>
[CmdletBinding()]
param(
    [switch]$NoProbe,
    [switch]$CodeLocationOnly,
    [switch]$DryRun,
    [switch]$Force,
    [string]$Target,
    [string]$Overlay,
    [ValidateSet('reuse', 'renew', 'record', 'replay', 'off')][string]$Recording,
    [ValidateSet('dev', 'prod', 'fast-triage', 'copilot-dev', 'copilot-prod', 'copilot-carbon-prod', 'copilot-prod-astra-6.2', 'copilot-prod-opus-5.5', 'copilot-prod-opus-5.6', 'copilot-prod-hybrid', 'copilot-prod-neon', 'copilot-prod-neon-hydrogen', 'copilot-prod-neon-no-build', 'copilot-fast-triage', 'copilot-dev-astra-6.2', 'copilot-dev-gemini', 'copilot-dev-opus-5.5', 'wsollers1-dev')][string]$Profile,
    [switch]$Cbmc,
    [switch]$NoCbmc,
    [switch]$Esbmc,
    [switch]$NoEsbmc,
    [string]$Url,
    [switch]$Wsl,
    [string]$Distro = 'Ubuntu-24.04',
    [switch]$Help
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path (Join-Path $PSScriptRoot 'lib') 'common.ps1')
Invoke-Ops -Name 'stack-restart' -Bound $PSBoundParameters -Positional @()
