<#
.SYNOPSIS
Launch wave1_review on the target the stack is built for; returns at once.
.DESCRIPTION
PowerShell twin of scripts/review-start.sh with the same options (-PascalCase). -Profile and -Overlay
select the runtime profile (same provider family) and capacity overlay for this run only.
-CompilerTarget selects clang/DWARF or msvc/PDB analysis for this run; -Target and
-Recording must match the container. -ParentRunId with -RestartFromJob or -RestartFromStep restarts an
ended run at those jobs or steps and keeps the rest. The model login is probed before the submission is recorded;
-NoProbe skips that. -Wsl re-runs the bash
twin inside the WSL distribution named by -Distro (default Ubuntu-24.04) with translated paths; use it
when the Dagster stack runs in WSL. -Help prints the option list. Details: docs/operations/operator-scripts.md.
#>
[CmdletBinding()]
param(
    [string]$Target,
    [string]$Overlay,
    [ValidateSet('reuse', 'renew', 'record', 'replay', 'off')][string]$Recording,
    [ValidateSet('dev', 'prod', 'fast-triage', 'copilot-dev', 'copilot-prod', 'copilot-carbon-prod', 'copilot-prod-astra-6.2', 'copilot-prod-opus-5.5', 'copilot-prod-opus-5.6', 'copilot-prod-hybrid', 'copilot-prod-neon', 'copilot-prod-neon-hydrogen', 'copilot-prod-neon-no-build', 'copilot-fast-triage', 'copilot-dev-astra-6.2', 'copilot-dev-gemini', 'copilot-dev-opus-5.5', 'wsollers1-dev')][string]$Profile,
    [ValidateSet('clang', 'msvc')][string]$CompilerTarget,
    [string]$RunId,
    [string]$ParentRunId,
    [string[]]$RestartFromJob,
    [string[]]$RestartFromStep,
    [string[]]$LeftOutJob,
    [double]$IdWait,
    [switch]$CollectionOnly,
    [switch]$NoBuild,
    [switch]$Cbmc,
    [switch]$NoCbmc,
    [switch]$Esbmc,
    [switch]$NoEsbmc,
    [switch]$StopOnFirstError,
    [switch]$NoProbe,
    [switch]$DryRun,
    [switch]$Force,
    [string]$Url,
    [switch]$Wsl,
    [string]$Distro = 'Ubuntu-24.04',
    [switch]$Help
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path (Join-Path $PSScriptRoot 'lib') 'common.ps1')
Invoke-Ops -Name 'review-start' -Bound $PSBoundParameters -Positional @()
