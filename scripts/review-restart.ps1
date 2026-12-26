<#
.SYNOPSIS
Restart one application run after a fix, keeping its finished jobs.
.DESCRIPTION
PowerShell twin of scripts/review-restart.sh with the same options (-PascalCase). For one application
run id it stops the run if it is active, waits for Dagster's error-state run, optionally updates the
checkout (-Update), works out which jobs must run again, reloads the stack, reconciles the old
submission, checks the launch, launches the restart and waits until it is started. -DryRun prints the
plan and changes nothing. Run the same command again after a failure. -Wsl re-runs the bash
twin inside the WSL distribution named by -Distro (default Ubuntu-24.04) with translated paths; use it
when the Dagster stack runs in WSL. -Help prints the option list. Details: docs/operations/operator-scripts.md.
#>
[CmdletBinding()]
param(
    [string]$RunId,
    [string]$ParentRunId,
    [string[]]$RerunJob,
    [switch]$KeepDegraded,
    [switch]$AllowRebuild,
    [switch]$Update,
    [ValidateSet('dev', 'prod', 'fast-triage', 'copilot-dev', 'copilot-prod', 'copilot-carbon-prod', 'copilot-prod-astra-6.2', 'copilot-prod-opus-5.5', 'copilot-prod-opus-5.6', 'copilot-prod-hybrid', 'copilot-prod-neon', 'copilot-prod-neon-hydrogen', 'copilot-prod-neon-no-build', 'copilot-fast-triage', 'copilot-dev-astra-6.2', 'copilot-dev-gemini', 'copilot-dev-opus-5.5', 'wsollers1-dev')][string]$Profile,
    [string]$Overlay,
    [string]$Target,
    [ValidateSet('clang', 'msvc')][string]$CompilerTarget,
    [string]$Reason,
    [switch]$NoProbe,
    [double]$Wait,
    [double]$Interval,
    [switch]$DryRun,
    [string]$Url,
    [switch]$Wsl,
    [string]$Distro = 'Ubuntu-24.04',
    [switch]$Help
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path (Join-Path $PSScriptRoot 'lib') 'common.ps1')
Invoke-Ops -Name 'review-restart' -Bound $PSBoundParameters -Positional @()
