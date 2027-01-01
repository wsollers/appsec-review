#requires -Version 5.1
<#
.SYNOPSIS
Archives finished review runs, frees their space and compacts the WSL disk.
.DESCRIPTION
Without switches it only shows what it would do. With -Apply it
- stores each finished run as zip files in the private archive repository, compares the uploaded copy
  with the original and then deletes the original (reports and job records stay),
- deletes old output of tests in test/tmp of the checkouts, without archiving it,
- removes temporary Docker images nothing refers to,
- stops the Dagster stack, Docker and WSL, compacts the WSL disk and starts everything again,
- checks that a review could start and writes a receipt.
The last three happen only when they are needed. It refuses while the machine is in use or somebody
placed a hold, and deletes or stops something only after nothing was running for -QuietMinutes.
If a pass was cut off, only the next one with -Apply or -Compact starts what is still off, and never during a review.
With -Compact it only stops everything, compacts the WSL disk and starts what was running before. It then
archives nothing and deletes no run, test folder or image, even together with -Apply.
No administrator rights are needed.
See docs/operations/run-archive-and-disk-upkeep.md.
.EXAMPLE
scripts\run-upkeep.ps1
.EXAMPLE
scripts\run-upkeep.ps1 -Apply
.EXAMPLE
scripts\run-upkeep.ps1 -Compact
.EXAMPLE
scripts\run-upkeep.ps1 -Restore 2026-01-02-0001
#>
[CmdletBinding()]
param(
    [switch]$Apply,
    [switch]$Compact,
    [switch]$Unattended,
    [uint32]$QuietMinutes = 15,
    [string[]]$Also = @(),
    [string[]]$Except = @(),
    [string]$Restore = '',
    [string]$Into = '',
    [switch]$Schedule,
    [string]$Distro = '',
    [string]$Projects = '~/projects',
    [string]$Repository = 'william-sollers_xbox/appsec-review-run-data'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$TaskName = 'AppSec-Review-Upkeep'
$KeepaliveTask = 'AppSec-Review-WSL-Keepalive'
$StateFolder = Join-Path $env:LOCALAPPDATA 'AppSecReview\upkeep'
$ConnectPauses = @(5, 15, 30, 60)
$DiskWaitSeconds = 120  # WSL releases its disk a moment after it was shut down
$ShutdownTries = 5      # other programs may start WSL again before its disk could be opened
$Refusal = @()
$Running = $null        # what the last check of WSL found: docker, stack
$Selection = @($Also | ForEach-Object { '--also', $_ }) + @($Except | ForEach-Object { '--except', $_ })

function Write-Step([string]$Text) { Write-Host "[run-upkeep $(Get-Date -Format 'HH:mm:ss')] $Text" }

function Format-GiB([double]$Bytes) { '{0:N1} GiB' -f ($Bytes / 1GB) }

# Exists while Docker, WSL or the stack may be off because of a pass, and says what has to be started again.
function Get-RestartMarker { Join-Path $StateFolder 'restarting' }

function Write-Json([string]$Path, $Value) {
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $Path) | Out-Null
    # After a power cut the marker has to be there completely or not at all.
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes(($Value | ConvertTo-Json -Depth 8))
    $file = [IO.FileStream]::new("$Path.new", 'Create', 'Write', 'None', 4096, 'WriteThrough')
    try { $file.Write($bytes, 0, $bytes.Length) } finally { $file.Dispose() }
    Move-Item -Force -LiteralPath "$Path.new" -Destination $Path
}

function Read-Json([string]$Path) {
    if (Test-Path -LiteralPath $Path) { Get-Content -Raw -Encoding UTF8 -LiteralPath $Path | ConvertFrom-Json }
}

function Get-WslDisk([string]$Name) {
    $root = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss'
    $found = @(Get-ChildItem $root -ErrorAction SilentlyContinue | Get-ItemProperty)
    if (-not $found) {
        throw "Windows shows no WSL distribution to $env:USERNAME. It shows them only while that user's profile is loaded: sign in, or use a scheduled task of that user"
    }
    $picked = if ($Name) { $found | Where-Object { $_.DistributionName -eq $Name } }
              else { $found | Where-Object { $_.PSChildName -eq (Get-ItemProperty $root).DefaultDistribution } }
    if (-not $picked -or $picked.DistributionName -like 'docker-desktop*') {
        throw "Name the WSL distribution with -Distro; found: $($found.DistributionName -join ', ')"
    }
    $file = if ($picked.PSObject.Properties['VhdFileName']) { $picked.VhdFileName } else { 'ext4.vhdx' }
    [pscustomobject]@{ Distro = $picked.DistributionName; Path = Join-Path ($picked.BasePath -replace '^\\\\\?\\', '') $file }
}

function ConvertTo-LinuxPath([string]$Path) {
    if ($Path -match '^\\\\wsl(\.localhost|\$)\\[^\\]+(\\.*)$') { return $Matches[2] -replace '\\', '/' }
    if ($Path -match '^([A-Za-z]):(\\.*)$') { return '/mnt/' + $Matches[1].ToLower() + ($Matches[2] -replace '\\', '/') }
    throw "WSL can't read $Path; run this script from a local drive"
}

function Invoke-Wsl([string[]]$Arguments) {
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $env:WSL_UTF8 = '1'
    try {
        & wsl.exe @Arguments 2>&1 | ForEach-Object { "$_" }
    } finally {
        $ErrorActionPreference = $previous
    }
}

function Invoke-Linux([string[]]$Command, [switch]$Root) {
    # wsl.exe ends with -1 when it did not reach the distribution; everything run here may be repeated.
    $arguments = @('-d', $Disk.Distro) + $(if ($Root) { @('-u', 'root') }) + @('--cd', '/', '--exec') + $Command
    foreach ($pause in $ConnectPauses + 0) {
        $lines = [Collections.Generic.List[string]]::new()
        Invoke-Wsl $arguments | ForEach-Object { $lines.Add($_); Write-Host "  $_" }
        $code = $LASTEXITCODE
        if ($code -ne -1) {
            return [pscustomobject]@{ Code = $code; Last = $(if ($lines.Count) { $lines[-1] } else { '' }); Lines = $lines }
        }
        if ($pause) { Start-Sleep -Seconds $pause }
    }
    throw "WSL does not answer: $($lines -join ' ')"
}

function Invoke-Upkeep([string[]]$Arguments) {
    $file = Join-Path $StateFolder 'result.json'
    New-Item -ItemType Directory -Force -Path $StateFolder | Out-Null
    Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue
    $script = ConvertTo-LinuxPath (Join-Path $PSScriptRoot 'run-upkeep.py')
    $command = @('python3', '-B', $script) + $Arguments + @('--projects', $Projects, '--result', (ConvertTo-LinuxPath $file))
    $done = Invoke-Linux $command
    if ($done.Code -eq 3) {
        $from = [Math]::Max(0, $done.Lines.FindIndex({ param($line) $line -like 'refused:*' }))
        $script:Refusal = @($done.Lines | Select-Object -Skip $from | ForEach-Object { $_.Trim() })
    }
    [pscustomobject]@{ Code = $done.Code; Last = $done.Last; Result = Read-Json $file }
}

function Get-StoredToken {
    # The archive account's sign-in on Windows; WSL needs none of its own.
    if (-not (Get-Command gh -ErrorAction SilentlyContinue)) { return }
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    & gh auth token --hostname github.com --user ($Repository -split '/')[0] 2>$null
    $ErrorActionPreference = $previous
}

function Invoke-WithToken([scriptblock]$Action) {
    $before = $env:GH_TOKEN, $env:WSLENV
    try {
        $token = Get-StoredToken
        if (-not $token) { $token = $env:GH_TOKEN }     # a chat or workflow brings its own
        if ($token) {
            $env:GH_TOKEN = $token
            $env:WSLENV = (@($env:WSLENV, 'GH_TOKEN/u') | Where-Object { $_ }) -join ':'
        }
        & $Action
    } finally {
        $env:GH_TOKEN, $env:WSLENV = $before
    }
}

function Import-DiskFunction {
    # Windows' own disk function. Unlike diskpart it needs no administrator, and the disk is never
    # attached: only this process holds it, so it is free again however the process ends.
    if (-not ('AppSecReview.WslDisk' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace AppSecReview {
    public static class WslDisk {
        [StructLayout(LayoutKind.Sequential)] struct StorageType { public uint Device; public Guid Vendor; }
        [StructLayout(LayoutKind.Sequential)] struct CompactParameters { public uint Version; public uint Reserved; }
        [DllImport("virtdisk.dll", CharSet = CharSet.Unicode)]
        static extern int OpenVirtualDisk(ref StorageType type, string path, uint access, uint flags, IntPtr parameters, out IntPtr handle);
        [DllImport("virtdisk.dll")]
        static extern int CompactVirtualDisk(IntPtr handle, uint flags, ref CompactParameters parameters, IntPtr overlapped);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
        public static int Compact(string path) {
            var type = new StorageType { Device = 3, Vendor = new Guid("EC984AEC-A0F9-47e9-901F-71415A66345B") };
            IntPtr handle;
            int error = OpenVirtualDisk(ref type, path, 0x00200000, 0, IntPtr.Zero, out handle);
            if (error != 0) return error;
            try {
                var parameters = new CompactParameters { Version = 1 };
                return CompactVirtualDisk(handle, 0, ref parameters, IntPtr.Zero);
            } finally { CloseHandle(handle); }
        }
    }
}
'@
    }
}

function Invoke-Compaction([string]$Path) {
    # False when somebody started WSL again before the disk could be opened. Once it is open, WSL can't start.
    $until = (Get-Date).AddSeconds($DiskWaitSeconds)
    while (($code = [AppSecReview.WslDisk]::Compact($Path)) -eq 32) {
        if ((Invoke-Wsl @('--list', '--running', '--quiet')) -contains $Disk.Distro) { return $false }
        if ((Get-Date) -ge $until) { throw "$Path is still in use" }
        Start-Sleep -Milliseconds 50
    }
    if ($code -ne 0) { throw "compacting $Path failed: $([ComponentModel.Win32Exception]::new($code).Message)" }
    $true
}

function Get-OtherDistros {
    $listed = @(Invoke-Wsl @('--list', '--running', '--quiet') | ForEach-Object { $_.Trim() })
    if ($LASTEXITCODE -ne 0) { throw "the running WSL distributions can't be listed: $($listed -join ' ')" }
    @($listed | Where-Object { $_ -and $_ -ne $Disk.Distro })
}

function Test-InUse([uint32]$Minutes) {
    # What can't be checked counts as in use. The reasons are in $Refusal.
    $idle = Invoke-Upkeep (@('idle') + $(if ($Minutes) { @('--minutes', "$Minutes") }))
    if ($idle.Code -eq 3) { return $true }
    if ($idle.Code -eq 0) { $script:Running = $idle.Result.running }
    $reason = if ($idle.Code -ne 0) { "it can't be checked whether WSL is in use: $($idle.Last)" } else {
        try {
            $others = Get-OtherDistros
            if ($others) { "other WSL distributions are running: $($others -join ', ')" }
        } catch { "$_" }
    }
    if (-not $reason) { return $false }
    $script:Refusal = @($reason)
    Write-Step "refused: $reason"
    $true
}

function Stop-Wsl {
    try { Stop-ScheduledTask -TaskName $KeepaliveTask -ErrorAction Stop } catch { }     # not every host has it
    Invoke-Wsl @('--shutdown') | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "wsl --shutdown failed with exit code $LASTEXITCODE" }
}

function Test-Keepalive {
    $task = Get-ScheduledTask -TaskName $KeepaliveTask -ErrorAction SilentlyContinue
    if ($task -and $task.State -eq 'Running') { return $true }
    [bool](Get-CimInstance Win32_Process -Filter "Name='wsl.exe'" | Where-Object { $_.CommandLine -match 'sleep infinity' })
}

function Start-Keepalive {
    # Without an open session WSL ends itself, and Docker with it.
    try {
        Start-ScheduledTask -TaskName $KeepaliveTask -ErrorAction Stop
        return
    } catch { }
    if (-not (Test-Keepalive)) {
        Start-Process wsl.exe -ArgumentList '-d', $Disk.Distro, '--', 'sleep', 'infinity' -WindowStyle Hidden
    }
}

function Start-Again($Receipt) {
    # Starts what the marker names; without a list, that is everything. Each part is tried even when one before
    # it failed. The marker goes as soon as all of it is up; that a review could not start yet is another problem.
    $before = try { (Read-Json (Get-RestartMarker)).before } catch { }
    if (-not $before) { $before = [pscustomobject]@{ docker = $true; stack = $true; keepalive = $true } }
    Write-Step "Starting WSL$(if ($before.docker) { ', Docker' })$(if ($before.stack) { ' and the Dagster stack' })"
    $problems = @()
    try {
        $read = Invoke-Linux @('grep', '-m1', 'PRETTY_NAME', '/etc/os-release')
        $Receipt.wsl_disk_readable = $read.Code -eq 0
        if ($read.Code -ne 0) { $problems += "WSL can't read its disk: $($read.Last)" }
    } catch { $problems += "$_" }
    if ($before.docker) {
        try {
            $docker = Invoke-Linux @('systemctl', 'start', 'docker') -Root
            if ($docker.Code -ne 0) { $problems += "Docker did not start: $($docker.Last)" }
        } catch { $problems += "$_" }
    }
    if ($before.keepalive) { try { Start-Keepalive } catch { $problems += "WSL will not stay open: $_" } }
    $up = -not $problems
    if ($before.stack) {
        try {
            $stack = Invoke-Upkeep @('start')
            $up = $up -and $stack.Result -and $stack.Result.up
            if ($stack.Code -ne 0) { $problems += $stack.Last }
        } catch { $problems += "$_"; $up = $false }
    }
    if ($up) { Remove-Item -LiteralPath (Get-RestartMarker) -ErrorAction SilentlyContinue }
    $Receipt.problems += $problems
    $Receipt.review_could_start = if ($before.stack) { -not $problems } else { 'not checked' }
}

function Invoke-Repair($Receipt) {
    # Starts what a cut-off pass left off, but nothing while a review may be active.
    Write-Step 'An earlier pass was cut off after it stopped Docker or WSL'
    $check = Invoke-Upkeep @('start', '--check')
    if ($check.Code -ne 0) {
        if ($check.Code -ne 3) {
            $script:Refusal = @("it can't be checked whether a review is active: $($check.Last)")
            Write-Step "refused: $Refusal"
        }
        return 'refused'
    }
    Start-Again $Receipt
    # Docker or the stack needs a person first, and a review must not wait for hours of archiving.
    if (Test-Path -LiteralPath (Get-RestartMarker)) { 'failed' } else { 'done' }
}

function Get-Room($Result) {
    $size = (Get-Item -LiteralPath $Disk.Path).Length
    $last = Read-Json (Join-Path $StateFolder 'compaction.json')
    $left = if ($last -and $last.ok) { $last.empty_bytes } else { 0 }
    $room = [pscustomobject]@{
        Size = $size; Empty = [Math]::Max([long]0, $size - $Result.used_bytes)
        Free = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($Disk.Path)).AvailableFreeSpace; Reason = ''
    }
    if ($Result.compaction_due) { $room.Reason = 'space was freed since the last compaction' }
    elseif ($room.Empty - $left -gt $room.Free) { $room.Reason = 'the disk file holds more empty space than its drive has left' }
    $room
}

function Invoke-DiskPass($Receipt, $Room) {
    # Returns 'refused' when something is in use; then Docker and WSL run as before.
    if (Test-InUse $QuietMinutes) { return 'refused' }
    if (-not $Compact) {
        $images = Invoke-Upkeep @('images', '--apply')
        if ($images.Code -eq 3) { return 'refused' }
        if ($images.Code -ne 0) { $Receipt.problems += "images: $($images.Last)" }
        if ($images.Result) { $Receipt.images = @($images.Result.images) }
    }

    # A full pass leaves the host ready for a review; -Compact leaves it as it was.
    $before = if ($Compact) { @{ docker = $Running.docker; stack = $Running.stack; keepalive = Test-Keepalive } } else { $null }
    Write-Json (Get-RestartMarker) @{ since = [DateTime]::UtcNow.ToString('o'); before = $before }
    $stopped = $true
    $outcome = 'done'
    $compacted = @{ ok = $false; empty_bytes = 0; at = [DateTime]::UtcNow.ToString('o') }
    try {
        $stop = Invoke-Upkeep @('stop')
        if ($stop.Code -eq 3) {
            $stopped = $false
            Remove-Item -LiteralPath (Get-RestartMarker)
            return 'refused'
        }
        if ($stop.Code -ne 0) { throw $stop.Last }
        $null = Invoke-Linux @('systemctl', 'stop', 'docker.socket', 'docker', 'containerd') -Root
        Write-Step 'Marking the empty space in the WSL disk'
        $trim = Invoke-Linux @('/usr/sbin/fstrim', '-av') -Root     # wsl --exec looks only in /bin and /usr/bin
        if ($trim.Code -ne 0) { throw "fstrim failed: $($trim.Last)" }
        Import-DiskFunction     # takes a second, and the disk has to be opened right after the shutdown
        # The Copilot app, for example, starts WSL again a second after a shutdown.
        foreach ($try in 1..$ShutdownTries) {
            # Somebody may have started work since the first check; wsl --shutdown would end it.
            if (Test-InUse 0) { $outcome = 'refused'; break }
            Write-Step "Compacting $($Disk.Path); WSL is off meanwhile, this can take more than an hour"
            Stop-Wsl
            if ($compacted.ok = Invoke-Compaction $Disk.Path) { break }
            Write-Step 'Another program started WSL again before its disk could be opened'
        }
        if ($compacted.ok) {
            $size = (Get-Item -LiteralPath $Disk.Path).Length
            $compacted.empty_bytes = [Math]::Max([long]0, $size - ($Room.Size - $Room.Empty))
            $Receipt.disk_after_bytes = $size
            $Receipt.disk_freed_bytes = $Room.Size - $size
            Write-Step "The disk file shrank from $(Format-GiB $Room.Size) to $(Format-GiB $size)"
        } elseif ($outcome -eq 'done') { throw "another program started WSL again after each of $ShutdownTries shutdowns" }
    } catch {
        $Receipt.problems += "compaction: $_"
        Write-Step "FAILED: $_"
    } finally {
        if ($stopped) {
            Start-Again $Receipt
            if ($outcome -eq 'done') { Write-Json (Join-Path $StateFolder 'compaction.json') $compacted }
        }
    }
    if ($compacted.ok) {
        $null = Invoke-Linux @('bash', '-c', 'rm -f ~/.config/appsec-review/upkeep/compaction-due')
    }
    $outcome
}

function Invoke-Pass {
    $started = [DateTime]::UtcNow
    $receipt = [ordered]@{
        started_at = $started.ToString('o'); finished_at = $null; host = $env:COMPUTERNAME; distro = $Disk.Distro
        repository = $Repository; archived = @(); test_folders = @(); images = @(); disk = $Disk.Path
        disk_before_bytes = $null; disk_after_bytes = $null; disk_freed_bytes = 0; wsl_disk_readable = $null
        review_could_start = $null; problems = @()
    }
    $first = $null
    $outcome = if (Test-Path -LiteralPath (Get-RestartMarker)) { Invoke-Repair $receipt } else { 'done' }
    if ($outcome -eq 'done' -and $Compact) {
        $first = Invoke-Upkeep @('idle')
        if ($first.Code -eq 3) { $outcome = 'refused' } elseif ($first.Code -ne 0) {
            $outcome = 'failed'
            $receipt.problems += "it can't be checked whether WSL is in use: $($first.Last)"
        }
    } elseif ($outcome -eq 'done') {
        $archive = @('archive', '--apply', '--repository', $Repository, '--quiet-minutes', "$QuietMinutes") + $Selection
        $first = Invoke-WithToken { Invoke-Upkeep $archive }
        if ($first.Result) {
            $receipt.archived = @($first.Result.archived)
            $receipt.problems += @($first.Result.failed | ForEach-Object { "$($_.run): $($_.error)" })
        } elseif ($first.Code -notin 0, 3) { $receipt.problems += "archive: $($first.Last)" }
        if ($first.Code -eq 3) { $outcome = 'refused' } elseif ($first.Result) {
            $tests = Invoke-Upkeep @('tests', '--apply', '--quiet-minutes', "$QuietMinutes")
            if ($tests.Result) {
                $first = $tests         # it knows how much space is used now
                $receipt.test_folders = @($tests.Result.test_folders)
                $receipt.problems += @($tests.Result.failed | ForEach-Object { "$($_.folder): $($_.error)" })
            } elseif ($tests.Code -notin 0, 3) { $receipt.problems += "test folders: $($tests.Last)" }
            if ($tests.Code -eq 3) { $outcome = 'refused' }
        }
    }

    if ($outcome -eq 'done' -and $first.Result) {
        $room = Get-Room $first.Result
        if ($Compact) { $room.Reason = 'you asked for it' }
        $receipt.disk_before_bytes = $room.Size
        $last = Read-Json (Join-Path $StateFolder 'compaction.json')
        if (-not $room.Reason) {
            Write-Step 'The WSL disk needs no compaction.'
        } elseif ($Unattended -and $last -and -not $last.ok) {
            # Otherwise every scheduled pass would switch WSL off again for nothing.
            $receipt.problems += 'the last compaction failed; run scripts\run-upkeep.ps1 -Compact by hand to try again'
        } else {
            Write-Step "The WSL disk is compacted, because $($room.Reason)."
            $outcome = Invoke-DiskPass $receipt $room
        }
    }

    $receipt.finished_at = [DateTime]::UtcNow.ToString('o')
    $receipt.outcome = if ($receipt.problems) { 'failed' } else { $outcome }
    $receipt.refused_because = @(if ($outcome -eq 'refused') { $Refusal })
    $changed = $receipt.archived -or $receipt.test_folders -or $receipt.images -or $null -ne $receipt.review_could_start
    $name = if ($changed) { 'receipt-{0:yyyyMMdd-HHmmss}.json' -f $started } else { 'last-check.json' }
    Write-Json (Join-Path $StateFolder $name) $receipt
    foreach ($problem in $receipt.problems) { Write-Step "PROBLEM: $problem" }
    Write-Step ("{0}: {1} runs archived, {2} test folders deleted, {3} images removed, {4} freed on the drive. Receipt: {5}" -f
        $receipt.outcome, @($receipt.archived).Count, @($receipt.test_folders).Count,
        @($receipt.images | Where-Object { $_ -and -not $_.PSObject.Properties['error'] }).Count,
        (Format-GiB $receipt.disk_freed_bytes), (Join-Path $StateFolder $name))
    @{ done = 0; failed = 1; refused = 3 }[$receipt.outcome]
}

function Show-Plan {
    $archive = Invoke-Upkeep (@('archive', '--repository', $Repository) + $Selection)
    if ($archive.Code -ne 0) { return $archive.Code }
    $tests = Invoke-Upkeep @('tests')
    $images = Invoke-Upkeep (@('images') + $Selection)
    $room = Get-Room $archive.Result
    Write-Step "WSL disk $($Disk.Path): $(Format-GiB $room.Size), of which $(Format-GiB $room.Empty) empty; $(Format-GiB $room.Free) free on its drive"
    $reason = if ($room.Reason) { $room.Reason } elseif ($archive.Result.outstanding) { 'runs would be deleted' } else { '' }
    Write-Step $(if ($reason) { "It would be compacted, because $reason." } else { 'It needs no compaction.' })
    Write-Step 'Nothing was changed. Run again with -Apply to do this.'
    [Math]::Max($tests.Code, $images.Code)
}

function Register-Upkeep {
    if ($PSScriptRoot -like '\\*' -or (Test-Path -LiteralPath (Join-Path $PSScriptRoot '..\.git') -PathType Leaf)) {
        throw 'Run -Schedule from the main checkout on a Windows drive; a worktree or WSL folder may be gone later.'
    }
    if (-not (Get-StoredToken)) {
        $account = ($Repository -split '/')[0]
        throw "The task could not upload: sign in as $account first, with: gh auth login --hostname github.com"
    }
    $arguments = '-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}" -Apply -Unattended -QuietMinutes {1} -Distro {2} -Projects "{3}" -Repository {4}' -f
        $PSCommandPath, $QuietMinutes, $Disk.Distro, $Projects, $Repository
    $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument $arguments
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(5) -RepetitionInterval (New-TimeSpan -Hours 1)
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew `
        -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    $principal = New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) `
        -LogonType Interactive -RunLevel Limited
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Principal $principal `
        -Force | Out-Null
    Write-Step "Task '$TaskName' now looks every hour for finished runs. Remove it with: Unregister-ScheduledTask $TaskName"
    0
}

function Invoke-Main {
    New-Item -ItemType Directory -Force -Path $StateFolder | Out-Null
    try { $lock = [IO.File]::Open((Join-Path $StateFolder 'lock'), 'OpenOrCreate', 'ReadWrite', 'None') }
    catch [IO.IOException] { Write-Step 'refused: another pass is running'; return 3 }
    try {
        if (($Apply -or $Compact) -and -not $Restore -and -not $Schedule) { return Invoke-Pass }
        if (Test-Path -LiteralPath (Get-RestartMarker)) {
            Write-Step 'NOTE: an earlier pass was cut off after it stopped Docker or WSL. The next pass with -Apply or -Compact starts what is still off.'
        }
        if ($Schedule) { Register-Upkeep } elseif ($Restore) {
            $command = @('restore', $Restore, '--repository', $Repository) + $(if ($Into) { @('--into', $Into) })
            (Invoke-WithToken { Invoke-Upkeep $command }).Code
        } else { Show-Plan }
    } finally { $lock.Dispose() }
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        $Disk = Get-WslDisk $Distro
        $code = Invoke-Main
    } catch {
        Write-Step "error: $_"
        $code = 1
    }
    exit $code
}
