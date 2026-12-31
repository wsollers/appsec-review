"""scripts/run-upkeep.ps1 with the calls into WSL and the shutdown replaced; nothing here reaches WSL."""

from __future__ import annotations

from collections.abc import Callable
import json
from pathlib import Path
import re
import shutil
import subprocess
from typing import Any

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "run-upkeep.ps1"
SHELL = shutil.which("powershell")
GIB = 2**30

if SHELL is None:
    pytest.skip("run-upkeep.ps1 needs Windows PowerShell", allow_module_level=True)

# Every call is noted in $Calls. $Answers gives an exit code, a last line or a result per call.
PRELUDE = r"""
$ErrorActionPreference = 'Stop'
. '@SCRIPT@' @SWITCHES@
$StateFolder = '@ROOT@\state'
$Disk = [pscustomobject]@{ Distro = 'Test'; Path = '@ROOT@\ext4.vhdx' }
$DiskWaitSeconds = 0
$ConnectPauses = @(0)
$Calls = [Collections.Generic.List[string]]::new()
$Answers = @{}
$Archived = @{ archived = @(); failed = @(); used_bytes = 1GB; compaction_due = $true; outstanding = 0 }

function Get-Answer([string]$Call) {
    $Calls.Add($Call)
    if ($Answers.ContainsKey($Call)) {
        if ($Answers[$Call] -is [string]) { throw $Answers[$Call] }
        return $Answers[$Call]
    }
    0
}
function Invoke-Upkeep([string[]]$Arguments) {
    $code = Get-Answer ($Arguments -join ' ')
    if ($code -eq 3) { $script:Refusal = @("refused: $($Arguments[0])") }
    $result = switch ($Arguments[0]) { 'archive' { $Archived } 'images' { @{ images = @() } } default { @{} } }
    [pscustomobject]@{ Code = $code; Last = "last line of $($Arguments[0])"
        Result = $(if ($code -ne 3) { $result | ConvertTo-Json -Depth 5 | ConvertFrom-Json }) }
}
function Invoke-Linux([string[]]$Command, [switch]$Root) {
    [pscustomobject]@{ Code = Get-Answer ($Command -join ' '); Last = "last line of $($Command[0])"; Lines = @() }
}
function Get-OtherDistros { }
function Stop-Wsl { $null = Get-Answer 'shutdown' }
function Start-Keepalive { $null = Get-Answer 'keepalive' }
function Invoke-Compaction([string]$Path) {
    $null = Get-Answer 'compact'
    $file = [IO.File]::OpenWrite($Path)
    try { $file.SetLength(4GB) } finally { $file.Dispose() }
}
"""
STOPPING = ["stop", "systemctl stop docker.socket docker containerd", "fstrim -av", "shutdown", "compact"]
STARTING = ["systemctl start docker", "keepalive", "start"]
ARCHIVE = "archive --apply --repository william-sollers_xbox/appsec-review-run-data"
UNATTENDED = f"{ARCHIVE} --quiet-minutes 15"


@pytest.fixture
def powershell(tmp_path: Path) -> Callable[..., Any]:
    disk = tmp_path / "ext4.vhdx"
    disk.touch()
    # Larger than a 32-bit number, without taking the room.
    subprocess.run(["fsutil", "sparse", "setflag", str(disk)], check=True, capture_output=True)
    with disk.open("r+b") as file:
        file.seek(6 * GIB - 1)
        file.write(b"\0")

    def run(body: str, switches: str = "-Apply") -> Any:
        """Runs the body after the replacements; its $Out comes back together with the calls."""
        script = tmp_path / "case.ps1"
        text = f"{PRELUDE}\n$Out = $null\n{body}\n"
        for name, value in {"@SCRIPT@": SCRIPT, "@ROOT@": tmp_path, "@SWITCHES@": switches}.items():
            text = text.replace(name, str(value))
        out = tmp_path / "out.json"
        script.write_text(f"{text}[IO.File]::WriteAllText('{out}', "
                          "(ConvertTo-Json -Depth 8 @{ out = $Out; calls = $Calls }))\n", encoding="utf-8-sig")
        done = subprocess.run([str(SHELL), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)],
                              text=True, capture_output=True, check=False)
        assert done.returncode == 0, done.stdout + done.stderr
        return {**json.loads(out.read_text(encoding="utf-8")), "shown": done.stdout}

    return run


def receipts(root: Path) -> list[dict[str, Any]]:
    return [json.loads(path.read_text(encoding="utf-8")) for path in sorted((root / "state").glob("receipt-*.json"))]


def test_a_full_pass_compacts_and_starts_everything_again(powershell: Callable[..., Any], tmp_path: Path) -> None:
    done = powershell("$Archived.archived = @(@{ run = 'appsec-review/2026-01-02-0001' }); $Out = Invoke-Main")
    assert done["out"] == 0
    assert done["calls"] == [ARCHIVE, "idle", "images --apply", *STOPPING, *STARTING,
                             "bash -c rm -f ~/.config/appsec-review/upkeep/compaction-due"]
    (receipt,) = receipts(tmp_path)
    assert (receipt["outcome"], receipt["review_could_start"], receipt["problems"]) == ("done", True, [])
    assert (receipt["disk_before_bytes"], receipt["disk_freed_bytes"]) == (6 * GIB, 2 * GIB)
    assert receipt["archived"] == [{"run": "appsec-review/2026-01-02-0001"}]
    assert not (tmp_path / "state/restarting").exists()


@pytest.mark.parametrize(("broken", "answer", "problem"), [
    ("stop", "1", "last line of stop"),
    ("fstrim -av", "1", "fstrim failed: last line of fstrim"),
    ("fstrim -av", "'no answer'", "no answer"),
    ("shutdown", "'it broke'", "it broke"),
    ("compact", "'it broke'", "it broke"),
], ids=["stop", "fstrim", "no-answer", "shutdown", "compact"])
def test_after_a_failure_everything_is_started_again(powershell: Callable[..., Any], tmp_path: Path, broken: str,
                                                     answer: str, problem: str) -> None:
    done = powershell(f"$Answers['{broken}'] = {answer}; $Out = Invoke-Main")
    assert done["out"] == 1
    assert done["calls"][-3:] == STARTING and "compact" not in done["calls"][done["calls"].index(broken) + 1:]
    (receipt,) = receipts(tmp_path)
    assert receipt["problems"] == [f"compaction: {problem}"] and receipt["review_could_start"] is True

    # The hourly pass doesn't switch WSL off for this again; a pass by hand does.
    again = powershell("$Out = Invoke-Main", "-Apply -Unattended")
    assert again["out"] == 1 and again["calls"] == [UNATTENDED] and "by hand" in again["shown"]
    by_hand = powershell("$Out = Invoke-Main")
    assert by_hand["out"] == 0 and "compact" in by_hand["calls"]


@pytest.mark.parametrize(("refusing", "calls"), [
    (UNATTENDED, [UNATTENDED]),
    ("idle --minutes 15", [UNATTENDED, "idle --minutes 15"]),
    ("images --apply", [UNATTENDED, "idle --minutes 15", "images --apply"]),
    ("stop", [UNATTENDED, "idle --minutes 15", "images --apply", "stop"]),
], ids=["archive", "idle", "images", "stop"])
def test_a_refusal_stops_nothing(powershell: Callable[..., Any], tmp_path: Path, refusing: str, calls: list[str]) -> None:
    done = powershell(f"$Answers['{refusing}'] = 3; $Out = Invoke-Main", "-Apply -Unattended")
    assert done["out"] == 3 and done["calls"] == calls
    check = json.loads((tmp_path / "state/last-check.json").read_text(encoding="utf-8"))
    assert (check["outcome"], check["refused_because"]) == ("refused", [f"refused: {refusing.split()[0]}"])
    assert not receipts(tmp_path) and not (tmp_path / "state/restarting").exists()


def test_another_running_distribution_prevents_the_shutdown(powershell: Callable[..., Any]) -> None:
    done = powershell("function Get-OtherDistros { 'Debian' }; $Out = Invoke-Main")
    assert done["out"] == 3 and done["calls"] == [ARCHIVE, "idle"] and "are running: Debian" in done["shown"]


def test_a_pass_that_was_cut_off_is_followed_by_a_start(powershell: Callable[..., Any], tmp_path: Path) -> None:
    (tmp_path / "state").mkdir()
    (tmp_path / "state/restarting").write_text("{}")
    failed = powershell("$Archived.compaction_due = $false; $Answers['start'] = 1; $Out = Invoke-Main")
    assert failed["out"] == 1 and failed["calls"] == [*STARTING, ARCHIVE] and (tmp_path / "state/restarting").exists()
    done = powershell("$Archived.compaction_due = $false; $Out = Invoke-Main")
    assert done["out"] == 0 and done["calls"] == [*STARTING, ARCHIVE] and not (tmp_path / "state/restarting").exists()


def test_the_disk_is_compacted_only_when_it_helps(powershell: Callable[..., Any]) -> None:
    done = powershell(r"""
$Archived.compaction_due = $false
$free = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($Disk.Path)).AvailableFreeSpace
$Out = foreach ($used in 1GB, (-$free)) { $Archived.used_bytes = $used; "$((Get-Room ([pscustomobject]$Archived)).Reason)" }
""")
    assert done["out"] == ["", "the disk file holds more empty space than its drive has left"]


def test_without_apply_nothing_is_changed(powershell: Callable[..., Any], tmp_path: Path) -> None:
    done = powershell("$Out = Invoke-Main", "-Also 2026-01-02-0002")
    assert done["out"] == 0 and re.search(r"6[.,]0 GiB, of which 5[.,]0 GiB empty", done["shown"])
    assert done["calls"] == [f"{ARCHIVE.replace(' --apply', '')} --also 2026-01-02-0002", "images --also 2026-01-02-0002"]
    assert not (tmp_path / "state").exists()


def test_two_passes_do_not_run_at_once(powershell: Callable[..., Any]) -> None:
    done = powershell(r"""
$null = New-Item -ItemType Directory $StateFolder
$held = [IO.File]::Open("$StateFolder\lock", 'OpenOrCreate', 'ReadWrite', 'None')
$Out = Invoke-Main
""")
    assert done["out"] == 3 and done["calls"] == []


@pytest.mark.parametrize(("task", "answer", "calls", "record"), [
    ("", "True", [], "SKIPPED: not set up on this host"),
    ("Ready", "False", ["check"], "SKIPPED: space is not short; outstanding upkeep will be done after this review"),
    ("Ready", "", ["check"], "SKIPPED: the free space could not be checked (exit code 1: no Python); outstanding"),
    ("Running", "True", ["check", "pass -Apply -Unattended"], "OK: run-upkeep.ps1 ended with exit code 0"),
    ("Compacting", "True", [], "is compacting the WSL disk"),
], ids=["not-set-up", "enough-space", "no-answer", "short", "compacting"])
def test_a_review_waits_for_upkeep_only_when_space_is_short(powershell: Callable[..., Any], tmp_path: Path, task: str,
                                                            answer: str, calls: list[str], record: str) -> None:
    intake = (SCRIPT.parent / "windows-review-intake.ps1").read_text(encoding="utf-8")
    check = re.search(r"^function Test-SpaceIsShort \{.*?^\}", intake, re.S | re.M)
    step = re.search(r"^# 0\. .*?(?=^# 1\. )", intake, re.S | re.M)
    assert check and step
    (tmp_path / "run-upkeep.ps1").write_text(
        "param([switch]$Apply, [switch]$Unattended, $Distro, $Projects)\n"
        "$Calls.Add(\"pass $(if ($Apply) { '-Apply' }) $(if ($Unattended) { '-Unattended' })\")\n"
        "$Calls.Add(\"$Distro $Projects\")\nexit 0\n")
    if task == "Compacting":
        (tmp_path / "AppSecReview/upkeep").mkdir(parents=True)
        (tmp_path / "AppSecReview/upkeep/restarting").write_text("{}")
    free = (2, 1) if task == "Running" else (1, 2)
    done = powershell(f"""
$env:LOCALAPPDATA = '{tmp_path}'
$env:SystemDrive = 'C:'
$DryRun = [switch]$false; $WslDistro = 'Test'; $WslCheckout = '/home/x/projects/appsec-review'
function Get-ScheduledTask {{ {f"[pscustomobject]@{{ State = '{task.replace('Compacting', 'Running')}' }}" if task else ""} }}
function Get-ItemProperty {{ [pscustomobject]@{{ DistributionName = 'Test'; BasePath = '\\\\?\\D:\\WSL\\Test' }} }}
function Get-PSDrive($Name) {{ [pscustomobject]@{{ Free = @{{ C = {free[0]}; D = {free[1]} }}[$Name] }} }}
function Invoke-WslBash([string]$Script) {{
    $Calls.Add('check'); $script:asked = $Script
    [pscustomobject]@{{ ExitCode = {0 if answer else 1}; Text = '{answer}'; ErrorText = 'no Python' }}
}}
function Add-StepRecord($Name, $Status, $Detail) {{ $script:Out = "${{Status}}: $Detail" }}
{check[0]}
try {{
{step[0]}
}} catch {{ $Out = "$_" }}
$Out = @($Out, "$(try {{ $asked }} catch {{ }})")
""")
    shown, asked = done["out"]
    assert record in shown
    assert done["calls"] == [*calls, *(["Test /home/x/projects"] if "pass" in " ".join(calls) else [])]
    assert ("windows_drive_warning(1) is not None" in asked) == ("check" in calls)


def test_the_disk_is_found_in_the_registry(powershell: Callable[..., Any]) -> None:
    done = powershell(r"""
function Get-ChildItem { 1 }
function Get-ItemProperty([string]$Path) {
    if ($Path) { return [pscustomobject]@{ DefaultDistribution = '{2}' } }
    [pscustomobject]@{ PSChildName = '{1}'; DistributionName = 'docker-desktop'; BasePath = 'C:\d' }
    [pscustomobject]@{ PSChildName = '{2}'; DistributionName = 'Ubuntu'; BasePath = '\\?\D:\WSL\Ubuntu' }
    [pscustomobject]@{ PSChildName = '{3}'; DistributionName = 'Other'; BasePath = 'E:\o'; VhdFileName = 'x.vhdx' }
}
$Out = @((Get-WslDisk '').Path, (Get-WslDisk 'Other').Path)
foreach ($name in 'docker-desktop', 'missing') { try { Get-WslDisk $name } catch { $Out += "$_" } }
$Out += ConvertTo-LinuxPath 'C:\a b\c.py'
$Out += ConvertTo-LinuxPath '\\wsl.localhost\Ubuntu\home\x\c.py'
""")
    hint = "Name the WSL distribution with -Distro; found: docker-desktop, Ubuntu, Other"
    assert done["out"] == [r"D:\WSL\Ubuntu\ext4.vhdx", r"E:\o\x.vhdx", hint, hint, "/mnt/c/a b/c.py", "/home/x/c.py"]


def test_wsl_that_does_not_answer_is_asked_again(powershell: Callable[..., Any]) -> None:
    done = powershell(r"""
. '@SCRIPT@'
$Disk = [pscustomobject]@{ Distro = 'Test'; Path = '' }
$StateFolder = '@ROOT@\state'
$ConnectPauses = @(0, 0)
$script:left = 2
function Invoke-Wsl([string[]]$Arguments) {
    $Calls.Add($Arguments -join ' ')
    if ($script:left-- -gt 0) { 'Wsl/Service/0x8007274c'; cmd /c exit -1; return }
    'something else'; 'refused: the machine is in use'; '  process 7: pytest'; cmd /c exit 3
}
$answer = Invoke-Upkeep @('idle')
$Out = @($answer.Code) + $Refusal
$script:left = 3
try { Invoke-Linux @('true') -Root } catch { $Out += "$_" }
""")
    assert done["out"] == [3, "refused: the machine is in use", "process 7: pytest",
                           "WSL does not answer: Wsl/Service/0x8007274c"]
    assert len(done["calls"]) == 6 and done["calls"][-1] == "-d Test -u root --cd / --exec true"


def test_windows_compacts_a_real_disk_file_without_administrator(powershell: Callable[..., Any]) -> None:
    done = powershell(r"""
. '@SCRIPT@'
$DiskWaitSeconds = 0
Add-Type @'
using System; using System.Runtime.InteropServices;
public static class NewDisk {
    [StructLayout(LayoutKind.Sequential)] struct StorageType { public uint Device; public Guid Vendor; }
    [StructLayout(LayoutKind.Sequential)] struct Parameters {
        public uint Version; public Guid Id; public ulong Size; public uint Block; public uint Sector;
        public IntPtr Parent; public IntPtr Source; }
    [DllImport("virtdisk.dll", CharSet = CharSet.Unicode)] static extern int CreateVirtualDisk(ref StorageType type, string path,
        uint access, IntPtr security, uint flags, uint provider, ref Parameters parameters, IntPtr overlapped, out IntPtr handle);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
    public static int Create(string path) {
        var type = new StorageType { Device = 3, Vendor = new Guid("EC984AEC-A0F9-47e9-901F-71415A66345B") };
        var parameters = new Parameters { Version = 1, Size = 64 << 20, Sector = 512 };
        IntPtr handle;
        int error = CreateVirtualDisk(ref type, path, 0x003f0000, IntPtr.Zero, 0, 0, ref parameters, IntPtr.Zero, out handle);
        if (error == 0) CloseHandle(handle);
        return error;
    }
}
'@
$path = '@ROOT@\real.vhdx'
$Out = @([NewDisk]::Create($path))
Invoke-Compaction $path
$held = [IO.File]::Open($path, 'Open', 'ReadWrite', 'None')
try { Invoke-Compaction $path } catch { $Out += "$_" }
$held.Dispose()
Invoke-Compaction $path
try { Invoke-Compaction '@ROOT@\missing.vhdx' } catch { $Out += "$_" }
""")
    created, in_use, missing = done["out"]
    assert created == 0 and in_use.endswith("real.vhdx is still in use") and "missing.vhdx failed: " in missing
