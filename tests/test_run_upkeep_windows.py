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
$Running = @{ docker = $true; stack = $true }        # what "idle" finds in WSL
$LostTo = 0                                          # shutdowns after which another program starts WSL again
$Archived = @{ archived = @(); failed = @(); used_bytes = 1GB; compaction_due = $true; outstanding = 0 }
$Tests = @{ test_folders = @(); failed = @() }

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
    $result = switch ($Arguments[0]) { 'archive' { $Archived } 'images' { @{ images = @() } } 'start' { @{ up = $true } }
        'tests' { $Tests + @{ used_bytes = $Archived.used_bytes; compaction_due = $Archived.compaction_due } }
        default { @{ used_bytes = 1GB; compaction_due = $false; running = $Running } } }
    [pscustomobject]@{ Code = $code; Last = "last line of $($Arguments[0])"
        Result = $(if ($code -ne 3) { $result | ConvertTo-Json -Depth 5 | ConvertFrom-Json }) }
}
function Invoke-Linux([string[]]$Command, [switch]$Root) {
    [pscustomobject]@{ Code = Get-Answer ($Command -join ' '); Last = "last line of $($Command[0])"; Lines = @() }
}
function Get-OtherDistros { }
function Stop-Wsl { $null = Get-Answer 'shutdown' }
function Test-Keepalive { $true }
function Start-Keepalive { $null = Get-Answer 'keepalive' }
function Import-DiskFunction { }
function Invoke-Compaction([string]$Path) {
    $null = Get-Answer 'compact'
    if (@($Calls -eq 'compact').Count -le $LostTo) { return $false }
    $file = [IO.File]::OpenWrite($Path)
    try { $file.SetLength(4GB) } finally { $file.Dispose() }
    $true
}
"""
STOPPING = ["stop", "systemctl stop docker.socket docker containerd", "/usr/sbin/fstrim -av", "idle", "shutdown", "compact"]
READ = "grep -m1 PRETTY_NAME /etc/os-release"
STARTING = [READ, "systemctl start docker", "keepalive", "start"]
DONE = "bash -c rm -f ~/.config/appsec-review/upkeep/compaction-due"
REPOSITORY = "--repository william-sollers_xbox/appsec-review-run-data"
ARCHIVE = f"archive --apply {REPOSITORY} --quiet-minutes 15"
TESTS = "tests --apply --quiet-minutes 15"
QUIET = "idle --minutes 15"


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
    done = powershell("$Archived.archived = @(@{ run = 'appsec-review/2026-01-02-0001' })\n"
                      "$Tests.test_folders = @(@{ folder = '/home/x/a/test/tmp/b' }); $Out = Invoke-Main")
    assert done["out"] == 0
    assert done["calls"] == [ARCHIVE, TESTS, QUIET, "images --apply", *STOPPING, *STARTING, DONE]
    (receipt,) = receipts(tmp_path)
    assert (receipt["outcome"], receipt["review_could_start"], receipt["problems"]) == ("done", True, [])
    assert (receipt["disk_before_bytes"], receipt["disk_freed_bytes"]) == (6 * GIB, 2 * GIB)
    assert receipt["archived"] == [{"run": "appsec-review/2026-01-02-0001"}]
    assert receipt["test_folders"] == [{"folder": "/home/x/a/test/tmp/b"}]
    assert not (tmp_path / "state/restarting").exists()


@pytest.mark.parametrize("switches", ["-Compact", "-Compact -Apply"])
def test_the_disk_alone_can_be_compacted(powershell: Callable[..., Any], tmp_path: Path, switches: str) -> None:
    """It asks only about work in WSL, and no step that deletes something is reached."""
    done = powershell("$Out = Invoke-Main", switches)
    assert done["out"] == 0
    assert done["calls"] == ["idle", QUIET, *STOPPING, *STARTING, DONE]
    (receipt,) = receipts(tmp_path)
    assert (receipt["outcome"], receipt["disk_freed_bytes"], receipt["review_could_start"]) == ("done", 2 * GIB, True)
    assert not receipt["archived"] and not receipt["images"]


BEFORE = [
    ("$Running.docker = $false; $Running.stack = $false; function Test-Keepalive { $false }", [READ]),
    ("$Running.stack = $false", [READ, "systemctl start docker", "keepalive"]),
    ("", STARTING),
]


@pytest.mark.parametrize(("before", "starting"), BEFORE, ids=["all-off", "stack-off", "all-on"])
@pytest.mark.parametrize("then", [None, "-Compact", "-Apply"], ids=["in-one-go", "cut-off-then-compact", "cut-off-then-apply"])
def test_compacting_alone_starts_only_what_ran_before(powershell: Callable[..., Any], tmp_path: Path, before: str,
                                                      starting: list[str], then: str | None) -> None:
    """Also after a cut, when nothing but the marker still knows what ran."""
    if then is None:
        done = powershell(f"{before}; $Out = Invoke-Main", "-Compact")
        assert done["calls"] == ["idle", QUIET, *STOPPING, *starting, DONE]
        (receipt,) = receipts(tmp_path)
    else:
        cut = powershell(f"""{before}
function Stop-Wsl {{ [IO.File]::Copy((Get-RestartMarker), '@ROOT@\\saved'); throw 'cut off' }}
$Out = Invoke-Main""", "-Compact")
        assert cut["out"] == 1
        shutil.move(tmp_path / "saved", tmp_path / "state/restarting")
        for old in (tmp_path / "state").glob("receipt-*.json"):
            old.unlink()
        done = powershell(f"$Running = @{{ docker = $false; stack = $false }}; $Answers['idle'] = 3; $Answers['{ARCHIVE}'] = 3; $Out = Invoke-Main", then)
        assert done["out"] == 3 and done["calls"] == ["start --check", *starting, "idle" if then == "-Compact" else ARCHIVE]
        (receipt,) = receipts(tmp_path)
    assert receipt["wsl_disk_readable"] is True and not receipt["problems"]
    assert receipt["review_could_start"] == (True if "start" in starting else "not checked")
    assert not (tmp_path / "state/restarting").exists()


def test_a_disk_that_cannot_be_read_afterwards_is_a_problem(powershell: Callable[..., Any], tmp_path: Path) -> None:
    done = powershell(f"$Running.docker = $false; $Running.stack = $false; $Answers['{READ}'] = 1; $Out = Invoke-Main", "-Compact")
    assert done["out"] == 1 and (tmp_path / "state/restarting").exists()
    (receipt,) = receipts(tmp_path)
    assert receipt["wsl_disk_readable"] is False and receipt["problems"] == ["WSL can't read its disk: last line of grep"]


AGAIN = ["idle", "shutdown", "compact"]


@pytest.mark.parametrize(("change", "calls", "code", "said"), [
    ("$LostTo = 2", [*AGAIN, *AGAIN, *AGAIN], 0, "Another program started WSL again"),
    ("$LostTo = 99", [*AGAIN] * 5, 1, "another program started WSL again after each of 5 shutdowns"),
    ("$LostTo = 99; $answer = ${function:Get-Answer}; function Get-Answer([string]$Call) { & $answer $Call; "
     "if ($Call -eq 'compact') { $Answers['idle'] = 3 } }", [*AGAIN, "idle"], 3, "refused"),
], ids=["wins-later", "never-wins", "works-by-then"])
def test_wsl_that_somebody_starts_again_is_shut_down_again(powershell: Callable[..., Any], tmp_path: Path, change: str,
                                                           calls: list[str], code: int, said: str) -> None:
    done = powershell(f"{change}; $Out = Invoke-Main", "-Compact")
    assert done["out"] == code and said in done["shown"]
    assert done["calls"] == ["idle", QUIET, *STOPPING[:3], *calls, *STARTING, *([DONE] if code == 0 else [])]
    (receipt,) = receipts(tmp_path)
    assert receipt["outcome"] == {0: "done", 1: "failed", 3: "refused"}[code]


@pytest.mark.parametrize(("answer", "code"), [(3, 3), (1, 1)], ids=["in-use", "unknown"])
def test_the_disk_alone_is_not_compacted_while_wsl_is_in_use(powershell: Callable[..., Any], answer: int, code: int) -> None:
    done = powershell(f"$Answers['idle'] = {answer}; $Out = Invoke-Main", "-Compact")
    assert done["out"] == code and done["calls"] == ["idle"]


@pytest.mark.parametrize(("broken", "answer", "problem"), [
    ("stop", "1", "last line of stop"),
    ("/usr/sbin/fstrim -av", "1", "fstrim failed: last line of /usr/sbin/fstrim"),
    ("/usr/sbin/fstrim -av", "'no answer'", "no answer"),
    ("shutdown", "'it broke'", "it broke"),
    ("compact", "'it broke'", "it broke"),
], ids=["stop", "fstrim", "no-answer", "shutdown", "compact"])
def test_after_a_failure_everything_is_started_again(powershell: Callable[..., Any], tmp_path: Path, broken: str,
                                                     answer: str, problem: str) -> None:
    done = powershell(f"$Answers['{broken}'] = {answer}; $Out = Invoke-Main")
    assert done["out"] == 1
    assert done["calls"][-len(STARTING):] == STARTING and "compact" not in done["calls"][done["calls"].index(broken) + 1:]
    (receipt,) = receipts(tmp_path)
    assert receipt["problems"] == [f"compaction: {problem}"] and receipt["review_could_start"] is True

    # The hourly pass doesn't switch WSL off for this again; a pass by hand does.
    again = powershell("$Out = Invoke-Main", "-Apply -Unattended")
    assert again["out"] == 1 and again["calls"] == [ARCHIVE, TESTS] and "by hand" in again["shown"]
    by_hand = powershell("$Out = Invoke-Main")
    assert by_hand["out"] == 0 and "compact" in by_hand["calls"]


@pytest.mark.parametrize(("refusing", "calls"), [
    (ARCHIVE, [ARCHIVE]),
    (TESTS, [ARCHIVE, TESTS]),
    (QUIET, [ARCHIVE, TESTS, QUIET]),
    ("images --apply", [ARCHIVE, TESTS, QUIET, "images --apply"]),
    ("stop", [ARCHIVE, TESTS, QUIET, "images --apply", "stop"]),
], ids=["archive", "tests", "idle", "images", "stop"])
def test_a_refusal_stops_nothing(powershell: Callable[..., Any], tmp_path: Path, refusing: str, calls: list[str]) -> None:
    done = powershell(f"$Answers['{refusing}'] = 3; $Out = Invoke-Main", "-Apply -Unattended")
    assert done["out"] == 3 and done["calls"] == calls
    check = json.loads((tmp_path / "state/last-check.json").read_text(encoding="utf-8"))
    assert (check["outcome"], check["refused_because"]) == ("refused", [f"refused: {refusing.split()[0]}"])
    assert not receipts(tmp_path) and not (tmp_path / "state/restarting").exists()


@pytest.mark.parametrize(("change", "reason"), [
    ("$Answers['idle'] = 3", "refused: idle"),
    ("$Answers['idle'] = 1", "it can't be checked whether WSL is in use: last line of idle"),
    ("function Get-OtherDistros { if ($Calls -contains '/usr/sbin/fstrim -av') { 'Debian' } }", "other WSL distributions are running: Debian"),
    ("function Get-OtherDistros { if ($Calls -contains '/usr/sbin/fstrim -av') { throw 'no list' } }", "no list"),
], ids=["in-use", "unknown", "other-distribution", "no-list"])
def test_work_that_starts_during_the_pass_is_not_ended(powershell: Callable[..., Any], tmp_path: Path, change: str,
                                                        reason: str) -> None:
    done = powershell(f"{change}; $Out = Invoke-Main")
    assert done["out"] == 3 and done["calls"] == [ARCHIVE, TESTS, QUIET, "images --apply", *STOPPING[:4], *STARTING]
    (receipt,) = receipts(tmp_path)
    assert (receipt["outcome"], receipt["refused_because"], receipt["review_could_start"]) == ("refused", [reason], True)
    # Nothing failed, so the next scheduled pass tries again.
    again = powershell("$Out = Invoke-Main", "-Apply -Unattended")
    assert again["out"] == 0 and "compact" in again["calls"]


@pytest.mark.parametrize(("answer", "code", "reason"), [
    ("'Test'; 'Debian'", 0, "other WSL distributions are running: Debian"),
    ("'Wsl/Service/E_UNEXPECTED'", -1, "the running WSL distributions can't be listed: Wsl/Service/E_UNEXPECTED"),
], ids=["running", "no-list"])
def test_another_running_distribution_prevents_the_shutdown(powershell: Callable[..., Any], answer: str, code: int,
                                                            reason: str) -> None:
    list_distros = re.search(r"^function Get-OtherDistros \{.*?^\}", SCRIPT.read_text(encoding="utf-8"), re.S | re.M)
    assert list_distros
    done = powershell(f"""{list_distros[0]}
function Invoke-Wsl([string[]]$Arguments) {{ {answer}; cmd /c exit {code} }}
$Out = Invoke-Main""")
    assert done["out"] == 3 and done["calls"] == [ARCHIVE, TESTS, QUIET] and reason in done["shown"]


def test_only_an_explicit_switch_shortens_the_quiet_time(powershell: Callable[..., Any]) -> None:
    done = powershell("$Out = Invoke-Main", "-Apply -QuietMinutes 0 -Except 2026-01-02-0003")
    assert done["calls"][:3] == [f"archive --apply {REPOSITORY} --quiet-minutes 0 --except 2026-01-02-0003",
                                 "tests --apply --quiet-minutes 0", "idle"]


def test_a_test_folder_that_stays_by_mistake_is_a_problem(powershell: Callable[..., Any], tmp_path: Path) -> None:
    done = powershell("$Archived.compaction_due = $false; $Tests.failed = @(@{ folder = '/a/test/tmp/b'; error = 'no' })\n"
                      f"$Answers['{TESTS}'] = 1; $Out = Invoke-Main")
    assert done["out"] == 1 and done["calls"] == [ARCHIVE, TESTS]
    check = json.loads((tmp_path / "state/last-check.json").read_text(encoding="utf-8"))
    assert check["problems"] == ["/a/test/tmp/b: no"]


CHECK = "start --check"


@pytest.fixture
def cut_off(tmp_path: Path) -> Path:
    """What a pass leaves behind that ended while Docker and WSL were stopped."""
    marker = tmp_path / "state/restarting"
    marker.parent.mkdir()
    marker.write_text("{}")
    return marker


@pytest.mark.parametrize(("switches", "calls"), [
    ("", [f"archive {REPOSITORY}", "tests", "images"]),
    ("-Restore 2026-01-02-0001", [f"restore 2026-01-02-0001 {REPOSITORY}"]),
    ("-Schedule", []),
], ids=["list", "restore", "schedule"])
def test_only_a_pass_that_may_change_something_repairs(powershell: Callable[..., Any], cut_off: Path, switches: str,
                                                       calls: list[str]) -> None:
    done = powershell("function Register-Upkeep { 0 }; $Out = Invoke-Main", switches)
    assert done["out"] == 0 and done["calls"] == calls and cut_off.exists()
    assert "an earlier pass was cut off" in done["shown"]


@pytest.mark.parametrize(("code", "reason"), [
    (3, "refused: start"), (1, "it can't be checked whether a review is active: last line of start")])
def test_nothing_is_repaired_while_a_review_may_be_active(powershell: Callable[..., Any], tmp_path: Path, cut_off: Path,
                                                          code: int, reason: str) -> None:
    done = powershell(f"$Answers['{CHECK}'] = {code}; $Out = Invoke-Main")
    assert done["out"] == 3 and done["calls"] == [CHECK] and cut_off.exists()
    check = json.loads((tmp_path / "state/last-check.json").read_text(encoding="utf-8"))
    assert (check["outcome"], check["refused_because"]) == ("refused", [reason])


@pytest.mark.parametrize(("change", "problem", "up"), [
    ("", None, True),
    ("$Answers['start'] = 1", "last line of start", True),
    ("$Answers['start'] = 1; $NotUp = 'start'", "last line of start", False),
    ("$Answers['systemctl start docker'] = 1", "Docker did not start: last line of systemctl", False),
    ("$Answers['keepalive'] = 'no session'", "WSL will not stay open: no session", False),
], ids=["repaired", "up-but-not-ready", "stack-off", "docker-off", "no-session"])
def test_the_next_pass_starts_what_a_cut_off_pass_left_stopped(powershell: Callable[..., Any], tmp_path: Path, cut_off: Path,
                                                               change: str, problem: str | None, up: bool) -> None:
    """The marker stays only while something is off; then the pass ends, so that it holds up no review."""
    done = powershell(f"""{change}; $Archived.compaction_due = $false
$answer = ${{function:Invoke-Upkeep}}
function Invoke-Upkeep([string[]]$Arguments) {{
    $given = & $answer $Arguments
    if ((Test-Path variable:NotUp) -and "$Arguments" -eq $NotUp) {{ $given.Result = $null }}
    $given
}}
$Out = Invoke-Main""")
    assert done["out"] == (1 if problem else 0) and done["calls"] == [CHECK, *STARTING, *([ARCHIVE, TESTS] if up else [])]
    assert cut_off.exists() is not up
    (receipt,) = receipts(tmp_path)
    assert receipt["problems"] == ([problem] if problem else []) and receipt["review_could_start"] is (problem is None)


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
    assert done["calls"] == [f"archive {REPOSITORY} --also 2026-01-02-0002", "tests", "images --also 2026-01-02-0002"]
    assert [path.name for path in (tmp_path / "state").iterdir()] == ["lock"]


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
    ("Restart", "True", ["check", "check", "pass -Apply -Unattended -Except appsec-review/product-a/2026-01-02-0001"],
     "OK: run-upkeep.ps1 ended with exit code 0"),
    ("Restart without product", "True",
     ["check", "check", "pass -Apply -Unattended -Except appsec-review/product-a/2026-01-02-0001"],
     "OK: run-upkeep.ps1 ended with exit code 0"),
    ("Same ID twice", "True", ["check", "check"], "WARNING: run 2026-01-02-0001 exists more than once "
     "(runs/2026-01-02-0001, runs/product-a/2026-01-02-0001); name the right one with -Product. No upkeep was done"),
    ("Runs not found", "True", ["check", "check"], "WARNING: it could not be checked whether run 2026-01-02-0001 exists"),
    ("New run", "True", ["check", "check", "pass -Apply -Unattended"], "OK: run-upkeep.ps1 ended with exit code 0"),
    ("Refused", "True", ["check", "pass -Apply -Unattended"], "SKIPPED: run-upkeep.ps1 ended with exit code 3"),
    ("Compacting", "True", [], "is compacting the WSL disk"),
], ids=["not-set-up", "enough-space", "no-answer", "short", "restart", "restart-without-product", "same-id-twice",
        "runs-not-found", "new-run", "refused", "compacting"])
def test_a_review_waits_for_upkeep_only_when_space_is_short(powershell: Callable[..., Any], tmp_path: Path, task: str,
                                                            answer: str, calls: list[str], record: str) -> None:
    intake = (SCRIPT.parent / "windows-review-intake.ps1").read_text(encoding="utf-8")
    check = re.search(r"^function Test-SpaceIsShort \{.*?^\}", intake, re.S | re.M)
    step = re.search(r"^# 0\. .*?(?=^# 1\. )", intake, re.S | re.M)
    assert check and step
    (tmp_path / "run-upkeep.ps1").write_text(
        "param([switch]$Apply, [switch]$Unattended, $Distro, $Projects, $Except)\n"
        "$Calls.Add(\"pass $(if ($Apply) { '-Apply' }) $(if ($Unattended) { '-Unattended' })$(if ($Except) { \" -Except $Except\" })\")\n"
        f"$Calls.Add(\"$Distro $Projects\")\nexit {3 if task == 'Refused' else 0}\n")
    if task == "Compacting":
        (tmp_path / "AppSecReview/upkeep").mkdir(parents=True)
        (tmp_path / "AppSecReview/upkeep/restarting").write_text("{}")
    free = (1, 2) if task in {"", "Ready", "Compacting"} else (2, 1)
    run = "runs/product-a/2026-01-02-0001"
    found = {"Restart": run, "Restart without product": run, "Same ID twice": f"runs/2026-01-02-0001`n{run}`n",
             "Runs not found": "", "New run": ""}
    product = "product-a" if task in {"Restart", "New run"} else ""
    done = powershell(f"""
$env:LOCALAPPDATA = '{tmp_path}'
$env:SystemDrive = 'C:'
$RunId = '{"2026-01-02-0001" if task in found else ""}'
$Product = '{product}'
$DryRun = [switch]$false; $WslDistro = 'Test'; $WslCheckout = '/home/x/projects/appsec-review'
function Get-ScheduledTask {{ {f"[pscustomobject]@{{ State = '{"Ready" if task == "Ready" else "Running"}' }}" if task else ""} }}
function Get-ItemProperty {{ [pscustomobject]@{{ DistributionName = 'Test'; BasePath = '\\\\?\\D:\\WSL\\Test' }} }}
function Get-PSDrive($Name) {{ [pscustomobject]@{{ Free = @{{ C = {free[0]}; D = {free[1]} }}[$Name] }} }}
function Invoke-WslBash([string]$Script) {{
    $Calls.Add('check')
    if ($Script.Contains('{f"for place in {run};" if product else "for place in runs/2026-01-02-0001 runs/*/2026-01-02-0001;"}')) {{
        return [pscustomobject]@{{ ExitCode = {int(task == "Runs not found")}; Text = "{found.get(task, "")}"; ErrorText = '' }}
    }}
    $script:asked = $Script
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
    assert ("WAITING FOR SPACE" in done["shown"]) == ("pass" in " ".join(calls))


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


@pytest.mark.parametrize("registry", ["", "Write-Error 'Cannot find path'"], ids=["no-entry", "no-key"])
def test_a_profile_that_is_not_loaded_is_named_as_the_reason(powershell: Callable[..., Any], registry: str) -> None:
    done = powershell(f"""
function Get-ChildItem {{ [CmdletBinding()]param($Path) {registry} }}
$Out = foreach ($name in '', 'Ubuntu') {{ try {{ Get-WslDisk $name }} catch {{ "$_" }} }}
""")
    assert len(done["out"]) == 2
    assert all("no WSL distribution" in line and "profile is loaded" in line for line in done["out"])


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


def test_the_sign_in_comes_from_windows_or_from_the_caller(powershell: Callable[..., Any]) -> None:
    done = powershell(r"""
$env:GH_TOKEN = 'from the caller'
$env:WSLENV = ''
$script:stored = 'from Windows'
function gh { $Calls.Add($args -join ' '); $script:stored }
$Out = @(Invoke-WithToken { $env:GH_TOKEN; $env:WSLENV })
$script:stored = $null
$Out += Invoke-WithToken { $env:GH_TOKEN; $env:WSLENV }
$Out += $env:GH_TOKEN
""")
    assert done["out"] == ["from Windows", "GH_TOKEN/u", "from the caller", "GH_TOKEN/u", "from the caller"]
    assert set(done["calls"]) == {"auth token --hostname github.com --user william-sollers_xbox"}


def test_the_task_is_registered_only_with_a_stored_sign_in(powershell: Callable[..., Any], tmp_path: Path) -> None:
    (tmp_path / "scripts").mkdir()
    shutil.copy(SCRIPT, tmp_path / "scripts")
    # The real module is loaded first: loading it later would put its own command in place of the fake one.
    done = powershell(r"""
Import-Module ScheduledTasks
function Register-ScheduledTask($TaskName, $Action, $Trigger, $Settings, $Principal, [switch]$Force) {
    $Calls.Add("$TaskName $($Principal.RunLevel) $($Action.Arguments)")
}
. '@ROOT@\scripts\run-upkeep.ps1'
$Disk = [pscustomobject]@{ Distro = 'Test'; Path = '' }
if ((Get-Command Register-ScheduledTask).ModuleName) { throw 'this would register a real task' }
$env:GH_TOKEN = 'only in this session'
$script:stored = $null
function gh { $script:stored }
$Out = @(try { Register-Upkeep } catch { "$_" })
$script:stored = 'from Windows'
$Out += Register-Upkeep
""")
    refused, code = done["out"]
    assert "sign in as william-sollers_xbox first, with: gh auth login" in refused and code == 0
    (task,) = done["calls"]
    assert task.startswith("AppSec-Review-Upkeep Limited ") and "-Apply -Unattended -QuietMinutes 15 -Distro Test" in task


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
Import-DiskFunction
$null = Invoke-Compaction $path
$held = [IO.File]::Open($path, 'Open', 'ReadWrite', 'None')
function Invoke-Wsl { }
try { Invoke-Compaction $path } catch { $Out += "$_" }
function Invoke-Wsl { 'Test' }
$Out += Invoke-Compaction $path
$held.Dispose()
$Out += Invoke-Compaction $path
try { Invoke-Compaction '@ROOT@\missing.vhdx' } catch { $Out += "$_" }
""")
    created, in_use, restarted, compacted, missing = done["out"]
    assert created == 0 and in_use.endswith("real.vhdx is still in use") and "missing.vhdx failed: " in missing
    assert restarted is False and compacted is True
