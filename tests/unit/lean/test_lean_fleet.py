"""``tool-lean`` runs on the server fleet: same limits, no local container, and no run mistaken for a proof result.

The unit harness refuses to launch ``docker``, so a run that reached for a local container would fail these tests.
"""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import subprocess

import pytest

from appsec_review.container_runtime.executor import CommandOutcome
from appsec_review.lean import fleet as fleet_module
from appsec_review.lean.contracts import LEAN_IMAGE_TAG_DEFAULT
from appsec_review.lean.fleet import LEAN_FLEET_ENV, FleetExecutor, LeanFleetError
from appsec_review.lean.runner import LeanContainerRunner
from appsec_review.runtime.execution_safety import ReviewStopped

ROOT = Path(__file__).resolve().parents[3]
PIN = "sha256:" + "4" * 64
LEAN = ("/opt/lean/bin/lean", "/scratch/check.lean")

# Stands in for the real client folder: it records the call and answers as the test asks.
CLIENT = '''
import json, pathlib, time
HERE = pathlib.Path(__file__).parent

class FleetError(RuntimeError):
    pass

def run(argv, mounts, **options):
    print("client chatter")
    (HERE / "call.json").write_text(json.dumps({"argv": argv, "mounts": mounts, "options": options}))
    plan = json.loads((HERE / "plan.json").read_text())
    if plan.get("raises"):
        raise FleetError(plan["raises"])
    if plan.get("hangs"):
        try:
            time.sleep(60)
        except SystemExit:
            (HERE / "cancelled").touch()
            raise
    applied = {
        "image_id": options["image"], "user": "1000:1000", "network": "none", "read_only_root": True,
        "cap_drop": ["ALL"], "security_opt": ["no-new-privileges"], "memory_bytes": options["memory_mb"] * 2 ** 20,
        "memory_swap_bytes": options["memory_mb"] * 2 ** 20, "cpus": options["cpus"], "pids": options["pids"],
        "tmpfs": {"/tmp": options["tmp"]},
        "mounts": [{"dst": target, "writable": mode == "rw"} for _, target, mode in mounts],
    }
    applied = None if plan.get("applied", {}) is None else {**applied, **plan.get("applied", {})}
    return {"id": "run-1", "status": "ok", "exit_code": 0, "stdout": "", "stderr": "", "box": "server", "attempts": 1,
            "seconds": 1.5, **plan.get("result", {}), "applied": applied}
'''


class Fleet:
    def __init__(self, folder: Path) -> None:
        self.folder = folder
        folder.mkdir()
        (folder / "fleet.py").write_text(CLIENT, encoding="utf-8")
        self.plan()

    def plan(self, **plan: object) -> None:
        (self.folder / "plan.json").write_text(json.dumps(plan), encoding="utf-8")

    @property
    def call(self) -> dict:
        return json.loads((self.folder / "call.json").read_text(encoding="utf-8"))


@pytest.fixture
def fleet(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Fleet:
    monkeypatch.setenv(LEAN_FLEET_ENV, str(tmp_path / "fleet"))
    return Fleet(tmp_path / "fleet")


def execute(tmp_path: Path, *, images: dict[str, str] | None = None, executor_factory=None):
    images = {LEAN_IMAGE_TAG_DEFAULT: PIN} if images is None else images
    runner = LeanContainerRunner(repository_root=ROOT, run_root=tmp_path / "run", executor_factory=executor_factory,
                                 resolved_config={"configuration_host_pins": {"document": {"images": images}}})
    return runner.execute(LEAN, target_mount_dir=tmp_path / "target", scratch_dir=tmp_path / "run" / "scratch")


def test_run_asks_for_the_scanner_limits_and_keeps_a_receipt(tmp_path: Path, fleet: Fleet) -> None:
    fleet.plan(result={"stdout": "'thm' does not depend on any axioms\n"})

    outcome = execute(tmp_path)

    assert (outcome.ok, outcome.status, outcome.exit_code) == (True, "succeeded", 0)
    assert outcome.stdout == "'thm' does not depend on any axioms\n"
    assert fleet.call["argv"] == list(LEAN)
    assert fleet.call["mounts"] == [[str(tmp_path / "target"), "/target", "ro"],
                                    [str(tmp_path / "run" / "scratch"), "/scratch", "rw"]]
    options = fleet.call["options"]
    assert options.pop("env")["LEAN_NUM_THREADS"] == "2"
    assert options == {"workdir": "/scratch", "memory_mb": 4096, "cpus": 2.0, "timeout": 600, "image": PIN,
                       "pids": 256, "tmp": "rw,nosuid,nodev,noexec,size=128m"}
    receipt = json.loads((tmp_path / "run" / outcome.receipt_path).read_text(encoding="utf-8"))
    assert (receipt["schema"], receipt["image_id"], receipt["terminal_status"]) == (
        "appsec-review/container-execution/1", PIN, "COMPLETED")
    assert (receipt["limits"]["user"], receipt["limits"]["memory"]) == ("1000:1000", "4g")
    assert receipt["fleet"]["server"] == "server" and set(receipt["fleet"]["client_sha256"]) == {"fleet.py"}


def test_without_a_pin_the_local_image_only_supplies_its_id(tmp_path: Path, fleet: Fleet) -> None:
    calls = []

    def docker(argv, timeout):
        calls.append(list(argv[:3]))
        return CommandOutcome(0, f"{PIN}\n".encode(), b"")

    assert execute(tmp_path, images={}, executor_factory=lambda cat, rr: FleetExecutor(cat, rr, runner=docker)).ok
    assert fleet.call["options"]["image"] == PIN
    assert calls == [["docker", "image", "inspect"]]


@pytest.mark.parametrize("configured", [None, "nothing-here", "relative"])
def test_missing_fleet_is_a_clear_error_and_never_a_local_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, configured: str | None,
) -> None:
    monkeypatch.delenv(LEAN_FLEET_ENV, raising=False)
    if configured:
        monkeypatch.setenv(LEAN_FLEET_ENV, configured if configured == "relative" else str(tmp_path / configured))

    outcome = execute(tmp_path)

    assert (outcome.ok, outcome.status, outcome.exit_code) == (False, "execution_error", None)
    assert "Lean runs only on the server fleet" in outcome.error_detail and LEAN_FLEET_ENV in outcome.error_detail


@pytest.mark.parametrize(("plan", "status", "exit_code"), [
    ({"result": {"status": "exit", "exit_code": 1}}, "nonzero_exit", 1),
    ({"result": {"status": "timeout", "exit_code": None}}, "timeout", None),
    ({"result": {"status": "oom", "exit_code": 137}}, "oom", 137),
])
def test_what_lean_did_is_reported_as_it_was(
    tmp_path: Path, fleet: Fleet, plan: dict, status: str, exit_code: int | None,
) -> None:
    fleet.plan(**plan)

    outcome = execute(tmp_path)

    assert (outcome.ok, outcome.status, outcome.exit_code) == (False, status, exit_code)


@pytest.mark.parametrize(("plan", "reason"), [
    ({"raises": "no server is running"}, "no server is running"),
    ({"result": {"status": "output_limit", "exit_code": 137}}, "output_limit"),
    ({"result": {"status": "cancelled"}}, "cancelled"),
    ({"result": {"exit_code": None}}, "exit code"),
    ({"applied": None}, "could not confirm"),
    ({"applied": {"image_id": "sha256:" + "9" * 64}}, "image_id"),
    ({"applied": {"network": "bridge"}}, "network"),
    ({"applied": {"user": "0:0"}}, "user"),
    ({"applied": {"pids": 1024}}, "pids"),
    ({"applied": {"memory_swap_bytes": -1}}, "memory_swap_bytes"),
    ({"applied": {"tmpfs": {"/tmp": "rw"}}}, "tmpfs"),
    ({"applied": {"mounts": [{"dst": "/scratch", "writable": True}, {"dst": "/target", "writable": True}]}}, "mounts"),
])
def test_a_fleet_problem_is_never_a_lean_result(tmp_path: Path, fleet: Fleet, plan: dict, reason: str) -> None:
    fleet.plan(**plan)

    outcome = execute(tmp_path)

    assert (outcome.ok, outcome.status, outcome.exit_code) == (False, "execution_error", None)
    assert reason in outcome.error_detail


def test_stopping_the_review_cancels_the_run(tmp_path: Path, fleet: Fleet, monkeypatch: pytest.MonkeyPatch) -> None:
    fleet.plan(hangs=True)

    def stop_once_started() -> None:
        if (fleet.folder / "call.json").is_file():
            raise ReviewStopped("stopped")

    monkeypatch.setattr(fleet_module.safety, "check_running", stop_once_started)

    with pytest.raises(ReviewStopped):
        execute(tmp_path)
    assert (fleet.folder / "cancelled").is_file()


def test_a_fleet_that_never_answers_is_given_up_and_cancelled(tmp_path: Path, fleet: Fleet) -> None:
    fleet.plan(hangs=True)
    executor = FleetExecutor(None, tmp_path)

    with pytest.raises(LeanFleetError, match="within 1 seconds"):
        executor._run_on_fleet({
            "fleet_root": str(fleet.folder), "argv": [], "mounts": [],
            "options": {"image": PIN, "memory_mb": 1, "cpus": 1, "pids": 1, "tmp": ""},
        }, wait_seconds=1)
    assert (fleet.folder / "cancelled").is_file()


def test_long_output_is_cut_and_marked(tmp_path: Path, fleet: Fleet) -> None:
    fleet.plan(result={"stdout": "x" * (16777216 + 1)})

    outcome = execute(tmp_path)

    receipt = json.loads((tmp_path / "run" / outcome.receipt_path).read_text(encoding="utf-8"))
    assert (receipt["stdout_truncated"], receipt["stderr_truncated"]) == (True, False)
    assert (tmp_path / "run" / receipt["stdout_path"]).stat().st_size == 16777216


def test_a_link_out_of_scratch_is_refused_and_one_inside_is_not(tmp_path: Path, fleet: Fleet) -> None:
    scratch = tmp_path / "run" / "scratch"
    scratch.mkdir(parents=True)
    (scratch / "inside").symlink_to("check.lean")
    assert execute(tmp_path).ok

    (fleet.folder / "call.json").unlink()
    (scratch / "outside").symlink_to("../../elsewhere")
    outcome = execute(tmp_path)

    assert outcome.status == "execution_error" and "leads out of it: outside" in outcome.error_detail
    assert not (fleet.folder / "call.json").exists()


@pytest.mark.parametrize("command", ["smoke", "security"])
def test_image_checks_do_not_start_lean_here(capsys: pytest.CaptureFixture[str], command: str) -> None:
    spec = importlib.util.spec_from_file_location("container_build_fleet_test", ROOT / "containers" / "build.py")
    build = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(build)

    with pytest.raises(ValueError, match="no selected image may run on this machine"):
        build.main([command, "tool-lean"])
    assert "SKIPPED tool-lean runs only on the server fleet" in capsys.readouterr().out


def test_acquiring_assets_does_not_build_with_lean_unless_told(tmp_path: Path) -> None:
    script = ROOT / "containers" / "tools" / "lean" / "acquire_assets.sh"
    docker = tmp_path / "docker"
    docker.write_text("#!/bin/sh\nexit 70\n", encoding="utf-8")
    docker.chmod(0o755)
    done = subprocess.run(["bash", str(script), "--with-mathlib4"], capture_output=True, text=True, timeout=30,
                          env={"PATH": f"{tmp_path}:{os.environ['PATH']}"}, check=False)

    assert done.returncode == 2 and "LEAN_BUILD_ON_THIS_MACHINE=1" in done.stderr
