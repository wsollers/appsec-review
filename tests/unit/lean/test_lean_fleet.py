"""``tool-lean`` runs on the server fleet: same limits, no local container, and no run mistaken for a proof result.

The unit harness refuses to launch ``docker``, so a run that reached for a local container would fail these tests.
"""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest

from appsec_review.container_runtime.catalog import load_catalog
from appsec_review.container_runtime.executor import (
    CommandOutcome,
    ContainerExecutor,
    ExecutionRequest,
    ExecutionResult,
)
from appsec_review.jobs.job_lean_finding_verification.verifier import build_lean_runner
from appsec_review.lean import fleet as fleet_module
from appsec_review.lean.contracts import LEAN_IMAGE_TAG_DEFAULT, LeanFindingVerificationSettings
from appsec_review.lean.fleet import LEAN_FLEET_ENV, FleetExecutor, LeanFleetError
from appsec_review.lean.runner import LeanContainerRunner, fleet_or_local
from appsec_review.runtime.execution_safety import ReviewStopped
from tests.unit.lean.fake_fleet import Fleet

ROOT = Path(__file__).resolve().parents[3]
PIN = "sha256:" + "4" * 64
LEAN = ("/opt/lean/bin/lean", "/scratch/check.lean")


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
                       "pids": 256, "tmp": "rw,nosuid,nodev,noexec,size=128m", "file_size_bytes": None}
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
    assert "on the server fleet" in outcome.error_detail and LEAN_FLEET_ENV in outcome.error_detail


@pytest.mark.parametrize(("plan", "status", "exit_code"), [
    ({"result": {"status": "exit", "exit_code": 1}}, "nonzero_exit", 1),
    ({"result": {"status": "timeout", "exit_code": None}}, "timeout", None),
    ({"result": {"status": "oom", "exit_code": 137}}, "oom", 137),
    ({"result": {"status": "output_limit", "exit_code": 137}}, "oom", 137),
])
def test_what_lean_did_is_reported_as_it_was(
    tmp_path: Path, fleet: Fleet, plan: dict, status: str, exit_code: int | None,
) -> None:
    fleet.plan(**plan)

    outcome = execute(tmp_path)

    assert (outcome.ok, outcome.status, outcome.exit_code) == (False, status, exit_code)
    assert ("memory cap" in outcome.error_detail) == (plan["result"]["status"] == "oom")


@pytest.mark.parametrize(("plan", "reason"), [
    ({"raises": "no server is running"}, "no server is running"),
    ({"result": {"status": "cancelled"}}, "cancelled"),
    ({"result": {"exit_code": None}}, "exit code"),
    ({"applied": None}, "could not confirm"),
    ({"applied": {"image_id": "sha256:" + "9" * 64}}, "image_id"),
    ({"applied": {"network": "bridge"}}, "network"),
    ({"applied": {"user": "0:0"}}, "user"),
    ({"applied": {"pids": 1024}}, "pids"),
    ({"applied": {"memory_swap_bytes": -1}}, "memory_swap_bytes"),
    ({"applied": {"tmpfs": {"/tmp": "rw"}}}, "tmpfs"),
    ({"applied": {"file_size_bytes": 1}}, "file_size_bytes"),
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
            "options": {"image": PIN, "memory_mb": 1, "cpus": 1, "pids": 1, "tmp": "", "file_size_bytes": None},
        }, wait_seconds=1)
    assert (fleet.folder / "cancelled").is_file()


def test_long_output_is_cut_and_marked(tmp_path: Path, fleet: Fleet) -> None:
    fleet.plan(result={"stdout": "x" * (16777216 + 1)})

    outcome = execute(tmp_path)

    receipt = json.loads((tmp_path / "run" / outcome.receipt_path).read_text(encoding="utf-8"))
    assert (receipt["stdout_truncated"], receipt["stderr_truncated"]) == (True, False)
    assert (tmp_path / "run" / receipt["stdout_path"]).stat().st_size == 16777216


class Limited(FleetExecutor):
    def execute(self, request: ExecutionRequest) -> ExecutionResult:
        return super().execute(replace(request, file_size_limit_bytes=1000))


@pytest.mark.parametrize(("exit_code", "ended"), [(153, "FILE_SIZE_LIMIT"), (1, "COMPLETED")])
def test_a_file_size_limit_is_passed_on_and_reported(tmp_path: Path, fleet: Fleet, exit_code: int, ended: str) -> None:
    fleet.plan(result={"status": "exit", "exit_code": exit_code})

    outcome = execute(tmp_path, executor_factory=Limited)

    assert (outcome.status, fleet.call["options"]["file_size_bytes"]) == ("nonzero_exit", 1000)
    receipt = json.loads((tmp_path / "run" / outcome.receipt_path).read_text(encoding="utf-8"))
    assert (receipt["limits"]["file_size_bytes"], receipt["file_size_limit_bytes"]) == (1000, 1000)
    assert receipt["terminal_status"] == ended


@pytest.mark.parametrize("applied", [None, 2000])
def test_a_file_size_limit_that_was_not_applied_is_an_error(tmp_path: Path, fleet: Fleet, applied: int | None) -> None:
    fleet.plan(applied={"file_size_bytes": applied})

    outcome = execute(tmp_path, executor_factory=Limited)

    assert outcome.status == "execution_error" and "file_size_bytes" in outcome.error_detail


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


@pytest.mark.parametrize("configured", [False, True])
def test_a_job_that_allows_it_uses_a_local_container_only_without_a_fleet(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, configured: bool,
) -> None:
    monkeypatch.delenv(LEAN_FLEET_ENV, raising=False)
    if configured:
        monkeypatch.setenv(LEAN_FLEET_ENV, str(tmp_path / "missing"))
    catalog = load_catalog(ROOT, resolved_config=None)

    executor = fleet_or_local(catalog, tmp_path)

    assert isinstance(executor, ContainerExecutor)
    assert isinstance(executor, FleetExecutor) == configured


def test_without_a_fleet_the_finding_verification_uses_the_plain_local_container(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(LEAN_FLEET_ENV, raising=False)

    runner = build_lean_runner(cast(Any, SimpleNamespace(run_root=tmp_path)), LeanFindingVerificationSettings(),
                               repository_root=ROOT)

    assert type(runner._load_executor()) is ContainerExecutor
