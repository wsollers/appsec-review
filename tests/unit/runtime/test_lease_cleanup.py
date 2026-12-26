"""Leases and containers left by a killed step are released; a live step's never are."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from appsec_review.runtime import lease_cleanup
from appsec_review.runtime.resources import process_identity

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "deploy" / "dagster" / "bin"))
import ops  # noqa: E402

DEAD = "00000000-0000-0000-0000-000000000000:1"


def _ledger(root: Path, **entries: dict) -> Path:
    admission = root / "resource-admission"
    (admission / "leases").mkdir(parents=True)
    leases = {}
    for name, entry in entries.items():
        leases[name] = {"dispatch": "run-1", "limits": {"cpu": 12}, "containers": {f"box-{name}": "running"}, **entry}
        (admission / "leases" / f"{name}.json").write_text(json.dumps(leases[name]), encoding="utf-8")
    (admission / "leases.json").write_text(json.dumps(
        {"schema": "appsec-review/resource-leases/1", "leases": leases}), encoding="utf-8")
    return root


def _left(root: Path) -> set[str]:
    return {item.stem for item in (root / "resource-admission" / "leases").glob("*.json")}


@pytest.mark.skipif(not Path("/proc/self/stat").is_file(), reason="process identity needs /proc")
def test_only_the_leases_of_ended_processes_are_released(tmp_path: Path) -> None:
    live = {"pid": os.getpid(), "process_identity": process_identity(os.getpid())}
    root = _ledger(tmp_path, dead={"pid": 999999, "process_identity": DEAD}, live=live,
                   kept={"pid": 999999, "process_identity": DEAD, "persistent": True})
    owners = ops.finished_lease_owners(root)
    assert owners == [[999999, DEAD, "run-1"]]
    removed: list[str] = []

    preview = lease_cleanup.release(root, owners, dry_run=True, remove=lambda name: removed.append(name) or True)
    assert preview["released"] == ["dead"] and removed == [] and _left(root) == {"dead", "live", "kept"}

    result = lease_cleanup.release(root, owners, dry_run=False, remove=lambda name: removed.append(name) or True)
    assert result["released"] == ["dead"] and removed == ["box-dead"]
    assert _left(root) == {"live", "kept"}


def test_a_lease_stays_when_its_container_cannot_be_confirmed_gone(tmp_path: Path) -> None:
    root = _ledger(tmp_path, dead={"pid": 999999, "process_identity": DEAD})
    result = lease_cleanup.release(root, [[999999, DEAD, "run-1"]], dry_run=False, remove=lambda name: False)
    assert result["released"] == [] and result["unconfirmed"] and _left(root) == {"dead"}


def test_a_windows_container_is_removed_through_its_own_docker_context() -> None:
    calls = []

    def run(argv):
        calls.append(argv)
        gone = "inspect" in argv
        return subprocess.CompletedProcess(argv, 1 if gone else 0, "", "Error: No such container" if gone else "")

    assert lease_cleanup.remove_container("windows-codeql:appsec-review-codeql-1", run=run)
    assert all(call[:3] == ["docker", "--context", "windows-codeql"] and call[-1] == "appsec-review-codeql-1"
               for call in calls)
