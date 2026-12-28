"""The acceptance audits check the rows of an internal unit as they check rows held in the attempt result."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from appsec_review.acceptance.audit import audit_attempt
from appsec_review.acceptance.integrity import attempt_integrity
from appsec_review.runtime.artifacts import INSTANCE_STATUS_SCHEMA, unit_step_dir
from appsec_review.runtime.unit_results import reference_internal_outputs, unit_result_of

JOB, RUN, UNIT = "job_example", "2026-10-20-0001", "join.rows"


def _write(path: Path, data: bytes) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


class Attempt:
    """One accepted attempt whose only unit returned ``rows``, with those rows inline or referred to."""

    def __init__(self, root: Path) -> None:
        self.run_root, self.target = root / "run", root / "target"
        self.path = self.run_root / "jobs" / JOB / "default" / "attempt_0001"
        self.evidence = "data/evidence.json"
        self.digest = _write(self.run_root / self.evidence, b"{}")
        self.unit_file = unit_step_dir(self.path, UNIT) / "result.json"
        _write(self.path / "status.json", json.dumps({
            "schema": INSTANCE_STATUS_SCHEMA, "run_id": RUN, "job_id": JOB, "attempt_id": "attempt_0001",
            "instance": "default", "terminal_status": "SUCCEEDED", "resolved_config_sha256": "c" * 64,
            "published_artifacts": [], "gap_count": 0}).encode())
        (self.path.parent / "current").symlink_to("attempt_0001")

    def finish(self, rows: list[dict[str, str]], *, inline: bool) -> None:
        _write(self.unit_file, json.dumps({"rows": rows}).encode())
        result = {"outputs": {UNIT: {"rows": rows}}}
        if not inline:
            result = reference_internal_outputs(self.run_root, self.path, (UNIT,), result)
            assert unit_result_of(result["outputs"][UNIT]) is not None
        _write(self.path / "result.json", json.dumps(result).encode())

    def audit(self, **options) -> set[tuple[str, str, str]]:
        return {(item.kind, Path(item.path).name, item.detail)
                for item in audit_attempt(self.run_root, JOB, self.path, **options)}

    def integrity(self) -> set[str]:
        return {item.path for item in attempt_integrity(JOB, self.run_root, RUN, self.path, "local", self.target)}


@pytest.fixture
def attempt(tmp_path: Path) -> Attempt:
    return Attempt(tmp_path)


@pytest.mark.parametrize("inline", [True, False], ids=["inline", "referred"])
def test_a_row_that_names_a_missing_evidence_file_is_reported(attempt: Attempt, inline: bool) -> None:
    present = {"path": attempt.evidence, "sha256": attempt.digest}
    attempt.finish([present], inline=inline)
    assert attempt.audit() == set() and attempt.integrity() == set()

    attempt.finish([present, {"path": "jobs/job_other/lost.json", "sha256": "0" * 64}], inline=inline)
    assert attempt.audit() == {("missing-expected", "lost.json", "referenced artifact missing")}
    assert attempt.integrity() == {f"local:result.outputs.{UNIT}.rows[1].path"}


@pytest.mark.parametrize("inline", [True, False], ids=["inline", "referred"])
def test_rows_that_give_one_file_different_digests_are_reported(attempt: Attempt, inline: bool) -> None:
    attempt.finish([{"path": attempt.evidence, "sha256": digest} for digest in (attempt.digest, "0" * 64)],
                   inline=inline)
    assert attempt.audit() == {("artifact-mismatch", "evidence.json", "sha256 differs from result")}
    assert attempt.integrity() == {f"local:result.outputs.{UNIT}.rows[1].sha256"}


@pytest.mark.parametrize("inline", [True, False], ids=["inline", "referred"])
def test_a_row_that_differs_from_the_target_source_is_reported(attempt: Attempt, inline: bool) -> None:
    digest = _write(attempt.target / "src/main.c", b"int main(void) { return 0; }\n")
    attempt.finish([{"path": "src/main.c", "sha256": digest}], inline=inline)
    assert attempt.integrity() == set()

    _write(attempt.target / "src/main.c", b"int main(void) { return 1; }\n")
    assert attempt.integrity() == {f"local:result.outputs.{UNIT}.rows[0].sha256"}


@pytest.mark.parametrize("damage", ["missing", "changed"])
def test_a_damaged_unit_file_is_reported_and_does_not_stop_the_audit(attempt: Attempt, damage: str) -> None:
    attempt.finish([{"path": attempt.evidence, "sha256": attempt.digest}], inline=False)
    if damage == "missing":
        attempt.unit_file.unlink()
    else:
        attempt.unit_file.write_bytes(attempt.unit_file.read_bytes() + b" ")

    for options in ({}, {"verify_hashes": False}):
        assert any(kind == "unreadable" and f"rows of unit {UNIT} not checked" in detail
                   for kind, _name, detail in attempt.audit(**options))
    assert f"local:result.outputs.{UNIT}.unit_result" in attempt.integrity()
