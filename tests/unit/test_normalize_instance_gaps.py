"""The acceptance comparison sees the gaps that an attempt recorded only in its gaps.jsonl."""
from __future__ import annotations

import json
from pathlib import Path

from appsec_review.acceptance.normalize import Masks, normalize_job_output
from appsec_review.interchange import GapCode, producer_gap
from appsec_review.runtime.artifacts import INSTANCE_STATUS_SCHEMA

JOB = "job_example"


def _normalized_gaps(run_root: Path, *gaps: dict) -> list[dict]:
    attempt = run_root / "jobs" / JOB / "default" / "attempt_0001"
    (attempt / "out").mkdir(parents=True)
    (attempt / "status.json").write_text(json.dumps({
        "schema": INSTANCE_STATUS_SCHEMA, "terminal_status": "COMPLETED_WITH_GAPS"}), encoding="utf-8")
    (attempt / "gaps.jsonl").write_text("".join(json.dumps(gap) + "\n" for gap in gaps), encoding="utf-8")
    return normalize_job_output(run_root, JOB, Masks("unit"), attempt_root=attempt)["gaps"]


def _gap(reason: str, **where: str) -> dict:
    return producer_gap(GapCode.PRODUCER_REPORTED_GAP, reason, **where)


def test_every_recorded_gap_is_kept_under_its_unit_scope_or_the_instance(tmp_path: Path) -> None:
    gaps = _normalized_gaps(
        tmp_path, _gap("no index", unit_id="join.rows", scope_id="src/a.c"), _gap("not readable", scope_id="src/b.c"),
        _gap("no output"), _gap("no output"))

    assert {(gap["unit"], gap["gap"]["reason"], gap["count"]) for gap in gaps} == {
        ("join.rows", "no index", 1), ("src/b.c", "not readable", 1), ("instance", "no output", 2)}


def test_a_different_reason_is_a_difference(tmp_path: Path) -> None:
    first = _normalized_gaps(tmp_path / "first", _gap("producer disabled"))
    assert first == _normalized_gaps(tmp_path / "same", _gap("producer disabled"))
    assert first != _normalized_gaps(tmp_path / "other", _gap("no accepted output"))
