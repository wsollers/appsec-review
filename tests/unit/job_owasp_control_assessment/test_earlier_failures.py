"""What both models failed in an earlier attempt of the run is named when this attempt does not say it again."""
from __future__ import annotations

from copy import deepcopy
import json
import shutil

import pytest

from appsec_review.owasp_workbench import earlier_failures
from appsec_review.owasp_workbench.engine import agreed_failures
from tests.unit.job_owasp_control_assessment.support import ScriptedAssessment, accepted_fixture, execute

FAILED = "earlier attempt failed, both models agreed (attempt_0001)"


@pytest.fixture
def attempts(tmp_path):
    """Run the job once per outcome and ask again each time; each attempt then ends as ``status`` says."""
    fixture = accepted_fixture(tmp_path)
    folder = fixture.run_root / "jobs" / "job_owasp_control_assessment" / "default"

    def run(*outcomes, status="COMPLETED_WITH_GAPS", between=lambda folder: None):
        for number, outcome in enumerate(outcomes, 1):
            shutil.rmtree(fixture.run_root / "data" / "indexes" / "owasp", ignore_errors=True)
            outputs = execute(fixture, ScriptedAssessment(outcome), attempt=number)
            (folder / f"attempt_{number:04d}" / "status.json").write_text(json.dumps({"terminal_status": status}))
            between(folder / f"attempt_{number:04d}")
        report = json.loads((fixture.run_root / outputs["publication.publish_handoff"]["artifact"]["path"]).read_text())
        return outputs["join.deterministic_join"], report

    return run


def notes_in(rows, kind):
    return sorted({text for row in rows for text in row[kind] if FAILED in text})


def test_a_failure_that_is_open_now_is_a_named_gap_and_no_verdict(attempts):
    joined, report = attempts("not_satisfied", "cannot_verify")
    rows = joined["joined"]["results"]
    gaps = notes_in(rows, "gaps")
    assert gaps and all(text.endswith("this attempt has no agreed answer") and "handler.py" in text for text in gaps)
    assert not any(agreed_failures(row) or row["lead_eligible"] for row in rows)
    assert set(gaps) <= set(report["gaps"]) & {item["reason"] for item in joined["gaps"]}
    assert report["coverage"]["earlier_failures"] == {
        "without_agreed_answer_now": len(gaps), "decided_otherwise": 0}


def test_a_failure_that_both_models_decide_otherwise_now_is_a_limitation(attempts):
    joined, report = attempts("not_satisfied", "satisfied")
    rows = joined["joined"]["results"]
    assert not notes_in(rows, "gaps")
    told = notes_in(rows, "limitations")
    assert told and all(text.endswith("now they agree on satisfied") for text in told)
    assert report["coverage"]["earlier_failures"]["decided_otherwise"] == len(told)


@pytest.mark.parametrize("outcomes", [
    ("not_satisfied", "not_satisfied"), ("cannot_verify", "cannot_verify"),
    ("not_satisfied", "satisfied", "cannot_verify"),  # the second attempt decided it and named it
])
def test_nothing_is_said_where_nothing_is_lost(attempts, outcomes):
    joined, _ = attempts(*outcomes)
    rows = joined["joined"]["results"]
    assert not notes_in(rows, "gaps") and not notes_in(rows, "limitations")


def test_a_failure_is_still_named_after_more_attempts_without_an_answer(attempts):
    joined, _ = attempts("not_satisfied", "cannot_verify", "cannot_verify")
    assert notes_in(joined["joined"]["results"], "gaps")


def test_an_attempt_that_did_not_complete_is_not_read(attempts):
    joined, _ = attempts("not_satisfied", "cannot_verify", status="FAILED")
    assert not notes_in(joined["joined"]["results"], "gaps")


def test_a_completed_attempt_that_cannot_be_read_is_a_gap(attempts):
    def damage(folder):
        for shard in (folder / "out" / "owasp_workbench" / "control-result").glob("*/*.json"):
            shard.write_bytes(shard.read_bytes() + b" ")

    joined, report = attempts("not_satisfied", "not_satisfied", between=damage)
    text = f"earlier attempt attempt_0001: {earlier_failures.NOT_READ} (ValueError)"
    assert text in {item["reason"] for item in joined["gaps"]} and text in report["gaps"]


def answered(outcome, *, content="same", control="V1.2.4", component="api", disposition="independently_assessed"):
    subject = {"name": "query in load", "content_sha256": content, "source_subject": {"name": "load"},
               "locator": {"kind": "source", "path": "app/a.py", "lines": [4, 9]}}
    row = {"row_id": f"{component}:{control}", "control_identity": f"ASVS:5:{control}", "component_id": component,
           "target_id": "t1", "target_snapshot": "t1"}
    return {**row, "obligations": [{"obligation": {"obligation_id": "o", "subject": subject}, "final_outcome": outcome,
                                    "disposition": disposition}]}


def earlier(record):
    [(key, _, answer)] = earlier_failures._agreed(record)
    return earlier_failures.Earlier("attempt_0001", key, record["control_identity"], (record["component_id"],), "t1",
                                    earlier_failures._named(record, answer, "attempt_0001"))


def test_only_the_same_code_in_the_same_snapshot_is_the_same_question():
    found = [earlier(answered("not_satisfied"))]
    now = answered("cannot_verify", disposition="unresolved")
    notes, _ = earlier_failures.note_earlier([now], [now], found)
    assert notes[now["row_id"]]["gaps"] == [
        f"V1.2.4, load (app/a.py, lines 4-9): {FAILED}; this attempt has no agreed answer"]
    other = {**deepcopy(now), "target_id": "t2"}
    assert earlier_failures.note_earlier([other], [other], found) == ({}, [])


def test_a_failure_that_this_attempt_does_not_ask_about_is_a_gap():
    found = [earlier(answered("not_satisfied"))]
    row = {**answered("satisfied"), "obligations": []}
    notes, _ = earlier_failures.note_earlier([row], [], found)
    assert notes[row["row_id"]]["gaps"][0].endswith("this attempt did not ask it")
    elsewhere = answered("satisfied", control="V6.2.1")
    assert earlier_failures.note_earlier([elsewhere], [elsewhere], found) == (
        {}, [f"V1.2.4, load (app/a.py, lines 4-9): {FAILED}; this attempt did not ask it"])


def test_one_answer_for_two_components_is_one_note_in_both_rows():
    found = [earlier(answered("not_satisfied"))]
    rows = [answered("cannot_verify", component=name, disposition="pending") for name in ("api", "tool")]
    notes, _ = earlier_failures.note_earlier(rows, rows, found)
    assert set(notes) == {row["row_id"] for row in rows}
    rows[1]["obligations"][0].update(final_outcome="not_satisfied", disposition="independently_assessed")
    assert earlier_failures.note_earlier(rows, rows, found) == ({}, [])
