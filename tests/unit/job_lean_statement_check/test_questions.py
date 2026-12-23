"""What the checker is shown: enough source to decide, and nothing that hints at an answer."""
from __future__ import annotations

import json
from pathlib import Path

from appsec_review.jobs.job_lean_statement_check.questions import questions_about
from appsec_review.lean.determination.vocabulary import CheckSubject
from tests.unit.job_lean_statement_check.scene import SOURCE, code, finding, target
from tests.unit.lean_determination.examples import freeze, harness


def test_a_statement_is_shown_with_its_function_and_what_that_calls(tmp_path: Path) -> None:
    claim = finding()
    found = questions_about(code(tmp_path), {claim.claim_id: claim}, [freeze(target(), claim)])
    (statement,) = (row.request for row in found.tasks if row.subject is CheckSubject.LEAN_STATEMENT)
    text = "\n".join(row.text for row in statement.excerpts)
    assert "int parse(" in text and "int read_u16(" in text and "kHeader = 2" in text
    assert "int serve(" not in text and "int unrelated(" not in text
    assert found.unasked == ()


def test_an_assumption_about_callers_is_shown_with_callers_outside_the_contract(tmp_path: Path) -> None:
    claim = finding()
    found = questions_about(code(tmp_path), {claim.claim_id: claim}, [freeze(target(), claim)])
    (assumption,) = (row.request for row in found.tasks if row.subject is CheckSubject.ASSUMPTION)
    assert target().contract.function("serve") is None
    assert "return parse(packet, size);" in "\n".join(row.text for row in assumption.excerpts)


def test_no_request_says_where_the_finding_came_from(tmp_path: Path) -> None:
    claim = finding(source_id="upstream-tool")
    frozen = freeze(target(), claim)
    found = questions_about(code(tmp_path), {claim.claim_id: claim}, [frozen], [harness(claim)])
    said = json.dumps([row.request.to_dict() for row in found.tasks])
    hidden = (claim.claim_id, claim.source_finding_id, claim.source_id, claim.source_kind.value,
              frozen.proposition_id, frozen.mapping.rationale, str(tmp_path))
    assert [text for text in hidden if text in said] == []
    assert claim.title in said


def test_findings_that_share_an_assumption_cause_one_question_about_it(tmp_path: Path) -> None:
    claims = {row.claim_id: row for row in (finding(1), finding(2, title="Another read past the end"))}
    found = questions_about(code(tmp_path), claims, [freeze(target(), row) for row in claims.values()])
    assert sorted(row.subject.value for row in found.tasks) == ["assumption", "lean_statement", "lean_statement"]


def test_source_that_does_not_fit_is_named_as_left_out(tmp_path: Path) -> None:
    claim = finding()
    found = questions_about(code(tmp_path, limit=130), {claim.claim_id: claim}, [freeze(target(), claim)])
    (statement,) = (row.request for row in found.tasks if row.subject is CheckSubject.LEAN_STATEMENT)
    assert "int parse(" in statement.excerpts[0].text
    assert any("read_u16" in note and "did not fit" in note for note in statement.omitted)


def test_a_statement_is_not_asked_about_with_other_source_than_it_was_made_from(tmp_path: Path) -> None:
    claim = finding()
    changed = SOURCE.replace("length < 1", "length < 2")
    found = questions_about(code(tmp_path, text=changed), {claim.claim_id: claim}, [freeze(target(), claim)])
    assert found.tasks == ()
    assert [(row.subject, "not the file" in row.reason) for row in found.unasked] == [
        (f"proposition:{claim.claim_id}", True)]


def test_a_harness_is_asked_about_as_a_whole_and_for_each_condition(tmp_path: Path) -> None:
    claim = finding()
    found = questions_about(code(tmp_path), {claim.claim_id: claim}, [], [harness(claim)])
    assert [row.subject for row in found.tasks] == [
        CheckSubject.HARNESS, CheckSubject.HARNESS_CONDITION, CheckSubject.HARNESS_CONDITION]
    assert "return parse(packet, size);" in "\n".join(row.text for row in found.tasks[0].request.excerpts)
