"""A restarted club asks nothing again that an earlier attempt of the same run has paid for."""
from __future__ import annotations

import errno
import json
import sqlite3
import sys
from collections import Counter

import pytest

from appsec_review.inference import recording
from appsec_review.inference.request import ModelResult
from appsec_review.jobs.job_independent_review_club.manager import ClubManager
from appsec_review.retrieval import RetrievalCore
from appsec_review.retrieval.workers import LookupLost
import appsec_review.review.cells as cells
from tests.unit.job_independent_review_club.test_club_streaming_reanalysis import (
    REPO_ROOT, _base_settings, _build_multi_area_fixture, _no_claim_infer,
)

RUN = "2026-12-26-9101"
JOB = "job_independent_review_club"
AREAS = 3
CLAIMS = ("The function joins its argument into a path.", "The function follows a link that its path ends in.")


def _answer(request) -> ModelResult:
    """Every area gets two claims with one claim id, a follow-up question and a contradiction by the challenger."""
    inner = request.task_input.get("input") or {}
    if "propositions" not in inner and request.task_input["task"] != "reconcile_readings":
        free = inner.get("available_areas") or [{"area_id": "none"}]
        return _no_claim_infer(request, selected_area=str(free[0]["area_id"]))
    label = next(str(item["label"]) for item in inner["area_entities"] if item["kind"] == "symbol")
    if "propositions" in inner:
        payload = {"schema": "appsec-review/club-blue-challenge/1", "challenges": [{
            "proposition_index": int(item["proposition_index"]), "disposition": "contradicts",
            "scope_critique": "The caller checks the value.", "alternative_explanation": "Checked before the call.",
            "citations": [label]} for item in inner["propositions"]]}
    else:
        first = not inner.get("followup_results") and "prior_propositions" not in inner
        payload = {"schema": "appsec-review/club-lead-reconciliation/1", "outcome": "propositions_emitted",
                   "reconciliation_summary": "The value is used unchecked.",
                   "propositions": [{
                       "neutral_predicate": text,
                       "security_predicate": "path_traversal", "cwe_id": "CWE-22", "affected_entities": [label],
                       "citations": [label], "lead_position": "disagrees_proceed"} for text in CLAIMS],
                   "cross_team_questions": [],
                   "followup_requests": [{
                       "subject_anchor": "part0/work.py", "deciding_question": "Is the value checked there?",
                       "evidence_already_examined": [label], "missing_evidence_description": "The other part.",
                       "appropriate_supplier": "job_source_indexing"}] if first else []}
    raw = json.dumps({"schema": request.schema, "action": "final", "result": payload})
    return ModelResult(proposal=json.loads(raw), input_tokens=40, output_tokens=20, raw_response=raw)


def _attempts(tmp_path, monkeypatch, teams):
    """The attempts of one run: each returns what was asked and what was published."""
    monkeypatch.setattr(cells.time, "sleep", lambda _s: None)
    monkeypatch.setattr(recording.os, "fsync", lambda _descriptor: None)
    monkeypatch.setenv(recording.MODE_ENVIRONMENT, "reuse")
    run_root = tmp_path / "runs" / RUN
    core, scope, _ = _build_multi_area_fixture(run_root, tuple(
        (f"part{n}", f"part{n}/work.py", f"work_{n}", f"def work_{n}(arg: str):\n    return open('/srv/' + arg)\n# {n}\n")
        for n in range(AREAS)))

    def attempt(number: int, asked: Counter | None = None) -> tuple[Counter, dict]:
        asked = Counter() if asked is None else asked

        def infer(request, *, timeout_seconds):
            asked[request.task_input["input"].get("phase_name") or request.task_input["task"]] += 1
            return _answer(request)

        name = f"attempt_{number:04d}"
        attempt_root = run_root / "jobs" / JOB / "default" / name
        attempt_root.mkdir(parents=True)
        with recording.unit_scope(run_root=run_root, job_id=JOB, repository_root=REPO_ROOT, target_root=None,
                                  run_id=RUN, attempt_id=name, unit_id="club"):
            result = ClubManager(
                run_root=run_root, attempt_root=attempt_root, repository_root=REPO_ROOT, run_id=RUN, attempt_id=name,
                settings=_base_settings(teams=teams, max_reanalysis_bounces=0), scope=scope, core=core,
                infer=recording.recorded(infer), retry_backoff_seconds=()).run()
        assert result.accounting.areas_closed == AREAS
        challenged = Counter(record.proposition_id for record in result.blue_challenges)
        return asked, {prop.proposition_id: (prop.claim_id, prop.neutral_predicate, prop.same_place_as,
                                             challenged[prop.proposition_id]) for prop in result.verifier_propositions}

    return attempt


@pytest.mark.parametrize("teams", [1, 3])
def test_a_restarted_club_uses_the_paid_answers(tmp_path, monkeypatch, teams):
    """Also when another team takes the area this time."""
    attempt = _attempts(tmp_path, monkeypatch, teams)
    (first, published), (second, again) = attempt(1), attempt(2)
    assert first["embedded_blue_challenge"] and not second
    assert again == published
    assert len({claim_id for claim_id, *_ in published.values()}) == len(published) == 2 * AREAS
    assert Counter(text for _id, text, _others, _challenges in published.values()) == dict.fromkeys(CLAIMS, AREAS)
    assert {(len(others), challenges) for _id, _text, others, challenges in published.values()} == {(1, 1)}


@pytest.mark.parametrize(("lookup", "asking"), [("find", "_wrapped"), ("read_source_lines", "_read_whole_source")])
@pytest.mark.parametrize("fault", [
    OSError(errno.EMFILE, "too many open files"), sqlite3.OperationalError("disk I/O error"),
    LookupLost("the lookup process ended")], ids=lambda fault: type(fault).__name__)
def test_a_fault_of_the_machine_ends_the_club_and_the_next_try_asks_only_the_rest(
        tmp_path, monkeypatch, lookup, asking, fault):
    """It is neither a team that failed nor a lookup without an answer: both would be a result of the club."""
    plain, published = _attempts(tmp_path / "plain", monkeypatch, 3)(1)
    attempt = _attempts(tmp_path / "failed", monkeypatch, 3)
    real, calls = getattr(RetrievalCore, lookup), []

    def failing(self, *args, **options):
        if sys._getframe(1).f_code.co_name == asking:
            calls.append(asking)
            if len(calls) == 8:
                raise fault
        return real(self, *args, **options)

    monkeypatch.setattr(RetrievalCore, lookup, failing)
    first: Counter = Counter()
    with pytest.raises(type(fault)) as raised:
        attempt(1, first)
    assert raised.value is fault
    second, again = attempt(2)
    assert first and second and first + second == plain and again == published


@pytest.mark.parametrize("error", [PermissionError(errno.EACCES, "refused"), ValueError("odd content")], ids=repr)
def test_source_that_cannot_be_read_does_not_end_the_club(tmp_path, monkeypatch, error):
    def refused(self, *args, **options):
        raise error

    monkeypatch.setattr(RetrievalCore, "read_source_lines", refused)
    asked, _published = _attempts(tmp_path, monkeypatch, 3)(1)
    assert asked
