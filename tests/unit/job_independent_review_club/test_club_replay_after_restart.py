"""A restarted club asks nothing again that an earlier attempt of the same run has paid for."""
from __future__ import annotations

import errno
import json
import sqlite3
import sys
import threading
from collections import Counter
from dataclasses import replace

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


def _answer(request, asks_about: str = "part0/work.py", asks_area: str | None = None) -> ModelResult:
    """Every area gets two claims with one claim id, a follow-up question and a contradiction by the challenger."""
    inner = request.task_input.get("input") or {}
    if "propositions" not in inner and not request.task_input["task"].startswith("reconcile_"):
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
                   "cross_team_questions": [{"target_area_id": asks_area, "citations": [label],
                                             "boundary_question": "Does the caller check the value?"}]
                   if first and asks_area else [],
                   "followup_requests": [{
                       "subject_anchor": asks_about, "deciding_question": "Is the value checked there?",
                       "evidence_already_examined": [label], "missing_evidence_description": "The other part.",
                       "appropriate_supplier": "job_source_indexing"}] if first else []}
    raw = json.dumps({"schema": request.schema, "action": "final", "result": payload})
    return ModelResult(proposal=json.loads(raw), input_tokens=40, output_tokens=20, raw_response=raw)


def _attempts(tmp_path, monkeypatch, teams, *, areas=AREAS, body="", answer=_answer, seen=None, results=None):
    """The attempts of one run: each returns what was asked and what was published.

    ``board`` and ``changed`` change the board and the settings of an attempt; ``seen`` gets every request that a provider answers,
    ``results`` what each attempt's club returns.
    """
    monkeypatch.setattr(cells.time, "sleep", lambda _s: None)
    monkeypatch.setattr(recording.os, "fsync", lambda _descriptor: None)
    monkeypatch.setenv(recording.MODE_ENVIRONMENT, "reuse")
    run_root = tmp_path / "runs" / RUN
    core, scope, _ = _build_multi_area_fixture(run_root, tuple(
        (f"part{n}", f"part{n}/work.py", f"work_{n}", f"def work_{n}(arg: str):\n    return open('/srv/' + arg)\n# {n}\n{body}")
        for n in range(areas)))

    def attempt(number: int, asked: Counter | None = None, board=lambda scope: scope,
                changed=lambda settings: settings) -> tuple[Counter, dict]:
        asked = Counter() if asked is None else asked

        def infer(request, *, timeout_seconds):
            asked[request.task_input["input"].get("phase_name") or request.task_input["task"]] += 1
            if seen is not None:
                seen.append(request)
            return answer(request)

        if hasattr(core, "_club_memo_guard"):  # A restarted club is another process and remembers no lookup.
            del core._club_memo_guard
        on_board = board(scope)
        name = f"attempt_{number:04d}"
        attempt_root = run_root / "jobs" / JOB / "default" / name
        attempt_root.mkdir(parents=True)
        with recording.unit_scope(run_root=run_root, job_id=JOB, repository_root=REPO_ROOT, target_root=None,
                                  run_id=RUN, attempt_id=name, unit_id="club"):
            result = ClubManager(
                run_root=run_root, attempt_root=attempt_root, repository_root=REPO_ROOT, run_id=RUN, attempt_id=name,
                settings=changed(_base_settings(teams=teams, max_reanalysis_bounces=0)), scope=on_board, core=core,
                infer=recording.recorded(infer), retry_backoff_seconds=()).run()
        assert result.accounting.areas_closed == len(on_board.board_items)
        if results is not None:
            results.append(result)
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


@pytest.fixture(scope="module")
def without_a_fault(tmp_path_factory):
    with pytest.MonkeyPatch.context() as monkeypatch:
        return _attempts(tmp_path_factory.mktemp("plain"), monkeypatch, 3)(1)


@pytest.mark.parametrize(("lookup", "asking"), [("find", "_wrapped"), ("read_source_lines", "_read_whole_source")])
@pytest.mark.parametrize("fault", [
    OSError(errno.EMFILE, "too many open files"), sqlite3.OperationalError("disk I/O error"),
    LookupLost("the lookup process ended")], ids=lambda fault: type(fault).__name__)
def test_a_fault_of_the_machine_ends_the_club_and_the_next_try_asks_only_the_rest(
        tmp_path, monkeypatch, without_a_fault, lookup, asking, fault):
    """It is neither a team that failed nor a lookup without an answer: both would be a result of the club."""
    plain, published = without_a_fault
    attempt = _attempts(tmp_path, monkeypatch, 3)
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


@pytest.mark.parametrize("teams", [1, 3])
@pytest.mark.parametrize("link", ["follow-up", "question", "route"])
def test_the_quick_look_can_join_at_a_restart_without_asking_about_the_first_areas_again(tmp_path, monkeypatch, teams, link):
    """Even when a first area's answer names the added area, or both have the same web route."""
    added = f"part{AREAS}"
    seen: list = []

    def answer(request):
        return _answer(request, asks_about=f"{added}/work.py" if link == "follow-up" else "part0/work.py",
                       asks_area=f"area:{added}" if link == "question" else None)

    def first_areas(scope):
        return replace(scope, board_items=scope.board_items[:AREAS])

    def with_quick_look(scope):
        return replace(scope, quick_look={"promoted": [item.area_id for item in scope.board_items[AREAS:]]})

    def switched_on(settings):
        return replace(settings, quick_look_promoted_areas=1,
                       models={**settings.models, "quick_look": replace(settings.models["default"], model="small")})

    attempt = _attempts(tmp_path, monkeypatch, teams, areas=AREAS + 1, answer=answer, seen=seen,
                        body="ROUTE = '/api/accounts/close'\n" if link == "route" else "")
    _asked, published = attempt(1, board=first_areas)
    del seen[:]
    _asked, again = attempt(2, board=with_quick_look, changed=switched_on)
    inputs = [request.task_input["input"] for request in seen]
    assert inputs and {area["area_id"] for inner in inputs for area in inner.get("available_areas") or [inner["area"]]
                       } == {f"area:{added}"}
    assert published and {key: value for key, value in again.items() if key in published} == published
    assert len(again) == len(published) + len(CLAIMS)


def many(count: int, start: int = 0) -> list[str]:
    """Claims about one place in different words."""
    return [f"Value{n} reaches{n} sink{n} unchecked{n}." for n in range(start, start + count)]


def scripted(first, second=None, more=(), *, settled=(), disposition="contradicts", rework=lambda prior: prior):
    """Answers in which the lead claims ``first``, then ``second`` after a follow-up, then each of ``more``.

    ``settled`` is its word on the earlier claims, ``rework`` makes its claims after a challenge from those before it.
    """
    further: Counter = Counter()

    def answer(request):
        inner = request.task_input["input"]
        task = request.task_input["task"]
        part = (inner.get("area") or {}).get("area_id")
        result = _answer(request, asks_about="part1/work.py" if part == "area:part0" else "part0/work.py")
        payload = result.proposal["result"]
        if "propositions" in inner:
            for challenge in payload["challenges"]:
                challenge["disposition"] = disposition
        elif task not in {"reconcile_readings", "reconcile_remaining_claims"}:
            return result
        else:
            if task == "reconcile_remaining_claims":
                number = further[inner["area"]["area_id"]]
                further[inner["area"]["area_id"]] += 1
                if number >= len(more):
                    return ModelResult(proposal={}, input_tokens=40, output_tokens=20, raw_response="{}")
                texts = more[number]
            elif "prior_propositions" in inner:
                texts = rework([item["neutral_predicate"] for item in inner["prior_propositions"]])
            else:
                texts = second if inner["followup_results"] else first
            template = payload["propositions"][0]
            claims = [{**template, "neutral_predicate": text} for text in texts]
            if task == "reconcile_remaining_claims":
                payload = {"schema": "appsec-review/club-lead-remaining-claims/1", "summary": "The rest.",
                           "propositions": claims, "earlier_claims": list(settled)}
            else:
                payload.update(propositions=claims, outcome="propositions_emitted" if texts else "no_claim")
                if second is None:
                    payload["followup_requests"] = []
        raw = json.dumps({"schema": request.schema, "action": "final", "result": payload})
        return ModelResult(proposal=json.loads(raw), input_tokens=40, output_tokens=20, raw_response=raw)

    return answer


@pytest.mark.parametrize(("teams", "rework"), [(1, 0), (3, 0), (3, 2)])
def test_asking_for_remaining_claims_can_start_at_a_restart(tmp_path, monkeypatch, teams, rework):
    """Only the follow-up and the challenge of what it brings are new, in whatever order the areas finish."""
    slow, finished, seen = ["area:part0"], [], []
    script = scripted(many(12), many(11, start=1), [many(2, start=20)])

    def answer(request):
        if slow and (request.task_input["input"].get("area") or {}).get("area_id") == slow[0]:
            slow.clear()
            threading.Event().wait(1)
        return script(request)

    close = ClubManager._close_reviewed_area
    monkeypatch.setattr(ClubManager, "_close_reviewed_area", lambda self, lead, area_id: (
        finished.append(area_id), close(self, lead, area_id))[1])
    attempt = _attempts(tmp_path, monkeypatch, teams, answer=answer, seen=seen)
    _asked, published = attempt(1, changed=lambda settings: replace(settings, max_reanalysis_bounces=rework))
    order = finished[:]
    del seen[:], finished[:]
    slow[:] = [f"area:part{AREAS - 1}"]
    asked, again = attempt(2, changed=lambda settings: replace(
        settings, max_reanalysis_bounces=rework, remaining_claim_rounds=3))
    assert set(asked) >= {"reconcile_remaining_claims", "embedded_blue_challenge"} and asked["reconcile_remaining_claims"] == AREAS
    assert rework or asked == dict.fromkeys(("reconcile_remaining_claims", "embedded_blue_challenge", "reconcile_readings"), AREAS)
    assert teams == 1 or order != finished
    first, later = set(many(11, start=1)), {*many(1), *many(2, start=20)}
    for request in seen:
        inner = request.task_input["input"]
        if "propositions" in inner:
            assert {item["neutral_predicate"] for item in inner["propositions"]} == later
        elif request.task_input["task"] != "reconcile_remaining_claims":
            assert {item["neutral_predicate"] for item in inner["prior_propositions"]} == later
    assert {text for _id, text, *_ in published.values()} == first
    assert {text for _id, text, *_ in again.values()} == first | later
    for key, (claim_id, text, _same_place, challenges) in published.items():
        assert (again[key][0], again[key][1], again[key][3]) == (claim_id, text, challenges)
