"""A fault of the machine or of our own code in one area runs the club's step again; if it lasts, the review stops.

If the provider gives no answer, the review stops only if it is down or if too much stays open."""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

from appsec_review.config.vetting import SEVERITY_LEVELS, VettingSettings
from appsec_review.inference import ModelResult, recording
from appsec_review.inference.errors import ProviderError, process_limit_error
from appsec_review.jobs.job_independent_review_club.manager import ClubBudgetAndMetrics
from appsec_review.review import cells, provider_outage
from appsec_review.review.provider_outage import NOT_CHECKED
from tests.guarded_step import Calls, run_step
from tests.unit.job_independent_review_club.test_club_issue_gate import _handler, _unit
from tests.unit.job_independent_review_club.test_club_replay_after_restart import _answer
from tests.unit.job_independent_review_club.test_club_streaming_reanalysis import (
    REPO_ROOT, _base_settings, _build_multi_area_fixture,
)

JOB = "job_independent_review_club"
AREAS = 3


@pytest.fixture
def club(tmp_path, monkeypatch):
    """Run the club's step on three areas: ``run(attempt, fail)``, where ``fail`` may raise for one area's challenge,
    or with ``whole_area`` for each of its questions. ``health`` may raise for the health check."""
    monkeypatch.setattr(cells.time, "sleep", lambda _seconds: None)
    monkeypatch.setattr(recording.os, "fsync", lambda _descriptor: None)
    monkeypatch.setenv(recording.MODE_ENVIRONMENT, "reuse")
    run_root = tmp_path / "runs" / "2026-12-26-9102"
    core, scope, _ = _build_multi_area_fixture(run_root, tuple(
        (f"part{n}", f"part{n}/work.py", f"work_{n}", f"def work_{n}(arg: str):\n    return open('/srv/' + arg)\n# {n}\n")
        for n in range(AREAS)))
    paid = Calls(tmp_path / "paid")

    def run(number: int, fail, *, whole_area: bool = False, health=lambda: None) -> dict | None:
        attempt_root, published = run_root / "jobs" / JOB / "default" / f"attempt_{number:04d}", tmp_path / f"{number}.json"
        attempt_root.mkdir(parents=True)
        unit = _unit(SimpleNamespace(run_root=run_root, attempt_root=attempt_root, core=core, scope=scope), monkeypatch,
                     vetting=VettingSettings(severities=SEVERITY_LEVELS, reachable_only=False))
        unit.job.config.typed_settings = _base_settings(teams=2, max_reanalysis_bounces=0)

        def infer(request, *, timeout_seconds):
            if request.role == "provider-health":
                health()
                return ModelResult(request.task_input)
            inner = request.task_input["input"]
            phase = inner.get("phase_name") or request.task_input["task"]
            if (whole_area or phase == "embedded_blue_challenge") and (inner.get("area") or {}).get("area_id") == "area:part1":
                fail()
            paid.add(recording.request_key(request)[0])
            return _answer(request)

        def step():
            with recording.unit_scope(run_root=run_root, job_id=JOB, repository_root=REPO_ROOT, target_root=None,
                                      attempt_id=attempt_root.name, unit_id="club"):
                result = _handler("club.run_teams", recording.recorded(infer))(unit)
            published.write_text(json.dumps({
                "gaps": result["gaps"], "state": str(run_root / result["artifact"]["path"])}), encoding="utf-8")
            return {"done_count": result["item_count"]}

        if run_step(tmp_path / f"job-{number}", monkeypatch, JOB, step) is None:
            assert not published.exists()
            return None
        found = json.loads(published.read_text(encoding="utf-8"))
        return {**found, "state": json.loads(Path(found["state"]).read_text(encoding="utf-8"))}
    return SimpleNamespace(run=run, paid=paid, faults=Calls(tmp_path / "faults"))


@pytest.mark.parametrize("lasting", [False, True])
@pytest.mark.parametrize("fault", [lambda: RuntimeError("can't start new thread"), process_limit_error,
                                   lambda: KeyError("lost_key")], ids=["thread", "process", "code"])
def test_a_system_fault_in_one_area_is_no_gap(club, fault, lasting) -> None:
    def fail() -> None:
        if club.faults.add("fault") == 1 or lasting:
            raise fault()

    result = club.run(1, fail)
    assert (result is None) == lasting and club.paid.all()
    if lasting:
        assert len(club.faults.all()) == 2
        result = club.run(2, lambda: None)
    assert result["gaps"] == [] and result["state"]["accounting"]["areas_closed"] == AREAS
    assert {row["proposition_id"] for row in result["state"]["blue_challenges"]} == {
        row["proposition_id"] for row in result["state"]["verifier_propositions"]}
    assert len(club.paid.all()) == len(set(club.paid.all())), "a paid answer was asked for again"


def test_a_refused_answer_stays_a_named_gap_and_the_club_goes_on(club) -> None:
    def fail() -> None:
        club.faults.add("refused")
        raise ProviderError("The model declined", code="content_filter")

    result = club.run(1, fail)
    assert club.faults.all() and result["gaps"] and result["state"]["verifier_propositions"]
    assert not any(NOT_CHECKED in gap["reason"] for gap in result["gaps"])


@pytest.mark.parametrize("schema, changes", [
    ("lead-selection", {"selection_reason": " "}),
    ("lead-reconciliation", {"cross_team_questions": [
        {"target_area_id": "area:part0", "boundary_question": " ", "citations": []}]}),
], ids=["selection", "question to another team"])
@pytest.mark.parametrize("lasting", [False, True])
def test_a_blank_text_is_an_invalid_answer_that_the_model_may_repair(club, monkeypatch, schema, changes, lasting) -> None:
    repairs, real_answer = Calls(club.paid.path.with_name("repairs")), _answer

    def answer(request):
        result = real_answer(request)
        if schema not in result.proposal["result"]["schema"]:
            return result
        if request.repair_errors:
            repairs.add(" ".join(request.repair_errors))
        if request.repair_errors and not lasting:
            return result
        proposal = {**result.proposal, "result": {**result.proposal["result"], **changes}}
        return replace(result, proposal=proposal, raw_response=json.dumps(proposal))

    monkeypatch.setattr(sys.modules[__name__], "_answer", answer)
    result = club.run(1, lambda: None)
    assert "must not be blank" in repairs.all()[0]
    assert lasting or result["gaps"] == [] and result["state"]["accounting"]["areas_closed"] == AREAS


def _no_answer() -> ProviderError:
    return ProviderError("scripted outage", code="upstream_error")


def test_a_short_outage_leaves_no_gap(club) -> None:
    def fail() -> None:
        if club.faults.add("outage") == 1:
            raise _no_answer()

    result = club.run(1, fail)
    assert len(club.faults.all()) == 2
    assert result["gaps"] == [] and result["state"]["accounting"]["areas_closed"] == AREAS


@pytest.mark.parametrize("whole_area", [False, True], ids=["one question", "one of three areas"])
def test_a_lasting_outage_of_one_area_is_its_named_gap(club, whole_area) -> None:
    def fail() -> None:
        club.faults.add("outage")
        raise _no_answer()

    result = club.run(1, fail, whole_area=whole_area)
    assert whole_area or len(club.faults.all()) == 2, "asked once more"
    assert [gap["scope_id"] for gap in result["gaps"] if NOT_CHECKED in gap["reason"]] == ["area:part1"]


def test_a_dead_provider_stops_every_attempt_until_it_is_back(club) -> None:
    def fail() -> None:
        raise _no_answer()

    assert [club.run(number, fail, health=fail) for number in (1, 2)] == [None, None]
    result = club.run(3, lambda: None)
    assert result["gaps"] == [] and result["state"]["accounting"]["areas_closed"] == AREAS
    assert len(club.paid.all()) == len(set(club.paid.all())), "a paid answer was asked for again"


def test_an_outage_above_the_allowed_share_stops_and_the_restart_asks_only_what_is_missing(club, monkeypatch) -> None:
    monkeypatch.setattr(provider_outage, "STOPPING_PACKAGES", 1)        # the board has only three areas

    def fail() -> None:
        club.faults.add("outage")
        raise _no_answer()

    assert club.run(1, fail, whole_area=True) is None
    assert club.faults.all() and club.paid.all()
    result = club.run(2, lambda: None, whole_area=True)
    assert result["gaps"] == [] and result["state"]["accounting"]["areas_closed"] == AREAS
    assert len(club.paid.all()) == len(set(club.paid.all())), "a paid answer was asked for again"


@pytest.mark.parametrize("rescue", ["answers", "no turn left"])
def test_an_unanswered_question_of_another_team_is_named_if_no_rescue_follows(club, monkeypatch, rescue) -> None:
    """Only the first model for such a question fails; the one after it would answer.

    Two teams ask the same, so an answer to the first also serves the second."""
    real_answer, reserve, base = _answer, ClubBudgetAndMetrics.can_reserve_turn, _base_settings

    def settings(**changes):
        """One team for each area, and a model of its own for the questions of other teams."""
        shipped = base(**{**changes, "teams": AREAS})
        first = replace(shipped.models["default"], model="another-model")
        return replace(shipped, models={**shipped.models, "astra": first})

    def answer(request):
        if request.task_input["input"].get("phase_name") == "answer_cross_team_inbox":
            if request.model == "another-model":
                club.faults.add("first model")
                raise _no_answer()
            club.faults.add("rescue")
        result = real_answer(request)
        if "lead-reconciliation" not in result.proposal["result"]["schema"]:
            return result
        proposal = {**result.proposal, "result": {**result.proposal["result"], "cross_team_questions": [
            {"target_area_id": "area:part1", "boundary_question": "Who checks the value?", "citations": []}]}}
        return replace(result, proposal=proposal, raw_response=json.dumps(proposal))

    monkeypatch.setattr(sys.modules[__name__], "_answer", answer)
    monkeypatch.setattr(sys.modules[__name__], "_base_settings", settings)
    monkeypatch.setattr(ClubBudgetAndMetrics, "can_reserve_turn", lambda self: (
        (False, "max_model_turns") if rescue == "no turn left" and club.faults.all() else reserve(self)))
    result = club.run(1, lambda: None)
    named = [gap["scope_id"] for gap in result["gaps"] if NOT_CHECKED in gap["reason"]]
    assert set(club.faults.all()) == {"first model", *(["rescue"] if rescue == "answers" else [])}
    assert named == ([] if rescue == "answers" else ["area:part1"])
