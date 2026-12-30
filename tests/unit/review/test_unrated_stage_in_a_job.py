"""A finished job is never asked again. So a stage whose few claims have no rating may only finish if asking again is useless."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from datetime import datetime, timezone
import os
from pathlib import Path
from typing import Any

import pytest

from appsec_review.config import AppConfig, VettingSettings, load_config
from appsec_review.inference import ModelTimeout
from appsec_review.jobs.job_final_publication_gate import classify
from appsec_review.review.claim_gate import check_lanes
from appsec_review.review.club_gate import check_ratings
from appsec_review.review.issue_stream import IssueGateWriter, Rating
from appsec_review.review.pre_vetting import score_issues
from appsec_review.runtime import Artifact, GraphRunner, Job, Unit, UnitExecutor, oom_guard
from appsec_review.runtime.artifacts import iter_instance_gaps, read_instance_status, resolve_current_attempt, unseal_tree
from tests.capture_fakes import build_capture_toml
from tests.issue_stream_support import gate_record
from tests.unit.review.test_pre_vetting import (  # noqa: F401 - pytest fixtures
    _context, _failing, _issue, _Model, _numbers, _over_output, _refusal, _too_large, fresh, settings,
)
from tests.unit.review_decision_audit_wiring.helpers import verified_document

PAID = Artifact("job_paid", "paid_out", "paid.json", kind="json")
OPEN, RATED = (1, 2, 3), (11, 12)
NAMES = {"hunt": "claims of the hunt", "lead": "claims about leads", "club": "claims of the club"}


@pytest.fixture(autouse=True)
def _guarded(monkeypatch, tmp_path):
    monkeypatch.setattr(os, "fsync", lambda _descriptor: None)
    for name, value in ((oom_guard.OOM_GUARD_ENV, "1"), (oom_guard.OOM_WORKER_START_METHOD_ENV, "fork"),
                        (oom_guard.OOM_QUIESCE_MAX_SECONDS_ENV, "0.05"), (oom_guard.OOM_QUIESCE_POLL_SECONDS_ENV, "0.01")):
        monkeypatch.setenv(name, value)
    yield
    unseal_tree(tmp_path)


class Stage:
    """A paid job that rates three claims of ``lane``, each in its own package, beside two others that always get a rating."""

    def __init__(self, folder: Path, lane: str, settings: Any) -> None:  # noqa: F811
        self.lane, self.settings, self.asked = lane, settings, folder / "asked.log"
        self.fails: Callable[[int], Exception | None] = lambda _number: None
        units = (Unit("rate.claims", self.rate),)
        self.jobs = (Job("job_paid", "paid", UnitExecutor(units).execute, units=units, produces=(PAID,), stop_on_fault=True),)
        toml = folder / "appsec-review.toml"
        toml.write_text('[runtime]\nruns_dir = "runs"\ndata_dir = "data"\n[jobs.job_paid]\nname = "paid"\nworkers = 1\n'
                        + build_capture_toml(), encoding="utf-8")
        self.config: AppConfig = load_config(toml)

    def rate(self, unit: Any) -> dict[str, Any]:
        def fails(request: Any) -> Exception | None:
            with self.asked.open("a", encoding="utf-8") as log:
                log.writelines(f"{number}\n" for number in _numbers(request))
            return next(filter(None, map(self.fails, _numbers(request))), None)

        context = _context(unit.job.run_root, self.settings, _failing(_Model(), fails), unit.job.attempt_id)
        beside = "lead" if self.lane == "hunt" else "hunt"
        ratings: dict[str, list[tuple[str, Rating]]] = {self.lane: [], beside: []}
        for lane, number in [(beside, number) for number in RATED] + [(self.lane, number) for number in OPEN]:
            score, = score_issues(context, self.settings, scope_id=f"package-{number}", lane=lane,
                                  issues=[_issue(number)]).values()
            ratings[lane].append((f"package-{number}", Rating.from_score(score)))
        if self.lane == "club":
            gap = check_ratings(ratings["club"], self.settings)
            gaps = [gap] if gap else []
        else:
            for lane, rated in ratings.items():
                writer = IssueGateWriter(unit.job.attempt_root, lane)
                for package, rating in rated:
                    writer.add(gate_record(f"claim-{package}", lane=lane, package_id=package, rating=rating))
            _accounting, gaps = check_lanes(unit.job.attempt_root, self.settings, VettingSettings())
        unit.job.write_json(PAID, "paid.json", {"rated": len(OPEN)})
        return {"done_count": 1, "gaps": gaps, "terminal_status": "COMPLETED_WITH_GAPS" if gaps else "SUCCEEDED"}

    def run(self, run_id: str | None = None) -> None:
        self.asked.write_text("", encoding="utf-8")
        GraphRunner(self.config, self.jobs, max_workers=1).run(
            **({"run_id": run_id} if run_id else {"now": datetime(2026, 12, 16, tzinfo=timezone.utc)}))

    def questions(self) -> set[int]:
        return {int(line) for line in self.asked.read_text(encoding="utf-8").split()}


def _one_timeout(number: int) -> Exception | None:
    return ModelTimeout("no reply") if number == 3 else _refusal() if number in OPEN else None


@pytest.mark.parametrize("lane", ["hunt", "lead", "club"])
def test_claims_that_another_try_can_rate_leave_no_result_and_a_restart_asks_only_them(
        lane, tmp_path, settings) -> None:  # noqa: F811
    stage = Stage(tmp_path, lane, settings)
    stage.fails = lambda number: {1: _too_large(), 2: _over_output(), 3: ModelTimeout("no reply")}.get(number)
    stopped = (rf"rate\.claims: .*none of the {NAMES[lane]} \(3\) has a rating: "
               "(?=.*request_too_large: 1)(?=.*output_limit_every_try: 1)(?=.*timeout: 1)")
    with pytest.raises(RuntimeError, match=stopped):
        stage.run()
    run_root, = (tmp_path / "runs").glob("2026-12-16-*")
    assert resolve_current_attempt(run_root, "job_paid") is None and stage.questions() == {*OPEN, *RATED}

    stage.fails = lambda _number: None
    stage.run(run_root.name)
    assert stage.questions() == set(OPEN)
    assert read_instance_status(run_root, "job_paid")["terminal_status"] == "SUCCEEDED"


@pytest.mark.parametrize("lane", ["hunt", "club"])
def test_a_switched_off_model_stops_the_job(lane, tmp_path, settings) -> None:  # noqa: F811
    stage = Stage(tmp_path, lane, settings)
    off = {name: replace(profile, enabled=False) for name, profile in settings.models.items()}
    stage.settings = replace(settings, models=off)
    with pytest.raises(RuntimeError, match="model_profile_disabled: "):
        stage.run()


@pytest.mark.parametrize(("error", "causes"), [
    (_refusal, "refused: 3"), (_too_large, "request_too_large: 3"), (_over_output, "output_limit_every_try: 3"),
    (None, "refused: 2, timeout: 1")])              # the way out when asking again is not wanted
@pytest.mark.parametrize("lane", ["hunt", "lead", "club"])
def test_a_job_whose_few_claims_can_never_be_rated_finishes_and_the_report_says_so(
        lane, error, causes, tmp_path, settings) -> None:  # noqa: F811
    if error is None:
        settings = replace(settings, first_check=replace(settings.first_check, max_unusable_share=1.0))
    stage = Stage(tmp_path, lane, settings)
    stage.fails = _one_timeout if error is None else lambda number: error() if number in OPEN else None
    stage.run()

    run_root, = (tmp_path / "runs").glob("2026-12-16-*")
    assert read_instance_status(run_root, "job_paid")["terminal_status"] == "COMPLETED_WITH_GAPS"
    texts = classify.unscored_claim_gaps(iter_instance_gaps(resolve_current_attempt(run_root, "job_paid")))
    text, = texts
    assert f"none of the {NAMES[lane]} (3) has a rating: {causes}." in text


@pytest.mark.parametrize(("missing", "text"), [
    ((3,), "1 of 3 {} has no rating: timeout: 1"), ((2, 3), "2 of 3 {} have no rating: timeout: 2")])
@pytest.mark.parametrize("lane", ["hunt", "lead", "club"])
def test_a_job_that_some_claims_have_no_rating_in_finishes_and_the_report_says_so(
        lane, missing, text, tmp_path, settings) -> None:  # noqa: F811
    stage = Stage(tmp_path, lane, settings)
    stage.fails = lambda number: ModelTimeout("no reply") if number in missing else None
    stage.run()

    run_root, = (tmp_path / "runs").glob("2026-12-16-*")
    assert read_instance_status(run_root, "job_paid")["terminal_status"] == "COMPLETED_WITH_GAPS"
    verified = {**verified_document(), "unscored_claim_gaps": classify.unscored_claim_gaps(
        iter_instance_gaps(resolve_current_attempt(run_root, "job_paid")))}
    row, = [row for row in classify.classify(verified)["limitations"] if row["limitation_id"] == "claims_not_scored"]
    assert text.format(NAMES[lane]) + "." in row["statement"]


@pytest.mark.parametrize("lane", ["hunt", "lead", "club"])
def test_a_stop_names_the_model_that_can_never_answer(lane, tmp_path, settings) -> None:  # noqa: F811
    """Every model that can be reached refuses, and the last one doesn't exist: a restart ends the same way."""
    def unknown_fallback(_number: int) -> Exception:
        error = _refusal()
        error.refusal_fallback = {"refused_models": [], "failed_models": [{"model": "gone-1", "reason": "model_not_found"}]}
        return error

    stage = Stage(tmp_path, lane, settings)
    stage.fails = lambda number: unknown_fallback(number) if number in OPEN else None
    with pytest.raises(RuntimeError, match=rf"none of the {NAMES[lane]} \(3\) has a rating: .*"
                                           r"no answer from gone-1 \(model_not_found\).*inference\.refusal_fallback_models"):
        stage.run()
    run_root, = (tmp_path / "runs").glob("2026-12-16-*")
    assert resolve_current_attempt(run_root, "job_paid") is None
