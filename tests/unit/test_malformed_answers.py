"""Whatever a model answers, each paid step ends normally: an answer that can't be used is repaired or a named gap."""
from __future__ import annotations

from collections.abc import Callable
import random
import threading

import pytest

from appsec_review.jobs.job_independent_review_club import manager
from appsec_review.jobs.job_inference_security_review import evidence_fulfillment
from appsec_review.jobs.job_remediation_validation.static_validator import UnifiedDiffApplyError, apply_unified_diff_in_memory
from appsec_review.review.models import Lane
from appsec_review.review.numeric_reasoning import normalize_cwe
from tests.malformed_answers import malformed_result
from tests.review import test_team_handler as lanes
from tests.review.test_team_handler import _prepared_template, prepared  # noqa: F401 - fixtures
from tests.unit.job_independent_review_club import test_club_system_faults as clubs
from tests.unit.job_independent_review_club.test_club_system_faults import club  # noqa: F401 - fixture
from tests.unit.job_inference_security_review.test_bounded_comparison import Fixture as Comparison
from tests.unit.job_owasp_control_assessment import test_first_pass as first_pass, test_reviewer_independence as owasp
from tests.unit.job_owasp_control_assessment.conftest import accepted, settings  # noqa: F401 - fixtures
from tests.unit.job_owasp_control_assessment.test_disputed_leads import judged
from tests.unit.review import test_parallel_lead_triage as triage

SEEDS = pytest.mark.parametrize("seed", range(6))


ENDLESS = "9" * 5000


def _bad_diff(diff: str) -> bool:
    with pytest.raises(UnifiedDiffApplyError):
        apply_unified_diff_in_memory("a\n", diff)
    return True


@pytest.mark.parametrize("read", [
    lambda: manager._requested_line_ranges(f"Is it bounded in lines 3-{ENDLESS}?", f"See line {ENDLESS}."),
    lambda: evidence_fulfillment._extract_query_terms(f"What does src/a.c:{ENDLESS} write?"),
    lambda: manager._compute_omitted_line_intervals(
        f"/* ... [lines 2-{ENDLESS} omitted] ... */", ["a", "b", "c"], was_truncated=True),
    lambda: _bad_diff(f"@@ -1,{ENDLESS} +1 @@\n-a\n+b\n"),
    lambda: [normalize_cwe(f"CWE-{ENDLESS}")] == [None],
], ids=["club-question", "evidence-request", "omitted-lines", "diff", "weakness"])
def test_a_number_with_thousands_of_digits_is_no_error(read) -> None:
    assert read()


def _odd(model: Callable, seed: int, share: float) -> Callable:
    """The model, but ``share`` of its answers have one odd value somewhere."""
    chance, lock = random.Random(seed), threading.Lock()

    def answer(request, **options):
        result = model(request, **options)
        with lock:
            return malformed_result(result, chance) if chance.random() < share else result
    return answer


@SEEDS
@pytest.mark.parametrize("lane", [Lane.LEAD, Lane.HUNT], ids=lambda lane: lane.value)
def test_review_lanes(prepared, lane, seed) -> None:  # noqa: F811 - fixture
    model = _odd(prepared.infer, seed, 0.6)
    if lane is Lane.LEAD:
        context = prepared.context(model)
        works = [prepared.work("lead", key) for key in ("sast_high", "sast_critical", "codeql_high", "ci_high")]
    else:
        context = prepared.context(model, lane="hunt")
        works = lanes.package_works(prepared.fixture.run_root, prepared.documents("hunt"))
    lanes.run_lane(context, lane, works, other_lane_count=0, ledger_path=prepared.tmp / "ledger.jsonl",
                   stream=f"{lane.value}_review.teams", signal_dir=prepared.tmp / "lanes")


@SEEDS
def test_club(club, monkeypatch, seed) -> None:  # noqa: F811 - fixture
    real_answer = clubs._answer

    def model(request):
        result = real_answer(request)
        fields = result.proposal["result"]
        if "reconciliation" in fields["schema"]:
            fields["cross_team_questions"] = [
                {"target_area_id": f"area:part{seed % 3}", "boundary_question": "Who checks?", "citations": []}]
        return result

    monkeypatch.setattr(clubs, "_answer", _odd(model, seed, 0.6))
    assert club.run(1, lambda: None) is not None


@pytest.fixture
def controls(accepted, settings):  # noqa: F811 - fixtures
    boundary = accepted({"app.py": owasp.SOURCE})
    return owasp.four_questions(boundary, boundary.files, settings)


@SEEDS
def test_owasp_assessment(controls, tmp_path, seed) -> None:
    model = judged(controls, {"control_assessor": ["satisfied", "not_satisfied", "cannot_verify", "not_applicable"],
                              "independent_reviewer": ["not_satisfied"] * 4},
                   [{"mechanism": "The name is joined into the query", "severity": "high", "ship_blocking": False}])
    owasp.run(controls, tmp_path, _odd(model, seed, 0.8))


@SEEDS
def test_owasp_first_pass(controls, tmp_path, seed) -> None:
    first_pass.assess(controls, tmp_path, _odd(
        lambda request: first_pass.said(request, ["yes", "no", "unsure", "no"]), seed, 1))


@SEEDS
def test_bounded_comparison(tmp_path, seed) -> None:
    question = Comparison(tmp_path)
    question.ctx.infer = _odd(question.infer, seed, 1)
    assert question.compare()["execution"] in ("valid_final", "exhausted")


@SEEDS
def test_lead_triage(tmp_path, seed) -> None:
    owner = triage._shared_owner(tmp_path / "2026-12-15-0001")

    def model(request, *, timeout_seconds):
        return triage.ModelResult({"schema": triage.RESULT_SCHEMA, "items": [
            triage._item_for_lead(item["lead_id"]) for item in request.task_input["findings"]]})

    with triage.publication_scope_for_owner(owner):
        triage.run_triage([triage._lead(f"lead-{n:02d}") for n in range(8)], settings=triage._settings(batch_size=4),
                          profile=triage.PROFILE, infer=_odd(model, seed, 0.6), read_excerpt=triage._reader, reference=None,
                          guidance=triage.GUIDANCE, schemas=triage.SCHEMAS, shared=owner, slots=lambda *_: 1)
