"""The first check asks about every in-scope lead that admission leaves out, and never turns a failure into a no."""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
import copy
from dataclasses import replace
import hashlib
import os
from pathlib import Path
import threading
from typing import Any

import pytest

from appsec_review.config.inference_review import ModelProfileSettings
from appsec_review.inference import ModelResult
from appsec_review.inference.errors import ModelTimeout, ProviderError
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.retrieval import RetrievalCore
from appsec_review.retrieval.model import EntityKind, EntityRecord, LogicalIdentity
from appsec_review.retrieval.workers import open_worker_core
from appsec_review.review import lead_first_check, lead_triage
from appsec_review.review.lead_families import FIRST_CHECK_REASONS, FIRST_CHECK_RESIDUALS, Lead
from appsec_review.review.lead_first_check import (
    RESULT_SCHEMA, FirstCheckAccountingError, LeadCheckOutageError, check_accounting, first_check_states,
    run_first_check,
)
from appsec_review.review.lead_first_check_sources import AcceptedLookSources, Look, SourceBlock
from appsec_review.review.lead_triage import TriageGuidance, run_queue
from appsec_review.review.lead_triage_settings import FirstCheckSettings
from appsec_review.runtime import capacity
from appsec_review.runtime.oom_guard import is_fail_closed_exception
from appsec_review.stall import StallClock
from appsec_review.storage.shared import SharedArtifacts, publication_scope_for_owner
from tests import test_retrieval_code_graph as graph_fixture

SCHEMAS = SchemaSet(Path("docs/schemas/inference-security-review"))
PROFILE = ModelProfileSettings("copilot-sdk", "claude-haiku-5.5", "low", 64_000, 4_000, 0, 2, 60)
HYDROGEN = replace(PROFILE, model="gemini-4-hydrogen")
GUIDANCE = TriageGuidance({"sha256": "a" * 64}, "bounded first check guidance")


def _lead(identifier: str, reported: str = "low", *, line: int = 2, path: str = "src/a.c",
          kev: bool | None = None) -> Lead:
    lead = Lead(identifier, "source_sast", "tool-semgrep", "rule.one", None, reported, reported, f"message of {identifier}",
                ("CWE-787",), path, line, True, "observations", "default", "b" * 64)
    return lead if kev is None else replace(lead, advisory={"summary": {"kev_listed": kev, "max_cvss": 9.8, "cve_ids": [],
                                                                   "epss_percentile": None}})


class _Sources:
    """A window per lead; the second look adds one caller, or nothing for the leads in ``no_more``."""

    def __init__(self, no_more: tuple[str, ...] = (), lines: int = 3) -> None:
        self.no_more, self.lines = no_more, lines

    def first_look(self, lead: Lead) -> Look:
        text = tuple(f"{number}| use(buffer_{number});" for number in range(1, self.lines + 1))
        return Look((SourceBlock("window", str(lead.path), 1, text),))

    def second_look(self, lead: Lead) -> Look:
        first = self.first_look(lead)
        if lead.observation_id in self.no_more:
            return first
        return Look((*first.blocks, SourceBlock("caller", "src/b.c", 10, ("10| process(input);",), "main")))


class _Model:
    """Answers each lead with ``answer(lead_id, stage)``; ``None`` leaves the item out."""

    def __init__(self, answer: Callable[[str, str], str | None]) -> None:
        self.answer = answer
        self.asked: list[tuple[str, tuple[str, ...]]] = []
        self._lock = threading.Lock()

    def __call__(self, request: Any, *, timeout_seconds: int) -> ModelResult:
        assert timeout_seconds == PROFILE.timeout_seconds
        stage = request.task_input["stage"]
        lead_ids = tuple(finding["lead_id"] for finding in request.task_input["findings"])
        with self._lock:
            self.asked.append((stage, lead_ids))
        items = [{"lead_id": lead_id, "answer": answer, "evidence": ["O1", finding["sources"][-1]],
                  "reason": "The size is not checked before the copy."}
                 for lead_id, finding in zip(lead_ids, request.task_input["findings"])
                 if (answer := self.answer(lead_id, stage)) is not None]
        return ModelResult({"schema": RESULT_SCHEMA, "items": items}, input_tokens=100, output_tokens=10)


def _run(leads, model, *, admitted=None, would_admit=None, sources=None, batch_size=4, shared=None, at_once=1, profile=PROFILE,
         **switches):
    return run_first_check(
        leads, admitted or {}, would_admit=would_admit, settings=FirstCheckSettings(True, batch_size, **switches), profile=profile, infer=model,
        sources=sources or _Sources(), reference=None, guidance=GUIDANCE, schemas=SCHEMAS, shared=shared,
        slots=lambda _live, _waiting: at_once)


def _states(outcome) -> dict[str, str]:
    return {row["lead_id"]: row["state"] for row in outcome.document["leads"]}


def test_every_left_out_lead_is_asked_highest_risk_first_and_gets_one_row() -> None:
    leads = [_lead("lead-info", "info"), _lead("lead-unknown", "unknown"), _lead("lead-high", "high"),
             _lead("lead-medium", "medium"), _lead("lead-kev", "low", kev=True)]
    model = _Model(lambda lead_id, _stage: "looks_real" if lead_id == "lead-info" else "does_not_look_real")

    outcome = _run(leads, model, admitted={"lead-high": ("high",)}, batch_size=2)

    assert model.asked == [("first_look", ("lead-kev", "lead-medium")), ("first_look", ("lead-info", "lead-unknown"))]
    assert _states(outcome) == {
        "lead-high": "admitted_without_check", "lead-info": "looks_real", "lead-kev": "does_not_look_real",
        "lead-medium": "does_not_look_real", "lead-unknown": "does_not_look_real"}
    assert first_check_states({"first_check": outcome.document}) == _states(outcome)
    assert outcome.gaps == () and outcome.model_calls == 2
    row = next(row for row in outcome.document["leads"] if row["lead_id"] == "lead-info")
    assert row["evidence"] == [{"kind": "observation", "scanner": "tool-semgrep", "rule_id": "rule.one"},
                               {"kind": "source", "path": "src/a.c", "first_line": 1, "last_line": 3}]


@pytest.mark.parametrize("failure, cause", [("timeout", "timeout"), ("no_json", "invalid_output")])
def test_failed_batch_is_split_down_to_single_leads_then_unchecked(failure: str, cause: str) -> None:
    good = _Model(lambda *_args: "does_not_look_real")
    asked: Counter[str] = Counter()

    def infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        lead_ids = [finding["lead_id"] for finding in request.task_input["findings"]]
        if "lead-3" not in lead_ids:
            return good(request, timeout_seconds=timeout_seconds)
        asked[str(len(lead_ids))] += 1
        if failure == "timeout":
            raise ModelTimeout("no reply")
        return ModelResult({"text": "I cannot say"}, input_tokens=100, output_tokens=10)

    outcome = _run([_lead(f"lead-{number}") for number in range(4)], infer)

    assert set(asked) == {"4", "2", "1"}
    states = _states(outcome)
    assert states.pop("lead-3") == "unchecked" and set(states.values()) == {"does_not_look_real"}
    assert outcome.document["causes"] == {f"first_check_failed:{cause}": 1}
    assert outcome.gaps == (
        f"lead_first_check: 1 of 4 checked leads have no decision (first_check_failed:{cause})"
        " and go to the full review",)


@pytest.mark.parametrize("damage, cause", [
    ("missing", "missing_item"), ("duplicate", "duplicate_item"), ("invalid", "invalid_item"),
    ("uncited", "uncited_item"),
])
@pytest.mark.parametrize("recovers", [True, False])
def test_missing_or_unusable_item_is_asked_again_and_never_counts_as_a_no(damage, cause, recovers) -> None:
    good = _Model(lambda *_args: "does_not_look_real")

    def infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        result = good(request, timeout_seconds=timeout_seconds)
        items = result.proposal["items"]
        if recovers and len(items) < 4:
            return result
        bad = next((item for item in items if item["lead_id"] == "lead-1"), None)
        if bad is None:
            return result
        if damage == "missing":
            items.remove(bad)
        elif damage == "duplicate":
            items.append({**bad, "answer": "looks_real"})
        elif damage == "invalid":
            bad["answer"] = "false_positive"
        else:
            bad["evidence"] = ["S9"]
        return result

    outcome = _run([_lead(f"lead-{number}") for number in range(4)], infer)

    states = _states(outcome)
    row = next(row for row in outcome.document["leads"] if row["lead_id"] == "lead-1")
    assert states.pop("lead-1") == ("does_not_look_real" if recovers else "unchecked")
    assert set(states.values()) == {"does_not_look_real"}
    assert (row["gap"] is None) if recovers else (row["gap"]["code"] == f"first_check_failed:{cause}")
    answered = [lead_id for _stage, lead_ids in good.asked for lead_id in lead_ids]
    assert answered.count("lead-1") > 1
    if damage != "invalid":                 # a sound reply keeps its other answers
        assert outcome.document["batches"][0]["answered"] == 3


def test_needs_more_context_gets_exactly_one_second_look() -> None:
    second = {"lead-0": "looks_real", "lead-1": "does_not_look_real", "lead-2": "needs_more_context", "lead-3": None}
    leads = [_lead(f"lead-{number}") for number in range(6)]
    model = _Model(lambda lead_id, stage: second[lead_id] if stage == "second_look"
                   else "looks_real" if lead_id == "lead-5" else "needs_more_context")

    outcome = _run(leads, model, sources=_Sources(no_more=("lead-4",)))

    rows = {row["lead_id"]: row for row in outcome.document["leads"]}
    # Undecided leads are admitted, but stay a gap: nobody judged them.
    assert outcome.gaps[1:] == (
        "lead_first_check: 1 of 6 checked leads have no decision (first_check_undecided:needs_more_context)"
        " and go to the full review",
        "lead_first_check: 1 of 6 checked leads have no decision (first_check_undecided:no_further_source)"
        " and go to the full review")
    assert _states(outcome) == {
        "lead-0": "looks_real", "lead-1": "does_not_look_real", "lead-2": "undecided", "lead-3": "unchecked",
        "lead-4": "undecided", "lead-5": "looks_real"}
    looked_again = Counter(lead_id for stage, lead_ids in model.asked if stage == "second_look" for lead_id in lead_ids)
    assert set(looked_again) == {"lead-0", "lead-1", "lead-2", "lead-3"}
    assert [looked_again[f"lead-{number}"] for number in range(3)] == [1, 1, 1]
    assert rows["lead-0"]["first_look"]["answer"] == "needs_more_context" and rows["lead-0"]["looks"] == 2
    assert outcome.document["causes"] == {
        "first_check_failed:missing_item": 1, "first_check_undecided:needs_more_context": 1,
        "first_check_undecided:no_further_source": 1}
    assert len(outcome.gaps) == 3


def test_answers_are_kept_when_the_step_is_interrupted(tmp_path: Path) -> None:
    shared = _shared(tmp_path)
    leads = [_lead(f"lead-{number}") for number in range(6)]
    good = _Model(lambda *_args: "does_not_look_real")

    def interrupted(request: Any, *, timeout_seconds: int) -> ModelResult:
        if len(good.asked) == 2:
            raise KeyboardInterrupt
        return good(request, timeout_seconds=timeout_seconds)

    with publication_scope_for_owner(shared):
        with pytest.raises(KeyboardInterrupt):
            _run(leads, interrupted, batch_size=2, shared=shared)
        rerun = _Model(lambda *_args: "looks_real")
        outcome = _run(leads, rerun, batch_size=2, shared=shared)

    assert [lead_ids for _stage, lead_ids in rerun.asked] == [("lead-4", "lead-5")]
    assert outcome.document["counts"]["reused_from_cache"] == 4
    assert Counter(_states(outcome).values()) == {"does_not_look_real": 4, "looks_real": 2}


def test_no_count_limits_the_queue() -> None:
    leads = [_lead(f"lead-{number:05d}", ("medium", "low", "info", "unknown")[number % 4], line=number % 50 + 1,
                   path=f"src/file{number % 300}.c") for number in range(5_200)]
    model = _Model(lambda lead_id, _stage: "looks_real" if lead_id.endswith("00") else "does_not_look_real")

    outcome = _run(leads, model, batch_size=40, at_once=4, profile=replace(PROFILE, max_input_tokens=200_000))

    counts = outcome.document["counts"]
    assert (counts["in_scope_leads"], counts["looks_real"], counts["does_not_look_real"]) == (5_200, 52, 5_148)
    assert counts["unchecked"] == counts["undecided"] == 0
    assert max(Counter(lead_id for _stage, lead_ids in model.asked for lead_id in lead_ids).values()) == 1


def test_oversized_evidence_is_shortened_around_the_line_and_recorded() -> None:
    small = replace(PROFILE, max_input_tokens=2_000)
    model = _Model(lambda *_args: "does_not_look_real")

    outcome = _run([_lead("lead-0", line=700)], model, sources=_Sources(lines=1_000), profile=small)

    row = outcome.document["leads"][0]
    assert row["state"] == "does_not_look_real" and "over the request limit" in row["shortened"]
    source = row["evidence"][1]
    assert source["first_line"] <= 700 <= source["last_line"]
    assert outcome.gaps == ("lead_first_check: 1 of 1 leads were judged on shortened evidence",)


def test_a_provider_outage_ends_the_dispatch_and_leaves_the_rest_unchecked(monkeypatch) -> None:
    monkeypatch.setattr(lead_first_check, "MAX_OUTAGE", 3)
    calls = []

    def infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        calls.append(request.cell_id)
        raise ModelTimeout("no reply")

    outcome = _run([_lead(f"lead-{number:02d}") for number in range(40)], infer)

    assert len(calls) == 3
    assert set(_states(outcome).values()) == {"unchecked"}
    assert "first_check_failed:provider_unavailable" in outcome.document["causes"]


def test_a_burst_of_rate_limits_delays_the_check_and_loses_no_lead(monkeypatch) -> None:
    waits: list[float] = []
    monkeypatch.setattr(lead_triage, "_pause", lambda _execution, seconds: waits.append(seconds))
    good = _Model(lambda *_args: "does_not_look_real")
    refused = Counter()
    lock = threading.Lock()

    def infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        with lock:
            refused[request.cell_id] += 1
            limited = refused[request.cell_id] <= 2
        if limited:
            raise ProviderError("too many requests", retryable=True, code="rate_limit")
        return good(request, timeout_seconds=timeout_seconds)

    outcome = _run([_lead(f"lead-{number:02d}") for number in range(40)], infer, batch_size=1, at_once=40)

    assert len(waits) == 80 > lead_first_check.MAX_OUTAGE
    assert set(_states(outcome).values()) == {"does_not_look_real"} and outcome.gaps == ()


def test_a_rate_limit_that_lets_nothing_through_leaves_the_leads_unchecked(monkeypatch) -> None:
    monkeypatch.setattr(lead_triage, "_pause", lambda _execution, _seconds: None)
    calls = []

    def infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        calls.append(request.cell_id)
        raise ProviderError("too many requests", retryable=True, code="rate_limit")

    outcome = _run([_lead(f"lead-{number:02d}") for number in range(40)], infer)

    assert set(_states(outcome).values()) == {"unchecked"}
    assert outcome.document["causes"] == {"first_check_failed:rate_limit": 40}
    assert len(set(calls)) == 1             # one request waited its full time, then nothing more was sent


def _limited() -> ProviderError:
    return ProviderError("too many requests", retryable=True, code="rate_limit")


def _unreachable() -> ProviderError:
    return ProviderError("connection failed", retryable=True, code="network")


def _shared(run_root: Path) -> SharedArtifacts:
    attempt_root = run_root / "jobs" / "job_inference_security_review" / "default" / "attempt_0001"
    attempt_root.mkdir(parents=True)
    return SharedArtifacts(run_root=run_root, attempt_root=attempt_root, actor={
        "run_id": "2026-12-15-0001", "job_id": "job_inference_security_review", "attempt_id": "attempt_0001"})


def test_a_model_that_goes_away_partway_ends_the_job_and_a_restart_asks_only_the_rest(monkeypatch, tmp_path) -> None:
    waits: list[float] = []
    monkeypatch.setattr(lead_first_check._Check, "_wait", lambda _self, seconds, _begun: waits.append(seconds))
    good = _Model(lambda *_args: "does_not_look_real")
    leads = [_lead(f"lead-{number:03d}") for number in range(260)]
    shared = _shared(tmp_path)

    def infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        if len(good.asked) == 50:           # 200 leads are answered, far more than half
            raise _unreachable()
        return good(request, timeout_seconds=timeout_seconds)

    with publication_scope_for_owner(shared):
        with pytest.raises(LeadCheckOutageError, match="could not be reached for 60 of 260 leads") as stopped:
            _run(leads, infer, shared=shared)
        rerun = _Model(lambda *_args: "does_not_look_real")
        outcome = _run(leads, rerun, shared=shared)

    assert is_fail_closed_exception(stopped.value)      # otherwise the runner would go on with an empty step
    assert sum(waits) >= PROFILE.timeout_seconds        # it was given time to come back first
    assert sum(len(lead_ids) for _stage, lead_ids in rerun.asked) == 60
    assert outcome.document["counts"]["reused_from_cache"] == 200


def _two_models(hydrogen: Callable[[Any], ModelResult], haiku: Callable[[Any], ModelResult]):
    def infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        return (hydrogen if request.model == HYDROGEN.model else haiku)(request, timeout_seconds=timeout_seconds)
    return infer


def _failing(error: Callable[[], ProviderError], *, after: int = 0, answer: str = "does_not_look_real"):
    """A model that answers the first ``after`` leads and then fails every request."""
    good = _Model(lambda *_args: answer)

    def infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        if sum(len(lead_ids) for _stage, lead_ids in good.asked) >= after:
            raise error()
        return good(request, timeout_seconds=timeout_seconds)
    return infer


@pytest.mark.parametrize("answered", [0, 200])
def test_when_the_model_is_gone_the_second_model_answers_the_remaining_leads(answered, monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(lead_first_check._Check, "_wait", lambda *_args: None)
    leads = [_lead(f"lead-{number:03d}") for number in range(260)]
    shared, haiku = _shared(tmp_path), _Model(lambda *_args: "looks_real")
    settings = {"shared": shared, "profile": HYDROGEN, "outage_fallback_model": PROFILE.model}

    with publication_scope_for_owner(shared):
        outcome = _run(leads, _two_models(_failing(_unreachable, after=answered), haiku), **settings)
        haiku.asked.clear()
        restarted = _run(leads, _two_models(_failing(_unreachable), haiku), **settings)

    rows = outcome.document["leads"]
    assert Counter((row["answered_by"], row["state"]) for row in rows) == Counter({
        ("gemini-4-hydrogen", "does_not_look_real"): answered, ("claude-haiku-5.5", "looks_real"): 260 - answered})
    assert outcome.document["counts"]["answered_by_another_model"] == 260 - answered and outcome.gaps == ()
    assert outcome.document["model_switch"] == {
        "from": "gemini-4-hydrogen", "to": "claude-haiku-5.5", "stage": "first_look", "leads": 260 - answered,
        "cause": outcome.document["model_switch"]["cause"]}
    batches = [batch["batch_id"] for batch in outcome.document["batches"]]
    assert len(batches) == len(set(batches))
    assert haiku.asked == [] and restarted.document["counts"]["reused_from_cache"] == 260    # both models' answers
    assert [row["answered_by"] for row in restarted.document["leads"]] == [row["answered_by"] for row in rows]


def test_the_second_model_takes_over_in_the_second_look(monkeypatch) -> None:
    monkeypatch.setattr(lead_first_check._Check, "_wait", lambda *_args: None)
    haiku = _Model(lambda *_args: "true_but_harmless")

    outcome = _run([_lead(f"lead-{number}") for number in range(6)],
                   _two_models(_failing(_unreachable, after=6, answer="needs_more_context"), haiku),
                   profile=HYDROGEN, outage_fallback_model=PROFILE.model)

    assert {(row["first_look"]["answered_by"], row["answered_by"], row["state"]) for row in outcome.document["leads"]} == {
        ("gemini-4-hydrogen", "claude-haiku-5.5", "true_but_harmless")}
    assert {stage for stage, _lead_ids in haiku.asked} == {"second_look"}


def test_the_job_ends_when_the_second_model_is_gone_too(monkeypatch) -> None:
    monkeypatch.setattr(lead_first_check._Check, "_wait", lambda *_args: None)

    with pytest.raises(LeadCheckOutageError, match="copilot-sdk/gemini-4-hydrogen and then copilot-sdk/claude-haiku-5.5 "
                                                   "could not be reached for 160 of 260 leads"):
        _run([_lead(f"lead-{number:03d}") for number in range(260)],
             _two_models(_failing(_unreachable, after=60), _failing(_unreachable, after=40)),
             profile=HYDROGEN, outage_fallback_model=PROFILE.model)


@pytest.mark.parametrize("code, cause", [("rate_limit", "rate_limit"), ("content_filter", "refused")])
def test_rate_limits_and_refusals_never_change_the_model(code, cause, monkeypatch) -> None:
    monkeypatch.setattr(lead_triage, "_pause", lambda _execution, _seconds: None)
    limited, models = _failing(lambda: ProviderError("no", retryable=True, code=code), after=8), set()

    def infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        models.add(request.model)           # a refused request goes to the models that follow a refusal, not to Haiku
        return limited(request, timeout_seconds=timeout_seconds)

    outcome = _run([_lead(f"lead-{number:03d}") for number in range(260)], infer,
                   profile=HYDROGEN, outage_fallback_model=PROFILE.model)

    assert PROFILE.model not in models and outcome.document["model_switch"] is None
    assert Counter(row["answered_by"] for row in outcome.document["leads"]) == {"gemini-4-hydrogen": 8, None: 252}
    assert outcome.document["causes"] == {f"first_check_failed:{cause}": 252}


@pytest.mark.parametrize("unreached, stops", [(49, False), (50, True)])
def test_a_small_outage_never_ends_the_job(unreached: int, stops: bool) -> None:
    def infer(_request: Any, *, timeout_seconds: int) -> ModelResult:
        raise ModelTimeout("no reply")

    leads = [_lead(f"lead-{number:03d}") for number in range(unreached)]
    if stops:
        with pytest.raises(LeadCheckOutageError):
            _run(leads, infer)
    else:
        assert Counter(_states(_run(leads, infer)).values()) == {"unchecked": unreached}


def test_more_than_half_unreached_ends_the_job_without_failures_in_a_row() -> None:
    good = _Model(lambda *_args: "does_not_look_real")

    def infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        if all(int(finding["lead_id"][-3:]) % 3 for finding in request.task_input["findings"]):
            raise ModelTimeout("no reply")
        return good(request, timeout_seconds=timeout_seconds)

    def leads(count: int, step: int) -> list[Lead]:
        return [_lead(f"lead-{number:03d}") for number in range(0, count, step)]

    with pytest.raises(LeadCheckOutageError, match="for 60 of 90 leads"):
        _run(leads(90, 1), infer, batch_size=1)
    # Two of three leads get no answer in both runs; only the number of leads differs.
    assert Counter(_states(_run(leads(60, 1), infer, batch_size=1)).values()) == {
        "unchecked": 40, "does_not_look_real": 20}


def test_rate_limits_refusals_and_scattered_failures_do_not_end_the_job(monkeypatch) -> None:
    monkeypatch.setattr(lead_triage, "_pause", lambda _execution, _seconds: None)
    good = _Model(lambda *_args: "does_not_look_real")
    calls: Counter[str] = Counter()

    def infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        number = int(request.task_input["findings"][0]["lead_id"][-3:])
        calls[request.cell_id] += 1
        if number % 5 and calls[request.cell_id] <= 2:
            raise _limited()
        if number % 5 == 1 or number % 5 == 2:
            raise ProviderError("filtered", code="content_filter" if number % 5 == 1 else "content_filter_json")
        if number % 5 == 3:
            raise ModelTimeout("no reply")
        return good(request, timeout_seconds=timeout_seconds)

    outcome = _run([_lead(f"lead-{number:03d}") for number in range(300)], infer, batch_size=1, at_once=8)

    assert Counter(_states(outcome).values()) == {"does_not_look_real": 120, "unchecked": 180}
    assert outcome.document["causes"] == {"first_check_failed:refused": 120, "first_check_failed:timeout": 60}


def test_a_rate_limit_without_end_sends_the_open_leads_to_the_review_instead_of_ending_the_job(monkeypatch) -> None:
    monkeypatch.setattr(lead_triage, "_pause", lambda _execution, _seconds: None)
    good = _Model(lambda *_args: "does_not_look_real")

    def infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        if len(good.asked) == 10:
            raise _limited()
        return good(request, timeout_seconds=timeout_seconds)

    outcome = _run([_lead(f"lead-{number:03d}") for number in range(240)], infer)

    assert Counter(_states(outcome).values()) == {"does_not_look_real": 40, "unchecked": 200}
    assert outcome.document["causes"] == {"first_check_failed:rate_limit": 200}


def test_a_provider_that_stays_overloaded_ends_the_job(monkeypatch) -> None:
    monkeypatch.setattr(lead_triage, "_pause", lambda _execution, _seconds: None)

    def infer(_request: Any, *, timeout_seconds: int) -> ModelResult:
        raise ProviderError("overloaded", retryable=True, code="network", provider_detail={"status_code": 503})

    with pytest.raises(LeadCheckOutageError, match="overloaded: 60"):
        _run([_lead(f"lead-{number:03d}") for number in range(60)], infer)


def test_a_short_interruption_is_waited_out_and_costs_no_lead_a_try(monkeypatch) -> None:
    waits: list[float] = []
    monkeypatch.setattr(lead_first_check._Check, "_wait", lambda _self, seconds, _begun: waits.append(seconds))
    monkeypatch.setattr(lead_first_check, "MAX_OUTAGE", 2)
    good = _Model(lambda *_args: "does_not_look_real")
    failures = []

    def infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        if len(good.asked) == 5 and len(failures) < 4:
            failures.append(request.cell_id)
            raise _unreachable()
        return good(request, timeout_seconds=timeout_seconds)

    outcome = _run([_lead(f"lead-{number:03d}") for number in range(80)], infer)

    assert waits == [1.0, 2.0, 4.0, 8.0]
    assert set(_states(outcome).values()) == {"does_not_look_real"} and outcome.gaps == ()
    assert {len(lead_ids) for _stage, lead_ids in good.asked} == {4}        # the batch was asked again as it was


def test_with_a_dispatcher_the_check_adds_no_waits_of_its_own(monkeypatch) -> None:
    """The dispatcher has queued and repeated a refused call already; what reaches the check is its last word."""
    monkeypatch.setattr(lead_triage, "_pause", lambda *_args: pytest.fail("waited a second time"))
    monkeypatch.setattr(capacity, "_DISPATCHER", object())
    calls = []

    def infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        calls.append(request.cell_id)
        raise _limited()

    outcome = _run([_lead(f"lead-{number}") for number in range(8)], infer)

    assert len(calls) == 1 and outcome.document["causes"] == {"first_check_failed:rate_limit": 8}


def test_the_queue_asks_for_slots_again_while_tasks_wait(monkeypatch) -> None:
    monkeypatch.setattr(capacity, "_POLL_SECONDS", 0.01)
    asked: list[tuple[int, int]] = []
    together = threading.Barrier(3)

    def slots(live: int, waiting: int) -> int:
        asked.append((live, waiting))
        return 0 if len(asked) < 5 else 3

    def work(task: str) -> str:
        together.wait(timeout=5)            # passes only when three tasks run at once
        return task.upper()

    assert run_queue(work, ["a", "b", "c"], slots=slots, name="test") == ["A", "B", "C"]
    assert asked[0] == (0, 1) and {(1, 2), (2, 1)} <= set(asked)     # asked again with nothing finished


def test_every_finished_task_of_a_queue_is_progress_for_the_stage() -> None:
    now = [0.0]
    clock = StallClock(10, lambda: now[0])

    def work(seconds: float) -> None:
        now[0] += seconds

    run_queue(work, [8.0, 8.0, 8.0], slots=lambda live, waiting: 1, name="test")

    assert now == [24.0] and not clock.expired()


class _Core:
    """Files with their symbols, and the calls to and from one function, as ``RetrievalCore`` answers them."""

    def __init__(self, files: dict[str, list[str]], symbols: list[tuple[str, str, int]], *, callees=(), callers=(),
                 timeout: str | None = None, records=(), unreadable: str | None = None,
                 unreadable_path: str | None = None) -> None:
        self.records = [{"name": "", "location": {"path": None}, **record} for record in records]
        self.unreadable, self.unreadable_path = unreadable, unreadable_path
        self.files, self.calls, self.timeout = files, {"callees": callees, "callers": callers}, timeout
        self.symbols = [{"identity": f"{path}#{line}", "name": name, "payload": {"kind": kind},
                         "location": {"path": path, "start_line": line}}
                        for name, path, line in symbols
                        for kind in ("struct" if name[0].isupper() else "function",)]
        self.asked: Counter[str] = Counter()

    def warm_shard_digests(self) -> None: ...

    def prepare_graph_lookup(self) -> None: ...

    def read_source_lines(self, *, identity: str):
        path = identity.split("#")[0]
        self.asked["read"] += 1
        if self.unreadable or path == self.unreadable_path:
            return None, self.unreadable or "query execution-time budget exceeded"
        return {"location": {"path": path, "file_sha256": "b" * 64}, "lines": self.files[path]}, None

    def _answer(self, name: str, rows: list[dict[str, Any]], limit: int, cursor: str | None, *, about: str | None = None
                ) -> dict[str, Any]:
        """One page; ``timeout`` names the lookup that never answers, or with ``@`` the page it stops at."""
        self.asked[name] += 1
        first = int(cursor or 0)
        late = self.timeout in (name, f"{name}:{about}", f"{name}:{about}@{first // limit + 1}")
        return {"status": "timeout" if late else "ok", "results": [] if late else rows[first:first + limit],
                "pagination": {"next_cursor": str(first + limit) if not late and first + limit < len(rows) else None}}

    def find(self, *, limit: int, cursor: str | None, kind=None, path=None, name=None, identity=None, indexes=()):
        self.asked[f"find:{kind}"] += 1
        return self._answer("find", [row for row in (*self.symbols, *self.records)
                                     if kind in (None, row.get("kind", "symbol")) and path in (None, row["location"]["path"])
                                     and name in (None, row["name"]) and identity in (None, row["identity"])],
                            limit, cursor, about=path or name or identity)

    def query_code_graph(self, *, mode: str, subject: str, limit: int, cursor: str | None):
        rows = [{"identity": f"{path}#{line}-{callee}", "location": {"path": path, "start_line": line},
                 "payload": {"result": {"callee": {"display": callee}, "caller": {"display": "caller"}}}}
                for callee, path, line in self.calls[mode]]
        return self._answer(mode, rows if subject.startswith("src/a.c#") else [], limit, cursor)


def _second_look(core: _Core, **bounds: int) -> Look:
    return AcceptedLookSources(core, settings=FirstCheckSettings(True, **bounds), job_id="test").second_look(
        _lead("src/a.c#lead", path="src/a.c", line=3))


def test_callers_of_a_macro_style_function_are_found_under_the_name_the_graph_gives_it() -> None:
    core = _Core({"src/a.c": ["COMMAND( show, 0 )", "{", "    use(1);", "}"], "src/b.c": ["int main(void) {", "    show_command();", "}"]},
                 [("show_command", "src/a.c", 1)], callers=[("show_command", "src/b.c", 2)])

    look = _second_look(core)

    assert (look.blocks[0].kind, look.blocks[0].name) == ("enclosing_function", "COMMAND(show)")
    assert [(block.kind, block.path) for block in look.blocks[1:]] == [("caller", "src/b.c")]


def test_second_look_shows_related_code_and_counts_what_it_leaves_out() -> None:
    names = [f"step{number}" for number in range(8)]
    body = ["void copy(struct Known *k, struct Lost *l) {", *(f"    {name}(k);" for name in names),
            "    memcpy(k, l, 9);", "}"]
    helpers = [f"void {name}(struct Known *k) {{ k->n++; }}" for name in names]
    core = _Core(
        {"src/a.c": body, "src/steps.c": helpers, "src/b.c": ["int main(void) {", "    copy(0, 0);", "}"],
         "src/a.h": ["struct Known {", "    int n;", "};"]},
        [("copy", "src/a.c", 1), ("Known", "src/a.h", 1), *((name, "src/steps.c", at) for at, name in enumerate(names, 1))],
        callees=[("memcpy", "src/a.c", 3), *((name, "src/a.c", at) for at, name in enumerate(names, 2))],
        callers=[("copy", "src/b.c", 2)])

    look = _second_look(core)

    assert look.blocks[0].kind == "enclosing_function" and len(look.blocks[0].lines) == len(body)
    assert [(block.kind, block.path) for block in look.blocks[1:]] == [
        *[("callee", "src/steps.c")] * 6, ("caller", "src/b.c"), ("type", "src/a.h")]
    assert look.not_shown == (
        "called functions: 2 further; 1 without an accepted definition (memcpy)",
        "types: 1 without an accepted declaration (Lost)")

    narrow = _second_look(core, max_function_lines=1, max_excerpt_lines=1, max_context_lines=11)
    assert "called functions: 8 over the line limit; 1 without an accepted definition (memcpy)" in narrow.not_shown


@pytest.fixture
def graph_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, dict[str, str]]:
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join((str(Path("src").resolve()), str(Path().resolve()))))
    sha = hashlib.sha256(graph_fixture.SOURCE.encode()).hexdigest()
    functions = [EntityRecord(
        LogicalIdentity.derive(EntityKind.SYMBOL, graph_fixture.SNAPSHOT,
                               {"scope_id": graph_fixture.SCOPE, "function": name}),
        name, name, name, {"kind": "function"}, graph_fixture._span(line, 0, 9, sha=sha))
        for line, name in enumerate(("main", "handle", "parse", "helper"), 1)]
    return graph_fixture.build_graph_run(tmp_path, extra_shards=[("graph", "a-functions", functions, [])])


def test_second_look_in_lookup_workers_equals_the_one_in_this_process(graph_run) -> None:
    runs, ids = graph_run
    leads = [_lead(ids["obs_bridged"], path="src/net.c", line=line) for line in (1, 2, 3, 4)]

    def looks(core: RetrievalCore, threads: int) -> list[Look]:
        sources = AcceptedLookSources(core, settings=FirstCheckSettings(True), job_id="test")
        with ThreadPoolExecutor(threads) as callers:
            return list(callers.map(sources.second_look, leads))

    with RetrievalCore(runs, graph_fixture.RUN_ID) as core:
        expected = looks(core, 1)
    with open_worker_core(runs / graph_fixture.RUN_ID, workers_allowed=lambda _live, _waiting: 2) as core:
        assert looks(core, 4) == expected
    assert [[block.name for block in look.blocks] for look in expected] == [
        ["main", "handle"], ["handle", "parse", "helper", "main"], ["parse", "helper", "main"], ["helper", "main"]]


def test_a_caller_lookup_out_of_time_is_not_reported_as_no_callers() -> None:
    files = {"src/a.c": ["void copy(char *to) {", "    to[0] = 1;", "    to[9] = 1;", "}"]}
    core = _Core(files, [("copy", "src/a.c", 1)], timeout="callers")

    assert _second_look(core).not_shown == (
        "call sites of the enclosing function: the list is incomplete, the lookup ran out of time",)
    assert core.asked["callers"] == 2
    assert _second_look(_Core(files, [("copy", "src/a.c", 1)])).not_shown == (
        "call sites of the enclosing function: none in the accepted code graph",)


def test_a_name_with_several_candidates_is_named_as_unclear_and_not_as_missing() -> None:
    core = _Core({"src/a.c": ["void copy(struct Known *k) {", "    step(k);", "    k->n = 9;", "}"],
                  **{f"src/{name}.c": ["struct Known {", "    int n;", "};", "void step(struct Known *k) { k->n++; }"]
                     for name in ("linux", "windows")}},
                 [("copy", "src/a.c", 1), *((name, f"src/{path}.c", line) for path in ("linux", "windows")
                                            for name, line in (("Known", 1), ("step", 4)))],
                 callees=[("step", "src/a.c", 2)])
    look = _second_look(core)
    assert {block.kind for block in look.blocks} == {"enclosing_function"}
    assert look.not_shown == (
        "called functions: 1 with several candidates, unclear which one applies (step)",
        "call sites of the enclosing function: none in the accepted code graph",
        "types: 1 with several candidates, unclear which one applies (Known)")


@pytest.mark.parametrize("failure, notes", [
    ({"timeout": "find:src/a.c"},
     ("called functions and callers: lookup unanswered for the enclosing function, the lookup ran out of time",)),
    ({"timeout": "find:step"}, ("called functions: 1 with lookup unanswered (step)",)),
    ({"timeout": "find:Known"}, ("types: 1 with lookup unanswered (Known)",)),
    ({"unreadable_path": "src/step.c"}, ("called functions: 1 whose source could not be read (step)",)),
    ({"unreadable_path": "src/a.h"}, ("types: 1 whose source could not be read (Known)",)),
    ({}, ())], ids=["function", "definition", "type", "definition-source", "type-source", "none"])
def test_a_failed_lookup_reaches_the_model_as_unanswered_and_never_as_nothing_there(failure, notes) -> None:
    core = _Core({"src/a.c": ["void copy(struct Known *k) {", "    step(k);", "    k->n = 9;", "}"],
                  "src/step.c": ["void step(struct Known *k) { k->n++; }"],
                  "src/b.c": ["int main(void) {", "    copy(0);", "}"],
                  "src/a.h": ["struct Known {", "    int n;", "};"]},
                 [("copy", "src/a.c", 1), ("step", "src/step.c", 1), ("Known", "src/a.h", 1)],
                 callees=[("step", "src/a.c", 2)], callers=[("copy", "src/b.c", 2)], **failure)
    seen: list[dict[str, Any]] = []
    model = _Model(lambda _lead_id, stage: "needs_more_context" if stage == "first_look" else "looks_real")

    def infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        seen.append(request.task_input["findings"][0])
        return model(request, timeout_seconds=timeout_seconds)

    _run([_lead("src/a.c#lead", path="src/a.c", line=3)], infer,
         sources=AcceptedLookSources(core, settings=FirstCheckSettings(True), job_id="test"))

    assert len(seen) == 2 and tuple(seen[1].get("not_shown", ())) == notes


def test_a_function_behind_thousands_of_symbols_is_found_and_a_list_cut_short_is_named() -> None:
    source = [f"void step{number}(void) {{ }}" for number in range(1, 2_301)]
    files = {"src/a.c": [*source, "void copy(char *to) {", "    to[9] = 1;", "}"],
             "src/b.c": ["int main(void) {", "    copy(0);", "}"]}
    symbols = [*((f"step{at}", "src/a.c", at) for at in range(1, 2_301)), ("copy", "src/a.c", 2_301)]
    lead = _lead("src/a.c#lead", path="src/a.c", line=2_302)

    def look(symbols: list[tuple[str, str, int]], timeout: str | None = None) -> Look:
        core = _Core(files, symbols, callers=[("copy", "src/b.c", 2)], timeout=timeout)
        return AcceptedLookSources(core, settings=FirstCheckSettings(True), job_id="test").second_look(lead)

    assert [(block.kind, block.path) for block in look(symbols).blocks[1:]] == [("caller", "src/b.c")]
    assert look(symbols).not_shown == ()
    assert look(symbols, "find:src/a.c@24").not_shown == (
        "called functions and callers: lookup unanswered for the enclosing function, the lookup ran out of time",)
    early = look(symbols[::-1], "find:src/a.c@2")       # found before the lookup stopped
    assert [block.kind for block in early.blocks[1:]] == ["caller"]
    assert early.not_shown == tuple(f"{label}: the list is incomplete, the lookup ran out of time"
                                    for label in ("called functions", "call sites of the enclosing function"))


def test_second_look_reaches_the_source_and_an_unreadable_one_is_unchecked_not_undecided() -> None:
    files = {"src/a.c": ["void copy(char *to) {", "    to[0] = 1;", "    to[9] = 1;", "}"],
             "src/b.c": ["int main(void) {", "    copy(0);", "}"]}
    lead = _lead("src/a.c#lead", path="src/a.c", line=3)
    model = _Model(lambda _lead_id, stage: "needs_more_context" if stage == "first_look" else "looks_real")

    def run(core: _Core):
        return _run([lead], model, sources=AcceptedLookSources(core, settings=FirstCheckSettings(True), job_id="test"))

    readable = _Core(files, [("copy", "src/a.c", 1), ("main", "src/b.c", 1)], callers=[("copy", "src/b.c", 2)])
    assert _states(run(readable)) == {lead.observation_id: "looks_real"}
    assert [stage for stage, _ids in model.asked] == ["first_look", "second_look"]

    model.asked.clear()
    outcome = run(_Core(files, [], unreadable="indexed source is unavailable"))
    row = outcome.document["leads"][0]
    assert (row["state"], row["gap"]) == ("unchecked", {
        "code": "first_check_failed:source_unreadable", "reason": "indexed source is unavailable"})
    assert model.asked == []


def _advisory(identifier: str, *, path: str | None = None, line: int | None = None) -> Lead:
    return replace(_lead(identifier, "medium"), family="dependency_advisory", scanner="native-advisory-lookup",
                   rule_id="CVE-2099-0001", rule_cwe=(), path=path, start_line=line,
                   advisory={"advisories": [{"advisory_id": "CVE-2099-0001", "package": "parcelkit"}],
                             "summary": {"cve_ids": ["CVE-2099-0001"], "kev_listed": False, "epss_percentile": None,
                                         "max_cvss": 7.5}})


RECORDS = (
    {"identity": "adv", "payload": {
        "package_name": "parcelkit", "package_version": "2.1.3", "raw_sha256": "c" * 64, "provenance": {"tool": "x"},
        "matched_row": {"versionEndExcluding": "2.4.0"}}},
    {"identity": "adv-other", "kind": "tool_observation", "name": "CVE-2099-0001", "payload": {
        "package_name": "ParcelKit", "description": "A long label overflows the parser."}},
    {"identity": "use", "kind": "review_signal", "name": "SCA reachability CVE-2099-0001", "payload": {
        "package_name": "parcelkit", "reachability": "package_imported",
        "call_sites": [{"symbol": "parcel.h", "file_sha256": "d" * 64}]}},
)


def test_a_dependency_lead_without_source_is_judged_from_its_record_and_admitted_when_undecided() -> None:
    core = _Core({}, [], records=RECORDS)
    sources = AcceptedLookSources(core, settings=FirstCheckSettings(True), job_id="test")

    look = sources.first_look(_advisory("adv"))
    assert not look.blocks and not look.unreadable
    assert look.record["advisory_text"]["description"] == "A long label overflows the parser."
    assert look.record["usage"] == {
        "reachability": "package_imported", "imports_or_calls": ["parcel.h"], "source_files": 1}
    assert look.record["scanner_record"] == {
        "package_name": "parcelkit", "package_version": "2.1.3", "matched_row": {"versionEndExcluding": "2.4.0"}}

    seen = []

    def infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        seen.append(request.task_input)
        return ModelResult({"schema": RESULT_SCHEMA, "items": [
            {"lead_id": "adv", "answer": "needs_more_context", "evidence": ["R1"], "reason": "Usage is not clear."}]},
            input_tokens=100, output_tokens=10)

    for admit_undecided in (True, False):       # the setting concerns only leads whose code was shown whole
        outcome = _run([_advisory("adv")], infer, sources=sources, admit_undecided=admit_undecided)
        row = outcome.document["leads"][0]
        assert (row["state"], row["looks"], row["evidence"]) == ("no_source", 1, [{"kind": "evidence_record"}])
    assert len(seen) == 2 and seen[0]["findings"][0]["evidence_record"]["id"] == "R1"


def test_an_advisory_in_a_lock_file_shows_the_entry_of_its_package() -> None:
    lock = ["# generated", "", "[[package]]", 'name = "first"', 'version = "1.0.0"', 'dependencies = [', ' "parcelkit",',
            "]", "", "[[package]]", 'name = "parcelkit"', 'version = "2.1.3"', "", "[[package]]", 'name = "parcelkit-sys"',
            'version = "9.0.0"', ""]
    core = _Core({"src/a.lock": lock}, [], records=[
        {"identity": "src/a.lock#lead", "payload": {"package_name": "parcelkit"}}])
    sources = AcceptedLookSources(core, settings=FirstCheckSettings(True), job_id="test")

    look = sources.first_look(_advisory("src/a.lock#lead", path="src/a.lock", line=1))

    assert [(block.kind, block.first_line, len(block.lines)) for block in look.blocks] == [
        ("manifest_entry", 10, 3), ("manifest_entry", 4, 5)]
    assert look.source == "partial" and look.record["package"] == "parcelkit"


@pytest.mark.parametrize("kind, admit_undecided, state", [
    ("enclosing_function", True, "undecided"), ("enclosing_function", False, "undecided_not_admitted"),
    ("window", False, "undecided")])
def test_the_setting_keeps_out_only_undecided_leads_whose_code_was_shown_whole(kind, admit_undecided, state) -> None:
    class Sources(_Sources):
        def first_look(self, lead: Lead) -> Look:
            return Look((replace(super().first_look(lead).blocks[0], kind=kind),))

    outcome = _run([_lead("lead-0")], _Model(lambda *_args: "needs_more_context"), sources=Sources(),
                   admit_undecided=admit_undecided)

    assert _states(outcome) == {"lead-0": state}
    assert outcome.document["counts"][state] == 1 and len(outcome.gaps) == 1


@pytest.mark.parametrize("switches, state, reason", [
    ({}, "true_but_harmless", "first_check_true_but_harmless"),
    ({"admit_true_but_harmless": False}, "true_but_harmless_not_admitted", None)])
def test_a_harmless_lead_is_admitted_unless_the_setting_keeps_it_out(switches, state, reason) -> None:
    answers = {"lead-0": "true_but_harmless", "lead-1": "does_not_look_real", "lead-2": "looks_real"}
    leads = [*(_lead(lead_id) for lead_id in answers), replace(_lead("lead-3"), message="message of lead-0")]

    outcome = _run(leads, _Model(lambda lead_id, _stage: answers[lead_id]), **switches)

    states = _states(outcome)
    assert states == {"lead-0": state, "lead-1": "does_not_look_real", "lead-2": "looks_real", "lead-3": state}
    assert outcome.document["counts"][state] == 2 and outcome.gaps == ()
    check_accounting(outcome.document, list(states))
    assert (FIRST_CHECK_REASONS.get(state), FIRST_CHECK_RESIDUALS.get(state)) == (
        reason, None if reason else "first_check_true_but_harmless")
    assert FIRST_CHECK_RESIDUALS["does_not_look_real"] == "first_check_does_not_look_real"


@pytest.mark.parametrize("switches, state, reason, residual", [
    ({}, "does_not_look_real", None, "first_check_does_not_look_real"),
    ({"admit_not_real": True}, "does_not_look_real_admitted", "first_check_does_not_look_real", None)])
def test_a_lead_that_does_not_look_real_stays_out_unless_the_setting_admits_it(switches, state, reason, residual) -> None:
    answers = {"lead-0": "does_not_look_real", "lead-1": "true_but_harmless"}

    outcome = _run([_lead(lead_id) for lead_id in answers], _Model(lambda lead_id, _stage: answers[lead_id]), **switches)

    assert _states(outcome) == {"lead-0": state, "lead-1": "true_but_harmless"}
    assert outcome.document["counts"][state] == 1 and outcome.gaps == ()
    check_accounting(outcome.document, list(answers))
    assert (FIRST_CHECK_REASONS.get(state), FIRST_CHECK_RESIDUALS.get(state)) == (reason, residual)


def test_leads_with_the_same_statement_are_asked_once_and_each_gets_a_row() -> None:
    twins = [replace(_lead(identifier, severity), message="the size is not  checked", scanner=scanner, rule_id=rule)
             for identifier, severity, scanner, rule in (
                 ("lead-a", "low", "tool-opengrep", "c.size"), ("lead-b", "medium", "tool-semgrep", "C.size"),
                 ("lead-c", "low", "tool-semgrep", "c.size"))]
    others = [replace(twins[0], observation_id="lead-other-line", start_line=3),
              replace(twins[0], observation_id="lead-other-message", message="another remark")]
    model = _Model(lambda lead_id, _stage: "true_but_harmless" if lead_id == "lead-b" else "looks_real")

    outcome = _run([*twins, *others], model)

    assert sorted(lead_id for _stage, lead_ids in model.asked for lead_id in lead_ids) == [
        "lead-b", "lead-other-line", "lead-other-message"]
    rows = {row["lead_id"]: row for row in outcome.document["leads"]}
    assert {lead_id: (row["state"], row.get("same_as")) for lead_id, row in rows.items()} == {
        "lead-a": ("true_but_harmless", "lead-b"), "lead-b": ("true_but_harmless", None),
        "lead-c": ("true_but_harmless", "lead-b"), "lead-other-line": ("looks_real", None),
        "lead-other-message": ("looks_real", None)}
    assert rows["lead-a"]["effective_severity"] == "low" and outcome.document["counts"]["same_as_another_lead"] == 2
    astray = copy.deepcopy(outcome.document)
    next(row for row in astray["leads"] if row["lead_id"] == "lead-a")["same_as"] = "lead-c"
    with pytest.raises(FirstCheckAccountingError):
        check_accounting(astray, list(rows))


def test_a_lead_that_admission_takes_is_asked_once_with_its_twin_and_keeps_its_own_reasons() -> None:
    twins = [replace(_lead("lead-a", "info"), message="same remark"),
             replace(_lead("lead-b", "medium"), message="same remark", scanner="tool-opengrep"), _lead("lead-c", "high")]
    model = _Model(lambda _lead_id, _stage: "does_not_look_real")
    reasons = {"lead-a": ["assessed_severity"], "lead-b": ["assessed_severity"]}

    outcome = _run(twins, model, admitted={"lead-c": ["reported_severity"]}, would_admit=reasons, check_admitted="assessed")

    assert [lead_id for _stage, lead_ids in model.asked for lead_id in lead_ids] == ["lead-b"]
    rows = {row["lead_id"]: row for row in outcome.document["leads"]}
    assert {lead_id: (row["state"], row.get("same_as"), row.get("would_admit")) for lead_id, row in rows.items()} == {
        "lead-a": ("does_not_look_real", "lead-b", ["assessed_severity"]),
        "lead-b": ("does_not_look_real", None, ["assessed_severity"]), "lead-c": ("admitted_without_check", None, None)}
    assert outcome.document["counts"]["checked_before_review"] == 2
    assert outcome.document["settings"]["check_admitted"] == "assessed"
    with pytest.raises(FirstCheckAccountingError, match="not both"):
        _run(twins, model, admitted=reasons, would_admit=reasons)


def test_file_texts_are_shared_by_scanners_and_dropped_by_size() -> None:
    files = {f"src/{name}.c": [f"void {name}(void) {{", *(f"    use({name}{n});" for n in range(50)), "}"]
             for name in "abc"}
    leads = [replace(_lead(f"{path}#{scanner}", path=path, line=9), scanner=scanner)
             for path in files for scanner in ("one", "two")]

    def looks(budget: int, chosen: list[Lead]) -> tuple[list[Look], int, int]:
        core = _Core(files, [])
        sources = AcceptedLookSources(core, settings=FirstCheckSettings(True), job_id="test", memory_bytes=budget)
        return [sources.first_look(lead) for lead in chosen], core.asked["read"], sources._texts.used

    shown, reads, used = looks(1 << 20, leads * 2)
    assert reads == 6 and used == looks(1 << 20, leads[::2])[2]         # a second scanner adds no second copy
    tight, tight_reads, tight_used = looks(used * 3 // 4, leads * 2)    # room for two of the three files
    assert tight == shown and tight_reads == 9 and tight_used <= used * 3 // 4
    assert looks(1, leads * 2) == (shown, 12, 0)


def test_accounting_that_does_not_cover_the_scope_is_an_error() -> None:
    leads = [_lead(f"lead-{number}") for number in range(3)]
    outcome = _run(leads, _Model(lambda *_args: "does_not_look_real"))
    in_scope = [lead.observation_id for lead in leads]
    check_accounting(outcome.document, in_scope)

    miscounted, dropped, repeated = (copy.deepcopy(outcome.document) for _ in range(3))
    miscounted["counts"]["does_not_look_real"] = 2
    dropped["leads"].pop()
    repeated["leads"][0] = dict(repeated["leads"][1])
    for document in (miscounted, dropped, repeated):
        with pytest.raises(FirstCheckAccountingError):
            check_accounting(document, in_scope)
    with pytest.raises(FirstCheckAccountingError):
        run_first_check(leads, {"lead-of-another-scope": ("high",)}, settings=FirstCheckSettings(True), profile=PROFILE,
                        infer=None, sources=_Sources(), reference=None, guidance=GUIDANCE, schemas=SCHEMAS)
