"""The first check asks about every in-scope lead, and never turns a failure into a no."""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
import copy
from dataclasses import replace
import hashlib
import os
from pathlib import Path
import random
import sys
import threading
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

from appsec_review.config.inference_review import ModelProfileSettings
from appsec_review.config.vetting import SEVERITY_LEVELS, VettingSettings
from appsec_review.inference import ModelResult
from appsec_review.inference.errors import ModelTimeout, ModelTokenCapExceeded, PromptLimitExceeded, ProviderError
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.retrieval import RetrievalCore
from appsec_review.retrieval.model import EntityKind, EntityRecord, LogicalIdentity
from appsec_review.retrieval.short_rows import GRAPH_MISSES
from appsec_review.retrieval.workers import open_worker_core
from appsec_review.review import lead_first_check, lead_first_check_sources, lead_triage
from appsec_review.review.advisories import context_for
from appsec_review.review.issue_scores import SCORED, UNSCORED, PreVettingScore
from appsec_review.review.lead_families import FIRST_CHECK_REASONS, FIRST_CHECK_RESIDUALS, Lead
from appsec_review.review.lead_first_check import (
    RESULT_SCHEMA, FirstCheckAccountingError, LeadCheckOutageError, ScoringLimitError, UnusableAnswersError,
    check_accounting, first_check_states, run_first_check,
)
from appsec_review.review.lead_gate import lead_rating
from appsec_review.review.lead_first_check_sources import AcceptedLookSources, Look, SourceBlock
from appsec_review.review.lead_triage import TriageGuidance, run_queue
from appsec_review.review.lead_triage_settings import FirstCheckSettings
from appsec_review.review.packages import PackageSettings, admission_reasons
from appsec_review.review.references import CweConsequence, CweEntry, CweReference
from appsec_review.review.scoring_total import ScoringTotal
from appsec_review.runtime import capacity
from appsec_review.runtime.oom_guard import is_fail_closed_exception
from appsec_review.stall import StallClock
from appsec_review.storage.shared import SharedArtifacts, publication_scope_for_owner
from appsec_review.storage.verify import ArtifactIntegrityError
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
    """All of a short file per lead; the second look adds one caller, or nothing for the leads in ``no_more``."""

    def __init__(self, no_more: tuple[str, ...] = (), lines: int = 3) -> None:
        self.no_more, self.lines = no_more, lines

    def first_look(self, lead: Lead) -> Look:
        text = tuple(f"{number}| use(buffer_{number});" for number in range(1, self.lines + 1))
        return Look((SourceBlock("window", str(lead.path), 1, text, whole=True),))

    def second_look(self, lead: Lead) -> Look:
        first = self.first_look(lead)
        if lead.observation_id in self.no_more:
            return first
        return Look((*first.blocks, SourceBlock("caller", "src/b.c", 10, ("10| process(input);",), "main")))


class _Model:
    """Answers each lead with ``answer(lead_id, stage)``; ``None`` leaves the item out.

    ``rate(lead_id, request)`` gives the severity, or values that replace those of the item. ``again`` answers in a
    second conversation about the same lead; without it ``answer`` does.
    """

    def __init__(self, answer: Callable[[str, str], str | None],
                 rate: Callable[[str, Any], str | dict[str, Any]] = lambda _lead_id, _request: "high",
                 again: Callable[[str, str], str | None] | None = None) -> None:
        self.answer, self.rate, self.again = answer, rate, again or answer
        self.asked: list[tuple[str, tuple[str, ...]]] = []
        self.requests: list[Any] = []
        self._lock = threading.Lock()

    def __call__(self, request: Any, *, timeout_seconds: int) -> ModelResult:
        assert timeout_seconds == PROFILE.timeout_seconds
        stage = request.task_input["stage"]
        lead_ids = tuple(finding["lead_id"] for finding in request.task_input["findings"])
        with self._lock:
            self.asked.append((stage, lead_ids))
            self.requests.append(request)
        items = []
        for lead_id, finding in zip(lead_ids, request.task_input["findings"]):
            answer = (self.again if "copy" in request.task_input else self.answer)(lead_id, stage)
            if answer is None:
                continue
            item = {"lead_id": lead_id, "answer": answer, "evidence": ["O1", *finding["sources"][-1:]], "lines": [],
                    "reason": "The size is not checked before the copy.", "severity": None, "ceiling": None}
            if answer != "needs_more_context":
                rating = self.rate(lead_id, request)
                item.update(rating if isinstance(rating, dict) else {
                    "severity": rating, "lines": [f"{label}:2" for label in finding["sources"][:1]]})
            items.append(item)
        return ModelResult({"schema": RESULT_SCHEMA, "items": items}, input_tokens=100, output_tokens=10)


def _run(leads, model, *, admitted=None, would_admit=None, sources=None, batch_size=4, shared=None, at_once=1,
         profile=PROFILE, vetting=None, reference=None, on_estimate=None, total=None,
         second_profile=None, **switches):
    return run_first_check(
        leads, admitted or {}, would_admit=would_admit, settings=FirstCheckSettings(True, batch_size, **switches),
        profile=profile, infer=model, sources=sources or _Sources(), reference=reference, guidance=GUIDANCE,
        schemas=SCHEMAS, shared=shared, slots=lambda _live, _waiting: at_once, vetting=vetting, on_estimate=on_estimate,
        total=total, second_profile=second_profile)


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
    ("uncited", "uncited_item"), ("reversed_range", "invalid_item"), ("declined", "refused"),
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
        elif damage == "reversed_range":
            bad.update(severity="medium", ceiling="low")
        elif damage == "declined":
            bad.update(answer="needs_more_context", severity=None, ceiling=None, lines=[],
                       reason="Targeted vulnerability assessment declined. Not assessed.")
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
    lost: list[Any] = []

    def interrupted(request: Any, *, timeout_seconds: int) -> ModelResult:
        if len(good.asked) == 2:
            lost.append(request)
            raise KeyboardInterrupt
        return good(request, timeout_seconds=timeout_seconds)

    with publication_scope_for_owner(shared):
        with pytest.raises(KeyboardInterrupt):
            _run(leads, interrupted, batch_size=2, shared=shared)
        rerun = _Model(lambda *_args: "looks_real")
        outcome = _run(leads, rerun, batch_size=2, shared=shared)

    assert [lead_ids for _stage, lead_ids in rerun.asked] == [("lead-4", "lead-5")]
    assert rerun.requests == lost       # the same request again, so an answer that was already paid for is found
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


def test_oversized_evidence_is_shortened_around_the_line_and_the_lead_goes_on() -> None:
    small = replace(PROFILE, max_input_tokens=2_000)
    model = _Model(lambda *_args: "does_not_look_real")

    outcome = _run([_lead("lead-0", line=700)], model, sources=_Sources(lines=1_000), profile=small)

    row = outcome.document["leads"][0]
    assert row["state"] == "undecided" and "over the request limit" in row["shortened"]
    assert row["gap"]["code"] == "first_check_undecided:own_code_not_whole"
    source = row["evidence"][1]
    assert source["first_line"] <= 700 <= source["last_line"]
    assert outcome.gaps[-1] == "lead_first_check: 1 of 1 leads were judged on shortened evidence"


def _counting(model: _Model, *, sent: bool = True, dimension: str = "input", least: int = 0):
    """``model`` behind a provider that counts twice as many tokens as the estimate, and at least ``least``."""
    def infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        answer = model(request, timeout_seconds=timeout_seconds)
        tokens, cap = max(least, 2 * lead_triage.estimated_tokens(request)), DENSE.max_input_tokens
        if tokens <= cap:
            return answer
        if sent:
            raise ModelTokenCapExceeded(ModelResult({}, input_tokens=tokens, output_tokens=0), tokens=tokens, cap=cap,
                                        dimension=dimension)
        raise PromptLimitExceeded(tokens=tokens, cap=cap)
    return infer


DENSE = replace(PROFILE, max_input_tokens=10_000)


class _OneLong(_Sources):
    """Only ``long`` has more code than the model takes, though the estimate says that it fits."""

    def first_look(self, lead: Lead) -> Look:
        return _Sources(lines=900 if lead.observation_id == "long" else 3).first_look(lead)


@pytest.mark.parametrize("sent", [True, False])
def test_a_lead_over_the_counted_limit_is_asked_again_with_less_code(tmp_path: Path, sent: bool) -> None:
    leads = [_lead("long", "high", line=450), _lead("short", "low")]
    plain, model = _Model(lambda *_args: "looks_real"), _Model(lambda *_args: "looks_real")
    shared = _shared(tmp_path)

    _run(leads, plain, sources=_OneLong(), profile=DENSE, batch_size=1)
    outcome = _run(leads, _counting(model, sent=sent), sources=_OneLong(), profile=DENSE, batch_size=1, shared=shared)

    assert _states(outcome) == {"long": "looks_real", "short": "looks_real"}
    assert [lead_ids for _stage, lead_ids in model.asked] == [("long",), ("long",), ("short",)]
    assert [model.requests[0], model.requests[2]] == plain.requests
    row = next(row for row in outcome.document["leads"] if row["lead_id"] == "long")
    assert "over the request limit" in row["shortened"]
    source = row["evidence"][1]
    assert source["first_line"] <= 450 <= source["last_line"] and source["last_line"] - source["first_line"] > 200

    again = _Model(lambda *_args: "looks_real")
    assert _states(_run(leads, _counting(again, sent=sent), sources=_OneLong(), profile=DENSE, batch_size=1,
                        shared=shared)) == _states(outcome)
    assert [lead_ids for _stage, lead_ids in again.asked] == [("long",)]


@pytest.mark.parametrize("dimension, asked", [("output", 1), ("input", 4)])
def test_a_lead_that_less_code_does_not_help_ends_without_an_answer(dimension: str, asked: int) -> None:
    model = _Model(lambda *_args: "looks_real")

    outcome = _run([_lead("long", "high", line=450)], _counting(model, dimension=dimension, least=11_000),
                   sources=_OneLong(), profile=DENSE)

    assert _states(outcome) == {"long": "unchecked"} and len(model.asked) == asked
    assert outcome.document["causes"] == {"first_check_failed:model_token_limit": 1}


LONG_LINE = "    int n = first(" + "a + " * 80 + "b); if (n) { copy(to, from, n); }"


def _with_long_line(length: int = 1, **options) -> tuple[Lead, AcceptedLookSources]:
    """A lead on the third line of a function; that line is ``LONG_LINE``, with its text before the end ``length`` times."""
    text = LONG_LINE.replace("a + " * 80, "a + " * 80 * length)
    files = {"src/a.c": ["void take(char *to, char *from) {", "    int other = 0;", text, "}"],
             "src/b.c": ["int main(void) {", *["    step();"] * 60, "    take(0, 0);", "}"]}
    lead = _lead("src/a.c#lead", path="src/a.c", line=3)
    core = _Core(files, [("take", "src/a.c", 1), ("main", "src/b.c", 1)], callers=[("take", "src/b.c", 62)])
    return replace(lead, **options), AcceptedLookSources(core, settings=FirstCheckSettings(True), job_id="test")


def test_a_long_line_is_shown_to_its_end_and_an_answer_about_it_settles_the_lead() -> None:
    lead, sources = _with_long_line()
    model = _Model(lambda *_args: "does_not_look_real")

    outcome = _run([lead], model, sources=sources)

    shown = next(iter(model.requests[0].task_input["sources"].values()))
    assert shown["lines"][2] == f"3| {LONG_LINE}" and "cut_lines" not in shown
    assert _states(outcome) == {lead.observation_id: "does_not_look_real"} and outcome.gaps == ()


@pytest.mark.parametrize("answer", ["does_not_look_real", "true_but_harmless"])
@pytest.mark.parametrize("rating", ["low", "high"])
@pytest.mark.parametrize("admitted", [False, True])
def test_no_answer_and_no_low_rating_sets_a_lead_aside_whose_line_does_not_fit(answer, rating, admitted) -> None:
    lead, sources = _with_long_line(40, reported_severity="high")
    model = _Model(lambda *_args: answer, lambda *_args: rating)

    outcome = _run([lead], model, sources=sources, vetting=VETTED, profile=replace(PROFILE, max_input_tokens=2_000),
                   admitted={lead.observation_id: ["reported_severity"]} if admitted else None, admit_undecided=False)

    shown = next(iter(model.requests[0].task_input["sources"].values()))
    assert shown["cut_lines"] == [3] and shown["lines"][2].endswith("...[line cut]")
    row = outcome.document["leads"][0]
    harmless = answer == "true_but_harmless" and rating == "high"       # its rating takes it on
    assert (row["state"], row["score"]["severity_floor"]) == (
        "admitted_rated" if admitted else answer if harmless else "undecided", rating)
    code = None if rating == "high" and (admitted or harmless) else "first_check_undecided:own_code_not_whole"
    assert (row["gap"] or {}).get("code") == code and "1 lines shown only in part" in row["shortened"]
    assert len(model.asked) == 1            # a second opinion couldn't settle it either
    assert _goes_on(row)


def test_a_low_rating_of_a_lead_that_looks_real_does_not_count_when_its_line_was_cut() -> None:
    lead, sources = _with_long_line(40, reported_severity="medium")

    outcome = _run([lead], _Model(lambda *_args: "looks_real", lambda *_args: "low"), sources=sources, vetting=VETTED,
                   profile=replace(PROFILE, max_input_tokens=2_000))

    row = outcome.document["leads"][0]
    assert (row["state"], row["score"]["severity_floor"]) == ("looks_real", "low") and _goes_on(row)


def _goes_on(row: dict[str, Any]) -> bool:
    return row["state"] not in FIRST_CHECK_RESIDUALS and lead_rating(row).goes_on


def _in_a_long_file(lines: int, *, at: int | None = None, function: bool = True, path: str = "src/a.c", closed: bool = True
                    ) -> tuple[Lead, AcceptedLookSources]:
    """A lead in the middle of a function, or of a file without one, of so many lines."""
    body = [f"    step({number});" for number in range(2, lines)] if function else [f"set {at}" for at in range(2, lines)]
    text = [*(["void take(char *to) {"] if function else ["set 1"]), *body, "}" if function and closed else "set last"]
    lead = replace(_lead(f"{path}#lead", path=path, line=at or lines // 2), reported_severity="medium")
    core = _Core({path: text}, [("take", path, 1)] if function else [])
    return lead, AcceptedLookSources(core, settings=FirstCheckSettings(True), job_id="test")


LOW_ANSWERS = [("does_not_look_real", "low", "does_not_look_real"), ("does_not_look_real", "high", "does_not_look_real"),
               ("true_but_harmless", "low", "true_but_harmless_not_admitted"), ("looks_real", "low", "rated_below_vetting")]


@pytest.mark.parametrize("answer, rating, state", LOW_ANSWERS)
@pytest.mark.parametrize("lines, function, path", [
    (161, True, "src/a.c"), (401, True, "src/a.c"), (900, True, "src/a.c"), (81, False, "src/a.txt"),
    (900, False, "src/a.txt"), (900, False, "src/a.yaml")])
def test_only_a_look_at_all_of_its_code_sets_a_lead_aside(lines, function, path, answer, rating, state) -> None:
    lead, sources = _in_a_long_file(lines, function=function, path=path)
    model = _Model(lambda *_args: answer, lambda *_args: {"severity": rating, "lines": [f"S1:{lines // 2}"]})

    outcome = _run([lead], model, sources=sources, vetting=VETTED)

    assert [stage for stage, _ids in model.asked] == [
        "first_look", "second_look", *(["second_look"] if answer == "does_not_look_real" else [])]
    first, second = (request.task_input["sources"]["S1"]["lines"] for request in model.requests[:2])
    assert len(first) < lines == len(second)
    row = outcome.document["leads"][0]
    assert (row["state"], row["looks"], row["gap"]) == (state, 2, None) and not _goes_on(row)


@pytest.mark.parametrize("answer, rating, _state", LOW_ANSWERS)
@pytest.mark.parametrize("function", [True, False])
def test_a_lead_goes_on_when_all_of_its_code_does_not_fit_into_a_request(function, answer, rating, _state) -> None:
    lead, sources = _in_a_long_file(2_000, function=function)
    model = _Model(lambda *_args: answer, lambda *_args: {"severity": rating, "lines": ["S1:1000"]})

    outcome = _run([lead], model, sources=sources, vetting=VETTED, profile=replace(PROFILE, max_input_tokens=6_000),
                   admit_undecided=False)

    row = outcome.document["leads"][0]
    assert [stage for stage, _ids in model.asked] == ["first_look"]        # another look would change nothing
    assert row["state"] == ("looks_real" if answer == "looks_real" else "undecided") and _goes_on(row)


def test_a_function_without_an_end_is_never_shown_whole() -> None:
    lead, sources = _in_a_long_file(900, at=100, closed=False)
    model = _Model(lambda *_args: "does_not_look_real", lambda *_args: {"severity": "low", "lines": ["S1:100"]})

    row = _run([lead], model, sources=sources, vetting=VETTED).document["leads"][0]

    assert not sources.second_look(lead).whole and row["state"] == "undecided" and _goes_on(row)


@pytest.mark.parametrize("path, text, whole", [
    ("src/a.c", "void take(char *to)\n{\n#if A\n    if (a) {\n        one(to); }\n    }\n#else\n    }\n#endif\n    more(to);\n}\n", False),
    ("src/a.c", "void take(char *to)\n{\n    if (a) {\n#if A\n    one(to); }\n#else\n    two(to); }\n#endif\n    more(to);\n}\n", False),
    ("src/a.c", "void take(char *to)\n{\n    {\n#ifdef A\n    one(to); }\n#endif\n}\n    more(to);\n}\n", False),
    ("src/a.c", "void take(char *to)\n{\n#if A\n    if (a) {\n#else\n    if (b) {\n#endif\n    one(to);\n#if A\n    }\n#else\n    }\n#endif\n}\n}\n", True),
    ("src/a.c", "void take(char *to)\n{\n#ifdef A\n    if (a) {\n#endif\n    one(to);\n#ifdef A\n    }\n#endif\n}\n", True),
    ("src/a.c", "void take(char *to)\n{\n#if A\n    one(to);\n#else\n    two(to);\n#endif\n}\n", True),
    ("src/a.c", "void take(char *to)\n{\n    one(to);\n#endif\n}\n", False),
    ("src/a.c", "void take(char *to)\n{\n#define END }\n    one(to);\n}\n", True)])
def test_a_function_whose_end_depends_on_the_preprocessor_is_not_shown_whole(path, text, whole) -> None:
    lead = replace(_lead(f"{path}#lead", path=path, line=3), reported_severity="medium")
    sources = AcceptedLookSources(_Core({path: text.splitlines()}, [("take", path, 1)]), settings=FirstCheckSettings(True), job_id="test")
    model = _Model(lambda *_args: "does_not_look_real", lambda *_args: {"severity": "low", "lines": ["S1:3"]})

    row = _run([lead], model, sources=sources, vetting=VETTED).document["leads"][0]

    assert sources.second_look(lead).whole == whole and _goes_on(row) != whole
    assert row["state"] == ("does_not_look_real" if whole else "undecided")


@pytest.mark.parametrize("answer, admitted, rating", [
    ("looks_real", False, "high"), ("true_but_harmless", False, "high"), ("does_not_look_real", True, "high")])
def test_an_answer_that_leaves_no_lead_out_needs_no_second_look(answer, admitted, rating) -> None:
    lead, sources = _in_a_long_file(900)
    model = _Model(lambda *_args: answer, lambda *_args: {"severity": rating, "lines": ["S1:450"]})

    outcome = _run([lead], model, sources=sources, vetting=VETTED,
                   admitted={lead.observation_id: ["reported_severity"]} if admitted else None)

    row = outcome.document["leads"][0]
    assert len(model.asked) == 1 and row["gap"] is None and _goes_on(row)


def test_a_second_look_that_finds_the_lead_real_takes_it_on() -> None:
    lead, sources = _in_a_long_file(900)
    model = _Model(lambda _lead_id, stage: "does_not_look_real" if stage == "first_look" else "looks_real",
                   lambda *_args: {"severity": "high", "lines": ["S1:450"]})

    row = _run([lead], model, sources=sources, vetting=VETTED).document["leads"][0]

    assert (row["state"], row["first_look"]["answer"]) == ("looks_real", "does_not_look_real")


@pytest.mark.parametrize("answer, rating, _state", LOW_ANSWERS)
def test_a_lead_goes_on_when_the_look_at_all_of_its_code_has_no_answer(answer, rating, _state) -> None:
    lead, sources = _in_a_long_file(900)
    model = _Model(lambda _lead_id, stage: answer if stage == "first_look" else None,
                   lambda *_args: {"severity": rating, "lines": ["S1:450"]})

    row = _run([lead], model, sources=sources, vetting=VETTED, admit_undecided=False).document["leads"][0]

    assert {stage for stage, _ids in model.asked} == {"first_look", "second_look"} and _goes_on(row)
    assert row["state"] == ("looks_real" if answer == "looks_real" else "undecided")
    assert row["score"]["severity_floor"] == rating


def test_a_lead_goes_on_when_one_of_its_entries_was_left_out_for_the_limit() -> None:
    class Sources(_Sources):
        def first_look(self, lead: Lead) -> Look:
            return Look(tuple(SourceBlock("manifest_entry", str(lead.path), first, tuple(
                f"{number}| name = {number}" for number in range(first, first + count)), whole=True) for first, count in ((1, 3), (10, 1_000))))

    model = _Model(lambda *_args: "does_not_look_real", lambda *_args: "low")
    row = _run([_lead("lead-0")], model, sources=Sources(no_more=("lead-0",)), profile=replace(PROFILE, max_input_tokens=2_500),
               vetting=VETTED, admit_undecided=False).document["leads"][0]

    assert all(len(finding["sources"]) == 1 for request in model.requests for finding in request.task_input["findings"]) and _goes_on(row)


def test_the_second_look_is_asked_when_only_it_is_known_to_show_everything() -> None:
    class Sources(_Sources):
        def first_look(self, lead: Lead) -> Look:
            block, = super().first_look(lead).blocks
            return Look((replace(block, whole=False),))

        def second_look(self, lead: Lead) -> Look:
            return super().first_look(lead)

    model = _Model(lambda *_args: "does_not_look_real", lambda *_args: "low")
    row = _run([_lead("lead-0")], model, sources=Sources(), vetting=VETTED, admit_undecided=False).document["leads"][0]

    assert [stage for stage, _ids in model.asked] == ["first_look", "second_look", "second_look"] and not _goes_on(row)


def test_looks_at_all_of_the_code_that_a_lost_model_leaves_open_stop_the_check() -> None:
    files, symbols = {}, []
    for number in range(60):
        files[f"src/{number}.c"] = ["void take(char *to) {", *(f"    step({number}, {line});" for line in range(2, 200)), "}"]
        symbols.append(("take", f"src/{number}.c", 1))
    leads = [replace(_lead(f"{path}#lead", path=path, line=100), reported_severity="medium") for path in files]
    good = _Model(lambda *_args: "does_not_look_real", lambda *_args: "low")

    def infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        if request.task_input["stage"] == "second_look":
            raise ModelTimeout("no reply")
        return good(request, timeout_seconds=timeout_seconds)

    with pytest.raises(LeadCheckOutageError):
        _run(leads, infer, vetting=VETTED,
             sources=AcceptedLookSources(_Core(files, symbols), settings=FirstCheckSettings(True), job_id="test"))


def test_related_code_is_left_out_before_any_of_the_leads_own_code_the_largest_block_first() -> None:
    class Sources(_Sources):
        def first_look(self, lead: Lead) -> Look:
            block = lambda kind, name, line, count: SourceBlock(  # noqa: E731
                kind, name, 1, tuple(f"{number}| {line}" for number in range(1, count + 1)),
                whole=kind == "enclosing_function")
            return Look((block("enclosing_function", "src/a.c", LONG_LINE, 3), block("callee", "src/small.c", "use(1);", 5),
                         block("caller", "src/large.c", "use(buffer);", 1_000), block("type", "src/last.h", "int n;", 5)))

    model = _Model(lambda *_args: "does_not_look_real")
    outcome = _run([_lead("lead-0")], model, sources=Sources(), profile=replace(PROFILE, max_input_tokens=2_500))

    shown = [source["path"] for source in model.requests[0].task_input["sources"].values()]
    assert sorted(shown) == ["src/a.c", "src/last.h", "src/small.c"]
    assert _states(outcome) == {"lead-0": "does_not_look_real"}


def test_the_flagged_line_is_the_last_one_to_be_cut() -> None:
    long = "x" * 3_000

    class Sources(_Sources):
        def first_look(self, lead: Lead) -> Look:
            text = tuple(f"{number}| {long}" for number in range(1, 6))
            return Look((SourceBlock("enclosing_function", "src/a.c", 1, text, whole=True),))

    model = _Model(lambda *_args: "looks_real")
    outcome = _run([_lead("lead-0", line=2)], model, sources=Sources(), profile=replace(PROFILE, max_input_tokens=3_300))

    shown, = model.requests[0].task_input["sources"].values()
    assert shown["lines"][1] == f"2| {long}" and shown["cut_lines"] and 2 not in shown["cut_lines"]
    assert _states(outcome) == {"lead-0": "looks_real"}


def test_a_secret_far_out_on_a_long_line_is_redacted() -> None:
    line = "x = 1; " * 400 + "password = 'correct-horse-battery-staple-99'"
    core = _Core({"src/a.c": [line]}, [])
    lead = replace(_lead("src/a.c#lead", path="src/a.c", line=1), family="secret", rule_cwe=("CWE-798",))

    look = AcceptedLookSources(core, settings=FirstCheckSettings(True), job_id="test").first_look(lead)

    assert "battery-staple" not in look.blocks[0].lines[0] and len(look.blocks[0].lines[0]) > 2_000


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
        ("gemini-4-hydrogen", "claude-haiku-5.5", "true_but_harmless_not_admitted")}
    assert {stage for stage, _lead_ids in haiku.asked} == {"second_look"}


def test_the_job_ends_when_the_second_model_is_gone_too(monkeypatch) -> None:
    monkeypatch.setattr(lead_first_check._Check, "_wait", lambda *_args: None)

    with pytest.raises(LeadCheckOutageError, match="copilot-sdk/gemini-4-hydrogen and then copilot-sdk/claude-haiku-5.5 "
                                                   "could not be reached for 160 of 260 leads"):
        _run([_lead(f"lead-{number:03d}") for number in range(260)],
             _two_models(_failing(_unreachable, after=60), _failing(_unreachable, after=40)),
             profile=HYDROGEN, outage_fallback_model=PROFILE.model)


@pytest.mark.parametrize("answered", [0, 8, 200])
def test_after_a_rate_limit_without_end_the_second_model_answers_the_open_leads(answered, monkeypatch) -> None:
    monkeypatch.setattr(lead_triage, "_pause", lambda _execution, _seconds: None)
    haiku = _Model(lambda *_args: "looks_real")

    outcome = _run([_lead(f"lead-{number:03d}") for number in range(260)],
                   _two_models(_failing(_limited, after=answered), haiku), profile=HYDROGEN, outage_fallback_model=PROFILE.model)

    assert Counter((row["answered_by"], row["state"]) for row in outcome.document["leads"]) == Counter({
        ("gemini-4-hydrogen", "does_not_look_real"): answered, ("claude-haiku-5.5", "looks_real"): 260 - answered})
    assert outcome.document["model_switch"] == {
        "from": "gemini-4-hydrogen", "to": "claude-haiku-5.5", "stage": "first_look", "leads": 260 - answered,
        "cause": "rate_limit"}
    assert outcome.gaps == ()


def test_refusals_never_change_the_model(monkeypatch) -> None:
    monkeypatch.setattr(lead_triage, "_pause", lambda _execution, _seconds: None)
    refused = _failing(lambda: ProviderError("no", retryable=True, code="content_filter"), after=8)
    models = set()

    def infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        models.add(request.model)           # a refused request goes to the models that follow a refusal, not to Haiku
        return refused(request, timeout_seconds=timeout_seconds)

    outcome = _run([_lead(f"lead-{number:03d}") for number in range(260)], infer,
                   profile=HYDROGEN, outage_fallback_model=PROFILE.model)

    assert PROFILE.model not in models and outcome.document["model_switch"] is None
    assert Counter(row["answered_by"] for row in outcome.document["leads"]) == {"gemini-4-hydrogen": 8, None: 252}
    assert outcome.document["causes"] == {"first_check_failed:refused": 252}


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


def test_a_rate_limit_without_end_ends_the_job_and_a_restart_asks_only_the_open_leads(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(lead_triage, "_pause", lambda _execution, _seconds: None)
    leads, shared = [_lead(f"lead-{number:03d}") for number in range(240)], _shared(tmp_path)
    settings = {"shared": shared, "profile": HYDROGEN, "outage_fallback_model": PROFILE.model}
    hydrogen, haiku = (_Model(lambda *_args: "does_not_look_real") for _ in range(2))

    with publication_scope_for_owner(shared):
        with pytest.raises(LeadCheckOutageError, match=r"gemini-4-hydrogen and then copilot-sdk/claude-haiku-5\.5 could not "
                                                       r"be reached for 60 of 240 leads \(rate_limit: 60\)") as stopped:
            _run(leads, _two_models(_failing(_limited, after=100), _failing(_limited, after=80)), **settings)
        outcome = _run(leads, _two_models(hydrogen, haiku), **settings)

    assert is_fail_closed_exception(stopped.value)
    assert sum(len(lead_ids) for _stage, lead_ids in hydrogen.asked) == 60 and haiku.asked == []
    assert outcome.document["counts"]["reused_from_cache"] == 180 and outcome.gaps == ()


@pytest.mark.parametrize("open_leads, stops", [(48, False), (52, True)])
def test_a_rate_limit_without_end_goes_on_only_with_a_few_open_leads(open_leads: int, stops: bool, monkeypatch) -> None:
    monkeypatch.setattr(lead_triage, "_pause", lambda _execution, _seconds: None)
    leads = [_lead(f"lead-{number:03d}") for number in range(200)]
    infer = _failing(_limited, after=200 - open_leads)
    if stops:
        with pytest.raises(LeadCheckOutageError, match=f"for {open_leads} of 200 leads"):
            _run(leads, infer)
    else:
        assert _run(leads, infer).document["causes"] == {"first_check_failed:rate_limit": open_leads}


def _refusing(model: _Model, *refused: int) -> Callable[..., ModelResult]:
    """``model``, but every request that has one of these leads in it is refused."""
    def infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        if any(int(finding["lead_id"][-3:]) in refused for finding in request.task_input["findings"]):
            raise ProviderError("no", code="content_filter")
        return model(request, timeout_seconds=timeout_seconds)
    return infer


SEVERE = VettingSettings(("critical", "high"))


def test_too_many_refused_answers_end_the_job_and_a_restart_asks_only_the_open_leads(tmp_path) -> None:
    leads, shared = [_lead(f"lead-{number:03d}") for number in range(100)], _shared(tmp_path)
    settings = {"shared": shared, "vetting": SEVERE, "max_unusable_share": 0.1}
    model, again = (_Model(lambda _lead_id, stage: "needs_more_context" if stage == "first_look" else "looks_real")
                    for _ in range(2))

    with publication_scope_for_owner(shared):
        with pytest.raises(UnusableAnswersError, match=r"11 of 100 leads have no usable answer .*\(refused: 11\), more "
                                                       r"than the share of 0\.1 that first_check\.max_unusable_share") as stopped:
            _run(leads, _refusing(model, *range(89, 100)), **settings)
        outcome = _run(leads, again, **settings)

    assert is_fail_closed_exception(stopped.value)
    assert {stage for stage, _leads in model.asked} == {"first_look"}       # it stops before it pays for more
    assert {lead_id for stage, leads in again.asked if stage == "first_look" for lead_id in leads} == {
        f"lead-{number:03d}" for number in range(89, 100)}
    assert outcome.document["counts"]["score_unscored"] == 0


@pytest.mark.parametrize("at_once", [1, 4])
def test_a_model_that_breaks_late_ends_the_job_and_a_restart_comes_to_the_same_verdict(at_once, tmp_path) -> None:
    """12 of 120 leads are the share and not more, but it is less than 11 of the last 100."""
    leads, shared = [_lead(f"lead-{number:03d}") for number in range(120)], _shared(tmp_path)
    settings = {"shared": shared, "vetting": SEVERE, "max_unusable_share": 0.1, "at_once": at_once, "batch_size": 10}
    models = [_Model(lambda *_args: "looks_real") for _ in range(3)]
    late, message = range(108, 120), r"11 of 100 leads in a row have no usable answer .*\(refused: 11\)"

    with publication_scope_for_owner(shared):
        with pytest.raises(UnusableAnswersError, match=message):
            _run(leads, _refusing(models[0], *late), **settings)
        with pytest.raises(UnusableAnswersError, match=message):
            _run(leads, _refusing(models[1], *late), **settings)
        outcome = _run(leads, models[2], **settings)

    assert models[1].asked == []                    # all it could answer was stored
    assert {lead_id for _stage, leads in models[2].asked for lead_id in leads} == {f"lead-{number}" for number in late}
    assert outcome.document["counts"]["score_unscored"] == 0


def test_a_broken_model_is_not_asked_about_all_other_leads_first() -> None:
    refused: list[Any] = []

    def refusing(request: Any, *, timeout_seconds: int) -> ModelResult:
        refused.append(request)
        raise ProviderError("no", code="content_filter")

    with pytest.raises(UnusableAnswersError, match="11 of 100 leads in a row"):
        _run([_lead(f"lead-{number:03d}") for number in range(300)], refusing, vetting=SEVERE, max_unusable_share=0.1)

    assert len({finding["lead_id"] for request in refused for finding in request.task_input["findings"]}) < 20


@pytest.mark.parametrize("count, refused, code", [
    pytest.param(300, range(0, 300, 10), "content_filter", id="spread evenly"),
    pytest.param(2000, range(1000, 1020), "content_filter", id="one folder of a large run"),
    pytest.param(300, range(280, 300), "network", id="no answer at all is the outage rule's"),
])
def test_unusable_answers_in_a_row_end_the_job_only_above_the_share_of_a_long_row(count, refused, code) -> None:
    model, lost = _Model(lambda *_args: "looks_real"), {f"lead-{number:04d}" for number in refused}

    def infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        if any(finding["lead_id"] in lost for finding in request.task_input["findings"]):
            raise ProviderError("no", code=code)
        return model(request, timeout_seconds=timeout_seconds)

    outcome = _run([_lead(f"lead-{number:04d}") for number in range(count)], infer, batch_size=20, vetting=SEVERE,
                   max_unusable_share=0.1)

    assert {row["lead_id"] for row in outcome.document["leads"] if row["state"] == "unchecked"} == lost


def test_the_order_of_the_answers_does_not_decide_whether_there_are_too_many_in_a_row() -> None:
    def ends(turns: list[int]) -> bool:
        last = lead_first_check._LastAnswers(0.1, 100)
        return any([last.given_up([SimpleNamespace(cause="refused", turn=turn)]) for turn in turns])

    close, apart = [*range(5), *range(94, 100)], [*range(5), *range(95, 101)]
    for seed in range(20):
        order = random.Random(seed)
        assert ends(order.sample(close, 11)) and not ends(order.sample(apart, 11))


@pytest.mark.parametrize("leads, refused, options", [
    pytest.param(100, 10, {"max_unusable_share": 0.1}, id="at the limit"),
    pytest.param(20, 9, {"max_unusable_share": 0.1}, id="only a few leads"),
    pytest.param(100, 60, {}, id="a run frozen before the setting"),
    pytest.param(100, 60, {"max_unusable_share": 0.1, "vetting": None}, id="every severity is vetted"),
])
def test_fewer_unusable_answers_never_end_the_job(leads, refused, options) -> None:
    outcome = _run([_lead(f"lead-{number:03d}") for number in range(leads)],
                   _refusing(_Model(lambda *_args: "looks_real"), *range(refused)), **{"vetting": SEVERE, **options})

    assert outcome.document["causes"] == {"first_check_failed:refused": refused}


def test_answers_without_a_usable_rating_count_as_unusable_too() -> None:
    """All second opinions are missing, or some of them and some first looks: together too many, but not in a row."""
    def run(count: int, share: float, refused: int, without: int) -> None:
        model = _Model(lambda *_args: "looks_real", lambda *_args: "low",
                       again=lambda lead_id, _stage: None if int(lead_id[-3:]) >= without else "looks_real")
        _run([_lead(f"lead-{number:03d}", "high") for number in range(count)], _refusing(model, *range(refused)),
             vetting=SEVERE, max_unusable_share=share)

    with pytest.raises(UnusableAnswersError, match=r"11 of 20 leads in a row .*\(missing_item: 11\)"):
        run(20, 0.5, refused=0, without=0)
    with pytest.raises(UnusableAnswersError, match=r"12 of 100 leads have .*\(refused: 6, second_opinion_missing: 6\)"):
        run(100, 0.1, refused=6, without=94)


def test_undecided_leads_are_answered_ones() -> None:
    model = _Model(lambda *_args: "needs_more_context")

    outcome = _run([_lead(f"lead-{number:03d}") for number in range(20)], model, vetting=SEVERE, max_unusable_share=0)

    assert outcome.document["counts"]["score_unscored_undecided"] == 20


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

    def query_code_graph(self, *, mode: str, subject: str, limit: int, cursor: str | None, _cell_rows: int):
        assert _cell_rows == limit
        rows = [{"identity": f"{path}#{line}-{callee}", "location": {"path": path, "start_line": line},
                 "payload": {"result": {"callee": {"display": callee}, "caller": {"display": "caller"}}}}
                if not callee.startswith("Class::") else
                {"identity": f"{path}#{line}-{callee}", "location": {"path": path, "start_line": line},
                 "payload": {"result": {"callee": {"display": callee, "dispatch": "secondary_only"},
                                        "caller": {"display": "Class"}, "secondary": {"producer": "clangd"}}}}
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


def test_second_look_does_not_show_a_declaration_as_a_caller() -> None:
    files = {"src/a.c": ["void Class::copy(int n) {", "    int m = n;", "    use(m);", "}"],
             "src/a.h": ["class Class {", "    void copy(int n);", "};"]}
    look = _second_look(_Core(files, [("copy", "src/a.c", 1)],
                              callers=[("Class::copy", "src/a.c", 1), ("Class::copy", "src/a.h", 2)]))
    assert not [block for block in look.blocks if block.kind == "caller"]
    assert f"call sites of the enclosing function: none in the accepted code graph; {GRAPH_MISSES}" in look.not_shown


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


def test_second_look_counts_the_calls_with_an_unknown_target_without_reading_them(graph_run, monkeypatch) -> None:
    runs, ids = graph_run
    monkeypatch.setattr(lead_first_check_sources, "PAGE", 1)            # one tied call fills all that is read
    monkeypatch.setattr(lead_first_check_sources, "CALLER_PAGES", 1)
    unknown = "1 indirect calls with an unknown target may reach it too"
    with RetrievalCore(runs, graph_fixture.RUN_ID) as core:
        sources = AcceptedLookSources(core, settings=FirstCheckSettings(True), job_id="test")
        main, handle = (sources.second_look(_lead(ids["obs_bridged"], path="src/net.c", line=line)) for line in (1, 2))

    note = f"call sites of the enclosing function: none in the accepted code graph; {GRAPH_MISSES}; {unknown}"
    assert note in main.not_shown and len(note) < 300
    assert f"call sites of the enclosing function: {unknown}" in handle.not_shown


def test_a_caller_lookup_out_of_time_is_not_reported_as_no_callers() -> None:
    files = {"src/a.c": ["void copy(char *to) {", "    to[0] = 1;", "    to[9] = 1;", "}"]}
    core = _Core(files, [("copy", "src/a.c", 1)], timeout="callers")

    assert _second_look(core).not_shown == (
        "call sites of the enclosing function: the list is incomplete, the lookup ran out of time",)
    assert core.asked["callers"] == 2
    assert _second_look(_Core(files, [("copy", "src/a.c", 1)])).not_shown == (
        f"call sites of the enclosing function: none in the accepted code graph; {GRAPH_MISSES}",)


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
        f"call sites of the enclosing function: none in the accepted code graph; {GRAPH_MISSES}",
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


def test_source_that_cannot_be_read_does_not_count_against_the_model() -> None:
    core = _Core({"src/a.c": ["void copy(char *to) {", "    to[9] = 1;", "}"]}, [], unreadable="indexed source is unavailable")
    leads = [_lead(f"src/a.c#lead-{number}", path="src/a.c") for number in range(10)]
    model = _Model(lambda *_args: "looks_real")

    outcome = _run(leads, model, sources=AcceptedLookSources(core, settings=FirstCheckSettings(True), job_id="test"),
                   vetting=SEVERE, max_unusable_share=0)

    assert model.asked == [] and outcome.document["causes"] == {"first_check_failed:source_unreadable": 10}


class _Unlocated(_Core):
    """A core whose records of the ``control`` leads hold no location, as those of a failed control do."""

    def __init__(self, files: dict[str, list[str]], **options: Any) -> None:
        records = [{"identity": f"{path}#file", "kind": "source_file", "location": {"path": path}} for path in files]
        records.append({"identity": "control", "kind": "control_evidence", "payload": {"finding": "No bound is checked."}})
        super().__init__(files, [], records=records, **options)

    def search(self, *, limit: int, cursor: str | None, **_query: Any) -> dict[str, Any]:
        return self._answer("search", [], limit, cursor)

    def read_source_lines(self, *, identity: str):
        return (None, "entity has no resolving source location") if identity.startswith("control") else (
            super().read_source_lines(identity=identity))


def _control(identifier: str = "control", *, path: str = "src/a.c", line: int = 3, against=(), evidence=()) -> Lead:
    def cite(places):
        return [{"resolved": True, "locator": {"kind": "source", "path": at, "lines": [first, last]}}
                for at, first, last in places]

    return replace(_lead(identifier, "medium", path=path, line=line), family="owasp_control", scanner="owasp-workbench",
                   control_assessment={"obligations": [{"contradictory": cite(against)}], "evidence": cite(evidence)})


COPY = ["void copy(char *to) {", "    to[0] = 1;", "    to[9] = 1;", "}"]


def _looks(core: _Core, **bounds: int) -> AcceptedLookSources:
    return AcceptedLookSources(core, settings=FirstCheckSettings(True, **bounds), job_id="test")


@pytest.mark.parametrize("path", ["src/a.c", ".\\SRC\\A.c"])
def test_a_lead_whose_record_has_no_location_is_read_at_its_recorded_path(path: str) -> None:
    sources = _looks(_Unlocated({"src/a.c": COPY, "lib/src/a.c": ["int other;"]}))

    for look in (sources.first_look(_control(path=path)), sources.second_look(_control(path=path))):
        assert [(block.path, block.first_line, block.last_line) for block in look.blocks] == [("src/a.c", 1, 4)]
        assert look.unavailable is None and look.unread is None and look.whole
        assert look.record["scanner_record"] == {"finding": "No bound is checked."}
    excerpts = lead_first_check_sources.LeadExcerpts(sources.core, job_id="test")
    assert excerpts(_control(path=path)) == (tuple(COPY), None) and excerpts.gaps("lead_triage") == []


def test_a_failed_control_shows_the_places_it_cites_and_those_against_it_first() -> None:
    long = ["void fill(void) {", *(f"    step({number});" for number in range(60)), "}"]
    sources = _looks(_Unlocated({"src/a.c": COPY, "src/b.c": COPY, "src/c.c": long}), max_function_lines=20)
    look = sources.first_look(_control(against=[("src/b.c", 2, 2), ("src/a.c", 3, 3)],
                                       evidence=[("src/c.c", 30, 31), ("src/b.c", 2, 2), ("src/c.c", 1, 50)]))

    assert [(block.path, block.first_line) for block in look.blocks[:2]] == [("src/a.c", 1), ("src/b.c", 1)]
    window = look.blocks[2]
    assert window.path == "src/c.c" and window.first_line <= 30 and window.last_line >= 31 and len(window.lines) <= 16
    assert look.not_shown == ("places the failed control cites: 1 over the line limit",) and look.whole

    missing = sources.first_look(_control(against=[("src/gone.c", 2, 2)]))
    assert not missing.whole and missing.not_shown == (
        "places the failed control cites: 1 whose source could not be read",)


def test_a_known_line_without_source_is_a_named_gap_and_a_lead_without_a_line_is_not() -> None:
    core = _Unlocated({"lib/src/a.c": COPY, "src/late.c": COPY, "src/b.c": COPY}, unreadable_path="src/late.c")
    leads = [_control("control-1"), _control("control-2", path="src/late.c"), _control("control-3", path="src/b.c", line=9),
             replace(_control("control-4"), path=None, start_line=None), _lead("src/b.c#located", path="src/b.c")]
    model = _Model(lambda *_args: "looks_real")

    outcome = _run(leads, model, sources=_looks(core))

    assert outcome.document["source_not_read"] == [
        {"family": "owasp_control", "reason": reason, "leads": 1} for reason in (
            "its file has no such line", "its file is not in the source snapshot", "looking up its file ran out of time")]
    named = [gap for gap in outcome.gaps if "came without source" in gap]
    assert len(named) == 3 and named[0] == ("lead_first_check: 1 owasp_control leads have a path and a line, but came "
                                            "without source: its file has no such line")
    assert {lead for _stage, ids in model.asked for lead in ids} == {
        "control-1", "control-3", "control-4", "src/b.c#located"}       # the unreadable one is not judged without it
    excerpts = lead_first_check_sources.LeadExcerpts(core, job_id="test")
    assert all(excerpts(lead)[0] is None for lead in leads[:4]) and len(excerpts.gaps("lead_triage")) == 3


def test_damaged_source_at_a_recorded_path_stops_the_run() -> None:
    class Damaged(_Unlocated):
        def read_source_lines(self, *, identity: str):
            if identity == "src/a.c#file":
                raise ArtifactIntegrityError("indexed source changed")
            return super().read_source_lines(identity=identity)

    with pytest.raises(ArtifactIntegrityError):
        _looks(Damaged({"src/a.c": COPY})).first_look(_control())


def test_only_the_request_of_a_lead_without_location_changes() -> None:
    """Paid answers are reused for identical requests, so a lead that had its source keeps its request to the byte."""
    class Before(_Unlocated):
        search = None       # without it nothing is looked up by path, as before

    files = {"src/a.c": COPY, "src/b.c": COPY}
    leads = [_control(), _lead("src/a.c#lead", path="src/a.c", line=3), _lead("src/b.c#lead", path="src/b.c", line=3),
             _lead("src/b.c#none", path="src/b.c", line=0)]

    def asked(core: _Core) -> dict[str, Any]:
        model = _Model(lambda *_args: "looks_real")
        _run(leads, model, sources=_looks(core, max_setup_bytes=0), batch_size=1)
        return {request.task_input["findings"][0]["lead_id"]: request for request in model.requests}

    before, after = asked(Before(files)), asked(_Unlocated(files))
    assert before.keys() == after.keys() == {lead.observation_id for lead in leads}
    assert {lead for lead in before if before[lead] != after[lead]} == {"control"}


def _advisory(identifier: str, *, path: str | None = None, line: int | None = None) -> Lead:
    return replace(_lead(identifier, "medium"), family="dependency_advisory", scanner="native-advisory-lookup",
                   rule_id="CVE-2099-0001", rule_cwe=(), path=path, start_line=line,
                   advisory={"advisories": [{"advisory_id": "CVE-2099-0001", "package": "parcelkit"}],
                             "summary": {"cve_ids": ["CVE-2099-0001"], "kev_listed": False, "epss_percentile": None,
                                         "max_cvss": 7.5}})


RECORDS = (
    {"identity": "adv", "payload": {
        "package_name": "parcelkit", "package_version": "2.1.3", "raw_sha256": "c" * 64, "provenance": {"tool": "x"},
        "severity_hint": "high", "cvss_score": 7.5,
        "rule": {"properties": {"tags": ["correctness", "external/cert/severity/high"]}},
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
        "package_name": "parcelkit", "package_version": "2.1.3", "matched_row": {"versionEndExcluding": "2.4.0"},
        "rule": {"properties": {"tags": ["correctness"]}}}

    seen = []

    def infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        seen.append(request.task_input)
        return ModelResult({"schema": RESULT_SCHEMA, "items": [
            {"lead_id": "adv", "answer": "needs_more_context", "evidence": ["R1"], "lines": [],
             "reason": "Usage is not clear.", "severity": None, "ceiling": None}]},
            input_tokens=100, output_tokens=10)

    for admit_undecided in (True, False):       # the setting concerns only leads whose code was shown whole
        outcome = _run([_advisory("adv")], infer, sources=sources, admit_undecided=admit_undecided)
        row = outcome.document["leads"][0]
        assert (row["state"], row["looks"], row["evidence"]) == ("no_source", 1, [{"kind": "evidence_record"}])
    assert len(seen) == 2 and seen[0]["findings"][0]["evidence_record"]["id"] == "R1"


def test_an_advisory_in_a_lock_file_shows_the_entry_of_its_package(monkeypatch) -> None:
    lock = ["# generated", "", "[[package]]", 'name = "first"', 'version = "1.0.0"', 'dependencies = [', ' "parcelkit",',
            "]", "", "[[package]]", 'name = "parcelkit"', 'version = "2.1.3"', "", "[[package]]", 'name = "parcelkit-sys"',
            'version = "9.0.0"', ""]
    core = _Core({"src/a.lock": lock}, [], records=[
        {"identity": "src/a.lock#lead", "payload": {"package_name": "parcelkit"}}])
    sources = AcceptedLookSources(core, settings=FirstCheckSettings(True), job_id="test")

    lead = _advisory("src/a.lock#lead", path="src/a.lock", line=1)
    look = sources.first_look(lead)

    assert [(block.kind, block.first_line, len(block.lines)) for block in look.blocks] == [
        ("manifest_entry", 10, 3), ("manifest_entry", 4, 5)]
    assert look.source == "partial" and look.record["package"] == "parcelkit" and look.whole
    monkeypatch.setattr(lead_first_check_sources, "FIRST_ENTRIES", 1)
    assert not sources.first_look(lead).whole and sources.second_look(lead).whole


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
    ({"admit_true_but_harmless": True}, "true_but_harmless", "first_check_true_but_harmless"),
    ({}, "true_but_harmless_not_admitted", None)])
def test_a_harmless_lead_stays_out_unless_the_setting_admits_it(switches, state, reason) -> None:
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

    assert _states(outcome) == {"lead-0": state, "lead-1": "true_but_harmless_not_admitted"}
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
        "lead-a": ("true_but_harmless_not_admitted", "lead-b"), "lead-b": ("true_but_harmless_not_admitted", None),
        "lead-c": ("true_but_harmless_not_admitted", "lead-b"), "lead-other-line": ("looks_real", None),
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


# ---------------------------------------------------------------------------------- the rating and what it decides

VETTED = VettingSettings()                  # critical and high
CWE_787 = CweReference("mitre_catalog", {"CWE-787": CweEntry("CWE-787", "Out-of-bounds Write", "Base", (
    CweConsequence(1, ("Integrity",), ("Execute Unauthorized Code or Commands",)),))},
    snapshot_id="cwe", consequences_indexed=True)
YES = lambda _lead_id, _stage: "looks_real"  # noqa: E731


def _rows(outcome) -> dict[str, dict[str, Any]]:
    return {row["lead_id"]: row for row in outcome.document["leads"]}


def test_every_lead_is_rated_and_one_that_severity_admitted_is_set_aside_when_it_is_rated_lower() -> None:
    admitted = {"by-label": ["reported_severity"], "serious": ["assessed_severity"],
                "kev": ["reported_severity", "kev_listed"], "sample": ["exploration_reserve"]}
    leads = [*(_lead(lead_id, "medium", line=number) for number, lead_id in enumerate(admitted, 1)),
             _lead("left-out", line=3, path="src/z.c")]
    model = _Model(YES, lambda lead_id, _request: "critical" if lead_id == "serious" else "low")

    outcome = _run(leads, model, admitted=admitted, vetting=VETTED)

    rows = _rows(outcome)
    assert {lead_id: row["state"] for lead_id, row in rows.items()} == {
        "by-label": "rated_below_vetting", "serious": "admitted_rated", "kev": "admitted_rated",
        "sample": "admitted_rated", "left-out": "rated_below_vetting"}
    row = rows["by-label"]
    assert (row["path"], row["line"], row["answer"], row["reasons"], row["reason"]) == (
        "src/a.c", 1, "looks_real", ["reported_severity"], "The size is not checked before the copy.")
    assert row["score"] == {
        "status": "scored", "severity_floor": "low", "severity_ceiling": "low", "model": PROFILE.model,
        "reason": row["reason"], "lines": ["src/a.c:2"], "second_opinion": None, "basis": "model",
        "cause": None}
    counts = outcome.document["counts"]
    assert (counts["asked"], counts["rated_below_vetting"], counts["score_low"], counts["score_critical"]) == (5, 2, 4, 1)
    check_accounting(outcome.document, list(rows))

    policy = PackageSettings(admit_severities=("medium",), exploration_enabled=True, exploration_reserve=5)
    assert {lead.observation_id: admission_reasons(replace(lead, first_check=rows[lead.observation_id]["state"]), policy)
            for lead in leads if lead.observation_id in {"by-label", "serious", "left-out"}} == {
        "by-label": [], "serious": ["reported_severity"], "left-out": []}
    assert FIRST_CHECK_RESIDUALS["rated_below_vetting"] == "first_check_rated_below_vetting"


@pytest.mark.parametrize("vetting", [None, VettingSettings(SEVERITY_LEVELS)])
def test_nothing_is_rated_away_and_admitted_leads_are_not_asked_when_every_severity_is_vetted(vetting) -> None:
    model = _Model(YES, lambda _lead_id, _request: {"severity": "info"})    # without lines: it decides nothing

    outcome = _run([_lead("admitted", "high"), _lead("left-out", "high")], model,
                   admitted={"admitted": ["reported_severity"]}, vetting=vetting)

    assert _states(outcome) == {"admitted": "admitted_without_check", "left-out": "looks_real"}
    assert model.asked == [("first_look", ("left-out",))]


@pytest.mark.parametrize("answer, rating", [
    (None, "low"), ("needs_more_context", None), ("looks_real", {"severity": "low", "lines": []}),
    ("looks_real", {"severity": "low", "lines": ["S1:99"]})])
def test_an_admitted_lead_without_a_usable_rating_keeps_its_admission(answer, rating) -> None:
    model = _Model(lambda _lead_id, _stage: answer, lambda _lead_id, _request: rating)

    outcome = _run([_lead("lead", "medium")], model, admitted={"lead": ["reported_severity"]}, vetting=VETTED)

    row = _rows(outcome)["lead"]
    assert (row["state"], row["score"]["status"], row["score"]["severity_floor"]) == ("admitted_unrated", "unscored", None)
    assert len(outcome.gaps) == 1 and "go to the full review" in outcome.gaps[0]


def test_a_low_rating_without_a_shown_line_is_repaired_once_more() -> None:
    model = _Model(YES, lambda _lead_id, request: {
        "severity": "low", "lines": ["S1:2"] if request.repair_errors else ["S9:2"]})

    outcome = _run([_lead("lead", "medium")], model, admitted={"lead": ["reported_severity"]}, vetting=VETTED)

    assert _states(outcome) == {"lead": "rated_below_vetting"}
    assert len(model.asked) == 2 and "`lines`" in " ".join(model.requests[1].repair_errors)


@pytest.mark.parametrize("second, state, floor, opinion", [
    ("low", "rated_below_vetting", "low", "confirmed"), ("high", "admitted_rated", "high", "raised"),
    (None, "admitted_unrated", None, "missing")])
@pytest.mark.parametrize("reported, reference", [("high", None), ("medium", CWE_787)])
def test_a_second_opinion_decides_before_a_serious_report_is_set_aside(
        second, state, floor, opinion, reported, reference) -> None:
    def rate(_lead_id: str, request: Any) -> dict[str, Any]:
        doubted = "copy" in request.task_input
        return {"severity": second if doubted else "low", "lines": ["S1:2"],
                "reason": "Second view." if doubted else "Only a menu is affected."}

    asked_again = lambda: [request for request in model.requests if "copy" in request.task_input]  # noqa: E731
    model = _Model(YES, rate)
    outcome = _run([_lead("lead", reported)], model, admitted={"lead": ["reported_severity"]}, vetting=VETTED,
                   reference=reference, outage_fallback_model=HYDROGEN.model)

    row = _rows(outcome)["lead"]
    assert (row["state"], row["score"]["severity_floor"], row["score"]["second_opinion"]) == (state, floor, opinion)
    assert outcome.document["counts"]["second_opinions_asked"] == 1
    assert asked_again()[0].model == HYDROGEN.model and asked_again()[0].task_input["copy"] == "B"
    assert "Only a menu" not in str(asked_again()[0].task_input)
    assert "reported" not in str([request.task_input for request in model.requests])


@pytest.mark.parametrize("second, state, floor, opinion", [
    ("low", "rated_below_vetting", "high", "confirmed"), ("critical", "admitted_rated", "critical", "raised"),
    (None, "admitted_unrated", None, "missing")])
@pytest.mark.parametrize("tag", [None, "high"])
def test_where_only_critical_is_vetted_one_high_rating_alone_sets_no_lead_aside(
        tag, second, state, floor, opinion) -> None:
    model = _Model(YES, lambda lead_id, request: (
        second if "copy" in request.task_input else "high" if lead_id == "lead" else "medium"))

    outcome = _run([replace(_lead("lead", "medium", line=2), rule_author_severity_tag=tag), _lead("other", "medium", line=3)],
                   model, admitted=dict.fromkeys(("lead", "other"), ["reported_severity"]),
                   vetting=VettingSettings(("critical",)))

    rows, counts = _rows(outcome), outcome.document["sources"]["tool-semgrep"]
    assert (rows["lead"]["state"], rows["lead"]["score"]["severity_floor"], rows["lead"]["score"]["second_opinion"]) == (
        state, floor, opinion)
    assert (rows["other"]["state"], rows["other"]["score"]["second_opinion"]) == ("rated_below_vetting", None)
    assert outcome.document["counts"]["second_opinions_asked"] == 1
    assert outcome.document["estimate"]["second_opinions_at_most"] == 2
    assert counts["second_opinions_by_cert_severity"] == 0      # the rating asked for it, too


LOW_UNBACKED = {"severity": "low", "lines": []}


@pytest.mark.parametrize("first_rating, second, second_rating, state, outcome, opinion", [
    (LOW_UNBACKED, "does_not_look_real", LOW_UNBACKED, "does_not_look_real", "confirmed", None),
    (LOW_UNBACKED, "looks_real", "high", "looks_real", "disputed", "raised"),
    (LOW_UNBACKED, "looks_real", "low", "rated_below_vetting", "disputed", "confirmed"),
    ("critical", "looks_real", "low", "looks_real", "disputed", None),
    ("critical", "needs_more_context", None, "undecided", "disputed", None),
    (LOW_UNBACKED, None, None, "unchecked", "missing", "missing")])
def test_a_serious_report_stays_out_as_unreal_only_when_a_second_conversation_says_so_too(
        first_rating, second, second_rating, state, outcome, opinion) -> None:
    model = _Model(lambda *_args: "does_not_look_real", lambda _lead_id, request: (
        second_rating if "copy" in request.task_input else first_rating), again=lambda *_args: second)

    checked = _run([_lead("lead", "high")], model, vetting=VETTED, admit_undecided=False,
                   outage_fallback_model=HYDROGEN.model)

    row, counts = _rows(checked)["lead"], checked.document["counts"]
    assert (row["state"], row["not_real"]["outcome"], row["score"]["second_opinion"]) == (state, outcome, opinion)
    assert row["answer"] == (second if outcome == "disputed" else "does_not_look_real")
    other = row["not_real"]["other_answer"]
    assert (other and (other["answer"], other["answered_by"])) == {
        "confirmed": ("does_not_look_real", HYDROGEN.model), "disputed": ("does_not_look_real", PROFILE.model),
        "missing": None}[outcome]
    assert {key: counts[f"not_real_{key}"] for key in ("confirmed", "disputed", "missing")} == {
        "confirmed": 0, "disputed": 0, "missing": 0, outcome: 1}
    assert counts["answered_by_another_model"] == 0       # no outage: the second conversation goes there by design
    assert counts["second_opinions_asked"] == checked.document["estimate"]["second_opinions_at_most"] == 1
    assert len(checked.gaps) == (state in {"undecided", "unchecked"})


@pytest.mark.parametrize("lead, options, calls", [
    (_lead("lead", "medium"), {}, 2),
    (replace(_lead("lead", "medium"), rule_cwe=("CWE-1", "CWE-2", "CWE-3", "CWE-787")), {"reference": CWE_787}, 2),
    (_lead("lead", "high"), {"admit_not_real": True}, 1),
    (_lead("lead", "high"), {"vetting": None}, 1)])
def test_one_answer_that_a_lead_is_not_real_is_enough_only_when_the_lead_goes_on_anyway(lead, options, calls) -> None:
    model = _Model(lambda *_args: "does_not_look_real", lambda *_args: "high")

    outcome = _run([lead], model, **{"vetting": VETTED, **options})

    assert _states(outcome)["lead"].startswith("does_not_look_real")
    assert len(model.asked) == calls and outcome.document["counts"]["not_real_confirmed"] == calls - 1


OPINION = replace(PROFILE, model="claude-sonnet-5-5")
TWO_MODELS = {"vetting": VETTED, "second_opinion_profile": "second_opinion", "second_profile": OPINION}


@pytest.mark.parametrize("second, state, outcome, answered_by", [
    ("does_not_look_real", "does_not_look_real", "confirmed", OPINION.model),
    ("looks_real", "looks_real", "disputed", PROFILE.model),
    (None, "unchecked", "missing", None), ("refused", "unchecked", "missing", None)])
def test_a_lead_is_set_aside_as_unreal_only_when_the_other_model_says_so_too(second, state, outcome, answered_by) -> None:
    model = _Model(lambda *_args: "does_not_look_real", again=lambda *_args: second)

    def infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        if second == "refused" and "copy" in request.task_input:
            raise ProviderError("no", code="content_filter")
        return model(request, timeout_seconds=timeout_seconds)

    checked = _run([_lead("lead", "medium")], infer, **TWO_MODELS)

    row = _rows(checked)["lead"]
    assert (row["state"], row["not_real"]["outcome"]) == (state, outcome)
    assert (row["not_real"]["other_answer"] or {}).get("answered_by") == answered_by
    assert _goes_on(row) is (state != "does_not_look_real") and len(checked.gaps) == (state == "unchecked")
    assert {request.model for request in model.requests if "copy" not in request.task_input} == {PROFILE.model}
    assert {request.model for request in model.requests if "copy" in request.task_input} == (
        set() if second == "refused" else {OPINION.model})
    assert checked.document["second_opinion_profile"]["model"] == OPINION.model


@pytest.mark.parametrize("profile, opinion, stand_in, state", [
    (PROFILE, replace(HYDROGEN, model="gemini-4-neon"), PROFILE.model, "unchecked"),
    (HYDROGEN, replace(HYDROGEN, model="gemini-4-neon"), PROFILE.model, "does_not_look_real"),
    # One model under the two spellings that the providers use.
    (replace(PROFILE, model="claude-haiku-5-5"), OPINION, "claude-haiku-5.5", "unchecked")])
def test_a_stand_in_for_a_refusal_that_is_the_first_model_gives_no_second_opinion(
        profile, opinion, stand_in, state, monkeypatch) -> None:
    monkeypatch.setattr("appsec_review.inference.refusal_fallback.resolve_refusal_fallback_models",
                        lambda *_args, **_options: (stand_in,))
    model = _Model(lambda *_args: "does_not_look_real")

    def infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        if request.model == opinion.model:
            raise ProviderError("no", code="content_filter")
        return model(request, timeout_seconds=timeout_seconds)

    row = _rows(_run([_lead("lead", "medium")], infer, **{**TWO_MODELS, "profile": profile, "second_profile": opinion}))["lead"]

    assert [request.model for request in model.requests] == [profile.model, stand_in]
    assert row["state"] == state
    if state == "unchecked":
        assert row["not_real"]["outcome"] == "missing" and profile.model in str(row)


def test_a_restart_with_another_model_for_second_opinions_drops_the_stored_ones_of_the_first_model(tmp_path) -> None:
    shared, models = _shared(tmp_path), []

    def check(**options: Any) -> dict[str, Any]:
        model = _Model(lambda *_args: "does_not_look_real", again=YES if options else None)
        row = _rows(_run([_lead("lead", "medium")], model, shared=shared, **{"vetting": VETTED, **options}))["lead"]
        models.append([request.model for request in model.requests])
        return row

    with publication_scope_for_owner(shared):
        states = [check()["state"], check(**TWO_MODELS)["state"], check(**TWO_MODELS)["state"]]

    assert models == [[PROFILE.model, PROFILE.model], [OPINION.model], []]
    assert states == ["does_not_look_real", "looks_real", "looks_real"]


@pytest.mark.parametrize("answer", ["looks_real", "does_not_look_real"])
@pytest.mark.parametrize("tag", ["high", "medium", None])
def test_a_high_cert_severity_asks_for_a_second_opinion_on_a_codeql_lead_without_a_cwe(answer, tag) -> None:
    asked = 2 if tag == "high" or answer == "does_not_look_real" else 1
    lead = replace(_lead("lead", "medium"), family="codeql", scanner="tool-codeql",
                   rule_id="cpp/cert/rule", rule_cwe=(), rule_author_severity_tag=tag)
    model = _Model(lambda *_args: answer, lambda *_args: "medium")

    outcome = _run([lead], model, vetting=VETTED)

    row, source = _rows(outcome)["lead"], outcome.document["sources"]["tool-codeql"]
    assert row["state"] == ("rated_below_vetting" if answer == "looks_real" else answer)
    assert len(model.asked) == asked
    assert outcome.document["estimate"]["second_opinions_at_most"] == 1
    assert source["second_opinions"] == asked - 1
    assert source["second_opinions_by_cert_severity"] == int(tag == "high" and answer == "looks_real")
    assert "cert/severity" not in str([request.task_input for request in model.requests])


def test_the_cert_severity_is_not_counted_where_the_tool_reported_the_lead_as_high() -> None:
    outcome = _run([replace(_lead("lead", "high"), rule_author_severity_tag="high")],
                   _Model(YES, lambda *_args: "medium"), vetting=VETTED)

    source = outcome.document["sources"]["tool-semgrep"]
    assert (source["second_opinions"], source["second_opinions_by_cert_severity"]) == (1, 0)


def test_a_library_vulnerability_with_a_high_score_is_not_called_unreal_by_one_answer(monkeypatch) -> None:
    _library(monkeypatch, {"CVE-2099-0001": ("high", "high")})
    model = _Model(lambda *_args: "does_not_look_real", again=YES)

    outcome = _run([_advisory("adv")], model, vetting=VETTED)

    assert _states(outcome) == {"adv": "looks_real"} and len(model.asked) == 2
    assert _rows(outcome)["adv"]["not_real"]["outcome"] == "disputed"


def test_the_second_answer_holds_for_every_lead_that_says_the_same() -> None:
    twins = [replace(_lead(lead_id, "high"), message="the size is not checked") for lead_id in ("admitted", "left-out")]
    model = _Model(lambda *_args: "does_not_look_real", lambda *_args: "low", again=YES)

    outcome = _run(twins, model, admitted={"admitted": ["reported_severity"]}, vetting=VETTED)

    rows = _rows(outcome)
    assert {lead_id: (row["state"], row["answer"]) for lead_id, row in rows.items()} == dict.fromkeys(
        ("admitted", "left-out"), ("rated_below_vetting", "looks_real"))
    assert "not_real" not in rows["admitted"] and outcome.document["counts"]["not_real_disputed"] == 1


def test_the_record_says_per_source_what_was_rated_doubted_changed_and_left_unscored(monkeypatch) -> None:
    _library(monkeypatch, {"CVE-2099-0001": None})
    answers = {"raised": "looks_real", "unreal": "does_not_look_real", "vague": "needs_more_context", "plain": "looks_real"}
    leads = [_lead(lead_id, "high", line=line) for line, lead_id in enumerate(answers, 1)]
    leads[-1] = replace(leads[-1], scanner="tool-codeql")
    model = _Model(lambda lead_id, _stage: answers[lead_id], lambda lead_id, request: (
        "high" if lead_id == "plain" or lead_id == "raised" and "copy" in request.task_input else "low"))

    outcome = _run([*leads, _advisory("adv")], model, vetting=VETTED, admitted={
        "raised": ["reported_severity"], "adv": ["reported_severity"]})

    assert {scanner: {key: count for key, count in counts.items() if count}
            for scanner, counts in outcome.document["sources"].items()} == {
        "native-advisory-lookup": {"leads": 1, "from_cvss": 1, "unscored": 1, "unscored_no_usable_cvss": 1},
        "tool-codeql": {"leads": 1, "rated": 1, "high": 1},
        "tool-semgrep": {"leads": 3, "rated": 2, "high": 1, "low": 1, "unscored": 1, "unscored_undecided": 1,
                         "second_opinions": 2, "second_opinions_changed": 1}}
    counts = outcome.document["counts"]
    assert (counts["score_unscored_undecided"], counts["score_unscored_no_usable_cvss"]) == (1, 1)
    assert all(type(count) is int for count in counts.values())


def test_a_usually_critical_type_does_not_keep_a_lead_but_the_record_counts_what_models_set_aside(monkeypatch) -> None:
    _library(monkeypatch, {"CVE-2099-0001": ("medium", "medium")})
    answers = {"rated": "looks_real", "unreal": "does_not_look_real", "other": "looks_real", "high": "looks_real"}
    leads = [replace(_lead(lead_id, "medium", line=line), rule_cwe=("CWE-1",) if lead_id == "other" else ("CWE-787",))
             for line, lead_id in enumerate(answers, 1)]
    leads.append(replace(_advisory("adv"), rule_cwe=("CWE-787",)))
    model = _Model(lambda lead_id, _stage: answers[lead_id],
                   lambda lead_id, _request: "high" if lead_id == "high" else "medium",
                   again=lambda lead_id, _stage: answers[lead_id])

    outcome = _run(leads, model, admitted={"rated": ["assessed_severity"], "adv": ["assessed_severity"]},
                   vetting=VETTED, reference=CWE_787)

    assert _states(outcome) == {"rated": "rated_below_vetting", "unreal": "does_not_look_real", "high": "looks_real",
                                "other": "rated_below_vetting", "adv": "rated_below_vetting"}
    assert outcome.document["critical_types_set_aside"] == {
        "CWE-787": {"does_not_look_real": 1, "rated_below_vetting": 1}}
    assert outcome.document["counts"]["set_aside_critical_type"] == 2
    assert {lead_id for lead_id, row in _rows(outcome).items() if row.get("critical_types")} == {"rated", "unreal"}


@pytest.mark.parametrize("answer, rating, source, state", [
    ("does_not_look_real", "critical", True, "does_not_look_real"),
    ("true_but_harmless", "high", True, "true_but_harmless"),
    ("true_but_harmless", "low", True, "true_but_harmless_not_admitted"),
    ("true_but_harmless", "low", False, "true_but_harmless"),
    ("looks_real", "low", False, "looks_real")])
def test_a_left_out_lead_comes_back_only_when_it_is_rated_high_or_cannot_be_rated(answer, rating, source, state) -> None:
    class NoSource(_Sources):
        def first_look(self, lead: Lead) -> Look:
            return Look(unavailable="no line")

    outcome = _run([_lead("lead")], _Model(lambda *_args: answer, lambda *_args: rating), vetting=VETTED,
                   sources=_Sources() if source else NoSource())

    assert _states(outcome) == {"lead": state}
    assert _rows(outcome)["lead"]["score"]["status"] == ("scored" if source or rating == "critical" else "unscored")


def _library(monkeypatch, scores: dict[str, tuple[str, str] | None]) -> None:
    """A stand-in for ``review.library_scores``: it gives the CVSS range by advisory id, ``None`` for no usable score."""
    module = ModuleType("appsec_review.review.library_scores")

    def library_scores(rows: list[tuple[str, dict[str, Any]]]) -> dict[str, PreVettingScore]:
        found = {}
        for lead_id, context in rows:
            levels = scores[context["advisories"][0]["advisory_id"]]
            if levels and context["summary"]["kev_listed"]:
                levels = tuple(level if level in ("critical", "high") else "high" for level in levels)
            found[lead_id] = PreVettingScore(lead_id, SCORED if levels else UNSCORED, *(levels or (None, None)), None,
                                             "published score" if levels else "no usable score")
        return found

    module.from_advisory_context = lambda lead_id, context: (lead_id, context)
    module.library_scores = library_scores
    monkeypatch.setitem(sys.modules, module.__name__, module)


@pytest.mark.parametrize("levels, kev, state, floor", [
    (("medium", "medium"), False, "rated_below_vetting", "medium"), (("medium", "medium"), True, "admitted_rated", "high"),
    (("medium", "high"), False, "admitted_rated", "medium"), (None, False, "admitted_unrated", None)])
def test_a_library_vulnerability_is_rated_by_its_published_score_and_not_by_a_model(
        monkeypatch, levels, kev, state, floor) -> None:
    _library(monkeypatch, {"CVE-2099-0001": levels})
    lead = replace(_advisory("adv"), reported_severity="high")
    lead.advisory["summary"]["kev_listed"] = kev
    model = _Model(YES)

    outcome = _run([lead], model, admitted={"adv": ["reported_severity"]}, vetting=VETTED)

    row = _rows(outcome)["adv"]
    assert (row["state"], row["score"]["basis"], row["score"]["severity_floor"]) == (state, "cvss", floor)
    assert row["score"]["second_opinion"] is None and model.asked == [] and outcome.gaps == ()


def test_the_published_score_of_an_advisory_lead_is_read_by_the_module_for_library_vulnerabilities() -> None:
    def lead(lead_id: str, line: int, base_score: float | None, listed: bool = False) -> Lead:
        metrics = [] if base_score is None else [{"version": "3.1", "vector": "CVSS:3.1/AV:N", "base_score": base_score}]
        fact = {"fact_id": f"fact-{lead_id}", "gaps": [], "result": {
            "advisory": "CVE-2099-0001", "package": "parcelkit", "version": "2.1.3", "cve_ids": ["CVE-2099-0001"],
            "nvd": [{"cve_id": "CVE-2099-0001", "status": "Analyzed", "description": "A label overflows the parser.",
                     "cwes": ["CWE-787"], "cvss": metrics}],
            "kev": [{"cve_id": "CVE-2099-0001", "listed": listed}], "epss": [],
            "intelligence": {"advisory_known": True, "summary": "Summary.", "withdrawn": None}}}
        return replace(_advisory(lead_id, path="conanfile.txt", line=line), advisory=context_for([fact]))

    leads = [lead("medium", 1, 5.3), lead("critical", 2, 9.8), lead("exploited", 3, 5.3, True), lead("unknown", 4, None)]
    model = _Model(YES)

    outcome = _run(leads, model, admitted={lead.observation_id: ["reported_severity"] for lead in leads}, vetting=VETTED)

    assert {lead_id: (row["state"], row["score"]["basis"], row["score"]["severity_ceiling"])
            for lead_id, row in _rows(outcome).items()} == {
        "medium": ("rated_below_vetting", "cvss", "medium"), "critical": ("admitted_rated", "cvss", "critical"),
        "exploited": ("admitted_rated", "cvss", "high"), "unknown": ("admitted_unrated", "cvss", None)}
    assert "CVSS 3.1 5.3" in _rows(outcome)["medium"]["score"]["reason"] and model.asked == []


def test_a_left_out_library_vulnerability_is_asked_about_only_when_its_score_lets_it_back(monkeypatch) -> None:
    _library(monkeypatch, {"CVE-2099-0001": ("high", "high"), "CVE-2099-0002": ("low", "low")})
    minor = _advisory("minor")
    minor = replace(minor, rule_id="CVE-2099-0002", advisory={
        **minor.advisory, "advisories": [{"advisory_id": "CVE-2099-0002", "package": "parcelkit"}]})
    model = _Model(YES, lambda *_args: "info")

    outcome = _run([_advisory("serious"), minor], model, vetting=VETTED)

    assert _states(outcome) == {"serious": "looks_real", "minor": "rated_below_vetting"}
    assert model.asked == [("first_look", ("serious",))]
    assert "7.5" not in str(model.requests[0].task_input)


@pytest.mark.parametrize("own, published, state, floor", [
    ("low", ("high", "critical"), "admitted_rated", "high"), ("critical", ("low", "low"), "admitted_rated", "critical"),
    ("low", ("medium", "medium"), "rated_below_vetting", "medium"), ("low", None, "admitted_unrated", None)])
def test_a_claim_about_own_code_with_an_advisory_gets_the_higher_of_the_two_ratings(
        monkeypatch, own, published, state, floor) -> None:
    _library(monkeypatch, {"CVE-2099-0001": published})
    lead = replace(_lead("both", "medium"), advisory=_advisory("adv").advisory)

    outcome = _run([lead], _Model(YES, lambda *_args: own), admitted={"both": ["reported_severity"]}, vetting=VETTED)

    row = _rows(outcome)["both"]
    assert (row["state"], row["score"]["severity_floor"]) == (state, floor)


def test_the_size_of_the_work_is_announced_before_the_first_question() -> None:
    model, seen = _Model(YES, lambda *_args: "low"), []

    outcome = _run([_lead("a", "high"), _lead("b", "high", line=3), _lead("c", line=1)], model, batch_size=2,
                   admitted={"a": ["reported_severity"], "b": ["reported_severity"]}, vetting=VETTED,
                   on_estimate=lambda estimate: seen.append((len(model.asked), dict(estimate))))

    assert seen == [(0, {"leads": 3, "rated_by_cvss": 0, "issues": 3, "stored_answers": 0, "second_opinions_at_most": 3,
                         "questions_at_most": 6, "calls": 2, "calls_at_most": 4})]
    assert outcome.document["estimate"] == seen[0][1] and len(model.asked) == 3


def test_the_leads_count_with_the_other_questions_of_the_run_and_a_restart_counts_none_twice(tmp_path) -> None:
    shared = _shared(tmp_path)
    leads = [_lead("a", "high"), _lead("b", "high", line=3), _lead("c", line=1)]
    ScoringTotal(tmp_path, "all").add("club", {"a claim": False}, asks=True)

    def check(limit: int) -> tuple[list[tuple[str, tuple[str, ...]]], dict[str, Any]]:
        model = _Model(YES, lambda *_args: "low")
        outcome = _run(leads, model, admitted={"a": ["reported_severity"], "b": ["reported_severity"]}, vetting=VETTED,
                       shared=shared, max_questions=limit, total=ScoringTotal(tmp_path, limit))
        return model.asked, outcome.document["estimate"]

    with publication_scope_for_owner(shared):
        with pytest.raises(ScoringLimitError, match=r"up to 7 .*\(claims of the club: 1; leads of the tools: 6\)"):
            check(6)
        asked, estimate = check(7)
        again, later = check(1)         # nothing is left to ask, so no limit is too low

    assert asked == [("first_look", ("a", "b", "c")), ("first_look", ("a", "b"))]
    assert (again, estimate["run_questions_at_most"], later["run_questions_at_most"]) == ([], 7, 6)
    with pytest.raises(ValueError, match="needs the count of the whole run"):
        _run(leads, _Model(YES), max_questions=6)


def test_the_leads_are_checked_when_their_questions_cant_be_counted(tmp_path) -> None:
    total = ScoringTotal(tmp_path, "all", lambda name, **details: logged.append((name, details["file"])))
    logged: list[tuple[str, str]] = []
    total.path.parent.mkdir(parents=True)
    total.path.write_bytes(b"not a database" * 100)

    outcome = _run([_lead("a", line=1)], _Model(YES), total=total)

    assert outcome.document["estimate"]["run_questions_at_most"] is None
    assert logged == [("SCORING_QUESTION_COUNT_FAILED", total.path.as_posix())]


def test_a_second_look_counts_when_it_is_needed_and_the_second_model_counts_nothing_twice(
        monkeypatch, tmp_path) -> None:
    monkeypatch.setattr(lead_first_check._Check, "_wait", lambda *_args: None)
    haiku = _Model(lambda _lead_id, stage: "needs_more_context" if stage == "first_look" else "looks_real")
    leads = [_lead(f"lead-{number:03d}") for number in range(60)]

    with pytest.raises(ScoringLimitError, match="up to 120 scoring questions"):
        _run(leads, _two_models(_failing(_unreachable), haiku), profile=HYDROGEN, outage_fallback_model=PROFILE.model,
             max_questions=119, total=ScoringTotal(tmp_path, 119))

    assert sorted((stage, lead_id) for stage, asked in haiku.asked for lead_id in asked) == [
        ("first_look", f"lead-{number:03d}") for number in range(60)]


def test_leads_that_say_the_same_share_one_rating_and_each_keeps_its_own_admission() -> None:
    twins = [replace(_lead(lead_id, severity), message="the size is not checked")
             for lead_id, severity in (("by-label", "medium"), ("kev", "medium"), ("left-out", "low"))]
    model = _Model(YES, lambda *_args: "low")

    outcome = _run(twins, model, admitted={"by-label": ["reported_severity"], "kev": ["kev_listed"]}, vetting=VETTED)

    assert _states(outcome) == {"by-label": "rated_below_vetting", "kev": "admitted_rated", "left-out": "rated_below_vetting"}
    assert len(model.asked) == 1 and outcome.document["counts"]["same_as_another_lead"] == 2


def test_a_restart_rates_with_the_stored_answers_and_asks_nothing(tmp_path) -> None:
    shared = _shared(tmp_path)

    def run(model: _Model):
        return _run([_lead("lead", "high")], model, admitted={"lead": ["reported_severity"]}, vetting=VETTED,
                    shared=shared)

    first, second = _Model(YES, lambda *_args: "low"), _Model(YES, lambda *_args: "critical")
    with publication_scope_for_owner(shared):
        before, after = run(first), run(second)

    assert (len(first.asked), len(second.asked)) == (2, 0)
    assert _rows(before)["lead"]["score"] == _rows(after)["lead"]["score"]
    assert after.document["estimate"]["stored_answers"] == 1 and _states(after) == {"lead": "rated_below_vetting"}
