from contextlib import nullcontext
from dataclasses import replace
import json
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.config.inference_review import BudgetSettings, ModelProfileSettings
from appsec_review.guidance.compose import load_pinned_prompt
from appsec_review.inference import ModelOutputError, ModelResult
from appsec_review.inference.errors import ExecutionLimit, ProviderError, process_limit_error
from appsec_review.inference.recording import MODE_ENVIRONMENT
from appsec_review.inference.request import review_prompt
from appsec_review.jobs.job_inference_security_review.bounded_comparison import SCHEMA, asked_together, compare_question
from appsec_review.jobs.job_inference_security_review.schemas import schema_set
from appsec_review.review.bounded_club import ClubQuestion
from appsec_review.review.budget import JobBudget
from appsec_review.review.models import IntegrityError, Lane, Role
from appsec_review.review.provider_outage import HealthCheck, OutageGate, models_of
from appsec_review.storage.shared import verify_reference

ROOT = Path(__file__).resolve().parents[3]
A, B = ("asr:symbol:" + digit * 64 for digit in "ab")


class Fixture:
    def __init__(self, run):
        self.card = ClubQuestion("q1", "receipt", "Is a UTC stamp stored?", "build B", "PRIVATE_PARTITION",
                                 "Which formatter receives the write?", "Local formatting is the default.",
                                 "release owner", (A, B), True)
        self.work = SimpleNamespace(package_id="package-1", sha256="9" * 64, lane=Lane.HUNT,
                                    document={"scanner": "PRIVATE_SCANNER"}, entities=["PRIVATE_ENTITY"],
                                    known_claims=["PRIVATE_CLAIM"])
        self.evidence = {A: {"spans": [
            {"path": "writer.py", "lines": [2, 2], "file_sha256": "1" * 64, "text": ["2| writer = UTC"]},
            {"path": "writer.py", "lines": "5-5", "file_sha256": "1" * 64, "text": ["5| store(writer.stamp())"]}]},
            B: {"path": "defaults.py", "lines": "4-4", "file_sha256": "2" * 64, "text": "default = Local"}}
        self.answer = {"schema": SCHEMA, "question_id": "q1", "binding": "build B",
            "disposition": "property_supported", "assessment": "The bound writer persists its UTC stamp.",
            "citations": [{"evidence_id": A, "span": 0, "line": 2, "quote": "writer = UTC"},
                          {"evidence_id": A, "span": 1, "line": 5, "quote": "store(writer.stamp())"}],
            "counterassessment": "Local is the default, not the selected writer.",
            "countercitations": [{"evidence_id": B, "span": 0, "line": 4, "quote": "default = Local"}],
            "missing": None}
        self.calls = []
        self.profile = ModelProfileSettings("offline", "fixture", "low", 8192, 512, 20, 20, 30, retries=3)
        self.ctx = SimpleNamespace(run_id=run.name, run_root=run, attempt_id="attempt_0001",
            repository_root=ROOT, schemas=schema_set(ROOT), core=SimpleNamespace(manifest_sha256="f" * 64),
            profile=self.get_profile, infer=self.infer, allow_new_calls=True,
            budget=JobBudget(run / "budget", BudgetSettings(1, 8, 16384, 1024, 2, 120), clock=time.monotonic, timing_mode="active_v2"))
        assert self.ctx.budget.reserve(Lane.HUNT)

    def get_profile(self, role):
        assert role is Role.BOUNDED_COMPARATOR
        return self.profile

    def infer(self, request, *, timeout_seconds):
        self.calls.append(request)
        return ModelResult(self.answer, input_tokens=100, output_tokens=40)

    def compare(self):
        return compare_question(self.ctx, self.work, self.card, self.evidence)


@pytest.fixture
def cell(tmp_path):
    return Fixture(tmp_path)


def test_questions_without_an_answer_are_asked_again_after_all_others(cell):
    asked, slots = [], []
    cell.ctx.budget = JobBudget(cell.ctx.run_root / "larger", BudgetSettings(1, 8, 65536, 8192, 2, 120),
                                clock=time.monotonic, timing_mode="active_v2")
    assert cell.ctx.budget.reserve(Lane.HUNT)

    def infer(request, *, timeout_seconds):
        if request.role == "provider-health":
            return ModelResult(request.task_input)
        question = request.task_input["question"]["question_id"]
        asked.append(question)
        if question == "q2" or asked.count(question) == 1:
            raise ProviderError("scripted outage", code="upstream_error")
        return cell.infer(request, timeout_seconds=timeout_seconds)

    cell.ctx.infer = infer
    cell.ctx.semaphore = SimpleNamespace(acquire=lambda lane: slots.append(lane) or nullcontext())
    gate = OutageGate(0.25, health=HealthCheck(infer, cell.ctx.run_root, cell.ctx.run_id, "job_inference_security_review",
                                               cell.ctx.attempt_id))
    compare, ask_again = asked_together(gate, models_of(cell.profile))
    cards = [cell.card, replace(cell.card, question_id="q2")]
    assert [compare(cell.ctx, cell.work, card, cell.evidence)["execution"] for card in cards] == 2 * ["exhausted"]
    second = ask_again()
    assert asked == ["q1", "q2", "q1", "q2"] and slots == 2 * [Lane.HUNT]
    assert {key: item["execution"] for key, item in second.items()} == {"q1": "valid_final", "q2": "exhausted"}
    assert not any("no_answer" in item for item in second.values()) and gate.finish() == ["q2"]


@pytest.mark.parametrize("disposition", ["property_supported", "mismatch_supported", "no_conclusion", "blocked"])
def test_final_is_scoped_pinned_and_separate_from_dispatch(cell, disposition):
    cell.answer["disposition"] = disposition
    if disposition == "mismatch_supported":
        cell.card = replace(cell.card, predicate="Is a local stamp stored?")
        cell.answer["assessment"] = "The write uses UTC, not a local stamp."
    if disposition == "no_conclusion":
        cell.answer["assessment"] = "The two declarations do not establish which one build B selects."
    if disposition == "blocked":
        cell.answer.update(missing={"deciding_fact": cell.card.deciding_fact, "supplier": cell.card.supplier},
                           citations=[], countercitations=[], counterassessment=None,
                           assessment="These snippets do not prove the selected release binding.")
    out = cell.compare()
    assert out["execution"] == "valid_final" and out["answer"] == cell.answer
    assert out["application_dispatched"] and out["dispatched_evidence_ids"] == out["prepared_evidence_ids"] == [A, B]
    assert out["cited_evidence_ids"] == ([] if disposition == "blocked" else [A, B])
    assert out["provider_receipt"] is out["model_attention"] is None
    request, = cell.calls
    assert not request.transcript and not request.repair_errors
    prompt = review_prompt(request, include_guidance=True)
    assert "PRIVATE_" not in json.dumps(prompt)
    assert set(prompt["task_input"]) == {"task", "question", "evidence", "capability_limits"}
    assert prompt["capability_artifact_card"]["operations"] == []
    assert prompt["capability_artifact_card"]["remaining"]["final_required"] is True
    assert prompt["guidance"] == load_pinned_prompt(cell.ctx.run_root, out["guidance_bundle_sha256"])
    assert "<<<procedures" not in prompt["guidance"] and "<<<persona" not in prompt["guidance"]
    receipt = json.loads(verify_reference(cell.ctx.run_root, out["receipt"]).read_text())
    assert receipt["request_sha256"] == out["receipt"]["request_sha256"] and receipt["retry_count"] == 0
    budget = cell.ctx.budget.snapshot()
    assert (budget.model_turns, budget.input_tokens, budget.active_owners, budget.live_reservations) == (1, 100, (), 0)


@pytest.mark.parametrize("mutation", ["retrieve", "extra", "line", "quote", "ref", "narrative", "binding",
                                       "counter", "missing", "uncovered", "omitted_span", "supplier"])
def test_an_answer_that_stays_invalid_ends_only_its_question(cell, mutation):
    if mutation == "retrieve":
        cell.answer = {"action": "retrieve", "requests": []}
    elif mutation == "extra":
        cell.answer["new_claim"] = "not admitted"
    elif mutation in {"line", "quote", "ref"}:
        key, value = {"line": ("line", 5), "quote": ("quote", "writer = Local"),
                      "ref": ("evidence_id", "asr:symbol:" + "0" * 64)}[mutation]
        cell.answer["citations"][0][key] = value
    elif mutation == "uncovered":
        cell.answer["countercitations"] = [cell.answer["citations"][0]]
    elif mutation == "omitted_span":
        cell.answer["citations"].pop()
    elif mutation == "narrative":
        cell.answer["assessment"] += " asr:symbol:" + "0" * 64
    elif mutation == "binding":
        cell.answer["binding"] = "different build"
    elif mutation == "counter":
        cell.answer.update(counterassessment=None, countercitations=[])
    else:
        cell.answer.update(disposition="blocked",
            missing={"deciding_fact": cell.card.deciding_fact, "supplier": "a peer"} if mutation == "supplier" else None)
    out = cell.compare()
    assert (out["execution"], out["reason"], out["answer"], out["no_answer"]) == ("exhausted", "invalid_answer", None, False)
    assert out["receipt"] is not None and len(cell.calls) == 4 and cell.ctx.budget.snapshot().active_owners == ()


def test_an_answer_that_stays_invalid_stops_a_run_that_stops_at_its_first_error(cell, monkeypatch):
    cell.answer = {**cell.answer, "extra": True}
    monkeypatch.setattr("appsec_review.jobs.job_inference_security_review.bounded_comparison.safety.active", lambda: True)
    with pytest.raises(ModelOutputError):
        cell.compare()


@pytest.mark.parametrize("mutation", ["unapproved", "missing", "extra_id", "scanner", "elided"])
def test_malformed_or_unapproved_input_never_dispatches(cell, mutation):
    if mutation == "unapproved":
        cell.card = replace(cell.card, approved=False)
    elif mutation == "missing":
        del cell.evidence[A]
    elif mutation == "extra_id":
        cell.evidence["asr:symbol:" + "c" * 64] = cell.evidence[B]
    elif mutation == "scanner":
        cell.evidence[B]["scanner"] = "not an excerpt"
    else:
        cell.evidence[B]["text"] = ["...| 1 line(s) elided"]
    with pytest.raises(IntegrityError):
        cell.compare()
    assert cell.calls == []


@pytest.mark.parametrize("cause", ["disabled", "unadmitted", "reservation", "input_bytes", "spent"])
def test_capacity_does_not_manufacture_an_answer(cell, cause):
    if cause == "disabled":
        cell.profile = replace(cell.profile, enabled=False)
    elif cause == "unadmitted":
        cell.ctx.allow_new_calls = False
    elif cause == "reservation":
        cell.profile = replace(cell.profile, max_input_tokens=16385)
    elif cause == "input_bytes":
        cell.profile = replace(cell.profile, max_input_tokens=1)
    else:
        cell.ctx.infer = lambda *args, **kwargs: replace(cell.infer(*args, **kwargs), output_tokens=513)
    out = cell.compare()
    spent = cause == "spent"
    assert out["execution"] == ("exhausted" if spent else "not_dispatched")
    assert out["answer"] is None and out["reason"] and out["prepared_evidence_ids"] == [A, B]
    assert out["dispatched_evidence_ids"] == ([A, B] if spent else []) and not out["cited_evidence_ids"]
    assert out["application_dispatched"] is spent and len(cell.calls) == int(spent)
    assert cell.ctx.budget.snapshot().active_owners == ()


@pytest.mark.parametrize("error", [process_limit_error(), RuntimeError("unavailable")], ids=["machine", "unexpected"])
def test_a_system_fault_propagates_and_settles(cell, error):
    def fail(request, **kwargs):
        cell.calls.append(request)
        raise error
    cell.ctx.infer = fail
    with pytest.raises(type(error)):
        cell.compare()
    assert len(cell.calls) == 1
    budget = cell.ctx.budget.snapshot()
    assert budget.model_turns == 1 and budget.active_owners == () and not budget.live_reservations


def test_replay_final_is_not_a_new_evidence_dispatch(cell):
    cell.ctx.infer = lambda *a, **kw: ModelResult(cell.answer, usage_source="replay")
    out = cell.compare()
    assert out["execution"] == "valid_final" and out["receipt"]["usage_source"] == "replay"
    assert not out["application_dispatched"] and not out["dispatched_evidence_ids"] and out["cited_evidence_ids"] == [A, B]


def test_a_recorded_limit_without_response_is_a_new_dispatch(cell, monkeypatch):
    def limit(*args, **kwargs):
        raise ExecutionLimit("model_token_cap")
    monkeypatch.setenv(MODE_ENVIRONMENT, "record")
    cell.ctx.infer = limit
    out = cell.compare()
    assert out["execution"] == "exhausted" and out["receipt"]["transport_invoked"]
    assert out["application_dispatched"] and out["dispatched_evidence_ids"]
    assert not out["cited_evidence_ids"]
