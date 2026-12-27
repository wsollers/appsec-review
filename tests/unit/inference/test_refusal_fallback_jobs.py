"""Refused calls inside the jobs: who answered stays visible in records, gaps and reused results."""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
from types import MappingProxyType, SimpleNamespace
from typing import Any

import pytest

from appsec_review.config import PlanningFeedbackSettings
from appsec_review.config.inference_review import ModelProfileSettings
from appsec_review.inference import ModelResult
from appsec_review.inference.errors import ProviderError
from appsec_review.inference.execution import CallContext
from appsec_review.jobs.job_dependency_intelligence.inference import (
    PROPOSAL_SCHEMA as RESOLUTION_SCHEMA, ResolutionBudget, resolve_with_inference,
)
from appsec_review.jobs.job_dependency_intelligence.native_inference_contracts import (
    CURATION_SCHEMA, NativeInferenceBounds,
)
from appsec_review.jobs.job_dependency_intelligence.native_inference_runtime import make_proposer
from appsec_review.jobs.job_post_build_security_assessment import build_job as build_post_build_job
from appsec_review.jobs.job_post_build_security_assessment.assessment import INFERENCE_PROPOSAL_SCHEMA
from appsec_review.jobs.job_project_build.job import _infer_repair
from appsec_review.jobs.job_project_build.repair import REPAIR_SCHEMA
from appsec_review.jobs.job_review_intake import job as intake
from appsec_review.jobs.job_security_tagging import job as tagging
from appsec_review.jobs.job_target_analysis_plan.planning import bounded_feedback
from appsec_review.observability.events import EventLog
from appsec_review.review.lead_triage import RESULT_SCHEMA, run_triage
from appsec_review.storage.shared import publication_scope_for_owner
from tests.unit.inference.test_response_remediation_specialized_jobs import _planning_fixture, _post_build_unit
from tests.unit.job_project_build.test_project_build_helpers import _repair_recipe, _repair_unit
from tests.unit.job_security_tagging import test_model_pass as tagging_support
from tests.unit.review import test_parallel_lead_triage as triage_support

ROOT = Path(__file__).resolve().parents[3]
ASKED = "claude-opus-5.6"
NEON, HELIUM = "gemini-4-neon", "gemini-helium"
ALL_MODELS = (ASKED, NEON, HELIUM, "gemini-4-hydrogen", "claude-opus-5.5")
BLOCKED = "The model returned no content because the response was blocked by content filtering."
ANSWERED_BY_HELIUM = {"requested_model": ASKED, "answered_model": HELIUM, "refused_models": [ASKED, NEON],
                      "failed_models": []}


class _Models:
    """Refuses with the given models and answers with the others."""

    def __init__(self, answer: Any, *, refusing: tuple[str, ...] = (ASKED, NEON)) -> None:
        self.answer, self.refusing, self.requests = answer, refusing, []

    def __call__(self, request: Any, *, timeout_seconds: int) -> ModelResult:
        self.requests.append(request)
        if request.model in self.refusing:
            raise ProviderError(BLOCKED, retryable=False, code="content_filter")
        proposal = self.answer(request) if callable(self.answer) else self.answer
        return ModelResult(proposal, input_tokens=11, output_tokens=7, cache_tokens=0,
                           raw_response=json.dumps(proposal), served_model=request.model)

    @property
    def asked(self) -> list[str]:
        return [request.model for request in self.requests]


def _model(**changes: Any) -> dict[str, Any]:
    return {"enabled": True, "provider": "copilot-sdk", "model": ASKED, "reasoning": "high",
            "max_input_tokens": 32768, "max_output_tokens": 4000, "timeout_seconds": 20, "retries": 1, **changes}


def _without_calls(record: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in record.items() if key != "earlier_calls"}


def test_the_startup_check_covers_the_fallback_models_and_a_missing_one_is_a_gap() -> None:
    def document(provider: str) -> dict[str, Any]:
        return {"jobs": {"job_a": {"settings": {"model": {"provider": provider, "model": NEON}}}},
                "inference": {"refusal_fallback_models": [NEON, HELIUM]}}

    required, optional = intake.required_models(document("copilot-sdk"))
    # Neon is already a required model of the run, so only Helium is added.
    assert [(item["model"], item["setting"], item["reason"]) for item in optional] == [
        (HELIUM, "inference.refusal_fallback_models", "used only after a refusal")]
    assert intake.required_models(document("claude-cli"))[1] == []

    def check(provider: str, names: list[str], *, timeout_seconds: int) -> dict[str, Any]:
        return {"models": {name: {"available": name == NEON, "detail": "not in the catalog"} for name in names}}

    result = intake.verify_configured_models(check, required, optional, timeout_seconds=5, unit_id="verify")
    assert result["unavailable"] == []
    assert [gap["reason"] for gap in result["gaps"]] == [
        f"copilot-sdk/{HELIUM} unavailable (not in the catalog); a refusal fallback model"]


def test_triage_rows_name_the_answering_model_also_when_the_result_is_reused(tmp_path: Path) -> None:
    models = _Models(lambda request: {"schema": RESULT_SCHEMA, "items": [
        triage_support._item_for_lead(lead_id) for lead_id in ("lead-00", "lead-01")]})
    owner = triage_support._shared_owner(tmp_path)

    def triage() -> Any:
        with publication_scope_for_owner(owner):
            return run_triage(
                [triage_support._lead("lead-00"), triage_support._lead("lead-01")],
                settings=triage_support._settings(), infer=models, read_excerpt=triage_support._reader,
                profile=ModelProfileSettings("copilot-sdk", ASKED, "high", 32_000, 1_400, 0, 2, 60),
                reference=None, guidance=triage_support.GUIDANCE, schemas=triage_support.SCHEMAS, shared=owner,
                slots=lambda _live, _waiting: 1)

    first, second = triage(), triage()
    assert models.asked == [ASKED, NEON, HELIUM]
    assert second.model_calls == 0
    for outcome in (first, second):
        rows = outcome.document["leads"]
        assert [row["state"] for row in rows] == ["assessed", "assessed"]
        assert [row["refusal_fallback"] for row in rows] == [ANSWERED_BY_HELIUM] * 2
    batch, = first.document["batches"]
    assert batch["refusal_fallback"] == ANSWERED_BY_HELIUM
    assert [call["model"] for call in batch["attempts"][-1]["refusal_fallback"]["earlier_calls"]] == [ASKED, NEON]


def test_a_dependency_answer_keeps_the_answering_model_when_it_is_reused(tmp_path: Path) -> None:
    candidate_id = "native-dependency-" + "1" * 32
    evidence_id = "native-evidence-" + "a" * 64
    candidate = {"candidate_id": candidate_id, "native_name": "lz4", "observations": [{"evidence_id": evidence_id}]}
    dependency = {"dependency_id": "dep-a", "name": "lz4", "repository": None, "native_candidate": candidate,
                  "observations": [{"source": "native", "evidence_id": evidence_id, "candidate_id": candidate_id}]}
    # "No repository" is an answer too, and it is reused like a found one.
    models = _Models({"schema": RESOLUTION_SCHEMA, "candidate_id": candidate_id, "repository": None,
                      "confidence": 0, "evidence_refs": [], "rationale": ""})
    budget = ResolutionBudget(8)

    def resolve(item: dict[str, Any]) -> tuple[dict[str, Any], Any]:
        return resolve_with_inference(item, repository_root=ROOT, run_root=tmp_path, model=_model(),
                                      supported_hosts=("github.com",), infer=models, max_candidate_bytes=32768,
                                      budget=budget)

    for item in (dependency, {**dependency, "dependency_id": "dep-b"}):
        resolved, gap = resolve(item)
        assert gap is None and resolved["repository"] is None
        assert _without_calls(resolved["resolution_refusal_fallback"]) == ANSWERED_BY_HELIUM
    assert models.asked == [ASKED, NEON, HELIUM]


def test_native_inference_asks_the_fallback_models_beyond_its_own_call_limit(tmp_path: Path) -> None:
    models = _Models({"schema": CURATION_SCHEMA})
    proposer = make_proposer(
        repository_root=ROOT, run_root=tmp_path / "run", model=_model(retries=0), infer=models,
        bounds=replace(NativeInferenceBounds(), max_calls=1), unit_id=None, events=None)
    proposer("curate", {})
    assert models.asked == [ASKED, NEON, HELIUM]
    receipt, = (json.loads((proposer.run_root / ref["path"]).read_bytes()) for ref in proposer.artifacts
                if Path(ref["path"]).name == "attempt.json")
    assert _without_calls(receipt["refusal_fallback"]) == ANSWERED_BY_HELIUM
    assert proposer.metrics["model_calls"] == 3


def test_a_cached_plan_keeps_the_answering_model_and_the_chain_ignores_the_call_limit(tmp_path: Path) -> None:
    catalog, request, final, texts = _planning_fixture()
    models = _Models(final)

    def plan() -> dict[str, Any]:
        return bounded_feedback(
            models, replace(request, provider="copilot-sdk", model=ASKED, reasoning="high"), catalog=catalog,
            limits=replace(PlanningFeedbackSettings(), max_calls=1),
            read_document=lambda item, bound: texts[item["path"]].encode()[: bound + 1],
            cache_root=tmp_path / "cache", identity={"case": "refused"},
            context=CallContext(tmp_path, "run", "job_target_analysis_plan", "attempt_0001", "inference", "resolve"),
            response_remediation_attempts=0)

    first, second = plan(), plan()
    assert models.asked == [ASKED, NEON, HELIUM]
    assert (first["status"], first["calls"], first["cache_hit"]) == ("ACCEPTED", 3, False)
    assert (second["status"], second["calls"], second["cache_hit"]) == ("ACCEPTED", 0, True)
    assert _without_calls(first["refusal_fallback"]) == _without_calls(second["refusal_fallback"]) == ANSWERED_BY_HELIUM


def test_a_repair_by_another_model_is_recorded_and_later_prompts_stay_the_same(tmp_path: Path) -> None:
    recipe = _repair_recipe("python", "pkg", ["pkg/pyproject.toml"], build_system="python",
                            commands=[["python", "-m", "build"]])
    models = _Models({"schema": REPAIR_SCHEMA, "outcome": "IMAGE_REPAIR", "system_packages": ["libssl-dev"],
                      "environment": {}, "package_manager": None, "dependency_restores": [],
                      "reason": "install libssl-dev"})

    def repair(name: str, attempts: list[dict[str, Any]]) -> dict[str, Any]:
        root = tmp_path / name
        job = SimpleNamespace(run_root=root, run_id="run", attempt_id="attempt_0001", repository_root=ROOT,
                              config=SimpleNamespace(settings={"model": _model()}),
                              events=EventLog(root / "events.jsonl"))
        recorded: dict[str, Any] = {}
        _infer_repair(SimpleNamespace(job=job, unit_root=root / "unit"), action=_repair_unit(recipe, "python"),
                      recipe=recipe, dockerfile=b"FROM base\n", diagnostics={}, attempts=attempts,
                      repair_number=1, infer=models, provenance=recorded)
        return recorded

    first = repair("first", [{"attempt": 1, "status": "FAILED"}])
    assert models.asked == [ASKED, NEON, HELIUM]
    assert _without_calls(first["refusal_fallback"]) == ANSWERED_BY_HELIUM
    repair("second", [{"attempt": 1, "status": "FAILED", **first}])
    assert models.requests[3].summary == models.requests[0].summary


@pytest.mark.parametrize("refusing", [(ASKED, NEON), ALL_MODELS], ids=["answered", "all-refuse"])
def test_post_build_assessment_names_the_answering_model_or_every_refusal(
        tmp_path: Path, refusing: tuple[str, ...]) -> None:
    unit, digest = _post_build_unit(tmp_path)
    unit.job.config = replace(unit.job.config, settings=MappingProxyType({
        "model": MappingProxyType({**dict(unit.job.config.settings["model"]), **_model()})}))
    models = _Models({"schema": INFERENCE_PROPOSAL_SCHEMA, "observations": [
        {"claim": "non-PIE binary", "check_id": "elf.pie", "scope": "art-1", "evidence_ids": [digest]}]},
        refusing=refusing)
    handler = next(item.handler for item in build_post_build_job(infer=models).units
                   if item.unit_id == "inference.native_units")
    result = handler(unit)["projects"]["unit-a"]
    if refusing == ALL_MODELS:
        assert models.asked == list(ALL_MODELS)
        assert result["confirmed_count"] == 0
        gap, = result["gaps"]
        assert "refused by " + ", ".join(ALL_MODELS) in gap
        return
    assert result["gaps"] == [] and result["confirmed_count"] == 1 and result["model_calls"] == 3
    identity = result["model_identity"]
    assert (identity["model"], identity["refusal_fallback"]) == (HELIUM, ANSWERED_BY_HELIUM)


@pytest.mark.parametrize("refusing", [(ASKED, NEON), ALL_MODELS], ids=["answered", "all-refuse"])
def test_security_tagging_names_the_answering_model_or_every_refusal(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, refusing: tuple[str, ...]) -> None:
    base = tagging_support.settings
    monkeypatch.setattr(tagging_support, "settings", lambda enabled: replace(
        base(enabled), model_pass=replace(base(enabled).model_pass, model=_model(retries=0))))
    models = _Models(tagging_support.valid_proposal, refusing=refusing)
    unit, _, result = tagging_support.run_pass(tmp_path, monkeypatch, models)
    entry, = tagging._read(unit, result["purposes"])["components"]
    if refusing == ALL_MODELS:
        assert models.asked == list(ALL_MODELS)
        assert entry["status"] == "failed"
        assert "refused by " + ", ".join(ALL_MODELS) in entry["reason"] and entry["reason"] in result["gaps"][0]
        return
    assert (entry["status"], entry["served_model"], entry["refusal_fallback"]) == (
        "accepted", HELIUM, ANSWERED_BY_HELIUM)
    assert result["gaps"] == []
