"""Regression tests for hybrid hunt-planner routing, cumulative job budgets, and planner step-down."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
from typing import Any

import pytest

from appsec_review.config import (
    BudgetSettings,
    InferenceSecurityReviewSettings,
    ModelProfileSettings,
    load_config,
)
from appsec_review.config.independent_club import IndependentClubSettings
from appsec_review.inference import ModelResult, Usage
from appsec_review.inference.errors import ModelOutputError, ModelTimeout, ProviderError
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.retrieval import EntityKind, LogicalIdentity
from appsec_review.review.budget import JobBudget
from appsec_review.review.hunt_plan import (
    ARTIFACT_SCHEMA,
    RESULT_SCHEMA,
    Brief,
    BriefInputs,
    EntryFact,
    FileFact,
    FunctionFact,
    PlannerGuidance,
    UnitFact,
    build_brief,
    plan_fingerprint,
    request_sha256,
    run_planner,
    selection_from_document,
)
from appsec_review.review.hunt_plan_settings import BriefBounds, HuntingSettings
from appsec_review.review.independence import ActorRecord, model_distinct
from appsec_review.review.models import Role
from tests.config_support import toml_document

ROOT = Path(__file__).resolve().parents[3]
SCHEMAS = SchemaSet(ROOT / "docs" / "schemas" / "inference-security-review")
GUIDANCE = PlannerGuidance({"sha256": "b" * 64}, "bounded planner guidance")
HUNTING_SETTINGS = HuntingSettings(enabled=True, agents=4, max_areas=128, planner_profile="planner")
SNAPSHOT = "a" * 64

ALL_PROFILE_NAMES: tuple[str, ...] = tuple(
    sorted(p.stem for p in (ROOT / "profiles").glob("*.toml"))
)


def _eid(kind: EntityKind, key: str) -> str:
    return LogicalIdentity.derive(kind, SNAPSHOT, {"key": key}).value


def _make_brief() -> Brief:
    paths = ("src/net/session.cpp", "src/parse/frame.cpp", "src/util/diag.cpp")
    files = tuple(
        FileFact(
            path=path,
            identity=_eid(EntityKind.SOURCE_FILE, path),
            language="C++",
            component_id="comp:core",
            lps=900 - idx * 200,
            hotspot=None,
            admitted_leads=1 if idx == 0 else 0,
            excluded_leads=0,
            other_leads=0,
        )
        for idx, path in enumerate(paths)
    )
    functions = (
        FunctionFact(_eid(EntityKind.SYMBOL, "session_open"), "session_open", paths[0], 10, sinks=1, entries=1),
        FunctionFact(_eid(EntityKind.SYMBOL, "parse_frame"), "parse_frame", paths[1], 20, sinks=1, entries=0),
        FunctionFact(_eid(EntityKind.SYMBOL, "diag_emit"), "diag_emit", paths[2], 30, sinks=1, entries=0),
    )
    entries = (
        EntryFact(
            _eid(EntityKind.ENTRY_POINT, "ep1"),
            paths[0],
            10,
            "remote",
            "session_open(name)",
            functions[0].identity,
        ),
    )
    units = (
        UnitFact("unit:session", 1, 900, (paths[0],), None, 1, True),
        UnitFact("unit:frame", 2, 700, (paths[1],), None, 0, True),
        UnitFact("unit:diag", 3, 200, (paths[2],), None, 0, False),
    )
    inputs = BriefInputs(
        "2026-12-15-0001",
        "1" * 64,
        (("comp:core", "src"),),
        {"C++": 3},
        (("bu:main", ("C++",)),),
        files,
        functions,
        entries,
        units,
    )
    return build_brief(
        inputs,
        BriefBounds(),
        agents=HUNTING_SETTINGS.agents,
        max_areas=HUNTING_SETTINGS.max_areas,
        hunt_max_units=10,
    )


def _valid_plan_payload() -> dict[str, Any]:
    return {
        "schema": RESULT_SCHEMA,
        "areas": [
            {
                "area_id": "ingress_session",
                "title": "Packet ingress and frame parsing",
                "mission": "Trace untrusted frame lengths into session buffers.",
                "weakness_classes": ["memory_corruption"],
                "priority": 1,
                "agents": 2,
                "files": ["F1", "F2"],
                "functions": ["N1", "N2"],
                "entry_points": ["E1"],
                "rationale": "Network entry E1 reaches N1 and N2.",
            }
        ],
        "unassigned": [{"id": "N3", "reason": "diagnostic helper unreachable from untrusted input"}],
        "gaps": [],
    }


def test_copilot_prod_hybrid_routes_hunt_planner_to_astra_and_preserves_distinctness() -> None:
    config = load_config(ROOT / "appsec-review.toml", profile="copilot-prod-hybrid", overlay="")
    resolved = json.loads(config.resolved_json)

    target_plan_model = resolved["jobs"]["job_target_analysis_plan"]["settings"]["model"]
    settings = config.job("job_inference_security_review").typed_settings
    assert isinstance(settings, InferenceSecurityReviewSettings)

    planner = settings.models[settings.hunting.planner_profile]
    triage = settings.models[settings.triage.model_profile]
    assert settings.hunting.planner_profile == "planner"
    assert (
        target_plan_model["provider"],
        target_plan_model["model"],
        target_plan_model["reasoning"],
    ) == ("copilot-sdk", "gpt-6.3-astra", "high")
    assert (planner.provider, planner.model, planner.reasoning) == (
        "copilot-sdk",
        "gemini-4-neon",
        "medium",
    )
    assert planner.max_input_tokens == 200_000
    assert planner.max_output_tokens == 32_768
    assert planner.timeout_seconds == triage.timeout_seconds == 360
    assert planner.max_turns <= 2
    assert planner.max_queries == 0

    # Discovery/synthesis/planner use gemini-4-neon; verifier uses claude-sonnet-5.5; blue/triage stay on gpt-6.3-astra.
    hunter = settings.profile_for(Role.HYPOTHESIS_HUNTER)
    red_lead = settings.profile_for(Role.RED_TEAM_ANALYST)
    judge = settings.profile_for(Role.ADJUDICATION_JUDGE)
    blue = settings.profile_for(Role.BLUE_TEAM_REFUTER)
    verifier = settings.profile_for(Role.INDEPENDENT_VERIFIER)

    assert (hunter.model, red_lead.model, judge.model) == (
        "gemini-4-neon",
        "gemini-4-neon",
        "gemini-4-neon",
    )
    assert (planner.model, triage.model, blue.model, verifier.model) == (
        "gemini-4-neon",
        "gpt-6.3-astra",
        "gpt-6.3-astra",
        "claude-sonnet-5.5",
    )

    distinctness = settings.verifier_distinctness()
    assert distinctness["distinct"] is True
    assert distinctness["warning"] is None

    verifier_actor = ActorRecord("actor-verifier", verifier.provider, verifier.model, "conv-v")
    red_actors = [
        ActorRecord("actor-hunter", hunter.provider, hunter.model, "conv-h"),
        ActorRecord("actor-lead", red_lead.provider, red_lead.model, "conv-l"),
    ]
    assert model_distinct(verifier_actor, red_actors) is True


def test_copilot_prod_hybrid_job_budget_and_page_size_prevent_exhaustion_and_page_cap(
    tmp_path: Path,
) -> None:
    hybrid_doc = toml_document(ROOT / "profiles" / "copilot-prod-hybrid.toml")
    raw_budgets = hybrid_doc["jobs"]["job_inference_security_review"]["settings"]["budgets"]
    assert raw_budgets["max_output_tokens"] == 1_000_000_000
    assert raw_budgets["page_size"] == 100

    config = load_config(ROOT / "appsec-review.toml", profile="copilot-prod-hybrid", overlay="")
    settings = config.job("job_inference_security_review").typed_settings
    assert isinstance(settings, InferenceSecurityReviewSettings)
    assert settings.budgets.max_output_tokens == 1_000_000_000
    assert settings.budgets.page_size == 100
    assert settings.packages.max_page_size == 100

    club_settings = config.job("job_independent_review_club").typed_settings
    assert isinstance(club_settings, IndependentClubSettings)
    assert club_settings.budgets.page_size == 100

    # Reproduce the 2026-12-15-0001 scenario: after cell 1 settles 6,463 output tokens, subsequent
    # Gemini (32,768) and Astra (128,000) call reservations must still succeed cleanly.
    budget = JobBudget(tmp_path / "budget", settings.budgets, timing_mode="wall_clock_v1")
    r1 = budget.reserve_call(owner_id="cell-1", input_tokens=200_000, output_tokens=32_768)
    assert r1 is not None
    budget.settle_call(
        r1,
        usage=Usage(input_tokens=19_751, output_tokens=6_463, source="provider"),
        dispatched=True,
    )
    r_gemini = budget.reserve_call(owner_id="cell-2", input_tokens=200_000, output_tokens=32_768)
    r_astra = budget.reserve_call(owner_id="cell-3", input_tokens=256_000, output_tokens=128_000)
    assert r_gemini is not None
    assert r_astra is not None
    assert budget.usage_exhausted() is None

    for invalid_page_size in (0, 101):
        with pytest.raises(ValueError, match="budgets.page_size"):
            BudgetSettings(
                budget_team_packages="all",
                max_model_turns=1000,
                max_input_tokens=1_000_000,
                max_output_tokens=1_000_000,
                max_retrieval_queries=1000,
                timeout_seconds=3600,
                page_size=invalid_page_size,
            )


@pytest.mark.parametrize("profile_name", ALL_PROFILE_NAMES)
def test_all_profiles_cumulative_job_budgets_exceed_ten_times_single_call_model_caps(
    profile_name: str,
) -> None:
    profile_doc = toml_document(ROOT / "profiles" / f"{profile_name}.toml")
    if any(
        isinstance(job_doc, dict) and "development" in job_doc
        for job_doc in profile_doc.get("jobs", {}).values()
    ):
        config = load_config(ROOT / "appsec-review.toml", profile=profile_name, overlay="")
    else:
        config = load_config(ROOT / "appsec-review.toml", profile=profile_name, overlay="")
    resolved = json.loads(config.resolved_json)

    checked_jobs = 0
    for job_id, job_doc in sorted(resolved.get("jobs", {}).items()):
        job_settings = job_doc.get("settings")
        if not isinstance(job_settings, dict):
            continue
        budgets = job_settings.get("budgets")
        models = job_settings.get("models")
        if not isinstance(budgets, dict) or not isinstance(models, dict) or not models:
            continue
        model_entries = [m for m in models.values() if isinstance(m, dict)]
        if not model_entries:
            continue
        checked_jobs += 1
        max_single_output = max(int(m["max_output_tokens"]) for m in model_entries)
        max_single_input = max(int(m["max_input_tokens"]) for m in model_entries)
        # "all" follows the queue: no job total can fall below one call.
        job_output, job_input = (float("inf") if budgets[name] == "all" else int(budgets[name])
                                 for name in ("max_output_tokens", "max_input_tokens"))
        assert job_output >= 10 * max_single_output, (
            f"{profile_name}:{job_id} budgets.max_output_tokens={budgets['max_output_tokens']} "
            f"< 10 * {max_single_output}"
        )
        assert job_input >= 10 * max_single_input, (
            f"{profile_name}:{job_id} budgets.max_input_tokens={budgets['max_input_tokens']} "
            f"< 10 * {max_single_input}"
        )
    assert checked_jobs >= 2


@pytest.mark.parametrize(
    ("model_family", "profile"),
    [
        (
            "astra",
            ModelProfileSettings("copilot-sdk", "gpt-6.3-astra", "high", 256_000, 128_000, 0, 2, 300),
        ),
        (
            "carbon",
            ModelProfileSettings("copilot-sdk", "gemini-4-carbon", "high", 200_000, 32_768, 0, 2, 600),
        ),
    ],
    ids=["gpt-6.3-astra", "gemini-4-carbon"],
)
@pytest.mark.parametrize(
    "first_error",
    [
        TimeoutError("planner deliberation timed out"),
        ModelTimeout("copilot transport timed out"),
        subprocess.TimeoutExpired(cmd=["copilot"], timeout=300),
        ProviderError("transient upstream provider error", retryable=True),
    ],
    ids=["timeout-error", "model-timeout", "subprocess-timeout", "retryable-provider-error"],
)
def test_hunt_planner_steps_down_high_to_medium_on_timeout_for_astra_and_carbon_preserving_fingerprint(
    model_family: str,
    profile: ModelProfileSettings,
    first_error: BaseException,
) -> None:
    assert model_family in {"astra", "carbon"}
    brief = _make_brief()
    expected_fp = plan_fingerprint(
        brief,
        settings=HUNTING_SETTINGS,
        profile=profile,
        guidance=GUIDANCE,
    )
    seen_requests = []

    def infer(request: Any, **kwargs: Any) -> ModelResult:
        seen_requests.append(request)
        if len(seen_requests) == 1:
            raise first_error
        return ModelResult(_valid_plan_payload(), input_tokens=150, output_tokens=90)

    outcome = run_planner(
        brief,
        settings=HUNTING_SETTINGS,
        profile=profile,
        infer=infer,
        guidance=GUIDANCE,
        schemas=SCHEMAS,
    )
    assert outcome.planned is True
    assert outcome.model_calls == 2
    assert [req.reasoning for req in seen_requests] == ["high", "medium"]

    doc = outcome.document
    assert doc["schema"] == ARTIFACT_SCHEMA
    assert doc["status"] == "planned"
    assert doc["gap"] is None
    assert doc["fingerprint"] == expected_fp
    assert doc["model_profile"]["model"] == profile.model
    assert doc["model_profile"]["reasoning"] == "high"
    assert len(doc["attempts"]) == 2
    assert doc["attempts"][0]["request_sha256"] == request_sha256(seen_requests[0])
    assert doc["attempts"][1]["request_sha256"] == request_sha256(seen_requests[1])
    assert doc["attempts"][1]["reasoning"] == "medium"
    assert doc["attempts"][1]["valid"] is True
    assert selection_from_document(doc) is not None


def test_hunt_planner_astra_schema_repair_preserves_high_reasoning() -> None:
    config = load_config(ROOT / "appsec-review.toml", profile="copilot-prod-hybrid", overlay="")
    settings = config.job("job_inference_security_review").typed_settings
    assert isinstance(settings, InferenceSecurityReviewSettings)
    assert (settings.models["planner"].model, settings.models["planner"].reasoning) == ("gemini-4-neon", "medium")
    astra_planner = ModelProfileSettings("copilot-sdk", "gpt-6.3-astra", "high", 256_000, 128_000, 0, 2, 300)

    brief = _make_brief()
    seen_reasonings: list[str] = []

    def infer(request: Any, **kwargs: Any) -> ModelResult:
        seen_reasonings.append(request.reasoning)
        if len(seen_reasonings) == 1:
            raise ModelOutputError("truncated json")
        return ModelResult(_valid_plan_payload(), input_tokens=120, output_tokens=80)

    outcome = run_planner(
        brief,
        settings=settings.hunting,
        profile=astra_planner,
        infer=infer,
        guidance=GUIDANCE,
        schemas=SCHEMAS,
    )
    assert outcome.planned is True
    assert seen_reasonings == ["high", "high"]
    assert "reasoning" not in outcome.document["attempts"][1]
