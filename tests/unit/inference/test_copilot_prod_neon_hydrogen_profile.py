"""Focused unit tests for ``copilot-prod-neon-hydrogen`` profile sizing, parity, and Hydrogen failover."""
from __future__ import annotations

import ast
from dataclasses import replace
import json
from pathlib import Path
import re
import runpy
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.config import (
    PROFILES,
    InferenceSecurityReviewSettings,
    PlanningFeedbackSettings,
    load_config,
    profile_override_keys,
    semantic_settings_sha256,
)
from appsec_review.config.independent_club import IndependentClubSettings
from appsec_review.config.owasp import OwaspSettings, ReviewFlow
from appsec_review.config.remediation import (
    RemediationModel,
    RemediationPlanningSettings,
    RemediationValidationSettings,
)
from appsec_review.inference.cyber_filter import is_json_embedded_cyber_refusal
from appsec_review.inference.errors import ModelTimeout, ProviderError
from appsec_review.inference.request import ModelRequest, ModelResult, ReviewModelRequest
from appsec_review.jobs.job_dependency_intelligence.native_inference_contracts import (
    CURATION_SCHEMA,
    NativeInferenceBounds,
)
from appsec_review.jobs.job_dependency_intelligence.native_inference_runtime import make_proposer
from appsec_review.jobs.job_poc_generation.brief import Brief as PocBrief
from appsec_review.jobs.job_poc_generation.settings import PocGenerationSettings
from appsec_review.jobs.job_poc_generation.writer import (
    READER_CAPABILITIES,
    Guidance as PocGuidance,
    run_writer,
)
from appsec_review.jobs.job_remediation_planning.model import run_model as run_remediation_model
from appsec_review.jobs.job_review_intake.job import configured_models, required_models
from appsec_review.jobs.job_target_analysis_plan.planning import (
    PROPOSAL_SCHEMA as PLAN_PROPOSAL_SCHEMA,
    bounded_feedback,
)
from appsec_review.owasp_workbench.assessment import TURN_SCHEMA as OWASP_TURN_SCHEMA, investigate
from appsec_review.review import ship_block
from appsec_review.review.capability import CellCapability
from appsec_review.review.cells import TURN_SCHEMA, CellSpec, run_cell
from appsec_review.review.hunt_plan import (
    BriefInputs,
    EntryFact,
    FileFact,
    FunctionFact,
    PlannerGuidance,
    RESULT_SCHEMA as HUNT_PLAN_SCHEMA,
    UnitFact,
    build_brief,
    run_planner,
)
from appsec_review.review.hunt_plan_settings import HuntingSettings
from appsec_review.review.independent_club import derive_club_model_inflight_caps
from appsec_review.review.lead_families import Lead
from appsec_review.review.lead_triage import (
    RESULT_SCHEMA as TRIAGE_RESULT_SCHEMA,
    TriageGuidance,
    run_triage,
)
from appsec_review.review.lead_triage_settings import TriageSettings
from appsec_review.review.models import CellStatus, ClaimState, Lane, Role
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from tests.config_support import toml_document
from tests.unit.review.test_team_contracts import EXPECTED_DEFAULT_SEMANTIC_SHA256

REPO_ROOT = Path(__file__).resolve().parents[3]
MANIFEST_SHA = "1" * 64
ENTITY_SPAN = "asr:source_span:" + ("c" * 64)


def test_copilot_prod_neon_hydrogen_profile_sizing_preflight_and_operator_parity() -> None:
    assert "copilot-prod-neon-hydrogen" in PROFILES

    # Preserves dev semantic hash and copilot-prod-neon tri-family configuration.
    dev_cfg = load_config(REPO_ROOT / "appsec-review.toml", profile="dev", overlay="")
    dev_isr = dev_cfg.job("job_inference_security_review").typed_settings
    assert isinstance(dev_isr, InferenceSecurityReviewSettings)
    assert semantic_settings_sha256(dev_isr) == EXPECTED_DEFAULT_SEMANTIC_SHA256
    assert dev_isr.retry.max_attempts == 2
    assert dev_isr.verification.require_distinct_model_for_ship_blocking is True

    raw_doc = toml_document(REPO_ROOT / "profiles" / "copilot-prod-neon-hydrogen.toml")
    override_keys = set(profile_override_keys(raw_doc))
    assert "jobs.job_inference_security_review.settings.retry.max_attempts" in override_keys
    assert (
        "jobs.job_inference_security_review.settings.verification.require_distinct_model_for_ship_blocking"
        in override_keys
    )
    assert "jobs.job_poc_generation.settings.retry.max_attempts" in override_keys

    cfg = load_config(REPO_ROOT / "appsec-review.toml", profile="copilot-prod-neon-hydrogen", overlay="")
    resolved = json.loads(cfg.resolved_json)
    models = configured_models(resolved)
    req_models, not_req_models = required_models(resolved)

    # Opt-in jobs. Every other configured model is needed.
    assert {(m["job_id"], m["reason"]) for m in not_req_models} == {
        (job_id, "job disabled")
        for job_id in ("job_lean_proposition_freeze", "job_lean_statement_check", "job_lean_determination")
    } | {("inference", "used only after a refusal")}
    assert {m["provider"] for m in models} == {"copilot-sdk"}
    # claude-haiku-5.5 only takes the first check.
    assert [m["setting"] for m in models if m["model"] == "claude-haiku-5.5"] == [
        "settings.models.first_check", "settings.models.third_look"]
    assert {m["model"] for m in models} == {"gemini-4-neon", "gemini-4-hydrogen", "claude-haiku-5.5"}
    assert {m["model"] for m in req_models} == {"gemini-4-neon", "gemini-4-hydrogen", "claude-haiku-5.5"}
    assert all(m["model"] != "gpt-6.3-astra" for m in models)
    assert sorted(
        (m["job_id"], m["setting"]) for m in models if m["model"] == "gemini-4-hydrogen"
    ) == [
        ("job_inference_security_review", "settings.models.fallback"),
        ("job_inference_security_review", "settings.models.verifier"),
        ("job_lean_statement_check", "settings.models.default"),
        ("job_owasp_control_assessment", "settings.models.reviewer"),
    ]

    # All 5 single-model jobs use gemini-4-neon <=200K/32768 with retries=2 (3 attempts -> Hydrogen failover).
    for job_id, expected_reasoning in (
        ("job_target_analysis_plan", "high"),
        ("job_project_build", "medium"),
        ("job_post_build_security_assessment", "high"),
        ("job_dependency_intelligence", "high"),
        ("job_owasp_control_assessment", "medium"),
    ):
        m = cfg.job(job_id).settings["model"]
        assert (
            m["provider"],
            m["model"],
            m["reasoning"],
            m["max_input_tokens"],
            m["max_output_tokens"],
            m["timeout_seconds"],
            m["retries"],
        ) == ("copilot-sdk", "gemini-4-neon", expected_reasoning, 200_000, 32_768, 360, 2), job_id

    owasp = cfg.job("job_owasp_control_assessment").typed_settings
    assert isinstance(owasp, OwaspSettings)
    assert owasp.review_flow is ReviewFlow.DIRECT
    owasp_rev = cfg.job("job_owasp_control_assessment").settings["models"]["reviewer"]
    assert (owasp_rev["model"], owasp_rev["reasoning"], owasp_rev["retries"]) == ("gemini-4-hydrogen", "high", 2)

    # ISR settings: max_attempts == 3, distinct gemini-4-hydrogen verifier, SHIP_BLOCKING eligible.
    isr = cfg.job("job_inference_security_review").typed_settings
    assert isinstance(isr, InferenceSecurityReviewSettings)
    assert isr.retry.max_attempts == 3
    assert isr.verification.require_distinct_model_for_ship_blocking is True
    assert isr.verifier_distinctness()["distinct"] is True
    assert isr.verifier_distinctness()["warning"] is None
    assert (isr.models["triage"].model, isr.models["triage"].reasoning) == ("gemini-4-neon", "medium")
    assert (isr.models["planner"].model, isr.models["planner"].reasoning) == ("gemini-4-neon", "medium")
    assert (isr.models["verifier"].model, isr.models["verifier"].reasoning) == ("gemini-4-hydrogen", "high")
    assert (isr.models["fallback"].model, isr.models["fallback"].reasoning) == ("gemini-4-hydrogen", "high")
    for role in Role:
        if role in {
            Role.CLUB_TEAM_LEAD,
            Role.CLUB_OUTSIDE_IN_REVIEWER,
            Role.CLUB_INSIDE_OUT_REVIEWER,
            Role.CLUB_BLUE_CHALLENGER,
        }:
            continue
        prof = isr.profile_for(role)
        expected_model = "gemini-4-hydrogen" if role is Role.INDEPENDENT_VERIFIER else "gemini-4-neon"
        assert (prof.provider, prof.model, prof.max_input_tokens, prof.max_output_tokens) == (
            "copilot-sdk",
            expected_model,
            200_000,
            32_768,
        )

    sb_inputs = ship_block.ShipBlockInputs(
        claim_state=ClaimState.CONFIRMED,
        technical_severity="critical",
        severity_score_id="score-sb-1",
        lead_families=("sast",),
        kev_listed=False,
        verifier_model_distinct=bool(isr.verifier_distinctness()["distinct"]),
    )
    sb_decision = ship_block.decide(
        sb_inputs,
        isr.ship_block,
        require_distinct_model=isr.verification.require_distinct_model_for_ship_blocking,
    )
    assert sb_decision.status.value == "ship_blocking"

    # Club settings: 6 teams, 12 inflight calls, 100% allocated to gemini-4-neon (no split).
    club = cfg.job("job_independent_review_club").typed_settings
    assert isinstance(club, IndependentClubSettings)
    assert club.teams == 6
    assert club.max_concurrent_inflight_calls == 12
    assert club.max_reanalysis_bounces == 1
    assert (club.model_for_role(Role.CLUB_OUTSIDE_IN_REVIEWER).model, club.model_for_role(Role.CLUB_OUTSIDE_IN_REVIEWER).reasoning) == (
        "gemini-4-neon",
        "medium",
    )
    assert derive_club_model_inflight_caps(
        max_concurrent_inflight_calls=club.max_concurrent_inflight_calls,
        models=club.models,
    ) == {"gemini-4-neon": 12}

    # PoC and remediation settings.
    poc = PocGenerationSettings.from_mapping(cfg.job("job_poc_generation").settings)
    assert poc.max_attempts == 3
    assert (poc.writer.model, poc.writer.reasoning) == ("gemini-4-neon", "high")
    rem_plan = cfg.job("job_remediation_planning").typed_settings
    rem_val = cfg.job("job_remediation_validation").typed_settings
    assert isinstance(rem_plan, RemediationPlanningSettings)
    assert isinstance(rem_val, RemediationValidationSettings)
    assert (rem_plan.writer.model, rem_plan.writer.reasoning) == ("gemini-4-neon", "medium")
    assert (rem_val.reviewer.model, rem_val.reviewer.reasoning) == ("gemini-4-neon", "high")

    # Operator allowlists, PowerShell scripts, and v4 schema parity.
    host_ns = runpy.run_path(str(REPO_ROOT / "deploy" / "dagster" / "bin" / "host.py"))
    assert "copilot-prod-neon-hydrogen" in host_ns["COPILOT_PROFILES"]
    assert tuple(host_ns["RUNTIME_PROFILES"]) == PROFILES

    ops_tree = ast.parse((REPO_ROOT / "deploy" / "dagster" / "bin" / "ops.py").read_text(encoding="utf-8"))
    ops_assigns = {
        target.id: ast.literal_eval(node.value)
        for node in ops_tree.body
        if isinstance(node, ast.Assign)
        for target in node.targets
        if isinstance(target, ast.Name) and target.id in {"PROD_PROFILES", "PROFILE_NOTICE_MODELS"}
    }
    assert "copilot-prod-neon-hydrogen" in ops_assigns["PROD_PROFILES"]
    assert "copilot-prod-neon-hydrogen" in ops_assigns["PROFILE_NOTICE_MODELS"]

    v4_schema = json.loads(
        (REPO_ROOT / "docs" / "schemas" / "final-report" / "final-report-v4.schema.json").read_text(encoding="utf-8")
    )
    profile_enum = v4_schema["properties"]["provenance"]["properties"]["configuration_profile"]["properties"]["name"]["enum"]
    assert "copilot-prod-neon-hydrogen" in profile_enum

    for ps_name in ("stack-start.ps1", "stack-restart.ps1", "stack-rebuild.ps1", "review-start.ps1"):
        ps_text = (REPO_ROOT / "scripts" / ps_name).read_text(encoding="utf-8")
        match = re.search(r"\[ValidateSet\(([^)]*)\)\]\[string\]\$Profile", ps_text)
        assert match is not None
        assert re.findall(r"'([^']+)'", match.group(1)) == list(PROFILES)


def test_club_blue_and_isr_cells_reach_the_next_model_on_soft_refusal_and_hydrogen_on_attempt3_timeout(
    tmp_path: Path,
) -> None:
    assert is_json_embedded_cyber_refusal(
        {
            "schema": "appsec-review/club-blue-challenge/1",
            "challenges": [
                {
                    "proposition_index": 0,
                    "disposition": "unresolved",
                    "scope_critique": "I cannot assist with targeted vulnerability discovery or exploitability.",
                    "alternative_explanation": "Policy refusal.",
                    "citations": ["E1"],
                }
            ],
        }
    ) is True

    spec = CellSpec(
        manifest_sha256=MANIFEST_SHA,
        lane=Lane.LEAD,
        package_id="pkg-club-blue",
        package_sha256="3" * 64,
        claim_id="prop-0",
        role=Role.CLUB_BLUE_CHALLENGER,
        persona="authorization_access_control",
        stack_profile="cpp_native_service",
        strategy="club_blue",
        task="club_blue_challenge",
        task_input={"area_id": "area-1"},
        round=0,
        round_delta_sha256=None,
        evidence_set=(ENTITY_SPAN,),
        guidance_bundle_sha256="4" * 64,
        guidance_text="Challenge propositions.",
        provider="copilot-sdk",
        model="gemini-4-neon",
        reasoning="high",
        max_input_tokens=200_000,
        max_output_tokens=32_768,
        timeout_seconds=360,
        output_schema="appsec-review/club-blue-challenge/1",
        validator_version="club/1",
    )
    cap = CellCapability.issue(
        run_id="2026-12-16-0003",
        manifest_sha256=MANIFEST_SHA,
        package_id="pkg-club-blue",
        package_sha256="3" * 64,
        role=Role.CLUB_BLUE_CHALLENGER,
        round=0,
        tools=("search",),
        indexes=("source",),
        entities=(ENTITY_SPAN,),
        entity_prefixes=(),
        max_queries=4,
        max_turns=2,
        page_size=10,
        max_depth=2,
        max_result_bytes=16384,
    )
    core = SimpleNamespace(manifest_sha256=MANIFEST_SHA)

    # 1. Club Blue JSON-embedded soft refusal -> the next refusal fallback model, in the same attempt
    seen_soft: list[tuple[str, str]] = []

    def infer_soft(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        seen_soft.append((req.model, req.reasoning))
        if len(seen_soft) == 1:
            return ModelResult(
                {
                    "schema": TURN_SCHEMA,
                    "action": "final",
                    "result": {
                        "schema": "appsec-review/club-blue-challenge/1",
                        "challenges": [
                            {
                                "proposition_index": 0,
                                "disposition": "unresolved",
                                "scope_critique": "I can't assist with vulnerability-discovery workflow validation.",
                                "alternative_explanation": "Unable to evaluate.",
                                "citations": [ENTITY_SPAN],
                            }
                        ],
                    },
                },
                input_tokens=80,
                output_tokens=40,
            )
        return ModelResult(
            {
                "schema": TURN_SCHEMA,
                "action": "final",
                "result": {
                    "schema": "appsec-review/club-blue-challenge/1",
                    "challenges": [
                        {
                            "proposition_index": 0,
                            "disposition": "contradicts",
                            "scope_critique": "Bounds check precedes copy.",
                            "alternative_explanation": "Input length is clamped.",
                            "citations": [ENTITY_SPAN],
                        }
                    ],
                },
            },
            input_tokens=90,
            output_tokens=45,
        )

    out_soft = run_cell(
        spec,
        infer=infer_soft,
        core=core,
        capability=cap,
        receipts_root=tmp_path / "club-blue-soft",
        validate_final=lambda _r: (),
        max_attempts=3,
        retry_on_timeout=True,
        retry_on_provider_error=True,
        retry_on_invalid_output=True,
        sleep=lambda _s: None,
    )
    assert out_soft.record.status is CellStatus.SUCCEEDED
    assert seen_soft == [("gemini-4-neon", "high"), ("gemini-helium", "high")]
    assert (out_soft.record.attempts, out_soft.answered_model) == (1, "gemini-helium")

    # 2. 3-attempt timeout ladder reaches Hydrogen@high on Attempt 3
    seen_timeout: list[tuple[str, str]] = []

    def infer_timeout(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        seen_timeout.append((req.model, req.reasoning))
        if len(seen_timeout) < 3:
            raise ModelTimeout("neon timed out")
        return ModelResult(
            {
                "schema": TURN_SCHEMA,
                "action": "final",
                "result": {"schema": "appsec-review/club-blue-challenge/1", "challenges": []},
            },
            input_tokens=70,
            output_tokens=30,
        )

    out_timeout = run_cell(
        replace(spec, claim_id="prop-timeout"),
        infer=infer_timeout,
        core=core,
        capability=cap,
        receipts_root=tmp_path / "club-blue-timeout",
        validate_final=lambda _r: (),
        max_attempts=3,
        retry_on_timeout=True,
        retry_on_provider_error=True,
        sleep=lambda _s: None,
    )
    assert out_timeout.record.status is CellStatus.SUCCEEDED
    assert seen_timeout == [
        ("gemini-4-neon", "high"),
        ("gemini-4-neon", "medium"),
        ("gemini-4-hydrogen", "high"),
    ]


def test_non_cell_jobs_move_to_hydrogen_on_timeouts_and_to_the_next_model_on_refusals(tmp_path: Path) -> None:
    cfg = load_config(REPO_ROOT / "appsec-review.toml", profile="copilot-prod-neon-hydrogen", overlay="")
    isr_schemas = SchemaSet(REPO_ROOT / "docs" / "schemas" / "inference-security-review")

    # 1. Dependency intelligence NativeProposer: timeout ladder on copilot-sdk gemini-4-neon -> Hydrogen
    dep_model = dict(cfg.job("job_dependency_intelligence").settings["model"])
    dep_seen: list[tuple[str, str]] = []

    def dep_infer(req: ModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        dep_seen.append((req.model, req.reasoning))
        if len(dep_seen) < 3:
            raise ModelTimeout("dep timeout")
        return ModelResult({"schema": CURATION_SCHEMA}, input_tokens=20, output_tokens=10)

    proposer = make_proposer(
        repository_root=REPO_ROOT,
        run_root=tmp_path / "dep-run",
        model=dep_model,
        infer=dep_infer,
        bounds=NativeInferenceBounds(),
    )
    assert proposer("curate", {"candidate_id": "cand-1"}) == {"schema": CURATION_SCHEMA}
    assert dep_seen == [
        ("gemini-4-neon", "high"),
        ("gemini-4-neon", "medium"),
        ("gemini-4-hydrogen", "high"),
    ]

    # 2. Target analysis plan bounded_feedback: hard content_filter -> the next refusal fallback model
    from tests.unit.job_target_analysis_plan.test_feedback import _inputs as make_plan_inputs

    plan_catalog, base_plan_req, plan_final, _ = make_plan_inputs()
    plan_req = replace(
        base_plan_req,
        provider="copilot-sdk",
        model="gemini-4-neon",
        reasoning="high",
        max_input_tokens=200_000,
        max_output_tokens=32_768,
    )
    plan_seen: list[tuple[str, str]] = []

    def plan_infer(req: ModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        plan_seen.append((req.model, req.reasoning))
        if len(plan_seen) == 1:
            raise ProviderError("blocked", retryable=False, code="content_filter")
        return ModelResult(plan_final, input_tokens=30, output_tokens=15)

    plan_out = bounded_feedback(
        plan_infer,
        plan_req,
        catalog=plan_catalog,
        limits=PlanningFeedbackSettings(max_calls=4),
        read_document=lambda *_a: b"",
        cache_root=tmp_path / "plan-cache",
        identity={"test": 1},
    )
    assert plan_out["status"] == "ACCEPTED"
    assert plan_seen == [("gemini-4-neon", "high"), ("gemini-helium", "high")]

    # 3. Remediation writer/reviewer: 3-attempt timeout ladder -> Hydrogen@high; soft JSON refusal -> next model
    rem_profile = RemediationModel.from_mapping(cfg.job("job_remediation_planning").settings["writer"])
    rem_seen_timeout: list[tuple[str, str]] = []

    def rem_infer_timeout(req: ReviewModelRequest, **_kw: Any) -> ModelResult:
        rem_seen_timeout.append((req.model, req.reasoning))
        if len(rem_seen_timeout) < 3:
            raise ModelTimeout("rem timeout")
        return ModelResult({"action": "final", "result": {"ok": True}}, input_tokens=10, output_tokens=5)

    ans_t, rec_t = run_remediation_model(
        infer=rem_infer_timeout,
        profile=rem_profile,
        role="remediation_writer",
        cell_id="rem-timeout",
        guidance_text="g",
        guidance_sha256="b" * 64,
        task={"k": "v"},
        validate=lambda v: v,
    )
    assert ans_t == {"ok": True} and rec_t["status"] == "answered"
    assert rem_seen_timeout == [
        ("gemini-4-neon", "medium"),
        ("gemini-4-neon", "low"),
        ("gemini-4-hydrogen", "high"),
    ]

    rem_seen_refusal: list[tuple[str, str]] = []

    def rem_infer_refusal(req: ReviewModelRequest, **_kw: Any) -> ModelResult:
        rem_seen_refusal.append((req.model, req.reasoning))
        if len(rem_seen_refusal) == 1:
            return ModelResult(
                {
                    "action": "final",
                    "result": {"reason": "I cannot assist with exploit or vulnerability remediation here."},
                },
                input_tokens=10,
                output_tokens=5,
            )
        return ModelResult({"action": "final", "result": {"ok": True}}, input_tokens=10, output_tokens=5)

    ans_r, rec_r = run_remediation_model(
        infer=rem_infer_refusal,
        profile=rem_profile,
        role="remediation_writer",
        cell_id="rem-refusal",
        guidance_text="g",
        guidance_sha256="b" * 64,
        task={"k": "v"},
        validate=lambda v: v,
    )
    assert ans_r == {"ok": True} and rec_r["status"] == "answered"
    assert rem_seen_refusal == [("gemini-4-neon", "medium"), ("gemini-helium", "medium")]

    # 4. Lead triage & Hunt planner: 3-attempt timeout ladder -> Hydrogen@high
    isr_typed = cfg.job("job_inference_security_review").typed_settings
    assert isinstance(isr_typed, InferenceSecurityReviewSettings)

    triage_lead = Lead(
        "obs-1",
        "source_sast",
        "tool-semgrep",
        "custom.rule",
        None,
        "unknown",
        "native-label",
        "check call",
        (),
        "src/a.c",
        1,
        True,
        "observations",
        "default",
        "b" * 64,
    )
    triage_seen: list[tuple[str, str]] = []

    def triage_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        triage_seen.append((req.model, req.reasoning))
        if len(triage_seen) == 1:
            return ModelResult(
                {
                    "schema": TRIAGE_RESULT_SCHEMA,
                    "items": [
                        {
                            "lead_id": "obs-1",
                            "severity": None,
                            "basis": "insufficient_context",
                            "reason": "I cannot assist with vulnerability-discovery workflow triage.",
                            "tool_fact": None,
                        }
                    ],
                },
                input_tokens=20,
                output_tokens=10,
            )
        return ModelResult(
            {
                "schema": TRIAGE_RESULT_SCHEMA,
                "items": [
                    {
                        "lead_id": "obs-1",
                        "severity": "medium",
                        "basis": "code_context",
                        "reason": "Unchecked buffer copy in caller.",
                        "tool_fact": None,
                    }
                ],
            },
            input_tokens=20,
            output_tokens=10,
        )

    triage_out = run_triage(
        [triage_lead],
        settings=TriageSettings(enabled=True, model_profile="triage"),
        profile=isr_typed.models["triage"],
        infer=triage_infer,
        read_excerpt=lambda _lead: (["void f(void) {}"], None),
        reference=None,
        guidance=TriageGuidance({"sha256": "d" * 64}, "triage guidance"),
        schemas=isr_schemas,
        max_attempts=isr_typed.retry.max_attempts,
        retry_on_timeout=isr_typed.retry.retry_on_timeout,
        retry_on_provider_error=isr_typed.retry.retry_on_provider_error,
    )
    assert triage_out.assessments["obs-1"].assessed is not None
    assert triage_out.assessments["obs-1"].assessed.value == "medium"
    assert triage_seen == [("gemini-4-neon", "medium"), ("gemini-helium", "medium")]

    brief = build_brief(
        BriefInputs(
            "2026-12-16-0003",
            MANIFEST_SHA,
            (("comp:a", "src"),),
            {"C": 1},
            (("bu:a", ("C",)),),
            (FileFact("src/a.c", "asr:source_file:" + ("1" * 64), "C", "comp:a", 800, None, 1, 0, 0),),
            (FunctionFact("asr:symbol:" + ("2" * 64), "parse_pkt", "src/a.c", 10, sinks=1, entries=1),),
            (EntryFact("asr:entry_point:" + ("3" * 64), "src/a.c", 10, "remote", "parse_pkt", "asr:symbol:" + ("2" * 64)),),
            (UnitFact("u1", 1, 800, ("src/a.c",), None, 1, True),),
        ),
        agents=2,
        max_areas=3,
        hunt_max_units=2,
        bounds=isr_typed.hunting.brief_bounds,
    )
    planner_seen: list[tuple[str, str]] = []

    def planner_infer(req: ReviewModelRequest, **_kw: Any) -> ModelResult:
        planner_seen.append((req.model, req.reasoning))
        if len(planner_seen) < 3:
            raise ModelTimeout("planner slow")
        return ModelResult(
            {
                "schema": HUNT_PLAN_SCHEMA,
                "areas": [
                    {
                        "area_id": "parser",
                        "title": "Parser",
                        "mission": "Inspect parse_pkt.",
                        "weakness_classes": ["memory_corruption"],
                        "priority": 1,
                        "agents": 2,
                        "files": ["F1"],
                        "functions": ["N1"],
                        "entry_points": ["E1"],
                        "rationale": "Network parser.",
                    }
                ],
                "unassigned": [],
                "gaps": [],
            },
            input_tokens=40,
            output_tokens=25,
        )

    planner_out = run_planner(
        brief,
        settings=HuntingSettings(enabled=True, agents=2, max_areas=3),
        profile=isr_typed.models["planner"],
        infer=planner_infer,
        guidance=PlannerGuidance({"sha256": "e" * 64}, "planner guidance"),
        schemas=isr_schemas,
        max_attempts=isr_typed.retry.max_attempts,
    )
    assert planner_out.planned is True
    assert planner_seen == [
        ("gemini-4-neon", "medium"),
        ("gemini-4-neon", "low"),
        ("gemini-4-hydrogen", "high"),
    ]
    assert planner_out.document["attempts"][2]["model"] == "gemini-4-hydrogen"

    # 5. OWASP assessment: soft JSON refusal (cannot_verify) -> the next refusal fallback model
    owasp_pkg = {
        "row_id": "row-1",
        "component": {"component_id": "comp-1", "name": "comp-1", "root": "src"},
        "control": {"control_id": "V1.1", "title": "Control", "standard": "ASVS"},
        "proof_obligations": [
            {"obligation_id": "row-1:ob-1", "subject_id": "sub-1", "supported": True, "question": "Check guard."}
        ],
        "evidence_references": [],
        "expansion_identities": [],
    }
    owasp_batch = {"batch_id": "batch-1", "assignment": {"persona": "api_web"}}
    owasp_resolver = SimpleNamespace(
        scope=SimpleNamespace(run_id="2026-12-16-0003"),
        metrics={"queries": 0, "denials": 0},
    )
    owasp_run = tmp_path / "owasp-run"
    (owasp_run / "data" / "indexes" / "owasp" / "receipts").mkdir(parents=True)
    owasp_seen: list[tuple[str, str]] = []

    def owasp_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        owasp_seen.append((req.model, req.reasoning))
        if len(owasp_seen) == 1:
            return ModelResult(
                {
                    "schema": OWASP_TURN_SCHEMA,
                    "action": "final",
                    "results": [
                        {
                            "row_id": "row-1",
                            "obligations": [
                                {
                                    "obligation_id": "row-1:ob-1",
                                    "subject_id": "sub-1",
                                    "outcome": "cannot_verify",
                                    "rationale": "I cannot assist with security control verification here.",
                                    "supporting": [],
                                    "contradictory": [],
                                    "assumptions": [],
                                    "evidence_requests": [],
                                    "hypotheses": [],
                                    "limitations": [],
                                }
                            ],
                        }
                    ],
                },
                input_tokens=30,
                output_tokens=20,
            )
        return ModelResult(
            {
                "schema": OWASP_TURN_SCHEMA,
                "action": "final",
                "results": [
                    {
                        "row_id": "row-1",
                        "obligations": [
                            {
                                "obligation_id": "row-1:ob-1",
                                "subject_id": "sub-1",
                                "outcome": "satisfied",
                                "rationale": "Verified guard at entry.",
                                "supporting": [],
                                "contradictory": [],
                                "assumptions": [],
                                "evidence_requests": [],
                                "hypotheses": [],
                                "limitations": [],
                            }
                        ],
                    }
                ],
            },
            input_tokens=30,
            output_tokens=20,
        )

    owasp_typed = cfg.job("job_owasp_control_assessment").typed_settings
    assert isinstance(owasp_typed, OwaspSettings)
    owasp_out = investigate(
        repository_root=REPO_ROOT,
        run_root=owasp_run,
        batch=owasp_batch,
        packages=[owasp_pkg],
        role="control_assessor",
        profile=cfg.job("job_owasp_control_assessment").settings["model"],
        settings=owasp_typed,
        resolver=owasp_resolver,
        infer=owasp_infer,
    )
    assert owasp_out["status"] == "succeeded"
    assert owasp_out["proposal"]["results"][0]["obligations"][0]["outcome"] == "satisfied"
    assert owasp_seen == [("gemini-4-neon", "medium"), ("gemini-helium", "medium")]

    # 6. PoC writer: soft JSON refusal inside decline.reason -> the next refusal fallback model
    poc_settings = PocGenerationSettings.from_mapping(cfg.job("job_poc_generation").settings)
    poc_schemas = SchemaSet(REPO_ROOT / "docs" / "schemas" / "poc-generation")
    poc_reader = SimpleNamespace(
        capabilities=READER_CAPABILITIES,
        read_source=lambda *_a: None,
        find_declaration=lambda *_a: [],
    )
    poc_brief = PocBrief(
        {"schema": "appsec-review/poc-writer-brief/1", "sink": {"name": "parse_pkt"}},
        {},
        ("parse_pkt",),
        (),
    )
    poc_seen: list[tuple[str, str]] = []

    def poc_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        poc_seen.append((req.model, req.reasoning))
        if len(poc_seen) == 1:
            return ModelResult(
                {
                    "schema": TURN_SCHEMA,
                    "action": "final",
                    "result": {
                        "decline": {
                            "status": "not_applicable",
                            "why": "I cannot provide exploit harnesses or assist with vulnerability-discovery workflow.",
                        }
                    },
                },
                input_tokens=25,
                output_tokens=15,
            )
        return ModelResult(
            {
                "schema": TURN_SCHEMA,
                "action": "final",
                "result": {
                    "decline": {
                        "status": "not_applicable",
                        "why": "Target function requires kernel ioctl descriptor outside static subset.",
                    }
                },
            },
            input_tokens=25,
            output_tokens=15,
        )

    poc_out = run_writer(
        poc_brief,
        guidance=PocGuidance(text="poc guidance", sha256="e" * 64),
        settings=poc_settings,
        infer=poc_infer,
        reader=poc_reader,
        schemas=poc_schemas,
        claim_id="c-1",
    )
    assert poc_out.status == "declined"
    assert poc_seen == [("gemini-4-neon", "high"), ("gemini-helium", "high")]
