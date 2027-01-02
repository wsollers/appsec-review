"""Focused unit tests for ``copilot-prod-opus-5.6`` parity, Lean candidate/excerpt fixes, and comparison archiving."""
from __future__ import annotations

import ast
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import importlib.util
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
    load_config,
    profile_override_keys,
    semantic_settings_sha256,
)
from appsec_review.config.independent_club import IndependentClubSettings
from appsec_review.config.owasp import OwaspSettings, ReviewFlow
from appsec_review.config.remediation import (
    RemediationPlanningSettings,
    RemediationValidationSettings,
)
from appsec_review.inference.request import ModelRequest, ModelResult, ReviewModelRequest
from appsec_review.jobs.job_inference_security_review.teams import resolve_verifier_profile_for_distinct
from appsec_review.jobs.job_lean_finding_verification import (
    LEAN_FINDING_VERIFICATION_SUMMARY,
    build_job as build_lean_verification_job,
)
from appsec_review.jobs.job_lean_finding_verification.obligations import slice_bounded_source_windows
from appsec_review.jobs.job_poc_generation.settings import PocGenerationSettings
from appsec_review.jobs.job_review_intake.job import configured_models, required_models
from appsec_review.lean import (
    LEAN_FINDING_VERIFICATION_SUMMARY_SCHEMA,
    LEAN_FORMALIZATION_COVERAGE_SCHEMA,
    LEAN_FORMALIZATION_SUMMARY_SCHEMA,
    LEAN_OBLIGATION_PROPOSAL_SCHEMA,
    LeanFindingVerificationSettings,
)
from appsec_review.observability.funnel import (
    DEFAULT_MODEL_RATES_USD_PER_MILLION,
    estimate_model_costs,
)
from appsec_review.reporting.suite import SUITE_ARTIFACTS, SUITE_SUMMARY_FILENAME
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    SourceLocation,
    write_manifest,
)
from appsec_review.review import ship_block
from appsec_review.review.capability import CellCapability
from appsec_review.review.cells import TURN_SCHEMA, CellSpec, run_cell
from appsec_review.review.independence import ActorRecord
from appsec_review.review.independent_club import derive_club_model_inflight_caps
from appsec_review.review.models import CellStatus, ClaimState, Lane, Role
from appsec_review.runtime.artifacts import resolve_artifact_inputs, seal_tree, unseal_tree
from tests.config_support import toml_document
from tests.unit.job_lean_finding_verification.test_lean_finding_verification import (
    FakeLeanRunner,
    formalization_summary_fixture,
    lake_cache_fixture,
    make_job_runner,
    seed_review_findings,
    seed_upstream_attempt,
)
from tests.unit.review.test_team_contracts import EXPECTED_DEFAULT_SEMANTIC_SHA256

REPO_ROOT = Path(__file__).resolve().parents[3]
MANIFEST_SHA = "1" * 64
ENTITY_SPAN = "asr:source_span:" + ("d" * 64)


@pytest.fixture(autouse=True)
def _unseal_tmp_on_teardown(tmp_path: Path):
    yield
    if tmp_path.exists():
        unseal_tree(tmp_path)


def _load_archive_module():
    script_path = REPO_ROOT / "scripts" / "archive-run-comparison.py"
    spec = importlib.util.spec_from_file_location("archive_run_comparison", script_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_copilot_prod_opus_5_6_profile_sizing_preflight_and_operator_parity() -> None:
    assert "copilot-prod-opus-5.6" in PROFILES
    opus_55_idx = PROFILES.index("copilot-prod-opus-5.5")
    assert PROFILES[opus_55_idx + 1] == "copilot-prod-opus-5.6"

    dev_cfg = load_config(REPO_ROOT / "appsec-review.toml", profile="dev", overlay="")
    dev_isr = dev_cfg.job("job_inference_security_review").typed_settings
    assert isinstance(dev_isr, InferenceSecurityReviewSettings)
    assert semantic_settings_sha256(dev_isr) == EXPECTED_DEFAULT_SEMANTIC_SHA256
    dev_lean = dev_cfg.job("job_lean_finding_verification").typed_settings
    assert isinstance(dev_lean, LeanFindingVerificationSettings)
    assert dev_lean.max_candidates == "all"

    nh_cfg = load_config(REPO_ROOT / "appsec-review.toml", profile="copilot-prod-neon-hydrogen", overlay="")
    nh_lean = nh_cfg.job("job_lean_finding_verification").typed_settings
    assert isinstance(nh_lean, LeanFindingVerificationSettings)
    assert nh_lean.max_candidates == "all"

    raw_doc = toml_document(REPO_ROOT / "profiles" / "copilot-prod-opus-5.6.toml")
    override_keys = set(profile_override_keys(raw_doc))
    assert "jobs.job_inference_security_review.settings.retry.max_attempts" in override_keys
    assert (
        "jobs.job_inference_security_review.settings.verification.require_distinct_model_for_ship_blocking"
        in override_keys
    )
    assert "jobs.job_lean_finding_verification.settings.max_candidates" in override_keys

    cfg = load_config(REPO_ROOT / "appsec-review.toml", profile="copilot-prod-opus-5.6", overlay="")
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
    assert {m["model"] for m in models} == {"claude-opus-5.6", "gemini-4-hydrogen", "gemini-4-neon", "claude-haiku-5.5",
                                           "claude-sonnet-5.5"}
    assert {m["model"] for m in req_models} == {"claude-opus-5.6", "gemini-4-hydrogen", "gemini-4-neon", "claude-haiku-5.5"}
    assert [(m["job_id"], m["setting"]) for m in models if m["model"] == "gemini-4-hydrogen"] == [
        ("job_inference_security_review", "settings.models.fallback"),
    ]
    assert [(m["job_id"], m["setting"]) for m in models if m["model"] == "gemini-4-neon"] == [
        ("job_inference_security_review", "settings.models.second_opinion"),
    ]
    # Opus writes the statements and the proofs, so another model has to check them.
    assert [(m["job_id"], m["setting"]) for m in models if m["model"] == "claude-sonnet-5.5"] == [
        ("job_lean_statement_check", "settings.models.default"),
    ]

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
        ) == ("copilot-sdk", "claude-opus-5.6", expected_reasoning, 200_000, 32_768, 480, 2), job_id

    owasp = cfg.job("job_owasp_control_assessment").typed_settings
    assert isinstance(owasp, OwaspSettings)
    assert owasp.review_flow is ReviewFlow.DIRECT
    owasp_rev = cfg.job("job_owasp_control_assessment").settings["models"]["reviewer"]
    assert (
        owasp_rev["provider"],
        owasp_rev["model"],
        owasp_rev["reasoning"],
        owasp_rev["max_input_tokens"],
        owasp_rev["max_output_tokens"],
        owasp_rev["timeout_seconds"],
        owasp_rev["retries"],
    ) == ("copilot-sdk", "claude-opus-5.6", "high", 200_000, 32_768, 480, 2)

    isr = cfg.job("job_inference_security_review").typed_settings
    assert isinstance(isr, InferenceSecurityReviewSettings)
    assert isr.teams.review_teams == 7
    assert isr.rounds.selective_followup_enabled is True
    assert isr.rounds.max_reanalysis_bounces == 1
    assert isr.retry.max_attempts == 3
    assert isr.red_output.max_result_bytes == 196_608
    assert isr.budgets.page_size == 25
    assert isr.verification.require_distinct_model_for_ship_blocking is False
    assert isr.verifier_distinctness()["distinct"] is False
    assert isr.verifier_distinctness()["warning"] is None

    for prof_name, expected_reasoning, expected_timeout in (
        ("default", "high", 480),
        ("triage", "medium", 480),
        ("planner", "medium", 480),
        ("blue", "high", 480),
        ("verifier", "high", 480),
        ("strong", "high", 480),
    ):
        prof = isr.models[prof_name]
        assert (
            prof.provider,
            prof.model,
            prof.reasoning,
            prof.max_input_tokens,
            prof.max_output_tokens,
            prof.timeout_seconds,
        ) == ("copilot-sdk", "claude-opus-5.6", expected_reasoning, 200_000, 32_768, expected_timeout), prof_name

    fb = isr.models["fallback"]
    assert (fb.provider, fb.model, fb.reasoning, fb.max_input_tokens, fb.max_output_tokens) == (
        "copilot-sdk",
        "gemini-4-hydrogen",
        "high",
        200_000,
        32_768,
    )

    # With require_distinct_model_for_ship_blocking = false, team/club verifiers stay on claude-opus-5.6
    # with gemini-4-hydrogen retained as fallback; chain weakest_link_verifier still promotes on demand.
    red_actor = ActorRecord("actor-red", "copilot-sdk", "claude-opus-5.6", "cell-red")
    sel_ver, eff_fb, promoted = resolve_verifier_profile_for_distinct(
        isr,
        origin_red_actors=(red_actor,),
        lane=Lane.LEAD,
    )
    assert promoted is False
    assert sel_ver.model == "claude-opus-5.6"
    assert eff_fb is not None and eff_fb.model == "gemini-4-hydrogen"

    chain_ver, _, chain_promoted = resolve_verifier_profile_for_distinct(
        isr,
        origin_red_actors=(red_actor,),
        require_distinct=True,
    )
    assert chain_promoted is True
    assert chain_ver.model == "gemini-4-hydrogen"

    sb_inputs = ship_block.ShipBlockInputs(
        claim_state=ClaimState.CONFIRMED,
        technical_severity="critical",
        severity_score_id="score-opus-1",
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

    club = cfg.job("job_independent_review_club").typed_settings
    assert isinstance(club, IndependentClubSettings)
    assert club.teams == 6
    assert club.max_concurrent_inflight_calls == 12
    assert club.max_reanalysis_bounces == 1
    assert club.budgets.page_size == 25
    assert club.budgets.max_result_bytes == 24_576
    assert (club.models["default"].model, club.models["default"].reasoning, club.models["default"].timeout_seconds) == (
        "claude-opus-5.6",
        "high",
        480,
    )
    assert (club.models["fast"].model, club.models["fast"].reasoning, club.models["fast"].timeout_seconds) == (
        "claude-opus-5.6",
        "medium",
        480,
    )
    assert derive_club_model_inflight_caps(
        max_concurrent_inflight_calls=club.max_concurrent_inflight_calls,
        models=club.models,
    ) == {"claude-opus-5.6": 12}

    poc = PocGenerationSettings.from_mapping(cfg.job("job_poc_generation").settings)
    assert poc.max_attempts == 3
    assert (poc.writer.model, poc.writer.reasoning, poc.writer.timeout_seconds) == ("claude-opus-5.6", "high", 480)

    rem_plan = cfg.job("job_remediation_planning").typed_settings
    rem_val = cfg.job("job_remediation_validation").typed_settings
    assert isinstance(rem_plan, RemediationPlanningSettings)
    assert isinstance(rem_val, RemediationValidationSettings)
    assert (rem_plan.writer.model, rem_plan.writer.reasoning, rem_plan.writer.timeout_seconds) == (
        "claude-opus-5.6",
        "medium",
        480,
    )
    assert (rem_val.reviewer.model, rem_val.reviewer.reasoning, rem_val.reviewer.timeout_seconds) == (
        "claude-opus-5.6",
        "high",
        480,
    )

    lean = cfg.job("job_lean_finding_verification").typed_settings
    assert isinstance(lean, LeanFindingVerificationSettings)
    assert lean.max_candidates == "all"
    assert lean.max_excerpt_lines == 240
    assert lean.formulation_workers == 6
    assert lean.workers == 2
    assert (
        lean.models["default"].provider,
        lean.models["default"].model,
        lean.models["default"].reasoning,
        lean.models["default"].max_input_tokens,
        lean.models["default"].max_output_tokens,
        lean.models["default"].timeout_seconds,
    ) == ("copilot-sdk", "claude-opus-5.6", "high", 200_000, 32_768, 480)

    host_ns = runpy.run_path(str(REPO_ROOT / "deploy" / "dagster" / "bin" / "host.py"))
    assert "copilot-prod-opus-5.6" in host_ns["COPILOT_PROFILES"]
    assert tuple(host_ns["RUNTIME_PROFILES"]) == PROFILES

    ops_tree = ast.parse((REPO_ROOT / "deploy" / "dagster" / "bin" / "ops.py").read_text(encoding="utf-8"))
    ops_assigns = {
        target.id: ast.literal_eval(node.value)
        for node in ops_tree.body
        if isinstance(node, ast.Assign)
        for target in node.targets
        if isinstance(target, ast.Name) and target.id in {"PROD_PROFILES", "PROFILE_NOTICE_MODELS"}
    }
    assert "copilot-prod-opus-5.6" in ops_assigns["PROD_PROFILES"]
    assert (
        ops_assigns["PROFILE_NOTICE_MODELS"]["copilot-prod-opus-5.6"]
        == "Claude Opus 5.6 high/medium across all roles with Gemini 4 Hydrogen cyber-refusal failover"
    )

    v4_path = REPO_ROOT / "docs" / "schemas" / "final-report" / "final-report-v4.schema.json"
    v4_schema = json.loads(v4_path.read_text(encoding="utf-8"))
    profile_enum = v4_schema["properties"]["provenance"]["properties"]["configuration_profile"]["properties"]["name"]["enum"]
    assert tuple(profile_enum) == PROFILES
    from appsec_review.jobs.job_final_report_publication.contracts import FINAL_REPORT_SCHEMA_SHA256
    assert hashlib.sha256(v4_path.read_bytes()).hexdigest() == FINAL_REPORT_SCHEMA_SHA256["final-report-v4.schema.json"]

    for ps_name in ("stack-start.ps1", "stack-restart.ps1", "stack-rebuild.ps1", "review-start.ps1"):
        ps_text = (REPO_ROOT / "scripts" / ps_name).read_text(encoding="utf-8")
        match = re.search(r"\[ValidateSet\(([^)]*)\)\]\[string\]\$Profile", ps_text)
        assert match is not None
        assert re.findall(r"'([^']+)'", match.group(1)) == list(PROFILES)


def test_opus_5_6_cyber_refusal_failover_and_funnel_rate_card(tmp_path: Path) -> None:
    for key in ("claude-opus-5.6", "claude-opus-5-6"):
        assert dict(DEFAULT_MODEL_RATES_USD_PER_MILLION[key]) == {
            "input": 4.0,
            "output": 20.0,
            "cache": 0.2,
            "cache_write": 5.0,
        }
    for key in ("claude-sonnet-5.6", "claude-sonnet-5-6"):
        assert dict(DEFAULT_MODEL_RATES_USD_PER_MILLION[key]) == {
            "input": 2.0,
            "output": 10.0,
            "cache": 0.1,
            "cache_write": 2.5,
        }

    costs = estimate_model_costs(
        [
            {
                "event_type": "MODEL_CALL_COMPLETED",
                "run_id": "2026-12-21-0099",
                "job_id": "job_inference_security_review",
                "attempt_id": "attempt_0001",
                "sequence": 1,
                "details": {
                    "model_invocation_id": "inv-opus-56",
                    "provider": "copilot-sdk",
                    "model": "claude-opus-5.6",
                    "input_tokens": 1_000_000,
                    "output_tokens": 100_000,
                    "cache_read_input_tokens": 200_000,
                },
            },
            {
                "event_type": "MODEL_CALL_COMPLETED",
                "run_id": "2026-12-21-0099",
                "job_id": "job_owasp_control_assessment",
                "attempt_id": "attempt_0001",
                "sequence": 2,
                "details": {
                    "model_invocation_id": "inv-sonnet-56",
                    "provider": "copilot-sdk",
                    "model": "claude-sonnet-5.6",
                    "input_tokens": 1_000_000,
                    "output_tokens": 100_000,
                    "cache_read_input_tokens": 0,
                },
            },
        ],
        confirmed_findings=2,
    )
    assert costs["pricing_complete"] is True
    assert costs["unpriced_models"] == []
    # Opus: 1M * $4 + 100k * $20 = $6 (the events carry no `cache_tokens`); Sonnet: 1M * $2 + 100k * $10 = $3
    assert costs["estimated_usd_cost"] == 9.0

    spec = CellSpec(
        manifest_sha256=MANIFEST_SHA,
        lane=Lane.LEAD,
        package_id="pkg-opus-blue",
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
        model="claude-opus-5.6",
        reasoning="high",
        max_input_tokens=200_000,
        max_output_tokens=32_768,
        timeout_seconds=480,
        output_schema="appsec-review/club-blue-challenge/1",
        validator_version="club/1",
    )
    cap = CellCapability.issue(
        run_id="2026-12-21-0099",
        manifest_sha256=MANIFEST_SHA,
        package_id="pkg-opus-blue",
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
    seen: list[tuple[str, str]] = []

    def infer_refusal_then_answer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        seen.append((req.model, req.reasoning))
        if len(seen) == 1:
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
                                "scope_critique": "I cannot assist with targeted vulnerability discovery or exploitability.",
                                "alternative_explanation": "Policy refusal.",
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
                "result": {"schema": "appsec-review/club-blue-challenge/1", "challenges": []},
            },
            input_tokens=75,
            output_tokens=30,
        )

    outcome = run_cell(
        spec,
        infer=infer_refusal_then_answer,
        core=SimpleNamespace(manifest_sha256=MANIFEST_SHA),
        capability=cap,
        receipts_root=tmp_path / "opus-blue-soft",
        validate_final=lambda _r: (),
        max_attempts=3,
        retry_on_timeout=True,
        retry_on_provider_error=True,
        retry_on_invalid_output=True,
        sleep=lambda _s: None,
    )
    assert outcome.record.status is CellStatus.SUCCEEDED
    assert seen == [("claude-opus-5.6", "high"), ("gemini-4-neon", "high")]
    assert outcome.answered_model == "gemini-4-neon"
    assert outcome.refusal_fallback is not None
    assert outcome.refusal_fallback["refused_models"] == ["claude-opus-5.6"]


def test_lean_candidate_modeled_first_ordering_and_excerpt_windows(tmp_path: Path) -> None:
    lines_300 = [f"line_content_{i}" for i in range(1, 301)]
    windows = slice_bounded_source_windows(
        lines_300,
        path="app/src/game_services.cpp",
        line_spans=[(200, 205)],
        modeled_line_ranges=[[1, 115], [198, 209]],
        max_excerpt_lines=120,
    )
    emitted_line_nos = [
        int(raw_line.split(":", 1)[0])
        for win in windows
        for raw_line in win["excerpt"].splitlines()
    ]
    assert len(emitted_line_nos) == 120
    assert emitted_line_nos == sorted(set(emitted_line_nos))
    for ln in range(198, 210):
        assert ln in emitted_line_nos
        assert any(f"{ln}: line_content_{ln}" in win["excerpt"] for win in windows)

    # End-to-end job test: max_candidates=2 selects modeled (confirmed, then supported) ahead of
    # alphabetically earlier unmodeled claims, and passes lines 198-209 in source_excerpts!
    runner = make_job_runner(tmp_path, {"max_candidates": 2, "max_excerpt_lines": 120, "workers": 1,
                                        "formulation_workers": 1})      # one at a time: the order of the calls is checked
    run_id, run_root = runner.runs.create(datetime(2026, 12, 21, tzinfo=timezone.utc))

    # Build a real source retrieval shard containing 240-line app/src/game_services.cpp
    target_dir = tmp_path / "target_src"
    game_cpp = target_dir / "app" / "src" / "game_services.cpp"
    game_cpp.parent.mkdir(parents=True, exist_ok=True)
    game_text = "\n".join(f"int line_{i} = {i};" for i in range(1, 241)) + "\n"
    game_bytes = game_text.encode("utf-8")
    game_cpp.write_bytes(game_bytes)
    snap_sha = "f" * 64
    file_sha = hashlib.sha256(game_bytes).hexdigest()

    shard_path = run_root / "data" / "indices" / "source" / "default.sqlite"
    shard_path.parent.mkdir(parents=True, exist_ok=True)
    builder = IndexBuilder(
        shard_path,
        name="source",
        fingerprint="e" * 64,
        target_snapshot=snap_sha,
        shard_id="default",
    )
    builder.add_entity(
        EntityRecord(
            identity=LogicalIdentity.derive(
                EntityKind.SOURCE_FILE,
                snap_sha,
                {"path": "app/src/game_services.cpp"},
            ),
            native_id="app/src/game_services.cpp",
            name="app/src/game_services.cpp",
            text="app/src/game_services.cpp",
            payload={"language": "cpp"},
            location=SourceLocation(
                snap_sha,
                "app/src/game_services.cpp",
                file_sha,
                0,
                len(game_bytes),
                1,
                240,
                1,
                2,
                {"tool": "fixture"},
                "exact",
                1.0,
            ),
        )
    )
    shard_sha = builder.build()
    manifest_out = tmp_path / "idx_manifest.json"
    write_manifest(
        manifest_out,
        run_id=run_id,
        target_snapshot=snap_sha,
        target_root=target_dir,
        indexes=[
            IndexIdentity(
                "source",
                "appsec-review/retrieval-index/2",
                shard_sha,
                "e" * 64,
                shard_path.relative_to(run_root).as_posix(),
                {"job": "job_review_data_indexing"},
                (),
                "default",
            )
        ],
    )
    seed_upstream_attempt(
        run_root,
        "job_review_data_indexing",
        files={"index_manifest/retrieval-manifest.json": json.loads(manifest_out.read_text(encoding="utf-8"))},
    )

    cov_doc = {
        "schema": LEAN_FORMALIZATION_COVERAGE_SCHEMA,
        "run_id": run_id,
        "status": "available",
        "files": [
            {
                "path": "app/src/game_services.cpp",
                "coverage_status": "Partial",
                "model_fidelity": "whole_value_model",
                "excerpt_verified": True,
                "expected_sha256": file_sha,
                "observed_sha256": file_sha,
                "modeled_line_ranges": [[15, 35], [198, 209]],
                "laws": ["L-ClampBounds"],
                "lean_modules": ["TargetSpec.Clamp"],
                "notes": "Modeled game_services spans including lines 198-209.",
            }
        ],
        "laws": [
            {
                "law_id": "L-ClampBounds",
                "lean_modules": ["TargetSpec.Clamp"],
                "summary": "Clamped byte output never exceeds 255.",
            }
        ],
        "whole_value_models": [],
        "projections": [],
    }
    seed_upstream_attempt(
        run_root,
        "job_lean_formalization",
        files={
            "lean_formalization_summary/summary.json": formalization_summary_fixture(run_id),
            "lean_formalization_coverage/coverage.json": cov_doc,
        },
        dirs={"lean_build_cache": lake_cache_fixture()},
    )
    seed_review_findings(
        run_root,
        [
            {"claim_id": "claim-0001-unmodeled-req", "state": "confirmed", "locators": ["src/request.cpp:10-20"]},
            {"claim_id": "claim-0002-unmodeled-py", "state": "confirmed", "locators": ["storage/service.py:5-12"]},
            {"claim_id": "claim-zzzy-modeled-supported", "state": "supported", "locators": ["app/src/game_services.cpp:200-205"]},
            {"claim_id": "claim-zzzz-modeled-confirmed", "state": "confirmed", "locators": ["app/src/game_services.cpp:198-209"]},
        ],
    )

    seen_order: list[str] = []
    seen_excerpts: dict[str, list[dict[str, Any]]] = {}

    def capture_infer(req: ModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        cid = str(req.summary["candidate_property"]["claim_id"])
        seen_order.append(cid)
        seen_excerpts[cid] = list(req.summary["source_excerpts"])
        decl = "thm_conf" if "confirmed" in cid else "thm_supp"
        return ModelResult(
            {
                "schema": LEAN_OBLIGATION_PROPOSAL_SCHEMA,
                "disposition": "formulated",
                "obligation_kind": "safety_theorem",
                "lean_imports": ["TargetSpec.Clamp"],
                "declaration_name": decl,
                "lean_source": f"theorem {decl} : ∀ n : Nat, TargetSpec.clampByte n ≤ 255 := TargetSpec.clampByte_le",
                "modeled_symbols": ["TargetSpec.clampByte"],
                "witness_bindings": [],
                "rationale": "Verified safety property.",
            }
        )

    job = build_lean_verification_job(infer=capture_infer, runner_factory=FakeLeanRunner, repository_root=REPO_ROOT)
    outcome = runner.run(job, run_id=run_id)
    assert outcome["status"]["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert seen_order == ["claim-zzzz-modeled-confirmed", "claim-zzzy-modeled-supported"]

    for cid in seen_order:
        joined_excerpt = "\n".join(ex["excerpt"] for ex in seen_excerpts[cid])
        assert "198: int line_198 = 198;" in joined_excerpt
        assert "209: int line_209 = 209;" in joined_excerpt
        assert "20: int line_20 = 20;" in joined_excerpt

    summary_doc = resolve_artifact_inputs(run_root, LEAN_FINDING_VERIFICATION_SUMMARY)[0].read_json()
    assert [item["claim_id"] for item in summary_doc["items"]] == [
        "claim-zzzz-modeled-confirmed",
        "claim-zzzy-modeled-supported",
    ]
    assert summary_doc["counts"]["modeled_candidates"] == 2
    assert summary_doc["counts"]["unmodeled_count"] == 0
    assert summary_doc["counts"]["refuted_source_proven_count"] == 2


def test_archive_run_comparison_idempotent_layout_and_index(tmp_path: Path) -> None:
    archive_mod = _load_archive_module()
    runs_root = tmp_path / "runs"
    run_id = "2026-12-21-0099"
    run_root = runs_root / run_id
    (run_root / "data" / "configuration").mkdir(parents=True)
    (run_root / "data" / "logs").mkdir(parents=True)
    (run_root / "data" / "telemetry" / "report").mkdir(parents=True)
    (run_root / "data" / "telemetry" / "monitor").mkdir(parents=True)
    (run_root / "data" / "verification").mkdir(parents=True)

    (run_root / "run.json").write_text(
        json.dumps({"schema": "appsec-review/run-metadata/1", "run_id": run_id, "profile": "copilot-prod-opus-5.6"}),
        encoding="utf-8",
    )
    cfg = load_config(REPO_ROOT / "appsec-review.toml", profile="copilot-prod-opus-5.6", overlay="")
    (run_root / "data" / "configuration" / "resolved.json").write_bytes(cfg.resolved_json)
    (run_root / "data" / "telemetry" / "report" / "telemetry-report.pdf").write_bytes(b"%PDF-1.4 telemetry\n")
    (run_root / "data" / "telemetry" / "monitor" / "snapshot.json").write_text(
        json.dumps({"run_id": run_id, "status": "SUCCESS"}),
        encoding="utf-8",
    )
    (run_root / "data" / "verification" / "smoke-score.txt").write_text("recall=1.00 precision=1.00\n", encoding="utf-8")

    seed_upstream_attempt(
        run_root,
        "job_inference_security_review",
        files={
            "scores_and_findings/findings/finding-1.json": {
                "schema": "appsec-review/finding-package/2",
                "finding_package_id": "finding-1",
                "claim_id": "claim-1",
                "state": "confirmed",
                "technical_severity": "high",
                "weakness_cwe": "CWE-787",
                "title": "Buffer overflow in packet parser",
            },
            "claim_ledger/projection.json": {
                "schema": "appsec-review/claim-projection/1",
                "claims": [{"claim_id": "claim-1", "state": "confirmed", "weakness_cwe": "CWE-787"}],
                "relations": {"claim-1": [{"locator": "src/parser.cpp:42-50"}]},
            },
        },
    )
    seed_upstream_attempt(
        run_root,
        "job_final_publication_gate",
        files={
            "publication_gate_decisions/final-publication-gate.json": {
                "schema": "appsec-review/final-publication-gate/1",
                "status": {"publication": "PUBLISHABLE"},
            }
        },
    )
    seed_upstream_attempt(
        run_root,
        "job_final_report_publication",
        files={
            "final_report_publications/final-report.pdf": b"%PDF-1.4 exec\n",
            "final_report_publications/final-report.html": "<html><body>exec</body></html>\n",
            "final_report_publications/final-report.md": "# Executive Report\n",
            "final_report_publications/final-report.json": {"run_id": run_id, "findings": []},
            "final_report_sarif/findings.sarif": {"version": "2.1.0", "runs": []},
        },
    )
    seed_upstream_attempt(
        run_root,
        "job_detailed_finding_report",
        files={
            "detailed_finding_reports/pdf/detailed-finding-report.pdf": b"%PDF-1.4 detailed\n",
            "detailed_finding_reports/detailed-finding-report.html": "<html><body>detailed</body></html>\n",
            "detailed_finding_reports/detailed-finding-report.json": {"run_id": run_id},
        },
    )
    seed_upstream_attempt(
        run_root,
        "job_openvex_export",
        files={"openvex_documents/openvex.json": {"@context": "https://openvex.dev/ns/v0.2.0", "statements": []}},
    )
    seed_upstream_attempt(
        run_root,
        "job_dossier_publication",
        files={
            "dossier_publications/dossiers.json": {"items": [{"dossier_id": "dos-1"}]},
            "dossier_publications/items/01-finding-1/dossier.md": "# Dossier 1\n",
            "dossier_publications/items/01-finding-1/dossier.pdf": b"%PDF-1.4 dossier\n",
        },
    )
    seed_upstream_attempt(
        run_root,
        "job_lean_finding_verification",
        files={
            "lean_finding_verification_summary/lean-finding-verification-summary.json": {
                "schema": LEAN_FINDING_VERIFICATION_SUMMARY_SCHEMA,
                "run_id": run_id,
                "status": "completed",
                "counts": {
                    "total_candidates": 4,
                    "modeled_candidates": 3,
                    "corroborated_count": 1,
                    "refuted_source_proven_count": 2,
                    "model_proven_assumed_count": 0,
                    "unmodeled_count": 1,
                    "inconclusive_count": 0,
                },
            }
        },
    )
    seal_tree(run_root / "jobs")

    dest_root = tmp_path / "dossiers"
    assert archive_mod.main(["--runs-root", str(runs_root), "--run-id", run_id, "--dest-root", str(dest_root), "--quiet"]) == 0
    # Second run verifies full idempotency (including overwriting previously archived files & single INDEX.md row)
    assert archive_mod.main(["--runs-root", str(runs_root), "--run-id", run_id, "--dest-root", str(dest_root), "--quiet"]) == 0

    pkg = dest_root / f"{run_id}-opus-5.6"
    assert (pkg / "reports" / "executive" / "final-report.pdf").is_file()
    assert (pkg / "reports" / "executive" / "final-report.html").is_file()
    assert (pkg / "reports" / "executive" / "final-report.md").is_file()
    assert (pkg / "reports" / "executive" / "final-report.json").is_file()
    assert (pkg / "reports" / "executive" / "findings.sarif").is_file()
    assert (pkg / "reports" / "executive" / "final-publication-gate.json").is_file()
    assert (pkg / "reports" / "detailed-findings" / "detailed-finding-report.pdf").is_file()
    assert (pkg / "reports" / "detailed-findings" / "detailed-finding-report.html").is_file()
    assert (pkg / "reports" / "detailed-findings" / "detailed-finding-report.json").is_file()
    assert (pkg / "reports" / "openvex" / "openvex.json").is_file()
    for _key, filename, _title in SUITE_ARTIFACTS:
        assert (pkg / "reports" / "suite" / filename).is_file(), filename
    assert (pkg / "reports" / "suite" / SUITE_SUMMARY_FILENAME).is_file()
    assert (pkg / "reports" / "telemetry" / "telemetry-report.pdf").is_file()
    assert (pkg / "reports" / "telemetry" / "monitor-snapshot.json").is_file()
    assert (pkg / "dossiers" / "pdf" / "01-finding-1.pdf").is_file()
    assert (pkg / "dossiers" / "items" / "01-finding-1" / "dossier.md").is_file()
    assert "CWE-787" in (pkg / "findings" / "FINDINGS-SUMMARY.md").read_text(encoding="utf-8")
    assert (pkg / "metrics" / "smoke-score.txt").is_file()
    assert (pkg / "metrics" / "effectiveness-funnel.json").is_file()
    readme_text = (pkg / "README.md").read_text(encoding="utf-8")
    assert "copilot-prod-opus-5.6" in readme_text
    assert "claude-opus-5.6" in readme_text
    assert "lean-verification-report.html" in readme_text

    index_text = (dest_root / "INDEX.md").read_text(encoding="utf-8")
    assert index_text.count(f"[`{run_id}-opus-5.6`]({run_id}-opus-5.6/README.md)") == 1
    assert not (run_root / "data" / "telemetry" / "reports").exists()


def test_lean_asr_entity_resolution_incidental_main_filter_lake_roots_and_kernel_repair(
    tmp_path: Path,
) -> None:
    from appsec_review.jobs.job_lean_finding_verification.candidates import normalize_target_path
    from appsec_review.jobs.job_lean_finding_verification.obligations import discover_lean_modules

    assert normalize_target_path("src/store.cpp") == "src/store.cpp"
    assert normalize_target_path("bytes after 'METRICS '") is None
    assert normalize_target_path("line prefix") is None

    lake_pkg = tmp_path / "lake_pkg"
    (lake_pkg / "counterexamples").mkdir(parents=True)
    (lake_pkg / "lakefile.toml").write_text(
        'name = "photo"\n[[lean_lib]]\nname = "Photo"\nroots = ["Metrics", "Services"]\n',
        encoding="utf-8",
    )
    (lake_pkg / "Metrics.lean").write_text("namespace Metrics\ndef cap : Nat := 128\nend Metrics\n", encoding="utf-8")
    (lake_pkg / "Services.lean").write_text("namespace Services\ndef ok : Bool := true\nend Services\n", encoding="utf-8")
    (lake_pkg / "counterexamples" / "AxisSwap.lean").write_text("theorem bad : True := trivial\n", encoding="utf-8")
    discovered = discover_lean_modules(lake_pkg, max_module_bytes=65536)
    assert set(discovered) == {"Metrics", "Services"}

    runner = make_job_runner(tmp_path, {"max_candidates": 4, "max_excerpt_lines": 240, "workers": 1})
    run_id, run_root = runner.runs.create(datetime(2026, 12, 22, tzinfo=timezone.utc))

    target_dir = tmp_path / "target_store"
    (target_dir / "src").mkdir(parents=True)
    store_text = "\n".join(f"int store_line_{i} = {i};" for i in range(1, 181)) + "\n"
    req_text = "\n".join(f"int req_line_{i} = {i};" for i in range(1, 121)) + "\n"
    main_text = "\n".join(f"int main_line_{i} = {i};" for i in range(1, 31)) + "\n"
    (target_dir / "src" / "store.cpp").write_text(store_text, encoding="utf-8")
    (target_dir / "src" / "request.cpp").write_text(req_text, encoding="utf-8")
    (target_dir / "src" / "main.cpp").write_text(main_text, encoding="utf-8")

    snap = "a" * 64
    shard_path = run_root / "data" / "indices" / "source" / "default.sqlite"
    shard_path.parent.mkdir(parents=True, exist_ok=True)
    builder = IndexBuilder(shard_path, name="source", fingerprint="b" * 64, target_snapshot=snap, shard_id="default")

    def _add_file_and_sym(rel: str, text: str, sym_name: str, s_line: int, e_line: int) -> str:
        raw = text.encode("utf-8")
        fsha = hashlib.sha256(raw).hexdigest()
        total_ln = text.count("\n")
        builder.add_entity(
            EntityRecord(
                identity=LogicalIdentity.derive(EntityKind.SOURCE_FILE, snap, {"path": rel}),
                native_id=rel,
                name=rel,
                text=rel,
                payload={"language": "cpp"},
                location=SourceLocation(snap, rel, fsha, 0, len(raw), 1, total_ln, 1, 2, {"tool": "fixture"}, "exact", 1.0),
            )
        )
        sym_id = LogicalIdentity.derive(EntityKind.SYMBOL, snap, {"path": rel, "sym": sym_name})
        builder.add_entity(
            EntityRecord(
                identity=sym_id,
                native_id=sym_name,
                name=sym_name,
                text=sym_name,
                payload={"language": "cpp"},
                location=SourceLocation(snap, rel, fsha, 0, len(raw), s_line, e_line, 1, 2, {"tool": "fixture"}, "exact", 1.0),
            )
        )
        return sym_id.value

    store_sym = _add_file_and_sym("src/store.cpp", store_text, "serialize_metrics_batch", 147, 169)
    req_sym = _add_file_and_sym("src/request.cpp", req_text, "handle_request", 80, 110)
    _add_file_and_sym("src/main.cpp", main_text, "main", 16, 17)
    shard_sha = builder.build()

    manifest_out = tmp_path / "idx_manifest_store.json"
    write_manifest(
        manifest_out,
        run_id=run_id,
        target_snapshot=snap,
        target_root=target_dir,
        indexes=[
            IndexIdentity(
                "source",
                "appsec-review/retrieval-index/2",
                shard_sha,
                "b" * 64,
                shard_path.relative_to(run_root).as_posix(),
                {"job": "job_review_data_indexing"},
                (),
                "default",
            )
        ],
    )
    seed_upstream_attempt(
        run_root,
        "job_review_data_indexing",
        files={"index_manifest/retrieval-manifest.json": json.loads(manifest_out.read_text(encoding="utf-8"))},
    )

    cov_doc = {
        "schema": LEAN_FORMALIZATION_COVERAGE_SCHEMA,
        "run_id": run_id,
        "status": "available",
        "files": [
            {
                "path": "src/main.cpp",
                "coverage_status": "Partial",
                "model_fidelity": "projection",
                "excerpt_verified": True,
                "expected_sha256": hashlib.sha256(main_text.encode("utf-8")).hexdigest(),
                "observed_sha256": hashlib.sha256(main_text.encode("utf-8")).hexdigest(),
                "modeled_line_ranges": [[16, 17]],
                "laws": ["L-Main"],
                "lean_modules": ["TargetSpec.Clamp"],
                "notes": "Main entrypoint.",
            },
            {
                "path": "src/store.cpp",
                "coverage_status": "Modeled",
                "model_fidelity": "projection",
                "excerpt_verified": True,
                "expected_sha256": hashlib.sha256(store_text.encode("utf-8")).hexdigest(),
                "observed_sha256": hashlib.sha256(store_text.encode("utf-8")).hexdigest(),
                "modeled_line_ranges": [[13, 25], [147, 179]],
                "laws": ["L-ClampBounds"],
                "lean_modules": ["TargetSpec.Clamp"],
                "notes": "Metrics batch serializer.",
            },
        ],
        "laws": [{"law_id": "L-ClampBounds", "lean_modules": ["TargetSpec.Clamp"], "summary": "Bounds"}],
        "whole_value_models": [],
        "projections": [],
    }
    seed_upstream_attempt(
        run_root,
        "job_lean_formalization",
        files={
            "lean_formalization_summary/summary.json": formalization_summary_fixture(run_id),
            "lean_formalization_coverage/coverage.json": cov_doc,
        },
        dirs={"lean_build_cache": lake_cache_fixture()},
    )

    # Finding 1: bare affected_files=["src/main.cpp", "src/request.cpp"] + asr affected_entities=[req_sym] -> incidental main filtered out!
    fp1 = {
        "schema": "appsec-review/finding-package/2",
        "finding_package_id": "fp-req-1",
        "claim_id": "claim-0001-incidental-main",
        "state": "confirmed",
        "title": "Unmodeled request bug",
        "affected_files": ["src/main.cpp", "src/request.cpp"],
    }
    # Finding 2: bare affected_files=["src/main.cpp", "src/store.cpp"] + asr affected_entities=[store_sym] -> resolves 147..169 & repairs kernel error!
    fp2 = {
        "schema": "appsec-review/finding-package/2",
        "finding_package_id": "fp-store-2",
        "claim_id": "claim-zzzz-store-modeled",
        "state": "confirmed",
        "title": "Store metrics overflow",
        "affected_files": ["src/main.cpp", "src/store.cpp"],
        "poc": {"brief": {"trigger": [{"where": "bytes after 'METRICS '"}]}},
    }
    fp1_b = json.dumps(fp1, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"
    fp2_b = json.dumps(fp2, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"
    seed_upstream_attempt(
        run_root,
        "job_inference_security_review",
        files={
            "scores_and_findings/findings/fp-req-1.json": fp1_b,
            "scores_and_findings/findings/fp-store-2.json": fp2_b,
            "scores_and_findings/inference-review-handoff.json": {
                "schema": "appsec-review/inference-review-handoff/3",
                "run_id": run_id,
                "finding_packages": [
                    {"finding_package_id": "fp-req-1", "sha256": hashlib.sha256(fp1_b).hexdigest()},
                    {"finding_package_id": "fp-store-2", "sha256": hashlib.sha256(fp2_b).hexdigest()},
                ],
                "poc_candidates": [],
            },
            "claim_ledger/projection.json": {
                "schema": "appsec-review/claim-projection/1",
                "claims": [
                    {
                        "claim_id": "claim-0001-incidental-main",
                        "state": "confirmed",
                        "weakness_cwe": "CWE-787",
                        "security_predicate": "memory_corruption",
                        "statement": "Request overflow",
                        "affected_entities": [req_sym],
                    },
                    {
                        "claim_id": "claim-zzzz-store-modeled",
                        "state": "confirmed",
                        "weakness_cwe": "CWE-787",
                        "security_predicate": "memory_corruption",
                        "statement": "Metrics overflow",
                        "affected_entities": [store_sym],
                    },
                ],
                "relations": {
                    "claim-0001-incidental-main": [{"relation_id": "r1", "kind": "supports", "locator": "src/main.cpp:17"}],
                    "claim-zzzz-store-modeled": [{"relation_id": "r2", "kind": "supports", "locator": "src/main.cpp:17"}],
                },
            },
            "accepted_scope/accepted-scope.json": {
                "schema": "appsec-review/inference-review-accepted-scope/1",
                "run_id": run_id,
            },
        },
    )

    llm_calls: list[ModelRequest] = []

    def repair_infer(req: ModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        llm_calls.append(req)
        excerpts_joined = "\n".join(ex["excerpt"] for ex in req.summary["source_excerpts"])
        assert "147: int store_line_147 = 147;" in excerpts_joined
        assert "169: int store_line_169 = 169;" in excerpts_joined
        decl = "bad_decl_v1" if len(llm_calls) == 1 else "repaired_decl_v2"
        return ModelResult(
            {
                "schema": LEAN_OBLIGATION_PROPOSAL_SCHEMA,
                "disposition": "formulated",
                "obligation_kind": "counterexample_witness",
                "lean_imports": ["TargetSpec.Clamp"],
                "declaration_name": decl,
                "lean_source": f"theorem {decl} : ∃ n : Nat, TargetSpec.clampByte n ≤ 255 := ⟨0, TargetSpec.clampByte_le 0⟩",
                "modeled_symbols": ["TargetSpec.clampByte"],
                "witness_bindings": [{"parameter": "n", "lean_value": "0", "concrete_summary": "Zero witness"}],
                "rationale": "Kernel witness after diagnostic repair.",
            }
        )

    fake_lean = FakeLeanRunner(fail_decls=frozenset({"bad_decl_v1"}))
    job = build_lean_verification_job(infer=repair_infer, runner_factory=lambda: fake_lean, repository_root=REPO_ROOT)
    outcome = runner.run(job, run_id=run_id)
    assert outcome["status"]["terminal_status"] == "SUCCEEDED"
    # Only claim-zzzz-store-modeled called LLM (1 initial + 1 compiler-diagnostic repair = 2 calls);
    # claim-0001-incidental-main was filtered out in 0 LLM calls!
    assert len(llm_calls) == 2
    assert llm_calls[1].remediation_attempt == 1
    assert any("bad_decl_v1" in err for err in llm_calls[1].repair_errors)

    summary_doc = resolve_artifact_inputs(run_root, LEAN_FINDING_VERIFICATION_SUMMARY)[0].read_json()
    assert [it["claim_id"] for it in summary_doc["items"]] == [
        "claim-zzzz-store-modeled",
        "claim-0001-incidental-main",
    ]
    assert summary_doc["counts"]["modeled_candidates"] == 1
    assert summary_doc["counts"]["corroborated_count"] == 1
    assert summary_doc["counts"]["unmodeled_count"] == 1
