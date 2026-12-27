"""Regression checks for final-report schema pins and ``copilot-prod-hybrid`` model routing."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

from appsec_review.config import (
    InferenceSecurityReviewSettings,
    load_config,
    parse_inference_review_settings,
)
from appsec_review.config.independent_club import IndependentClubSettings
from appsec_review.config.owasp import OwaspSettings, ReviewFlow
from appsec_review.jobs.job_final_report_publication.contracts import FINAL_REPORT_SCHEMA_SHA256
from appsec_review.jobs.job_review_intake.job import configured_models
from appsec_review.review.independence import ActorRecord, model_distinct
from appsec_review.review.models import ClaimState, Role
from appsec_review.review.ship_block import ShipBlockInputs, ShipBlockStatus, decide
from appsec_review.storage import file_sha256
from tests.config_support import toml_document

ROOT = Path(__file__).resolve().parents[3]


def test_final_report_schema_pins_match_disk_and_have_no_unpinned_files() -> None:
    schema_dir = ROOT / "docs" / "schemas" / "final-report"
    assert schema_dir.is_dir()

    on_disk_schemas = {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(schema_dir.glob("*.schema.json"))
    }
    all_json_files = {path.name for path in sorted(schema_dir.glob("*.json"))}

    assert set(FINAL_REPORT_SCHEMA_SHA256) == set(on_disk_schemas)
    assert set(FINAL_REPORT_SCHEMA_SHA256) == all_json_files
    for name, expected_sha in sorted(FINAL_REPORT_SCHEMA_SHA256.items()):
        schema_path = schema_dir / name
        assert schema_path.is_file(), f"missing pinned schema {name}"
        assert on_disk_schemas[name] == expected_sha
        assert file_sha256(schema_path) == expected_sha


def test_copilot_prod_hybrid_loads_with_distinct_verifier_and_ship_blocking() -> None:
    config = load_config(ROOT / "appsec-review.toml", profile="copilot-prod-hybrid", overlay="")
    assert config.profile == "copilot-prod-hybrid"

    resolved = json.loads(config.resolved_json)
    models = configured_models(resolved)
    assert models
    assert {entry["provider"] for entry in models} == {"copilot-sdk"}
    assert {entry["model"] for entry in models} == {"gemini-4-neon", "claude-sonnet-5.5", "gpt-6.3-astra",
                                                    "claude-haiku-5.5"}     # haiku: only the first check

    settings = config.job("job_inference_security_review").typed_settings
    assert isinstance(settings, InferenceSecurityReviewSettings)

    red_profile = settings.profile_for(Role.RED_TEAM_ANALYST)
    hunter_profile = settings.profile_for(Role.HYPOTHESIS_HUNTER)
    blue_profile = settings.profile_for(Role.BLUE_TEAM_REFUTER)
    verifier_profile = settings.profile_for(Role.INDEPENDENT_VERIFIER)
    judge_profile = settings.profile_for(Role.ADJUDICATION_JUDGE)

    assert settings.roles[Role.INDEPENDENT_VERIFIER].model_profile == "verifier"
    assert settings.roles[Role.BLUE_TEAM_REFUTER].model_profile == "blue"
    assert settings.roles[Role.ADJUDICATION_JUDGE].model_profile == "strong"

    assert (red_profile.provider, red_profile.model) == ("copilot-sdk", "gemini-4-neon")
    assert (hunter_profile.provider, hunter_profile.model) == ("copilot-sdk", "gemini-4-neon")
    assert (blue_profile.provider, blue_profile.model) == ("copilot-sdk", "gpt-6.3-astra")
    assert (verifier_profile.provider, verifier_profile.model) == ("copilot-sdk", "claude-sonnet-5.5")
    assert (verifier_profile.max_input_tokens, verifier_profile.max_output_tokens, verifier_profile.timeout_seconds) == (
        200000,
        64000,
        360,
    )
    assert (judge_profile.provider, judge_profile.model) == ("copilot-sdk", "gemini-4-neon")

    distinctness = settings.verifier_distinctness()
    assert distinctness["require_distinct_model_for_ship_blocking"] is True
    assert distinctness["distinct"] is True
    assert distinctness["warning"] is None

    verifier_actor = ActorRecord("actor-verifier", verifier_profile.provider, verifier_profile.model, "conv-v")
    red_actors = [
        ActorRecord("actor-red", red_profile.provider, red_profile.model, "conv-r"),
        ActorRecord("actor-hunt", hunter_profile.provider, hunter_profile.model, "conv-h"),
    ]
    assert model_distinct(verifier_actor, red_actors) is True

    decision = decide(
        ShipBlockInputs(
            claim_state=ClaimState.CONFIRMED,
            technical_severity="high",
            severity_score_id="score-1",
            lead_families=("code_pattern",),
            kev_listed=None,
            verifier_model_distinct=model_distinct(verifier_actor, red_actors),
        ),
        settings.ship_block,
        require_distinct_model=settings.verification.require_distinct_model_for_ship_blocking,
    )
    assert decision.status is ShipBlockStatus.SHIP_BLOCKING


def test_copilot_prod_hybrid_gemini_profiles_respect_standard_tier_and_output_caps() -> None:
    config = load_config(ROOT / "appsec-review.toml", profile="copilot-prod-hybrid", overlay="")
    resolved = json.loads(config.resolved_json)

    gemini_slots = 0
    for entry in configured_models(resolved):
        node = resolved["jobs"][entry["job_id"]]
        for part in entry["setting"].split("."):
            node = node[part]
        if str(node["model"]).startswith("gemini-"):
            gemini_slots += 1
            # A call that is cut off costs as much as a finished one, and these authors often need longer.
            limit = 900 if entry["job_id"] in {"job_lean_proposition_freeze", "job_lean_determination"} else 360
            assert node["timeout_seconds"] <= limit, entry
            assert node["max_output_tokens"] <= 32768, entry
            assert node["max_input_tokens"] <= 200000, entry
            if "max_turns" in node:
                assert node["max_turns"] <= 4, entry
    assert gemini_slots >= 6


def test_copilot_prod_hybrid_turn_query_and_timeout_bounds() -> None:
    config = load_config(ROOT / "appsec-review.toml", profile="copilot-prod-hybrid", overlay="")
    resolved = json.loads(config.resolved_json)

    fast_astra_jobs = {
        "job_inference_security_review",
        "job_independent_review_club",
        "job_owasp_control_assessment",
        "job_remediation_validation",
    }
    build_plan_astra_jobs = {
        "job_target_analysis_plan",
        "job_project_build",
        "job_post_build_security_assessment",
        "job_dependency_intelligence",
    }

    astra_fast_slots = 0
    astra_build_slots = 0
    for entry in configured_models(resolved):
        node = resolved["jobs"][entry["job_id"]]
        for part in entry["setting"].split("."):
            node = node[part]
        if node["model"] == "gpt-6.3-astra":
            if entry["job_id"] in fast_astra_jobs:
                astra_fast_slots += 1
                assert node["timeout_seconds"] <= 360, entry
                if "max_turns" in node:
                    assert node["max_turns"] <= 4, entry
            else:
                assert entry["job_id"] in build_plan_astra_jobs, entry
                astra_build_slots += 1
                assert node["timeout_seconds"] <= 300, entry
    assert astra_fast_slots == 5
    assert astra_build_slots == 4

    owasp_settings = config.job("job_owasp_control_assessment").typed_settings
    assert isinstance(owasp_settings, OwaspSettings)
    assert owasp_settings.review_flow is ReviewFlow.DIRECT
    assert owasp_settings.max_turns == 4
    owasp_raw = resolved["jobs"]["job_owasp_control_assessment"]["settings"]
    assert owasp_raw["model"]["timeout_seconds"] == 360
    assert owasp_raw["model"]["retries"] == 2
    assert owasp_raw["models"]["reviewer"]["timeout_seconds"] == 300

    review_settings = config.job("job_inference_security_review").typed_settings
    assert isinstance(review_settings, InferenceSecurityReviewSettings)
    assert (
        review_settings.models["default"].max_turns,
        review_settings.models["default"].max_queries,
        review_settings.models["default"].timeout_seconds,
    ) == (4, 24, 360)
    assert review_settings.models["planner"].timeout_seconds == 360
    assert review_settings.models["triage"].timeout_seconds == 360
    assert (
        review_settings.models["blue"].max_turns,
        review_settings.models["blue"].max_queries,
        review_settings.models["blue"].timeout_seconds,
    ) == (4, 24, 360)
    assert (
        review_settings.models["verifier"].max_turns,
        review_settings.models["verifier"].max_queries,
        review_settings.models["verifier"].timeout_seconds,
    ) == (4, 24, 360)
    assert (
        review_settings.models["strong"].max_turns,
        review_settings.models["strong"].max_queries,
        review_settings.models["strong"].timeout_seconds,
    ) == (4, 16, 360)

    assert resolved["jobs"]["job_poc_generation"]["settings"]["models"]["default"]["timeout_seconds"] == 360
    assert resolved["jobs"]["job_remediation_planning"]["settings"]["writer"]["timeout_seconds"] == 360
    assert resolved["jobs"]["job_remediation_planning"]["settings"]["writer"]["reasoning"] == "medium"
    assert resolved["jobs"]["job_remediation_validation"]["settings"]["reviewer"]["timeout_seconds"] == 360

    club_settings = config.job("job_independent_review_club").typed_settings
    assert isinstance(club_settings, IndependentClubSettings)
    assert club_settings.teams == 6
    assert club_settings.worker_assignment_timeout_seconds == 1200
    assert (
        club_settings.models["default"].max_turns,
        club_settings.models["default"].max_queries,
        club_settings.models["default"].timeout_seconds,
        club_settings.models["default"].max_input_tokens,
    ) == (4, 16, 360, 200000)
    assert (
        club_settings.models["astra"].max_turns,
        club_settings.models["astra"].max_queries,
        club_settings.models["astra"].timeout_seconds,
    ) == (4, 16, 360)


def test_copilot_prod_hybrid_adjudication_judge_distinct_from_blue_and_supports_disagreement_mode() -> None:
    config = load_config(ROOT / "appsec-review.toml", profile="copilot-prod-hybrid", overlay="")
    loaded = config.job("job_inference_security_review").typed_settings
    assert isinstance(loaded, InferenceSecurityReviewSettings)
    assert loaded.judge is not None
    assert loaded.judge.when == "conflict"
    assert loaded.judge.r3_tiebreak_enabled is True

    raw_resolved = json.loads(config.resolved_json)["jobs"]["job_inference_security_review"]["settings"]
    disagreement_raw = copy.deepcopy(raw_resolved)
    disagreement_raw["roles"]["adjudication_judge"]["when"] = "disagreement"
    parsed = parse_inference_review_settings(disagreement_raw)
    assert parsed.judge is not None
    assert parsed.judge.when == "disagreement"
    assert parsed.judge.model_profile == "strong"

    judge_profile = parsed.profile_for(Role.ADJUDICATION_JUDGE)
    blue_profile = parsed.profile_for(Role.BLUE_TEAM_REFUTER)
    judge_actor = ActorRecord("actor-judge", judge_profile.provider, judge_profile.model, "conv-j")
    blue_actor = ActorRecord("actor-blue", blue_profile.provider, blue_profile.model, "conv-b")
    assert model_distinct(judge_actor, [blue_actor]) is True

    profile_doc = toml_document(ROOT / "profiles" / "copilot-prod-hybrid.toml")
    assert profile_doc["jobs"]["job_inference_security_review"]["settings"]["roles"]["independent_verifier"] == {
        "model_profile": "verifier"
    }
