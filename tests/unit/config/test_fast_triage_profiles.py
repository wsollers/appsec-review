"""Focused unit regressions for Item 10 (prod distinctness) and Item 11 (fast-triage profiles)."""
from __future__ import annotations

import json
from pathlib import Path
import tomllib

import pytest

from appsec_review.config import (
    InferenceSecurityReviewSettings,
    PROFILES,
    load_config,
    parse_inference_review_settings,
    profile_override_keys,
    semantic_settings_sha256,
)
from appsec_review.jobs.job_review_intake.job import configured_models
from appsec_review.review import attack_chains
from appsec_review.review.independence import ActorRecord, model_distinct
from appsec_review.review.models import ClaimState, Role
from appsec_review.review.ship_block import ShipBlockInputs, ShipBlockStatus, decide
from appsec_review.runtime.selection import active_job_ids, job_is_enabled
from tests.unit.review.test_team_contracts import EXPECTED_DEFAULT_SEMANTIC_SHA256

ROOT = Path(__file__).resolve().parents[3]


def test_default_semantic_settings_sha256_preserved() -> None:
    raw = tomllib.loads((ROOT / "appsec-review.toml").read_text(encoding="utf-8"))
    settings = parse_inference_review_settings(raw["jobs"]["job_inference_security_review"]["settings"])
    assert semantic_settings_sha256(settings) == EXPECTED_DEFAULT_SEMANTIC_SHA256


def test_prod_profile_distinct_blue_and_verifier_models_unlock_ship_blocking_and_chains() -> None:
    cfg = load_config(ROOT / "appsec-review.toml", profile="prod", overlay="")
    assert cfg.profile == "prod"

    settings = cfg.job("job_inference_security_review").typed_settings
    assert isinstance(settings, InferenceSecurityReviewSettings)

    red = settings.profile_for(Role.RED_TEAM_ANALYST)
    hunter = settings.profile_for(Role.HYPOTHESIS_HUNTER)
    composer = settings.profile_for(Role.ATTACK_CHAIN_ANALYST)
    triage = settings.models[settings.triage.model_profile]
    planner = settings.models[settings.hunting.planner_profile]
    judge = settings.profile_for(Role.ADJUDICATION_JUDGE)
    blue = settings.profile_for(Role.BLUE_TEAM_REFUTER)
    verifier = settings.profile_for(Role.INDEPENDENT_VERIFIER)

    assert settings.roles[Role.BLUE_TEAM_REFUTER].model_profile == "blue"
    assert settings.roles[Role.INDEPENDENT_VERIFIER].model_profile == "verifier"
    assert settings.roles[Role.ADJUDICATION_JUDGE].model_profile == "strong"

    assert {red.model, hunter.model, composer.model, triage.model, planner.model, judge.model} == {"claude-fable-5-2"}
    assert (blue.provider, blue.model) == ("claude-cli", "claude-sonnet-5-5")
    assert (verifier.provider, verifier.model) == ("claude-cli", "claude-opus-5-5")
    assert blue.model != red.model
    assert verifier.model not in {red.model, blue.model}

    distinctness = settings.verifier_distinctness()
    assert distinctness["require_distinct_model_for_ship_blocking"] is True
    assert distinctness["distinct"] is True
    assert distinctness["warning"] is None

    ver_actor = ActorRecord("actor-ver", verifier.provider, verifier.model, "conv-ver")
    red_actors = [
        ActorRecord("actor-red", red.provider, red.model, "conv-red"),
        ActorRecord("actor-hunt", hunter.provider, hunter.model, "conv-hunt"),
    ]
    assert model_distinct(ver_actor, red_actors) is True

    sb_decision = decide(
        ShipBlockInputs(
            claim_state=ClaimState.CONFIRMED,
            technical_severity="critical",
            severity_score_id="score-1",
            lead_families=("code_pattern",),
            kev_listed=None,
            verifier_model_distinct=model_distinct(ver_actor, red_actors),
        ),
        settings.ship_block,
        require_distinct_model=settings.verification.require_distinct_model_for_ship_blocking,
    )
    assert sb_decision.status is ShipBlockStatus.SHIP_BLOCKING

    # Attack-chain weakest_link_verifier requires distinct model from BOTH composer and refuter!
    composer_actor = ActorRecord("actor-comp", composer.provider, composer.model, "conv-comp")
    refuter_actor = ActorRecord("actor-ref", blue.provider, blue.model, "conv-ref")
    assert attack_chains.independent(ver_actor, [composer_actor, refuter_actor], distinct_model=True) is True


@pytest.mark.parametrize(
    ("profile_name", "expected_provider", "expected_discovery_model", "expected_blue_model", "expected_verifier_model"),
    [
        ("copilot-fast-triage", "copilot-sdk", "gemini-4-carbon", "gpt-6.3-astra", "gpt-6.3-astra"),
        ("fast-triage", "claude-cli", "claude-fable-5-2", "claude-sonnet-5-5", "claude-opus-5-5"),
    ],
)
def test_fast_triage_profiles_load_cleanly_disable_club_and_enforce_45m_1500t_50m_bounds(
    profile_name: str,
    expected_provider: str,
    expected_discovery_model: str,
    expected_blue_model: str,
    expected_verifier_model: str,
) -> None:
    assert profile_name in PROFILES
    raw_doc = tomllib.loads((ROOT / "profiles" / f"{profile_name}.toml").read_text(encoding="utf-8"))
    override_keys = profile_override_keys(raw_doc)
    assert "jobs.job_independent_review_club.settings.enabled" in override_keys

    cfg = load_config(ROOT / "appsec-review.toml", profile=profile_name, overlay="")
    assert cfg.profile == profile_name

    # Independent Review Club is disabled for fast triage (opt-in via full prod profiles).
    assert job_is_enabled(cfg, "job_independent_review_club") is False
    assert "job_independent_review_club" not in active_job_ids(cfg, cfg.jobs)

    # Every configured model (even in disabled jobs) uses the profile's single provider transport.
    resolved = json.loads(cfg.resolved_json)
    all_models = configured_models(resolved)
    assert all_models
    assert {entry["provider"] for entry in all_models} == {expected_provider}

    settings = cfg.job("job_inference_security_review").typed_settings
    assert isinstance(settings, InferenceSecurityReviewSettings)

    # Non-conflict judge calls disabled; R3 tie-break off by default in fast-triage.
    assert settings.judge is not None
    assert settings.judge.when == "conflict"
    assert settings.judge.r3_tiebreak_enabled is False
    assert settings.r3_tiebreak_enabled is False

    # Fast 45-minute, 1,500-turn, 50M-token (45M input + 5M output) ceilings and lean team/package bounds.
    budgets = settings.budgets
    assert budgets.timeout_seconds == 2700
    assert budgets.max_model_turns == 1500
    assert budgets.max_input_tokens == 45_000_000
    assert budgets.max_output_tokens == 5_000_000
    assert budgets.max_input_tokens + budgets.max_output_tokens == 50_000_000
    assert budgets.budget_team_packages == 40
    assert settings.teams.review_teams == 4
    assert settings.lanes.exploration_enabled is False
    assert settings.rounds.selective_followup_enabled is False
    assert settings.rounds.max_reanalysis_bounces == 0

    for prof_name, prof in settings.models.items():
        assert prof.max_turns <= 3, prof_name
        assert prof.timeout_seconds <= 240, prof_name

    # Distinct discovery vs blue/verifier models preserved -> ship_blocking eligible!
    red = settings.profile_for(Role.RED_TEAM_ANALYST)
    hunter = settings.profile_for(Role.HYPOTHESIS_HUNTER)
    blue = settings.profile_for(Role.BLUE_TEAM_REFUTER)
    verifier = settings.profile_for(Role.INDEPENDENT_VERIFIER)
    assert red.model == hunter.model == expected_discovery_model
    assert blue.model == expected_blue_model
    assert verifier.model == expected_verifier_model
    assert verifier.model != red.model

    distinctness = settings.verifier_distinctness()
    assert distinctness["require_distinct_model_for_ship_blocking"] is True
    assert distinctness["distinct"] is True
    assert distinctness["warning"] is None

    ver_actor = ActorRecord("actor-ver", verifier.provider, verifier.model, "conv-ver")
    red_actors = [
        ActorRecord("actor-red", red.provider, red.model, "conv-red"),
        ActorRecord("actor-hunt", hunter.provider, hunter.model, "conv-hunt"),
    ]
    sb_decision = decide(
        ShipBlockInputs(
            claim_state=ClaimState.CONFIRMED,
            technical_severity="high",
            severity_score_id="score-1",
            lead_families=("code_pattern",),
            kev_listed=None,
            verifier_model_distinct=model_distinct(ver_actor, red_actors),
        ),
        settings.ship_block,
        require_distinct_model=settings.verification.require_distinct_model_for_ship_blocking,
    )
    assert sb_decision.status is ShipBlockStatus.SHIP_BLOCKING
