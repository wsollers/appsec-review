"""Runtime profiles: dev (the checked-in file) is the default; prod is an opt-in, allowlisted layer."""

from __future__ import annotations

import hashlib
import ast
import json
from dataclasses import replace
from pathlib import Path
import shutil
import tomllib

import pytest

from appsec_review.acceptance import model_contract
from appsec_review.acceptance.normalize import Masks
from appsec_review.config import PROFILE_ENVIRONMENT, load_config, profile_override_keys, resolve_profile_name
from appsec_review.jobs.cataloging import source_fingerprint
from appsec_review.jobs.job_model_connectivity import build_job as build_connectivity
from appsec_review.jobs.job_review_intake import build_job as build_intake
from appsec_review.jobs.job_review_intake.job import configured_models
from appsec_review.review.cells import cell_fingerprint
from appsec_review.runtime import GraphRunner
from appsec_review.runtime.runner import JobRunner

from tests.review.test_cells import capability, spec

ROOT = Path(__file__).parents[1]
JOB = "job_inference_security_review"
OVERLAY = "[orchestration.dagster.pools]\ninference_teams = 1\n"
MODEL_JOBS = ("job_target_analysis_plan", "job_post_build_security_assessment", "job_dependency_intelligence",
              "job_owasp_control_assessment")
COMPARISON_PROFILES = [
    pytest.param("copilot-dev-astra-6.2", "gpt-6.2-astra", id="astra"),
    pytest.param("copilot-dev-gemini", "gemini-4-carbon", id="gemini"),
    pytest.param("copilot-dev-opus-5.5", "claude-opus-5.5", id="opus"),
]


def _checkout(tmp_path: Path, *, profile_text: str | None = None) -> Path:
    """A copy of the base file with its profiles directory, as load_config finds it beside the file."""
    shutil.copyfile(ROOT / "appsec-review.toml", tmp_path / "appsec-review.toml")
    (tmp_path / "profiles").mkdir()
    if profile_text is None:
        shutil.copyfile(ROOT / "profiles" / "prod.toml", tmp_path / "profiles" / "prod.toml")
    else:
        (tmp_path / "profiles" / "prod.toml").write_text(profile_text, encoding="utf-8")
    return tmp_path / "appsec-review.toml"


def _model(config, job_id: str):
    return config.job(job_id).settings["model"]


def _review(config):
    return config.job(JOB).typed_settings


# ---------------------------------------------------------------- selection

def test_operator_and_loader_runtime_profiles_stay_in_parity():
    from appsec_review.config.loader import PROFILES

    tree = ast.parse((ROOT / "deploy" / "dagster" / "bin" / "host.py").read_text())
    values = [node.value for node in tree.body if isinstance(node, ast.Assign)
              and any(isinstance(target, ast.Name) and target.id == "RUNTIME_PROFILES" for target in node.targets)]
    assert len(values) == 1
    assert set(ast.literal_eval(values[0])) == set(PROFILES)


@pytest.mark.parametrize(("hostname", "expected"), [
    ("wsollers1.example", "wsollers1-dev"), ("HAL5000", "dev"),
    ("Zarathustra", "dev"), ("unknown", "dev"),
])
def test_host_budget_is_selected_before_launch_and_explicit_profile_wins(tmp_path, monkeypatch, hostname, expected):
    import runpy
    import socket

    deployment_profile = runpy.run_path(str(ROOT / "deploy/dagster/bin/host.py"))["deployment_profile"]
    monkeypatch.delenv(PROFILE_ENVIRONMENT, raising=False)
    monkeypatch.setattr(socket, "gethostname", lambda: hostname)
    path = tmp_path / ".env"
    name = deployment_profile(path)
    assert name == expected
    settings = load_config(ROOT / "appsec-review.toml", profile=name).job("job_owasp_control_assessment").settings
    base = load_config(ROOT / "appsec-review.toml", profile="dev").job("job_owasp_control_assessment").settings
    for role, model in (("model", settings["model"]), ("reviewer", settings["models"]["reviewer"])):
        reference = base["model"] if role == "model" else base["models"]["reviewer"]
        assert (model["model"], model["reasoning"]) == (reference["model"], reference["reasoning"])
        assert model["max_input_tokens"] == (64000 if name == "wsollers1-dev" else reference["max_input_tokens"])
    assert settings["max_turns"] == (8 if name == "wsollers1-dev" else base["max_turns"])
    path.write_text("APPSEC_REVIEW_PROFILE=dev\n", encoding="utf-8")
    assert deployment_profile(path) == "dev"
    monkeypatch.setenv(PROFILE_ENVIRONMENT, "copilot-dev")
    assert deployment_profile(path) == "copilot-dev"


def test_dev_is_the_default_and_keeps_todays_values(monkeypatch) -> None:
    monkeypatch.delenv(PROFILE_ENVIRONMENT, raising=False)
    config = load_config(ROOT / "appsec-review.toml")
    assert config.profile == "dev" and config.profile_path is None
    assert [layer.get("layer") for layer in config.layers] == [None, "host-pins"]
    assert json.loads(config.resolved_json)["configuration_profile"] == {
        "name": "dev", "path": None, "sha256": None, "keys": []}
    for job_id in MODEL_JOBS:
        assert _model(config, job_id)["model"] == "claude-haiku-5-5"
    assert _model(config, "job_project_build")["max_input_tokens"] == 16000
    review = _review(config)
    assert review.models["default"].model == "claude-haiku-5-5" and "strong" not in review.models
    assert review.roles["independent_verifier"].model_profile == "verifier"
    assert review.models["verifier"].model == "claude-sonnet-5-5"
    assert review.models["verifier"].model != review.models["default"].model
    assert review.models["planner"].model == "claude-sonnet-5-5"
    assert review.budgets.max_model_turns == "all"
    assert (review.budgets.timeout_seconds, review.budgets.stage_stall_seconds) == (0, 7200)


def test_profile_argument_environment_and_default(monkeypatch) -> None:
    monkeypatch.delenv(PROFILE_ENVIRONMENT, raising=False)
    assert resolve_profile_name() == "dev"
    monkeypatch.setenv(PROFILE_ENVIRONMENT, "prod")
    assert resolve_profile_name() == "prod" and load_config(ROOT / "appsec-review.toml").profile == "prod"
    assert load_config(ROOT / "appsec-review.toml", profile="dev").profile == "dev"
    monkeypatch.setenv(PROFILE_ENVIRONMENT, "")
    assert resolve_profile_name() == "dev"


@pytest.mark.parametrize("value", ["staging", "PROD", " prod", "none"])
def test_unknown_profiles_are_rejected(value: str, monkeypatch) -> None:
    with pytest.raises(ValueError, match="unknown runtime profile"):
        load_config(ROOT / "appsec-review.toml", profile=value)
    monkeypatch.setenv(PROFILE_ENVIRONMENT, value)
    with pytest.raises(ValueError, match="unknown runtime profile"):
        load_config(ROOT / "appsec-review.toml")


def test_cli_profile_flag_is_global_and_defaults_to_the_environment() -> None:
    from appsec_review.cli import parser

    assert parser().parse_args(["schedules"]).profile is None
    assert parser().parse_args(["--profile", "prod", "schedules"]).profile == "prod"
    assert parser().parse_args(["--profile", "copilot-prod", "schedules"]).profile == "copilot-prod"
    with pytest.raises(SystemExit):
        parser().parse_args(["--profile", "staging", "schedules"])


@pytest.mark.parametrize("profile,model", COMPARISON_PROFILES)
def test_comparison_profiles_bind_every_configured_model_with_prod_like_limits_and_budgets(profile, model):
    from appsec_review.cli import parser

    assert parser().parse_args(["--profile", profile, "schedules"]).profile == profile
    dev = load_config(ROOT / "appsec-review.toml", profile="dev")
    config = load_config(ROOT / "appsec-review.toml", profile=profile)
    before, after = json.loads(dev.resolved_json), json.loads(config.resolved_json)
    required = configured_models(after)
    assert required and len(required) == len(configured_models(before))
    for item in required:
        actual = after["jobs"][item["job_id"]]
        for key in item["setting"].split("."):
            actual = actual[key]
        if item["job_id"] == "job_lean_statement_check":  # must not be the model that wrote the statements
            assert actual["provider"] == "copilot-sdk" and actual["model"] != model, item
            continue
        if item["setting"] == "settings.models.second_opinion":    # must not be the model that gave the first answer
            assert actual["provider"] == "copilot-sdk" and actual["model"] != model, item
            continue
        assert (actual["provider"], actual["model"], actual["reasoning"]) == ("copilot-sdk", model, "high"), item
        expected_tokens = (400000, 128000) if (item["job_id"] == "job_independent_review_club" and profile != "copilot-dev-opus-5.5") else (800000, 256000)
        assert (actual["max_input_tokens"], actual["max_output_tokens"]) == expected_tokens, item
        assert actual["timeout_seconds"] >= 600, item
    assert after["jobs"]["job_owasp_control_assessment"]["settings"]["max_turns"] == 8
    assert after["jobs"]["job_project_build"]["settings"]["model"]["retries"] == 2
    review_settings = after["jobs"][JOB]["settings"]
    assert review_settings["lanes"] == {
        **before["jobs"][JOB]["settings"]["lanes"],
        "exploration_enabled": True,
        "exploration_reserve": 20,
    }
    assert review_settings["teams"]["review_teams"] == 7
    assert review_settings["rounds"]["max_active_claims"] == 1000
    assert review_settings["models"]["default"]["max_turns"] == 16
    assert review_settings["models"]["default"]["max_queries"] == 60
    assert review_settings["models"]["verifier"]["max_turns"] == 6
    assert review_settings["models"]["verifier"]["max_queries"] == 40
    budgets = review_settings["budgets"]
    assert budgets == {
        "max_input_tokens": 10000000000, "max_output_tokens": 1000000000,
        "max_model_turns": 100000, "max_retrieval_queries": 400000,
        "min_requests_per_turn": 1, "max_requests_per_turn": 32,
        "max_window_lines": 240,
        "budget_team_packages": "all", "timeout_seconds": 0, "stage_stall_seconds": 7200,
    }
    assert config.runtime == dev.runtime and config.dagster == dev.dagster
    assert config.review_policy == dev.review_policy and config.signing == dev.signing
    distinctness = _review(config).verifier_distinctness()
    assert distinctness["require_distinct_model_for_ship_blocking"] is True
    assert distinctness["distinct"] is False
    assert f"copilot-sdk/{model}" in distinctness["warning"]
    assert "ship_blocking_pending_distinct_verification" in distinctness["warning"]


@pytest.mark.parametrize("profile,model", COMPARISON_PROFILES)
def test_comparison_profile_bytes_and_resolved_identity_are_frozen(tmp_path, profile, model):
    path = _checkout(tmp_path)
    layer = tmp_path / "profiles" / f"{profile}.toml"
    shutil.copyfile(ROOT / "profiles" / layer.name, layer)
    config = load_config(path, profile=profile)
    frozen = config.resolved_json
    expected = hashlib.sha256(layer.read_bytes()).hexdigest()
    assert config.profile_sha256 == expected
    assert config.layers[1] == {"path": str(layer.resolve()), "sha256": expected, "layer": "runtime_profile"}
    record = json.loads(frozen)["configuration_profile"]
    assert record["name"] == profile and record["sha256"] == expected
    assert record["document"] == tomllib.loads(layer.read_text(encoding="utf-8"))
    assert {item["model"] for item in configured_models(json.loads(frozen))
            if item["job_id"] != "job_lean_statement_check"
            and item["setting"] != "settings.models.second_opinion"} == {model}
    run_root = tmp_path / "frozen-run"
    JobRunner(config)._bind_configuration(run_root)
    manifest = json.loads((run_root / "data" / "configuration" / "manifest.json").read_text())
    assert manifest["selection"]["profile"] == profile
    assert manifest["source_sha256"] == config.source_sha256
    assert manifest["resolved_sha256"] == config.resolved_sha256
    layer.write_bytes(layer.read_bytes() + b"\n# independently edited binding bytes\n")
    changed = load_config(path, profile=profile)
    assert changed.profile_sha256 != expected and changed.resolved_sha256 != config.resolved_sha256
    assert config.resolved_json == frozen
    JobRunner(changed)._bind_configuration(run_root)
    rechecked = json.loads((run_root / "data" / "configuration" / "manifest.json").read_text())
    assert rechecked["resolved_sha256"] == config.resolved_sha256


# ---------------------------------------------------------------- the prod values

def test_prod_loads_the_exact_models_and_limits(monkeypatch) -> None:
    monkeypatch.delenv(PROFILE_ENVIRONMENT, raising=False)
    config = load_config(ROOT / "appsec-review.toml", profile="prod")
    expected = {"job_target_analysis_plan": (900, 64000, "high"), "job_post_build_security_assessment": (600, 32000, "high"),
                "job_dependency_intelligence": (600, 32000, "high"), "job_owasp_control_assessment": (600, 32000, "high")}
    for job_id, (timeout, output, reasoning) in expected.items():
        model = _model(config, job_id)
        assert (model["model"], model["reasoning"], model["max_input_tokens"], model["max_output_tokens"],
                model["timeout_seconds"]) == ("claude-fable-5-2", reasoning, 200000, output, timeout)
        assert model["provider"] == "claude-cli"
    build = _model(config, "job_project_build")
    assert (build["model"], build["reasoning"], build["max_input_tokens"], build["max_output_tokens"],
            build["timeout_seconds"]) == ("claude-fable-5-2", "medium", 128000, 16000, 600)
    review = _review(config)
    default, strong = review.models["default"], review.models["strong"]
    blue, verifier = review.models["blue"], review.models["verifier"]
    assert (default.model, default.reasoning, default.max_input_tokens, default.max_output_tokens, default.max_queries,
            default.max_turns, default.timeout_seconds) == ("claude-fable-5-2", "high", 200000, 64000, 60, 16, 2400)
    assert (strong.provider, strong.model, strong.reasoning, strong.max_input_tokens, strong.max_output_tokens,
            strong.max_queries, strong.max_turns, strong.timeout_seconds) == (
        "claude-cli", "claude-fable-5-2", "high", 200000, 64000, 60, 16, 2400)
    assert (blue.provider, blue.model, blue.reasoning) == ("claude-cli", "claude-sonnet-5-5", "high")
    assert (verifier.provider, verifier.model, verifier.reasoning) == ("claude-cli", "claude-opus-5-5", "high")
    assert {model.model for name, model in review.models.items() if name not in {"first_check", "third_look"}} == {
        "claude-fable-5-2", "claude-opus-5-5", "claude-sonnet-5-5"}
    assert review.models["first_check"].model == "claude-haiku-5-5"
    assert review.models["third_look"].model == "claude-haiku-5-5"
    assert review.verification.require_distinct_model_for_ship_blocking is True
    assert review.verifier_distinctness()["distinct"] is True
    assert review.verifier_distinctness()["warning"] is None
    assert review.roles["independent_verifier"].model_profile == "verifier"
    assert review.roles["blue_team_refuter"].model_profile == "blue"
    for role, settings in review.roles.items():
        if role not in {"independent_verifier", "blue_team_refuter", "adjudication_judge"}:
            assert settings.model_profile == "default"
    budgets = review.budgets
    assert budgets.budget_team_packages == "all"
    assert (budgets.max_model_turns, budgets.max_input_tokens, budgets.max_output_tokens, budgets.max_retrieval_queries,
            budgets.timeout_seconds) == (60000, 600000000, 60000000, 200000, 0)
    if "adjudication_judge" in review.roles:
        assert review.roles["adjudication_judge"].model_profile == "strong"
    poc = config.job("job_poc_generation").settings["models"]["default"]
    assert (poc["model"], poc["reasoning"], poc["max_input_tokens"], poc["max_output_tokens"]) == (
        "claude-fable-5-2", "high", 200000, 32000)
    assert "claude-fable-5-1" not in (ROOT / "profiles" / "prod.toml").read_text(encoding="utf-8")


def test_the_real_prod_file_passes_the_allowlist() -> None:
    keys = profile_override_keys(tomllib.loads((ROOT / "profiles" / "prod.toml").read_text(encoding="utf-8")))
    assert f"jobs.{JOB}.settings.models.strong.model" in keys
    assert f"jobs.{JOB}.settings.models.blue.model" in keys
    assert f"jobs.{JOB}.settings.models.verifier.model" in keys
    assert f"jobs.{JOB}.settings.roles.blue_team_refuter.model_profile" in keys
    assert f"jobs.{JOB}.settings.roles.independent_verifier.model_profile" in keys
    assert "jobs.job_poc_generation.settings.models.default.model" in keys


# ---------------------------------------------------------------- layer, freeze, fingerprints

def test_prod_is_a_hashed_layer_frozen_in_the_resolved_document(tmp_path: Path) -> None:
    path = _checkout(tmp_path)
    dev = load_config(path, profile="dev")
    prod = load_config(path, profile="prod")
    expected = hashlib.sha256((tmp_path / "profiles" / "prod.toml").read_bytes()).hexdigest()
    assert prod.profile_sha256 == expected and prod.source_sha256 == dev.source_sha256
    assert prod.layers[1] == {"path": str((tmp_path / "profiles" / "prod.toml").resolve()), "sha256": expected,
                              "layer": "runtime_profile"}
    record = json.loads(prod.resolved_json)["configuration_profile"]
    assert (record["name"], record["sha256"], record["layer"]) == ("prod", expected, "runtime_profile")
    assert record["document"] == tomllib.loads((tmp_path / "profiles" / "prod.toml").read_text(encoding="utf-8"))
    assert record["keys"] and record["document"]["jobs"][JOB]["settings"]["models"]["strong"]["model"] == "claude-fable-5-2"
    assert json.loads(prod.resolved_json)["jobs"][JOB]["settings"]["models"]["default"]["model"] == "claude-fable-5-2"
    assert prod.resolved_sha256 != dev.resolved_sha256


def test_profile_and_capacity_overlay_produce_both_layers_in_order(tmp_path: Path) -> None:
    path = _checkout(tmp_path)
    overlay = tmp_path / "overlay.toml"
    overlay.write_text(OVERLAY, encoding="utf-8")
    config = load_config(path, profile="prod", overlay=overlay)
    assert [layer.get("layer") for layer in config.layers] == [
        None, "runtime_profile", "capacity_overlay", "host-pins"]
    assert config.dagster.pool_limits["inference_teams"] == 1 and _review(config).models["strong"].model == "claude-fable-5-2"
    resolved = json.loads(config.resolved_json)
    assert resolved["configuration_profile"]["name"] == "prod" and resolved["configuration_overlay"]["keys"]


def test_a_prod_cell_fingerprint_differs_from_dev_for_the_same_inputs(tmp_path: Path) -> None:
    path = _checkout(tmp_path)
    prints = {}
    for name in ("dev", "prod"):
        review = _review(load_config(path, profile=name))
        profile = review.models["default"]
        prints[name] = cell_fingerprint(spec(
            provider=profile.provider, model=profile.model, reasoning=profile.reasoning,
            max_input_tokens=profile.max_input_tokens, max_output_tokens=profile.max_output_tokens,
            timeout_seconds=profile.timeout_seconds), capability())
    assert prints["dev"] != prints["prod"]


def test_the_semantic_settings_hash_differs_between_profiles() -> None:
    from appsec_review.config import semantic_settings_sha256

    assert (semantic_settings_sha256(_review(load_config(ROOT / "appsec-review.toml", profile="dev"))) !=
            semantic_settings_sha256(_review(load_config(ROOT / "appsec-review.toml", profile="prod"))))


# ---------------------------------------------------------------- the allowlist

BAD = [
    ("[runtime]\nruns_dir = 'elsewhere'\n", "rejected: runtime"),
    ("[jobs.job_review_intake.settings.model_preflight]\ntimeout_seconds = 1\n", "rejected: jobs.job_review_intake"),
    (f"[jobs.{JOB}.settings.teams]\nred_per_team = 1\n", f"rejected: jobs.{JOB}.settings.teams.red_per_team"),
    (f"[jobs.{JOB}.settings.rounds]\nmax_rounds = 4\n", f"rejected: jobs.{JOB}.settings.rounds.max_rounds"),
    (f"[jobs.{JOB}.settings.ship_block]\ncritical_requires_verifier = false\n", "settings.ship_block"),
    (f"[jobs.{JOB}.settings.verification]\nunknown_key = false\n", "settings.verification.unknown_key"),
    (f"[jobs.{JOB}.settings.retry]\nmax_attempts = 0\n", "settings.retry.max_attempts must be >= 1"),
    ("[jobs.job_poc_generation.settings.retry]\nmax_attempts = 0\n", "settings.retry.max_attempts must be >= 1"),
    (f"[jobs.{JOB}.settings.budgets]\nbudget_team_packages = 'unlimited'\n", "budgets.budget_team_packages"),
    (f"[jobs.{JOB}.workers]\n", "rejected: jobs.job_inference_security_review.workers"),
    ("[jobs.job_target_analysis_plan.settings.model]\nenabled = false\n", "model.enabled"),
    ("[jobs.job_target_analysis_plan.settings.model]\nworkers = 1\n", "model.workers"),
    ("[jobs.job_target_analysis_plan.settings.steps]\nx = 1\n", "rejected: jobs.job_target_analysis_plan.settings.steps"),
    ("[jobs.job_codeql_analysis.settings.model]\nmodel = 'x'\n", "rejected: jobs.job_codeql_analysis"),
    ("[jobs.job_project_build.settings.model]\nmax_input_tokens = '1'\n", "max_input_tokens must be a non-negative integer"),
    ("[jobs.job_project_build.settings.model]\nmodel = 5\n", "model must be a non-empty string"),
    ("[jobs.job_project_build.settings.model]\nmax_output_tokens = true\n", "max_output_tokens must be"),
    (f"[jobs.{JOB}.settings.models.strong]\nweights = 1\n", "models.strong.weights"),
    (f"[jobs.{JOB}.settings.models.Strong]\nmodel = 'x'\n", "model profile name is invalid"),
    (f"[jobs.{JOB}.settings.roles.independent_verifier]\nworkers = 9\n", "roles.independent_verifier.workers"),
    (f"[jobs.{JOB}.settings.budgets]\nmax_model_turns = 1.5\n", "max_model_turns must be"),
    (f"[jobs.{JOB}.settings.first_check]\nadmit_everything = true\n", "first_check.*admit_everything"),
    (f"[jobs.{JOB}.settings.first_check]\nadmit_not_real = 'yes'\n", "first_check.*admit_not_real"),
    (f"[jobs.{JOB}.settings.first_check]\noutage_fallback_model = 'two words'\n", "first_check.*outage_fallback_model"),
    (f"[jobs.{JOB}.settings.first_check]\nmax_unusable_share = 10\n", "first_check.*max_unusable_share"),
    (f"[jobs.{JOB}.settings.first_check]\nmax_questions = 0\n", "first_check.*max_questions"),
    (f"[jobs.{JOB}.settings.pre_vetting]\nbatch_size = 0\n", "pre_vetting.*batch_size"),
    (f"[jobs.{JOB}.settings.pre_vetting]\nmodel_profile = 'no_such_profile'\n", "pre_vetting.*model_profile"),
    (f"[jobs.{JOB}.settings.pre_vetting]\nmax_issues = 5\n", "pre_vetting.*max_issues"),
    (f"[jobs.{JOB}.settings.first_check]\ncheck_admitted = 'most'\n", "first_check.*check_admitted"),
    (f"[jobs.{JOB}.settings.budgets]\n", "non-empty table"),
    ("", "non-empty table"),
]


@pytest.mark.parametrize("text, message", BAD)
def test_profile_keys_outside_the_allowlist_are_rejected(tmp_path: Path, text: str, message: str) -> None:
    path = _checkout(tmp_path, profile_text=text)
    with pytest.raises(ValueError, match=message):
        load_config(path, profile="prod")


@pytest.mark.parametrize("profile,expected", [
    ("dev", 200), ("copilot-dev", "all"), ("copilot-dev-astra-6.2", "all"), ("copilot-dev-gemini", "all"),
    ("copilot-dev-opus-5.5", "all"),
    ("prod", "all"), ("copilot-prod", "all"), ("copilot-carbon-prod", "all"),
    ("copilot-prod-astra-6.2", "all"), ("copilot-prod-opus-5.5", "all")])
def test_package_budget_profile_selection_preserves_other_safeguards(profile, expected) -> None:
    config = load_config(ROOT / "appsec-review.toml", profile=profile)
    review = _review(config)
    dev = load_config(ROOT / "appsec-review.toml", profile="dev")
    assert review.budgets.budget_team_packages == expected
    assert json.loads(config.resolved_json)["jobs"][JOB]["settings"]["budgets"]["budget_team_packages"] == expected
    production = expected == "all"
    teams = "auto" if profile == "copilot-dev" else 7 if production else 3
    assert review.teams == replace(_review(dev).teams, review_teams=teams)
    assert review.rounds == replace(_review(dev).rounds, max_active_claims=1000 if production else 10000)
    assert review.lanes == replace(_review(dev).lanes, exploration_enabled=production,
                                   exploration_reserve=20 if production else 1)
    resolved = json.loads(config.resolved_json)["jobs"][JOB]["settings"]
    assert resolved["teams"]["review_teams"] == teams
    assert resolved["rounds"]["max_active_claims"] == (1000 if production else 10000)
    assert review.retry == _review(dev).retry
    assert config.dagster.pool_limits == dev.dagster.pool_limits
    assert config.job("job_owasp_control_assessment").settings["enabled"] is True


@pytest.mark.parametrize("profile", ["dev", "copilot-dev", "prod", "copilot-prod", "copilot-carbon-prod",
                                    "copilot-prod-astra-6.2", "copilot-prod-opus-5.5"])
def test_profiles_preserve_automatic_completion_defaults(profile) -> None:
    config = load_config(ROOT / "appsec-review.toml", profile=profile)
    for job_id in ("job_poc_generation", "job_remediation_planning",
                   "job_remediation_validation", "job_dossier_publication"):
        assert config.job(job_id).settings["enabled"] is True


@pytest.mark.parametrize(("section", "key", "value"), [
    ("teams", "review_teams", "true"), ("teams", "review_teams", "0"), ("teams", "review_teams", "65"),
    ("rounds", "max_active_claims", '"1000"'), ("rounds", "max_active_claims", "0"),
    ("rounds", "max_active_claims", "100001"),
])
def test_profile_capacity_and_claim_bounds_are_typed(tmp_path, section, key, value):
    path = _checkout(tmp_path, profile_text=f"[jobs.{JOB}.settings.{section}]\n{key} = {value}\n")
    with pytest.raises(ValueError, match=key):
        load_config(path, profile="prod")


def test_profile_team_capacity_is_overridable_without_changing_claim_policy(tmp_path):
    path = _checkout(tmp_path)
    overlay = tmp_path / "capacity.toml"
    overlay.write_text(f"[jobs.{JOB}.settings.teams]\nreview_teams = 2\n", encoding="utf-8")
    base = _review(load_config(path, profile="prod"))
    changed = _review(load_config(path, profile="prod", overlay=overlay))
    assert base.teams.review_teams == 7 and changed.teams.review_teams == 2
    assert replace(changed, teams=base.teams) == base


def test_a_profile_sets_what_the_first_check_admits_and_its_second_model(tmp_path) -> None:
    from appsec_review.config import semantic_settings_sha256, semantic_settings_view

    path = _checkout(tmp_path, profile_text=f"[jobs.{JOB}.settings.first_check]\nadmit_true_but_harmless = true\n"
                                            "admit_not_real = true\noutage_fallback_model = 'model-b'\n")
    dev, changed = _review(load_config(path, profile="dev")), _review(load_config(path, profile="prod"))

    assert (dev.first_check.admit_true_but_harmless, dev.first_check.admit_not_real,
            dev.first_check.outage_fallback_model) == (False, False, "")
    assert changed == replace(dev, first_check=replace(
        dev.first_check, admit_true_but_harmless=True, admit_not_real=True, outage_fallback_model="model-b"))
    # The defaults leave the hash of the settings as it was before these existed.
    assert not {"admit_not_real", "outage_fallback_model"} & set(semantic_settings_view(dev)["settings"]["first_check"])
    assert semantic_settings_sha256(dev) != semantic_settings_sha256(changed)

    unchecked = replace(dev, first_check=replace(dev.first_check, check_admitted="none"))
    assert "check_admitted" not in semantic_settings_view(unchecked)["settings"]["first_check"]
    assert semantic_settings_sha256(dev) != semantic_settings_sha256(unchecked)
    neon = _review(load_config(ROOT / "appsec-review.toml", profile="copilot-prod-neon")).first_check
    assert neon == replace(dev.first_check, admit_true_but_harmless=False)

    copilot = _review(load_config(ROOT / "appsec-review.toml", profile="copilot-dev"))
    assert (copilot.models["first_check"].model, copilot.first_check.outage_fallback_model,
            copilot.reach_judgments.outage_fallback_model) == ("gemini-4-hydrogen", *["claude-haiku-5.5"] * 2)


def test_a_profile_sets_the_batches_and_the_model_of_the_score_before_vetting(tmp_path) -> None:
    from appsec_review.config import semantic_settings_sha256, semantic_settings_view

    path = _checkout(tmp_path, profile_text=f"[jobs.{JOB}.settings.pre_vetting]\nbatch_size = 5\n"
                                            "model_profile = 'planner'\n")
    dev, changed = _review(load_config(path, profile="dev")), _review(load_config(path, profile="prod"))

    assert (dev.pre_vetting.batch_size, dev.pre_vetting.model_profile) == (20, "first_check")
    assert changed == replace(dev, pre_vetting=replace(dev.pre_vetting, batch_size=5, model_profile="planner"))
    # The defaults leave the hash of the settings as it was before the score existed.
    assert "pre_vetting" not in semantic_settings_view(dev)["settings"]
    assert semantic_settings_sha256(dev) != semantic_settings_sha256(changed)


@pytest.mark.parametrize("value,expected", [('"all"', "all"), ("1", 1), ("599", 599)])
def test_profile_accepts_explicit_package_budget(tmp_path, value, expected) -> None:
    path = _checkout(tmp_path, profile_text=f"[jobs.{JOB}.settings.budgets]\nbudget_team_packages = {value}\n")
    assert _review(load_config(path, profile="prod")).budgets.budget_team_packages == expected


@pytest.mark.parametrize("value", ['"ALL"', '"200"', '"none"', "true", "false", "0", "-1", "1.5"])
def test_profile_rejects_invalid_package_budget(tmp_path, value) -> None:
    path = _checkout(tmp_path, profile_text=f"[jobs.{JOB}.settings.budgets]\nbudget_team_packages = {value}\n")
    with pytest.raises(ValueError, match="budgets.budget_team_packages"):
        load_config(path, profile="prod")


@pytest.mark.parametrize("name", ["max_model_turns", "max_input_tokens", "max_output_tokens", "max_retrieval_queries"])
def test_profile_budget_counts_take_a_ceiling_or_all(tmp_path, name) -> None:
    path = _checkout(tmp_path)

    def budget(value: str):
        (tmp_path / "profiles" / "prod.toml").write_text(f"[jobs.{JOB}.settings.budgets]\n{name} = {value}\n",
                                                         encoding="utf-8")
        return getattr(_review(load_config(path, profile="prod")).budgets, name)

    assert (budget('"all"'), budget("5000000")) == ("all", 5000000)
    for value in ('"ALL"', "true", "0", "-1"):
        with pytest.raises(ValueError, match=name):
            budget(value)


def test_typed_validation_still_runs_after_the_merge(tmp_path: Path) -> None:
    unknown_role = f"[jobs.{JOB}.settings.roles.independent_verifier]\nmodel_profile = 'nonexistent'\n"
    with pytest.raises(ValueError, match="nonexistent"):
        load_config(_checkout(_dir(tmp_path, "a"), profile_text=unknown_role), profile="prod")
    no_role = f"[jobs.{JOB}.settings.roles.invented_role]\nmodel_profile = 'default'\n"
    with pytest.raises(ValueError, match="no such table"):
        load_config(_checkout(_dir(tmp_path, "b"), profile_text=no_role), profile="prod")
    incomplete = f"[jobs.{JOB}.settings.models.extra]\nmodel = 'x'\n"
    with pytest.raises(ValueError):
        load_config(_checkout(_dir(tmp_path, "c"), profile_text=incomplete), profile="prod")


def _dir(base: Path, name: str) -> Path:
    (base / name).mkdir()
    return base / name


def test_a_missing_profile_file_is_a_clear_error(tmp_path: Path) -> None:
    shutil.copyfile(ROOT / "appsec-review.toml", tmp_path / "appsec-review.toml")
    with pytest.raises(FileNotFoundError):
        load_config(tmp_path / "appsec-review.toml", profile="prod")
    assert load_config(tmp_path / "appsec-review.toml", profile="dev").profile == "dev"


# ---------------------------------------------------------------- runs

def _target(tmp_path: Path) -> Path:
    target = tmp_path / "target"
    target.mkdir()
    (target / "main.py").write_text("def main():\n    return 1\n", encoding="utf-8")
    return target


def _everything_available(calls: list):
    def check(provider: str, names, *, timeout_seconds: int):
        calls.append((provider, tuple(sorted(names))))
        return {"provider": provider, "transport": True, "method": "catalog", "listed": sorted(names), "error": None,
                "models": {name: {"available": True, "detail": "listed"} for name in names}}
    return check


def test_model_preflight_and_connectivity_list_the_active_profiles_models(tmp_path: Path) -> None:
    path = _checkout(tmp_path)
    target = _target(tmp_path)
    for name, expected in (
        ("dev", ("claude-haiku-5-5", "claude-sonnet-4-6", "claude-sonnet-5-5")),
        ("prod", ("claude-fable-5-2", "claude-haiku-5-5", "claude-opus-5-5", "claude-sonnet-5-5")),
    ):
        config = load_config(path, profile=name)
        calls: list = []
        check = _everything_available(calls)
        from dataclasses import replace
        from appsec_review.jobs.job_target_acquisition.job import build_job as build_target_acquisition

        acq = replace(build_target_acquisition(), schedule_after=())
        outcome = GraphRunner(
            config,
            [acq, build_connectivity(check_models=check), build_intake(check_models=check)],
            dependencies={"job_model_connectivity": (), "job_review_intake": ("job_model_connectivity",)},
        ).run(
            target_root=target, source_fingerprint=source_fingerprint(target))
        assert outcome["status"] == "SUCCEEDED", outcome
        assert calls == [("claude-cli", expected), ("claude-cli", expected)], (name, calls)
        run_root = config.runtime.runs_dir / outcome["run_id"]
        document = json.loads(next(run_root.rglob("model-preflight.json")).read_text(encoding="utf-8"))
        assert sorted({item["model"] for item in document["required"]}) == list(expected)


def test_review_intake_freezes_the_profile_layer(tmp_path: Path) -> None:
    path = _checkout(tmp_path)
    target = _target(tmp_path)
    config = load_config(path, profile="prod")
    from dataclasses import replace
    from appsec_review.jobs.job_target_acquisition.job import build_job as build_target_acquisition

    acq = replace(build_target_acquisition(), schedule_after=())
    outcome = GraphRunner(config, [acq, build_intake()]).run(
        target_root=target, source_fingerprint=source_fingerprint(target))
    assert outcome["status"] == "SUCCEEDED"
    run_root = config.runtime.runs_dir / outcome["run_id"]
    manifest = json.loads((run_root / "data/configuration/manifest.json").read_text(encoding="utf-8"))
    assert manifest["source_sha256"] == config.source_sha256
    assert manifest["resolved_sha256"] == config.resolved_sha256
    intake = json.loads(next(run_root.rglob("review-intake.json")).read_text(encoding="utf-8"))["configuration"]
    assert intake["profile"] == "prod"
    assert [layer.get("layer") for layer in intake["layers"]] == [None, "runtime_profile", "host-pins"]
    assert intake["layers"][1]["sha256"] == config.profile_sha256


def test_review_intake_with_profile_and_overlay_and_with_dev(tmp_path: Path) -> None:
    path = _checkout(tmp_path)
    target = _target(tmp_path)
    overlay = tmp_path / "overlay.toml"
    overlay.write_text(OVERLAY, encoding="utf-8")
    config = load_config(path, profile="prod", overlay=overlay)
    from dataclasses import replace
    from appsec_review.jobs.job_target_acquisition.job import build_job as build_target_acquisition

    acq = replace(build_target_acquisition(), schedule_after=())
    outcome = GraphRunner(config, [acq, build_intake()]).run(
        target_root=target, source_fingerprint=source_fingerprint(target))
    intake = json.loads(next((config.runtime.runs_dir / outcome["run_id"]).rglob("review-intake.json")).read_text(
        encoding="utf-8"))["configuration"]
    assert [layer.get("layer") for layer in intake["layers"]] == [
        None, "runtime_profile", "capacity_overlay", "host-pins"]
    dev = load_config(path, profile="dev")
    outcome = GraphRunner(dev, [acq, build_intake()]).run(
        target_root=target, source_fingerprint=source_fingerprint(target))
    intake = json.loads(next((dev.runtime.runs_dir / outcome["run_id"]).rglob("review-intake.json")).read_text(
        encoding="utf-8"))["configuration"]
    assert intake["profile"] == "dev"
    assert [layer.get("layer") for layer in intake["layers"]] == [None, "host-pins"]


# ---------------------------------------------------------------- the model contract

def _call(job: str = "job_a"):
    request = {"schema": "appsec-review/x/1", "summary": {"n": 1}}
    return model_contract.Call(job, request, {"schema": "appsec-review/x/1"}, None)


def test_a_contract_is_bound_to_the_profile_it_was_recorded_under() -> None:
    masks = Masks.for_run("2026-10-21-0001")
    prod = model_contract.baseline_document([_call()], masks, run_id="2026-10-21-0001", profile="prod")
    assert prod["profile"] == "prod"
    assert not model_contract.check(prod, [_call()], masks, ROOT, profile="prod").failed
    mismatch = model_contract.check(prod, [_call()], masks, ROOT, profile="dev")
    assert mismatch.failed and "profile mismatch" in mismatch.input_problems[0]
    dev = model_contract.baseline_document([_call()], masks, run_id="2026-10-21-0001")
    assert dev["profile"] == "dev" and model_contract.check(dev, [_call()], masks, ROOT).failed is False
    legacy = {key: value for key, value in dev.items() if key != "profile"}
    assert not model_contract.check(legacy, [_call()], masks, ROOT, profile="dev").failed
    assert "profile mismatch" in model_contract.check(legacy, [_call()], masks, ROOT, profile="prod").input_problems[0]


def test_run_profile_reads_the_frozen_configuration(tmp_path: Path) -> None:
    configuration = tmp_path / "data" / "configuration"
    configuration.mkdir(parents=True)
    (configuration / "resolved.json").write_text(json.dumps({"configuration_profile": {"name": "prod"}}), encoding="utf-8")
    assert model_contract.run_profile(tmp_path) == "prod"
    (configuration / "resolved.json").write_text("{}", encoding="utf-8")
    assert model_contract.run_profile(tmp_path) == "dev"
    with pytest.raises(ValueError):
        model_contract.run_profile(tmp_path / "missing")


@pytest.mark.parametrize("profile", [
    "dev", "prod", "wsollers1-dev",
    "copilot-dev", "copilot-prod", "copilot-carbon-prod",
    "copilot-prod-astra-6.2", "copilot-prod-opus-5.5", "copilot-prod-opus-5.6", "copilot-prod-hybrid", "copilot-prod-neon",
    "copilot-prod-neon-hydrogen",
    "copilot-dev-astra-6.2", "copilot-dev-gemini", "copilot-dev-opus-5.5",
])
def test_all_runtime_profiles_pass_enabled_wave1_job_config_validators(
    tmp_path: Path, monkeypatch, profile: str
) -> None:
    from types import SimpleNamespace
    from appsec_review.config.loader import PROFILES
    from appsec_review.jobs.job_ci_configuration_analysis import job as ci_job
    from appsec_review.jobs.job_evidence_collection import job as evidence_job
    from appsec_review.jobs.job_security_tagging import job as tagging_job
    from appsec_review.orchestration.topology import enabled_wave1_dependencies
    from appsec_review.runtime.registry import builtin_registry
    from appsec_review.runtime.runner import JobRunner
    from appsec_review.runtime.selection import active_job_ids

    assert profile in PROFILES
    fingerprint = "a" * 64
    monkeypatch.setattr(ci_job, "load_accepted_catalog",
                        lambda *_a, **_kw: {"source_fingerprint": fingerprint})
    monkeypatch.setattr(evidence_job, "load_target_catalog",
                        lambda *_a, **_kw: SimpleNamespace(source_fingerprint=fingerprint))
    monkeypatch.setattr(evidence_job, "load_accepted_plan",
                        lambda *_a, **_kw: {"source_fingerprint": fingerprint})
    monkeypatch.setattr(tagging_job, "resolve_context_manifest", lambda *_a, **_kw: {})

    registry = builtin_registry()
    loaded = load_config(ROOT / "appsec-review.toml", profile=profile)
    runs_dir = tmp_path / f"runs-{profile}"
    config = replace(loaded, runtime=replace(loaded.runtime, runs_dir=runs_dir))
    deps = enabled_wave1_dependencies(set(active_job_ids(config, config.jobs)), set(registry.job_ids()))
    assert deps is not None
    enabled = sorted(deps)
    assert len(enabled) == 51
    assert "job_cbmc_analysis" not in enabled and "job_esbmc_analysis" not in enabled
    cbmc_loaded = load_config(ROOT / "appsec-review.toml", profile=profile, cbmc=True)
    cbmc_deps = enabled_wave1_dependencies(set(active_job_ids(cbmc_loaded, cbmc_loaded.jobs)), set(registry.job_ids()))
    assert cbmc_deps is not None and len(cbmc_deps) == 52 and 'job_cbmc_analysis' in cbmc_deps

    class _ValidatorContextProxy:
        def __init__(self, inner, upstream_handoffs):
            self._inner = inner
            self.upstream_handoffs = upstream_handoffs

        def __getattr__(self, name):
            return getattr(self._inner, name)

    runner = JobRunner(config)
    run_id = "2026-11-30-0001"
    run_root = runs_dir / run_id
    target = tmp_path / "target"
    target.mkdir(exist_ok=True)
    for job_id in enabled:
        job = registry.build(job_id)
        attempt_rel = f"jobs/{job_id}/default/attempt_0001"
        (run_root / attempt_rel / "logs").mkdir(parents=True, exist_ok=True)
        upstream_handoffs = {dep: {} for dep in deps[job_id]}
        context = runner._context(
            job,
            {
                "run_id": run_id,
                "attempt_id": "attempt_0001",
                "attempt_path": attempt_rel,
                "trigger": "dagster",
                "resolved_config_sha256": config.resolved_sha256,
                "target_root": str(target),
                "source_fingerprint": fingerprint,
                "upstream_handoffs": upstream_handoffs,
            },
        )
        proxy = _ValidatorContextProxy(context, upstream_handoffs)
        for validator in job.input_validators:
            validator(proxy, None)
