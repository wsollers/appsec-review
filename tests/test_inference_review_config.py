from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from appsec_review.config import (
    CAPACITY_KEYS, PENDING_JOBS, InferenceSecurityReviewSettings, load_config, overlay_capacity_keys,
    semantic_settings_sha256, semantic_settings_view,
)
from appsec_review.config.host_pins import HOST_PINS_LAYER
from appsec_review.config.loader import OVERLAY_ENVIRONMENT
from appsec_review.config.operational import operational_changes
from appsec_review.jobs.cataloging import source_fingerprint
from appsec_review.jobs.job_review_intake import build_job as build_intake
from appsec_review.review.models import Role
from appsec_review.runtime import GraphRunner


ROOT = Path(__file__).parents[1]
JOB = "job_inference_security_review"
SECTION = f"[jobs.{JOB}.settings"


def _variant(tmp_path: Path, *replacements: tuple[str, str], suffix: str = "", overlay: str | None = None):
    source = (ROOT / "appsec-review.toml").read_text(encoding="utf-8")
    for old, new in replacements:
        assert old in source, old
        source = source.replace(old, new, 1)
    path = tmp_path / "appsec-review.toml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source + suffix, encoding="utf-8")
    overlay_path = None
    if overlay is not None:
        overlay_path = tmp_path / "local-overlay.toml"
        overlay_path.write_text(overlay, encoding="utf-8")
    return load_config(path, overlay=overlay_path)


def _settings(config) -> InferenceSecurityReviewSettings:
    settings = config.job(JOB).typed_settings
    assert isinstance(settings, InferenceSecurityReviewSettings)
    return settings


# ---------------------------------------------------------------- defaults


def test_repository_defaults_load_as_typed_frozen_settings() -> None:
    config = load_config(ROOT / "appsec-review.toml")
    settings = _settings(config)
    assert (settings.teams.review_teams, settings.teams.red_per_team, settings.teams.blue_per_team,
            settings.teams.verifier_per_team) == (3, 1, 1, 1)
    assert settings.lanes.lead_budget_share == 0.5 and settings.lanes.hunt_budget_share == 0.5
    assert settings.lanes.lead_admission == ("critical", "high")
    assert settings.lanes.lead_admission_basis == "either"
    assert (settings.lanes.lead_max_claims_per_package, settings.lanes.hunt_max_units,
            settings.lanes.hunt_max_claims_per_package) == (3, "all", 5)
    assert settings.budgets.budget_team_packages == 200
    assert {settings.budgets.max_model_turns, settings.budgets.max_input_tokens, settings.budgets.max_output_tokens,
            settings.budgets.max_retrieval_queries} == {"all"}
    assert settings.retry.backoff_seconds == (2, 10)
    assert settings.rounds.max_rounds == 1
    assert settings.models["default"].max_queries == 40
    # T-5023: the shipped first-pass worker limits; 32000/8000 exhausted every red-team cell on run 2026-11-15-0002.
    assert (settings.models["default"].max_input_tokens, settings.models["default"].max_output_tokens) == (128000, 32000)
    verifier = settings.roles[Role.INDEPENDENT_VERIFIER]
    # T-5055: the verifier runs on a second model so distinct-model verification and chain verification complete.
    assert verifier.model_profile == "verifier" and verifier.workers == 4
    assert settings.models["verifier"].model == "claude-sonnet-5-5"
    assert settings.profile_for(Role.INDEPENDENT_VERIFIER) is settings.models["verifier"]
    assert settings.profile_for(Role.RED_TEAM_ANALYST).model != settings.models["verifier"].model
    assert Role.BLUE_TEAM_REFUTER in verifier.require_distinct_from_roles
    assert settings.profile_for(Role.HYPOTHESIS_HUNTER) is settings.models["default"]
    # Only exceptions to cwe-impact-derivation/1 are configured; CWE-89 is derived from the catalog.
    overrides = settings.scoring.cwe_impact_overrides
    assert set(overrides) == {"CWE-79", "CWE-190", "CWE-209", "CWE-476", "CWE-502", "CWE-601"}
    assert overrides["CWE-79"].impact_class == "medium" and overrides["CWE-79"].reason
    assert "CWE-89" not in overrides
    assert settings.as_document()["scoring"]["cwe_impact_overrides"]["CWE-601"]["impact_class"] == "low"
    assert settings.poc.execution_enabled is False and settings.poc.network == "none"
    assert settings.poc.eligibility_rules[0].values == ("HIGH", "CRITICAL")
    with pytest.raises(AttributeError):
        settings.teams.review_teams = 1  # type: ignore[misc]
    assert config.dagster.pool_limits["inference_teams"] == 2
    assert config.dagster.pool_limits["inference_score"] == 4
    assert "max_cost_usd" not in json.dumps(settings.as_document())


def test_registered_job_is_resolved_with_the_registry_set_and_package_bounds() -> None:
    from appsec_review.runtime.registry import builtin_registry

    config = load_config(ROOT / "appsec-review.toml")
    assert JOB in config.jobs and not config.pending_jobs and not PENDING_JOBS
    assert set(config.jobs) == set(builtin_registry().job_ids())
    resolved = json.loads(config.resolved_json)
    assert "pending_jobs" not in resolved
    assert resolved["jobs"][JOB]["settings"]["teams"]["review_teams"] == 3
    assert tuple(config.job(JOB).steps) == ("scope", "triage", "packages", "lead_review", "hunt_review",
                                            "club_verification", "merge", "adjudicate", "scoring",
                                            "attack_chains", "completeness", "publication")
    from appsec_review.review.packages import PackageSettings
    packages = PackageSettings.from_review_settings(_settings(config))
    assert packages.admit_severities == ("critical", "high")
    assert (packages.hunt_max_units, packages.max_package_bytes) == ("all", 65536)


def test_all_package_budget_is_typed_serialized_and_semantic(tmp_path: Path) -> None:
    finite = _settings(_variant(tmp_path / "finite"))
    all_packages = _settings(_variant(tmp_path / "all", ("budget_team_packages = 200",
                                                        'budget_team_packages = "all"')))
    assert all_packages.budgets.budget_team_packages == "all"
    assert all_packages.as_document()["budgets"]["budget_team_packages"] == "all"
    assert semantic_settings_sha256(all_packages) != semantic_settings_sha256(finite)


# ---------------------------------------------------------------- rejection


@pytest.mark.parametrize("replacement, message", [
    ((f"{SECTION}.teams]\n", f"{SECTION}.teams]\nsurplus = 1\n"), "teams has unknown settings: surplus"),
    ((f"{SECTION}.rounds]\n", f"{SECTION}.rounds]\nmode = 1\n"), "rounds has unknown settings: mode"),
    ((f"{SECTION}.models.default]\n", f"{SECTION}.models.default]\ntemperature = 1\n"),
     "models.default has unknown settings: temperature"),
    ((f"{SECTION}.scoring.providers.cvss_v4]\n", f"{SECTION}.scoring.providers.cvss_v4]\nflavour = \"x\"\n"),
     "providers.cvss_v4 has unknown settings: flavour"),
    ((f"{SECTION}.poc]\n", f"{SECTION}.poc]\nallow_anything = false\n"), "poc has unknown settings"),
    ((f"{SECTION}.routing]\n", f"{SECTION}.extra]\nx = 1\n{SECTION}.routing]\n"),
     "settings has unknown settings: extra"),
    ((f"{SECTION}.budgets]\n", f"{SECTION}.budgets]\nmax_cost_usd = 50.0\n"),
     "max_cost_usd is not supported: model results report tokens, not cost"),
])
def test_unknown_and_legacy_keys_are_rejected_at_every_level(tmp_path: Path, replacement, message) -> None:
    with pytest.raises(ValueError, match=message):
        _variant(tmp_path, replacement)


@pytest.mark.parametrize("old, new, message", [
    ("lead_budget_share = 0.5", "lead_budget_share = 1.5", "lead_budget_share must be a number between 0 and 1"),
    ("incomplete_gap_ratio = 0.25", "incomplete_gap_ratio = -0.1", "incomplete_gap_ratio must be"),
    ("review_teams = 3", "review_teams = 0", "review_teams must be an integer"),
    ("red_per_team = 1", "red_per_team = 0", "red_per_team must be an integer"),
    ("budget_team_packages = 200", "budget_team_packages = 0", "budget_team_packages must be an integer"),
    ('max_model_turns = "all"', "max_model_turns = true", "max_model_turns must be an integer"),
    ('lead_admission = ["critical", "high"]', 'lead_admission = ["critical"]',
     "must admit critical and high severity"),
    ('lead_admission = ["critical", "high"]', 'lead_admission = ["critical", "severe", "high"]',
     "lead_admission has unknown values: severe"),
    ('lead_admission_basis = "either"', 'lead_admission_basis = "scanner"',
     "lead_admission_basis must be one of: reported, assessed, either"),
    ("stable_rounds_required = 1", "stable_rounds_required = 9", "must not exceed max_rounds"),
    (f"{SECTION}.roles.independent_verifier]", f"{SECTION}.roles.chief_reviewer]", "unknown role: chief_reviewer"),
    ('model_profile = "default"\nrequire', 'model_profile = "deep"\nrequire', "unconfigured model profile: deep"),
    ('require_distinct_from_roles = ["hypothesis_hunter"', 'require_distinct_from_roles = ["independent_verifier"',
     "must not name the role itself"),
    ('require_distinct_from_roles = ["hypothesis_hunter"', 'require_distinct_from_roles = ["oracle"',
     "require_distinct_from_roles has unknown values: oracle"),
    ('reasoning = "high"\nmax_input_tokens = 128000\nmax_output_tokens = 32000\nmax_queries',
     'reasoning = "extreme"\nmax_input_tokens = 128000\nmax_output_tokens = 32000\nmax_queries',
     "reasoning must be one of"),
    ('"CWE-209" = { impact_class = "low"', '"CWE-209" = { impact_class = "severe"',
     "cwe_impact_overrides.CWE-209.impact_class must be one of"),
    ('"CWE-209" = { impact_class = "low"', '"SQLi" = { impact_class = "low"',
     "cwe_impact_overrides has an invalid CWE id: SQLi"),
    ('"CWE-209" = { impact_class = "low", reason = "error messages disclose diagnostic detail, not bulk '
     'application data" }', '"CWE-209" = { impact_class = "low", reason = " " }',
     "cwe_impact_overrides.CWE-209.reason must be a non-empty string"),
    ('"CWE-209" = { impact_class = "low", reason = "error messages disclose diagnostic detail, not bulk '
     'application data" }', '"CWE-209" = { impact_class = "low" }',
     "cwe_impact_overrides.CWE-209 is missing settings: reason"),
    ('"CWE-209" = { impact_class = "low"', '"CWE-209" = { weight = 1, impact_class = "low"',
     "cwe_impact_overrides.CWE-209 has unknown settings: weight"),
    ('"CWE-209" = { impact_class = "low"', '"CWE-209" = "low"\n"CWE-210" = { impact_class = "low"',
     "cwe_impact_overrides.CWE-209 must be a table"),
    ("[jobs.job_inference_security_review.settings.scoring.cwe_impact_overrides]",
     '[jobs.job_inference_security_review.settings.scoring.cwe_impact_classes]\n"CWE-89" = "critical"\n\n'
     "[jobs.job_inference_security_review.settings.scoring.cwe_impact_overrides]",
     "cwe_impact_classes was replaced by .*cwe_impact_overrides"),
    ("allow_docker_socket = false", "allow_docker_socket = true", "allow_docker_socket must be false"),
    ('network = "none"', 'network = "bridge"', "network must be none"),
    ('provider = "cvss_v4"\nfield', 'provider = "ssvc_v9"\nfield', "must name an enabled scoring provider"),
    ("backoff_seconds = [2, 10]", "backoff_seconds = [10, 2]", "backoff_seconds must be a non-decreasing"),
])
def test_ranges_and_references_are_validated(tmp_path: Path, old: str, new: str, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        _variant(tmp_path, (old, new))


# ---------------------------------------------------------------- local capacity overlay


OVERLAY = f"""
[jobs.{JOB}.settings.teams]
review_teams = 1

[orchestration.dagster.pools]
inference_teams = 1
scanner = 2
"""


@pytest.mark.parametrize("name, teams, io_slots, scanner", [
    ("prod-capacity-overlay.toml", None, 4, 4),
    ("smoke-capacity-overlay.toml", 8, 4, 4),
])
def test_checked_in_capacity_overlays_set_only_capacity(tmp_path: Path, name: str, teams: int | None,
                                                        io_slots: int, scanner: int) -> None:
    """Each overlay under test/acceptance validates as capacity and lands where its documentation says:
    the smoke overlay raises the team count and takes prod's I/O slots and scanner pool; the prod overlay
    leaves the profile's team count alone."""
    import tomllib
    path = ROOT / "test" / "acceptance" / name
    document = tomllib.loads(path.read_text(encoding="utf-8"))
    keys = overlay_capacity_keys(document)
    expected = {"orchestration.dagster.pools.scanner", "review_policy.resources.io_slots"}
    if teams is not None:
        expected |= {f"jobs.{JOB}.settings.teams.review_teams", "orchestration.dagster.pools.inference_teams"}
    assert set(keys) == expected
    base = _variant(tmp_path / "base")
    config = load_config(tmp_path / "base" / "appsec-review.toml", overlay=path)
    assert _settings(config).teams.review_teams == (teams if teams is not None else _settings(base).teams.review_teams)
    assert config.review_policy.resources.io_slots == io_slots
    assert config.dagster.pool_limits["scanner"] == scanner
    assert config.overlay_sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
    # Capacity never reaches the semantic settings that fingerprint cells.
    assert semantic_settings_sha256(_settings(config)) == semantic_settings_sha256(_settings(base))


def test_capacity_overlay_is_merged_frozen_and_hashed_as_its_own_layer(tmp_path: Path) -> None:
    base = _variant(tmp_path / "base")
    config = _variant(tmp_path / "overlaid", overlay=OVERLAY)
    overlay_path = tmp_path / "overlaid" / "local-overlay.toml"
    assert _settings(config).teams.review_teams == 1
    assert config.dagster.pool_limits["inference_teams"] == 1 and config.dagster.pool_limits["scanner"] == 2
    assert config.dagster.pool_limits["inference_score"] == 4
    expected_sha = hashlib.sha256(overlay_path.read_bytes()).hexdigest()
    assert config.overlay_sha256 == expected_sha and config.source_sha256 == base.source_sha256
    assert config.layers[1] == {"path": str(overlay_path.resolve()), "sha256": expected_sha,
                                "layer": "capacity_overlay"}
    # The unit session's host image pins are their own trailing layer; the overlay is the only difference.
    assert [layer.get("layer") for layer in base.layers] == [None, HOST_PINS_LAYER]
    assert [layer.get("layer") for layer in config.layers] == [None, "capacity_overlay", HOST_PINS_LAYER]
    assert config.layers[2] == base.layers[1]
    resolved = json.loads(config.resolved_json)
    assert resolved["configuration_overlay"]["sha256"] == expected_sha
    assert resolved["configuration_overlay"]["keys"] == [
        f"jobs.{JOB}.settings.teams.review_teams", "orchestration.dagster.pools.inference_teams",
        "orchestration.dagster.pools.scanner"]
    assert resolved["jobs"][JOB]["settings"]["teams"]["review_teams"] == 1
    assert resolved["orchestration"]["dagster"]["pools"]["inference_teams"] == 1
    assert config.resolved_sha256 != base.resolved_sha256
    assert "configuration_overlay" not in json.loads(base.resolved_json)


def test_capacity_overlay_can_be_named_by_environment(tmp_path: Path, monkeypatch) -> None:
    overlay = tmp_path / "env-overlay.toml"
    overlay.write_text("[orchestration.dagster.pools]\ninference_teams = 1\n", encoding="utf-8")
    monkeypatch.setenv(OVERLAY_ENVIRONMENT, overlay.as_uri())
    config = load_config(ROOT / "appsec-review.toml")
    assert config.dagster.pool_limits["inference_teams"] == 1
    assert config.overlay_path == overlay.resolve()


@pytest.mark.parametrize("overlay, message", [
    (f"[jobs.{JOB}.settings.budgets]\nbudget_team_packages = 999\n", "rejected: jobs.job_inference_security_review"
                                                                   ".settings.budgets"),
    (f"[jobs.{JOB}.settings.teams]\nred_per_team = 1\n", "rejected: .*teams.red_per_team"),
    ("[jobs.job_review_intake.settings.model_preflight]\ntimeout_seconds = 1\n", "rejected: jobs.job_review_intake"),
    ("[runtime]\nruns_dir = \"elsewhere\"\n", "rejected: runtime"),
    ("[orchestration.dagster]\nmax_concurrent = 64\n", "rejected: orchestration.dagster.max_concurrent"),
    (f"[jobs.{JOB}]\nworkers = 1\n", "rejected: jobs.job_inference_security_review.workers"),
    (f"[jobs.{JOB}.settings.teams]\nreview_teams = \"1\"\n", "review_teams must be an integer"),
    ("[orchestration.dagster.pools]\ninference_teams = 1.5\n", "pool limit is invalid"),
    ("[review_policy]\nmode = \"strict\"\n", "rejected: review_policy.mode"),
    ("[review_policy.resources]\ngpu = 1\n", "rejected: review_policy.resources.gpu"),
    ("[review_policy.resources]\nio_slots = \"4\"\n", "review_policy.resources.io_slots must be an integer"),
    ("[host_disk]\nkeep_free = 1\n", "unknown .host_disk. field"),
    ("[host_disk]\nfolder = \"host-disk\"\n", "host_disk.folder must be an absolute path"),
    ("[host_disk]\nkeep_free_mb = -1\n", "host_disk.keep_free_mb must be an integer"),
    ("", "must be a non-empty table"),
])
def test_capacity_overlay_rejects_every_other_key(tmp_path: Path, overlay: str, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        _variant(tmp_path, overlay=overlay)


def test_capacity_overlay_values_are_still_range_checked(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="review_teams must be an integer between 1 and 64"):
        _variant(tmp_path, overlay=f"[jobs.{JOB}.settings.teams]\nreview_teams = 0\n")
    with pytest.raises(ValueError, match="pool limits must be between 1 and 64"):
        _variant(tmp_path, overlay="[orchestration.dagster.pools]\ninference_teams = 0\n")
    with pytest.raises(ValueError, match="review_policy.resources.io_slots must be a positive integer"):
        _variant(tmp_path, overlay="[review_policy.resources]\nio_slots = 0\n")


def test_capacity_overlay_can_leave_the_team_count_to_the_dispatcher(tmp_path: Path) -> None:
    base = _variant(tmp_path / "base")
    config = _variant(tmp_path / "overlaid", overlay=f"[jobs.{JOB}.settings.teams]\nreview_teams = \"auto\"\n")
    assert _settings(config).teams.review_teams == "auto"
    assert semantic_settings_sha256(_settings(config)) == semantic_settings_sha256(_settings(base))


def test_capacity_overlay_sets_the_resource_budget(tmp_path: Path) -> None:
    base = _variant(tmp_path / "base")
    config = _variant(tmp_path / "overlaid", overlay="[review_policy.resources]\nio_slots = 8\n")
    assert base.review_policy.resources.io_slots == 6
    assert config.review_policy.resources.io_slots == 8
    assert config.review_policy.resources.cpu == base.review_policy.resources.cpu
    resolved = json.loads(config.resolved_json)
    assert resolved["review_policy"]["resources"]["io_slots"] == 8
    assert resolved["configuration_overlay"]["keys"] == ["review_policy.resources.io_slots"]


def test_capacity_overlay_names_the_drive_below_the_hosts_disk(tmp_path: Path) -> None:
    base = _variant(tmp_path / "base")
    config = _variant(tmp_path / "overlaid",
                      overlay="[host_disk]\nfolder = \"/opt/appsec-host-disk\"\nkeep_free_mb = 48640\n")
    for job_id in ("job_poc_generation", "job_remediation_validation"):
        assert base.job(job_id).host_disk.view() == {"folder": "", "keep_free_mb": 0}
        assert config.job(job_id).host_disk.view() == {"folder": "/opt/appsec-host-disk", "keep_free_mb": 48640}
    before, after = json.loads(base.resolved_json), json.loads(config.resolved_json)
    assert "host_disk" not in before
    # A run that started before the machine had the setting goes on with it, and the other way round.
    for one, other in ((before, after), (after, before)):
        assert {tuple(row["path"]): row["category"] for row in operational_changes(one, other)} == {
            ("configuration_overlay",): "provenance", ("host_disk", "folder"): "execution",
            ("host_disk", "keep_free_mb"): "execution"}


@pytest.mark.parametrize("profile", ["prod", "copilot-prod", "copilot-carbon-prod",
                                    "copilot-prod-astra-6.2", "copilot-prod-opus-5.5"])
def test_checked_in_prod_capacity_overlay_loads(profile: str) -> None:
    base = load_config(ROOT / "appsec-review.toml", profile=profile)
    config = load_config(ROOT / "appsec-review.toml", overlay=ROOT / "test/acceptance/prod-capacity-overlay.toml",
                         profile=profile)
    assert config.review_policy.resources.io_slots == 4
    assert config.dagster.pool_limits["scanner"] == 4
    assert _settings(config).teams.review_teams == _settings(base).teams.review_teams == 7
    assert config.profile == profile


def test_checked_in_wsollers1_capacity_overlay_and_copilot_carbon_prod_profile() -> None:
    import tomllib
    from appsec_review.jobs.job_review_intake.job import configured_models

    overlay_path = ROOT / "test/acceptance/WSOLLERS1-capacity-overlay.toml"
    overlay_doc = tomllib.loads(overlay_path.read_text(encoding="utf-8"))
    keys = overlay_capacity_keys(overlay_doc)
    assert f"jobs.{JOB}.settings.teams.review_teams" in keys
    assert "review_policy.resources.io_slots" in keys

    base = load_config(ROOT / "appsec-review.toml", profile="copilot-carbon-prod")
    overlaid = load_config(ROOT / "appsec-review.toml", profile="copilot-carbon-prod", overlay=overlay_path)
    assert base.profile == overlaid.profile == "copilot-carbon-prod"

    # Capacity overlay stays strictly non-semantic so cell fingerprints reuse across overlays.
    assert semantic_settings_sha256(_settings(overlaid)) == semantic_settings_sha256(_settings(base))

    # Every model slot across all model-bearing jobs targets Gemini 4 Carbon at high reasoning via Copilot SDK.
    resolved = json.loads(overlaid.resolved_json)
    models = configured_models(resolved)
    assert len(models) >= 13
    for entry in models:
        model_cfg = resolved["jobs"][entry["job_id"]]
        for part in entry["setting"].split("."):
            model_cfg = model_cfg[part]
        assert entry["provider"] == model_cfg["provider"] == "copilot-sdk"
        # These have their own model in every profile.
        if entry["setting"] in {"settings.models.third_look", "settings.models.second_opinion"}:
            continue
        # The first check of the leads left out stays on a cheap model in every profile.
        if entry["setting"] == "settings.models.first_check":
            assert (entry["model"], model_cfg["reasoning"]) == ("claude-haiku-5.5", "medium")
            continue
        # The statement checker must not be the model that wrote the statements.
        assert entry["model"] == model_cfg["model"]
        assert (entry["model"] == "gemini-4-carbon") is (entry["job_id"] != "job_lean_statement_check")
        assert model_cfg["reasoning"] == "high"
        assert model_cfg["max_output_tokens"] <= 256000

    dep_model = resolved["jobs"]["job_dependency_intelligence"]["settings"]["model"]
    assert dep_model["max_output_tokens"] == 256000 and dep_model["timeout_seconds"] == 900
    post_build_model = resolved["jobs"]["job_post_build_security_assessment"]["settings"]["model"]
    assert post_build_model["max_input_tokens"] == 800000

    review = _settings(overlaid)
    assert review.models["strong"].model == "gemini-4-carbon"
    assert review.models["strong"].reasoning == "high"
    assert review.budgets.budget_team_packages == "all"
    assert review.rounds.max_active_claims == 1000
    assert review.lanes.exploration_enabled is True and review.lanes.exploration_reserve == 20
    assert review.verifier_distinctness()["distinct"] is False

    # WSOLLERS1 cgroup-v2 capacity sizing.
    assert review.teams.review_teams == 6
    assert overlaid.review_policy.resources.cpu == 8
    assert overlaid.review_policy.resources.memory_mb == 10240
    assert overlaid.review_policy.resources.io_slots == 4
    assert overlaid.review_policy.resources.staging_memory_mb == 512
    assert overlaid.dagster.pool_limits["scanner"] == 4
    assert overlaid.dagster.pool_limits["cpp_build"] == 2
    assert overlaid.dagster.pool_limits["cpp_analysis"] == 4
    assert overlaid.dagster.pool_limits["inference_teams"] == 2


def test_capacity_key_allowlist_is_exposed() -> None:
    assert CAPACITY_KEYS == (f"jobs.{JOB}.settings.teams.review_teams", f"jobs.{JOB}.settings.result_cache.*",
                             "orchestration.dagster.pools.*", "review_policy.resources.*")
    assert overlay_capacity_keys({"orchestration": {"dagster": {"pools": {"index": 2}}}}) == (
        "orchestration.dagster.pools.index",)


def test_review_intake_records_the_overlay_layer(tmp_path: Path) -> None:
    from appsec_review.runtime import JobRunner

    config = _variant(tmp_path, overlay=OVERLAY)
    target = tmp_path / "target"
    target.mkdir()
    (target / "main.py").write_text("def main():\n    return 1\n", encoding="utf-8")
    outcome = JobRunner(config).run(build_intake(), target_root=target,
                                    source_fingerprint=source_fingerprint(target))
    assert outcome["status"]["status"] == "SUCCEEDED"
    run_root = config.runtime.runs_dir / outcome["run_id"]
    manifest = json.loads((run_root / "data/configuration/manifest.json").read_text(encoding="utf-8"))
    assert manifest["source_sha256"] == config.source_sha256
    assert manifest["selection"]["overlay"] == str(config.overlay_path)
    assert manifest["resolved_sha256"] == config.resolved_sha256
    assert manifest["sources"] == [dict(layer) for layer in config.layers]
    intake = json.loads(next(run_root.rglob("review-intake.json")).read_text(encoding="utf-8"))
    layers = intake["configuration"]["layers"]
    assert [layer.get("layer") for layer in layers] == [None, "capacity_overlay", HOST_PINS_LAYER]
    assert layers[1]["sha256"] == config.overlay_sha256


def test_review_intake_without_overlay_keeps_a_single_layer(tmp_path: Path) -> None:
    from appsec_review.runtime import JobRunner

    config = _variant(tmp_path)
    target = tmp_path / "target"
    target.mkdir()
    (target / "main.py").write_text("x = 1\n", encoding="utf-8")
    outcome = JobRunner(config).run(build_intake(), target_root=target,
                                    source_fingerprint=source_fingerprint(target))
    run_root = config.runtime.runs_dir / outcome["run_id"]
    intake = json.loads(next(run_root.rglob("review-intake.json")).read_text(encoding="utf-8"))
    # No overlay layer: the base document, then the host image pins every run binds.
    layers = intake["configuration"]["layers"]
    assert layers[0] == {"path": str(config.source_path), "sha256": config.source_sha256}
    assert [layer.get("layer") for layer in layers] == [None, HOST_PINS_LAYER]
    assert layers == [dict(layer) for layer in config.layers]


# ---------------------------------------------------------------- semantic view


def test_capacity_keys_are_excluded_from_the_semantic_view(tmp_path: Path) -> None:
    base = _settings(_variant(tmp_path / "base"))
    fewer_teams = _settings(_variant(tmp_path / "teams", overlay=OVERLAY))
    larger_budget = _settings(_variant(tmp_path / "budget", ("budget_team_packages = 200",
                                                             "budget_team_packages = 300")))
    other_share = _settings(_variant(tmp_path / "share", ("lead_budget_share = 0.5", "lead_budget_share = 0.6")))
    assert "review_teams" not in semantic_settings_view(base)["settings"]["teams"]
    assert semantic_settings_view(base)["settings"]["teams"]["red_per_team"] == 1
    assert semantic_settings_sha256(fewer_teams) == semantic_settings_sha256(base)
    assert semantic_settings_sha256(larger_budget) != semantic_settings_sha256(base)
    assert semantic_settings_sha256(other_share) != semantic_settings_sha256(base)
    assert base.as_document()["teams"]["review_teams"] == 3   # the full view still carries capacity


# ---------------------------------------------------------------- review scope (T-165, T-167)


def test_source_dispositions_and_stylistic_classes_load_from_the_repository_defaults() -> None:
    settings = _settings(load_config(ROOT / "appsec-review.toml"))
    dispositions = settings.source_dispositions
    assert "**/third_party/**" in dispositions.vendored and "**/node_modules/**" in dispositions.vendored
    assert dispositions.classify("third_party/zlib/inflate.c") == "vendored"
    assert dispositions.classify("native/third_party/lz4/tests/t.c") == "vendored"   # vendored wins over test
    assert dispositions.classify("src/sdk/client.cs") == "sdk"
    assert dispositions.classify("proto/api_pb2.py") == "generated"
    assert dispositions.classify("svc/tests/test_api.py") == "test"
    assert dispositions.classify("svc/api/handler.py") == "first_party" and dispositions.classify(None) == "first_party"
    [cppcheck] = settings.lead_filters.stylistic
    assert cppcheck.scanner == "tool-cppcheck"
    assert cppcheck.native_severities == ("style", "performance", "portability", "information")
    assert settings.lead_filters.stylistic_class("tool-cppcheck:2.14", "style", "unusedStructMember") is cppcheck
    assert settings.lead_filters.stylistic_class("tool-cppcheck", "error", "nullPointer") is None
    assert settings.lead_filters.stylistic_class("tool-semgrep", "INFO", "appsec-review.review-signal.sink.x") is None
    document = settings.as_document()
    assert document["source_dispositions"]["vendored"] == list(dispositions.vendored)
    assert document["lead_filters"]["stylistic"][0]["native_severities"] == ["style", "performance",
                                                                           "portability", "information"]
    with pytest.raises(AttributeError):
        dispositions.vendored = ()  # type: ignore[misc]


def test_review_scope_settings_are_semantic(tmp_path: Path) -> None:
    base = _settings(_variant(tmp_path / "base"))
    fewer = _settings(_variant(tmp_path / "fewer", ('vendored = ["**/third_party/**", ', 'vendored = [')))
    no_style = _settings(_variant(tmp_path / "style", (
        'native_severities = ["style", "performance", "portability", "information"]',
        'native_severities = ["performance", "portability", "information"]')))
    assert "**/third_party/**" not in fewer.source_dispositions.vendored
    assert semantic_settings_sha256(fewer) != semantic_settings_sha256(base)
    assert semantic_settings_sha256(no_style) != semantic_settings_sha256(base)
    assert semantic_settings_view(base)["settings"]["source_dispositions"]["sdk"] == ["**/sdk/**", "**/sdks/**"]


@pytest.mark.parametrize("old, new, message", [
    ('sdk = ["**/sdk/**", "**/sdks/**"]', 'sdk = ["**/sdk/**", "**/sdks/**"]\nfirst_party = ["src/**"]',
     "source_dispositions has unknown settings: first_party"),
    ('sdk = ["**/sdk/**", "**/sdks/**"]', 'sdk = ["/abs/sdk/**"]', "source_dispositions.sdk must be a list"),
    ('sdk = ["**/sdk/**", "**/sdks/**"]', 'sdk = ["**/sdk/**", "**/sdk/**"]', "source_dispositions.sdk repeats"),
    ('sdk = ["**/sdk/**", "**/sdks/**"]', 'sdk = "**/sdk/**"', "source_dispositions.sdk must be a list"),
    ('native_severities = ["style", "performance", "portability", "information"]', 'native_severities = []',
     "name native_severities or rule_ids"),
    ('scanner = "tool-cppcheck"\nnative_severities', 'scanner = "tool-cppcheck"\ncategory = "style"\nnative_severities',
     r"lead_filters.stylistic\[0\] has unknown settings: category"),
    ('[[jobs.job_inference_security_review.settings.lead_filters.stylistic]]\nscanner = "tool-cppcheck"',
     '[[jobs.job_inference_security_review.settings.lead_filters.stylistic]]\nscanner = ""',
     "scanner must be a scanner id or glob"),
])
def test_review_scope_settings_are_validated(tmp_path: Path, old: str, new: str, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        _variant(tmp_path, (old, new))


# ---------------------------------------------------------------- result memo

MEMO = f"{SECTION}.result_cache]"
MEMO_BLOCK = (f'{MEMO}\nenabled = true\nroles = ["blue_control", "blue_reachability"]\n'
              'endpoint = "redis://result-cache:6379/0"\nttl_seconds = 604800\nconnect_timeout_seconds = 0.5\n')


def test_result_cache_defaults_memoize_only_blue_tasks(tmp_path: Path) -> None:
    memo = _settings(load_config(ROOT / "appsec-review.toml")).result_cache
    assert (memo.enabled, memo.roles, memo.endpoint, memo.ttl_seconds, memo.connect_timeout_seconds) == (
        True, ("blue_control", "blue_reachability"), "redis://result-cache:6379/0", 604800, 0.5)
    absent = _settings(_variant(tmp_path, (MEMO_BLOCK, "")))
    assert absent.result_cache.enabled is False


@pytest.mark.parametrize(("old", "new", "message"), [
    ('roles = ["blue_control", "blue_reachability"]', 'roles = ["blue_control", "independent_verifier"]', "blue"),
    ('roles = ["blue_control", "blue_reachability"]', 'roles = ["adjudicate_claim"]', "blue"),
    ('roles = ["blue_control", "blue_reachability"]', 'roles = ["red_team_analyst"]', "blue"),
    ('roles = ["blue_control", "blue_reachability"]', "roles = []", "roles"),
    ('endpoint = "redis://result-cache:6379/0"', 'endpoint = "http://result-cache:6379"', "endpoint"),
    ('endpoint = "redis://result-cache:6379/0"', 'endpoint = "redis://user:secret@result-cache:6379/0"', "endpoint"),
    ('endpoint = "redis://result-cache:6379/0"', 'endpoint = "redis://result-cache:70000/0"', "endpoint"),
    ("ttl_seconds = 604800", "ttl_seconds = 10", "ttl_seconds"),
    ("ttl_seconds = 604800", "ttl_seconds = 99999999", "ttl_seconds"),
    ("connect_timeout_seconds = 0.5", "connect_timeout_seconds = 0.0", "connect_timeout_seconds"),
    ("connect_timeout_seconds = 0.5", "connect_timeout_seconds = 30", "connect_timeout_seconds"),
    ("connect_timeout_seconds = 0.5", "connect_timeout_seconds = 0.5\nshared = true", "shared"),
])
def test_result_cache_settings_are_closed_and_bounded(tmp_path: Path, old: str, new: str, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        _variant(tmp_path, (MEMO_BLOCK, MEMO_BLOCK.replace(old, new, 1)))


def test_result_cache_is_overlay_capacity_and_never_fingerprinted(tmp_path: Path) -> None:
    base = _settings(_variant(tmp_path / "base"))
    overlay = f'{MEMO}\nendpoint = "redis://127.0.0.1:6380/1"\nenabled = false\n'
    local = _variant(tmp_path / "local", overlay=overlay)
    memo = _settings(local).result_cache
    assert (memo.endpoint, memo.enabled, memo.roles) == ("redis://127.0.0.1:6380/1", False, base.result_cache.roles)
    assert "result_cache" not in semantic_settings_view(base)["settings"]
    assert semantic_settings_sha256(_settings(local)) == semantic_settings_sha256(base)
    assert base.as_document()["result_cache"]["ttl_seconds"] == 604800


# ---------------------------------------------------------------- Dagster pools


def test_pool_mapping_is_job_aware() -> None:
    from appsec_review.orchestration.dagster.adapter import _pool_for

    assert _pool_for("lead_review.teams", JOB) == "inference_teams"
    assert _pool_for("hunt_review.teams", JOB) == "inference_teams"
    assert _pool_for("club_verification.verify_propositions", JOB) == "inference_teams"
    assert _pool_for("scoring.score_claims", JOB) == "inference_score"
    for task in ("compose_candidates", "refute_candidates", "verify_weakest_links"):
        assert _pool_for(f"attack_chains.{task}", JOB) == "inference_teams"
    assert _pool_for("publication.publish_claim_ledger", JOB) == "lifecycle"
    assert _pool_for("publication.compare_approved_questions", JOB) == "inference_teams"
    assert _pool_for("publication.publish_handoff", JOB) == "lifecycle"
    for unit in ("scope.accept_manifest", "packages.assemble_hunt_packages", "merge.claims",
                 "adjudicate.apply_policy", "completeness.audit"):
        assert _pool_for(unit, JOB) == "application"
    from appsec_review.runtime.registry import builtin_registry
    for job_id in ("job_remediation_planning", "job_remediation_validation", "job_dossier_publication"):
        for unit in builtin_registry().build(job_id).units:
            step = unit.unit_id.split(".", 1)[0]
            expected = ("lifecycle" if step == "acceptance" else
                        "inference_teams" if step == "assess" else "application")
            assert _pool_for(unit.unit_id, job_id) == expected
    # Existing mappings for every other job are unchanged, with or without a job id.
    for job_id in (None, "job_owasp_control_assessment", "job_cpp_compiled_analysis"):
        assert _pool_for("validation.validate", job_id) == "owasp_validator"
        assert _pool_for("verification.verify", job_id) == "owasp_verification"
        assert _pool_for("compile.run", job_id) == "cpp_build"
        assert _pool_for("inference.review", job_id) == "cpp_analysis"
        assert _pool_for("ci_analysis.actionlint_scan", job_id) == "ci_linter"
        assert _pool_for("collection.semgrep_scan", job_id) == "scanner"
        assert _pool_for("build.symbol_index", job_id) == "index"
        assert _pool_for("__begin", job_id) == "lifecycle"
        assert _pool_for("publication.publish_handoff", job_id) == "application"
        assert _pool_for("scoring.score_claims", job_id) == "application"


def test_kev_lane_a_admission_is_typed_and_defaults_on(tmp_path: Path) -> None:
    assert _settings(load_config(ROOT / "appsec-review.toml")).lanes.lead_admission_kev is True
    disabled = _variant(tmp_path / "off", ("lead_admission_kev = true", "lead_admission_kev = false"))
    assert _settings(disabled).lanes.lead_admission_kev is False
    omitted = _variant(tmp_path / "omitted", ("lead_admission_kev = true\n", ""))
    assert _settings(omitted).lanes.lead_admission_kev is True
    with pytest.raises(ValueError, match="lead_admission_kev must be a Boolean"):
        _variant(tmp_path / "bad", ("lead_admission_kev = true", 'lead_admission_kev = "yes"'))


# ---------------------------------------------------------------- scoring model and rank weights (B1, B2)

MATRIX = f"{SECTION}.scoring.providers.application_risk_matrix"


def test_scoring_model_and_rank_weights_default_to_the_documented_values(tmp_path: Path) -> None:
    from appsec_review.review.packages import PackageSettings
    from appsec_review.review.ranking import RankWeights
    from appsec_review.review.scoring import registry_from_settings
    from appsec_review.review.scoring.risk_model import DEFAULT_RISK_MODEL

    settings = _settings(load_config(ROOT / "appsec-review.toml"))
    matrix = settings.scoring.providers["application_risk_matrix"]
    assert matrix.implementation == "application_risk_matrix/3"
    assert matrix.model.document() == DEFAULT_RISK_MODEL.document()
    assert settings.ranking == RankWeights()
    assert PackageSettings.from_review_settings(settings).rank_weights == RankWeights()
    registry = registry_from_settings(settings.scoring)
    assert registry.ids() == ("application_risk_matrix",)       # cvss_v4/ssvc_decision are not implemented
    assert registry.get("application_risk_matrix").model.document() == DEFAULT_RISK_MODEL.document()
    document = semantic_settings_view(settings)["settings"]
    assert document["ranking"]["advisory_kev"] == 250
    assert document["scoring"]["providers"]["application_risk_matrix"]["model"]["exploitability"]["bands"] == {
        "medium": 40, "high": 75}
    # Omitting the tables keeps the same defaults; application_risk_matrix/1 stays selectable without a model.
    from appsec_review.config.inference_review import parse_inference_review_settings

    raw = json.loads(load_config(ROOT / "appsec-review.toml").resolved_json)["jobs"][JOB]["settings"]
    raw.pop("ranking")
    raw["scoring"]["providers"]["application_risk_matrix"] = {"implementation": "application_risk_matrix/3"}
    parsed = parse_inference_review_settings(raw)
    assert parsed.ranking == RankWeights()
    assert parsed.scoring.providers["application_risk_matrix"].model.document() == DEFAULT_RISK_MODEL.document()
    raw["scoring"]["providers"]["application_risk_matrix"] = {"implementation": "application_risk_matrix/1"}
    legacy = parse_inference_review_settings(raw)
    assert legacy.scoring.providers["application_risk_matrix"].model is None
    assert registry_from_settings(legacy.scoring).get("application_risk_matrix").implementation_version == (
        "application_risk_matrix/1")


def test_scoring_and_ranking_tuning_changes_the_semantic_fingerprint(tmp_path: Path) -> None:
    base = _settings(_variant(tmp_path / "base"))
    ranking = _settings(_variant(tmp_path / "ranking", ("advisory_kev = 250", "advisory_kev = 400")))
    bands = _settings(_variant(tmp_path / "bands", ("medium = 40\nhigh = 75", "medium = 45\nhigh = 75")))
    assert ranking.ranking.advisory_kev == 400
    assert bands.scoring.providers["application_risk_matrix"].model.exploitability.bands["medium"] == 45
    hashes = {semantic_settings_sha256(item) for item in (base, ranking, bands)}
    assert len(hashes) == 3


@pytest.mark.parametrize("old, new, message", [
    ("advisory_kev = 250", "advisory_kev = 2500", "ranking.advisory_kev must be an integer between 0 and 1000"),
    ("lps = 1000", "lps = 1000\nbogus = 1", "ranking has unknown settings: bogus"),
    ("lps = 1000", "lps = 0.5", "ranking.lps must be an integer"),
    ('implementation = "application_risk_matrix/3"', 'implementation = "application_risk_matrix/7"',
     "implementation must be one of"),
    ('implementation = "application_risk_matrix/3"', 'implementation = "application_risk_matrix/1"',
     "application_risk_matrix/1 takes no"),
    ('implementation = "application_risk_matrix/3"', 'implementation = "application_risk_matrix/3"\nweights = 1',
     "providers.application_risk_matrix has unknown settings: weights"),
    ("verification = { supported = 20, confirmed = 40 }", "verification = { supported = 50, confirmed = 40 }",
     "exploitability.points.verification must not decrease"),
    ("verification = { supported = 20, confirmed = 40 }", "verification = { supported = 20 }",
     "points.verification must give points for exactly: supported, confirmed"),
    ("verification = { supported = 20, confirmed = 40 }",
     "verification = { supported = 20, confirmed = 40 }\nepss = { high = 10 }",
     "exploitability.points has an unknown factor: epss"),
    ("verification = { supported = 20, confirmed = 40 }",
     "verification = { supported = 20, confirmed = 40 }\nthreat = { not_listed = 0, kev_listed = 10 }",
     "may not use factor threat"),
    ("medium = 40\nhigh = 75", "medium = 80\nhigh = 75", "exploitability.bands.medium must be below bands.high"),
    ("medium = 40\nhigh = 75", "medium = 40\nhigh = 75\ncritical = 99", "exactly medium and high"),
    ('high = { low = "low", medium = "medium", high = "high" }',
     'high = { low = "low", medium = "medium", high = "low" }', "must not decrease as exploitability rises"),
])
def test_scoring_model_and_rank_weights_are_validated(tmp_path: Path, old: str, new: str, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        _variant(tmp_path, (old, new))


# ---------------------------------------------------------------- ship-block policy and verifier distinctness

VERIFIER_PROFILE = f"""
{SECTION}.models.verifier]
provider = "claude-cli"
model = "claude-verifier-model"
reasoning = "high"
max_input_tokens = 32000
max_output_tokens = 8000
max_queries = 40
max_turns = 12
timeout_seconds = 600
"""


def test_ship_block_and_verification_default_to_the_recorded_decisions(tmp_path: Path) -> None:
    settings = _settings(load_config(ROOT / "appsec-review.toml"))
    assert settings.ship_block.blocking_technical_severities == ("high", "critical")
    assert settings.ship_block.kev_dependency_blocks is True
    assert settings.ship_block.dependency_lead_families == ("dependency_advisory", "artifact_scanner")
    assert settings.verification.require_distinct_model_for_ship_blocking is True
    # T-5055: the verifier runs on a second model, so verification is distinct; the hunt planner (settings.hunting,
    # no claims) is the other frontier-model profile; analysts, hunters, refuters and judge stay on default.
    assert {name: profile.model for name, profile in settings.models.items()} == {
        "default": "claude-haiku-5-5", "triage": "claude-haiku-5-5", "first_check": "claude-haiku-5-5",
        "third_look": "claude-haiku-5-5", "second_opinion": "claude-sonnet-5-5", "verifier": "claude-sonnet-5-5",
        "planner": "claude-sonnet-5-5"}
    record = settings.verifier_distinctness()
    assert record["distinct"] is True and record["warning"] is None
    # Omitting both tables keeps the same defaults.
    source = (ROOT / "appsec-review.toml").read_text(encoding="utf-8")
    tables = []
    for name in ("verification", "ship_block"):
        start = source.index(f"{SECTION}.{name}]")
        tables.append((source[start:source.index("\n[", start) + 1], ""))
    omitted = _settings(_variant(tmp_path / "omitted", *tables))
    assert omitted.ship_block == settings.ship_block and omitted.verification == settings.verification


def test_a_distinct_verifier_profile_clears_the_warning_and_changes_the_fingerprint(tmp_path: Path) -> None:
    # The checked-in verifier profile is distinct; pointing the verifier back at "default" records the warning.
    base = _settings(_variant(tmp_path / "base", ('workers = 4\nmodel_profile = "verifier"',
                                                   'workers = 4\nmodel_profile = "default"')))
    assert base.verifier_distinctness()["distinct"] is False
    assert "ship_blocking_pending_distinct_verification" in base.verifier_distinctness()["warning"]
    verifier = f'{SECTION}.models.verifier]\nprovider = "claude-cli"\nmodel = '
    distinct = _settings(_variant(tmp_path / "distinct", (f'{verifier}"claude-sonnet-5-5"',
                                                         f'{verifier}"claude-verifier-model"')))
    record = distinct.verifier_distinctness()
    assert record["distinct"] is True and record["warning"] is None
    assert record["verifier"] == {"provider": "claude-cli", "model": "claude-verifier-model"}
    assert set(record["red"]) == {"hypothesis_hunter", "red_team_analyst"}
    off = _settings(_variant(tmp_path / "off", ("require_distinct_model_for_ship_blocking = true",
                                                "require_distinct_model_for_ship_blocking = false")))
    assert off.verifier_distinctness()["warning"] is None and off.verifier_distinctness()["distinct"] is True
    critical = _settings(_variant(tmp_path / "critical", ('blocking_technical_severities = ["high", "critical"]',
                                                          'blocking_technical_severities = ["critical"]')))
    assert critical.ship_block.blocking_technical_severities == ("critical",)
    assert len({semantic_settings_sha256(item) for item in (base, distinct, off, critical)}) == 4


_PAIR = ("require_distinct_model_for_ship_blocking = true",
         'require_distinct_model_for_ship_blocking = true\nindependent_verifiers = ["verifier", "{}"]')


def test_two_verifiers_are_listed_and_one_verifier_keeps_its_identity(tmp_path: Path) -> None:
    single = _settings(load_config(ROOT / "appsec-review.toml"))
    assert [item.name for item in single.verifier_slots()] == ["verifier"]
    assert "independent_verifiers" not in single.as_document()["verification"]
    assert "verifiers" not in single.verifier_distinctness()
    finder = 'thinking counts against output).\nprovider = "claude-cli"\nmodel = "{}"'
    pair = _settings(_variant(tmp_path / "pair", (_PAIR[0], _PAIR[1].format("default")),
                              (finder.format("claude-haiku-5-5"), finder.format("gemini-4-neon"))))
    assert [(item.name, item.model) for item in pair.verifier_slots()] == [
        ("verifier", "claude-sonnet-5-5"), ("default", "gemini-4-neon")]
    # One of the two is no finder's model, so the pair stays distinct although the other one is.
    assert pair.verifier_distinctness()["distinct"] is True
    assert [item["profile"] for item in pair.verifier_distinctness()["verifiers"]] == ["verifier", "default"]
    assert semantic_settings_sha256(pair) != semantic_settings_sha256(single)


@pytest.mark.parametrize("value, message", [
    ('["verifier", "planner"]', "are the same model"),
    ('["verifier", "default"]', "are models of the same family"),
    ('["verifier", "verifier"]', "must not name a profile twice"),
    ('["verifier", "absent"]', "names an unconfigured model profile: absent"),
    ('["default"]', "must contain verifier"),
    ("[]", "must be a non-empty array"),
], ids=["same-model", "same-family", "same-profile", "unknown", "role-profile-left-out", "empty"])
def test_unusable_verifier_lists_are_refused_at_load(tmp_path: Path, value: str, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        _settings(_variant(tmp_path, (_PAIR[0], f"{_PAIR[0]}\nindependent_verifiers = {value}")))


@pytest.mark.parametrize("old, new, message", [
    ('blocking_technical_severities = ["high", "critical"]', 'blocking_technical_severities = ["urgent"]',
     "ship_block.blocking_technical_severities has unknown bands"),
    ('blocking_technical_severities = ["high", "critical"]', "blocking_technical_severities = []",
     "at least one band"),
    ("kev_dependency_blocks = true", 'kev_dependency_blocks = "yes"', "kev_dependency_blocks must be a Boolean"),
    ('dependency_lead_families = ["dependency_advisory", "artifact_scanner"]', 'dependency_lead_families = ["pip"]',
     "unknown lead families: pip"),
    ("kev_dependency_blocks = true", "kev_dependency_blocks = true\ncvss_threshold = 7",
     "ship_block has unknown settings: cvss_threshold"),
    ("require_distinct_model_for_ship_blocking = true", "require_distinct_model_for_ship_blocking = 1",
     "require_distinct_model_for_ship_blocking must be a Boolean"),
    ("require_distinct_model_for_ship_blocking = true",
     "require_distinct_model_for_ship_blocking = true\nrequire_distinct_provider = true",
     "verification has unknown settings: require_distinct_provider"),
])
def test_ship_block_and_verification_settings_are_validated(tmp_path: Path, old: str, new: str, message: str) -> None:
    with pytest.raises(ValueError, match=message):
        _variant(tmp_path, (old, new))


# ---------------------------------------------------------------- the judge and PoC candidates


def test_the_judge_is_off_by_default_until_it_is_an_escalation_and_the_poc_gate_is_typed(tmp_path: Path) -> None:
    """Review protocol v3 D9 (T-5035): the judge is disabled in the repository configuration; its record stays
    typed with when = "all" so enabling it needs no other change."""
    from appsec_review.config import JudgeSettings, PocCandidateSettings

    settings = _settings(load_config(ROOT / "appsec-review.toml"))
    judge = settings.roles[Role.ADJUDICATION_JUDGE]
    assert isinstance(judge, JudgeSettings) and settings.judge is judge        # every affirmed claim is judged
    assert (judge.when, judge.judges_per_claim, judge.enabled, judge.model_profile) == ("all", 1, True, "default")
    assert (judge.max_why_chars, judge.max_cited_rows_per_side, judge.max_cited_row_chars) == (600, 12, 400)
    assert judge.require_distinct_from_roles == (Role.HYPOTHESIS_HUNTER, Role.RED_TEAM_ANALYST,
                                                 Role.BLUE_TEAM_REFUTER)
    assert settings.profile_for(Role.ADJUDICATION_JUDGE) is settings.models["default"]
    assert settings.poc_candidates == PocCandidateSettings(accept_partly=True,
                                                           risk_ratings=("low", "medium", "high", "critical"))
    assert settings.as_document()["roles"]["adjudication_judge"]["when"] == "all"


def test_judge_and_poc_candidate_settings_are_validated_and_semantic(tmp_path: Path) -> None:
    base = _settings(_variant(tmp_path / "base"))
    judge = f"{SECTION}.roles.adjudication_judge]"
    disagreement = _settings(_variant(tmp_path / "a", (f'{judge}\nenabled = true\nwhen = "all"',
                                                       f'{judge}\nenabled = true\nwhen = "disagreement"')))
    assert disagreement.judge.when == "disagreement"
    assert semantic_settings_sha256(disagreement) != semantic_settings_sha256(base)
    off = _settings(_variant(tmp_path / "b", (f'{judge}\nenabled = true', f'{judge}\nenabled = false')))
    assert off.judge is None and off.roles[Role.ADJUDICATION_JUDGE].enabled is False
    assert semantic_settings_sha256(off) != semantic_settings_sha256(base)
    strict = _settings(_variant(tmp_path / "c", ("accept_partly = true", "accept_partly = false")))
    assert strict.poc_candidates.accept_partly is False
    assert semantic_settings_sha256(strict) != semantic_settings_sha256(base)
    ratings = _settings(_variant(tmp_path / "d", ('risk_ratings = ["low", "medium", "high", "critical"]',
                                                  'risk_ratings = ["high"]')))
    assert ratings.poc_candidates.risk_ratings == ("high",)
    # A model profile of its own changes the judge's profile and nothing else about the other roles.
    extra = f'\n{SECTION}.models.judge]\nprovider = "claude-cli"\nmodel = "claude-judge"\nreasoning = "high"\n' \
            'max_input_tokens = 32000\nmax_output_tokens = 8000\nmax_queries = 40\nmax_turns = 12\n' \
            'timeout_seconds = 600\n'
    distinct = _settings(_variant(tmp_path / "e", (f'{judge}\nenabled = true\nwhen = "all"\njudges_per_claim = 1\n'
                                                   'workers = 4\nmodel_profile = "default"',
                                                   f'{judge}\nenabled = true\nwhen = "all"\njudges_per_claim = 1\n'
                                                   'workers = 4\nmodel_profile = "judge"'), suffix=extra))
    assert distinct.profile_for(Role.ADJUDICATION_JUDGE).model == "claude-judge"
    assert distinct.profile_for(Role.INDEPENDENT_VERIFIER).model == base.profile_for(Role.INDEPENDENT_VERIFIER).model


@pytest.mark.parametrize("old, new, message", [
    ('when = "all"', 'when = "sometimes"', "when must be one of"),
    ("judges_per_claim = 1", "judges_per_claim = 0", "judges_per_claim"),
    ("judges_per_claim = 1", "judges_per_claim = 6", "judges_per_claim"),
    ("max_why_chars = 600", "max_why_chars = 0", "max_why_chars"),
    ("max_cited_rows_per_side = 12", "max_cited_rows_per_side = 33", "max_cited_rows_per_side"),
    ("enabled = true\nwhen", "enabled = 1\nwhen", "enabled must be a Boolean"),
    ("accept_partly = true", "accept_partly = 1", "accept_partly must be a Boolean"),
    ('risk_ratings = ["low", "medium", "high", "critical"]', 'risk_ratings = ["severe"]',
     "risk_ratings has unknown values"),
    ('risk_ratings = ["low", "medium", "high", "critical"]', 'risk_ratings = ["high", "high"]', "distinct strings"),
])
def test_judge_and_poc_candidate_settings_reject_invalid_values(tmp_path: Path, old: str, new: str,
                                                                  message: str) -> None:
    with pytest.raises(ValueError, match=message):
        _variant(tmp_path, (old, new))


def test_only_the_judge_may_carry_judge_keys_and_it_cannot_name_itself(tmp_path: Path) -> None:
    verifier = f"{SECTION}.roles.independent_verifier]"
    with pytest.raises(ValueError, match="unknown settings"):
        _variant(tmp_path / "a", (f'{verifier}\nworkers = 4', f'{verifier}\nwhen = "all"\nworkers = 4'))
    with pytest.raises(ValueError, match="must not name the role itself"):
        _variant(tmp_path / "b", ('require_distinct_from_roles = ["hypothesis_hunter", "red_team_analyst", '
                                  '"blue_team_refuter"]\nmax_why_chars',
                                  'require_distinct_from_roles = ["adjudication_judge"]\nmax_why_chars'))


def test_derived_continuity_is_typed_configured_and_part_of_the_semantic_settings_identity() -> None:
    from dataclasses import replace
    from appsec_review.config import load_config
    from appsec_review.config.inference_review import semantic_settings_sha256
    settings = load_config(ROOT / "appsec-review.toml").job("job_inference_security_review").typed_settings
    assert settings.attack_chains.derived_continuity == ("same_native_executable",)
    assert settings.as_document()["attack_chains"]["derived_continuity"] == ["same_native_executable"]
    disabled = replace(settings, attack_chains=replace(settings.attack_chains, derived_continuity=()))
    assert semantic_settings_sha256(disabled) != semantic_settings_sha256(settings)


def test_lead_admission_basis_is_closed_and_defaults_to_either(tmp_path: Path) -> None:
    """lanes.lead_admission_basis selects which severity lead_admission weighs; the earlier policy stays selectable."""
    from appsec_review.review.packages import PackageSettings
    reported = _variant(tmp_path / "reported", ('lead_admission_basis = "either"', 'lead_admission_basis = "reported"'))
    assert _settings(reported).lanes.lead_admission_basis == "reported"
    assert PackageSettings.from_review_settings(_settings(reported)).admission_basis == "reported"
    omitted = _variant(tmp_path / "omitted", ('lead_admission_basis = "either"\n', ""))
    assert _settings(omitted).lanes.lead_admission_basis == "either"
    with pytest.raises(ValueError, match="lead_admission_basis must be one of"):
        _variant(tmp_path / "bad", ('lead_admission_basis = "either"', "lead_admission_basis = true"))


def test_the_model_for_second_opinions_must_be_configured_and_gets_no_retrieval(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="first_check.second_opinion_profile names an unconfigured model profile: nowhere"):
        _variant(tmp_path / "missing", ('second_opinion_profile = "second_opinion"', 'second_opinion_profile = "nowhere"'))
    table = (ROOT / "appsec-review.toml").read_text(encoding="utf-8").split(f"{SECTION}.models.second_opinion]", 1)[1]
    table = table.split("\n\n", 1)[0]
    with pytest.raises(ValueError, match="models.second_opinion.max_queries must be 0"):
        _variant(tmp_path / "queries", (table, table.replace("max_queries = 0", "max_queries = 4")))


def test_hunting_settings_are_typed_semantic_and_bound_to_a_tool_free_planner_profile(tmp_path: Path) -> None:
    """settings.hunting (T-5030 first piece): the planner's budget, area cap, profile and brief bounds."""
    from appsec_review.review.hunt_plan_settings import HuntingSettings
    settings = _settings(load_config(ROOT / "appsec-review.toml"))
    assert settings.hunting == HuntingSettings(enabled=True, agents=4, max_areas="all", planner_profile="planner")
    assert (settings.hunting.brief_bounds.max_functions, settings.hunting.brief_bounds.max_files,
            settings.hunting.brief_bounds.max_leads) == (400, 120, 60)
    planner = settings.models["planner"]
    assert (planner.model, planner.max_queries, planner.max_turns) == ("claude-sonnet-5-5", 0, 2)
    assert settings.as_document()["hunting"]["brief_bounds"]["max_files"] == 120
    fewer = _settings(_variant(tmp_path / "fewer", ("agents = 4\nmax_areas = \"all\"", "agents = 2\nmax_areas = 128")))
    assert (fewer.hunting.agents, fewer.hunting.max_areas) == (2, 128)
    assert semantic_settings_sha256(fewer) != semantic_settings_sha256(settings)
    omitted = _settings(_variant(tmp_path / "omitted", (
        "[jobs.job_inference_security_review.settings.hunting]\nenabled = true", "[jobs.job_inference_security_review.settings.hunting]\nenabled = false")))
    assert omitted.hunting.enabled is False
    with pytest.raises(ValueError, match="hunting.planner_profile names an unconfigured model profile"):
        _variant(tmp_path / "missing", ('planner_profile = "planner"', 'planner_profile = "nowhere"'))
    with pytest.raises(ValueError, match="models.planner.max_queries must be 0"):
        _variant(tmp_path / "queries", ('max_queries = 0\nmax_turns = 2\ntimeout_seconds = "detailed_model"',
                                        'max_queries = 4\nmax_turns = 2\ntimeout_seconds = "detailed_model"'))
    with pytest.raises(ValueError, match="hunting has unknown settings: deadline_minutes"):
        _variant(tmp_path / "unknown", ("agents = 4\n", "agents = 4\ndeadline_minutes = 30\n"))
    prod = load_config(ROOT / "appsec-review.toml", profile="prod")
    assert _settings(prod).models["planner"].model == "claude-fable-5-2"
    assert _settings(prod).models["planner"].max_queries == 0
