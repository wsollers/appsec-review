"""ESBMC's settings, its switch, and what an unbuilt image or an older run does to them."""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import re
import shutil
import tomllib

import pytest
import yaml

from appsec_review import cli
from appsec_review.config import PROFILES, load_config, profile_override_keys
from appsec_review.config.collection import PUBLICATION_JOB, publication_prefix
from appsec_review.config.esbmc import EsbmcSettings
from appsec_review.config.loader import ESBMC_ENVIRONMENT
from appsec_review.config.run_selection import ESBMC_TAG, PROFILE_TAG, RunConfigurations
from appsec_review.jobs.job_image_pin_verification.pins import configured_pins
from appsec_review.orchestration.topology import graph_edges, project_dependencies
from appsec_review.runtime import JobRunner, active_job_ids, job_is_enabled
from appsec_review.runtime.configuration import configuration_snapshot

ROOT = Path(__file__).resolve().parents[3]
JOB = "job_esbmc_analysis"


@pytest.fixture(autouse=True)
def _no_ambient_switch(monkeypatch):
    monkeypatch.delenv(ESBMC_ENVIRONMENT, raising=False)


def load(path: Path = ROOT / "appsec-review.toml", profile: str = "dev", **options):
    return load_config(path, profile=profile, overlay="", **options)


def bind(config, tmp_path: Path) -> Path:
    """Freeze ``config`` as a run's configuration and return the run's folder."""
    runs = tmp_path / "runs"
    run_root, target = runs / "2026-12-17-0001", tmp_path / "target"
    run_root.mkdir(parents=True)
    target.mkdir()
    bound = replace(config, runtime=replace(config.runtime, runs_dir=runs, metadata_dir=runs / "metadata"))
    JobRunner(bound)._bind_configuration(run_root, target_root=target, source_fingerprint="a" * 64)
    return run_root


@pytest.mark.parametrize("change,message", [
    ({"enabled": 1}, "Boolean"),
    ({"image_id": "sha256:" + "a" * 64}, "unknown"),
    ({"input_limits": [4, 16], "unwind_limits": [6]}, "one entry per round"),
    ({"input_limits": [4], "unwind_limits": [4]}, "must exceed"),
    ({"function_timeout_seconds": 30}, "between"),
    ({"total_timeout_seconds": 120}, "between"),
    ({"memory_mib": 256}, "at least 512"),
], ids=["enabled", "image-id", "unpaired", "unwind-too-small", "function-below-command", "function-above-total",
        "memory"])
def test_settings_refuse_limits_that_cannot_work(change, message):
    with pytest.raises(ValueError, match=message):
        EsbmcSettings.from_mapping(change)


@pytest.mark.parametrize("profile", sorted(PROFILES))
def test_esbmc_runs_only_when_it_is_switched_on(profile):
    config = load(profile=profile)
    assert JOB in config.jobs and JOB not in active_job_ids(config, config.jobs)
    assert config.esbmc_override is None


def test_argument_then_environment_then_configuration(monkeypatch):
    monkeypatch.setenv(ESBMC_ENVIRONMENT, "false")
    assert job_is_enabled(load(), JOB) is False
    assert job_is_enabled(load(esbmc=True), JOB) is True
    monkeypatch.setenv(ESBMC_ENVIRONMENT, "maybe")
    with pytest.raises(ValueError, match=ESBMC_ENVIRONMENT):
        load()
    monkeypatch.setenv(ESBMC_ENVIRONMENT, "true")
    assert job_is_enabled(load(), JOB) is True
    assert job_is_enabled(load(esbmc=False), JOB) is False
    monkeypatch.setenv(ESBMC_ENVIRONMENT, "")
    assert job_is_enabled(load(), JOB) is False
    assert profile_override_keys({"jobs": {JOB: {"settings": {"enabled": False}}}}) == (
        f"jobs.{JOB}.settings.enabled",)
    with pytest.raises(ValueError, match="max_functions"):
        profile_override_keys({"jobs": {JOB: {"settings": {"max_functions": 4}}}})


def test_a_run_keeps_the_choice_it_started_with(tmp_path, monkeypatch):
    chosen = load(esbmc=False)
    run_root = bind(chosen, tmp_path)
    manifest = json.loads((run_root / "data/configuration/manifest.json").read_text("utf-8"))
    assert manifest["selection"]["esbmc"] is False
    monkeypatch.setenv(ESBMC_ENVIRONMENT, "true")
    reloaded = load_config(_snapshot=configuration_snapshot(run_root))
    assert job_is_enabled(reloaded, JOB) is False and reloaded.resolved_sha256 == chosen.resolved_sha256


def test_a_run_frozen_before_esbmc_existed_still_loads(tmp_path, monkeypatch):
    checkout = tmp_path / "checkout"
    shutil.copytree(ROOT / "profiles", checkout / "profiles")
    text = (ROOT / "appsec-review.toml").read_text("utf-8")
    older = re.sub(rf"^\[jobs\.{JOB}[\].].*?(?=^\[(?!jobs\.{JOB}[\].]))", "", text, flags=re.M | re.S)
    assert JOB not in tomllib.loads(older)["jobs"]
    (checkout / "appsec-review.toml").write_text(older, "utf-8")
    config = load(checkout / "appsec-review.toml")
    run_root = bind(config, tmp_path)
    for value in ("true", "false"):
        monkeypatch.setenv(ESBMC_ENVIRONMENT, value)
        reloaded = load_config(_snapshot=configuration_snapshot(run_root))
        assert JOB not in reloaded.jobs and reloaded.resolved_sha256 == config.resolved_sha256


def test_no_build_keeps_esbmc_and_collection_leaves_it_out():
    assert job_is_enabled(load(no_build=True, esbmc=True), JOB) is True
    # The reachability job isn't admitted to collection, with or without ESBMC.
    config = load(esbmc=True)
    enabled = set(active_job_ids(config, config.jobs)) - {"job_program_reachability"}
    collected = publication_prefix(project_dependencies(graph_edges(), enabled), config.jobs)
    assert JOB in enabled and PUBLICATION_JOB in collected
    assert JOB not in collected and not [name for name, parents in collected.items() if JOB in parents]
    with pytest.raises(ValueError, match="cannot combine --collection-only with --esbmc"):
        load(collection_only=True, esbmc=True)


def test_run_tags_choose_esbmc():
    configs = RunConfigurations(load(profile="copilot-prod", esbmc=True))
    off = configs.for_tags({PROFILE_TAG: "copilot-prod", ESBMC_TAG: "false"})
    assert job_is_enabled(off, JOB) is False
    on = RunConfigurations(load(profile="copilot-prod")).for_tags({PROFILE_TAG: "copilot-prod", ESBMC_TAG: "true"})
    assert job_is_enabled(on, JOB) is True
    with pytest.raises(ValueError, match="esbmc"):
        configs.for_tags({ESBMC_TAG: "true"}, collection_only=True)
    with pytest.raises(ValueError, match=ESBMC_TAG):
        configs.for_tags({ESBMC_TAG: "sometimes"})


def test_image_verification_never_demands_the_optional_image():
    catalog = tomllib.loads((ROOT / "containers/catalog.toml").read_text("utf-8"))["images"]
    tag = next(item["tag"] for item in catalog if item["id"] == EsbmcSettings().tool_id)
    config = load(esbmc=True)
    assert job_is_enabled(config, JOB)
    pins = configured_pins(catalog, json.loads(config.resolved_json))
    assert pins and not [pin for pin in pins if pin["tag"] == tag or JOB in pin["source"]]


def test_every_way_to_start_a_review_carries_the_switch(monkeypatch):
    for command in (["start", "--target", "t"], ["quick-review", "t"], ["run", "job_target_catalog"]):
        assert [cli.parser().parse_args([*command, *flag]).esbmc for flag in ([], ["--esbmc"], ["--no-esbmc"])] == [
            None, True, False]
    compose = yaml.safe_load((ROOT / "deploy/dagster/compose.yaml").read_text("utf-8"))
    for service in ("code-location", "webserver", "daemon"):
        assert ESBMC_ENVIRONMENT in compose["services"][service]["environment"]
    monkeypatch.syspath_prepend(str(ROOT / "deploy/dagster/bin"))
    import ops

    for command in ("stack-start", "stack-restart", "stack-rebuild", "review-start"):
        assert [ops.build_parser().parse_args([command, flag, "--dry-run"]).esbmc
                for flag in ("--esbmc", "--no-esbmc")] == [True, False]
        script = (ROOT / "scripts" / f"{command}.ps1").read_text("utf-8")
        assert "[switch]$Esbmc" in script and "[switch]$NoEsbmc" in script
    assert ops.checker_arguments(cbmc=None, esbmc=False) == ["--no-esbmc"]
