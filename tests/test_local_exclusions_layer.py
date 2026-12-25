"""Unit tests for the git-ignored local exclusions configuration layer and large-repo scale bounds."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from appsec_review.config import (
    EXCLUSIONS_ENVIRONMENT,
    EXCLUSIONS_LAYER,
    load_config,
    local_exclusions_keys,
)
from appsec_review.config.operational import MaterialConfigurationChange, operational_changes
from dataclasses import replace
from appsec_review.jobs.cataloging import source_fingerprint
from appsec_review.jobs.job_review_intake import build_job as build_intake
from appsec_review.runtime.configuration import configuration_snapshot
from appsec_review.runtime import GraphRunner
from tests.test_000_unit_environment_guard import offending_environment

ROOT = Path(__file__).resolve().parents[1]


def test_local_exclusions_merges_patterns_dispositions_and_propagates_to_scoped_jobs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    exc_file = tmp_path / "local-exclusions.toml"
    exc_file.write_text(
        """
[exclusions]
patterns = ["vendor/private_engine/**", "legacy_tools/"]

[jobs.job_target_catalog.exclusions]
patterns = ["docs/internal_handbook/**"]

[jobs.job_inference_security_review.settings.source_dispositions]
vendored = ["external/custom_sdk/**"]
generated = ["build_gen/**"]

[jobs.job_source_history_analysis.settings.filters]
vendored = ["external/custom_sdk/**"]
""".strip() + "\n",
        encoding="utf-8",
    )
    monkeypatch.setenv(EXCLUSIONS_ENVIRONMENT, str(exc_file))
    cfg = load_config(ROOT / "appsec-review.toml")

    assert cfg.exclusions_path == exc_file.resolve()
    assert cfg.exclusions_sha256 is not None
    layer_names = [layer.get("layer") for layer in cfg.layers[1:]]
    assert EXCLUSIONS_LAYER in layer_names

    intake_patterns = [r.pattern for r in cfg.job("job_review_intake").exclusions.rules]
    assert "vendor/private_engine/**" in intake_patterns
    assert "legacy_tools/" in intake_patterns
    assert "docs/internal_handbook/**" not in intake_patterns

    catalog_patterns = [r.pattern for r in cfg.job("job_target_catalog").exclusions.rules]
    assert "docs/internal_handbook/**" in catalog_patterns

    isr_disp = cfg.job("job_inference_security_review").settings["source_dispositions"]
    assert "external/custom_sdk/**" in isr_disp["vendored"]
    assert "build_gen/**" in isr_disp["generated"]

    # Inherited automatically by job_security_tagging and FIRST_PARTY_SCOPED_JOBS
    tagging_disp = cfg.job("job_security_tagging").settings["collation"]["source_dispositions"]
    assert "external/custom_sdk/**" in tagging_disp["vendored"]
    codeql_disp = cfg.job("job_codeql_analysis").settings["source_dispositions"]
    assert "external/custom_sdk/**" in codeql_disp["vendored"]


def test_local_exclusions_rejects_disallowed_keys(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="rejected"):
        local_exclusions_keys({"tools": {"disable_grype": True}})
    with pytest.raises(ValueError, match="rejected keys under jobs.job_codeql_analysis"):
        local_exclusions_keys({"jobs": {"job_codeql_analysis": {"exclusions": {"patterns": ["foo/**"]}}}})
    with pytest.raises(ValueError, match="may set only source_dispositions"):
        local_exclusions_keys({"jobs": {"job_inference_security_review": {"settings": {"enabled": False}}}})


def test_local_exclusions_snapshot_freeze_intake_and_material_change_guard(tmp_path: Path) -> None:
    repo_copy = tmp_path / "repo"
    repo_copy.mkdir()
    base_toml = (ROOT / "appsec-review.toml").read_text(encoding="utf-8")
    cfg_path = repo_copy / "appsec-review.toml"
    cfg_path.write_text(base_toml, encoding="utf-8")
    (repo_copy / "data").mkdir()
    (repo_copy / "data" / "reference").symlink_to(ROOT / "data" / "reference")
    exc_path = repo_copy / "data" / "local-exclusions.toml"
    exc_path.write_text('[exclusions]\npatterns = ["third_party_local/**"]\n', encoding="utf-8")

    cfg = load_config(cfg_path, exclusions="data/local-exclusions.toml", host_pins=ROOT / "deploy/dagster/host-pins.toml" if (ROOT / "deploy/dagster/host-pins.toml").is_file() else None)
    target = tmp_path / "target"
    target.mkdir()
    (target / "main.cpp").write_text("int main() { return 0; }\n", encoding="utf-8")
    (target / "third_party_local").mkdir()
    (target / "third_party_local" / "skip.cpp").write_text("int x = 1;\n", encoding="utf-8")

    intake = replace(build_intake(), input_identity=lambda _t: "v1", external_input_identity=None)
    runner = GraphRunner(cfg, [intake])
    result = runner.run(target_root=target, source_fingerprint=source_fingerprint(target))
    run_root = cfg.runtime.runs_dir / result["run_id"]

    snap = configuration_snapshot(run_root)
    reloaded = load_config(_snapshot=snap)
    assert reloaded.resolved_sha256 == cfg.resolved_sha256

    exc_path_2 = repo_copy / "data" / "local-exclusions-2.toml"
    exc_path_2.write_text('[exclusions]\npatterns = ["third_party_local/**", "extra_vendor/**"]\n', encoding="utf-8")
    cfg_changed = load_config(cfg_path, exclusions=exc_path_2, host_pins=cfg.host_pins)
    with pytest.raises(MaterialConfigurationChange):
        operational_changes(json.loads(cfg.resolved_json), json.loads(cfg_changed.resolved_json))


def test_unit_environment_guard_flags_local_exclusions_env() -> None:
    offences = offending_environment({EXCLUSIONS_ENVIRONMENT: "data/local-exclusions.toml"})
    assert any(EXCLUSIONS_ENVIRONMENT in item for item in offences)


def test_large_repository_scale_bounds_loaded() -> None:
    cfg = load_config(ROOT / "appsec-review.toml")
    assert cfg.target_acquisition.max_files >= 1_000_000
    assert cfg.job("job_security_tagging").settings["max_entities_per_shard"] >= 500_000
    assert cfg.job("job_security_tagging").settings["max_assignments"] >= 5_000_000
    assert cfg.job("job_security_tagging").settings["collation"]["max_files_per_component"] >= 500_000
    assert cfg.job("job_target_catalog").settings["max_document_files"] >= 250_000
    assert cfg.job("job_source_history_analysis").settings["blame_max_files"] >= 250_000
