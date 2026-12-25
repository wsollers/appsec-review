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


def test_local_exclusions_codeql_external_databases_validation_and_merge(tmp_path: Path) -> None:
    from appsec_review.config.loader import _apply_local_exclusions
    import copy
    import tomllib

    exc_doc = tomllib.loads(
        """
[[jobs.job_codeql_analysis.settings.external_databases]]
id = "engine_client"
language = "cpp"
path = "/mnt/codeql/engine_client"
root = "src/client"
source_prefix = "D:/workspace/engine"
""".strip()
    )
    assert local_exclusions_keys(exc_doc) == ("jobs.job_codeql_analysis.settings.external_databases",)

    base_doc = tomllib.loads((ROOT / "appsec-review.toml").read_text(encoding="utf-8"))
    original_entry = exc_doc["jobs"]["job_codeql_analysis"]["settings"]["external_databases"][0]
    _apply_local_exclusions(base_doc, exc_doc)
    merged = base_doc["jobs"]["job_codeql_analysis"]["settings"]["external_databases"]
    assert merged == [original_entry]
    assert merged[0] is not original_entry

    exc_file = tmp_path / "codeql-ext.toml"
    exc_file.write_text(
        """
[[jobs.job_codeql_analysis.settings.external_databases]]
id = "engine_client"
language = "cpp"
path = "/mnt/codeql/engine_client"
""".strip()
        + "\n",
        encoding="utf-8",
    )
    cfg = load_config(ROOT / "appsec-review.toml", exclusions=exc_file)
    assert cfg.job("job_codeql_analysis").settings["external_databases"] == [
        {"id": "engine_client", "language": "cpp", "path": "/mnt/codeql/engine_client"}
    ]

    for bad_doc in (
        {"jobs": {"job_codeql_analysis": {"settings": {"external_databases": []}}}},
        {"jobs": {"job_codeql_analysis": {"settings": {"external_databases": [{"language": "cpp"}]}}}},
        {"jobs": {"job_codeql_analysis": {"settings": {"external_databases": [{"language": "", "path": "/db"}]}}}},
        {"jobs": {"job_codeql_analysis": {"settings": {"external_databases": [{"language": "cpp", "path": "/db", "unknown": "x"}]}}}},
        {"jobs": {"job_codeql_analysis": {"settings": {"ram_mb": 4096}}}},
    ):
        with pytest.raises(ValueError):
            local_exclusions_keys(copy.deepcopy(bad_doc))


def test_local_exclusions_windows_build_script_validation_and_merge(tmp_path: Path) -> None:
    exc_file = tmp_path / "win-build.toml"
    exc_file.write_text(
        """
[jobs.job_project_build.settings.windows_build_script]
enabled = true
script = "scripts/justBuildIt.ps1"
arguments = ["-Configuration", "Release"]
shell = "pwsh"
working_directory = "engine_client"
timeout_seconds = 1800
""".strip()
        + "\n",
        encoding="utf-8",
    )
    import tomllib

    parsed = tomllib.loads(exc_file.read_text(encoding="utf-8"))
    assert local_exclusions_keys(parsed) == ("jobs.job_project_build.settings.windows_build_script",)

    cfg = load_config(ROOT / "appsec-review.toml", exclusions=exc_file)
    wbs = cfg.job("job_project_build").settings["windows_build_script"]
    assert wbs["enabled"] is True
    assert wbs["script"] == "scripts/justBuildIt.ps1"
    assert wbs["arguments"] == ["-Configuration", "Release"]
    assert wbs["timeout_seconds"] == 1800

    exc_file_tuned = tmp_path / "win-build-tuned.toml"
    exc_file_tuned.write_text(
        exc_file.read_text(encoding="utf-8").replace("1800", "3600"),
        encoding="utf-8",
    )
    cfg_tuned = load_config(ROOT / "appsec-review.toml", exclusions=exc_file_tuned)
    deltas = operational_changes(json.loads(cfg.resolved_json), json.loads(cfg_tuned.resolved_json))
    assert any(
        d["job_id"] == "job_project_build"
        and d["path"] == ["settings", "windows_build_script", "timeout_seconds"]
        for d in deltas
    )

    for bad_wbs in (
        {},
        {"unknown_field": True},
        {"enabled": "yes"},
        {"script": "   "},
        {"arguments": "not-a-list"},
        {"timeout_seconds": 0},
    ):
        with pytest.raises(ValueError):
            local_exclusions_keys({"jobs": {"job_project_build": {"settings": {"windows_build_script": bad_wbs}}}})


def test_local_exclusions_results_repository_push_allowlist_and_merge(tmp_path: Path) -> None:
    from appsec_review.config.loader import _apply_local_exclusions
    import tomllib

    exc_text = """
[jobs.job_results_repository_push.settings]
enabled = true
repository = "william-sollers_xbox/appsec-review-run-data"
branch = "main"
destination_prefix = "runs/sample-product"
token_env = "APPSEC_RESULTS_PUSH_TOKEN"
max_files = 500
max_total_bytes = 52428800
timeout_seconds = 300
""".strip() + "\n"
    exc_doc = tomllib.loads(exc_text)
    keys = local_exclusions_keys(exc_doc)
    assert keys == (
        "jobs.job_results_repository_push.settings.branch",
        "jobs.job_results_repository_push.settings.destination_prefix",
        "jobs.job_results_repository_push.settings.enabled",
        "jobs.job_results_repository_push.settings.max_files",
        "jobs.job_results_repository_push.settings.max_total_bytes",
        "jobs.job_results_repository_push.settings.repository",
        "jobs.job_results_repository_push.settings.timeout_seconds",
        "jobs.job_results_repository_push.settings.token_env",
    )

    minimal_doc: dict = {}
    _apply_local_exclusions(minimal_doc, exc_doc)
    assert minimal_doc["jobs"]["job_results_repository_push"]["name"] == "results_repository_push"
    assert minimal_doc["jobs"]["job_results_repository_push"]["workers"] == 1
    assert (
        minimal_doc["jobs"]["job_results_repository_push"]["settings"]["repository"]
        == "william-sollers_xbox/appsec-review-run-data"
    )

    preexisting_doc = {
        "jobs": {
            "job_results_repository_push": {
                "name": "results_repository_push",
                "workers": 1,
                "settings": {"enabled": False, "branch": "default-branch", "timeout_seconds": 120},
            }
        }
    }
    _apply_local_exclusions(
        preexisting_doc,
        {"jobs": {"job_results_repository_push": {"settings": {"enabled": True, "repository": "william-sollers_xbox/appsec-review-run-data"}}}},
    )
    merged_push = preexisting_doc["jobs"]["job_results_repository_push"]["settings"]
    assert merged_push["enabled"] is True
    assert merged_push["branch"] == "default-branch"
    assert merged_push["timeout_seconds"] == 120
    assert merged_push["repository"] == "william-sollers_xbox/appsec-review-run-data"

    with pytest.raises(ValueError, match="unconfigured job"):
        _apply_local_exclusions({"jobs": {}}, {"jobs": {"job_codeql_analysis": {"settings": {"external_databases": [{"language": "cpp", "path": "/db"}]}}}})

    for forbidden_repo in (
        "other-org/appsec-review-run-data",
        "wsollers/appsec-review",
        "william-sollers_xbox/",
        "william-sollers_xbox/nested/repo",
        " william-sollers_xbox/appsec-review-run-data",
    ):
        with pytest.raises(ValueError, match="william-sollers_xbox"):
            local_exclusions_keys(
                {"jobs": {"job_results_repository_push": {"settings": {"repository": forbidden_repo}}}}
            )
