"""Unit tests for the git-ignored local exclusions configuration layer and large-repo scale bounds."""
from __future__ import annotations

import json
from pathlib import Path
import tomllib

import pytest

from appsec_review.config import (
    EXCLUSIONS_ENVIRONMENT,
    EXCLUSIONS_LAYER,
    load_config,
    local_exclusions_keys,
)
from appsec_review.config.timeouts import SHARED_TIMEOUT_JOBS
from appsec_review.config.inference_review import semantic_settings_sha256
from appsec_review.config.operational import MaterialConfigurationChange, operational_changes
from dataclasses import replace
from appsec_review.jobs.cataloging import source_fingerprint
from appsec_review.jobs.job_review_intake import build_job as build_intake
from appsec_review.runtime.configuration import configuration_snapshot
from appsec_review.runtime import GraphRunner
from appsec_review.runtime.resume import job_config_sha256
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


def test_a_host_sets_its_own_shared_timeouts(tmp_path: Path) -> None:
    def load(text: str = "", profile: str = "copilot-prod-opus-5.6"):
        path = tmp_path / "local.toml"
        path.write_text(text, encoding="utf-8")
        return load_config(ROOT / "appsec-review.toml", profile=profile, overlay="",
                           exclusions=str(path) if text else "")

    before = load()
    after = load("[timeouts]\ndetailed_model_seconds = 2700\nstage_stall_seconds = 9000\n")

    assert (after.timeouts.detailed_model_seconds, after.timeouts.stage_stall_seconds) == (2700, 9000)
    assert after.timeouts.lookup_seconds == before.timeouts.lookup_seconds
    club = after.job("job_independent_review_club").typed_settings
    assert (club.stage_stall_seconds, club.worker_assignment_timeout_seconds) == (9000, 1200)
    hunt = after.job("job_inference_security_review").typed_settings
    assert (hunt.budgets.stage_stall_seconds, hunt.models["default"].timeout_seconds) == (9000, 2700)
    layer = json.loads(after.resolved_json)["configuration_exclusions"]
    assert layer["keys"] == ["timeouts.detailed_model_seconds", "timeouts.stage_stall_seconds"]

    patterns = '[exclusions]\npatterns = ["third_party/**"]\n'
    for text in ("", patterns):  # A run frozen without a layer, and one frozen with other host settings.
        frozen, now = load(text), load(text + "[timeouts]\ndetailed_model_seconds = 2700\n")
        assert operational_changes(json.loads(frozen.resolved_json), json.loads(now.resolved_json))
    changed = {name for name in after.jobs if job_config_sha256(before, name) != job_config_sha256(after, name)}
    assert changed and changed <= SHARED_TIMEOUT_JOBS

    with pytest.raises(ValueError, match="rejected keys: club_seconds"):
        load("[timeouts]\nclub_seconds = 5\n")
    with pytest.raises(ValueError, match="must be shorter than stage_stall_seconds"):
        load("[timeouts]\nstage_stall_seconds = 600\n")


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
path = "data/codeql-imports/engine_client"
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
path = "data/codeql-imports/engine_client"
""".strip()
        + "\n",
        encoding="utf-8",
    )
    cfg = load_config(ROOT / "appsec-review.toml", exclusions=exc_file)
    assert cfg.job("job_codeql_analysis").settings["external_databases"] == [
        {"id": "engine_client", "language": "cpp", "path": "data/codeql-imports/engine_client"}
    ]

    for bad_doc in (
        {"jobs": {"job_codeql_analysis": {"settings": {"external_databases": []}}}},
        {"jobs": {"job_codeql_analysis": {"settings": {"external_databases": [{"language": "cpp"}]}}}},
        {"jobs": {"job_codeql_analysis": {"settings": {"external_databases": [{"language": "", "path": "/db"}]}}}},
        {"jobs": {"job_codeql_analysis": {"settings": {"external_databases": [{"language": "cpp", "path": "/db", "unknown": "x"}]}}}},
        {"jobs": {"job_codeql_analysis": {"settings": {"retention": "ephemeral"}}}},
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


def test_end_to_end_host_local_file_wires_codeql_imports_windows_script_and_xbox_push(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from appsec_review.config.codeql import CodeQLAnalysisSettings
    from appsec_review.config.windows_build_script import parse_windows_build_script
    from appsec_review.jobs.job_results_repository_push.settings import ResultsRepositoryPushSettings

    exc_file = tmp_path / "local-exclusions.toml"
    exc_file.write_text(
        """
[exclusions]
patterns = ["vendor/third_party_engine/**"]

[[jobs.job_codeql_analysis.settings.external_databases]]
id = "client"
language = "cpp"
path = "data/codeql-imports/client-db"
root = "."

[[jobs.job_codeql_analysis.settings.external_databases]]
id = "server"
language = "cpp"
path = "data/codeql-imports/server-db"
root = "."

[jobs.job_project_build.settings.windows_build_script]
enabled = true
script = "scripts/justBuildIt.ps1"
shell = "powershell"
arguments = ["-Configuration", "Release"]
working_directory = "."
timeout_seconds = 14400

[jobs.job_results_repository_push.settings]
enabled = true
repository = "william-sollers_xbox/appsec-review-run-data"
branch = "main"
destination_prefix = "runs"
token_env = "APPSEC_XBOX_PUSH_TOKEN"
""".strip() + "\n",
        encoding="utf-8",
    )
    monkeypatch.setenv(EXCLUSIONS_ENVIRONMENT, str(exc_file))
    cfg = load_config(ROOT / "appsec-review.toml", product="sample-game")

    assert cfg.product == "sample-game"
    assert cfg.runtime.runs_dir == (ROOT / "runs" / "sample-game").resolve()
    assert cfg.runtime.metadata_dir == (ROOT / "runs" / "metadata").resolve()

    cql_typed = cfg.job("job_codeql_analysis").typed_settings
    assert isinstance(cql_typed, CodeQLAnalysisSettings)
    assert [db.id for db in cql_typed.external_databases] == ["client", "server"]

    wbs = parse_windows_build_script(cfg.job("job_project_build").settings["windows_build_script"])
    assert wbs is not None and wbs.enabled is True and wbs.script == "scripts/justBuildIt.ps1"

    push_typed = cfg.job("job_results_repository_push").typed_settings
    assert isinstance(push_typed, ResultsRepositoryPushSettings)
    assert push_typed.enabled is True
    assert push_typed.repository == "william-sollers_xbox/appsec-review-run-data"

    bad_file = tmp_path / "bad-org.toml"
    bad_file.write_text(
        """
[jobs.job_results_repository_push.settings]
enabled = true
repository = "Gaming-Security/appsec-review-run-data"
""".strip() + "\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="william-sollers_xbox"):
        load_config(ROOT / "appsec-review.toml", exclusions=bad_file)


def test_multi_build_scripts_env_clean_and_min_compiled_files_in_local_exclusions(tmp_path: Path) -> None:
    from appsec_review.config.codeql import CodeQLAnalysisSettings
    from appsec_review.config.windows_build_script import parse_windows_build_scripts

    exc_file = tmp_path / "multi-win.toml"
    exc_file.write_text(
        """
[[jobs.job_codeql_analysis.settings.external_databases]]
id = "server"
language = "cpp"
path = "data/codeql-imports/server-db"
source_prefix = "D:/workspace/src"
min_compiled_files = 1500

[[jobs.job_codeql_analysis.settings.external_databases]]
id = "client"
language = "cpp"
path = "data/codeql-imports/client-db"
source_prefix = "D:/workspace/src"
min_compiled_files = 2000

[[jobs.job_project_build.settings.windows_build_scripts]]
id = "server"
enabled = true
script = "D:/scripts/build_server.bat"
shell = "cmd"
source_root = "D:/workspace/src"
working_directory = "D:/workspace/src"
script_handles_clean = false
clean_command = ["cmd.exe", "/d", "/c", "D:/scripts/clean_server.bat"]
environment = { "_CL_" = "/WX-" }
timeout_seconds = 21600

[[jobs.job_project_build.settings.windows_build_scripts]]
id = "client"
enabled = true
script = "D:/scripts/build_client.bat"
shell = "cmd"
source_root = "D:/workspace/src"
working_directory = "D:/workspace/src"
script_handles_clean = true
environment = { "_CL_" = "/WX-" }
timeout_seconds = 21600
""".strip() + "\n",
        encoding="utf-8",
    )
    cfg = load_config(ROOT / "appsec-review.toml", exclusions=exc_file)
    cql_typed = cfg.job("job_codeql_analysis").typed_settings
    assert isinstance(cql_typed, CodeQLAnalysisSettings)
    assert [(d.id, d.min_compiled_files) for d in cql_typed.external_databases] == [
        ("server", 1500),
        ("client", 2000),
    ]
    builds = parse_windows_build_scripts(cfg.job("job_project_build").settings["windows_build_scripts"])
    assert [b.id for b in builds] == ["server", "client"]
    assert builds[0].environment["_CL_"] == "/WX-"
    assert builds[0].clean_command == ("cmd.exe", "/d", "/c", "D:/scripts/clean_server.bat")


HOST_JOB_LIMITS = """
[jobs.job_tree_sitter_ast.settings]
max_file_bytes = 8388608
max_nodes_per_file = 1500000
max_nodes_per_scope = 20000000
max_source_bytes_per_scope = 67108864
max_cfg_functions_per_file = 20000
max_cfg_blocks_per_function = 16384
max_cfg_edges_per_function = 65536

[jobs.job_threat_model_generation.settings]
max_processes = 2000
max_data_stores = 2000
max_external_entities = 2000
max_boundaries = 8000
max_roles = 2000
max_assumptions = 8000
max_threats = 64000
max_threats_per_piece = 64000
max_tm7_threats = 64000
max_declaration_records = 100000
max_core_bundle_kb = 524288

[jobs.job_review_data_indexing.settings]
fts_max_input_bytes = 67108864

[jobs.job_review_package_assembly.settings]
max_sinks_per_package = 1000
max_guards_per_package = 2000
max_findings_per_package = 2000
max_dependencies_per_package = 2000

[jobs.job_owasp_control_assessment.settings]
max_discovery_bytes = 67108864
max_discovery_files = 200000
max_evidence_per_component = 240
max_tag_records = 1000000
"""


def test_a_host_accepts_a_named_empty_table_of_a_named_database(tmp_path: Path) -> None:
    layer = tmp_path / "local-exclusions.toml"

    def load(value: str):
        layer.write_text(f"[jobs.job_program_reachability.settings]\n{value}\n", encoding="utf-8")
        return load_config(ROOT / "appsec-review.toml", exclusions=layer)

    entry = "0123456789abcdef" * 4 + ":input_parameters"
    accepted = load(f'accepted_empty_tables = ["{entry}"]')
    assert accepted.job("job_program_reachability").settings["accepted_empty_tables"] == [entry]
    # A run that already started may take it.
    base = load_config(ROOT / "appsec-review.toml")
    assert operational_changes(json.loads(base.resolved_json), json.loads(accepted.resolved_json))
    assert local_exclusions_keys(tomllib.loads(layer.read_text())) == (
        "jobs.job_program_reachability.settings.accepted_empty_tables",)
    for wrong in (f'accepted_empty_tables = "{entry}"', 'accepted_empty_tables = ["input_parameters"]', "enabled = false",
                  f'accepted_empty_tables = ["{entry[:64]}:inputs"]', f'accepted_empty_tables = ["{entry}"]\nwait_timeout_seconds = 3'):
        with pytest.raises(ValueError, match="accepted_empty_tables"):
            load(wrong)

    both = load(f'accepted_empty_tables = ["{entry}"]\nclean_full_builds = ["{entry[:64]}"]').job("job_program_reachability").settings
    assert (both["accepted_empty_tables"], both["clean_full_builds"]) == ([entry], [entry[:64]])
    declared = load(f'clean_full_builds = ["{entry[:64]}"]')
    assert declared.job("job_program_reachability").settings["accepted_empty_tables"] == []
    # A run that was frozen before the setting existed may take it too.
    older = json.loads(base.resolved_json)
    del older["jobs"]["job_program_reachability"]["settings"]["clean_full_builds"]
    assert not operational_changes(older, json.loads(base.resolved_json))
    assert operational_changes(older, json.loads(declared.resolved_json))
    with pytest.raises(ValueError, match="clean_full_builds must be a list of database identities"):
        load('clean_full_builds = ["server"]')


def test_a_host_gives_the_program_queries_more_disk_and_time(tmp_path: Path) -> None:
    layer = tmp_path / "local-exclusions.toml"

    def load(value: str):
        layer.write_text(f"[jobs.job_program_reachability.settings]\n{value}\n", encoding="utf-8")
        return load_config(ROOT / "appsec-review.toml", exclusions=layer)

    base = load_config(ROOT / "appsec-review.toml")
    raised = load("database_growth_mb = 204800\nquery_timeout_seconds = 14400")
    assert raised.job("job_program_reachability").settings == {
        **base.job("job_program_reachability").settings, "database_growth_mb": 204800, "query_timeout_seconds": 14400}
    # A run that already started may take it.
    assert operational_changes(json.loads(base.resolved_json), json.loads(raised.resolved_json))
    for wrong in ("0", "true", '"200 GB"'):
        with pytest.raises(ValueError, match="database_growth_mb must be a positive integer"):
            load(f"database_growth_mb = {wrong}")


def test_local_exclusions_raise_job_limits_as_a_same_run_change(tmp_path: Path) -> None:
    layer = tmp_path / "limits.toml"
    layer.write_text(HOST_JOB_LIMITS, encoding="utf-8")
    base = load_config(ROOT / "appsec-review.toml")
    raised = load_config(ROOT / "appsec-review.toml", exclusions=layer)
    for job_id, table in tomllib.loads(HOST_JOB_LIMITS)["jobs"].items():
        assert raised.job(job_id).settings == {**base.job(job_id).settings, **table["settings"]}
    # Raises MaterialConfigurationChange when a key is not admitted for a run that already started.
    assert operational_changes(json.loads(base.resolved_json), json.loads(raised.resolved_json))

    for job_id, body in (("job_threat_model_generation", "enabled = false"),
                         ("job_tree_sitter_ast", "max_files_per_scope = 512"),
                         ("job_tree_sitter_ast", "max_nodes_per_file = 0"),
                         ("job_review_package_assembly", "max_sinks_per_package = 0"),
                         ("job_owasp_control_assessment", "max_turns = 2"),
                         ("job_review_data_indexing", "fts_max_records = true")):
        layer.write_text(f"[jobs.{job_id}.settings]\n{body}\n", encoding="utf-8")
        with pytest.raises(ValueError, match=job_id):
            load_config(ROOT / "appsec-review.toml", exclusions=layer)


def test_a_host_caps_the_owasp_batches_and_samples_the_lower_control_groups(tmp_path: Path) -> None:
    layer = tmp_path / "owasp.toml"
    section = "[jobs.job_owasp_control_assessment.settings"

    def settings(text: str) -> dict:
        layer.write_text(text, encoding="utf-8")
        resolved = json.loads(load_config(ROOT / "appsec-review.toml", exclusions=layer).resolved_json)
        return resolved["jobs"]["job_owasp_control_assessment"]["settings"]

    shipped = json.loads(load_config(ROOT / "appsec-review.toml").resolved_json)
    shipped = shipped["jobs"]["job_owasp_control_assessment"]["settings"]
    capped = settings(f'{section}]\nmax_batches = 6\n{section}.control_groups]\nlow_effort = "sample"\n')
    assert capped == {**shipped, "max_batches": 6,
                      "control_groups": {**shipped["control_groups"], "low_effort": "sample"}}
    only_groups = settings(f'{section}.control_groups]\nmedium_effort = "off"\n')
    assert only_groups["control_groups"] == {**shipped["control_groups"], "medium_effort": "off"}

    named = settings(f'{section}]\nonly_batches = ["batch-{"a" * 20}"]\n')
    assert named == {**shipped, "only_batches": ["batch-" + "a" * 20]}
    with pytest.raises(ValueError, match="only_batches and max_batches cannot both be set"):
        settings(f'{section}]\nmax_batches = 6\nonly_batches = ["batch-{"a" * 20}"]\n')

    assert settings(f'{section}]\nskip_controls = ["V8.2.1"]\n') == {**shipped, "skip_controls": ["V8.2.1"]}
    with pytest.raises(ValueError, match="only_controls names V8.2.2 twice"):
        settings(f'{section}]\nonly_controls = ["V8.2.2", "V8.2.2"]\n')

    for key in ("macro_facts", "compiled_branches"):
        facts = settings(f'{section}]\n{key} = "data/facts.jsonl"\n{key}_sha256 = "{"b" * 64}"\n')
        assert facts == {**shipped, key: "data/facts.jsonl", f"{key}_sha256": "b" * 64}
        for body in (f'{key} = "data/facts.jsonl"', f'{key} = "data/../x"', f'{key}_sha256 = "abc"'):
            with pytest.raises(ValueError, match=key):
                settings(f"{section}]\n{body}\n")

    for body in ('high_effort = "off"', 'low = ["V7.2.1"]', 'low_effort = "model"', "sample_share = 2"):
        with pytest.raises(ValueError, match="control_groups"):
            settings(f"{section}.control_groups]\n{body}\n")


def test_local_exclusions_set_the_club_area_limit_as_a_same_run_change(tmp_path: Path) -> None:
    def frozen(path: Path, layer: Path | None = None) -> dict:
        return json.loads(load_config(path, exclusions=layer).resolved_json)

    shipped = ROOT / "appsec-review.toml"
    earlier = tmp_path / "appsec-review.toml"
    text = shipped.read_text(encoding="utf-8")
    assert text.count('max_areas_per_run = "all"') == 1
    earlier.write_text(text.replace('max_areas_per_run = "all"', "max_areas_per_run = 64"), encoding="utf-8")
    header = "[jobs.job_independent_review_club.settings.coordination]\n"
    layer = tmp_path / "club.toml"

    # A run frozen with the number continues on the shipped "all", and on a number set by the host.
    before = frozen(earlier)
    assert [(change["job_id"], *change["path"]) for change in operational_changes(before, frozen(shipped))] == [
        ("job_independent_review_club", "settings", "coordination", "max_areas_per_run")]
    layer.write_text(header + "max_areas_per_run = 200\n", encoding="utf-8")
    capped = frozen(shipped, layer)
    assert capped["jobs"]["job_independent_review_club"]["settings"]["coordination"]["max_areas_per_run"] == 200
    assert operational_changes(before, capped)

    for body in ("max_areas_per_run = 0", "max_areas_per_run = true", 'max_areas_per_run = "most"',
                 "max_followup_depth = 0"):
        layer.write_text(header + body + "\n", encoding="utf-8")
        with pytest.raises(ValueError, match="job_independent_review_club"):
            load_config(shipped, exclusions=layer)


def test_a_host_turns_on_the_further_calls_of_the_club_as_a_same_run_change(tmp_path: Path) -> None:
    job = "jobs.job_independent_review_club.settings"
    coordination = f"[{job}.coordination]\nmax_areas_per_run = 100\n"
    model = {"provider": "copilot-sdk", "model": "claude-haiku-5.5", "reasoning": "low", "max_input_tokens": 32000,
             "max_output_tokens": 8000, "max_queries": 0, "max_turns": 1, "timeout_seconds": 300,
             "thinking_min_output_tokens": 4096}
    layer = tmp_path / "club.toml"

    def table(values: dict) -> str:
        return f"[{job}.models.quick_look]\n" + "".join(f"{key} = {json.dumps(value)}\n" for key, value in values.items())

    def frozen(text: str) -> dict:
        layer.write_text(text, encoding="utf-8")
        return json.loads(load_config(ROOT / "appsec-review.toml", exclusions=layer).resolved_json)

    before = frozen(coordination)
    asked = frozen(coordination + "remaining_claim_rounds = 3\n")
    assert asked["jobs"]["job_independent_review_club"]["settings"]["coordination"]["remaining_claim_rounds"] == 3
    after = frozen(coordination + "quick_look_promoted_areas = 200\n" + table(model))
    settings = after["jobs"]["job_independent_review_club"]["settings"]
    assert settings["coordination"]["quick_look_promoted_areas"] == 200 and settings["models"]["quick_look"] == model
    for first, second in ((before, after), (after, before), (before, asked), (asked, before)):
        changes = operational_changes(first, second)
        assert {(change["job_id"], change["category"]) for change in changes if change["category"] != "provenance"} == {
            ("job_independent_review_club", "coverage")}
    # No other model of the club can be set.
    for body, message in (
            (coordination + "quick_look_promoted_areas = -1\n" + table(model), "quick_look_promoted_areas"),
            (coordination + "quick_look_promoted_areas = true\n" + table(model), "quick_look_promoted_areas"),
            (coordination + "quick_look_promoted_areas = 200\n", "models.quick_look"),
            (coordination + "remaining_claim_rounds = -1\n", "remaining_claim_rounds"),
            (coordination + "remaining_claim_rounds = 21\n", "remaining_claim_rounds"),
            (table({**model, "max_turns": True}), "models.quick_look"),
            (table({key: value for key, value in model.items() if key != "timeout_seconds"}), "timeout_seconds"),
            (table({**model, "reasoning": "most"}), "reasoning"),
            (table(model).replace("models.quick_look", "models.default"), "may set only")):
        with pytest.raises(ValueError, match=message):
            frozen(body)


def test_a_host_limits_the_verified_club_claims_as_a_same_run_change(tmp_path: Path) -> None:
    header = "[jobs.job_inference_security_review.settings.club_verification]\n"
    layer = tmp_path / "club.toml"

    def loaded(text: str):
        layer.write_text(text, encoding="utf-8")
        return load_config(ROOT / "appsec-review.toml", exclusions=layer)

    shipped = load_config(ROOT / "appsec-review.toml")
    limited = loaded(header + 'known_route_only = true\nmin_ceiling = "critical"\nmax_claims = 50\n')
    raised = loaded(header + 'known_route_only = true\nmin_ceiling = "critical"\nmax_claims = 80\n')
    settings = [config.job("job_inference_security_review").typed_settings for config in (shipped, limited, raised)]
    assert "club_verification" not in settings[0].as_document()
    assert settings[1].as_document()["club_verification"] == {
        "known_route_only": True, "min_floor": "", "min_ceiling": "critical", "max_claims": 50}
    assert len({semantic_settings_sha256(item) for item in settings}) == 1        # the questions stay the same

    frozen = [json.loads(config.resolved_json) for config in (shipped, limited, raised)]
    for first, second in ((0, 1), (1, 2), (2, 0)):
        changes = [item for item in operational_changes(frozen[first], frozen[second]) if item["category"] != "provenance"]
        assert changes and {(item["job_id"], item["path"][:2]) for item in (
            {**item, "path": tuple(item["path"])} for item in changes)} == {
            ("job_inference_security_review", ("settings", "club_verification"))}

    both = loaded(header + "max_claims = 5\n"
                  '[jobs.job_inference_security_review.settings.source_dispositions]\nvendored = ["external/sdk/**"]\n')
    job = both.job("job_inference_security_review").settings
    assert job["club_verification"]["max_claims"] == 5 and "external/sdk/**" in job["source_dispositions"]["vendored"]

    for body in ("max_claims = -1", "max_claims = true", 'min_floor = "severe"', "min_ceiling = 1", "known_route_only = 1",
                 "first = 3"):
        with pytest.raises(ValueError, match="club_verification"):
            loaded(header + body + "\n")


def test_local_exclusions_raise_code_graph_and_export_limits(tmp_path: Path) -> None:
    layer = tmp_path / "graph.toml"
    layer.write_text(
        "[jobs.job_codeql_analysis.settings.export_queries]\nrow_limit = 1000000\nmax_bytes = 1073741824\n"
        "[jobs.job_code_graph_index.settings.graph]\n"
        "max_facts_per_family_per_scope = 1000000\nmax_export_bytes = 1073741824\n",
        encoding="utf-8",
    )
    base = load_config(ROOT / "appsec-review.toml")
    raised = load_config(ROOT / "appsec-review.toml", exclusions=layer)
    before = base.job("job_code_graph_index").settings["graph"]
    after = raised.job("job_code_graph_index").settings["graph"]
    assert after == {**before, "max_facts_per_family_per_scope": 1000000, "max_export_bytes": 1073741824}
    assert operational_changes(json.loads(base.resolved_json), json.loads(raised.resolved_json))

    for body in ("max_guards_per_sink = 4", "max_export_bytes = 0", "max_export_bytes = true"):
        layer.write_text(f"[jobs.job_code_graph_index.settings.graph]\n{body}\n", encoding="utf-8")
        with pytest.raises(ValueError, match="job_code_graph_index"):
            load_config(ROOT / "appsec-review.toml", exclusions=layer)
