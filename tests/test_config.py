import copy
import hashlib
import json
from pathlib import Path
import tomllib

import pytest

from appsec_review.config import (
    BuildCaptureConfig, CodeQLAnalysisSettings, CodeQLExecutionMode, LanguageBuildSettings,
    ProcessingMode, load_config,
)
from appsec_review.config.codeql import parse_codeql_settings
from appsec_review.config.loader import _build_capture, _processing_mode
from appsec_review.runtime.resume import job_config_sha256


ROOT = Path(__file__).parents[1]


def _variant(tmp_path: Path, *replacements: tuple[str, str], suffix: str = ""):
    source = (ROOT / "appsec-review.toml").read_text(encoding="utf-8")
    for old, new in replacements:
        assert old in source
        source = source.replace(old, new, 1)
    path = tmp_path / "appsec-review.toml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source + suffix, encoding="utf-8")
    return load_config(path)


def test_default_config_declares_midnight_nvd_schedule() -> None:
    config = load_config(Path(__file__).parents[1] / "appsec-review.toml")
    job = config.job("job_third_party_data_sync")

    assert job.name == "third_party_data_sync"
    assert job.workers == 3
    assert job.schedule is not None
    assert job.schedule.enabled is True
    assert job.schedule.cron == "0 0 * * *"
    assert job.schedule.timezone == "UTC"
    assert config.runtime.metadata_dir == config.runtime.runs_dir / "metadata"
    assert config.tools.disable_grype is True
    assert config.tools.enable_swift is False
    assert json.loads(config.resolved_json)["tools"]["enable_swift"] is False
    assert config.tools.enable_cve_bin_tool is True
    assert json.loads(config.resolved_json)["tools"]["enable_cve_bin_tool"] is True
    assert config.tools.enable_native_advisory_lookup is True
    assert json.loads(config.resolved_json)["tools"]["enable_native_advisory_lookup"] is True
    assert config.build_capture == BuildCaptureConfig(
        "ptrace", 2000000, 1024, 65536, True, 4096, 524288,
        ("AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "NODE_AUTH_TOKEN", "NUGET_AUTH_TOKEN",
         "PIP_INDEX_URL"), 4096, 200000, 10000,
        file_inventory_count_limit=5000000, response_file_count_limit=100000,
        response_file_bytes_limit=16 * 1024 * 1024,
        retain_raw_traces=True, raw_trace_bytes_limit=512 * 1024 * 1024)
    assert config.job("job_project_build").build_capture.event_count_limit == 2000000
    for job_id in ("job_project_build", "job_language_build"):
        capture = config.job(job_id).build_capture
        assert capture.retain_raw_traces is True
        assert capture.raw_trace_bytes_limit == 512 * 1024 * 1024
    assert config.job("job_language_build").build_capture.event_count_limit == 2000000
    assert config.job("job_codeql_analysis").build_capture == config.build_capture
    assert set(job.steps) == {"nvd_sync", "osv_sync", "mitre_sync", "cve_bin_tool_db_build", "kev_sync", "epss_sync",
                             "grype_db_sync"}
    assert tuple(job.step("kev_sync").tasks) == tuple(job.step("epss_sync").tasks) == ("fetch", "normalize", "publish")
    assert tuple(job.step("nvd_sync").tasks) == ("fetch", "process", "publish")
    assert tuple(job.step("osv_sync").tasks) == ("fetch", "index", "publish")
    assert tuple(job.step("mitre_sync").tasks) == ("fetch", "normalize", "publish")
    assert tuple(job.step("cve_bin_tool_db_build").tasks) == ("resolve_nvd_snapshot", "build", "publish")
    assert job.step("osv_sync").settings["ecosystems"] == [
        "PyPI", "crates.io", "npm", "Go", "Maven", "Packagist", "NuGet", "RubyGems"]
    assert job.step("mitre_sync").settings["source_selections"] == ["enterprise_attack", "capec", "cwe"]


def test_configuration_accepts_a_file_uri() -> None:
    path = Path(__file__).parents[1] / "appsec-review.toml"
    assert load_config(path.as_uri()).source_sha256 == load_config(path).source_sha256


def test_global_grype_policy_is_strictly_typed(tmp_path: Path) -> None:
    source = (Path(__file__).parents[1] / "appsec-review.toml").read_text(encoding="utf-8")
    path = tmp_path / "appsec-review.toml"
    path.write_text(source.replace("disable_grype = true", 'disable_grype = "true"'), encoding="utf-8")
    with pytest.raises(ValueError, match="must be a Boolean"):
        load_config(path)


def test_global_swift_execution_policy_is_typed_and_changes_resolved_identity(tmp_path: Path) -> None:
    source = (ROOT / "appsec-review.toml").read_text(encoding="utf-8")
    enabled_path = tmp_path / "enabled.toml"
    enabled_path.write_text(source.replace("enable_swift = false", "enable_swift = true", 1), encoding="utf-8")
    enabled = load_config(enabled_path)
    disabled = load_config(ROOT / "appsec-review.toml")
    assert enabled.tools.enable_swift is True
    assert json.loads(enabled.resolved_json)["tools"]["enable_swift"] is True
    assert enabled.resolved_sha256 != disabled.resolved_sha256

    invalid_path = tmp_path / "invalid.toml"
    invalid_path.write_text(source.replace("enable_swift = false", 'enable_swift = "false"', 1),
                            encoding="utf-8")
    with pytest.raises(ValueError, match="tools.enable_swift must be a Boolean"):
        load_config(invalid_path)


def test_language_build_has_typed_rust_limits_and_policy() -> None:
    config = load_config(Path(__file__).parents[1] / "appsec-review.toml")
    settings = config.job("job_language_build").typed_settings
    assert isinstance(settings, LanguageBuildSettings)
    assert settings.rust.toolchain == "stable"
    assert settings.rust.offline is False
    assert settings.go.offline is False
    assert settings.node.network == "allowed" and settings.node.require_lockfile is False
    assert settings.python.offline is False and settings.python.require_locked_dependencies is False
    assert settings.dotnet.require_locked_restore is False
    assert settings.rust.locked is False
    assert settings.rust.diagnostic_tail_bytes == 32768


def test_codeql_analysis_has_typed_cross_language_policy() -> None:
    config = load_config(Path(__file__).parents[1] / "appsec-review.toml")
    settings = config.job("job_codeql_analysis").typed_settings
    assert isinstance(settings, CodeQLAnalysisSettings)
    assert set(settings.languages) == {
        "actions", "cpp", "csharp", "go", "java", "javascript", "python", "ruby", "rust"}
    assert settings.languages["java"].source_languages == ("Java", "Kotlin")
    assert settings.execution_mode is CodeQLExecutionMode.AUTO
    assert settings.languages["rust"].mode is CodeQLExecutionMode.SOURCE
    assert settings.languages["cpp"].mode is CodeQLExecutionMode.BUILD
    assert settings.languages["cpp"].query_suite == "codeql-suites/cpp-code-scanning.qls"
    assert [item.query_id for item in settings.languages["cpp"].custom_queries] == ["cert-cpp"]
    assert settings.retention == "run-owned"


@pytest.mark.parametrize("mode", list(ProcessingMode))
def test_every_build_capture_mode_is_typed(mode: ProcessingMode, tmp_path: Path) -> None:
    config = _variant(tmp_path, ('mode = "required"', f'mode = "{mode.value}"'))
    assert config.build_capture.mode is mode
    assert config.job("job_project_build").build_capture.mode is mode


def test_build_capture_job_override_is_bounded_and_inherits_other_limits(tmp_path: Path) -> None:
    config = _variant(tmp_path, (
        "[jobs.job_language_build.settings.build_capture]\nevent_count_limit = 2000000",
        "[jobs.job_language_build.settings.build_capture]\nmode = \"auto\"\nevent_count_limit = 250000",
    ))
    capture = config.job("job_language_build").build_capture
    assert capture.mode is ProcessingMode.AUTO
    assert capture.event_count_limit == 250000
    assert config.job("job_project_build").build_capture.mode is ProcessingMode.REQUIRED


def test_processing_mode_defaults_are_explicit_when_omitted(tmp_path: Path) -> None:
    config = _variant(tmp_path,
        ('mode = "required"\n', ''),
        ('compiler_artifact_collection_mode = "required"\n', ''),
        ('execution_mode = "auto"\n', ''))
    assert config.build_capture.mode is ProcessingMode.REQUIRED
    assert config.job("job_language_build").typed_settings.compiler_artifact_collection_mode is (
        ProcessingMode.REQUIRED)
    assert config.job("job_codeql_analysis").typed_settings.execution_mode is (
        CodeQLExecutionMode.AUTO)
    resolved = json.loads(config.resolved_json)
    assert resolved["build_capture"]["mode"] == "required"
    assert resolved["jobs"]["job_language_build"]["settings"][
        "compiler_artifact_collection_mode"] == "required"
    assert resolved["jobs"]["job_codeql_analysis"]["settings"]["execution_mode"] == "auto"


@pytest.mark.parametrize("mode", list(ProcessingMode))
def test_every_compiler_artifact_mode_is_typed(mode: ProcessingMode, tmp_path: Path) -> None:
    config = _variant(tmp_path, (
        'compiler_artifact_collection_mode = "required"',
        f'compiler_artifact_collection_mode = "{mode.value}"',
    ))
    settings = config.job("job_language_build").typed_settings
    assert settings.compiler_artifact_collection_mode is mode
    assert settings.compiler_artifact_mode("python") is mode
    assert settings.compiler_artifact_mode("node") is ProcessingMode.AUTO


@pytest.mark.parametrize("mode", list(ProcessingMode))
def test_every_compiler_artifact_language_override_is_typed(
        mode: ProcessingMode, tmp_path: Path) -> None:
    config = _variant(tmp_path, ('native = "required"', f'native = "{mode.value}"'))
    settings = config.job("job_language_build").typed_settings
    assert settings.compiler_artifact_mode("native") is mode
    assert settings.compiler_artifact_mode("go") is ProcessingMode.REQUIRED


@pytest.mark.parametrize("mode", list(CodeQLExecutionMode))
def test_every_codeql_default_execution_mode_is_typed(
        mode: CodeQLExecutionMode, tmp_path: Path) -> None:
    enabled = "false" if mode is CodeQLExecutionMode.DISABLED else "true"
    config = _variant(tmp_path, (
        'enabled = true\nexecution_mode = "auto"',
        f'enabled = {enabled}\nexecution_mode = "{mode.value}"',
    ))
    assert config.job("job_codeql_analysis").typed_settings.execution_mode is mode


@pytest.mark.parametrize("mode", list(CodeQLExecutionMode))
def test_every_codeql_language_override_is_typed(
        mode: CodeQLExecutionMode, tmp_path: Path) -> None:
    enabled = "false" if mode is CodeQLExecutionMode.DISABLED else "true"
    config = _variant(tmp_path, (
        '[jobs.job_codeql_analysis.settings.languages.cpp]\nenabled = true\nmode = "build"',
        f'[jobs.job_codeql_analysis.settings.languages.cpp]\nenabled = {enabled}\nmode = "{mode.value}"',
    ))
    assert config.job("job_codeql_analysis").typed_settings.languages["cpp"].mode is mode


def test_codeql_language_without_override_inherits_typed_default(tmp_path: Path) -> None:
    config = _variant(tmp_path,
        ('execution_mode = "auto"', 'execution_mode = "source"'),
        ('enabled = true\nmode = "build"', 'enabled = true'))
    assert config.job("job_codeql_analysis").typed_settings.languages[
        "cpp"].mode is CodeQLExecutionMode.SOURCE


@pytest.mark.parametrize("bad", ['"REQUIRED"', '"requried"', "1", "true"])
def test_processing_modes_reject_unknown_case_and_wrong_types(
        bad: str, tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="required, auto, disabled"):
        _variant(tmp_path, ('mode = "required"', f"mode = {bad}"))
    with pytest.raises(ValueError, match="required, auto, disabled"):
        _variant(tmp_path, (
            'compiler_artifact_collection_mode = "required"',
            f"compiler_artifact_collection_mode = {bad}",
        ))


@pytest.mark.parametrize("bad", ['"BUILD"', '"manualx"', "1", "true"])
def test_codeql_modes_reject_unknown_case_and_wrong_types(bad: str, tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="build, source, auto, disabled"):
        _variant(tmp_path, ('execution_mode = "auto"', f"execution_mode = {bad}"))
    with pytest.raises(ValueError, match="build, source, auto, disabled"):
        _variant(tmp_path, ('mode = "build"', f"mode = {bad}"))


def test_processing_modes_reject_null_and_malformed_values() -> None:
    base = load_config(ROOT / "appsec-review.toml").build_capture
    with pytest.raises(ValueError, match="required, auto, disabled"):
        _processing_mode(None, "mode")
    with pytest.raises(ValueError, match="required, auto, disabled"):
        _build_capture({"mode": {"value": "required"}}, base=base)

    raw = tomllib.loads((ROOT / "appsec-review.toml").read_text(encoding="utf-8"))
    codeql = raw["jobs"]["job_codeql_analysis"]["settings"]
    for field, value in (("execution_mode", None), ("execution_mode", {"value": "auto"})):
        malformed = copy.deepcopy(codeql)
        malformed[field] = value
        with pytest.raises(ValueError, match="build, source, auto, disabled"):
            parse_codeql_settings(malformed)


def test_mode_override_targets_and_duplicate_definitions_are_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="unknown settings"):
        _variant(tmp_path / "typo", (
            'compiler_artifact_collection_mode = "required"',
            'compiler_artifact_collecton_mode = "required"'))
    with pytest.raises(ValueError, match="must be a table"):
        _variant(tmp_path / "malformed", (
            '[jobs.job_language_build.settings.compiler_artifact_collection_overrides]\n'
            'native = "required"\ngo = "required"\ndotnet = "required"\nrust = "required"\n'
            'node = "auto"',
            'compiler_artifact_collection_overrides = "required"'))
    with pytest.raises(ValueError, match="unknown compiler-artifact override targets"):
        _variant(tmp_path, ('rust = "required"', 'rust = "required"\nruby = "auto"'))
    with pytest.raises(ValueError, match="not a supported override target"):
        _variant(tmp_path, suffix=(
            "\n[jobs.job_review_intake.settings.build_capture]\nmode = \"auto\"\n"))
    with pytest.raises(ValueError, match="unknown CodeQL language override target"):
        _variant(tmp_path, suffix=(
            "\n[jobs.job_codeql_analysis.settings.languages.swift]\nmode = \"source\"\n"))
    with pytest.raises(tomllib.TOMLDecodeError):
        _variant(tmp_path, ('mode = "required"', 'mode = "required"\nmode = "auto"'))


def test_codeql_legacy_modes_normalize_one_way_and_reject_ambiguous_enablement() -> None:
    raw = json.loads(load_config(ROOT / "appsec-review.toml").resolved_json)
    value = raw["jobs"]["job_codeql_analysis"]["settings"]
    legacy = copy.deepcopy(value)
    legacy["languages"]["cpp"]["mode"] = "manual"
    legacy["languages"]["python"]["mode"] = "none"
    parsed = parse_codeql_settings(legacy)
    assert parsed.languages["cpp"].mode is CodeQLExecutionMode.BUILD
    assert parsed.languages["python"].mode is CodeQLExecutionMode.SOURCE

    ambiguous = copy.deepcopy(value)
    ambiguous["languages"]["cpp"].update(enabled=False, mode="build")
    with pytest.raises(ValueError, match="conflict"):
        parse_codeql_settings(ambiguous)
    ambiguous = copy.deepcopy(value)
    ambiguous.update(enabled=True, execution_mode="disabled")
    with pytest.raises(ValueError, match="conflict"):
        parse_codeql_settings(ambiguous)


def test_resolved_serialization_is_canonical_and_mode_hashes_are_consequential(
        tmp_path: Path) -> None:
    baseline = load_config(ROOT / "appsec-review.toml")
    identical = _variant(tmp_path)
    assert identical.resolved_json == baseline.resolved_json
    assert identical.resolved_sha256 == hashlib.sha256(identical.resolved_json).hexdigest()
    document = json.loads(baseline.resolved_json)
    assert document["build_capture"]["mode"] == "required"
    assert document["jobs"]["job_language_build"]["settings"][
        "compiler_artifact_collection_overrides"]["native"] == "required"
    assert document["jobs"]["job_codeql_analysis"]["settings"]["languages"]["cpp"][
        "mode"] == "build"

    variants = (
        _variant(tmp_path / "capture", ('mode = "required"', 'mode = "auto"')),
        _variant(tmp_path / "artifacts", (
            'compiler_artifact_collection_mode = "required"',
            'compiler_artifact_collection_mode = "auto"')),
        _variant(tmp_path / "codeql", ('execution_mode = "auto"', 'execution_mode = "source"')),
    )
    assert len({baseline.resolved_sha256, *(item.resolved_sha256 for item in variants)}) == 4
    assert job_config_sha256(baseline, "job_project_build") != job_config_sha256(
        variants[0], "job_project_build")
    assert job_config_sha256(baseline, "job_language_build") != job_config_sha256(
        variants[1], "job_language_build")
    assert job_config_sha256(baseline, "job_codeql_analysis") != job_config_sha256(
        variants[2], "job_codeql_analysis")

    overrides = (
        _variant(tmp_path / "capture-override", (
            "[jobs.job_language_build.settings.build_capture]\nevent_count_limit = 2000000",
            "[jobs.job_language_build.settings.build_capture]\nmode = \"auto\"\n"
            "event_count_limit = 2000000")),
        _variant(tmp_path / "artifact-override", (
            'native = "required"', 'native = "auto"')),
        _variant(tmp_path / "codeql-override", (
            'mode = "build"', 'mode = "source"')),
    )
    assert all(item.resolved_sha256 != baseline.resolved_sha256 for item in overrides)
    assert job_config_sha256(baseline, "job_language_build") != job_config_sha256(
        overrides[0], "job_language_build")
    assert job_config_sha256(baseline, "job_language_build") != job_config_sha256(
        overrides[1], "job_language_build")
    assert job_config_sha256(baseline, "job_codeql_analysis") != job_config_sha256(
        overrides[2], "job_codeql_analysis")

    legacy = _variant(tmp_path / "legacy", ('mode = "build"', 'mode = "manual"'))
    assert legacy.resolved_json == baseline.resolved_json
    assert b'"manual"' not in legacy.resolved_json


def test_verified_language_defaults_remain_required_and_codeql_capable() -> None:
    config = load_config(ROOT / "appsec-review.toml")
    language = config.job("job_language_build").typed_settings
    assert config.job("job_project_build").build_capture.mode is ProcessingMode.REQUIRED
    assert config.job("job_language_build").build_capture.mode is ProcessingMode.REQUIRED
    assert {name: language.compiler_artifact_mode(name) for name in
            ("native", "dotnet", "rust", "go")} == {
        name: ProcessingMode.REQUIRED for name in ("native", "dotnet", "rust", "go")}
    codeql = config.job("job_codeql_analysis").typed_settings
    assert {name: codeql.languages[name].mode for name in ("cpp", "csharp", "go")} == {
        name: CodeQLExecutionMode.BUILD for name in ("cpp", "csharp", "go")}
    assert codeql.languages["rust"].mode is CodeQLExecutionMode.SOURCE


# --------------------------------------------------------------------------- first-party scoping (T-5016)


def test_graph_producers_freeze_the_review_source_dispositions() -> None:
    from appsec_review.config.first_party import FIRST_PARTY_SCOPED_JOBS
    from appsec_review.review.dispositions import SourceDispositions
    config = load_config(ROOT / "appsec-review.toml")
    review = SourceDispositions.from_mapping(
        config.job("job_inference_security_review").settings["source_dispositions"])
    assert review.configured
    for job_id in FIRST_PARTY_SCOPED_JOBS:
        table = config.job(job_id).settings["source_dispositions"]
        assert set(table) == {"vendored", "sdk", "generated", "test"}
        assert SourceDispositions.from_mapping(table) == review, job_id
    assert config.job("job_codeql_analysis").typed_settings.source_dispositions == review


def test_a_graph_producer_table_that_differs_from_the_review_fails_loading(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="jobs.job_tree_sitter_ast.settings.source_dispositions must equal"):
        _variant(tmp_path, ("[jobs.job_tree_sitter_ast.settings]\nworkers = 8",
                            "[jobs.job_tree_sitter_ast.settings]\nworkers = 8\n"
                            "source_dispositions = { vendored = [\"**/ext/**\"] }"))
