"""Focused unit regressions for default-disabled CBMC and multi-surface enable/disable tunable."""
from __future__ import annotations

from dataclasses import replace
import json
import os
from pathlib import Path
import shutil

import pytest
import yaml

from appsec_review import cli
from appsec_review.config import (
    CBMC_ENVIRONMENT,
    CBMC_TAG,
    NO_BUILD_TAG,
    PROFILES,
    CbmcSettings,
    load_config,
    profile_override_keys,
    semantic_settings_sha256,
)
from appsec_review.config.run_selection import PROFILE_TAG, RunConfigurations, reject_run_selection
from appsec_review.indexing.store import ShardSet
from appsec_review.jobs.artifacts import STATIC_TOOL_OBSERVATIONS
from appsec_review.jobs.job_cbmc_analysis.job import build_job
from appsec_review.retrieval import IndexBuilder, IndexIdentity, write_manifest
from appsec_review.retrieval.index import load_verified_manifest
from appsec_review.runtime import Job, JobRunner, Unit, active_job_ids, job_is_enabled
from appsec_review.runtime.configuration import configuration_snapshot
from appsec_review.storage import run_artifact
from tests.capture_fakes import build_capture_toml
from tests.host_pins_support import write_host_pins
from tests.operator_support import FakeDagster, Sandbox
from tests.release_support import write_release
from tests.unit.review.test_team_contracts import EXPECTED_DEFAULT_SEMANTIC_SHA256

ROOT = Path(__file__).resolve().parents[3]
IMAGE = "sha256:" + "c" * 64


@pytest.fixture(autouse=True)
def _clean_cbmc_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(CBMC_ENVIRONMENT, raising=False)


def _stage_checkout(tmp_path: Path) -> Path:
    checkout = tmp_path / "checkout"
    checkout.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(ROOT / "appsec-review.toml", checkout / "appsec-review.toml")
    shutil.copytree(ROOT / "profiles", checkout / "profiles", dirs_exist_ok=True)
    return checkout / "appsec-review.toml"


def test_default_cbmc_disabled_across_typed_settings_and_all_profiles(tmp_path: Path) -> None:
    default_typed = CbmcSettings(image_id=IMAGE)
    assert default_typed.enabled is False

    dev_cfg = load_config(ROOT / "appsec-review.toml", profile="dev", overlay="")
    assert dev_cfg.cbmc_override is None
    assert job_is_enabled(dev_cfg, "job_cbmc_analysis") is False
    assert dev_cfg.job("job_cbmc_analysis").typed_settings.enabled is False
    assert "job_cbmc_analysis" not in active_job_ids(dev_cfg, dev_cfg.jobs)

    resolved = json.loads(dev_cfg.resolved_json)
    assert "cbmc_override" not in resolved
    assert resolved["jobs"]["job_cbmc_analysis"]["settings"]["enabled"] is False
    assert semantic_settings_sha256(dev_cfg.job("job_inference_security_review").typed_settings) == (
        EXPECTED_DEFAULT_SEMANTIC_SHA256
    )

    for profile in PROFILES:
        cfg = load_config(ROOT / "appsec-review.toml", profile=profile, overlay="")
        assert job_is_enabled(cfg, "job_cbmc_analysis") is False, profile
        assert cfg.cbmc_override is None, profile

    runs_dir = tmp_path / "runs"
    bound = replace(
        dev_cfg,
        runtime=replace(dev_cfg.runtime, runs_dir=runs_dir, metadata_dir=runs_dir / "metadata"),
    )
    run_root = runs_dir / "2026-12-17-0001"
    run_root.mkdir(parents=True)
    target = tmp_path / "target"
    target.mkdir()
    JobRunner(bound)._bind_configuration(run_root, target_root=target, source_fingerprint="a" * 64)
    manifest = json.loads((run_root / "data/configuration/manifest.json").read_text(encoding="utf-8"))
    assert "cbmc" not in manifest["selection"]
    reloaded = load_config(_snapshot=configuration_snapshot(run_root))
    assert reloaded.cbmc_override is None
    assert reloaded.resolved_sha256 == dev_cfg.resolved_sha256


def test_profile_toml_cbmc_enabled_override_and_allowlist_validation(tmp_path: Path) -> None:
    assert profile_override_keys({"jobs": {"job_cbmc_analysis": {"settings": {"enabled": True}}}}) == (
        "jobs.job_cbmc_analysis.settings.enabled",
    )
    assert profile_override_keys({"jobs": {"job_cbmc_analysis": {"settings": {"enabled": False}}}}) == (
        "jobs.job_cbmc_analysis.settings.enabled",
    )
    with pytest.raises(ValueError, match="Boolean"):
        profile_override_keys({"jobs": {"job_cbmc_analysis": {"settings": {"enabled": 1}}}})
    with pytest.raises(ValueError, match="rejected: jobs.job_cbmc_analysis.settings.max_functions"):
        profile_override_keys(
            {"jobs": {"job_cbmc_analysis": {"settings": {"enabled": True, "max_functions": 4}}}}
        )

    cfg_path = _stage_checkout(tmp_path)
    prod_profile = cfg_path.parent / "profiles" / "prod.toml"
    prod_profile.write_text(
        prod_profile.read_text(encoding="utf-8")
        + "\n[jobs.job_cbmc_analysis.settings]\nenabled = true\n",
        encoding="utf-8",
    )
    enabled_by_prof = load_config(cfg_path, profile="prod", overlay="")
    assert enabled_by_prof.cbmc_override is None
    assert job_is_enabled(enabled_by_prof, "job_cbmc_analysis") is True
    assert "job_cbmc_analysis" in active_job_ids(enabled_by_prof, enabled_by_prof.jobs)

    disabled_by_param = load_config(cfg_path, profile="prod", overlay="", cbmc=False)
    assert disabled_by_param.cbmc_override is False
    assert job_is_enabled(disabled_by_param, "job_cbmc_analysis") is False


def test_env_var_explicit_parameter_and_snapshot_precedence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for raw, expected in (("true", True), ("1", True), ("false", False), ("0", False)):
        monkeypatch.setenv(CBMC_ENVIRONMENT, raw)
        cfg = load_config(ROOT / "appsec-review.toml", profile="dev", overlay="")
        assert cfg.cbmc_override is expected
        assert job_is_enabled(cfg, "job_cbmc_analysis") is expected
        assert json.loads(cfg.resolved_json)["cbmc_override"] is expected

    monkeypatch.setenv(CBMC_ENVIRONMENT, "")
    unset_cfg = load_config(ROOT / "appsec-review.toml", profile="dev", overlay="")
    assert unset_cfg.cbmc_override is None
    assert job_is_enabled(unset_cfg, "job_cbmc_analysis") is False

    monkeypatch.setenv(CBMC_ENVIRONMENT, "maybe")
    with pytest.raises(ValueError, match=CBMC_ENVIRONMENT):
        load_config(ROOT / "appsec-review.toml", profile="dev", overlay="")

    # Explicit cbmc parameter takes precedence over APPSEC_REVIEW_CBMC
    monkeypatch.setenv(CBMC_ENVIRONMENT, "false")
    forced_on = load_config(ROOT / "appsec-review.toml", profile="dev", overlay="", cbmc=True)
    assert forced_on.cbmc_override is True
    assert job_is_enabled(forced_on, "job_cbmc_analysis") is True

    monkeypatch.setenv(CBMC_ENVIRONMENT, "true")
    forced_off = load_config(ROOT / "appsec-review.toml", profile="dev", overlay="", cbmc=False)
    assert forced_off.cbmc_override is False
    assert job_is_enabled(forced_off, "job_cbmc_analysis") is False

    # Frozen snapshot preserves recorded selection.cbmc even when ambient env changes
    runs_dir = tmp_path / "runs"
    bound = replace(
        forced_on,
        runtime=replace(forced_on.runtime, runs_dir=runs_dir, metadata_dir=runs_dir / "metadata"),
    )
    run_root = runs_dir / "2026-12-17-0002"
    run_root.mkdir(parents=True)
    target = tmp_path / "target"
    target.mkdir()
    JobRunner(bound)._bind_configuration(run_root, target_root=target, source_fingerprint="b" * 64)
    manifest = json.loads((run_root / "data/configuration/manifest.json").read_text(encoding="utf-8"))
    assert manifest["selection"]["cbmc"] is True

    monkeypatch.setenv(CBMC_ENVIRONMENT, "false")
    reloaded = load_config(_snapshot=configuration_snapshot(run_root))
    assert reloaded.cbmc_override is True
    assert job_is_enabled(reloaded, "job_cbmc_analysis") is True
    assert reloaded.resolved_sha256 == forced_on.resolved_sha256


def test_no_build_and_cbmc_conflict_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ValueError, match="cannot combine --no-build with --cbmc"):
        load_config(ROOT / "appsec-review.toml", profile="dev", overlay="", no_build=True, cbmc=True)
    with pytest.raises(ValueError, match="cannot combine --no-build with --cbmc"):
        load_config(ROOT / "appsec-review.toml", profile="copilot-prod-neon-no-build", overlay="", cbmc=True)

    monkeypatch.setenv(CBMC_ENVIRONMENT, "true")
    with pytest.raises(ValueError, match="cannot combine --no-build with --cbmc"):
        load_config(ROOT / "appsec-review.toml", profile="dev", overlay="", no_build=True)

    allowed = load_config(ROOT / "appsec-review.toml", profile="dev", overlay="", no_build=True, cbmc=False)
    assert allowed.no_build is True
    assert allowed.cbmc_override is False
    assert job_is_enabled(allowed, "job_cbmc_analysis") is False


def test_run_configurations_appsec_cbmc_tag_and_native_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    base_off = load_config(ROOT / "appsec-review.toml", profile="copilot-prod", overlay="")
    configs_off = RunConfigurations(base_off)

    assert configs_off.for_tags({}) is base_off
    assert configs_off.for_tags({CBMC_TAG: ""}) is base_off

    tagged_on = configs_off.for_tags({PROFILE_TAG: "copilot-prod-neon", CBMC_TAG: "true"})
    assert tagged_on.cbmc_override is True
    assert job_is_enabled(tagged_on, "job_cbmc_analysis") is True

    # Base stack started with CBMC enabled: untagged profile switch keeps CBMC; appsec/cbmc=false disables it
    base_on = load_config(ROOT / "appsec-review.toml", profile="copilot-prod", overlay="", cbmc=True)
    configs_on = RunConfigurations(base_on)
    assert configs_on.for_tags({CBMC_TAG: "true"}) is base_on
    inherited_on = configs_on.for_tags({PROFILE_TAG: "copilot-prod-neon"})
    assert inherited_on.cbmc_override is True
    assert job_is_enabled(inherited_on, "job_cbmc_analysis") is True

    per_run_off = configs_on.for_tags({PROFILE_TAG: "copilot-prod-neon", CBMC_TAG: "false"})
    assert per_run_off.cbmc_override is False
    assert job_is_enabled(per_run_off, "job_cbmc_analysis") is False

    with pytest.raises(ValueError, match="appsec/cbmc"):
        configs_off.for_tags({CBMC_TAG: "invalid"})
    with pytest.raises(ValueError, match="cannot combine --no-build with --cbmc"):
        configs_off.for_tags({NO_BUILD_TAG: "true", CBMC_TAG: "true"})
    with pytest.raises(ValueError, match="appsec/cbmc"):
        reject_run_selection(base_off, {CBMC_TAG: "true"}, "tree_sitter_ast")

    import appsec_review.config.native_dagster as native_mod

    monkeypatch.setattr(native_mod, "native_execution_requested", lambda: True)
    with pytest.raises(ValueError, match="native execution"):
        configs_off.for_tags({CBMC_TAG: "true"})


def test_cli_and_dagster_ops_cbmc_switches_and_graph_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    p = cli.parser()
    assert p.parse_args(["start", "--target", "t"]).cbmc is None
    assert p.parse_args(["start", "--target", "t", "--cbmc"]).cbmc is True
    assert p.parse_args(["start", "--target", "t", "--no-cbmc"]).cbmc is False
    assert p.parse_args(["quick-review", "t", "--cbmc"]).cbmc is True
    assert p.parse_args(["quick-review", "t", "--no-cbmc"]).cbmc is False
    assert p.parse_args(["run", "job_target_catalog", "--cbmc"]).cbmc is True
    assert p.parse_args(["run", "job_target_catalog", "--no-cbmc"]).cbmc is False
    with pytest.raises(SystemExit):
        p.parse_args(["start", "--target", "t", "--cbmc", "--no-cbmc"])

    # CLI resume restores recorded selection.cbmc and rejects conflicting overrides
    cfg_path = _stage_checkout(tmp_path)
    loaded_on = load_config(cfg_path, profile="dev", overlay="", cbmc=True)
    runs_dir = tmp_path / "cli_runs"
    bound = replace(
        loaded_on,
        runtime=replace(loaded_on.runtime, runs_dir=runs_dir, metadata_dir=runs_dir / "metadata"),
    )
    run_id = "2026-12-17-0009"
    run_root = runs_dir / run_id
    run_root.mkdir(parents=True)
    target = tmp_path / "target_repo"
    target.mkdir()
    JobRunner(bound)._bind_configuration(run_root, target_root=target, source_fingerprint="c" * 64)

    real_load = load_config
    monkeypatch.setattr(
        cli,
        "load_config",
        lambda path, **kw: replace(
            real_load(path, **kw),
            runtime=replace(loaded_on.runtime, runs_dir=runs_dir, metadata_dir=runs_dir / "metadata"),
        ),
    )
    with pytest.raises(ValueError, match="cannot change --cbmc/--no-cbmc"):
        cli.main(["--config", str(cfg_path), "run", "job_target_catalog", "--run-id", run_id, "--no-cbmc"])

    # Compose and PowerShell script parity
    compose = yaml.safe_load((ROOT / "deploy/dagster/compose.yaml").read_text(encoding="utf-8"))
    assert "APPSEC_REVIEW_CBMC" in compose["x-dagster-environment"]
    for svc in ("code-location", "webserver", "daemon"):
        assert "APPSEC_REVIEW_CBMC" in compose["services"][svc]["environment"]

    for ps1_name in ("stack-start", "stack-restart", "stack-rebuild", "review-start"):
        ps1_text = (ROOT / "scripts" / f"{ps1_name}.ps1").read_text(encoding="utf-8")
        assert "[switch]$Cbmc" in ps1_text, ps1_name
        assert "[switch]$NoCbmc" in ps1_text, ps1_name

    bin_dir = str(ROOT / "deploy/dagster/bin")
    monkeypatch.syspath_prepend(bin_dir)
    import ops
    import review_run

    for cmd in ("stack-start", "stack-restart", "stack-rebuild", "review-start"):
        assert ops.build_parser().parse_args([cmd, "--cbmc", "--dry-run"]).cbmc is True
        assert ops.build_parser().parse_args([cmd, "--no-cbmc", "--dry-run"]).cbmc is False

    if os.name != "nt":
        server = FakeDagster()
        try:
            class ImageSandbox(Sandbox):
                def save(self) -> None:
                    for item in self.state.get("containers", []):
                        item["Image"] = "sha256:" + "2" * 64
                    super().save()

            sbx = ImageSandbox(tmp_path / "ops_sbx", server)
            (sbx.repo / "targets/appsec-multi-vuln").mkdir(parents=True)
            (sbx.repo / "targets/appsec-multi-vuln/main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
            fake_git = sbx.bin / "git"
            fake_git.write_text(
                "#!/usr/bin/env python3\nimport sys\nargs = sys.argv[1:]\n"
                "if args[2:] == ['rev-parse', '--show-toplevel']: print(args[1])\n"
                "elif args[2:] == ['rev-parse', 'HEAD']: print('1' * 40)\n"
                "elif args[2:4] == ['status', '--porcelain']: print('')\n"
                "else: sys.exit(1)\n",
                encoding="utf-8",
            )
            fake_git.chmod(0o755)
            server.runs()

            # 1. Stack started without CBMC -> review-start --cbmc refused with stack-restart --cbmc guidance
            sbx.stack(settings={ops.PROFILE_VARIABLE: "dev"})
            refused = sbx.run("review-start", "--cbmc", "--dry-run")
            assert refused.returncode == 3, refused.stdout + refused.stderr
            assert "stack-restart.sh --cbmc" in refused.stderr
            assert "stack-restart.ps1 -Wsl -Cbmc" in refused.stderr
            assert review_run.read_submission(sbx.repo) is None

            # 2. stack-restart --cbmc exports APPSEC_REVIEW_CBMC=true to lifecycle
            restarted = sbx.run("stack-restart", "--cbmc", "--no-probe")
            assert restarted.returncode == 0, restarted.stdout + restarted.stderr
            assert sbx.lifecycle_calls()[-1]["env"][ops.CBMC_VARIABLE] == "true"

            # 3. Stack running with APPSEC_REVIEW_CBMC=true -> review-start --cbmc and --no-cbmc both work
            sbx.stack(settings={ops.PROFILE_VARIABLE: "dev", ops.CBMC_VARIABLE: "true"})
            dry_on = sbx.run("review-start", "--cbmc", "--dry-run")
            assert dry_on.returncode == 0, dry_on.stdout + dry_on.stderr
            assert "cbmc:      enabled" in dry_on.stdout
            assert '"appsec/cbmc": "true"' in dry_on.stdout

            dry_off = sbx.run("review-start", "--no-cbmc", "--dry-run")
            assert dry_off.returncode == 0, dry_off.stdout + dry_off.stderr
            assert "cbmc:      disabled (--no-cbmc; SKIPPED_POLICY)" in dry_off.stdout
            assert '"appsec/cbmc": "false"' in dry_off.stdout

            conflict = sbx.run("review-start", "--no-build", "--cbmc", "--dry-run")
            assert conflict.returncode == 3
            assert "cannot combine --no-build with --cbmc" in conflict.stderr
        finally:
            server.close()


def test_disabled_cbmc_job_short_circuits_with_skipped_policy_and_zero_containers(tmp_path: Path) -> None:
    write_release(tmp_path, ("job_evidence_collection", "job_cbmc_analysis"))
    config_path = tmp_path / "appsec-review.toml"
    tag = "appsec-review/tool-cbmc:6.11.0"
    config_path.write_text(
        '[runtime]\nruns_dir = "runs"\ndata_dir = "data"\n'
        + build_capture_toml()
        + '\n[review_policy.releases]\nplatform = "fixture-1"\nvalidation = "fixture-1"\n'
        '[jobs.job_evidence_collection]\nname = "fixture_sast"\n'
        '[jobs.job_cbmc_analysis]\nname = "cbmc_analysis"\n'
        f'[jobs.job_cbmc_analysis.settings]\nenabled = false\ntag = "{tag}"\n'
        '[jobs.job_cbmc_analysis.steps.load.tasks.accepted_inputs]\n'
        '[jobs.job_cbmc_analysis.steps.analyze.tasks.bounded_checks]\n'
        '[jobs.job_cbmc_analysis.steps.acceptance.tasks.publish_handoff]\n',
        encoding="utf-8",
    )
    pins = write_host_pins(tmp_path / "host-pins.toml", images={tag: IMAGE})
    config = load_config(config_path, host_pins=pins)
    runner = JobRunner(config)
    snapshot = "f" * 64
    target = tmp_path / "target"
    target.mkdir()

    def sast_publish(unit):
        root = unit.job.run_root
        shard = unit.job.open_sqlite_output(STATIC_TOOL_OBSERVATIONS, "seeds.sqlite")
        digest = IndexBuilder(
            shard, name="observations", fingerprint="a" * 64, target_snapshot=snapshot, shard_id="seeds"
        ).build()
        identity = IndexIdentity(
            "observations",
            "appsec-review/retrieval-index/2",
            digest,
            "a" * 64,
            shard.relative_to(root).as_posix(),
            {"job": "job_evidence_collection"},
            (),
            "seeds",
        )
        manifest = root / "data/indices/manifests/sast.json"
        write_manifest(
            manifest, run_id=unit.job.run_id, target_snapshot=snapshot, target_root=target, indexes=[identity]
        )
        return {"index_manifest": run_artifact(root, manifest)}

    sast = Job(
        "job_evidence_collection",
        "fixture_sast",
        lambda _: {},
        units=(Unit("evidence_publication.publish", sast_publish),),
        produces=(STATIC_TOOL_OBSERVATIONS,),
    )
    accepted_sast = runner.run(sast, target_root=target, source_fingerprint=snapshot)
    run_id = accepted_sast["status"]["run_id"]
    for stub_id in ("job_target_catalog", "job_cpp_compiled_analysis", "job_codeql_analysis", "job_clang_static_analysis"):
        runner.run(Job(stub_id, "fixture", lambda _: {}, units=(Unit("noop", lambda _: {}),)), run_id=run_id)

    executor_invocations: list[object] = []

    def forbidden_executor(*args: object) -> object:
        executor_invocations.append(args)
        raise AssertionError("CBMC container executor must not be constructed when enabled=false")

    job = build_job(executor_factory=forbidden_executor)
    claim = runner.begin_attempt(job, run_id=run_id)
    unit_outputs = {
        unit_def.unit_id: runner.execute_or_reuse_unit(job, claim, unit_def.unit_id)
        for unit_def in job.units
    }
    accepted = runner.finalize_attempt(job, claim)

    assert executor_invocations == []
    for unit_id in ("load.accepted_inputs", "analyze.bounded_checks", "acceptance.publish_handoff"):
        assert unit_outputs[unit_id]["terminal_status"] == "SKIPPED_POLICY", unit_id
        assert unit_outputs[unit_id]["gaps"] == [], unit_id

    run_root = config.runtime.runs_dir / run_id
    assert (run_root / "jobs/job_cbmc_analysis/default/current").is_symlink()
    assert accepted["status"]["status"] == "SUCCEEDED"

    pub = unit_outputs["acceptance.publish_handoff"]
    summary = json.loads((run_root / pub["artifact"]["path"]).read_text(encoding="utf-8"))
    assert summary["terminal_status"] == "SKIPPED_POLICY"
    assert summary["counts"] == {}
    assert summary["gaps"] == []

    manifest, _ = load_verified_manifest(
        run_root, run_root / pub["index_manifest"]["path"], pub["index_manifest"]["sha256"]
    )
    cbmc_shards = [s for s in manifest["indexes"] if s["producer"].get("job") == "job_cbmc_analysis"]
    assert len(cbmc_shards) == 2
    store = ShardSet(run_root, cbmc_shards)
    assert list(store.entities(cbmc_shards, kinds=("review_signal",))) == []
    cov_rows = list(store.coverage(cbmc_shards))
    assert len(cov_rows) == 1
    assert cov_rows[0]["status"] == "unavailable"
    assert "disabled by policy" in cov_rows[0]["gap"]
