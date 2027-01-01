from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.config import load_config
from appsec_review.jobs.job_review_intake import job as intake
from appsec_review.jobs.cataloging import source_fingerprint
from appsec_review.jobs.job_target_analysis_plan.job import _resolve_environment_contract
from appsec_review.observability.monitor_inputs import admitted_run_configuration
from appsec_review.runtime import Job, JobRunner, Unit
from appsec_review.runtime.artifacts import Artifact
from appsec_review.runtime.configuration import configuration_snapshot
from tests.capture_fakes import build_capture_toml
from tests.host_pins_support import fixture_preinstalled, write_host_pins

ROOT = Path(__file__).resolve().parents[3]


def _write_cfg(root: Path) -> Path:
    path = root / "appsec-review.toml"
    path.write_text(
        """
[runtime]
runs_dir = "runs"
data_dir = "data"

[jobs.job_up]
name = "up"
workers = 1

[jobs.job_down]
name = "down"
workers = 1
""".strip()
        + "\n\n"
        + build_capture_toml(),
        encoding="utf-8",
    )
    return path


def test_configuration_snapshot_accepts_v3_and_populates_sources(tmp_path: Path) -> None:
    cfg = load_config(_write_cfg(tmp_path))
    runner = JobRunner(cfg)
    job = Job("job_up", "up", lambda _: {}, units=(Unit("work.only", lambda _: {}),))
    outcome = runner.run(job, now=datetime(2026, 10, 8, tzinfo=timezone.utc))
    run_root = tmp_path / "runs" / outcome["run_id"]

    snap = configuration_snapshot(run_root)
    assert snap.manifest["schema"] == "appsec-review/run-configuration/3"
    assert snap.manifest["failure_finalization"] == "appsec-review/split-failure-finalization/1"
    assert snap.manifest["resolved"] == {"path": "resolved.json", "sha256": cfg.resolved_sha256}
    assert snap.manifest["sources"][0]["sha256"] == cfg.source_sha256
    reloaded = load_config(_snapshot=snap)
    assert reloaded.resolved_sha256 == cfg.resolved_sha256


@pytest.mark.parametrize("name", ["appsec-review.toml", "host-pins.toml", "overlay.toml", "resolved.json"])
def test_a_missing_configuration_file_is_not_reported_as_a_wrong_hash(tmp_path: Path, name: str) -> None:
    overlay = tmp_path / "capacity.toml"
    overlay.write_text("[review_policy.releases]\nprobe = \"probe-1\"\n", encoding="utf-8")
    cfg = load_config(_write_cfg(tmp_path), overlay=overlay, host_pins=write_host_pins(tmp_path / "pins.toml"))
    job = Job("job_up", "up", lambda _: {}, units=(Unit("work.only", lambda _: {}),))
    outcome = JobRunner(cfg).run(job, now=datetime(2026, 10, 8, tzinfo=timezone.utc))
    run_root = tmp_path / "runs" / outcome["run_id"]
    frozen = run_root / "data" / "configuration" / name
    assert configuration_snapshot(run_root).sha256 == cfg.resolved_sha256

    frozen.chmod(0o600)
    frozen.write_bytes(frozen.read_bytes() + b"\n")
    with pytest.raises(ValueError, match="hash mismatch"):
        configuration_snapshot(run_root)
    frozen.unlink()
    with pytest.raises(ValueError, match="configuration control anchor is not a regular file"):
        configuration_snapshot(run_root)


def test_standalone_begin_or_reuse_and_upstream_handoffs(tmp_path: Path) -> None:
    cfg = load_config(_write_cfg(tmp_path))
    runner = JobRunner(cfg)
    art = Artifact("job_up", "payload", "payload.json")

    def up_handler(unit):
        unit.job.write_json(art, "payload.json", {"ok": True})
        return {"terminal_status": "SUCCEEDED"}

    observed: dict[str, object] = {}

    def down_handler(unit):
        observed["upstream_handoffs"] = dict(unit.job.upstream_handoffs)
        observed["default_dir"] = unit.job.instance_attempt_dir(None)
        return {"terminal_status": "SUCCEEDED"}

    up_job = Job("job_up", "up", lambda _: {}, produces=(art,), units=(Unit("work.only", up_handler),))
    down_job = Job("job_down", "down", lambda _: {}, consumes=(art,), units=(Unit("work.only", down_handler),))

    up_out = runner.run(up_job, now=datetime(2026, 10, 8, tzinfo=timezone.utc))
    run_id = up_out["run_id"]

    down_out = runner.run_or_reuse(down_job, run_id=run_id)
    assert down_out["status"]["status"] == "SUCCEEDED"
    assert "job_up" in observed["upstream_handoffs"]

    reused_claim = runner.begin_or_reuse_attempt(down_job, run_id=run_id)
    assert reused_claim["reused"] is True


def test_target_analysis_plan_environment_contract_uses_dict_upstream(tmp_path: Path) -> None:
    cfg = load_config(_write_cfg(tmp_path))
    runner = JobRunner(cfg)
    env_art = Artifact("job_build_environment_analysis", "report", "report.json")

    def env_handler(unit):
        unit.job.write_json(env_art, "report.json", {"inspected_scripts": 0})
        return {"terminal_status": "SUCCEEDED"}

    env_job = Job(
        "job_build_environment_analysis",
        "env",
        lambda _: {},
        produces=(env_art,),
        units=(Unit("work.only", env_handler),),
    )
    out = runner.run(env_job, now=datetime(2026, 10, 8, tzinfo=timezone.utc))
    run_root = tmp_path / "runs" / out["run_id"]
    fake_ctx = SimpleNamespace(
        run_root=run_root,
        orchestration={},
        resolved_config_sha256=cfg.resolved_sha256,
    )
    contract = _resolve_environment_contract(fake_ctx)
    assert isinstance(contract, dict)


def _load_isolated_repo_config(
    tmp_path: Path,
    *,
    profile: str,
    overlay: Path | str,
    pins_path: Path,
):
    base = load_config(
        ROOT / "appsec-review.toml",
        profile=profile,
        overlay=overlay,
        host_pins=pins_path,
    )
    return replace(
        base,
        runtime=replace(
            base.runtime,
            runs_dir=tmp_path / "runs",
            data_dir=tmp_path / "data",
            metadata_dir=tmp_path / "metadata",
        ),
    )


def test_freeze_configuration_records_profile_overlay_host_pins_and_finalization(
    tmp_path: Path,
) -> None:
    overlay_path = tmp_path / "capacity-overlay.toml"
    overlay_path.write_text("[orchestration.dagster.pools]\ninference_teams = 2\n", encoding="utf-8")
    pins_path = write_host_pins(tmp_path / "host-pins.toml", runtimes=fixture_preinstalled())
    cfg = _load_isolated_repo_config(
        tmp_path,
        profile="copilot-dev-astra-6.2",
        overlay=overlay_path,
        pins_path=pins_path,
    )
    runner = JobRunner(cfg)
    target = tmp_path / "target"
    target.mkdir()
    (target / "main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    fp = source_fingerprint(target)

    intake_job = intake.build_job()
    claim = runner.begin_attempt(
        intake_job,
        target_root=target,
        source_fingerprint=fp,
        now=datetime(2026, 12, 6, tzinfo=timezone.utc),
    )
    run_root = runner.runs.resolve(str(claim["run_id"]))
    config_dir = run_root / "data" / "configuration"
    manifest = json.loads((config_dir / "manifest.json").read_text(encoding="utf-8"))

    assert (config_dir / "appsec-review.toml").read_bytes() == (ROOT / "appsec-review.toml").read_bytes()
    assert (config_dir / "profile.toml").read_bytes() == (
        ROOT / "profiles" / "copilot-dev-astra-6.2.toml"
    ).read_bytes()
    assert (config_dir / "overlay.toml").read_bytes() == overlay_path.read_bytes()
    assert (config_dir / "host-pins.toml").read_bytes() == pins_path.read_bytes()
    assert manifest["schema"] == "appsec-review/run-configuration/3"
    assert manifest["failure_finalization"] == "appsec-review/split-failure-finalization/1"
    assert manifest["resolved"] == {"path": "resolved.json", "sha256": cfg.resolved_sha256}
    assert manifest["source_layers"] == [
        {"file": "profile.toml", "sha256": cfg.profile_sha256},
        {"file": "overlay.toml", "sha256": cfg.overlay_sha256},
    ]
    assert [layer.get("layer", "base") for layer in manifest["sources"]] == [
        "base",
        "runtime_profile",
        "capacity_overlay",
        "host-pins",
    ]
    assert manifest["sources"] == [dict(layer) for layer in cfg.layers]

    snap = configuration_snapshot(run_root)
    reloaded = load_config(_snapshot=snap)
    assert reloaded.resolved_sha256 == cfg.resolved_sha256
    assert reloaded.profile == "copilot-dev-astra-6.2"
    assert reloaded.overlay_sha256 == cfg.overlay_sha256
    assert reloaded.host_pins is not None and reloaded.host_pins.sha256 == cfg.host_pins.sha256

    _, admitted_sha, _ = admitted_run_configuration(run_root)
    assert admitted_sha == cfg.resolved_sha256

    fetched = runner.execute_or_reuse_unit(intake_job, claim, "resolve_configuration.fetch_config")
    resolved_layers = runner.execute_or_reuse_unit(
        intake_job, claim, "resolve_configuration.resolve_layers"
    )
    frozen = runner.execute_or_reuse_unit(intake_job, claim, "resolve_configuration.freeze_config")

    assert fetched == manifest["sources"][0]
    assert resolved_layers["profile"] == "copilot-dev-astra-6.2"
    assert (
        resolved_layers["strategy"]
        == "explicit-or-repository-default-with-profile-and-capacity-overlay-with-host-pins"
    )
    assert resolved_layers["layers"] == [dict(layer) for layer in cfg.layers]
    assert frozen == {
        "path": "data/configuration/appsec-review.toml",
        "sha256": cfg.source_sha256,
        "layers": [dict(layer) for layer in cfg.layers],
        "profile": "copilot-dev-astra-6.2",
    }


def test_intake_resolve_layers_succeeds_for_profile_plus_host_pins_without_overlay(
    tmp_path: Path,
) -> None:
    pins_path = write_host_pins(tmp_path / "host-pins.toml", runtimes=fixture_preinstalled())
    cfg = _load_isolated_repo_config(
        tmp_path,
        profile="copilot-dev-astra-6.2",
        overlay="",
        pins_path=pins_path,
    )
    runner = JobRunner(cfg)
    target = tmp_path / "target"
    target.mkdir()
    (target / "main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    fp = source_fingerprint(target)

    intake_job = intake.build_job()
    claim = runner.begin_attempt(
        intake_job,
        target_root=target,
        source_fingerprint=fp,
        now=datetime(2026, 12, 6, tzinfo=timezone.utc),
    )
    run_root = runner.runs.resolve(str(claim["run_id"]))
    config_dir = run_root / "data" / "configuration"
    manifest = json.loads((config_dir / "manifest.json").read_text(encoding="utf-8"))

    assert not (config_dir / "overlay.toml").exists()
    assert manifest["source_layers"] == [{"file": "profile.toml", "sha256": cfg.profile_sha256}]
    assert [layer.get("layer", "base") for layer in manifest["sources"]] == [
        "base",
        "runtime_profile",
        "host-pins",
    ]

    runner.execute_or_reuse_unit(intake_job, claim, "resolve_configuration.fetch_config")
    resolved_layers = runner.execute_or_reuse_unit(
        intake_job, claim, "resolve_configuration.resolve_layers"
    )
    frozen = runner.execute_or_reuse_unit(intake_job, claim, "resolve_configuration.freeze_config")

    assert resolved_layers["profile"] == "copilot-dev-astra-6.2"
    assert resolved_layers["strategy"] == "explicit-or-repository-default-with-profile-with-host-pins"
    assert frozen["profile"] == "copilot-dev-astra-6.2"
    assert frozen["layers"] == [dict(layer) for layer in cfg.layers]


def test_configuration_snapshot_synthesizes_profile_and_overlay_layers_when_sources_omitted(
    tmp_path: Path,
) -> None:
    overlay_path = tmp_path / "capacity-overlay.toml"
    overlay_path.write_text("[orchestration.dagster.pools]\ninference_teams = 2\n", encoding="utf-8")
    pins_path = write_host_pins(tmp_path / "host-pins.toml", runtimes=fixture_preinstalled())
    cfg = _load_isolated_repo_config(
        tmp_path,
        profile="copilot-dev-astra-6.2",
        overlay=overlay_path,
        pins_path=pins_path,
    )
    run_root = tmp_path / "runs" / "2026-12-06-0001"
    run_root.mkdir(parents=True)
    JobRunner(cfg)._bind_configuration(run_root)

    manifest_path = run_root / "data" / "configuration" / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest.pop("sources")
    manifest_path.write_text(json.dumps(manifest, sort_keys=True), encoding="utf-8")

    snap = configuration_snapshot(run_root)
    assert [layer.get("layer", "base") for layer in snap.manifest["sources"]] == [
        "base",
        "runtime_profile",
        "capacity_overlay",
        "host-pins",
    ]
    assert snap.manifest["sources"][0] == {
        "path": str(run_root / "data" / "configuration" / "appsec-review.toml"),
        "sha256": cfg.source_sha256,
    }
    assert snap.manifest["sources"][1:3] == [dict(layer) for layer in cfg.layers[1:3]]
    assert cfg.host_pins is not None
    assert snap.manifest["sources"][3] == {
        "layer": "host-pins",
        "path": str(run_root / "data" / "configuration" / "host-pins.toml"),
        "sha256": cfg.host_pins.sha256,
    }
    reloaded = load_config(_snapshot=snap)
    assert reloaded.resolved_sha256 == cfg.resolved_sha256


def test_freeze_configuration_rejects_mutated_profile_layer_before_admission(
    tmp_path: Path,
) -> None:
    cfg_path = tmp_path / "appsec-review.toml"
    cfg_path.write_text(
        """
[runtime]
runs_dir = "runs"
data_dir = "data"

[jobs.job_project_build]
name = "build"
workers = 1

[jobs.job_project_build.settings.model]
provider = "copilot-sdk"
model = "gpt-5.3-codex"
reasoning = "medium"
max_input_tokens = 100000
max_output_tokens = 16000
timeout_seconds = 300
retries = 1
""".strip()
        + "\n\n"
        + build_capture_toml(),
        encoding="utf-8",
    )
    profile_path = tmp_path / "profiles" / "copilot-dev-astra-6.2.toml"
    profile_path.parent.mkdir(parents=True)
    profile_path.write_text(
        '[jobs.job_project_build.settings.model]\nmodel = "gpt-6.2-astra"\n',
        encoding="utf-8",
    )
    cfg = load_config(cfg_path, profile="copilot-dev-astra-6.2", overlay="")
    profile_path.write_text(
        '[jobs.job_project_build.settings.model]\nmodel = "tampered-model"\n',
        encoding="utf-8",
    )
    job = Job("job_project_build", "build", lambda _: {}, units=(Unit("work.only", lambda _: {}),))
    with pytest.raises(ValueError, match="configuration source layer changed before run admission"):
        JobRunner(cfg).run(job, now=datetime(2026, 12, 6, tzinfo=timezone.utc))
