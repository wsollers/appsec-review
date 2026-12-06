from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from types import SimpleNamespace

from appsec_review.config import load_config
from appsec_review.jobs.job_target_analysis_plan.job import _resolve_environment_contract
from appsec_review.runtime import Job, JobRunner, Unit
from appsec_review.runtime.artifacts import Artifact
from appsec_review.runtime.configuration import configuration_snapshot
from tests.capture_fakes import build_capture_toml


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
    assert snap.manifest["sources"][0]["sha256"] == cfg.source_sha256
    reloaded = load_config(_snapshot=snap)
    assert reloaded.resolved_sha256 == cfg.resolved_sha256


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
