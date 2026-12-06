"""Tests for immutable attempt isolation, ResumePlanner reuse, and topological restart."""

from __future__ import annotations

import pytest

import json
from pathlib import Path

from appsec_review.config import load_config
from appsec_review.indexing.inventory import InventoryInputs, build_inventory
from appsec_review.jobs.artifacts import ARTIFACTS_BY_JOB
from appsec_review.runtime import Job, JobRunner, Unit, UnitExecutor
from appsec_review.runtime.artifacts import Artifact, completed_instances
from appsec_review.runtime.dependencies import graph_dependencies
from appsec_review.runtime.repair import plan_repair, prepare_topological_restart
from appsec_review.runtime.resume import ResumePlanner
from appsec_review.storage import canonical_json
from tests.test_job_runtime import write_config

RUN_ID = "2026-07-02-0001"
SNAPSHOT = "target-sha256:" + "5" * 64
JOB_ID = "job_inference_security_review"
STEPS = ("intake", "triage", "packages", "cells", "merge", "chains", "scoring", "audit", "handoff")


def _write(root: Path, rel: str, payload: object) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(canonical_json(payload))
    return path


def test_retained_unaccepted_attempts_do_not_become_publication_evidence(tmp_path: Path) -> None:
    before: dict[Path, bytes] = {}
    for number in (1, 2, 42):
        attempt = f"attempt_{number:04d}"
        base = f"jobs/{JOB_ID}/default/{attempt}"
        status = _write(
            tmp_path,
            f"{base}/status.json",
            {
                "schema": "appsec-review/instance-status/1",
                "job_id": JOB_ID,
                "instance": "default",
                "attempt_id": attempt,
                "status": "FAILED",
                "terminal_status": "FAILED",
            },
        )
        out_file = _write(tmp_path, f"{base}/out/accepted_scope/accepted-scope.json", {"draft": number})
        before[status] = status.read_bytes()
        before[out_file] = out_file.read_bytes()

    result = build_inventory(
        InventoryInputs(
            run_root=tmp_path,
            run_id=RUN_ID,
            target_snapshot=SNAPSHOT,
            job_steps={JOB_ID: STEPS},
            artifacts={JOB_ID: ARTIFACTS_BY_JOB[JOB_ID]},
        )
    )
    assert result["audit"]["status"] == "PASSED"
    assert result["run_tree"]["audit_scope"] == "immutable_artifact_directories"
    assert all(row["disposition"] == "unavailable" for row in result["rows"])
    assert all(row["coverage"]["status_class"] == "not_run" for row in result["rows"])
    for path, expected in before.items():
        assert path.read_bytes() == expected


def test_resume_planner_reuses_current_and_reruns_on_fingerprint_change(tmp_path: Path) -> None:
    cfg_path = write_config(tmp_path)
    cfg_path.write_text(
        cfg_path.read_text(encoding="utf-8")
        + "\n[jobs.job_alpha]\nname = \"alpha\"\nworkers = 1\n"
        + "[jobs.job_beta]\nname = \"beta\"\nworkers = 1\n"
        + "[jobs.job_gamma]\nname = \"gamma\"\nworkers = 1\n",
        encoding="utf-8",
    )
    config = load_config(cfg_path)
    target = tmp_path / "target"
    target.mkdir()
    (target / "a.py").write_text("x = 1\n", encoding="utf-8")

    art_a = Artifact(job="job_alpha", name="alpha_out", pattern="*.json", kind="json")
    art_b = Artifact(job="job_beta", name="beta_out", pattern="*.json", kind="json")

    units_a = (Unit("emit.a", lambda u: u.job.write_json(art_a, "a.json", {"v": 1}) and {"ok": True}),)
    units_b = (
        Unit(
            "emit.b",
            lambda u: u.job.write_json(art_b, "b.json", {"in": u.job.read_first_json(art_a)}) and {"ok": True},
        ),
    )
    job_a = Job("job_alpha", "alpha", UnitExecutor(units_a).execute, produces=(art_a,), units=units_a)
    job_b = Job("job_beta", "beta", UnitExecutor(units_b).execute, produces=(art_b,), consumes=(art_a,), units=units_b)

    runner = JobRunner(config)
    first = runner.run(job_a, target_root=target, source_fingerprint=SNAPSHOT)
    run_id = first["status"]["run_id"]
    root = runner.runs.resolve(run_id)
    runner.run(job_b, run_id=run_id, target_root=target, source_fingerprint=SNAPSHOT)

    decisions = ResumePlanner(config, root, (job_a, job_b), SNAPSHOT, target_root=target).plan(emit_event=False)
    assert [(d.job_id, d.action) for d in decisions] == [("job_alpha", "REUSE"), ("job_beta", "REUSE")]

    other_snap = "target-sha256:" + "9" * 64
    changed = ResumePlanner(config, root, (job_a, job_b), other_snap, target_root=target).plan(emit_event=False)
    assert [(d.job_id, d.action) for d in changed] == [("job_alpha", "RUN"), ("job_beta", "RUN")]
    assert "target fingerprint identity changed" in changed[0].reasons


def test_topological_restart_unlinks_descendants_while_preserving_upstreams_and_history(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    if not hasattr(Job, "upstream_job_ids"):
        monkeypatch.setattr(Job, "upstream_job_ids", property(lambda self: self.all_dependencies), raising=False)
    cfg_path = write_config(tmp_path)
    cfg_path.write_text(
        cfg_path.read_text(encoding="utf-8")
        + "\n[jobs.job_alpha]\nname = \"alpha\"\nworkers = 1\n"
        + "[jobs.job_beta]\nname = \"beta\"\nworkers = 1\n"
        + "[jobs.job_gamma]\nname = \"gamma\"\nworkers = 1\n",
        encoding="utf-8",
    )
    config = load_config(cfg_path)
    target = tmp_path / "target"
    target.mkdir()
    (target / "a.py").write_text("x = 1\n", encoding="utf-8")

    art_a = Artifact(job="job_alpha", name="alpha_out", pattern="*.json", kind="json")
    art_b = Artifact(job="job_beta", name="beta_out", pattern="*.json", kind="json")
    art_c = Artifact(job="job_gamma", name="gamma_out", pattern="*.json", kind="json")

    units_a = (Unit("emit.a", lambda u: u.job.write_json(art_a, "a.json", {"a": 1}) and {"ok": True}),)
    units_b = (Unit("emit.b", lambda u: u.job.write_json(art_b, "b.json", u.job.read_first_json(art_a)) and {"ok": True}),)
    units_c = (Unit("emit.c", lambda u: u.job.write_json(art_c, "c.json", u.job.read_first_json(art_b)) and {"ok": True}),)

    job_a = Job("job_alpha", "alpha", UnitExecutor(units_a).execute, produces=(art_a,), units=units_a)
    job_b = Job("job_beta", "beta", UnitExecutor(units_b).execute, produces=(art_b,), consumes=(art_a,), units=units_b)
    job_c = Job("job_gamma", "gamma", UnitExecutor(units_c).execute, produces=(art_c,), consumes=(art_b,), units=units_c)
    jobs = (job_a, job_b, job_c)

    runner = JobRunner(config)
    first = runner.run(job_a, target_root=target, source_fingerprint=SNAPSHOT)
    run_id = first["status"]["run_id"]
    root = runner.runs.resolve(run_id)
    runner.run(job_b, run_id=run_id, target_root=target, source_fingerprint=SNAPSHOT)
    runner.run(job_c, run_id=run_id, target_root=target, source_fingerprint=SNAPSHOT)

    repair = plan_repair(config, root, jobs, SNAPSHOT, target_root=target, restart_from_job="job_beta")
    assert repair["schema"] == "appsec-review/topological-repair-plan/1"
    assert list(repair["preserved_upstreams"]) == ["job_alpha"]
    assert repair["invalidated_jobs"] == ["job_beta", "job_gamma"]

    invalidated = prepare_topological_restart(root, "job_beta", graph_dependencies(jobs))
    assert invalidated["invalidated_jobs"] == ["job_beta", "job_gamma"]
    assert completed_instances(root, "job_alpha")
    assert not completed_instances(root, "job_beta")
    assert not completed_instances(root, "job_gamma")
    # Sealed historical attempt directories remain intact on disk.
    assert json.loads((root / "jobs/job_beta/default/attempt_0001/status.json").read_text(encoding="utf-8"))["terminal_status"] == "SUCCEEDED"
    assert json.loads((root / "jobs/job_gamma/default/attempt_0001/status.json").read_text(encoding="utf-8"))["terminal_status"] == "SUCCEEDED"
