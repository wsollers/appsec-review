"""Regression tests for ResumePlanner fast rejection, ValidationContext caching, and safe_path containment."""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from appsec_review.config import load_config
from appsec_review.runtime import Artifact, Job, JobRunner
from appsec_review.runtime.artifacts import unseal_tree
from appsec_review.runtime.resume import ResumePlanner
from appsec_review.storage import atomic_json, file_sha256
from appsec_review.storage.shared import safe_path
from appsec_review.storage.validation import ValidationContext, validation_scope
from tests.release_support import write_release

ROOT = Path(__file__).resolve().parents[3]


def _make_runner(tmp_path: Path, job_id: str = "job_target_catalog") -> JobRunner:
    repo = tmp_path / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    cfg_path = repo / "appsec-review.toml"
    cfg_path.write_text((ROOT / "appsec-review.toml").read_text(encoding="utf-8"), encoding="utf-8")
    write_release(repo, (job_id,))
    base = load_config(cfg_path)
    cfg = replace(
        base,
        runtime=replace(
            base.runtime,
            runs_dir=tmp_path / "runs",
            data_dir=tmp_path / "data",
            metadata_dir=tmp_path / "metadata",
        ),
    )
    return JobRunner(cfg)


def test_resume_planner_incompatible_computation_skips_corrupt_artifact_scan(tmp_path: Path) -> None:
    artifact_spec = Artifact(job="job_target_catalog", name="catalog_documents", pattern="*.json", kind="json")
    runner = _make_runner(tmp_path)
    target = tmp_path / "target"
    target.mkdir()
    job = Job(
        "job_target_catalog",
        "target_catalog",
        lambda ctx: {"ok": str(ctx.write_json(artifact_spec, "catalog.json", {"ok": True}))},
        produces=(artifact_spec,),
    )
    out = runner.run(job, target_root=target, source_fingerprint="a" * 64)
    run_root = runner.runs.resolve(out["run_id"])
    attempt_root = Path(out["attempt_root"])

    unseal_tree(attempt_root)
    for item in (attempt_root / "out" / "catalog_documents").glob("*.json"):
        item.unlink()

    altered_cat = replace(
        runner.config.jobs["job_target_catalog"],
        workers=runner.config.jobs["job_target_catalog"].workers + 1,
    )
    changed_cfg = replace(runner.config, jobs={**runner.config.jobs, "job_target_catalog": altered_cat})
    planner = ResumePlanner(changed_cfg, run_root, (job,), "a" * 64, target_root=target)
    reasons, attempt_id = planner.accepted(job)
    assert reasons == ("job configuration identity changed",)
    assert attempt_id == "attempt_0001"


def test_resume_planner_detects_missing_status_and_retry_required(tmp_path: Path) -> None:
    artifact_spec = Artifact(job="job_target_catalog", name="catalog_documents", pattern="*.json", kind="json")
    runner = _make_runner(tmp_path)
    target = tmp_path / "target"
    target.mkdir()
    job = Job(
        "job_target_catalog",
        "target_catalog",
        lambda ctx: {"ok": str(ctx.write_json(artifact_spec, "catalog.json", {"ok": True}))},
        produces=(artifact_spec,),
    )
    out = runner.run(job, target_root=target, source_fingerprint="a" * 64)
    run_root = runner.runs.resolve(out["run_id"])
    attempt_root = Path(out["attempt_root"])

    planner = ResumePlanner(runner.config, run_root, (job,), "a" * 64, target_root=target)
    assert planner.accepted(job) == ((), "attempt_0001")

    unseal_tree(attempt_root)
    status_path = attempt_root / "status.json"
    status_path.unlink()
    reasons_missing, reused_missing = planner.accepted(job)
    assert reasons_missing == ("current status.json is missing",)
    assert reused_missing is None

    status_doc = {
        "schema": "appsec-review/instance-status/1",
        "terminal_status": "SUCCEEDED",
        "retry_required": True,
    }
    atomic_json(status_path, status_doc)
    reasons_retry, reused_retry = planner.accepted(job)
    assert reasons_retry == ("prior attempt has retryable gaps requiring retry",)
    assert reused_retry == "attempt_0001"


@pytest.mark.parametrize(
    "content, reason", (("[]", "not a mapping"), ('{"upstream_attempts": {', "JSONDecodeError")), ids=("list", "torn"),
)
def test_an_unreadable_attempt_claim_means_a_new_attempt(tmp_path: Path, content: str, reason: str) -> None:
    artifact_spec = Artifact(job="job_target_catalog", name="catalog_documents", pattern="*.json", kind="json")
    runner = _make_runner(tmp_path)
    target = tmp_path / "target"
    target.mkdir()
    job = Job(
        "job_target_catalog",
        "target_catalog",
        lambda ctx: {"ok": str(ctx.write_json(artifact_spec, "catalog.json", {"ok": True}))},
        produces=(artifact_spec,),
    )
    out = runner.run(job, target_root=target, source_fingerprint="a" * 64)
    attempt_root = Path(out["attempt_root"])
    unseal_tree(attempt_root)
    (attempt_root / "claim.json").write_text(content, encoding="utf-8")

    planner = ResumePlanner(runner.config, runner.runs.resolve(out["run_id"]), (job,), "a" * 64, target_root=target)
    assert planner.accepted(job) == ((f"attempt claim.json is unreadable: {reason}",), "attempt_0001")


def test_validation_scope_caches_inode_digests_within_scope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import appsec_review.storage.validation as validation_mod

    run_root = tmp_path / "run"
    payload = run_root / "jobs" / "job_a" / "default" / "attempt_0001" / "out" / "doc" / "item.json"
    payload.parent.mkdir(parents=True, exist_ok=True)
    payload.write_bytes(b'{"hello":"world"}\n')
    expected = file_sha256(payload)

    calls = 0
    real_sha = validation_mod.file_sha256

    def counting_sha(path: Path) -> str:
        nonlocal calls
        calls += 1
        return real_sha(path)

    monkeypatch.setattr(validation_mod, "file_sha256", counting_sha)
    with validation_scope(run_root) as ctx:
        for _ in range(5):
            assert ctx.digest(payload, expected) == expected
            assert ctx.observe(payload) == expected
    assert calls == 1


def test_safe_path_and_validation_context_reject_sibling_prefix_symlinks_and_root(
    tmp_path: Path,
) -> None:
    run_root = tmp_path / "run"
    run_root.mkdir()
    sibling = tmp_path / "run_evil"
    sibling.mkdir()
    evil_file = sibling / "secret.json"
    evil_file.write_text("{}", encoding="utf-8")

    (run_root / "escape").symlink_to(evil_file)
    with pytest.raises(ValueError, match="symlink|escapes"):
        safe_path(run_root, "escape")
    with pytest.raises(ValueError, match="not run-relative|escapes"):
        safe_path(run_root, "../run_evil/secret.json")

    ctx = ValidationContext(run_root.resolve())
    with pytest.raises(ValueError, match="escapes its run"):
        ctx._resolved(run_root)
    with pytest.raises(ValueError, match="escapes its run"):
        ctx._resolved(evil_file)
    with pytest.raises(ValueError, match="escapes its run"):
        ctx._resolved(run_root / "escape")
