"""Unit tests for Git-less / Perforce-exported targets in review_run, execution_safety, and history jobs."""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
from uuid import uuid4

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "deploy" / "dagster" / "bin"))
import review_run  # noqa: E402

from appsec_review.jobs.job_source_history_analysis import sources as history_sources  # noqa: E402
from appsec_review.runtime import execution_safety  # noqa: E402


def _init_git_repo(repo_dir: Path) -> str:
    repo_dir.mkdir(parents=True, exist_ok=True)
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    }
    subprocess.run(["git", "init", "-b", "main"], cwd=repo_dir, env=env, check=True, capture_output=True)
    (repo_dir / "appsec-review.toml").write_text("[runtime]\nruns_dir = \"runs\"\ndata_dir = \"data\"\n", encoding="utf-8")
    (repo_dir / ".gitignore").write_text("/targets/\n/deploy/dagster/host-pins.toml\n", encoding="utf-8")
    (repo_dir / "deploy" / "dagster").mkdir(parents=True, exist_ok=True)
    (repo_dir / "deploy" / "dagster" / "host-pins.toml").write_text("[images]\n", encoding="utf-8")
    subprocess.run(["git", "add", "appsec-review.toml", ".gitignore"], cwd=repo_dir, env=env, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo_dir, env=env, check=True, capture_output=True)
    return subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo_dir, env=env, check=True, capture_output=True, text=True
    ).stdout.strip()


def test_submission_identity_and_safety_policy_accept_gitless_target_and_detect_file_changes(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "appsec-review"
    source_sha = _init_git_repo(repo)

    # Target sits INSIDE repo/targets/p4-export with NO .git (must NOT resolve parent repo/.git!)
    target_dir = repo / "targets" / "p4-export"
    (target_dir / "src").mkdir(parents=True)
    (target_dir / "src" / "engine.cpp").write_text("int tick() { return 1; }\n", encoding="utf-8")

    ident_1 = review_run.submission_identity(
        repo,
        target="/opt/app/targets/p4-export",
        profile="dev",
        overlay="",
        recording="",
        image_id="sha256:" + "a" * 64,
        project="appsec-review-wsl",
        url="http://127.0.0.1:3000/graphql",
        application_run_id="2026-12-25-0001",
        compiler_target="msvc",
        no_build=True,
    )
    assert ident_1["source_commit"] == source_sha
    assert ident_1["target_commit"] is None
    assert len(ident_1["target_snapshot_sha256"]) == 64

    # Safety policy accepts target_commit=None with valid target_snapshot_sha256, and rejects missing digest
    uid = str(uuid4())
    pol = execution_safety.policy(uid, ident_1)
    assert execution_safety.validate(pol) == pol
    with pytest.raises(ValueError, match="target_snapshot_sha256"):
        execution_safety.policy(uid, {**ident_1, "target_commit": None, "target_snapshot_sha256": None})  # type: ignore[dict-item]
    bad_no_snap = {k: v for k, v in ident_1.items() if k != "target_snapshot_sha256"}
    with pytest.raises(ValueError, match="target_commit"):
        execution_safety.policy(uid, bad_no_snap)

    # Mutating a target source byte changes target_snapshot_sha256
    (target_dir / "src" / "engine.cpp").write_text("int tick() { return 2; }\n", encoding="utf-8")
    ident_2 = review_run.submission_identity(
        repo,
        target="/opt/app/targets/p4-export",
        profile="dev",
        overlay="",
        recording="",
        image_id="sha256:" + "a" * 64,
        project="appsec-review-wsl",
        url="http://127.0.0.1:3000/graphql",
        application_run_id="2026-12-25-0001",
        compiler_target="msvc",
        no_build=True,
    )
    assert ident_2["target_snapshot_sha256"] != ident_1["target_snapshot_sha256"]


def test_resolve_git_source_reports_gap_not_skip_when_git_metadata_absent(tmp_path: Path) -> None:
    # Even inside an outer git repository, locate_git_dir & resolve_git_source inspect only target/.git
    repo = tmp_path / "outer-repo"
    _init_git_repo(repo)
    p4_target = repo / "targets" / "exported-code"
    p4_target.mkdir(parents=True)
    (p4_target / "main.cpp").write_text("int main() { return 0; }\n", encoding="utf-8")

    src = history_sources.resolve_git_source(p4_target)
    assert src.decision == "GAP"
    assert src.reason == "no_git_metadata"


def test_end_to_end_source_history_job_records_gap_not_skip_on_gitless_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from dataclasses import replace
    import json
    from appsec_review.config import load_config
    from appsec_review.jobs.cataloging import source_fingerprint
    from appsec_review.jobs.job_review_intake import build_job as build_intake
    from appsec_review.jobs.job_target_catalog import build_job as build_catalog
    from appsec_review.jobs.job_source_history_analysis import build_job as build_history
    from appsec_review.runtime import GraphRunner

    monkeypatch.setattr(os, "fsync", lambda _fd: None)

    outer = tmp_path / "outer-repo"
    _init_git_repo(outer)
    (outer / "appsec-review.toml").write_text((ROOT / "appsec-review.toml").read_text(encoding="utf-8"), encoding="utf-8")
    (outer / "data").mkdir(exist_ok=True)
    (outer / "data" / "reference").symlink_to(ROOT / "data" / "reference")
    pins = ROOT / "deploy/dagster/host-pins.toml"

    # Git-less Perforce-style target nested inside outer-repo/targets/p4-target
    target = outer / "targets" / "p4-target"
    target.mkdir(parents=True)
    (target / "net.cpp").write_text("int recv_pkt() { return 0; }\n", encoding="utf-8")

    cfg = load_config(outer / "appsec-review.toml", host_pins=pins if pins.is_file() else None)
    intake = replace(build_intake(), input_identity=lambda _t: "v1", external_input_identity=None)
    catalog = replace(build_catalog(), input_identity=lambda _t: "v1")
    history = build_history()

    runner = GraphRunner(cfg, [intake, catalog, history], dependencies={"job_review_intake": (), "job_target_catalog": ("job_review_intake",), "job_source_history_analysis": ("job_target_catalog",)})
    res = runner.run(target_root=target, source_fingerprint=source_fingerprint(target))
    run_root = cfg.runtime.runs_dir / res["run_id"]

    hist_status = json.loads(
        (run_root / "jobs/job_source_history_analysis/default/current/status.json").read_text(encoding="utf-8")
    )
    assert hist_status["terminal_status"] == "COMPLETED_WITH_GAPS"
    hist_doc = json.loads(next((run_root / "jobs/job_source_history_analysis").rglob("source-history.json")).read_text(encoding="utf-8"))
    assert hist_doc["sources"]["git"]["decision"] == "GAP"
    assert hist_doc["sources"]["git"]["reason"] == "no_git_metadata"
    assert "no_git_metadata" in hist_doc["gaps"]
    assert "no_git_history" in hist_doc["gaps"]


def test_target_digest_covers_links_without_following_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(review_run, "host_pins_identity", lambda _root: "0" * 64)
    repo = tmp_path / "appsec-review"
    _init_git_repo(repo)
    target = repo / "targets" / "p4-export"
    (target / "src").mkdir(parents=True)
    (target / "src" / "engine.cpp").write_text("int tick() { return 1; }\n", encoding="utf-8")

    def digest() -> str:
        return review_run.submission_identity(
            repo, target="/opt/app/targets/p4-export", profile="dev", overlay="", recording="",
            image_id="sha256:" + "a" * 64, project="appsec-review-wsl",
            url="http://127.0.0.1:3000/graphql", application_run_id="2026-12-25-0001",
            compiler_target="msvc", no_build=True)["target_snapshot_sha256"]

    plain = digest()
    link = target / "latest"
    link.symlink_to("src")
    linked = digest()
    link.unlink()
    link.symlink_to("missing")
    assert len({plain, linked, digest()}) == 3
    link.unlink()
    assert digest() == plain

    os.mkfifo(target / "pipe")
    with pytest.raises((ValueError, RuntimeError, OSError)):
        digest()
