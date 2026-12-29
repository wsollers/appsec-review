"""``run.json`` carries the launch commit in its own field, and only a real one."""
from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path

import pytest

from appsec_review.config import load_config
from appsec_review.runtime import Job, JobRunner, Unit
from appsec_review.runtime.artifacts import write_run_metadata
from tests.capture_fakes import build_capture_toml

COMMIT = "0123456789" * 4
FINGERPRINT = "fedcba98" * 8
NOW = datetime(2026, 1, 2, tzinfo=timezone.utc)


def _runner(root: Path, commit: str | None) -> JobRunner:
    config = root / "appsec-review.toml"
    config.write_text(
        '[runtime]\nruns_dir = "runs"\ndata_dir = "data"\n\n[jobs.job_up]\nname = "up"\nworkers = 1\n\n'
        + build_capture_toml(),
        encoding="utf-8",
    )
    runner = JobRunner(load_config(config))
    runner.target_git_sha = commit
    return runner


def _job() -> Job:
    return Job("job_up", "up", lambda _: {}, units=(Unit("work.only", lambda _: {}),))


@pytest.mark.parametrize("commit", [COMMIT, None], ids=["git", "no-git"])
def test_a_new_run_records_the_launch_commit_or_null(tmp_path: Path, commit: str | None) -> None:
    run_id = _runner(tmp_path, commit).run(_job(), now=NOW)["run_id"]
    document = json.loads((tmp_path / "runs" / run_id / "run.json").read_text(encoding="utf-8"))
    assert document["target_git_sha"] == commit
    assert document.get("target_sha") != COMMIT and document["source_fingerprint"] != COMMIT


def test_a_run_created_without_a_commit_is_reused_and_left_unchanged(tmp_path: Path) -> None:
    run_id = _runner(tmp_path, None).run(_job(), now=NOW)["run_id"]
    path = tmp_path / "runs" / run_id / "run.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    del document["target_git_sha"]
    path.chmod(0o644)
    path.write_text(json.dumps(document), encoding="utf-8")
    before = path.read_bytes()

    assert _runner(tmp_path, COMMIT).begin_or_reuse_attempt(_job(), run_id=run_id)["reused"] is True
    assert path.read_bytes() == before


@pytest.mark.parametrize("value", [FINGERPRINT, "none", COMMIT[:12], COMMIT.replace("0", "A")],
                         ids=["fingerprint", "none-text", "short", "uppercase"])
def test_a_value_that_is_not_a_commit_is_stored_as_null(tmp_path: Path, value: str) -> None:
    path = write_run_metadata(tmp_path, run_id="sample", target_sha=FINGERPRINT, target_git_sha=value)
    document = json.loads(path.read_text(encoding="utf-8"))
    assert document["target_git_sha"] is None
    assert document["source_fingerprint"] == FINGERPRINT
