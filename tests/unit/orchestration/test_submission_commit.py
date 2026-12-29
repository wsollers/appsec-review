"""The launch commit is read only from the submission record of this exact Dagster run."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from appsec_review.orchestration.dagster.submission_commit import submitted_target_commit

RUN = "11111111-2222-4333-8444-555555555555"
OTHER_RUN = "99999999-2222-4333-8444-555555555555"
TARGET = Path("/srv/targets/sample-app")
COMMIT = "0123456789" * 4


def _submit(root: Path, name: str = "active.json", **changes: Any) -> str:
    identity = {"target": str(TARGET), "target_commit": changes.pop("target_commit", COMMIT)}
    digest = hashlib.sha256(json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    path = root / "runs" / "metadata" / "dagster-submission" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({
        "schema": "appsec-review/dagster-submission/1",
        "dagster_run_id": RUN,
        "identity": identity,
        "identity_sha256": digest,
        **changes,
    }), encoding="utf-8")
    return digest


def _read(root: Path, digest: str | None, target: Path = TARGET) -> str | None:
    return submitted_target_commit(root, dagster_run_id=RUN, identity_sha256=digest, target=target)


def test_reads_the_commit_of_the_active_or_superseded_record(tmp_path: Path) -> None:
    digest = _submit(tmp_path)
    assert _read(tmp_path, digest) == COMMIT
    _submit(tmp_path, dagster_run_id=OTHER_RUN)
    assert _read(tmp_path, digest) is None
    _submit(tmp_path, f"{RUN}.json")
    assert _read(tmp_path, digest) == COMMIT


@pytest.mark.parametrize("commit", [None, "f" * 12, "main"], ids=["no-git", "short", "branch"])
def test_a_target_without_a_full_commit_has_none(tmp_path: Path, commit: str | None) -> None:
    assert _read(tmp_path, _submit(tmp_path, target_commit=commit)) is None


def test_a_record_that_does_not_match_the_run_is_ignored(tmp_path: Path) -> None:
    assert _read(tmp_path, "0" * 64) is None
    digest = _submit(tmp_path)
    assert _read(tmp_path, "0" * 64) is None
    assert _read(tmp_path, None) is None
    assert _read(tmp_path, digest, Path("/srv/targets/other-app")) is None
    (tmp_path / "runs" / "metadata" / "dagster-submission" / "active.json").write_text("{", encoding="utf-8")
    assert _read(tmp_path, digest) is None
