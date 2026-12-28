"""Large accepted results are read in full once, and refused as soon as a file behind them changes."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest

from appsec_review.indexing import store
from appsec_review.indexing.store import (
    accepted_handoff,
    accepted_handoff_outline,
    accepted_handoff_sha256,
    admit_handoff_outlines,
    clear_handoff_memo,
    save_handoff_outlines,
)
from appsec_review.jobs.artifacts import ARTIFACTS_BY_JOB
from appsec_review.runtime.artifacts import flip_current_symlink, write_instance_status, write_run_metadata
from appsec_review.storage import atomic_json, file_sha256

RUN_ID = "2026-12-12-0001"
PRODUCER = "job_codeql_analysis"
LARGE = store._MAX_HANDOFF_MEMO_BYTES + 1


@pytest.fixture
def run_root(tmp_path: Path):
    clear_handoff_memo()
    root = tmp_path / "runs" / RUN_ID
    write_run_metadata(root, run_id=RUN_ID, source_fingerprint="target-sha256:" + "a" * 64,
                       resolved_config_sha256="b" * 64, target_root=str(tmp_path))
    _attempt(root, "attempt_0001")
    yield root
    clear_handoff_memo()


def _attempt(root: Path, name: str, body: str = "x" * LARGE) -> Path:
    attempt = root / "jobs" / PRODUCER / "default" / name
    extra = attempt / "steps" / "scopes.json"
    atomic_json(extra, {"scopes": ["one"]})
    ref = {"path": extra.relative_to(root).as_posix(), "sha256": file_sha256(extra)}
    published = next(item for item in ARTIFACTS_BY_JOB[PRODUCER] if item.kind != "dir")
    atomic_json(attempt / "out" / published.name / "summary.json", {"findings": 3})
    atomic_json(attempt / "result.json", {"terminal_status": "SUCCEEDED", "outputs": {
        "execution.scopes": {"artifact": ref, "body": body},
        "queries.run": {"rows": [1, 2, 3], "text": "\u00e9 \"quoted\""},
    }})
    write_instance_status(attempt, run_id=RUN_ID, job_id=PRODUCER, instance="default", attempt_id=name,
                          terminal_status="SUCCEEDED", started_at="2026-12-12T00:00:00+00:00",
                          completed_at="2026-12-12T00:00:01+00:00", duration_ms=1000)
    flip_current_symlink(attempt.parent, name)
    return attempt


def _forbid_full_load(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(store, "accepted_handoff", lambda *_a: pytest.fail("read the whole result again"))


def test_outline_is_the_full_handoff_without_unit_bodies(run_root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    full = accepted_handoff(run_root, PRODUCER)
    assert full.sha256 == hashlib.sha256(store.canonical_json(full.handoff)).hexdigest()
    assert not store._HANDOFF_MEMO, "a large handoff must not stay in memory"

    _forbid_full_load(monkeypatch)
    outline = accepted_handoff_outline(run_root, PRODUCER)
    assert (outline.sha256, outline.path) == (full.sha256, full.path) == (
        accepted_handoff_sha256(run_root, PRODUCER), full.path)
    assert {**outline.handoff, "outputs": None} == {**full.handoff, "outputs": None}
    assert outline.handoff["outputs"] == {
        "execution.scopes": {"artifact": full.handoff["outputs"]["execution.scopes"]["artifact"]}}
    assert sum(len(item.handoff_bytes) for item in store._OUTLINE_MEMO.values()) < 64 * 1024


def test_second_full_load_does_not_write_the_handoff_out_again(run_root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    first = accepted_handoff(run_root, PRODUCER)
    monkeypatch.setattr(store, "_digest_and_small_bytes", lambda _p: pytest.fail("hashed the same handoff again"))
    second = accepted_handoff(run_root, PRODUCER)
    assert (second.sha256, second.handoff) == (first.sha256, first.handoff)


def _same_size_edit(root: Path) -> None:
    path = root / "jobs" / PRODUCER / "default" / "attempt_0001" / "result.json"
    before = path.stat()
    path.write_bytes(path.read_bytes().replace(b"quoted", b"forged"))
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))


def _new_attempt(root: Path) -> None:
    _attempt(root, "attempt_0002", "y" * LARGE)


def _published_file(root: Path) -> None:
    next((root / "jobs" / PRODUCER / "default" / "attempt_0001" / "out").rglob("summary.json")).write_text("{}")


@pytest.mark.parametrize("change", (_same_size_edit, _new_attempt, _published_file))
@pytest.mark.parametrize("handed_over", (False, True))
def test_changed_result_never_answers_with_the_old_outline(run_root: Path, tmp_path: Path, change, handed_over) -> None:
    old = accepted_handoff_outline(run_root, PRODUCER)
    reference = save_handoff_outlines(run_root, run_root / "jobs" / "reader" / "default" / "attempt_0001")
    change(run_root)
    if handed_over:
        clear_handoff_memo()
        admit_handoff_outlines(run_root, reference)
    new = accepted_handoff_outline(run_root, PRODUCER)
    assert new.sha256 != old.sha256
    clear_handoff_memo()
    assert new.sha256 == accepted_handoff(run_root, PRODUCER).sha256


def test_later_process_reuses_the_outline_and_refuses_a_changed_hand_over(
    run_root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    full = accepted_handoff_outline(run_root, PRODUCER)
    reference = save_handoff_outlines(run_root, run_root / "jobs" / "reader" / "default" / "attempt_0001")
    clear_handoff_memo()

    admit_handoff_outlines(run_root, None)
    admit_handoff_outlines(run_root, {**reference, "file": "missing.json"})
    assert not store._OUTLINE_MEMO, "an older checkpoint has no hand-over and reads in full"

    path = run_root / reference["file"]
    payload = path.read_bytes()
    path.write_bytes(payload.replace(b"SUCCEEDED", b"SUCCEEDEE", 1))
    with pytest.raises(ValueError, match="changed after they were written"):
        admit_handoff_outlines(run_root, reference)
    path.write_bytes(payload)

    admit_handoff_outlines(run_root, reference)
    _forbid_full_load(monkeypatch)
    assert accepted_handoff_outline(run_root, PRODUCER) == full
