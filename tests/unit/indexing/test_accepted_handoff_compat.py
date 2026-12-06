"""Regression tests for AcceptedHandoff tuple compatibility and relative run_root paths."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from appsec_review.indexing.store import AcceptedHandoff, accepted_handoff
from appsec_review.jobs.artifacts import HISTORY_DOCUMENTS, PROBE_WORKSPACES, RAW_GIT_HISTORY, REVIEW_INTAKE
from appsec_review.jobs.job_change_context_analysis import job as change_context_job
from appsec_review.jobs.job_source_history_analysis import job as source_history_job
from appsec_review.runtime.artifacts import (
    artifact_output_dir,
    flip_current_symlink,
    instance_root,
    next_attempt_dir,
    seal_tree,
    unseal_tree,
    write_instance_status,
)
from appsec_review.storage import atomic_json, file_sha256


@pytest.fixture
def seal_tracker() -> Iterator[Callable[[Path], None]]:
    sealed: list[Path] = []

    def _seal(path: Path) -> None:
        seal_tree(path)
        sealed.append(path)

    try:
        yield _seal
    finally:
        for path in reversed(sealed):
            if path.exists():
                unseal_tree(path)


def _publish_sealed_instance(
    run_root: Path,
    *,
    job_id: str,
    source_fingerprint: str,
    json_files: list[tuple[Any, str, dict[str, Any]]],
    raw_files: list[tuple[Any, str, bytes]] | None = None,
    outputs: dict[str, Any] | None = None,
    seal: Callable[[Path], None],
) -> Path:
    inst_dir = instance_root(run_root, job_id, "default")
    attempt_id, attempt_root = next_attempt_dir(inst_dir)
    resolved_run = run_root.resolve()

    built_refs: dict[str, dict[str, Any]] = {}
    for artifact, filename, payload in json_files:
        out_dir = artifact_output_dir(attempt_root, artifact)
        out_dir.mkdir(parents=True, exist_ok=True)
        dest = out_dir / filename
        atomic_json(dest, payload)
        built_refs[filename] = {
            "path": dest.resolve().relative_to(resolved_run).as_posix(),
            "sha256": file_sha256(dest),
            "size_bytes": dest.stat().st_size,
        }

    for artifact, filename, raw_bytes in raw_files or ():
        out_dir = artifact_output_dir(attempt_root, artifact)
        out_dir.mkdir(parents=True, exist_ok=True)
        dest = out_dir / filename
        dest.write_bytes(raw_bytes)

    if outputs is not None:
        resolved_outputs = {
            unit_key: (
                {**unit_val, "artifact": built_refs[unit_val["artifact"]]}
                if isinstance(unit_val.get("artifact"), str)
                else unit_val
            )
            for unit_key, unit_val in outputs.items()
        }
        atomic_json(attempt_root / "result.json", {"outputs": resolved_outputs})

    out_root = attempt_root / "out"
    if out_root.exists():
        seal(out_root)

    write_instance_status(
        attempt_root,
        run_id=resolved_run.name,
        job_id=job_id,
        instance="default",
        attempt_id=attempt_id,
        terminal_status="SUCCEEDED",
        source_fingerprint=source_fingerprint,
        started_at="2026-12-06T00:00:00Z",
        completed_at="2026-12-06T00:00:01Z",
        duration_ms=1000,
    )
    seal(attempt_root)
    flip_current_symlink(inst_dir, attempt_id)
    return attempt_root


def test_accepted_handoff_as_tuple_returns_handoff_and_sha256() -> None:
    payload = {"job_id": "job_review_intake", "completion_status": "SUCCEEDED"}
    sha = "a" * 64
    accepted = AcceptedHandoff(
        job_id="job_review_intake",
        handoff=payload,
        sha256=sha,
        path="jobs/job_review_intake/default/attempt_0001/status.json",
    )

    handoff, handoff_sha = accepted.as_tuple()
    assert handoff == payload
    assert handoff_sha == sha


def test_accepted_handoff_resolves_relative_run_root_against_sealed_instance(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    seal_tracker: Callable[[Path], None],
) -> None:
    run_root = tmp_path / "runs" / "run-1"
    intake_doc = {
        "schema": "appsec-review/review-intake/1",
        "fingerprint": {"sha256": "snap-0001"},
    }
    _publish_sealed_instance(
        run_root,
        job_id="job_review_intake",
        source_fingerprint="snap-0001",
        json_files=[(REVIEW_INTAKE, "review-intake.json", intake_doc)],
        outputs={"publish_intake.publish_handoff": {"artifact": "review-intake.json"}},
        seal=seal_tracker,
    )

    monkeypatch.chdir(tmp_path)
    from_relative = accepted_handoff(Path("runs/run-1"), "job_review_intake")
    from_absolute = accepted_handoff(run_root.resolve(), "job_review_intake")

    assert from_relative is not None
    assert from_relative == from_absolute
    assert from_relative.path == "jobs/job_review_intake/default/attempt_0001/status.json"
    handoff, handoff_sha = from_relative.as_tuple()
    assert handoff["run_id"] == "run-1"
    assert handoff["resolving_paths"] == {
        "status": "jobs/job_review_intake/default/attempt_0001/status.json",
        "result": "jobs/job_review_intake/default/attempt_0001/result.json",
    }
    assert {item["path"] for item in handoff["artifacts"]} == {
        "jobs/job_review_intake/default/attempt_0001/result.json",
        "jobs/job_review_intake/default/attempt_0001/out/review_intake/review-intake.json",
    }
    assert len(handoff_sha) == 64

    monkeypatch.chdir(run_root)
    from_dot = accepted_handoff(Path("."), "job_review_intake")
    assert from_dot is not None
    assert from_dot.handoff["run_id"] == "run-1"
    assert from_dot.sha256 == handoff_sha

    _publish_sealed_instance(
        run_root,
        job_id="job_project_build",
        source_fingerprint="snap-0001",
        json_files=[],
        raw_files=[(PROBE_WORKSPACES, "probe.txt", b"ok")],
        outputs=None,
        seal=seal_tracker,
    )
    monkeypatch.chdir(tmp_path)
    dir_handoff = accepted_handoff(Path("runs/run-1"), "job_project_build")
    assert dir_handoff is not None
    assert dir_handoff.handoff["outputs"]["default.probe_workspaces"] == {
        "directory": {
            "path": "jobs/job_project_build/default/attempt_0001/out/probe_workspaces",
            "kind": "dir",
        }
    }


def test_history_and_change_context_readers_consume_t5275_instances_without_attribute_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    seal_tracker: Callable[[Path], None],
) -> None:
    run_root = tmp_path / "runs" / "run-2"
    intake_doc = {
        "schema": "appsec-review/review-intake/1",
        "fingerprint": {"sha256": "snap-0002"},
    }
    history_doc = {
        "schema": source_history_job.SCHEMA,
        "target_snapshot": "snap-0002",
        "hotspots": {},
        "sources": {"git": {"reason": "no_bound_history"}},
    }
    _publish_sealed_instance(
        run_root,
        job_id="job_review_intake",
        source_fingerprint="snap-0002",
        json_files=[(REVIEW_INTAKE, "review-intake.json", intake_doc)],
        outputs={"publish_intake.publish_handoff": {"artifact": "review-intake.json"}},
        seal=seal_tracker,
    )
    _publish_sealed_instance(
        run_root,
        job_id="job_source_history_analysis",
        source_fingerprint="snap-0002",
        json_files=[(HISTORY_DOCUMENTS, "source-history.json", history_doc)],
        raw_files=[(RAW_GIT_HISTORY, "git-log.bin", b"commit-stream")],
        outputs={"publish.publish_handoff": {"artifact": "source-history.json"}},
        seal=seal_tracker,
    )

    monkeypatch.chdir(tmp_path)
    rel_run = Path("runs/run-2")

    loaded_intake = source_history_job._load_intake_document(rel_run)
    assert loaded_intake == intake_doc

    loaded_history = source_history_job.load_accepted_history(rel_run)
    assert loaded_history is not None
    assert loaded_history["schema"] == source_history_job.SCHEMA
    assert loaded_history["target_snapshot"] == "snap-0002"
    expected_history_sha = accepted_handoff(run_root, "job_source_history_analysis")
    assert expected_history_sha is not None
    assert loaded_history["handoff_sha256"] == expected_history_sha.sha256

    hotspots = source_history_job.load_accepted_hotspots(rel_run)
    assert hotspots == {
        "schema": source_history_job.HOTSPOT_SCHEMA,
        "status": "unavailable",
        "reason": "no_bound_history",
        "entries": [],
        "handoff_sha256": expected_history_sha.sha256,
    }

    got_handoff = change_context_job._accepted_handoff(
        rel_run, "job_source_history_analysis", required=True
    )
    assert got_handoff == expected_history_sha.as_tuple()
    assert got_handoff is not None
    assert (
        got_handoff[0]["outputs"]["default.raw_git_history.git-log.bin"]["artifact"]["path"]
        == "jobs/job_source_history_analysis/default/attempt_0001/out/raw_git_history/git-log.bin"
    )
    assert (
        change_context_job._accepted_handoff(rel_run, "job_tree_sitter_ast", required=False)
        is None
    )


def test_readers_resolve_artifact_inputs_when_result_json_is_absent(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    seal_tracker: Callable[[Path], None],
) -> None:
    run_root = tmp_path / "runs" / "run-3"
    intake_doc = {
        "schema": "appsec-review/review-intake/1",
        "fingerprint": {"sha256": "snap-0003"},
    }
    history_doc = {
        "schema": source_history_job.SCHEMA,
        "target_snapshot": "snap-0003",
        "hotspots": {},
        "sources": {"git": {"reason": "no_bound_history"}},
    }
    _publish_sealed_instance(
        run_root,
        job_id="job_review_intake",
        source_fingerprint="snap-0003",
        json_files=[(REVIEW_INTAKE, "review-intake.json", intake_doc)],
        outputs=None,
        seal=seal_tracker,
    )
    _publish_sealed_instance(
        run_root,
        job_id="job_source_history_analysis",
        source_fingerprint="snap-0003",
        json_files=[(HISTORY_DOCUMENTS, "source-history.json", history_doc)],
        outputs=None,
        seal=seal_tracker,
    )

    monkeypatch.chdir(tmp_path)
    rel_run = Path("runs/run-3")

    assert source_history_job._load_intake_document(rel_run) == intake_doc
    loaded_history = source_history_job.load_accepted_history(rel_run)
    assert loaded_history is not None
    assert loaded_history["target_snapshot"] == "snap-0003"
