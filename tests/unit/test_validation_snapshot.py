"""Focused unit tests for the gather-point ValidationSnapshot passed by copy."""
from __future__ import annotations

from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import tracemalloc
from typing import Any

import pytest

from appsec_review.indexing.store import accepted_handoff, shard_summary
from appsec_review.jobs.artifacts import (
    DOCUMENT_NAVIGATION,
    DOCUMENT_VALIDATION_SNAPSHOT,
    REVIEW_INDEX_MANIFEST,
    SOURCE_FILES,
    VALIDATION_SNAPSHOT,
)
from appsec_review.jobs.bound_artifacts import resolve_bound
from appsec_review.mcp.operator import OperatorMcpAdapter
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RetrievalCore,
    SourceLocation,
    write_manifest,
)
from appsec_review.runtime.artifacts import (
    flip_current_symlink,
    seal_tree,
    write_instance_status,
    write_run_metadata,
)
from appsec_review.storage import atomic_bytes, atomic_json, canonical_json, file_sha256, verify_run_artifact
from appsec_review.storage.shared import PublicationThreadPoolExecutor
from appsec_review.storage.validation import current_validation, validation_scope
from appsec_review.storage.stored_json import StoredJson
from appsec_review.storage.validation_snapshot import (
    SNAPSHOT_SCHEMA,
    _write_sealed_snapshot,
    build_validation_snapshot,
    extend_validation_snapshot,
    load_validation_snapshot_copy,
    resolve_run_validation_snapshot_copy,
)

RUN_ID = "2026-12-12-0001"
SNAPSHOT = "target-sha256:" + "a" * 64
CONFIG_SHA = "b" * 64
TIMES: dict[str, Any] = {
    "started_at": "2026-12-12T00:00:00Z", "completed_at": "2026-12-12T00:00:01Z", "duration_ms": 1000}


def _seed_gather_point_run(tmp_path: Path) -> tuple[Path, Path, str]:
    runs_dir = tmp_path / "runs"
    run_root = runs_dir / RUN_ID
    target_root = tmp_path / "target"
    (target_root / "src").mkdir(parents=True)
    src_file = target_root / "src" / "auth.c"
    src_bytes = b"int login(const char *u) {\n    return u != 0;\n}\n"
    src_file.write_bytes(src_bytes)
    src_sha = file_sha256(src_file)

    write_run_metadata(
        run_root,
        run_id=RUN_ID,
        source_fingerprint=SNAPSHOT,
        resolved_config_sha256=CONFIG_SHA,
        target_root=str(target_root),
    )
    cfg_dir = run_root / "data" / "configuration"
    resolved_doc = {"tools": {"enable_swift": False}, "jobs": {}}
    resolved_bytes = (json.dumps(resolved_doc, sort_keys=True) + "\n").encode("utf-8")
    resolved_sha = __import__("hashlib").sha256(resolved_bytes).hexdigest()
    atomic_bytes(cfg_dir / "resolved.json", resolved_bytes)
    atomic_bytes(cfg_dir / "appsec-review.toml", b"[tools]\nenable_swift = false\n")
    toml_sha = file_sha256(cfg_dir / "appsec-review.toml")
    atomic_json(
        cfg_dir / "manifest.json",
        {
            "schema": "appsec-review/run-configuration/3",
            "resolved_sha256": resolved_sha,
            "source_sha256": toml_sha,
            "resolved": {"path": "resolved.json", "sha256": resolved_sha},
            "source_layers": [],
        },
    )

    # 1. Upstream job_target_catalog shard & status
    cat_attempt = run_root / "jobs" / "job_target_catalog" / "default" / "attempt_0001"
    shard_path = cat_attempt / "out" / SOURCE_FILES.name / "source.sqlite"
    builder = IndexBuilder(
        shard_path,
        name="source",
        fingerprint="1" * 64,
        target_snapshot=SNAPSHOT,
        shard_id="default",
    )
    ent_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": "src/auth.c"})
    builder.add_entity(
        EntityRecord(
            identity=ent_id,
            native_id="src/auth.c",
            name="auth.c",
            text="login",
            payload={"language": "c", "size_bytes": len(src_bytes)},
            location=SourceLocation(
                target_snapshot=SNAPSHOT,
                path="src/auth.c",
                file_sha256=src_sha,
                start_byte=0,
                end_byte=len(src_bytes),
                start_line=1,
                end_line=3,
                start_column=1,
                end_column=2,
                producer_location={"source_domain": "target"},
                mapping_method="exact",
                confidence=1.0,
            ),
        )
    )
    builder.add_coverage("source", "complete")
    shard_sha = builder.build()
    atomic_json(cat_attempt / "result.json", {"terminal_status": "SUCCEEDED", "outputs": {}})
    write_instance_status(
        cat_attempt,
        run_id=RUN_ID,
        job_id="job_target_catalog",
        instance="default",
        attempt_id="attempt_0001",
        terminal_status="SUCCEEDED",
        source_fingerprint=SNAPSHOT,
        resolved_config_sha256=resolved_sha,
        **TIMES,
    )
    seal_tree(cat_attempt)
    flip_current_symlink(cat_attempt.parent, "attempt_0001")

    # 2. Gather point job_review_data_indexing
    idx_attempt = run_root / "jobs" / "job_review_data_indexing" / "default" / "attempt_0001"
    manifest_path = idx_attempt / "out" / REVIEW_INDEX_MANIFEST.name / "index-manifest.json"
    shard_rel = "jobs/job_target_catalog/default/current/out/source_files/source.sqlite"
    write_manifest(
        manifest_path,
        run_id=RUN_ID,
        target_snapshot=SNAPSHOT,
        target_root=target_root,
        indexes=(
            IndexIdentity(
                name="source",
                schema="appsec-review/retrieval-index/2",
                sha256=shard_sha,
                fingerprint="1" * 64,
                relative_path=shard_rel,
                producer={"job": "job_target_catalog"},
            ),
        ),
    )
    manifest_sha = file_sha256(manifest_path)
    snap_dest = idx_attempt / "out" / VALIDATION_SNAPSHOT.name / "validation-snapshot.json"
    _, _, snap_sha = build_validation_snapshot(
        run_root=run_root,
        attempt_root=idx_attempt,
        gather_job_id="job_review_data_indexing",
        manifest_path=manifest_path,
        manifest_sha256=manifest_sha,
        upstream_job_ids=("job_target_catalog",),
        destination=snap_dest,
        resolved_config_sha256=resolved_sha,
    )
    atomic_json(
        idx_attempt / "result.json",
        {
            "terminal_status": "SUCCEEDED",
            "outputs": {
                "publish.inventory_index": {
                    "index_manifest": {
                        "path": manifest_path.relative_to(run_root).as_posix(),
                        "sha256": manifest_sha,
                    },
                    "validation_snapshot": {
                        "path": snap_dest.relative_to(run_root).as_posix(),
                        "sha256": snap_sha,
                    },
                }
            },
        },
    )
    write_instance_status(
        idx_attempt,
        run_id=RUN_ID,
        job_id="job_review_data_indexing",
        instance="default",
        attempt_id="attempt_0001",
        terminal_status="SUCCEEDED",
        source_fingerprint=SNAPSHOT,
        resolved_config_sha256=resolved_sha,
        **TIMES,
    )
    seal_tree(idx_attempt)
    flip_current_symlink(idx_attempt.parent, "attempt_0001")
    return runs_dir, run_root, ent_id.value


def test_snapshot_records_dates_hashes_sizes_and_passes_isolated_copies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs_dir, run_root, ent_id = _seed_gather_point_run(tmp_path)

    resolved = resolve_run_validation_snapshot_copy(run_root)
    assert resolved is not None
    snap_a, snap_path, snap_sha = resolved
    snap_b = load_validation_snapshot_copy(run_root, snap_path, expected_sha256=snap_sha)

    assert snap_a is not snap_b
    assert snap_a.files is not snap_b.files
    assert snap_a.target_files is not snap_b.target_files
    assert snap_a.shards is not snap_b.shards
    assert snap_a.manifests is not snap_b.manifests
    assert json.loads(snap_path.read_bytes())["schema"] == SNAPSHOT_SCHEMA

    src_rec = snap_a.target_files["src/auth.c"]
    assert src_rec.size_bytes > 0
    assert src_rec.mtime_ns > 0 and src_rec.ctime_ns > 0
    assert len(src_rec.sha256) == 64

    # Mutating one caller's dict copy never leaks into another caller's copy
    snap_a.files.clear()
    assert "jobs/job_target_catalog/default/current/out/source_files/source.sqlite" in snap_b.files

    # After the gather point, all provenance validation uses the copied snapshot without re-hashing
    import appsec_review.storage.atomic as atomic_mod
    import appsec_review.storage.validation as val_mod

    hash_calls: list[str] = []
    orig_sha = atomic_mod.file_sha256

    def fail_on_rehash(path: Path) -> str:
        hash_calls.append(str(path))
        return orig_sha(path)

    monkeypatch.setattr(atomic_mod, "file_sha256", fail_on_rehash)
    monkeypatch.setattr(val_mod, "file_sha256", fail_on_rehash)

    with validation_scope(run_root) as outer_ctx:
        assert outer_ctx.snapshot is not None
        core = RetrievalCore(runs_dir, RUN_ID)
        assert core.find(identity=ent_id)["results"][0]["name"] == "auth.c"
        located, reason = core.read_source_lines(identity=ent_id)
        assert reason is None and located is not None and "login" in located["lines"][0]
        inv = core.dataset_inventory(("source",))
        assert inv["source"][0]["entity_count"] == 1

        shard_ref = {
            "path": "jobs/job_target_catalog/default/current/out/source_files/source.sqlite",
            "sha256": core.indexes["source"][0]["sha256"],
        }
        assert resolve_bound(run_root, shard_ref).is_file()
        assert verify_run_artifact(run_root, shard_ref).is_file()
        assert accepted_handoff(run_root, "job_target_catalog") is not None
        assert shard_summary(run_root, core.indexes["source"][0])["counts_agree"] is True

        # Worker threads in PublicationThreadPoolExecutor each get an isolated ValidationContext & dict copy
        def worker_probe(_i: int) -> tuple[int, int, int]:
            ctx = current_validation(run_root)
            assert ctx is not None and ctx.snapshot is not None
            res = core.dataset_inventory(("source",))
            return id(ctx), id(ctx.snapshot.files), res["source"][0]["entity_count"]

        with PublicationThreadPoolExecutor(max_workers=4) as pool:
            thread_results = list(pool.map(worker_probe, range(4)))
        assert all(ctx_id != id(outer_ctx) for ctx_id, _, _ in thread_results)
        assert all(files_id != id(outer_ctx.snapshot.files) for _, files_id, _ in thread_results)
        assert all(cnt == 1 for _, _, cnt in thread_results)

    # MCP adapter also uses its own ValidationSnapshot copy with zero first-principles re-hashing
    mcp_adapter = OperatorMcpAdapter(runs_dir, RUN_ID)
    mcp_find = mcp_adapter.mcp_result("find", {"identity": ent_id})
    assert mcp_find["isError"] is False
    assert mcp_find["structuredContent"]["results"][0]["name"] == "auth.c"
    assert hash_calls == []


def test_extended_document_snapshot_and_tamper_fail_closed(tmp_path: Path) -> None:
    runs_dir, run_root, ent_id = _seed_gather_point_run(tmp_path)

    doc_attempt = run_root / "jobs" / "job_document_issue_analysis" / "default" / "attempt_0001"
    nav_shard = doc_attempt / "out" / DOCUMENT_NAVIGATION.name / "doc.sqlite"
    nav_builder = IndexBuilder(
        nav_shard,
        name="precomputed",
        fingerprint="2" * 64,
        target_snapshot=SNAPSHOT,
        shard_id="document-issues",
    )
    nav_builder.add_coverage("document_navigation", "complete")
    nav_sha = nav_builder.build()

    base_manifest_rel = "jobs/job_review_data_indexing/default/current/out/index_manifest/index-manifest.json"
    base_manifest = json.loads((run_root / base_manifest_rel).read_text(encoding="utf-8"))
    base_manifest_sha = file_sha256(run_root / base_manifest_rel)

    doc_manifest_path = doc_attempt / "out" / DOCUMENT_NAVIGATION.name / "retrieval-manifest.json"
    write_manifest(
        doc_manifest_path,
        run_id=RUN_ID,
        target_snapshot=SNAPSHOT,
        target_root=Path(base_manifest["target_root"]),
        indexes=(
            *(IndexIdentity(**item) for item in base_manifest["indexes"]),
            IndexIdentity(
                name="precomputed",
                schema="appsec-review/retrieval-index/2",
                sha256=nav_sha,
                fingerprint="2" * 64,
                relative_path=nav_shard.relative_to(run_root).as_posix(),
                producer={"job": "job_document_issue_analysis", "query_set": "document_context"},
                shard_id="document-issues",
            ),
        ),
        upstream_manifests=({"path": base_manifest_rel, "sha256": base_manifest_sha},),
    )
    doc_manifest_sha = file_sha256(doc_manifest_path)
    ext_dest = doc_attempt / "out" / DOCUMENT_VALIDATION_SNAPSHOT.name / "validation-snapshot.json"
    ext_snap, _, ext_sha = extend_validation_snapshot(
        run_root=run_root,
        attempt_root=doc_attempt,
        gather_job_id="job_document_issue_analysis",
        manifest_path=doc_manifest_path,
        manifest_sha256=doc_manifest_sha,
        newly_completed_jobs=("job_review_data_indexing",),
        destination=ext_dest,
    )
    atomic_json(
        doc_attempt / "result.json",
        {
            "terminal_status": "COMPLETED_WITH_GAPS",
            "outputs": {
                "analysis.map_and_adjudicate": {
                    "validation_snapshot": {
                        "path": ext_dest.relative_to(run_root).as_posix(),
                        "sha256": ext_sha,
                    }
                }
            },
        },
    )
    write_instance_status(
        doc_attempt,
        run_id=RUN_ID,
        job_id="job_document_issue_analysis",
        instance="default",
        attempt_id="attempt_0001",
        terminal_status="COMPLETED_WITH_GAPS",
        source_fingerprint=SNAPSHOT,
        **TIMES,
    )
    seal_tree(doc_attempt)
    flip_current_symlink(doc_attempt.parent, "attempt_0001")

    resolved = resolve_run_validation_snapshot_copy(run_root)
    assert resolved is not None and resolved[0].gather_job_id == "job_document_issue_analysis"
    assert "job_review_data_indexing" in ext_snap.handoffs

    # Tampering with a target source file after gather time fails closed
    target_src = Path(base_manifest["target_root"]) / "src" / "auth.c"
    target_src.write_bytes(b"int login(const char *u) { return 1; }\n")
    core = RetrievalCore(runs_dir, RUN_ID)
    located, reason = core.read_source_lines(identity=ent_id)
    assert located is None and reason is not None and "changed" in reason

    # Tampering with a sealed shard after gather time fails closed
    shard_file = (
        run_root
        / "jobs"
        / "job_target_catalog"
        / "default"
        / "attempt_0001"
        / "out"
        / SOURCE_FILES.name
        / "source.sqlite"
    )
    os.chmod(shard_file, 0o644)
    shard_file.write_bytes(b"corrupted-sqlite")
    with pytest.raises(ValueError):
        RetrievalCore(runs_dir, RUN_ID)


def _with_handoffs(run_root: Path, path: Path, bodies: dict[str, Any]) -> str:
    """Write the run's snapshot to ``path`` with these jobs' results in it."""
    document = json.loads(resolve_run_validation_snapshot_copy(run_root)[1].read_bytes())
    document["handoffs"] = [{
        "job_id": job, "sha256": "c" * 64, "path": f"jobs/{job}/status.json", "handoff": body,
        "instance_attempts": [["default", "attempt_0001"]], "bound_files": [["out/a}.json", "d" * 64]],
    } for job, body in sorted(bodies.items())]
    path.write_bytes(canonical_json(document))
    return file_sha256(path)


def test_a_snapshot_read_record_by_record_says_what_its_file_says(tmp_path: Path) -> None:
    _, run_root, _ = _seed_gather_point_run(tmp_path)
    lookalike = {"bound_files": [], "handoff": {}, "instance_attempts": [["x", "y"]], "job_id": "inner", "path": "p"}
    bodies = {
        "job_a": {"outputs": [lookalike, {"handoff": lookalike}], "instance_attempts": [], "relation_closure_verified": 1},
        "job_b": {"text": '},{"bound_files":[],"instance_attempts":[ \\', "end": "\\\"}{", "other": "\u00e4\n\u2028"},
        "job_c": {},
        "job_d": {"instance_attempts": {"instance_attempts": "{{{"}, "z": [{}, [], None, True, 1.5]},
    }
    path = run_root / "jobs" / "other.json"
    sha = _with_handoffs(run_root, path, bodies)

    snapshot = load_validation_snapshot_copy(run_root, path, expected_sha256=sha)

    document = json.loads(path.read_bytes())
    assert {job: record.handoff_copy() for job, record in snapshot.handoffs.items()} == bodies
    assert [record.document_copy() for record in snapshot.manifests.values()] == [
        item["document"] for item in document["manifests"]] != []
    assert [record.to_dict() for record in snapshot.files.values()] == document["files"] != []
    assert b"".join(snapshot.canonical()) == path.read_bytes()


def test_large_job_results_stay_in_the_snapshot_file_until_one_is_asked_for(tmp_path: Path) -> None:
    _, run_root, _ = _seed_gather_point_run(tmp_path)
    path = run_root / "jobs" / "large.json"
    large = {"outputs": [{"path": f"out/{number}", "sha256": "e" * 64} for number in range(60_000)]}
    sha = _with_handoffs(run_root, path, {f"job_{name}": large for name in "abc"} | {"job_small": {"outputs": 7}})
    assert path.stat().st_size > 15_000_000

    tracemalloc.start()
    try:
        snapshot = load_validation_snapshot_copy(run_root, path, expected_sha256=sha)
        assert snapshot.handoffs["job_small"].handoff_copy() == {"outputs": 7}
        kept, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert kept < 1_000_000 and peak < 8_000_000
    assert snapshot.handoffs["job_b"].handoff_copy() == large


def test_a_snapshot_written_again_copies_the_stored_job_results(tmp_path: Path) -> None:
    _, run_root, _ = _seed_gather_point_run(tmp_path)
    path = run_root / "jobs" / "first.json"
    _with_handoffs(run_root, path, {"job_a": {"outputs": {"x": 1}}})
    snapshot = load_validation_snapshot_copy(run_root, path)
    stored = snapshot.handoffs["job_a"]
    assert isinstance(stored.handoff_json, StoredJson)
    snapshot.handoffs["job_b"] = replace(stored, job_id="job_b", handoff_json=canonical_json({"outputs": {"y": 2}}))
    again = run_root / "jobs" / "again.json"

    written, _, sha = _write_sealed_snapshot(again, snapshot)

    raw = again.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == sha == written.snapshot_sha256
    assert raw == canonical_json(json.loads(raw))
    assert {job: record.handoff_copy() for job, record in written.handoffs.items()} == {
        "job_a": {"outputs": {"x": 1}}, "job_b": {"outputs": {"y": 2}}}
    assert all(isinstance(record.handoff_json, StoredJson) for record in written.handoffs.values())


def test_a_snapshot_changed_after_it_was_read_is_refused(tmp_path: Path) -> None:
    _, run_root, _ = _seed_gather_point_run(tmp_path)
    path = run_root / "jobs" / "changed.json"
    sha = _with_handoffs(run_root, path, {"job_a": {"outputs": "accepted"}})
    record = load_validation_snapshot_copy(run_root, path, expected_sha256=sha).handoffs["job_a"]

    path.write_bytes(path.read_bytes().replace(b'"accepted"', b'"modified"'))

    with pytest.raises(ValueError, match="changed after it was indexed"):
        record.handoff_copy()


@pytest.mark.parametrize("spoil", [
    lambda raw: raw[:-40],
    lambda raw: raw.replace(b'"instance_attempts":', b'"instance_attempt":'),
    lambda raw: json.dumps(json.loads(raw), indent=1).encode(),
    lambda raw: b"",
], ids=["cut-off", "member-missing", "not-canonical", "empty"])
def test_a_snapshot_in_another_form_is_refused(tmp_path: Path, spoil: Any) -> None:
    _, run_root, _ = _seed_gather_point_run(tmp_path)
    path = run_root / "jobs" / "spoilt.json"
    _with_handoffs(run_root, path, {"job_a": {"outputs": {"x": 1}}})
    path.write_bytes(spoil(path.read_bytes()))

    with pytest.raises(ValueError):
        load_validation_snapshot_copy(run_root, path)
