"""Focused unit tests for the gather-point ValidationSnapshot passed by copy."""
from __future__ import annotations

from functools import partial
import hashlib
import json
import os
import threading
import time
from pathlib import Path

import pytest

from appsec_review.indexing.store import (
    accepted_handoff,
    accepted_handoff_sha256,
    clear_handoff_memo,
    shard_summary,
)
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
from appsec_review.retrieval.model import canonical_json as canonical_body
from appsec_review.runtime import host_sizing
from appsec_review.runtime.artifacts import (
    flip_current_symlink,
    seal_tree,
    write_instance_status as _write_instance_status,
    write_run_metadata,
)
from appsec_review.storage import atomic_bytes, atomic_json, canonical_json, file_sha256, verify_run_artifact
from appsec_review.storage.shared import PublicationThreadPoolExecutor
from appsec_review.storage.validation import current_validation, validation_scope
from appsec_review.swift_policy import swift_enabled_from_run
from appsec_review.storage import shard_receipts, validation_snapshot
from appsec_review.storage.validation_snapshot import (
    SNAPSHOT_SCHEMA,
    ValidationSnapshot,
    build_validation_snapshot,
    extend_validation_snapshot,
    load_validation_snapshot_copy,
    resolve_run_validation_snapshot_copy,
)

RUN_ID = "2026-12-12-0001"
SNAPSHOT = "target-sha256:" + "a" * 64
CONFIG_SHA = "b" * 64
write_instance_status = partial(
    _write_instance_status, started_at="2026-12-12T00:00:00+00:00", completed_at="2026-12-12T00:00:01+00:00",
    duration_ms=1000,
)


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
    assert snap_a.to_document()["schema"] == SNAPSHOT_SCHEMA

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


def test_a_file_with_another_stamp_is_read_again_once_and_after_every_later_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _runs_dir, run_root, _ent_id = _seed_gather_point_run(tmp_path)
    snapshot = resolve_run_validation_snapshot_copy(run_root)[0]
    record = next(rec for rec in snapshot.files.values() if rec.path.endswith(".sqlite"))
    shard = (run_root / record.path).resolve()
    reads: list[Path] = []
    open_file = Path.open
    monkeypatch.setattr(Path, "open", lambda self, *args, **kwargs: (
        reads.append(self) if self.name == shard.name else None, open_file(self, *args, **kwargs))[1])

    shard.chmod(0o440)
    snapshot.verify_run_file(record.path, expected_sha256=record.sha256)
    snapshot.verify_run_file(record.path, expected_sha256=record.sha256)
    assert len(reads) == 2, "a file touched a moment ago is not remembered"

    reads.clear()
    monkeypatch.setattr(validation_snapshot, "_SETTLED_NS", 50_000_000)
    time.sleep(0.1)
    for _ in range(3):
        snapshot.verify_run_file(record.path, expected_sha256=record.sha256)
    assert len(reads) == 1

    kept = shard.stat()
    shard.chmod(0o640)
    changed = bytearray(shard.read_bytes())
    changed[-1] ^= 1
    shard.write_bytes(changed)
    os.utime(shard, ns=(kept.st_atime_ns, kept.st_mtime_ns))
    shard.chmod(0o440)
    with pytest.raises(ValueError, match="digest changed"):
        snapshot.verify_run_file(record.path, expected_sha256=record.sha256)


BIG_JOB = "job_with_results"
# Text that looks like the end of a handoff record, inside a string and as a real key.
BIG_OUTPUTS = {
    "unit.a": {
        "note": 'a "quoted" \\ part,"instance_attempts":[["default","attempt_0001"]],"job_id":"x"}',
        "nested": {"handoff": {"x": 1}, "instance_attempts": [["default", "attempt_0001"]], "job_id": "x",
                   "path": "p", "sha256": "f" * 64},
        "marker": "only-in-the-body \u00e9",
    }
}


def _seed_job(run_root: Path, job_id: str, outputs: dict, shards: tuple[str, ...] = ()) -> Path:
    attempt = run_root / "jobs" / job_id / "default" / "attempt_0001"
    for name in shards:
        builder = IndexBuilder(attempt / "out" / "parts" / f"{name}.sqlite", name="precomputed", fingerprint="3" * 64,
                               target_snapshot=SNAPSHOT, shard_id=name)
        builder.add_coverage(name, "complete")
        builder.build()
    atomic_json(attempt / "result.json", {"terminal_status": "SUCCEEDED", "outputs": outputs})
    write_instance_status(attempt, run_id=RUN_ID, job_id=job_id, instance="default", attempt_id="attempt_0001",
                          terminal_status="SUCCEEDED", source_fingerprint=SNAPSHOT)
    seal_tree(attempt)
    flip_current_symlink(attempt.parent, "attempt_0001")
    return attempt


def _build(run_root: Path, destination: Path, jobs: tuple[str, ...], manifest: Path | None = None):
    manifest = manifest or (
        run_root / "jobs/job_review_data_indexing/default/current/out/index_manifest/index-manifest.json").resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    return build_validation_snapshot(
        run_root=run_root, attempt_root=destination.parent, gather_job_id="job_review_data_indexing",
        manifest_path=manifest, manifest_sha256=file_sha256(manifest), upstream_job_ids=jobs,
        destination=destination)


def test_handoff_body_stays_out_of_the_snapshot_and_is_checked_when_it_is_needed(tmp_path: Path) -> None:
    _runs_dir, run_root, _ent_id = _seed_gather_point_run(tmp_path)
    attempt = _seed_job(run_root, BIG_JOB, BIG_OUTPUTS)
    clear_handoff_memo()
    live = accepted_handoff(run_root, BIG_JOB)
    built, path, sha = _build(run_root, run_root / "data" / "s.json", (BIG_JOB,))

    raw = path.read_bytes()
    assert b"only-in-the-body" not in raw
    record, = json.loads(raw)["handoffs"]
    assert set(record) == {"job_id", "sha256", "path", "instance_attempts", "bound_files"}
    assert raw == canonical_json(built.to_document())

    snapshot = load_validation_snapshot_copy(run_root, path, expected_sha256=sha)
    clear_handoff_memo()
    assert snapshot.verify_handoff_sha256(BIG_JOB) == live.sha256
    assert snapshot.verify_handoff(BIG_JOB) == live

    result = attempt / "result.json"
    original = result.read_bytes()
    attempt.chmod(0o755)
    result.chmod(0o644)
    result.write_bytes(original.replace(b"only-in-the-body", b"0nly-in-the-body"))
    clear_handoff_memo()
    for verify in (snapshot.verify_handoff, snapshot.verify_handoff_sha256):
        with pytest.raises(ValueError, match="digest changed"):
            verify(BIG_JOB)
    result.unlink()
    for verify in (snapshot.verify_handoff, snapshot.verify_handoff_sha256):
        with pytest.raises((FileNotFoundError, ValueError)):
            verify(BIG_JOB)


def test_a_unit_file_that_a_result_refers_to_is_bound_by_the_snapshot(tmp_path: Path) -> None:
    from appsec_review.runtime.unit_results import unit_result_reference

    _runs_dir, run_root, _ent_id = _seed_gather_point_run(tmp_path)
    unit_file = run_root / "jobs" / BIG_JOB / "units" / "result.json"
    unit_file.parent.mkdir(parents=True)
    unit_file.write_bytes(b'{"terminal_status": "SUCCEEDED", "rows": [1]}')
    reference = unit_result_reference(run_root, unit_file, json.loads(unit_file.read_bytes()),
                                      sha256=file_sha256(unit_file), size_bytes=unit_file.stat().st_size)
    _seed_job(run_root, BIG_JOB, {"rows.collect": reference})
    clear_handoff_memo()
    snapshot, _path, _sha = _build(run_root, run_root / "data" / "s.json", (BIG_JOB,))

    assert (unit_file.relative_to(run_root).as_posix(), file_sha256(unit_file)) in (
        snapshot.handoffs[BIG_JOB].bound_files)
    assert snapshot.verify_handoff_sha256(BIG_JOB) == accepted_handoff(run_root, BIG_JOB).sha256
    unit_file.write_bytes(b'{"terminal_status": "SUCCEEDED", "rows": [2]}')
    for verify in (snapshot.verify_handoff, snapshot.verify_handoff_sha256):
        with pytest.raises(ValueError, match="mismatch|changed"):
            verify(BIG_JOB)
    unit_file.unlink()
    for verify in (snapshot.verify_handoff, snapshot.verify_handoff_sha256):
        with pytest.raises((FileNotFoundError, ValueError)):
            verify(BIG_JOB)


def test_a_rebuilt_handoff_must_have_the_recorded_digest(tmp_path: Path) -> None:
    _runs_dir, run_root, _ent_id = _seed_gather_point_run(tmp_path)
    _seed_job(run_root, BIG_JOB, BIG_OUTPUTS)
    _built, path, _sha = _build(run_root, run_root / "data" / "s.json", (BIG_JOB,))
    document = json.loads(path.read_bytes())
    document["handoffs"][0]["sha256"] = "e" * 64
    snapshot = validation_snapshot.ValidationSnapshot.from_document(run_root, document, snapshot_sha256="0" * 64)
    clear_handoff_memo()
    with pytest.raises(ValueError, match="handoff digest changed"):
        snapshot.verify_handoff(BIG_JOB)


def test_upstream_digests_do_not_build_the_handoff_body(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from appsec_review.indexing import store

    _runs_dir, run_root, _ent_id = _seed_gather_point_run(tmp_path)
    clear_handoff_memo()
    expected = accepted_handoff(run_root, "job_target_catalog").sha256
    clear_handoff_memo()
    with validation_scope(run_root):
        monkeypatch.setattr(store, "_synthetic_handoff_from_instances", lambda *_args: pytest.fail("body was built"))
        assert accepted_handoff_sha256(run_root, "job_target_catalog") == expected


@pytest.mark.parametrize("canonical", [True, False])
def test_a_version_1_snapshot_loads_without_its_handoff_bodies(tmp_path: Path, canonical: bool) -> None:
    _runs_dir, run_root, _ent_id = _seed_gather_point_run(tmp_path)
    _seed_job(run_root, BIG_JOB, BIG_OUTPUTS)
    built, path, _sha = _build(run_root, run_root / "data" / "s.json", ("job_target_catalog", BIG_JOB))
    clear_handoff_memo()
    old = json.loads(path.read_bytes()) | {"schema": "appsec-review/validation-snapshot/1"}
    for record in old["handoffs"]:
        live = accepted_handoff(run_root, record["job_id"])
        record["handoff"] = dict(live.handoff)
        assert hashlib.sha256(canonical_body(live.handoff)).hexdigest() == record["sha256"]
    old_path = run_root / "data" / "old.json"
    old_path.write_bytes(canonical_json(old) if canonical else json.dumps(old, indent=1).encode())

    if canonical:
        with old_path.open("rb") as stream, validation_snapshot.mmap.mmap(
                stream.fileno(), 0, access=validation_snapshot.mmap.ACCESS_READ) as mapped:
            kept = b"".join(mapped[start:end] for start, end in validation_snapshot._without_handoff_bodies(mapped))
        for record in old["handoffs"]:
            del record["handoff"]
        assert kept == canonical_json(old)
    snapshot = load_validation_snapshot_copy(run_root, old_path, expected_sha256=file_sha256(old_path))
    assert snapshot.to_document() == built.to_document()
    clear_handoff_memo()
    assert snapshot.verify_handoff(BIG_JOB) == accepted_handoff(run_root, BIG_JOB)


@pytest.mark.parametrize("content", [b"", b"{}", b"[]", b'{"files":[', b'{"schema":"appsec-review/validation-snapshot/9"}\n'])
def test_an_unreadable_snapshot_is_a_value_error(tmp_path: Path, content: bytes) -> None:
    path = tmp_path / "s.json"
    path.write_bytes(content)
    with pytest.raises(ValueError):
        load_validation_snapshot_copy(tmp_path, path)


def _manifest_with_shards(run_root: Path, tmp_path: Path, count: int) -> Path:
    names = tuple(f"part-{index}" for index in range(count))
    _seed_job(run_root, BIG_JOB, {}, names)
    base = run_root / "jobs/job_review_data_indexing/default/current/out/index_manifest/index-manifest.json"
    manifest = run_root / "data" / "wide-manifest.json"
    write_manifest(
        manifest, run_id=RUN_ID, target_snapshot=SNAPSHOT, target_root=tmp_path / "target",
        indexes=[IndexIdentity(
            name="precomputed", schema="appsec-review/retrieval-index/2",
            sha256=file_sha256(run_root / f"jobs/{BIG_JOB}/default/current/out/parts/{name}.sqlite"),
            fingerprint="3" * 64, relative_path=f"jobs/{BIG_JOB}/default/current/out/parts/{name}.sqlite",
            producer={"job": BIG_JOB}, shard_id=name) for name in names],
        upstream_manifests=({"path": base.relative_to(run_root).as_posix(), "sha256": file_sha256(base)},))
    return manifest


def test_shards_are_read_side_by_side_with_the_same_bytes_as_one_by_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from appsec_review.observability import inventory

    _runs_dir, run_root, _ent_id = _seed_gather_point_run(tmp_path)
    manifest = _manifest_with_shards(run_root, tmp_path, 5)
    jobs = ("job_target_catalog", BIG_JOB)
    extract = validation_snapshot._extract_shard_record

    with monkeypatch.context() as alone:
        alone.setattr(inventory, "inventory_active", lambda: True)
        alone.setattr(host_sizing, "slots", lambda *_args, **_kwargs: pytest.fail("a pool was started"))
        _snap, serial, _sha = _build(run_root, run_root / "data" / "a.json", jobs, manifest)

    barrier = threading.Barrier(2)
    met: list[int] = []

    def together(*args, **kwargs):
        # Six shards in two workers: each waits for the other.
        met.append(barrier.wait(timeout=5))
        return extract(*args, **kwargs)

    monkeypatch.setattr(host_sizing, "slots", lambda *_args, **_kwargs: 2)
    monkeypatch.setattr(validation_snapshot, "_extract_shard_record", together)
    _snap, parallel, _sha = _build(run_root, run_root / "data" / "b.json", jobs, manifest)
    assert len(met) == 6
    assert parallel.read_bytes() == serial.read_bytes()
    assert len(json.loads(serial.read_bytes())["shards"]) >= 6


def _count_shard_hashes(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    from appsec_review.storage import atomic, validation

    hashed: list[str] = []
    read = atomic.file_sha256

    def counted(path: Path) -> str:
        if Path(path).suffix == ".sqlite":
            hashed.append(Path(path).name)
        return read(path)

    for module in (atomic, validation, validation_snapshot):
        monkeypatch.setattr(module, "file_sha256", counted)
    return hashed


def test_a_digest_verified_in_this_operation_is_not_computed_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _runs_dir, run_root, _ent_id = _seed_gather_point_run(tmp_path)
    manifest = _manifest_with_shards(run_root, tmp_path, 2)
    _snap, plain, _sha = _build(run_root, run_root / "data" / "a.json", ("job_target_catalog", BIG_JOB), manifest)
    hashed = _count_shard_hashes(monkeypatch)
    with validation_scope(run_root) as context:
        for shard in sorted((run_root / "jobs").glob("*/default/current/out/*/*.sqlite")):
            context._observe_resolved(shard.resolve())
        before = len(hashed)
        _snap, reused, _sha = _build(run_root, run_root / "data" / "b.json", ("job_target_catalog", BIG_JOB), manifest)
    assert hashed[before:] == []
    assert reused.read_bytes() == plain.read_bytes()


def test_a_receipt_replaces_the_hash_until_the_file_changes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _runs_dir, run_root, _ent_id = _seed_gather_point_run(tmp_path)
    attempt = _seed_job(run_root, BIG_JOB, {}, ("one",))
    monkeypatch.setattr(shard_receipts, "RECEIPT_MIN_BYTES", 1)
    monkeypatch.setattr(shard_receipts, "_SETTLED_NS", 50_000_000)
    time.sleep(0.1)
    hashed = _count_shard_hashes(monkeypatch)
    _build(run_root, run_root / "data" / "a.json", (BIG_JOB,))
    assert hashed.count("one.sqlite") == 1
    _build(run_root, run_root / "data" / "b.json", (BIG_JOB,))
    assert hashed.count("one.sqlite") == 1

    shard = attempt / "out" / "parts" / "one.sqlite"
    kept = shard.stat()
    changed = bytearray(shard.read_bytes())
    changed[-1] ^= 1
    shard.chmod(0o644)
    shard.write_bytes(changed)
    os.utime(shard, ns=(kept.st_atime_ns, kept.st_mtime_ns))
    shard.chmod(0o444)
    snapshot, _path, _sha = _build(run_root, run_root / "data" / "c.json", (BIG_JOB,))
    assert hashed.count("one.sqlite") == 2
    assert snapshot.files[shard.relative_to(run_root).as_posix()].sha256 == hashlib.sha256(changed).hexdigest()


@pytest.mark.filterwarnings("error")
def test_projection_counts_only_located_ast_rows_with_a_block() -> None:
    import sqlite3

    from appsec_review.retrieval.shard_counts import projection_counts
    from appsec_review.retrieval.syntax_contract import CFG_SCHEMA, SCHEMA as SYNTAX_SCHEMA

    cfg, syntax = {"schema": CFG_SCHEMA}, {"schema": SYNTAX_SCHEMA, "source_identity": "s"}
    rows = [
        ("ast_node", {"cfg": cfg}, True),
        ("ast_node", {"cfg": cfg, "syntax": syntax}, True),
        ("ast_node", {"syntax": syntax}, True),
        ("ast_node", {"syntax": syntax}, False),
        ("ast_node", {"syntax": {**syntax, "source_identity": 7}}, True),
        ("ast_node", {"syntax": {"schema": "other", "source_identity": "s"}, "cfg": {"schema": None}}, True),
        ("ast_node", {}, True),
        ("function", {"cfg": cfg, "syntax": syntax}, True),
    ]
    with sqlite3.connect(":memory:") as database:
        database.execute("CREATE TABLE entities (identity TEXT PRIMARY KEY, kind TEXT, payload_json TEXT)")
        database.execute("CREATE INDEX by_kind ON entities (kind)")
        database.execute("CREATE TABLE locations (entity_id TEXT PRIMARY KEY)")
        for number, (kind, payload, located) in enumerate(rows):
            database.execute("INSERT INTO entities VALUES (?, ?, ?)", (str(number), kind, json.dumps(payload)))
            if located:
                database.execute("INSERT INTO locations VALUES (?)", (str(number),))
        shard = {"name": "analysis", "producer": {"job": "job_tree_sitter_ast"}}
        assert projection_counts(database, shard) == (("cfg_function", 2), ("syntax", 2))


@pytest.fixture
def setting(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """A run whose setting is in the snapshot, and the files that were verified while it was asked for."""
    run_root = _seed_gather_point_run(tmp_path)[0] / RUN_ID
    snapshot, *_ = _build(run_root, tmp_path / "snapshot.json", ())
    verified: list[str] = []
    verify = ValidationSnapshot.verify_run_file

    def counting(self, path, **expected):
        verified.append(Path(path).name)
        return verify(self, path, **expected)

    monkeypatch.setattr(ValidationSnapshot, "verify_run_file", counting)
    monkeypatch.setattr("appsec_review.swift_policy._settled", lambda stamps: True)
    with validation_scope(run_root, snapshot=snapshot):
        yield run_root, run_root / "data" / "configuration", verified


def _link(path: Path, target: Path) -> None:
    try:
        path.symlink_to(target, target_is_directory=target.is_dir())
    except OSError as exc:
        if os.name != "nt":
            raise
        pytest.skip(f"this Windows account cannot make symbolic links: {exc}")


def test_the_run_setting_is_verified_once_while_its_files_stay_the_same(setting) -> None:
    run_root, _, verified = setting
    assert len({swift_enabled_from_run(run_root) for _ in range(5)}) == 1
    assert verified == ["manifest.json", "resolved.json"]


@pytest.mark.parametrize("name", ["manifest.json", "resolved.json"])
@pytest.mark.parametrize("how", ["same size and time", "other file", "link", "missing"])
def test_a_change_to_the_run_setting_is_noticed_on_the_next_use(setting, name: str, how: str) -> None:
    run_root, folder, _ = setting
    swift_enabled_from_run(run_root)
    path = folder / name
    before, content = path.stat(), path.read_bytes()
    changed = content[:-2] + bytes([content[-2] ^ 1]) + content[-1:]
    folder.chmod(0o755)
    if how == "same size and time":
        path.chmod(0o644)
        path.write_bytes(changed)
        path.chmod(before.st_mode & 0o7777)  # Only the time of the change itself still tells.
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
    else:
        path.unlink()
        other = folder.parent / "other.json"
        other.write_bytes(changed)
        if how == "other file":
            other.rename(path)
        elif how == "link":
            _link(path, other)
    with pytest.raises(ValueError, match="policy is unavailable"):
        swift_enabled_from_run(run_root)


@pytest.mark.parametrize("folder", ["", "data", "data/configuration"], ids=["run", "data", "configuration"])
def test_a_folder_of_the_run_setting_that_became_a_link_is_refused(setting, folder: str) -> None:
    run_root, configuration, verified = setting
    swift_enabled_from_run(run_root)
    before = [(configuration / name).stat() for name in verified]
    moved = run_root / folder
    moved.rename(moved.with_name("moved"))
    _link(moved, moved.with_name("moved"))
    assert [(configuration / name).stat() for name in verified] == before  # The files themselves show nothing.
    with pytest.raises(ValueError, match="policy is unavailable"):
        swift_enabled_from_run(run_root)


def test_a_setting_written_a_moment_ago_is_verified_each_time(setting, monkeypatch: pytest.MonkeyPatch) -> None:
    run_root, folder, verified = setting
    monkeypatch.undo()
    calls: list[int] = []
    verify = ValidationSnapshot.verify_run_file
    monkeypatch.setattr(ValidationSnapshot, "verify_run_file",
                        lambda self, path, **expected: (calls.append(1), verify(self, path, **expected))[1])
    os.utime(folder / "resolved.json")
    for _ in range(3):
        swift_enabled_from_run(run_root)
    assert len(calls) == 6 and not verified
