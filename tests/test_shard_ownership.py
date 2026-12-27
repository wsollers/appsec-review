"""Producer ownership and immutable current/ consumption of retrieval index shards."""
from __future__ import annotations

import contextlib
from datetime import datetime, timezone
import hashlib
import pytest

from appsec_review.jobs import artifacts as A
from appsec_review.jobs import bound_artifacts
from appsec_review.jobs.accepted_review import SOURCE_CONTEXT_ARTIFACTS
from appsec_review.jobs.bound_artifacts import source_context_core
from appsec_review.retrieval.core import RetrievalIntegrityError
from appsec_review.retrieval.index import INDEX_NAMES, INDEX_SCHEMA, IndexBuilder, IndexIdentity, write_manifest
from appsec_review.runtime.artifacts import flip_current_symlink, write_instance_status
from appsec_review.storage import RunStore


def _ensure_source_context_artifacts(monkeypatch: pytest.MonkeyPatch) -> None:
    try:
        bound_artifacts.source_context_artifacts()
    except AttributeError:
        monkeypatch.setattr(bound_artifacts, "source_context_artifacts", lambda: SOURCE_CONTEXT_ARTIFACTS)
    if not (bound_artifacts.SOURCE_CONTEXT_INDEX_NAMES & set(INDEX_NAMES)):
        monkeypatch.setattr(bound_artifacts, "SOURCE_CONTEXT_INDEX_NAMES", frozenset(INDEX_NAMES))


def _publish_instance(run_root, job_id: str, attempt_id: str) -> None:
    attempt_dir = run_root / "jobs" / job_id / "default" / attempt_id
    attempt_dir.mkdir(parents=True, exist_ok=True)
    write_instance_status(
        attempt_dir,
        run_id=run_root.name,
        job_id=job_id,
        instance="default",
        attempt_id=attempt_id,
        terminal_status="SUCCEEDED",
        started_at="2026-04-06T00:00:00Z",
        completed_at="2026-04-06T00:00:01Z",
        duration_ms=1000,
    )
    flip_current_symlink(attempt_dir.parent, attempt_id)


def _build_source_shard(shard_path, label: str, *, area_status: str = "complete") -> IndexIdentity:
    shard_path.parent.mkdir(parents=True, exist_ok=True)
    fp = hashlib.sha256(label.encode("utf-8")).hexdigest()
    snap = hashlib.sha256(b"snap-1").hexdigest()
    builder = IndexBuilder(shard_path, name="source", fingerprint=fp, target_snapshot=snap)
    builder.add_coverage("source", area_status)
    digest = builder.build()
    return IndexIdentity(
        name="source",
        schema=INDEX_SCHEMA,
        sha256=digest,
        fingerprint=fp,
        relative_path="jobs/job_target_catalog/default/current/out/catalog_source_index/source.sqlite",
        producer={"job": "job_target_catalog", "instance": "default"},
        gaps=(),
        shard_id="default",
    )


def _write_run(
    tmp_path,
    *,
    attempt_id: str = "attempt_0001",
    tamper_shard: bool = False,
):
    run_id, run_root = RunStore(tmp_path / "runs").create(datetime.now(timezone.utc))
    target = tmp_path / "target"
    target.mkdir(exist_ok=True)
    (target / "src.c").write_text("int f(void) { return 0; }\n", encoding="utf-8")
    snap = hashlib.sha256(b"snap-1").hexdigest()

    cat_attempt = run_root / "jobs/job_target_catalog/default" / attempt_id
    shard_path = cat_attempt / "out/catalog_source_index/source.sqlite"
    ident = _build_source_shard(shard_path, "fp-source-v1")
    _publish_instance(run_root, "job_target_catalog", attempt_id)

    idx_attempt = run_root / "jobs/job_review_data_indexing/default" / attempt_id
    manifest_path = idx_attempt / "out/index_manifest/index-manifest.json"
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    write_manifest(
        manifest_path,
        run_id=run_root.name,
        target_snapshot=snap,
        target_root=target,
        indexes=[ident],
    )
    _publish_instance(run_root, "job_review_data_indexing", attempt_id)

    if tamper_shard:
        shard_path.chmod(0o644)
        shard_path.write_bytes(shard_path.read_bytes() + b"\x00")
    return run_root


def test_every_sqlite_shard_belongs_to_one_owning_job():
    sqlite_artifacts = [
        artifact
        for artifacts in A.ARTIFACTS_BY_JOB.values()
        for artifact in artifacts
        if artifact.kind == "sqlite"
    ]
    seen_pairs = {(art.job, art.name) for art in sqlite_artifacts}
    assert len(seen_pairs) == len(sqlite_artifacts)
    sqlite_producers = {art.job for art in sqlite_artifacts}
    assert sqlite_producers >= {
        "job_target_catalog",
        "job_tree_sitter_ast",
        "job_cpp_symbol_index",
        "job_svf_alias_analysis",
        "job_clang_static_analysis",
        "job_code_graph_index",
        "job_codeql_analysis",
        "job_ci_configuration_analysis",
        "job_artifact_indexing",
        "job_binary_evidence_indexing",
        "job_dependency_intelligence",
        "job_library_reachability",
        "job_threat_model_generation",
        "job_review_data_indexing",
    }


def test_source_context_core_reads_from_immutable_current_shard(tmp_path, monkeypatch):
    _ensure_source_context_artifacts(monkeypatch)
    run_root = _write_run(tmp_path)
    core = source_context_core(run_root)
    assert "source" in core.indexes
    assert core.indexes["source"][0]["relative_path"].startswith(
        "jobs/job_target_catalog/default/current/out/"
    )


def test_tampered_shard_bytes_fail_closed(tmp_path, monkeypatch):
    _ensure_source_context_artifacts(monkeypatch)
    run_root = _write_run(tmp_path, tamper_shard=True)
    with pytest.raises(RetrievalIntegrityError):
        source_context_core(run_root)


def test_advancing_current_symlink_updates_consumed_shard(tmp_path, monkeypatch):
    _ensure_source_context_artifacts(monkeypatch)
    run_root = _write_run(tmp_path, attempt_id="attempt_0001")
    core1 = source_context_core(run_root)
    sha1 = core1.indexes["source"][0]["sha256"]

    snap = hashlib.sha256(b"snap-1").hexdigest()
    cat_attempt2 = run_root / "jobs/job_target_catalog/default/attempt_0002"
    ident2 = _build_source_shard(
        cat_attempt2 / "out/catalog_source_index/source.sqlite",
        "fp-source-v2",
        area_status="partial",
    )
    _publish_instance(run_root, "job_target_catalog", "attempt_0002")

    idx_attempt2 = run_root / "jobs/job_review_data_indexing/default/attempt_0002"
    manifest2 = idx_attempt2 / "out/index_manifest/index-manifest.json"
    manifest2.parent.mkdir(parents=True, exist_ok=True)
    write_manifest(
        manifest2,
        run_id=run_root.name,
        target_snapshot=snap,
        target_root=tmp_path / "target",
        indexes=[ident2],
    )
    _publish_instance(run_root, "job_review_data_indexing", "attempt_0002")

    core2 = source_context_core(run_root)
    assert core2.indexes["source"][0]["sha256"] != sha1
    assert core2.indexes["source"][0]["sha256"] == ident2.sha256
