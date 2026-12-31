"""Regression tests for T-5275 artifact declarations, bound_artifacts, and storage.shared."""
from __future__ import annotations

import errno
import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs import accepted_review, artifacts as A
from appsec_review.jobs.bound_artifacts import (
    SOURCE_CONTEXT_INDEX_NAMES,
    artifact_ref,
    resolve_bound,
    source_context_artifacts,
    source_context_core,
)
from appsec_review.provenance import (
    consume_native_references,
    retain_native_output,
    verify_native_reference,
)
from appsec_review.retrieval import (
    IndexBuilder,
    IndexIdentity,
    write_manifest,
)
from appsec_review.review import lead_triage
from appsec_review.review.models import IntegrityError
from appsec_review.runtime.artifacts import (
    Artifact,
    flip_current_symlink,
    resolve_artifact_inputs,
    write_instance_status,
)
from appsec_review.storage import atomic_json, canonical_json, file_sha256, shared


REQUIRED_SOURCE_CONTEXT_INDEX_NAMES = {
    "source_files",
    "declaration_symbols",
    "components",
    "documents",
    "build_units",
    "analysis_plan",
    "ci_observations",
    "ci_findings",
    "history_signals",
    "change_context",
    "build_actions",
    "jvm_build_actions",
    "sanitizer_build_index",
    "ast_nodes",
    "cfg",
    "coverage",
    "observations",
    "symbols",
    "binary_symbols",
    "blocked_branches",
    "alias_sets",
    "code_graph",
    "alternate_cpg",
    "artifacts",
    "archive_members",
    "artifact_relationships",
    "build_security",
    "binary_functions",
    "test_coverage",
    "profile_data",
    "build_graph",
    "clang_ast",
    "llvm_ir",
    "cbmc_results",
    "dependency_context",
    "priority_items",
    "security_tags",
    "threat_model",
    "owasp_workbench",
    "cross_domain_links",
    "precomputed_products",
    "dataset_inventory",
    "document_navigation",
}


def _make_owner(root: Path, number: int = 1) -> shared.SharedArtifacts:
    attempt = root / "jobs" / "job_fixture" / "default" / f"attempt_{number:04d}"
    attempt.mkdir(parents=True, exist_ok=True)
    orchestration = {"system": "fixture", "run_id": str(number)}
    return shared.SharedArtifacts.for_job(
        SimpleNamespace(
            run_root=root,
            attempt_root=attempt,
            run_id=root.name,
            attempt_id=attempt.name,
            orchestration=orchestration,
            config=SimpleNamespace(job_id="job_fixture"),
        )
    )


def _publish_instance(run_root: Path, job_id: str, attempt_id: str = "attempt_0001") -> Path:
    attempt_dir = run_root / "jobs" / job_id / "default" / attempt_id
    attempt_dir.mkdir(parents=True, exist_ok=True)
    write_instance_status(
        attempt_dir,
        run_id=run_root.name,
        job_id=job_id,
        instance="default",
        attempt_id=attempt_id,
        terminal_status="SUCCEEDED",
        started_at="2026-12-06T00:00:00Z",
        completed_at="2026-12-06T00:00:01Z",
        duration_ms=1000,
    )
    atomic_json(
        attempt_dir / "result.json",
        {
            "schema": "appsec-review/job-result/1",
            "job_id": job_id,
            "instance_id": "default",
            "attempt_id": attempt_id,
            "status": "SUCCEEDED",
            "summary": {"accepted": True},
        },
    )
    flip_current_symlink(attempt_dir.parent, attempt_id)
    return attempt_dir


def _build_sqlite_shard(path: Path, index_name: str, fp: str, shard_id: str) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    builder = IndexBuilder(
        path,
        name=index_name,
        fingerprint=fp,
        target_snapshot="a" * 64,
        shard_id=shard_id,
    )
    builder.add_coverage(index_name, "complete")
    return builder.build()


def test_target_acquisition_system_manifest_is_optional(tmp_path: Path) -> None:
    assert A.TARGET_ACQUISITION_SYSTEM_MANIFEST.optional is True

    run_root = tmp_path / "2026-12-06-0001"
    attempt_dir = run_root / "jobs" / "job_target_acquisition" / "default" / "attempt_0001"
    result_dir = attempt_dir / "out" / A.TARGET_ACQUISITION_RESULT.name
    result_dir.mkdir(parents=True, exist_ok=True)
    atomic_json(result_dir / "result.json", {"requested": False})
    _publish_instance(run_root, "job_target_acquisition", "attempt_0001")

    assert resolve_artifact_inputs(run_root, A.TARGET_ACQUISITION_SYSTEM_MANIFEST) == []
    resolved_result = resolve_artifact_inputs(run_root, A.TARGET_ACQUISITION_RESULT)
    assert len(resolved_result) == 1


def test_coverage_and_sqlite_artifacts_use_recursive_sqlite_pattern(tmp_path: Path) -> None:
    for attr_name in (
        "CLANGD_COVERAGE",
        "CLANG_STATIC_SCOPE_COVERAGE",
        "CPG_SCOPE_COVERAGE",
        "SVF_ALIAS_SCOPE_COVERAGE",
    ):
        art = getattr(A, attr_name)
        assert art.kind == "sqlite", attr_name
        assert art.pattern == "**/*.sqlite", attr_name

    sqlite_artifacts = [
        (name, value)
        for name, value in vars(A).items()
        if isinstance(value, Artifact) and value.kind == "sqlite"
    ]
    assert len(sqlite_artifacts) >= 57
    bad = [(name, art.pattern) for name, art in sqlite_artifacts if art.pattern != "**/*.sqlite"]
    assert bad == []

    run_root = tmp_path / "2026-12-06-0001"
    attempt_dir = run_root / "jobs" / A.CLANGD_COVERAGE.job / "default" / "attempt_0001"
    top_shard = attempt_dir / "out" / A.CLANGD_COVERAGE.name / "top.sqlite"
    nested_shard = attempt_dir / "out" / A.CLANGD_COVERAGE.name / "shards" / "shard_0000.sqlite"
    top_shard.parent.mkdir(parents=True, exist_ok=True)
    nested_shard.parent.mkdir(parents=True, exist_ok=True)
    top_shard.write_bytes(b"SQLite format 3\x00top")
    nested_shard.write_bytes(b"SQLite format 3\x00nested")
    _publish_instance(run_root, A.CLANGD_COVERAGE.job, "attempt_0001")

    matched = resolve_artifact_inputs(run_root, A.CLANGD_COVERAGE)
    assert {item.path.name for item in matched} == {"top.sqlite", "shard_0000.sqlite"}
    assert {item.relative_path for item in matched} == {"top.sqlite", "shards/shard_0000.sqlite"}


def test_source_context_artifacts_and_index_names_select_real_shards(tmp_path: Path) -> None:
    declared = source_context_artifacts()
    assert declared
    catalog_values = {v for v in vars(A).values() if isinstance(v, Artifact)}
    assert all(isinstance(item, Artifact) and item in catalog_values for item in declared)
    assert set(accepted_review.SOURCE_CONTEXT_ARTIFACTS) <= set(declared)
    for extra in (
        A.SANITIZER_BUILD_INDEX,
        A.TREE_SITTER_CFG,
        A.OWASP_WORKBENCH,
        A.DATASET_INVENTORY,
        A.DOCUMENT_NAVIGATION,
    ):
        assert extra in declared

    missing_names = REQUIRED_SOURCE_CONTEXT_INDEX_NAMES - set(SOURCE_CONTEXT_INDEX_NAMES)
    assert missing_names == set()
    assert "build" not in SOURCE_CONTEXT_INDEX_NAMES
    assert "history" not in SOURCE_CONTEXT_INDEX_NAMES

    runs = tmp_path / "runs"
    run_id = "2026-12-06-0001"
    run_root = runs / run_id
    src_rel = "jobs/job_target_catalog/default/current/out/source_files/source.sqlite"
    inv_rel = "jobs/job_review_data_indexing/default/current/out/dataset_inventory/shards/inv.sqlite"
    bld_rel = "jobs/job_language_build/default/current/out/build_actions/build.sqlite"
    unk_rel = "jobs/job_unknown_producer/default/current/out/source_files/unknown.sqlite"

    for job_id, rel, idx_name, fp_char, sid in (
        ("job_target_catalog", src_rel, "source", "1", "src"),
        ("job_review_data_indexing", inv_rel, "inventory", "2", "inv"),
        ("job_language_build", bld_rel, "build", "3", "bld"),
        ("job_unknown_producer", unk_rel, "source", "4", "unk"),
    ):
        attempt = run_root / "jobs" / job_id / "default" / "attempt_0001"
        sub = Path(*Path(rel).parts[4:])
        _build_sqlite_shard(attempt / sub, idx_name, fp_char * 64, sid)
        _publish_instance(run_root, job_id, "attempt_0001")

    manifest_dir = (
        run_root / "jobs" / "job_review_data_indexing" / "default" / "attempt_0001" / "out" / "index_manifest"
    )
    manifest_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = manifest_dir / "index_manifest.json"
    write_manifest(
        manifest_path,
        run_id=run_id,
        target_snapshot="a" * 64,
        target_root=tmp_path,
        indexes=(
            IndexIdentity(
                name="source",
                schema="appsec-review/retrieval-index/2",
                sha256=file_sha256((run_root / src_rel).resolve()),
                fingerprint="1" * 64,
                relative_path=src_rel,
                producer={"job": "job_target_catalog"},
                shard_id="src",
            ),
            IndexIdentity(
                name="inventory",
                schema="appsec-review/retrieval-index/2",
                sha256=file_sha256((run_root / inv_rel).resolve()),
                fingerprint="2" * 64,
                relative_path=inv_rel,
                producer={"job": "job_review_data_indexing"},
                shard_id="inv",
            ),
            IndexIdentity(
                name="build",
                schema="appsec-review/retrieval-index/2",
                sha256=file_sha256((run_root / bld_rel).resolve()),
                fingerprint="3" * 64,
                relative_path=bld_rel,
                producer={"job": "job_language_build"},
                shard_id="bld",
            ),
            IndexIdentity(
                name="source",
                schema="appsec-review/retrieval-index/2",
                sha256=file_sha256((run_root / unk_rel).resolve()),
                fingerprint="4" * 64,
                relative_path=unk_rel,
                producer={"job": "job_unknown_producer"},
                shard_id="unk",
            ),
        ),
    )

    core = source_context_core(run_root, artifact_ref(run_root, manifest_path))
    assert "source" in core.indexes
    assert len(core.indexes["source"]) == 1
    assert "inventory" in core.indexes
    assert "build" not in core.indexes


def test_resolve_bound_accepts_accepted_handoff_digest_for_status_json(tmp_path: Path) -> None:
    run_root = tmp_path / "2026-12-06-0001"
    attempt_dir = _publish_instance(run_root, "job_target_catalog", "attempt_0002")
    other_attempt = run_root / "jobs" / "job_target_catalog" / "default" / "attempt_0001"
    other_attempt.mkdir(parents=True, exist_ok=True)
    atomic_json(other_attempt / "status.json", {"state": "failed", "terminal_status": "FAILED"})

    acc = accepted_handoff(run_root, "job_target_catalog")
    assert acc is not None
    status_path = attempt_dir / "status.json"
    assert acc.sha256 != file_sha256(status_path)

    assert resolve_bound(run_root, {"path": acc.path, "sha256": acc.sha256}) == status_path.resolve()
    assert (
        resolve_bound(
            run_root,
            {"path": "jobs/job_target_catalog/default/current/status.json", "sha256": acc.sha256},
        )
        == status_path.resolve()
    )

    with pytest.raises(IntegrityError, match="changed after acceptance"):
        resolve_bound(run_root, {"path": acc.path, "sha256": "f" * 64})
    with pytest.raises(IntegrityError, match="changed after acceptance"):
        resolve_bound(
            run_root,
            {"path": "jobs/job_target_catalog/default/attempt_0002/result.json", "sha256": acc.sha256},
        )
    with pytest.raises(IntegrityError, match="changed after acceptance"):
        resolve_bound(
            run_root,
            {"path": "jobs/job_target_catalog/default/attempt_0001/status.json", "sha256": acc.sha256},
        )


def test_shared_verify_receipt_consume_receipt_and_lookup_legacy_default(tmp_path: Path) -> None:
    run_root = tmp_path / "2026-12-06-0001"
    owner = _make_owner(run_root, 1)
    consumer = _make_owner(run_root, 2)

    with shared.publication_scope_for_owner(owner):
        report = run_root / "report.json"
        report.write_bytes(b'{"findings":[{"id":"F-1"}]}')
        exec_json = run_root / "exec.json"
        atomic_json(exec_json, {"status": "SUCCEEDED"})
        native = retain_native_output(
            run_root,
            report,
            parser_identity="test-parser/1",
            complete=True,
            native_result_count=1,
            owner=owner,
            execution_reference=shared.reference(run_root, exec_json),
        )
        verify_native_reference(run_root, native)

    receipt_doc = shared.verify_receipt(run_root, native.retention_receipt.as_dict())
    assert receipt_doc["schema"] == shared.RECEIPT_SCHEMA
    assert receipt_doc["object"] == native.artifact.as_dict()

    consumed_ref = consumer.consume_receipt(native.retention_receipt.as_dict())
    assert consumed_ref["sha256"] == native.retention_receipt.sha256
    consumed_list = consume_native_references(run_root, [native.as_dict()], owner=consumer)
    assert len(consumed_list) == 1
    assert shared.verify_receipt(run_root, consumed_list[0])["computation"] == receipt_doc["computation"]

    # Tampered dependency or receipt must fail closed with ValueError
    dep_obj = shared.put_bytes(run_root, b'{"dep":1}')
    main_obj = shared.put_bytes(run_root, b'{"main":1}')
    fp_dep = hashlib.sha256(b"dep-receipt").hexdigest()
    dep_receipt = owner.computed("test-ns", fp_dep, main_obj, dependencies=(dep_obj,))
    assert shared.verify_receipt(run_root, dep_receipt)["dependencies"] == [dep_obj]
    (run_root / dep_obj["path"]).write_bytes(b'{"dep":2}')
    with pytest.raises(ValueError, match="integrity mismatch"):
        shared.verify_receipt(run_root, dep_receipt)

    # SharedArtifacts.lookup sets "legacy": False when "legacy" is absent on disk,
    # while preserving explicit None (computed) and True (legacy).
    legacy_cache_file = run_root / "cache" / f"{'b' * 64}.json"
    legacy_cache_file.parent.mkdir(parents=True, exist_ok=True)
    cache_body = {
        "schema": lead_triage.CACHE_SCHEMA,
        "fingerprint": "b" * 64,
        "lead_id": "lead-1",
        "decision": "dismiss",
    }
    cache_doc = {**cache_body, "entry_sha256": hashlib.sha256(canonical_json(cache_body)).hexdigest()}
    atomic_json(legacy_cache_file, cache_doc)
    obj_ref = shared.reference(run_root, legacy_cache_file)
    raw_slot = f"{shared.REQUESTS}/lead-triage/{'b' * 64}.json"
    shared.immutable_bytes(
        run_root,
        raw_slot,
        canonical_json(
            {
                "schema": shared.RECEIPT_SCHEMA,
                "namespace": "lead-triage",
                "fingerprint": "b" * 64,
                "actor": dict(owner.actor),
                "mode": "computed",
                "object": obj_ref,
                "dependencies": [],
                "computation": {},
            }
        ),
    )
    hit = owner.lookup("lead-triage", "b" * 64)
    assert hit is not None
    assert hit[0]["legacy"] is False
    read_back = lead_triage.cache_read(legacy_cache_file.parent, "b" * 64, "lead-1", shared=owner)
    assert read_back is not None
    assert read_back["lead_id"] == "lead-1"

    # Computed entry preserves "legacy": None and round-trips through lead_triage.cache_write/cache_read
    fp_modern = "c" * 64
    lead_triage.cache_write(
        None,
        fp_modern,
        "lead-modern",
        {"lead_id": "lead-modern", "verdict": "keep"},
        {"batch_id": "batch-1", "request_sha256": "d" * 64, "model_profile": "default"},
        shared=owner,
    )
    modern_hit = owner.lookup("lead-triage", fp_modern)
    assert modern_hit is not None
    assert modern_hit[0]["legacy"] is None
    modern_read = lead_triage.cache_read(None, fp_modern, "lead-modern", shared=owner)
    assert modern_read is not None
    assert modern_read["batch_id"] == "batch-1"


def _published(run_root: Path, pattern: str) -> tuple[Artifact, Path]:
    artifact = Artifact("job_fixture", "rows", pattern)
    attempt = run_root / "jobs/job_fixture/default/attempt_0001"
    out = attempt / "out/rows"
    for name in ("a.json", "b.sqlite", ".hidden.json", "deep/c.json", "deep/deeper/d.sqlite", "deep/deeper/D.JSON"):
        (out / name).parent.mkdir(parents=True, exist_ok=True)
        (out / name).write_text("{}")
    (out / "link").symlink_to("deep")
    (out / "gone.json").symlink_to("nowhere")
    write_instance_status(
        attempt, run_id=run_root.name, job_id="job_fixture", instance="default", attempt_id=attempt.name, terminal_status="SUCCEEDED",
        started_at="2026-12-06T00:00:00Z", completed_at="2026-12-06T00:00:01Z", duration_ms=1000)
    flip_current_symlink(attempt.parent, attempt.name)
    return artifact, out


@pytest.mark.parametrize("pattern", ["*", "*.json", "a.json", "**/*", "**/*.sqlite", "deep/*", "*/*.json", "missing/*.json"])
def test_the_inputs_of_a_job_are_the_files_of_the_pattern(tmp_path: Path, pattern: str) -> None:
    artifact, out = _published(tmp_path, pattern)
    assert [item.relative_path for item in resolve_artifact_inputs(tmp_path, artifact)] == sorted(
        path.relative_to(out).as_posix() for path in out.glob(pattern) if path.is_file())


@pytest.mark.parametrize("folder", ["rows", "deeper"])
def test_a_folder_that_could_not_be_listed_does_not_leave_a_job_without_inputs(tmp_path: Path, monkeypatch, folder: str) -> None:
    artifact, _ = _published(tmp_path, "**/*.sqlite")
    listing = os.scandir

    def fails(path="."):
        if str(path).endswith(folder):
            raise OSError(errno.EMFILE, "too many open files")
        return listing(path)

    monkeypatch.setattr(os, "scandir", fails)
    with pytest.raises(OSError, match="too many open files"):
        resolve_artifact_inputs(tmp_path, artifact)
