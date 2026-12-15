"""Focused unit regressions for Wave-10 Chunk 30 coverage and profile I/O speedups:
- mode+stat+ctime-guarded validation_scope single-hash reuse and tamper fail-closed checks,
- fast zero-input handling (<50ms) and upstream handoff walk deduplication with exact schema/gap parity,
- candidate filename/extension/size pre-filtering before file_sha256 and single-pass LLVM JSON parsing,
- zero-copy os.link read-only staging with copyfile fallback and cross-attempt shard reuse.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict
import errno
import hashlib
import json
import os
from pathlib import Path
import stat
import time
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.config import load_config
from appsec_review.jobs.artifacts import (
    ARTIFACT_CATALOG,
    ARTIFACT_INDEX_SUMMARY,
    CATALOG_DOCUMENTS,
    LANGUAGE_BUILD_RECEIPTS,
    PROFILE_DATA,
    SOURCE_FILES,
    TEST_COVERAGE,
)
from appsec_review.jobs.engineering_contracts import (
    PROFILE_DATA_HANDOFF_SCHEMA,
    TEST_COVERAGE_HANDOFF_SCHEMA,
)
from appsec_review.jobs.job_profile_data import (
    ProfileBounds,
    ProfileIntegrityError,
    build_job as build_profile_job,
    discover_profile_candidates,
    ingest_profile_artifacts,
    job as prof_job,
    load_accepted_profile_data,
    stage_readonly_artifact as stage_profile_artifact,
)
from appsec_review.jobs.job_test_coverage import (
    CoverageBounds,
    CoverageIntegrityError,
    build_job as build_coverage_job,
    discover_coverage_candidates,
    ingest_coverage_artifacts,
    job as cov_job,
    load_accepted_test_coverage,
    stage_readonly_artifact as stage_coverage_artifact,
)
from appsec_review.retrieval import IndexBuilder, IndexIdentity, write_manifest
from appsec_review.runtime import GapStreamWriter, UnitContext
from appsec_review.runtime.artifacts import flip_current_symlink, seal_tree, unseal_tree, write_instance_status
from appsec_review.storage import atomic as atomic_mod
from appsec_review.storage import atomic_json, file_sha256
from appsec_review.storage import validation as val_mod
from appsec_review.storage.validation import validation_scope

ROOT = Path(__file__).resolve().parents[3]
SNAPSHOT = "316c4c7c5f45f3d638b8f6548365e99e7fa7c97b371fa312e443ea6b7a442a2f"
BUILD_UNITS_3 = (
    "build-unit-2ece1c31f2ab1c2983b1",
    "build-unit-b9c931fa551e02bd12b2",
    "build-unit-be860cfdf9391e4c4ac7",
)




@pytest.fixture(autouse=True)
def _unseal_tmp_path_on_teardown(tmp_path: Path):
    yield
    unseal_tree(tmp_path)


def _identity(run_root: Path, path: Path) -> dict[str, Any]:
    return {
        "path": path.resolve().relative_to(run_root.resolve()).as_posix(),
        "sha256": file_sha256(path),
        "size_bytes": path.stat().st_size,
    }


def _uctx(job_ctx: Any, unit_id: str, outputs: dict[str, Any]) -> UnitContext:
    step_id, task_id = unit_id.split(".", 1)
    unit_root = job_ctx.attempt_root / task_id / step_id
    unit_root.mkdir(parents=True, exist_ok=True)
    return UnitContext(
        job=job_ctx,
        unit_id=unit_id,
        step_id=step_id,
        task_id=task_id,
        unit_root=unit_root,
        outputs=dict(outputs),
    )


def _tamper_in_place_preserving_mtime(path: Path, *, offset: int = 32, reseal: bool = True) -> None:
    """Flip one byte in-place while preserving st_size and restoring st_mtime_ns."""
    orig_st = path.stat()
    parent_st = path.parent.stat()
    os.chmod(path.parent, stat.S_IMODE(parent_st.st_mode) | 0o700)
    os.chmod(path, 0o644)
    with path.open("r+b") as fh:
        pos = min(offset, max(0, orig_st.st_size - 1))
        fh.seek(pos)
        b0 = fh.read(1)
        fh.seek(pos)
        fh.write(bytes([b0[0] ^ 0x01]))
    os.utime(path, ns=(orig_st.st_atime_ns, orig_st.st_mtime_ns))
    if reseal:
        os.chmod(path, 0o444)



def _seed_modern_upstream_run(
    run_root: Path,
    *,
    snapshot: str = SNAPSHOT,
    receipts: list[dict[str, Any]],
    catalog_files: list[dict[str, str]] | None = None,
) -> tuple[Path, Path]:
    """Create modern completed job_target_catalog, job_language_build, and job_artifact_indexing instances."""
    run_root.mkdir(parents=True, exist_ok=True)
    if catalog_files is None:
        catalog_files = [
            {"path": "src/main.c", "sha256": "a" * 64},
            {"path": "src/parse.c", "sha256": "b" * 64},
        ]

    # 1. job_target_catalog
    cat_attempt = run_root / "jobs/job_target_catalog/default/attempt_0001"
    cat_docs = cat_attempt / "out" / CATALOG_DOCUMENTS.name
    src_shard_dir = cat_attempt / "out" / SOURCE_FILES.name
    cat_docs.mkdir(parents=True, exist_ok=True)
    src_shard_dir.mkdir(parents=True, exist_ok=True)

    src_shard = src_shard_dir / ("1" * 64 + ".sqlite")
    src_builder = IndexBuilder(
        src_shard, name="source", fingerprint="1" * 64, target_snapshot=snapshot, shard_id="default"
    )
    src_builder.add_coverage("source:default", "complete")
    src_shard_sha = src_builder.build()

    cat_manifest = cat_docs / "index-manifest.json"
    write_manifest(
        cat_manifest,
        run_id=run_root.name,
        target_snapshot=snapshot,
        target_root=run_root,
        indexes=(
            IndexIdentity(
                "source",
                "appsec-review/retrieval-index/2",
                src_shard_sha,
                "1" * 64,
                src_shard.relative_to(run_root).as_posix(),
                {"job": "job_target_catalog"},
                (),
                "default",
            ),
        ),
    )
    cat_children: dict[str, Any] = {}
    for key, fname, field, cschema, payload in (
        ("repository_discovery.partition_repository", "repository-partition.json", "files", "appsec-review/repository-partition/1", catalog_files),
        ("repository_discovery.discover_projects", "projects.json", "projects", "appsec-review/project-catalog/1", []),
        ("component_discovery.catalog_components", "components.json", "components", "appsec-review/component-catalog/1", []),
        ("build_discovery.discover_build_systems", "build-systems.json", "systems", "appsec-review/build-systems/4", []),
        ("build_discovery.discover_compile_commands", "compile-commands.json", "compile_databases", "appsec-review/compile-commands/1", []),
        ("build_discovery.catalog_build_targets", "build-targets.json", "targets", "appsec-review/build-targets/2", []),
    ):
        cp = cat_docs / fname
        atomic_json(cp, {"schema": cschema, "source_fingerprint": snapshot, field: payload})
        cat_children[key] = _identity(run_root, cp)

    target_cat_json = cat_docs / "target-catalog.json"
    atomic_json(
        target_cat_json,
        {
            "schema": "appsec-review/target-catalog/1",
            "source_fingerprint": snapshot,
            "artifacts": cat_children,
        },
    )
    write_instance_status(
        cat_attempt,
        run_id=run_root.name,
        job_id="job_target_catalog",
        instance="default",
        attempt_id="attempt_0001",
        terminal_status="SUCCEEDED",
        source_fingerprint=snapshot,
        started_at="2026-12-15T02:00:00+00:00",
        completed_at="2026-12-15T02:01:00+00:00",
        duration_ms=1000,
    )
    seal_tree(cat_attempt / "out")
    flip_current_symlink(cat_attempt.parent, "attempt_0001")

    # 2. job_language_build
    lb_attempt = run_root / "jobs/job_language_build/default/attempt_0001"
    lb_out = lb_attempt / "out" / LANGUAGE_BUILD_RECEIPTS.name
    lb_out.mkdir(parents=True, exist_ok=True)
    lb_json = lb_out / "accepted-language-builds.json"
    atomic_json(
        lb_json,
        {
            "schema": "appsec-review/language-build-handoff/2",
            "source_fingerprint": snapshot,
            "upstream_project_build_handoff_sha256": "c" * 64,
            "gaps": [],
            "receipts": receipts,
        },
    )
    write_instance_status(
        lb_attempt,
        run_id=run_root.name,
        job_id="job_language_build",
        instance="default",
        attempt_id="attempt_0001",
        terminal_status="SUCCEEDED",
        source_fingerprint=snapshot,
        started_at="2026-12-15T02:02:00+00:00",
        completed_at="2026-12-15T02:03:00+00:00",
        duration_ms=1000,
    )
    seal_tree(lb_attempt / "out")
    flip_current_symlink(lb_attempt.parent, "attempt_0001")

    # 3. job_artifact_indexing
    ai_attempt = run_root / "jobs/job_artifact_indexing/default/attempt_0001"
    ai_cat_dir = ai_attempt / "out" / ARTIFACT_CATALOG.name
    ai_sum_dir = ai_attempt / "out" / ARTIFACT_INDEX_SUMMARY.name
    ai_cat_dir.mkdir(parents=True, exist_ok=True)
    ai_sum_dir.mkdir(parents=True, exist_ok=True)

    ai_shard = ai_cat_dir / ("2" * 64 + ".sqlite")
    ai_builder = IndexBuilder(
        ai_shard, name="artifacts", fingerprint="2" * 64, target_snapshot=snapshot, shard_id="catalog-u1"
    )
    ai_builder.add_coverage("artifacts:u1", "complete")
    ai_shard_sha = ai_builder.build()

    ai_manifest = ai_sum_dir / "index-manifest.json"
    write_manifest(
        ai_manifest,
        run_id=run_root.name,
        target_snapshot=snapshot,
        target_root=run_root,
        indexes=(
            IndexIdentity(
                "source",
                "appsec-review/retrieval-index/2",
                src_shard_sha,
                "1" * 64,
                src_shard.relative_to(run_root).as_posix(),
                {"job": "job_target_catalog"},
                (),
                "default",
            ),
            IndexIdentity(
                "artifacts",
                "appsec-review/retrieval-index/2",
                ai_shard_sha,
                "2" * 64,
                ai_shard.relative_to(run_root).as_posix(),
                {"job": "job_artifact_indexing"},
                (),
                "catalog-u1",
            ),
        ),
        upstream_manifests=(_identity(run_root, cat_manifest),),
    )
    ai_summary = ai_sum_dir / "accepted-index.json"
    atomic_json(
        ai_summary,
        {
            "schema": "appsec-review/artifact-indexing/1",
            "source_fingerprint": snapshot,
            "index_manifest": _identity(run_root, ai_manifest),
            "gaps": [],
        },
    )
    write_instance_status(
        ai_attempt,
        run_id=run_root.name,
        job_id="job_artifact_indexing",
        instance="default",
        attempt_id="attempt_0001",
        terminal_status="SUCCEEDED",
        source_fingerprint=snapshot,
        started_at="2026-12-15T02:04:00+00:00",
        completed_at="2026-12-15T02:05:00+00:00",
        duration_ms=1000,
    )
    seal_tree(ai_attempt / "out")
    flip_current_symlink(ai_attempt.parent, "attempt_0001")
    return src_shard, ai_shard


def test_validation_scope_single_hash_reuse_and_tamper_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_root = tmp_path / "runs" / "2026-12-15-0001"
    cov_report = run_root / "data/build/u1/coverage/lcov.info"
    prof_report = run_root / "data/build/u1/profiles/hot.folded"
    cov_report.parent.mkdir(parents=True, exist_ok=True)
    prof_report.parent.mkdir(parents=True, exist_ok=True)
    cov_report.write_bytes(b"SF:src/main.c\nDA:1,3\nDA:2,0\nend_of_record\n")
    prof_report.write_bytes(b"main;hot_parse 42\nmain;cold 2\n")

    receipts = [
        {
            "build_unit_id": BUILD_UNITS_3[0],
            "family": "native",
            "root": ".",
            "terminal_status": "SUCCEEDED",
            "artifacts": [
                {
                    **_identity(run_root, cov_report),
                    "workspace_path": "coverage/lcov.info",
                    "kind": "test-coverage",
                    "artifact_origin": "accepted-input",
                },
                {
                    **_identity(run_root, prof_report),
                    "workspace_path": "profiles/hot.folded",
                    "kind": "execution-profile",
                    "artifact_origin": "accepted-input",
                },
            ],
        }
    ]
    src_shard, ai_shard = _seed_modern_upstream_run(run_root, receipts=receipts)

    hash_calls: list[Path] = []
    real_sha = atomic_mod.file_sha256

    def counting_sha(candidate: Path) -> str:
        hash_calls.append(Path(candidate).resolve())
        return real_sha(candidate)

    for mod in (atomic_mod, val_mod, cov_job, prof_job):
        if hasattr(mod, "file_sha256"):
            monkeypatch.setattr(mod, "file_sha256", counting_sha)

    central_cfg = load_config(ROOT / "appsec-review.toml")

    def _run_job_and_seal(job_obj: Any, job_id: str) -> dict[str, Any]:
        attempt_root = run_root / "jobs" / job_id / "default" / "attempt_0001"
        attempt_root.mkdir(parents=True, exist_ok=True)
        job_ctx = SimpleNamespace(
            run_root=run_root,
            run_id=run_root.name,
            attempt_id="attempt_0001",
            attempt_root=attempt_root,
            source_fingerprint=SNAPSHOT,
            target_root=run_root,
            repository_root=ROOT,
            config=central_cfg.job(job_id),
            input_manifest_path=None,
            input_manifest_sha256=None,
        )
        outputs: dict[str, Any] = {}
        with validation_scope(run_root):
            outputs["load.accepted_inputs"] = job_obj.units[0].handler(
                _uctx(job_ctx, "load.accepted_inputs", outputs)
            )
            hash_calls.clear()
            for u in job_obj.units[1:]:
                outputs[u.unit_id] = u.handler(_uctx(job_ctx, u.unit_id, outputs))
            post_load_counts = Counter(hash_calls)
            # Upstream shards validated in load.accepted_inputs must not be re-hashed in index/publish!
            assert post_load_counts[src_shard.resolve()] == 0
            assert post_load_counts[ai_shard.resolve()] == 0
            # Newly written index-manifest.json is hashed once (not 3x).
            manifest_rel = outputs[job_obj.units[2].unit_id]["index_manifest"]["path"]
            assert post_load_counts[(run_root / manifest_rel).resolve()] == 1
        pub = outputs["acceptance.publish_handoff"]
        write_instance_status(
            attempt_root,
            run_id=run_root.name,
            job_id=job_id,
            instance="default",
            attempt_id="attempt_0001",
            terminal_status=pub["terminal_status"],
            source_fingerprint=SNAPSHOT,
            started_at="2026-12-15T02:10:00+00:00",
            completed_at="2026-12-15T02:10:01+00:00",
            duration_ms=50,
        )
        seal_tree(attempt_root / "out")
        flip_current_symlink(attempt_root.parent, "attempt_0001")
        return outputs

    cov_outputs = _run_job_and_seal(build_coverage_job(), "job_test_coverage")
    prof_outputs = _run_job_and_seal(build_profile_job(), "job_profile_data")

    cov_summary = (run_root / cov_outputs["acceptance.publish_handoff"]["artifact"]["path"]).resolve()
    cov_manifest = (run_root / cov_outputs["acceptance.publish_handoff"]["index_manifest"]["path"]).resolve()
    cov_shard = (run_root / cov_outputs["index.coverage"]["indexes"][0]["relative_path"]).resolve()

    prof_summary = (run_root / prof_outputs["acceptance.publish_handoff"]["artifact"]["path"]).resolve()
    prof_manifest = (run_root / prof_outputs["acceptance.publish_handoff"]["index_manifest"]["path"]).resolve()
    prof_shard = (run_root / prof_outputs["index.profile_data"]["indexes"][0]["relative_path"]).resolve()

    # Inside a fresh validation_scope, repeated load_accepted_* calls hash each artifact once (0 on repeat).
    with validation_scope(run_root):
        hash_calls.clear()
        cov_doc_1 = load_accepted_test_coverage(run_root)
        prof_doc_1 = load_accepted_profile_data(run_root)
        first_counts = Counter(hash_calls)
        assert first_counts[cov_summary] == 1
        assert first_counts[cov_manifest] == 1
        assert first_counts[cov_shard] == 1
        assert first_counts[prof_summary] == 1
        assert first_counts[prof_manifest] == 1
        assert first_counts[prof_shard] == 1

        hash_calls.clear()
        cov_doc_2 = load_accepted_test_coverage(run_root)
        prof_doc_2 = load_accepted_profile_data(run_root)
        assert hash_calls == []
        assert cov_doc_2 == cov_doc_1
        assert prof_doc_2 == prof_doc_1

        # Tamper #1: in-place byte flip on sealed SQLite shards preserving size & mtime + re-seal -> fail closed!
        _tamper_in_place_preserving_mtime(cov_shard, offset=64, reseal=True)
        with pytest.raises(CoverageIntegrityError, match="identity changed|integrity mismatch"):
            load_accepted_test_coverage(run_root)

        _tamper_in_place_preserving_mtime(prof_shard, offset=64, reseal=True)
        with pytest.raises(ProfileIntegrityError, match="identity changed|integrity mismatch"):
            load_accepted_profile_data(run_root)

    # Tamper #2: in-place byte flip on sealed summary JSONs preserving size & mtime -> fail closed!
    with validation_scope(run_root):
        cov_ref = {"path": cov_summary.relative_to(run_root).as_posix(), "sha256": real_sha(cov_summary)}
        prof_ref = {"path": prof_summary.relative_to(run_root).as_posix(), "sha256": real_sha(prof_summary)}
        assert cov_job._safe_file(run_root, cov_ref, "cov summary") == cov_summary
        assert prof_job._safe_file(run_root, prof_ref, "prof summary") == prof_summary

        _tamper_in_place_preserving_mtime(cov_summary, offset=10, reseal=True)
        with pytest.raises(CoverageIntegrityError, match="identity changed"):
            cov_job._safe_file(run_root, cov_ref, "cov summary")

        _tamper_in_place_preserving_mtime(prof_summary, offset=10, reseal=True)
        with pytest.raises(ProfileIntegrityError, match="identity changed"):
            prof_job._safe_file(run_root, prof_ref, "prof summary")


def test_fast_zero_input_handling_skips_build_artifacts_and_preserves_exact_schema_and_9_gaps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_root = tmp_path / "runs" / "2026-12-15-0001"
    build_bins: list[Path] = []
    receipts: list[dict[str, Any]] = []
    for idx, bu_id in enumerate(BUILD_UNITS_3):
        ws = run_root / "jobs/job_project_build" / bu_id / "attempt_0001/out/probe_workspaces/ws"
        ws.mkdir(parents=True, exist_ok=True)
        unit_arts: list[dict[str, Any]] = []
        for obj_idx in range(6):
            obj = ws / f"obj_{idx}_{obj_idx}.o"
            obj.write_bytes(b"\x7fELF" + bytes([idx, obj_idx]) * 512)
            build_bins.append(obj)
            unit_arts.append(
                {
                    **_identity(run_root, obj),
                    "workspace_path": obj.name,
                    "kind": "object",
                    "artifact_origin": "build-output",
                }
            )
        exe = ws / f"app_{idx}"
        exe.write_bytes(b"\x7fELF" + b"\x90" * 2048)
        build_bins.append(exe)
        unit_arts.append(
            {
                **_identity(run_root, exe),
                "workspace_path": exe.name,
                "kind": "executable",
                "artifact_origin": "build-output",
            }
        )
        receipts.append(
            {
                "build_unit_id": bu_id,
                "family": "native",
                "root": ".",
                "terminal_status": "SUCCEEDED",
                "probe_metadata": {"large_blob": "x" * 8192},
                "artifacts": unit_arts,
            }
        )

    catalog_files = [{"path": f"src/file_{i:03d}.c", "sha256": f"{i + 1:064x}"} for i in range(150)]
    _seed_modern_upstream_run(run_root, receipts=receipts, catalog_files=catalog_files)

    hash_calls: list[Path] = []
    real_sha = atomic_mod.file_sha256

    def counting_sha(candidate: Path) -> str:
        hash_calls.append(Path(candidate).resolve())
        return real_sha(candidate)

    for mod in (atomic_mod, val_mod, cov_job, prof_job):
        if hasattr(mod, "file_sha256"):
            monkeypatch.setattr(mod, "file_sha256", counting_sha)

    # _has_language_build and _has_artifact_indexing do 0 file_sha256 calls on modern instances!
    hash_calls.clear()
    assert cov_job._has_language_build(run_root) is True
    assert cov_job._has_artifact_indexing(run_root) is True
    assert prof_job._has_language_build(run_root) is True
    assert prof_job._has_artifact_indexing(run_root) is True
    assert hash_calls == []

    # Fast-path zero-input normalization completes in <50ms with 0 hashes on build binaries.
    t0 = time.perf_counter()
    cov_norm = ingest_coverage_artifacts(
        run_root,
        receipts,
        {row["path"]: row["sha256"] for row in catalog_files},
        applicable_families=("native",),
    )
    cov_ms = (time.perf_counter() - t0) * 1000.0
    t1 = time.perf_counter()
    prof_norm = ingest_profile_artifacts(run_root, receipts)
    prof_ms = (time.perf_counter() - t1) * 1000.0
    assert cov_ms < 50.0, f"zero-input coverage took {cov_ms:.2f}ms"
    assert prof_ms < 50.0, f"zero-input profile took {prof_ms:.2f}ms"
    assert hash_calls == []

    # Full job execution preserves exact 2026-12-15-0001 status, schemas, and 9 gaps per job.
    central_cfg = load_config(ROOT / "appsec-review.toml")
    for job_obj, job_id, expected_schema, expected_reason_suffix, expected_item_count in (
        (
            build_coverage_job(),
            "job_test_coverage",
            TEST_COVERAGE_HANDOFF_SCHEMA,
            "missing_applicable_coverage: accepted build receipt has no coverage artifact",
            3,
        ),
        (
            build_profile_job(),
            "job_profile_data",
            PROFILE_DATA_HANDOFF_SCHEMA,
            "missing_profile_data: accepted build receipt has no execution-profile artifact",
            0,
        ),
    ):
        attempt_root = run_root / "jobs" / job_id / "default" / "attempt_0001"
        attempt_root.mkdir(parents=True, exist_ok=True)
        gap_writer = GapStreamWriter(attempt_root / "gaps.jsonl", job_id=job_id)
        job_ctx = SimpleNamespace(
            run_root=run_root,
            run_id=run_root.name,
            attempt_id="attempt_0001",
            attempt_root=attempt_root,
            source_fingerprint=SNAPSHOT,
            target_root=run_root,
            repository_root=ROOT,
            config=central_cfg.job(job_id),
            input_manifest_path=None,
            input_manifest_sha256=None,
            record_gap=lambda gap, unit_id=None, _gw=gap_writer: _gw.write(gap, unit_id=unit_id),
        )
        outputs: dict[str, Any] = {}
        with validation_scope(run_root):
            for u in job_obj.units:
                out = u.handler(_uctx(job_ctx, u.unit_id, outputs))
                outputs[u.unit_id] = out
                for g in out.get("gaps", ()):
                    gap_writer.write(g, unit_id=u.unit_id)
        gap_writer.close()

        # Non-candidate .o / executable artifacts were stripped from load.accepted_inputs and never hashed!
        load_serialized = json.dumps(outputs["load.accepted_inputs"])
        assert len(load_serialized) < 2048
        assert all(r["artifacts"] == [] for r in outputs["load.accepted_inputs"]["receipts"])
        for bin_path in build_bins:
            assert bin_path.resolve() not in hash_calls

        pub = outputs["acceptance.publish_handoff"]
        assert pub["schema"] == expected_schema
        assert pub["terminal_status"] == "COMPLETED_WITH_GAPS"
        assert pub["item_count"] == expected_item_count
        assert pub["gaps"] == [f"{bu}: {expected_reason_suffix}" for bu in BUILD_UNITS_3]
        assert gap_writer.gap_count == 9


def test_extension_and_size_prefiltering_and_single_pass_llvm_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_root = tmp_path / "run"
    ws = run_root / "jobs/job_project_build/u1/attempt_0001/out/probe_workspaces/ws"
    (ws / "build").mkdir(parents=True, exist_ok=True)

    # Non-matching build outputs that must NEVER be hashed
    big_obj = ws / "build/engine.o"
    big_lib = ws / "build/libengine.a"
    gcda_bin = ws / "build/engine.gcda"
    big_obj.write_bytes(b"\x7fELF" + b"\xaa" * 65536)
    big_lib.write_bytes(b"!<arch>\n" + b"\xbb" * 65536)
    gcda_bin.write_bytes(b"adcg" + b"\xcc" * 32768)

    # Oversize matching files (> max_artifact_bytes=512) that must be rejected by stat size BEFORE hashing
    oversize_cov = ws / "build/coverage.lcov"
    oversize_prof = ws / "build/oversize.folded"
    oversize_cov.write_bytes(b"SF:src/a.c\nDA:1,1\nend_of_record\n" * 40)
    oversize_prof.write_bytes(b"main;hot 1\n" * 80)

    # Valid matching files (<= 512 bytes)
    valid_llvm = ws / "build/a.coverage.json"
    llvm_bytes = json.dumps(
        {
            "type": "llvm.coverage.json.export",
            "data": [
                {
                    "files": [
                        {
                            "filename": "src/a.c",
                            "summary": {
                                "lines": {"count": 4, "covered": 3},
                                "branches": {"count": 2, "covered": 1},
                                "functions": {"count": 1, "covered": 1},
                            },
                        }
                    ]
                }
            ],
        }
    ).encode("utf-8")
    valid_llvm.write_bytes(llvm_bytes)

    valid_prof = ws / "build/a.folded"
    valid_prof.write_bytes(b"main;hot 12\n")

    # Overflow truncated candidate (> max_artifacts=2) that must not be hashed
    overflow_cov = ws / "build/z_extra.coverage.json"
    overflow_cov.write_bytes(llvm_bytes)
    overflow_prof = ws / "build/z_extra.folded"
    overflow_prof.write_bytes(b"main;cold 1\n")

    # Symlink that must be ignored without hashing target
    outside = tmp_path / "outside.lcov"
    outside.write_bytes(b"SF:src/a.c\nDA:1,1\nend_of_record\n")
    (ws / "build/symlink.lcov").symlink_to(outside)

    hash_calls: Counter[Path] = Counter()
    real_sha = atomic_mod.file_sha256

    def counting_sha(candidate: Path) -> str:
        p = Path(candidate).resolve()
        hash_calls[p] += 1
        return real_sha(candidate)

    for mod in (atomic_mod, val_mod, cov_job, prof_job):
        if hasattr(mod, "file_sha256"):
            monkeypatch.setattr(mod, "file_sha256", counting_sha)

    cov_cands, cov_disc_gaps = discover_coverage_candidates(
        run_root, ws, bounds=CoverageBounds(max_artifacts=2, max_artifact_bytes=512)
    )
    prof_cands, prof_disc_gaps = discover_profile_candidates(
        run_root, ws, bounds=ProfileBounds(max_artifacts=2, max_artifact_bytes=512)
    )

    for skipped in (big_obj, big_lib, gcda_bin, oversize_cov, oversize_prof, overflow_cov, overflow_prof, outside):
        assert hash_calls[skipped.resolve()] == 0, f"unexpected hash on {skipped.name}"
    assert hash_calls[valid_llvm.resolve()] == 1
    assert hash_calls[valid_prof.resolve()] == 1
    assert len(cov_cands) == 1 and cov_cands[0]["workspace_path"] == "build/a.coverage.json"
    assert len(prof_cands) == 1 and prof_cands[0]["workspace_path"] == "build/a.folded"
    assert any("artifact_count_truncation" in g for g in cov_disc_gaps)
    assert any("artifact_byte_bound" in g for g in cov_disc_gaps)
    assert any("artifact_count_truncation" in g for g in prof_disc_gaps)
    assert any("artifact_byte_bound" in g for g in prof_disc_gaps)

    # Verify ingest_coverage_artifacts rejects oversize before hashing/reading and decodes LLVM JSON once!
    hash_calls.clear()
    json_loads_calls = 0
    real_loads = json.loads

    def counting_loads(raw: Any, *a: Any, **kw: Any) -> Any:
        nonlocal json_loads_calls
        json_loads_calls += 1
        return real_loads(raw, *a, **kw)

    monkeypatch.setattr(cov_job.json, "loads", counting_loads)
    oversize_cov_sha = hashlib.sha256(oversize_cov.read_bytes()).hexdigest()
    ingested = ingest_coverage_artifacts(
        run_root,
        [
            {
                "build_unit_id": "u1",
                "family": "native",
                "root": ".",
                "terminal_status": "SUCCEEDED",
                "artifacts": [
                    {
                        "path": oversize_cov.relative_to(run_root).as_posix(),
                        "workspace_path": "build/coverage.lcov",
                        "sha256": oversize_cov_sha,
                        "kind": "test-coverage",
                    },
                    cov_cands[0],
                ],
            }
        ],
        {"src/a.c": "9" * 64},
        bounds=CoverageBounds(max_artifact_bytes=512),
    )
    assert hash_calls[oversize_cov.resolve()] == 0
    assert hash_calls[valid_llvm.resolve()] == 0  # single-pass in-memory buffer sha256
    assert json_loads_calls == 1  # LLVM JSON parsed once, not twice
    unit_res = ingested["units"][0]
    assert unit_res["coverage_state"] == "partial"
    assert unit_res["totals"]["lines_total"] == 4 and unit_res["totals"]["lines_covered"] == 3
    assert any("artifact_byte_bound" in g for g in unit_res["gaps"])


def test_stage_readonly_artifact_and_cross_attempt_shard_hardlink_with_copyfile_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_root = tmp_path / "run"
    src_dir = run_root / "jobs/src"
    src_dir.mkdir(parents=True)

    sealed_cov = src_dir / "sealed.lcov"
    sealed_cov.write_bytes(b"SF:src/a.c\nDA:1,1\nend_of_record\n")
    os.chmod(sealed_cov, 0o444)

    unsealed_prof = src_dir / "writable.folded"
    unsealed_prof.write_bytes(b"main;hot 5\n")
    os.chmod(unsealed_prof, 0o644)

    hash_calls: Counter[Path] = Counter()
    real_sha = atomic_mod.file_sha256

    def counting_sha(candidate: Path) -> str:
        p = Path(candidate).resolve()
        hash_calls[p] += 1
        return real_sha(candidate)

    for mod in (atomic_mod, val_mod, cov_job, prof_job):
        if hasattr(mod, "file_sha256"):
            monkeypatch.setattr(mod, "file_sha256", counting_sha)

    with validation_scope(run_root):
        cov_sha = cov_job._observed_file_digest(run_root, sealed_cov)
        prof_sha = prof_job._observed_file_digest(run_root, unsealed_prof)
        assert hash_calls[sealed_cov.resolve()] == 1
        assert hash_calls[unsealed_prof.resolve()] == 1

        # 1. Sealed source uses zero-copy os.link and shares cached inode digest (0 extra hashes).
        dst_linked = run_root / "jobs/dst/linked.lcov"
        assert stage_coverage_artifact(sealed_cov, dst_linked, run_root=run_root) is True
        assert dst_linked.stat().st_ino == sealed_cov.stat().st_ino
        assert cov_job._verified_file_digest(run_root, dst_linked, cov_sha, label="linked") == cov_sha
        assert hash_calls[dst_linked.resolve()] == 0

        # 2. Unsealed writable source falls back to copyfile + 0o444 and remembers digest (0 extra hashes).
        dst_copied = run_root / "jobs/dst/copied.folded"
        assert stage_profile_artifact(unsealed_prof, dst_copied, run_root=run_root) is False
        assert dst_copied.stat().st_ino != unsealed_prof.stat().st_ino
        assert (stat.S_IMODE(dst_copied.stat().st_mode) & 0o222) == 0
        assert prof_job._verified_file_digest(run_root, dst_copied, prof_sha, label="copied") == prof_sha
        assert hash_calls[dst_copied.resolve()] == 0

        # 3. Cross-device EXDEV on sealed source cleanly falls back to copyfile.
        monkeypatch.setattr(cov_job.os, "link", lambda *_a, **_kw: (_ for _ in ()).throw(OSError(errno.EXDEV, "cross-device")))
        dst_exdev = run_root / "jobs/dst/exdev.lcov"
        assert stage_coverage_artifact(sealed_cov, dst_exdev, run_root=run_root) is False
        assert dst_exdev.read_bytes() == sealed_cov.read_bytes()
        assert cov_job._verified_file_digest(run_root, dst_exdev, cov_sha, label="exdev") == cov_sha
        assert hash_calls[dst_exdev.resolve()] == 0

    # 4. Symlink source fails closed on both staging helpers.
    sym = src_dir / "sym.lcov"
    sym.symlink_to(sealed_cov)
    with pytest.raises(CoverageIntegrityError, match="symbolic"):
        stage_coverage_artifact(sym, run_root / "jobs/dst/bad1")
    with pytest.raises(ProfileIntegrityError, match="symbolic"):
        stage_profile_artifact(sym, run_root / "jobs/dst/bad2")

    # 5. Cross-attempt index.coverage / index.profile_data hard-links sealed current shard (0 SQLite rebuilds).
    monkeypatch.undo()
    run2 = tmp_path / "run_shard_reuse"
    _seed_modern_upstream_run(
        run2,
        receipts=[{"build_unit_id": "u-reuse", "family": "native", "root": ".", "terminal_status": "SUCCEEDED", "artifacts": []}],
    )
    central_cfg = load_config(ROOT / "appsec-review.toml")
    for job_obj, job_id in ((build_coverage_job(), "job_test_coverage"), (build_profile_job(), "job_profile_data")):
        att1 = run2 / "jobs" / job_id / "default" / "attempt_0001"
        att1.mkdir(parents=True, exist_ok=True)
        ctx1 = SimpleNamespace(
            run_root=run2, run_id=run2.name, attempt_id="attempt_0001", attempt_root=att1,
            source_fingerprint=SNAPSHOT, target_root=run2, repository_root=ROOT,
            config=central_cfg.job(job_id), input_manifest_path=None, input_manifest_sha256=None,
        )
        out1: dict[str, Any] = {}
        for u in job_obj.units:
            out1[u.unit_id] = u.handler(_uctx(ctx1, u.unit_id, out1))
        write_instance_status(
            att1, run_id=run2.name, job_id=job_id, instance="default", attempt_id="attempt_0001",
            terminal_status=out1["acceptance.publish_handoff"]["terminal_status"], source_fingerprint=SNAPSHOT,
            started_at="2026-12-15T02:10:00+00:00", completed_at="2026-12-15T02:10:01+00:00", duration_ms=10,
        )
        seal_tree(att1 / "out")
        flip_current_symlink(att1.parent, "attempt_0001")
        idx_uid = job_obj.units[2].unit_id
        shard1 = run2 / out1[idx_uid]["indexes"][0]["relative_path"]

        att2 = run2 / "jobs" / job_id / "default" / "attempt_0002"
        att2.mkdir(parents=True, exist_ok=True)
        ctx2 = SimpleNamespace(**{**ctx1.__dict__, "attempt_id": "attempt_0002", "attempt_root": att2})
        out2: dict[str, Any] = {}
        for u in job_obj.units[:3]:
            out2[u.unit_id] = u.handler(_uctx(ctx2, u.unit_id, out2))
        shard2 = run2 / out2[idx_uid]["indexes"][0]["relative_path"]
        assert shard2.stat().st_ino == shard1.stat().st_ino
