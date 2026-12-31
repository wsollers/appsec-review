"""Focused regressions for Wave-6 Chunk 18: deterministic IndexBuilder speedup,
ValidationContext digest reuse in job_debug_symbol_indexing, and duplicate-SHA256
binary DWARF container extraction reuse."""
from __future__ import annotations

from dataclasses import replace
import json
import os
from pathlib import Path
import random
import sqlite3
import time
from typing import Any

import pytest

from appsec_review.config import load_config
from appsec_review.container_runtime.executor import CommandOutcome, ContainerExecutor
from appsec_review.jobs.job_artifact_indexing import canonical_artifact_identity
from appsec_review.jobs.job_debug_symbol_indexing import build_job, load_accepted_debug_symbols
from appsec_review.jobs.job_debug_symbol_indexing import job as debug_job_mod
from appsec_review.jobs.job_debug_symbol_indexing.job import FrameworkIntegrityError, _ref, _verify
from appsec_review.retrieval import (
    INDEX_SCHEMA,
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RelationKind,
    RelationRecord,
    SourceLocation,
    sanitize_producer_data,
    write_manifest,
)
from appsec_review.storage import atomic_bytes, atomic_json, file_sha256
from appsec_review.storage.shared import put_bytes
from appsec_review.storage.validation import validation_scope
from tests.handoff_fixture import write_fixture_handoff


ROOT = Path(__file__).resolve().parents[3]
FIXTURES = ROOT / "tests" / "fixtures" / "debug_symbols"
SNAPSHOT = "a" * 64
RUN_ID = "2026-12-15-0018"
BUILD_IMAGE_A = "sha256:" + "d" * 64
BUILD_IMAGE_B = "sha256:" + "e" * 64


class _CountingEngine:
    def __init__(self, output: bytes) -> None:
        self.output = output
        self.runs: list[tuple[str, ...]] = []

    def __call__(self, argv: list[str] | tuple[str, ...], timeout: float) -> CommandOutcome:
        if tuple(argv[:3]) == ("docker", "rm", "--force"):
            return CommandOutcome(0, b"", b"")
        if tuple(argv[:3]) == ("docker", "container", "inspect"):
            return CommandOutcome(1, b"", f"No such container: {argv[3]}".encode("utf-8"))
        if tuple(argv[:3]) == ("docker", "image", "inspect"):
            return CommandOutcome(0, str(argv[3]).encode("utf-8"), b"")
        assert tuple(argv[:2]) == ("docker", "run")
        self.runs.append(tuple(argv))
        for value in argv:
            if value.startswith("type=bind,src=") and ",dst=/scratch" in value:
                scratch = Path(value.split("src=", 1)[1].split(",dst=", 1)[0])
                (scratch / "export.bin").write_bytes(self.output)
        return CommandOutcome(0, b"", b"")


def _build_10k_dataset() -> tuple[str, list[EntityRecord], list[RelationRecord]]:
    art_id = LogicalIdentity.derive(EntityKind.EXECUTABLE, SNAPSHOT, {"bin": "camera-api"}).value
    src_id = LogicalIdentity.derive(
        EntityKind.SOURCE_FILE, SNAPSHOT, {"path": "src/camera.cpp", "sha256": "b" * 64},
    ).value
    cu_id = LogicalIdentity.derive(EntityKind.COMPILE_UNIT, SNAPSHOT, {"cu": "0"}).value
    ref_copy = {
        "path": "jobs/job_project_build/u1/attempt_0001/out/probe_workspaces/w/build/camera-api",
        "sha256": "c" * 64,
        "size_bytes": 8_719_592,
    }
    exec_refs = [{
        "path": "jobs/job_debug_symbol_indexing/default/attempt_0001/out/reader_executions/0bc7/build/execution.json",
        "sha256": "d" * 64,
        "size_bytes": 3403,
    }]
    obs_payload = {"checksum_kind": None, "source_mapping": "workspace-verified"}
    prod_loc = {"artifact_identity": art_id, "checksum_kind": None, "source_mapping": "workspace-verified"}

    entities: list[EntityRecord] = [
        EntityRecord(
            LogicalIdentity.parse(cu_id),
            "dwarf:cu:0",
            "src/camera.cpp",
            "src/camera.cpp",
            {
                "record_kind": "compilation_unit",
                "artifact_identity": art_id,
                "artifact_sha256": "c" * 64,
                "debug_sha256": "c" * 64,
                "compiler_target": "clang",
                "address_ranges": [{"start": 0x401000, "end": 0x441000}],
                "native_key": "dwarf:cu:0",
                "parent_key": None,
                "reader_identity": "llvm_dwarfdump@" + BUILD_IMAGE_A + ":debug-symbol-readers-3",
                "evidence": ref_copy,
                "debug_evidence": ref_copy,
                "reader_executions": exec_refs,
                "source_identity": src_id,
                "source_path": "src/camera.cpp",
                "source_mapping": "workspace-verified",
                "line": 1,
                "column": 0,
                "end_line": 1,
                "source_name_sha256": "f" * 64,
            },
        )
    ]
    relations: list[RelationRecord] = [
        RelationRecord(RelationKind.DERIVED_FROM, cu_id, art_id, True, 1.0),
        RelationRecord(RelationKind.OBSERVED_AT, cu_id, src_id, True, 1.0, payload=obs_payload),
    ]

    for idx in range(1, 10_000):
        slot = idx % 4
        if slot == 0:
            kind, rk = EntityKind.IR_ENTITY, "type_layout"
            ranges: list[dict[str, int]] = []
        elif slot == 1:
            kind, rk = EntityKind.SYMBOL, "symbol"
            base = 0x401000 + (idx << 4)
            ranges = [{"start": base, "end": base + 16}]
        else:
            kind, rk = EntityKind.SOURCE_SPAN, "source_range"
            base = 0x401000 + (idx << 4)
            ranges = [{"start": base, "end": base + 8}]
        ident = LogicalIdentity(kind, f"asr:{kind.value}:{idx:064x}")
        payload: dict[str, Any] = {
            "record_kind": rk,
            "artifact_identity": art_id,
            "artifact_sha256": "c" * 64,
            "debug_sha256": "c" * 64,
            "compiler_target": "clang",
            "address_ranges": ranges,
            "native_key": f"dwarf:{idx}",
            "parent_key": "dwarf:cu:0",
            "source_name_sha256": "f" * 64,
            "line": (idx % 500) + 1,
            "source_mapping": "workspace-verified",
            "source_identity": src_id,
            "source_path": "src/camera.cpp",
        }
        if rk != "source_range":
            payload["reader_identity"] = "llvm_dwarfdump@" + BUILD_IMAGE_A + ":debug-symbol-readers-3"
            payload["evidence"] = ref_copy
            payload["debug_evidence"] = ref_copy
            payload["reader_executions"] = exec_refs
            payload["column"] = 4
            payload["end_line"] = (idx % 500) + 1
            if rk == "symbol":
                payload["signature"] = f"int handle_frame_{idx}(const uint8_t*, size_t)"
        loc = (
            SourceLocation(
                SNAPSHOT, "src/camera.cpp", "b" * 64, 0, 64,
                (idx % 500) + 1, (idx % 500) + 1, 1, 1,
                prod_loc, "debug-symbol-workspace-verified", 1.0,
            )
            if slot != 0 else None
        )
        entities.append(EntityRecord(ident, f"dwarf:{idx}", f"sym_{idx}", f"sym_{idx}", payload, loc))
        relations.append(RelationRecord(RelationKind.DERIVED_FROM, ident.value, art_id, True, 1.0))
        relations.append(
            RelationRecord(RelationKind.OBSERVED_AT, ident.value, src_id, True, 1.0, payload=obs_payload)
        )
        if rk != "source_range":
            relations.append(RelationRecord(RelationKind.CONTAINS, cu_id, ident.value, True, 1.0))

    relations = relations[:20_000]
    assert len(entities) == 10_000
    assert len(relations) == 20_000
    return art_id, entities, relations


def test_index_builder_10k_entities_20k_relations_byte_identical_under_budget(tmp_path: Path) -> None:
    # Warm lazy telemetry/atomic imports before timing the shard builds.
    from appsec_review.observability import spans as _spans  # noqa: F401
    from appsec_review.storage import atomic as _atomic  # noqa: F401

    art_id, entities, relations = _build_10k_dataset()
    # Include an identical duplicate entity and a weaker/stronger duplicate relation pair.
    dup_entity = entities[17]
    weak_rel = RelationRecord(
        RelationKind.DERIVED_FROM, entities[5].identity.value, art_id, True, 0.4, payload={"pass": "weak"},
    )
    strong_rel = RelationRecord(
        RelationKind.DERIVED_FROM, entities[5].identity.value, art_id, True, 1.0, payload={"pass": "strong"},
    )

    ents_a = [*entities, dup_entity]
    rels_a = [*relations, weak_rel, strong_rel]
    rng_a = random.Random(20261215)
    rng_a.shuffle(ents_a)
    rng_a.shuffle(rels_a)

    ents_b = [*entities, dup_entity]
    rels_b = [*relations, strong_rel, weak_rel]
    rng_b = random.Random(99887766)
    rng_b.shuffle(ents_b)
    rng_b.shuffle(rels_b)

    shard_a = tmp_path / "order_a.sqlite"
    t0 = time.perf_counter()
    builder_a = IndexBuilder(
        shard_a,
        name="debug_symbols",
        fingerprint="1" * 64,
        target_snapshot=SNAPSHOT,
        shard_id="symbols-clang_dwarf",
    )
    for ent in ents_a:
        builder_a.add_entity(ent)
    for rel in rels_a:
        builder_a.add_relation(rel)
    builder_a.add_coverage(art_id, "complete")
    sha_a = builder_a.build()
    elapsed_a = time.perf_counter() - t0

    shard_b = tmp_path / "order_b.sqlite"
    t1 = time.perf_counter()
    builder_b = IndexBuilder(
        shard_b,
        name="debug_symbols",
        fingerprint="1" * 64,
        target_snapshot=SNAPSHOT,
        shard_id="symbols-clang_dwarf",
    )
    for ent in ents_b:
        builder_b.add_entity(ent)
    for rel in rels_b:
        builder_b.add_relation(rel)
    builder_b.add_coverage(art_id, "complete")
    sha_b = builder_b.build()
    elapsed_b = time.perf_counter() - t1

    assert elapsed_a < 2.5, f"shard A build exceeded 2.5s budget: {elapsed_a:.3f}s"
    assert elapsed_b < 2.5, f"shard B build exceeded 2.5s budget: {elapsed_b:.3f}s"
    assert builder_a.entity_count == builder_b.entity_count == 10_000
    assert builder_a.collapsed_identical_records == builder_b.collapsed_identical_records == 1
    assert sha_a == sha_b == file_sha256(shard_a) == file_sha256(shard_b)
    assert shard_a.read_bytes() == shard_b.read_bytes()


def test_index_builder_fast_sanitizer_and_streaming_match_canonical_reference_bytes(tmp_path: Path) -> None:
    descriptor = {
        "path": "jobs/job_cpp_compiled_analysis/default/current/out/infer_observations/shard.sqlite",
        "sha256": "b" * 64,
        "size_bytes": 4096,
    }
    complex_payload = {
        "argv": ["curl", "--token", "secret-val-123", "--api-key=live-999", "--out", "ok.json"],
        "api_token": "should-redact",
        "page_token": "benign-cursor-42",
        "pem": "-----BEGIN RSA PRIVATE KEY-----\nMIIE...",
        "gh_pat": "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        "aws_key": "AKIA0123456789ABCDEF",
        "artifact": descriptor,
        "unicode": "caf\u00e9_symbol",
        "deep": {"l1": {"l2": {"l3": {"l4": {"l5": {"l6": {"leaf": "too_deep", "password": "sec"}}}}}}},
    }
    expected_json = json.dumps(sanitize_producer_data(complex_payload), sort_keys=True)

    e1 = EntityRecord(
        LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"k": 1}),
        "sym:1",
        "sym_1",
        "int sym_1(void)",
        complex_payload,
        SourceLocation(
            SNAPSHOT, "src/a.c", "b" * 64, 0, 12, 1, 1, 1, 5,
            {"secret_key": "must-hide", "line": 1}, "exact", 1.0,
        ),
    )
    e2 = EntityRecord(
        LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"k": 2}),
        "sym:2",
        "sym_2",
        "int sym_2(void)",
        {"clean": "identifier", "count": 7, "ok": True},
    )
    rel = RelationRecord(
        RelationKind.CALLS, e1.identity.value, e2.identity.value, False, 0.75,
        'ambig "quoted"', {"client_secret": "hide-me", "hop": 1},
    )

    list_path = tmp_path / "list.sqlite"
    lb = IndexBuilder(list_path, name="analysis", fingerprint="2" * 64, target_snapshot=SNAPSHOT)
    lb.add_entity(e2)
    lb.add_entity(e1)
    lb.add_relation(rel)
    lb.add_coverage("analysis", "complete")
    list_sha = lb.build()

    stream_path = tmp_path / "stream.sqlite"
    sb = IndexBuilder(stream_path, name="analysis", fingerprint="2" * 64, target_snapshot=SNAPSHOT, batch_size=1)
    sb.add_entities([e1, e2])
    sb.add_relations([rel])
    sb.add_coverage("analysis", "complete")
    stream_sha = sb.build()

    assert list_sha == stream_sha
    assert list_path.read_bytes() == stream_path.read_bytes()
    with sqlite3.connect(list_path) as db:
        stored_payload = db.execute(
            "SELECT payload_json FROM entities WHERE identity=?", (e1.identity.value,),
        ).fetchone()[0]
        stored_loc = db.execute(
            "SELECT producer_location_json FROM locations WHERE entity_id=?", (e1.identity.value,),
        ).fetchone()[0]
        stored_rel = db.execute("SELECT payload_json FROM relations").fetchone()[0]
    assert stored_payload == expected_json
    assert json.loads(stored_loc) == {"line": 1, "secret_key": "<redacted>"}
    assert json.loads(stored_rel) == {"client_secret": "<redacted>", "hop": 1}


def test_debug_symbol_verify_and_ref_reuse_digests_and_fail_closed_on_tamper(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    run_root = tmp_path / RUN_ID
    out_dir = run_root / "jobs" / "job_debug_symbol_indexing" / "default" / "attempt_0001" / "out"
    raw_dir = out_dir / "reader_executions" / "sample" / "build"
    raw_dir.mkdir(parents=True)
    raw_file = raw_dir / "export.bin"
    raw_bytes = b"DWARF-RAW-" + (b"0123456789abcdef" * 16_384)
    raw_file.write_bytes(raw_bytes)
    raw_file.chmod(0o444)

    hash_calls: list[Path] = []
    real_sha256 = debug_job_mod.file_sha256

    def counting_sha256(candidate: Path) -> str:
        hash_calls.append(Path(candidate).resolve())
        return real_sha256(candidate)

    monkeypatch.setattr(debug_job_mod, "file_sha256", counting_sha256)
    monkeypatch.setattr("appsec_review.storage.validation.file_sha256", counting_sha256)
    monkeypatch.setattr("appsec_review.retrieval.index.file_sha256", counting_sha256)

    with validation_scope(run_root):
        ref_doc = _ref(run_root, raw_file)
        assert len(hash_calls) == 1
        # Repeated verifications within the same validation_scope reuse the verified digest.
        assert _verify(run_root, ref_doc, "raw dwarf export") == raw_file
        assert _verify(run_root, ref_doc, "raw dwarf export", maximum=len(raw_bytes)) == raw_file
        assert len(hash_calls) == 1

        # A shard built inside validation_scope remembers its digest without re-hashing on _verify / attest.
        shard_path = out_dir / "normalized_symbols" / ("3" * 64 + ".sqlite")
        builder = IndexBuilder(
            shard_path, name="debug_symbols", fingerprint="3" * 64,
            target_snapshot=SNAPSHOT, shard_id="symbols-clang_dwarf",
        )
        builder.add_coverage("native-artifacts", "unavailable", "native_binary_unavailable")
        shard_sha = builder.build()
        calls_after_build = len(hash_calls)
        shard_ref = _ref(run_root, shard_path)
        assert shard_ref["sha256"] == shard_sha
        assert _verify(run_root, shard_ref, "symbol shard") == shard_path
        assert builder.attest_existing(shard_sha) == shard_sha
        assert len(hash_calls) == calls_after_build

        # Tampering with bytes in-place (even preserving exact file size) fails closed immediately.
        os.chmod(raw_file, 0o644)
        tampered_same_size = b"TAMPERED!!" + raw_bytes[10:]
        assert len(tampered_same_size) == len(raw_bytes)
        raw_file.write_bytes(tampered_same_size)
        with pytest.raises(FrameworkIntegrityError, match="raw dwarf export integrity verification failed"):
            _verify(run_root, ref_doc, "raw dwarf export")

        # Tampering with size or atomic inode replacement also fails closed.
        atomic_bytes(raw_file, b"short")
        with pytest.raises(FrameworkIntegrityError, match="raw dwarf export integrity verification failed"):
            _verify(run_root, ref_doc, "raw dwarf export")


def _seed_duplicate_binaries(
    tmp_path: Path, *, corrupt_second: bool = False,
) -> tuple[Any, list[dict[str, Any]]]:
    from appsec_review.config import JobConfig, StepConfig, TaskConfig
    from appsec_review.config.debug_symbols import parse_debug_symbol_settings
    from appsec_review.jobs.job_debug_symbol_indexing.job import _TOPOLOGY
    from appsec_review.observability import EventLog
    from appsec_review.runtime import JobContext, JobRunner

    config = load_config(ROOT / "appsec-review.toml", compiler_target="clang")
    config = replace(
        config,
        runtime=replace(config.runtime, runs_dir=tmp_path, metadata_dir=tmp_path / "metadata"),
    )
    run_root = tmp_path / RUN_ID
    run_root.mkdir(parents=True)
    JobRunner(config)._bind_configuration(run_root)

    elf_bytes = (FIXTURES / "tiny.elf").read_bytes()
    stored_a = put_bytes(run_root, elf_bytes)
    copy_b_rel = "jobs/job_project_build/unit-2/attempt_0001/out/staging/camera-api"
    copy_b_path = run_root / copy_b_rel
    copy_b_path.parent.mkdir(parents=True, exist_ok=True)
    copy_b_path.write_bytes(b"\x7fELFcorrupted" if corrupt_second else elf_bytes)
    stored_b = {
        "path": copy_b_rel,
        "sha256": stored_a["sha256"],
        "size_bytes": len(elf_bytes),
    }

    art_a = {
        **stored_a,
        "workspace_path": "build/camera-api",
        "kind": "executable",
        "artifact_origin": "build-output",
    }
    art_a["canonical_identity"] = canonical_artifact_identity(SNAPSHOT, "build-unit-1", art_a).value
    art_b = {
        **stored_b,
        "workspace_path": "staging/camera-api",
        "kind": "executable",
        "artifact_origin": "build-output",
    }
    art_b["canonical_identity"] = canonical_artifact_identity(SNAPSHOT, "build-unit-2", art_b).value
    assert art_a["canonical_identity"] != art_b["canonical_identity"]
    assert art_a["sha256"] == art_b["sha256"]

    language = run_root / "data" / "jobs" / "job_language_build" / "accepted-builds.json"
    atomic_json(language, {
        "schema": "appsec-review/language-build-handoff/2",
        "source_fingerprint": SNAPSHOT,
        "receipts": [
            {
                "build_unit_id": "build-unit-1",
                "terminal_status": "SUCCEEDED",
                "image": {"image_id": BUILD_IMAGE_A, "image_tag": "accepted/cpp:1", "user": "10001:10001"},
                "artifacts": [art_a],
            },
            {
                "build_unit_id": "build-unit-2",
                "terminal_status": "SUCCEEDED",
                "image": {"image_id": BUILD_IMAGE_B, "image_tag": "accepted/cpp:2", "user": "10001:10001"},
                "artifacts": [art_b],
            },
        ],
    })
    lang_ref = {"path": language.relative_to(run_root).as_posix(), "sha256": file_sha256(language), "size_bytes": language.stat().st_size}
    lang_handoff = language.parent / "handoff.json"
    write_fixture_handoff(run_root, lang_handoff, {
        "status": "ACCEPTED",
        "job_id": "job_language_build",
        "outputs": {"acceptance.publish_handoff": {"artifact": lang_ref}},
        "artifacts": [lang_ref],
    })
    atomic_json(language.parent / "latest.json", {
        "handoff_path": lang_handoff.relative_to(run_root).as_posix(),
        "handoff_sha256": file_sha256(lang_handoff),
    })
    from appsec_review.jobs.job_language_build import load_accepted_language_build
    language_sha = load_accepted_language_build(run_root)["language_build_handoff_sha256"]

    src_bytes = (FIXTURES / "tiny.c").read_bytes()
    src_stored = put_bytes(run_root, src_bytes)
    src_path_rel = "tests/fixtures/debug_symbols/tiny.c"
    src_id = LogicalIdentity.derive(
        EntityKind.SOURCE_FILE, SNAPSHOT, {"path": src_path_rel, "sha256": src_stored["sha256"]},
    )
    src_db = run_root / "jobs" / "job_target_catalog" / "default" / "attempt_0001" / "out" / "source_files" / "source.sqlite"
    sb = IndexBuilder(src_db, name="source", fingerprint="b" * 64, target_snapshot=SNAPSHOT, shard_id="catalog-source")
    sb.add_entity(EntityRecord(
        src_id, src_path_rel, "tiny.c", src_bytes.decode("utf-8"),
        {"path": src_path_rel, "sha256": src_stored["sha256"]},
        SourceLocation(SNAPSHOT, src_path_rel, src_stored["sha256"], 0, len(src_bytes), 1, 8, 1, 1, {}, "inventory-exact", 1.0),
    ))
    sb.add_coverage("fixture", "complete")
    src_sha = sb.build()
    (run_root / "jobs" / "job_target_catalog" / "default" / "current").symlink_to("attempt_0001")

    cat_db = run_root / "jobs" / "job_artifact_indexing" / "default" / "attempt_0001" / "out" / "artifact_catalog" / "artifacts.sqlite"
    cb = IndexBuilder(cat_db, name="artifacts", fingerprint="c" * 64, target_snapshot=SNAPSHOT, shard_id="catalog-artifacts")
    for item in (art_a, art_b):
        cb.add_entity(EntityRecord(LogicalIdentity.parse(item["canonical_identity"]), item["sha256"], item["workspace_path"], "", item))
    cb.add_coverage("fixture", "complete")
    cat_sha = cb.build()

    manifest_path = run_root / "data" / "indices" / "manifests" / "artifacts.json"
    write_manifest(
        manifest_path,
        run_id=RUN_ID,
        target_snapshot=SNAPSHOT,
        target_root=tmp_path,
        indexes=[
            IndexIdentity("source", INDEX_SCHEMA, src_sha, "b" * 64, src_db.relative_to(run_root).as_posix(), {"job": "job_target_catalog"}, (), "catalog-source"),
            IndexIdentity("artifacts", INDEX_SCHEMA, cat_sha, "c" * 64, cat_db.relative_to(run_root).as_posix(), {"job": "job_artifact_indexing"}, (), "catalog-artifacts"),
        ],
    )
    man_ref = {"path": manifest_path.relative_to(run_root).as_posix(), "sha256": file_sha256(manifest_path), "size_bytes": manifest_path.stat().st_size}
    summary = run_root / "data" / "jobs" / "job_artifact_indexing" / "accepted-index.json"
    atomic_json(summary, {
        "schema": "appsec-review/artifact-indexing/1",
        "source_fingerprint": SNAPSHOT,
        "target_artifacts": [],
        "gaps": [],
        "language_build_handoff_sha256": language_sha,
        "index_manifest": man_ref,
    })
    sum_ref = {"path": summary.relative_to(run_root).as_posix(), "sha256": file_sha256(summary), "size_bytes": summary.stat().st_size}
    art_handoff = summary.parent / "handoff.json"
    write_fixture_handoff(run_root, art_handoff, {
        "status": "ACCEPTED",
        "job_id": "job_artifact_indexing",
        "outputs": {"acceptance.publish_handoff": {"artifact": sum_ref, "index_manifest": man_ref}},
        "artifacts": [sum_ref, man_ref],
    })
    atomic_json(summary.parent / "latest.json", {
        "handoff_path": art_handoff.relative_to(run_root).as_posix(),
        "handoff_sha256": file_sha256(art_handoff),
    })

    settings = parse_debug_symbol_settings({"compiler_target": "clang"})
    job_cfg = JobConfig("job_debug_symbol_indexing", "debug_symbol_indexing", 1, None, settings, {
        step: StepConfig(step, 1, {}, {task: TaskConfig(task, 1, {}) for task in tasks})
        for step, tasks in _TOPOLOGY.items()
    })
    attempt_root = run_root / "jobs" / job_cfg.job_id / "default" / "attempt_0001"
    attempt_root.mkdir(parents=True, exist_ok=True)
    ctx = JobContext(
        RUN_ID, "attempt_0001", "test", ROOT, run_root, attempt_root, run_root / "metadata",
        {}, job_cfg, EventLog(attempt_root / "events.jsonl"),
        source_fingerprint=SNAPSHOT, review_policy=config.review_policy,
    )
    return ctx, [art_a, art_b]


@pytest.mark.parametrize("parallel_prefetch", [False, True], ids=["sequential", "parallel-prefetch"])
def test_duplicate_sha256_binaries_reuse_dwarf_container_extraction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, parallel_prefetch: bool,
) -> None:
    ctx, artifacts = _seed_duplicate_binaries(tmp_path)
    engine = _CountingEngine((FIXTURES / "tiny.dwarf.txt").read_bytes())
    monkeypatch.setattr(
        "appsec_review.debug_symbols.readers._tool",
        lambda *_: pytest.fail("production path must not invoke host tool"),
    )

    if parallel_prefetch:
        monkeypatch.setattr(
            "appsec_review.debug_symbols.execution.ContainerExecutor",
            lambda image_catalog, run_root: ContainerExecutor(image_catalog, run_root, runner=engine),
        )
        job = build_job()
    else:
        job = build_job(
            executor_factory=lambda image_catalog, run_root: ContainerExecutor(
                image_catalog, run_root, runner=engine,
            )
        )

    result = job.execute(ctx)
    assert result["failed_units"] == []
    # ContainerExporter (llvm-dwarfdump) ran ONCE for the shared binary SHA-256, not twice!
    assert len(engine.runs) == 1

    ext_out = result["outputs"]["extract.clang_dwarf"]
    assert ext_out["artifact_count"] == 2
    assert ext_out["record_count"] > 0
    assert ext_out["deduplicated_artifact_count"] == 1

    # Seal current symlink and verify load_accepted_debug_symbols validates both artifacts' receipts cleanly.
    atomic_json(ctx.attempt_root / "result.json", result)
    atomic_json(ctx.attempt_root / "status.json", {
        "schema": "appsec-review/instance-status/1",
        "run_id": ctx.run_id,
        "job_id": ctx.config.job_id,
        "instance": "default",
        "attempt_id": ctx.attempt_id,
        "source_fingerprint": ctx.source_fingerprint,
        "terminal_status": result["status"],
    })
    (ctx.attempt_root.parent / "current").symlink_to(ctx.attempt_root.name)

    accepted = load_accepted_debug_symbols(ctx.run_root)
    assert accepted["artifact_count"] == 2
    shard_rel = ext_out["indexes"][0]["relative_path"]
    with sqlite3.connect(ctx.run_root / shard_rel) as db:
        indexed_artifacts = {
            row[0] for row in db.execute("SELECT DISTINCT artifact_identity FROM debug_symbol_records").fetchall()
        }
        covered_artifacts = {row[0] for row in db.execute("SELECT area FROM coverage").fetchall()}
    expected_ids = {item["canonical_identity"] for item in artifacts}
    assert covered_artifacts == expected_ids
    # The records of identical bytes are stored once, and the other binary names the one that holds them.
    [indexed] = indexed_artifacts
    [twin] = expected_ids - {indexed}
    refs = json.loads((ctx.run_root / ext_out["artifact"]["path"]).read_text(encoding="utf-8"))["artifacts"]
    assert {item["artifact_identity"]: item.get("deduplicated_of") for item in refs} == {indexed: None, twin: indexed}


def test_corrupted_duplicate_binary_still_fails_integrity_verification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    ctx, _ = _seed_duplicate_binaries(tmp_path, corrupt_second=True)
    engine = _CountingEngine((FIXTURES / "tiny.dwarf.txt").read_bytes())
    job = build_job(
        executor_factory=lambda image_catalog, run_root: ContainerExecutor(
            image_catalog, run_root, runner=engine,
        )
    )
    result = job.execute(ctx)
    assert result["failed_units"] == ["extract.clang_dwarf"]
    assert "acceptance.publish_handoff" not in result["outputs"]
    assert "FrameworkIntegrityError" in ctx.events.path.read_text(encoding="utf-8")
