"""Focused unit regressions for Wave-2 Stream 5 producer fixes:
1. job_post_build_security_assessment 1st-party action priority before third_party/vendor/extern.
2. owasp_workbench output-cap obligation bounds, output-dimension split-retry, verify_workers=10,
   and Python ASVS span binding / non-secret token identifier redaction.
3. job_independent_review_club construct-label gate on IaC/config areas, source_span pre-seeding,
   zero stale retryable=true gaps on reconcile rescue, per-area construct/DFD memoization, and
   shutdown_copilot_worker_pool on run completion.
4. job_evidence_collection Semgrep/OpenGrep third_party/vendor/extern exclusion and
   job_debug_symbol_indexing resource / .zip data-archive filtering out of extract.clang_dwarf.
5. job_target_analysis_plan & job_codeql_analysis interpreted parent-to-child directory subsumption
   (3 -> 1) and single-invocation batched CodeQL database run-queries with per-query fallback.
"""

from __future__ import annotations

import argparse
from copy import deepcopy
from dataclasses import replace
import hashlib
from hashlib import sha256
import json
from pathlib import Path
import random
import shutil
import threading
import tomllib
from types import SimpleNamespace
from typing import Any, Mapping

import pytest

from appsec_review.codeql.runtime import (
    graph_export_arguments,
    load_graph_exports,
)
from appsec_review.config import load_config
from appsec_review.config.independent_club import (
    IndependentClubSettings,
    parse_independent_club_settings,
)
from appsec_review.config.owasp import OwaspSettings
from appsec_review.debug_symbols.contract import Extraction
from appsec_review.graph import contract as graph_contract
from appsec_review.inference import ModelResult, ReviewModelRequest
from appsec_review.inference.wire_codec import encode_request_for_wire
from appsec_review.interchange import GapCode
from appsec_review.jobs.job_codeql_analysis import batch_export, job as codeql_job
from appsec_review.jobs.job_codeql_analysis.planning import build_codeql_plan
from appsec_review.jobs.job_debug_symbol_indexing import job as dsi_job
from appsec_review.jobs.job_evidence_collection import job as ec_job
from appsec_review.jobs.job_evidence_collection.adapters import (
    ADAPTERS,
    SEMGREP_VENDOR_EXCLUDE_ARGS,
    ScanCatalog,
    semgrep_unscanned_inputs,
)
from appsec_review.jobs.job_evidence_collection.evidence import (
    build_envelope,
    corroborate_sast_records,
)
from appsec_review.jobs.job_independent_review_club import manager as club_manager_mod
from appsec_review.jobs.job_independent_review_club.dissection_scope import (
    assemble_dissection_board,
)
from appsec_review.jobs.job_independent_review_club.job import open_club_retrieval_core
from appsec_review.jobs.job_independent_review_club.manager import (
    CLUB_SCHEMA_DIRECTORY,
    ClubManager,
    ClubSchemaSet,
    _make_reconciliation_expander,
    lookup_sast_blind_area_constructs,
    lookup_sast_blind_area_source_spans,
    lookup_sast_blind_dfd_peer_entities,
)
from appsec_review.jobs.job_owasp_control_assessment.job import (
    DEFAULT_VERIFY_MAX_WORKERS,
    REDUCED_VERIFY_MAX_WORKERS,
)
from appsec_review.jobs.job_post_build_security_assessment.assessment import (
    GUIDANCE_IDENTITY,
    INFERENCE_RESPONSE_SCHEMA,
    PostBuildBounds,
    action_priority_ranks,
    bound_inference_prompt,
)
from appsec_review.jobs.job_post_build_security_assessment.job import (
    _compact_inference_request,
)
from appsec_review.jobs.job_security_tagging.crosswalk import load_crosswalk
from appsec_review.jobs.job_security_tagging.taxonomy import load_vocabulary
from appsec_review.jobs.job_target_analysis_plan.planning import (
    deterministic_plan,
    subsume_interpreted_scopes,
    summarize_catalog,
)
from appsec_review.owasp_workbench import (
    assessment as owasp_assessment,
    batching as owasp_batching,
    engine as owasp_engine,
    evidence as owasp_evidence,
    obligations as owasp_obligations,
)
from appsec_review.owasp_workbench.assessment import (
    TURN_SCHEMA,
    _effective_max_obligations_per_part,
    investigate,
    prepare_guidance,
)
from appsec_review.owasp_workbench.engine import build_finding_packages, review_batches
from appsec_review.owasp_workbench.obligations import PROCEDURES, instantiate
from appsec_review.provenance import json_selector, retain_native_output, select_native
from appsec_review.retrieval import (
    INDEX_SCHEMA,
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RetrievalCore,
    SourceLocation,
    index_fingerprint,
    write_manifest,
)
from appsec_review.review.labels import LabelTable
from appsec_review.review.scope import Component, SourceFile
from appsec_review.storage import canonical_json
from appsec_review.storage.shared import put_bytes

REPO_ROOT = Path(__file__).resolve().parents[2]
SNAPSHOT = "9" * 64


# ---------------------------------------------------------------------------
# 1. job_post_build_security_assessment: 1st-party priority over 3rd-party
# ---------------------------------------------------------------------------


def test_post_build_compaction_retains_first_party_link_and_compile_before_third_party() -> None:
    def _compile_act(idx: int, src_rel: str, out_obj: str, *, extra_argv: list[str] | None = None) -> dict[str, Any]:
        aid = hashlib.sha256(f"act:{idx}:{src_rel}".encode("utf-8")).hexdigest()
        obj_id = hashlib.sha256(f"obj:{out_obj}".encode("utf-8")).hexdigest()
        return {
            "build_action_id": aid,
            "compile_unit_id": hashlib.sha256(f"cu:{src_rel}".encode("utf-8")).hexdigest(),
            "classification": "compiler",
            "toolchain": {"executable": "clang++"},
            "argv": ["/usr/bin/clang++", *(extra_argv or []), "-O2", "-g", "-c", src_rel, "-o", out_obj],
            "declared_inputs": [f"<run>/source/{src_rel}", out_obj],
            "outputs": [out_obj],
            "linked_artifact_ids": [obj_id],
            "output_hashes": {obj_id: hashlib.sha256(out_obj.encode("utf-8")).hexdigest()},
        }

    actions: list[dict[str, Any]] = []
    # 0..11: 12 leading third_party / vendor / extern compile actions
    vendor_Compile_paths = [
        "third_party/cjson/cJSON.c",
        *(f"third_party/bzip2/bz_{i}.c" for i in range(7)),
        "vendor/lz4/lib/lz4.c",
        "extern/lz4/lib/xxhash.c",
        "third-party/zlib/adler32.c",
        "external/zlib/crc32.c",
    ]
    for i, path in enumerate(vendor_Compile_paths):
        actions.append(_compile_act(i, path, f"CMakeFiles/3p.dir/{path}.o"))

    # 12..35: 24 first-party compile actions (even with -I/workspace/third_party/... flags!)
    fp_compile_ids: list[str] = []
    for i in range(24):
        act = _compile_act(
            12 + i,
            f"src/module_{i:02d}.cpp",
            f"CMakeFiles/smoke_server.dir/src/module_{i:02d}.cpp.o",
            extra_argv=["-I/workspace/third_party/zlib", "-I/workspace/third_party/cjson"],
        )
        fp_compile_ids.append(act["build_action_id"])
        actions.append(act)

    # 36..43: 8 third-party archiver + ranlib post_link actions
    tp_link_ids: list[str] = []
    for lib_idx, lib_name in enumerate(("libsmoke_zlib.a", "libsmoke_cjson.a", "libsmoke_bz2.a", "libsmoke_lz4.a")):
        ar_aid = hashlib.sha256(f"ar:{lib_name}".encode("utf-8")).hexdigest()
        lib_art_id = hashlib.sha256(f"art:{lib_name}".encode("utf-8")).hexdigest()
        obj_path = f"CMakeFiles/3p.dir/{vendor_Compile_paths[lib_idx]}.o"
        obj_art_id = hashlib.sha256(f"obj:{obj_path}".encode("utf-8")).hexdigest()
        actions.append({
            "build_action_id": ar_aid,
            "classification": "archiver",
            "toolchain": {"executable": "ar"},
            "argv": ["/usr/bin/ar", "qc", lib_name, obj_path],
            "declared_inputs": [obj_path],
            "input_artifact_ids": [obj_art_id],
            "linked_artifact_ids": [lib_art_id],
            "outputs": [lib_name],
            "output_hashes": {lib_art_id: hashlib.sha256(lib_name.encode("utf-8")).hexdigest()},
        })
        rl_aid = hashlib.sha256(f"ranlib:{lib_name}".encode("utf-8")).hexdigest()
        actions.append({
            "build_action_id": rl_aid,
            "classification": "post_link",
            "toolchain": {"executable": "ranlib"},
            "argv": ["/usr/bin/ranlib", lib_name],
            "declared_inputs": [lib_name],
            "input_artifact_ids": [lib_art_id],
            "linked_artifact_ids": [],
            "outputs": [],
            "output_hashes": {},
        })
        tp_link_ids.extend([ar_aid, rl_aid])

    # 44..54: 11 first-party link/archiver/post_link actions (linking 1P .o + 3P libsmoke_cjson.a)
    fp_link_ids: list[str] = []
    cjson_art_id = hashlib.sha256(b"art:libsmoke_cjson.a").hexdigest()
    for i in range(11):
        ld_aid = hashlib.sha256(f"ld:exe_{i:02d}".encode("utf-8")).hexdigest()
        fp_obj = f"CMakeFiles/smoke_server.dir/src/module_{i:02d}.cpp.o"
        fp_obj_id = hashlib.sha256(f"obj:{fp_obj}".encode("utf-8")).hexdigest()
        exe_id = hashlib.sha256(f"exe:{i:02d}".encode("utf-8")).hexdigest()
        actions.append({
            "build_action_id": ld_aid,
            "classification": "linker_driver",
            "toolchain": {"executable": "clang++"},
            "argv": ["/usr/bin/clang++", "-O2", fp_obj, "libsmoke_cjson.a", "-o", f"bin_{i:02d}"],
            "declared_inputs": [fp_obj, "libsmoke_cjson.a"],
            "input_artifact_ids": [fp_obj_id, cjson_art_id],
            "linked_artifact_ids": [exe_id],
            "outputs": [f"bin_{i:02d}"],
            "output_hashes": {exe_id: hashlib.sha256(f"sha:exe:{i:02d}".encode("utf-8")).hexdigest()},
        })
        fp_link_ids.append(ld_aid)

    # 55..69: 15 trailing third_party/zlib compile actions
    for i in range(15):
        actions.append(_compile_act(55 + i, f"third_party/zlib/z_{i:02d}.c", f"CMakeFiles/zlib.dir/third_party/zlib/z_{i:02d}.c.o"))

    assert len(actions) == 70
    ranks = action_priority_ranks(actions)
    assert all(ranks[idx][0] == 1 for idx in range(0, 12))
    assert all(ranks[idx][0] == 0 for idx in range(12, 36))
    assert all(ranks[idx][0] == 1 for idx in range(36, 44))
    assert all(ranks[idx][0] == 0 for idx in range(44, 55))
    assert all(ranks[idx][0] == 1 for idx in range(55, 70))

    # Bound to 35 (= 11 1P links + 24 1P compiles): retains 100% of 1st-party actions and 0 3rd-party
    bounded_35 = bound_inference_prompt(
        {
            "schema": "appsec-review/build-security-inference-request/1",
            "guidance": GUIDANCE_IDENTITY,
            "response_schema": INFERENCE_RESPONSE_SCHEMA,
            "case_id": "p-44986a401d00",
            "topology": {"actions": 70, "artifacts": 0},
            "actions": actions,
            "artifacts": [],
            "deterministic_results": [],
            "coverage_gaps": [],
        },
        PostBuildBounds(max_prompt_actions=35),
    )
    assert [a["build_action_id"] for a in bounded_35["actions"]] == [*fp_link_ids, *fp_compile_ids]

    # Byte compaction down to Tier 3 (actions=24/70): all 11 1P links + first 13 1P compiles, 0 3P!
    heavy_checks = [
        {
            "check_id": "gnu.stack_protector",
            "scope": f"cu-{i:04d}",
            "status": "UNKNOWN",
            "evidence": [fp_compile_ids[i % len(fp_compile_ids)]],
        }
        for i in range(420)
    ]
    compacted, _ = _compact_inference_request(
        {
            "schema": "appsec-review/build-security-inference-request/1",
            "guidance": GUIDANCE_IDENTITY,
            "response_schema": INFERENCE_RESPONSE_SCHEMA,
            "case_id": "p-44986a401d00",
            "topology": {"actions": 70, "artifacts": 0},
            "actions": actions,
            "artifacts": [],
            "deterministic_results": heavy_checks,
            "coverage_gaps": [f"gap-{i}" for i in range(30)],
        },
        24_000 * 4,
    )
    submitted_ids = [a["build_action_id"] for a in compacted["actions"]]
    assert len(submitted_ids) == 24
    assert submitted_ids == [*fp_link_ids, *fp_compile_ids[:13]]
    assert set(submitted_ids).isdisjoint(tp_link_ids)


# ---------------------------------------------------------------------------
# 2. owasp_workbench & job_owasp_control_assessment (ANOM-004, BN-08, BN-10)
# ---------------------------------------------------------------------------


def _make_owasp_boundary(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    sources: Mapping[str, str],
    *,
    languages: Mapping[str, str],
    max_source_lines: int = 800,
) -> SimpleNamespace:
    snapshot = "target-sha256:" + "a" * 64
    run_id = "2026-12-17-0002"
    component = Component("component:0001", ".", "asr:component:" + "b" * 64)
    rows: list[dict[str, Any]] = []
    entities: dict[str, dict[str, Any]] = {}
    files: list[SourceFile] = []
    encoded = {path: content.encode("utf-8") for path, content in sources.items()}
    for path, raw in sorted(encoded.items()):
        file_sha = sha256(raw).hexdigest()
        identity = LogicalIdentity.derive(EntityKind.SOURCE_FILE, snapshot, {"path": path, "sha": file_sha}).value
        lang = languages[path]
        catalog_end_line = max(1, len(raw.splitlines())) if raw else 1
        location = {
            "path": path,
            "file_sha256": file_sha,
            "start_byte": 0,
            "end_byte": len(raw),
            "start_line": 1,
            "end_line": catalog_end_line,
            "producer_location": None,
        }
        row = {
            "identity": identity,
            "kind": "source_file",
            "index": "source",
            "shard_id": "default",
            "payload": {"language": lang},
            "location": location,
        }
        rows.append(row)
        entities[identity] = row
        files.append(SourceFile(path, identity, lang))

    comp_row = {
        "identity": component.identity,
        "kind": "component",
        "index": "components",
        "shard_id": "default",
        "payload": {"root": ".", "component_id": component.component_id},
        "location": None,
    }
    rows.append(comp_row)
    entities[component.identity] = comp_row
    shards = tuple(
        {"name": name, "shard_id": "default", "sha256": "c" * 64, "producer": {"job": "job_target_catalog"}}
        for name in ("source", "analysis", "components")
    )

    def indexed(selected_shards: Any, *, kinds: Any = (), limit: int = 1000) -> Any:
        allowed = {(item["name"], str(item.get("shard_id", "default"))) for item in selected_shards}
        matched = [
            row
            for row in rows
            if (row["index"], str(row.get("shard_id", "default"))) in allowed and (not kinds or row["kind"] in kinds)
        ]
        matched.sort(key=lambda row: (row["index"], str(row.get("shard_id", "default")), row["identity"]))
        return iter(matched[:limit])

    scope = SimpleNamespace(
        run_id=run_id,
        run_root=tmp_path,
        manifest_sha256="d" * 64,
        target_snapshot=snapshot,
        components=(component,),
        build_units=(),
        shards=shards,
        source_files=tuple(files),
        store=SimpleNamespace(entities=indexed),
        verify=lambda: None,
        manifest_path=tmp_path / "manifest.json",
    )
    core = SimpleNamespace(
        run_id=run_id,
        run_root=tmp_path,
        target_root=tmp_path / "target",
        manifest_sha256=scope.manifest_sha256,
        manifest={"target_snapshot": snapshot},
    )
    resolver = owasp_evidence.EvidenceResolver(core, scope, max_source_lines=max_source_lines)
    monkeypatch.setattr(resolver, "_entity", lambda identity: deepcopy(entities[identity]))
    monkeypatch.setattr(
        owasp_evidence,
        "read_source_bytes",
        lambda run_root, target_root, *, target_snapshot, path, sha256, native, limit: encoded[path],
    )
    return SimpleNamespace(resolver=resolver, files=files, component=component, scope=scope, run_id=run_id, snapshot=snapshot)


def test_owasp_independent_reviewer_output_cap_bounds_and_verify_workers_concurrency(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = load_config(REPO_ROOT / "appsec-review.toml", profile="copilot-prod-hybrid", overlay="")
    typed: OwaspSettings = replace(config.job("job_owasp_control_assessment").typed_settings, max_obligations_per_part=16)

    prof_32k = {
        "provider": "copilot-sdk",
        "model": "gpt-5.6-luna",
        "reasoning": "medium",
        "max_input_tokens": 200_000,
        "max_output_tokens": 32_768,
    }
    assert _effective_max_obligations_per_part(prof_32k, typed, role="independent_reviewer", persona="api_web") == 5
    assert _effective_max_obligations_per_part(prof_32k, typed, role="independent_reviewer", persona="general") <= 9
    assert _effective_max_obligations_per_part(prof_32k, typed, role="control_assessor", persona="api_web") == 8

    gemini_high_32k = {
        "provider": "copilot-sdk",
        "model": "gemini-4-neon",
        "reasoning": "high",
        "max_input_tokens": 200_000,
        "max_output_tokens": 32_768,
    }
    assert _effective_max_obligations_per_part(gemini_high_32k, typed, role="independent_reviewer", persona="api_web") == 1

    assert DEFAULT_VERIFY_MAX_WORKERS == 10
    assert REDUCED_VERIFY_MAX_WORKERS == 4

    barrier_lock = threading.Lock()
    active = 0
    peak = 0
    ready = threading.Event()

    def _work(item: dict[str, Any]) -> dict[str, Any]:
        nonlocal active, peak
        with barrier_lock:
            active += 1
            if active > peak:
                peak = active
            if active >= 10:
                ready.set()
        ready.wait(timeout=0.15)
        with barrier_lock:
            active -= 1
        return item

    monkeypatch.delenv("APPSEC_REVIEW_REDUCED_CONCURRENCY", raising=False)
    items = [{"batch_id": f"b-{i:02d}"} for i in range(12)]
    out = review_batches(items, reviewer=_work, max_workers=10, use_worker_scope=False)
    assert len(out) == 12
    assert peak == 10

    peak = 0
    ready.clear()
    monkeypatch.setenv("APPSEC_REVIEW_REDUCED_CONCURRENCY", "1")
    review_batches(items, reviewer=_work, max_workers=10, use_worker_scope=False)
    assert peak <= 4


def test_owasp_investigate_splits_and_retries_on_output_token_cap_exceeded(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr("appsec_review.storage.atomic.os.fsync", lambda _fd: None)
    monkeypatch.setattr("appsec_review.observability.events.os.fsync", lambda _fd: None)

    config = load_config(REPO_ROOT / "appsec-review.toml", profile="copilot-prod-hybrid", overlay="")
    typed: OwaspSettings = config.job("job_owasp_control_assessment").typed_settings
    fn_blocks = [
        f"def query_fn_{idx:02d}(db, user_id):\n"
        f"    return db.execute('SELECT col_{idx:02d} FROM items WHERE id = ' + user_id)\n"
        for idx in range(8)
    ]
    boundary = _make_owasp_boundary(
        monkeypatch,
        tmp_path,
        {"app/queries.py": "\n".join(fn_blocks)},
        languages={"app/queries.py": "Python"},
        max_source_lines=typed.max_source_lines,
    )
    selected, gaps = owasp_evidence.component_evidence(boundary.resolver, "component:0001", boundary.files, typed)
    assert gaps == []

    rule = next(item for item in PROCEDURES if item.control == "V1.2.4" and item.language == "python")
    control_identity = f"{rule.family}:{rule.version}:{rule.control}"
    comp_ref = boundary.resolver.materialize(boundary.component.identity, component_id="component:0001")["reference"]
    row = {
        "row_id": "row-sql-08",
        "target_id": boundary.snapshot,
        "project_id": "proj-1",
        "component_id": "component:0001",
        "run_id": boundary.run_id,
        "standard": "ASVS",
        "version": "5.0.0",
        "profile": "L2",
        "control_identity": control_identity,
        "control_id": "V1.2.4",
        "evidence_mode": "static_source",
        "required_tools": ["find", "read_excerpt"],
    }
    control = {
        "control_identity": control_identity,
        "family": "ASVS",
        "id": "V1.2.4",
        "version": "5.0.0",
        "title": "SQL Injection Prevention",
        "text": rule.control_text,
    }
    batch = {
        "batch_id": "batch-sql-08",
        "fingerprint": "7" * 64,
        "row_ids": [row["row_id"]],
        "required_tools": ["find", "read_excerpt"],
        "assignment": {"role": "control_assessor", "persona": "api_web"},
    }
    packages = list(
        build_finding_packages(
            batch,
            [row],
            [control],
            [{"component_id": "component:0001", "roles": ["application_api_server"], "evidence": [comp_ref], "limitations": []}],
            selected,
            retrieval_manifest={"sha256": boundary.scope.manifest_sha256},
            assessment_mode="assessment",
            max_subjects=typed.max_subjects_per_control,
            max_evidence=typed.max_evidence_per_component,
            max_evidence_bytes=200_000,
        )
    )
    guidance = prepare_guidance(REPO_ROOT, tmp_path, batch, typed.review_flow)
    for pkg in packages:
        pkg["guidance"] = guidance["independent_reviewer"]
        pkg["guidance_by_role"] = guidance

    reviewer_profile = {
        "provider": "copilot-sdk",
        "model": "gpt-5.6-luna",
        "reasoning": "medium",
        "max_input_tokens": 200_000,
        "max_output_tokens": 32_768,
        "timeout_seconds": 60,
        "retries": 1,
    }
    observed_part_sizes: list[int] = []

    def _infer_split_on_output_cap(request: Any, *, timeout_seconds: int = 60) -> ModelResult:
        wire_req, codec = encode_request_for_wire(request)
        n_obs = sum(len(wpkg["proof_obligations"]) for wpkg in wire_req.task_input["packages"])
        observed_part_sizes.append(n_obs)
        wire_rows = []
        for wpkg in wire_req.task_input["packages"]:
            obl_items = [
                {
                    "obligation_id": wob["obligation_id"],
                    "outcome": "not_satisfied",
                    "rationale": "Confirmed SQL string concatenation.",
                    "supporting": [],
                    "contradictory": list(wob["decisive_evidence_ids"])[:1],
                    "assumptions": [],
                    "evidence_requests": [],
                    "hypotheses": [{"mechanism": "sql_concat", "severity": "high", "ship_blocking": True}],
                    "limitations": [],
                }
                for wob in wpkg["proof_obligations"]
            ]
            wire_rows.append({"row_id": wpkg["row_id"], "obligations": obl_items})
        wire_proposal = {"schema": TURN_SCHEMA, "action": "final", "results": wire_rows}
        proposal = codec.reconstitute(wire_proposal)
        # Breach 32,768 output cap whenever part has > 2 obligations (8 -> 4 -> 2)
        out_tokens = 36_898 if n_obs > 2 else 12_000
        return ModelResult(
            proposal,
            input_tokens=2000,
            output_tokens=out_tokens,
            cache_tokens=0,
            raw_response=json.dumps(wire_proposal),
            served_provider=request.provider,
            served_model=request.model,
        )

    outcome = investigate(
        repository_root=REPO_ROOT,
        run_root=tmp_path,
        batch=batch,
        packages=packages,
        role="independent_reviewer",
        profile=reviewer_profile,
        settings=typed,
        resolver=boundary.resolver,
        infer=_infer_split_on_output_cap,
        unit_id="verification.independent_review",
    )
    assert outcome["status"] == "succeeded"
    assert observed_part_sizes[0] <= 5
    assert sum(size for size in observed_part_sizes if size <= 2) == 8
    merged_obs = outcome["proposal"]["results"][0]["obligations"]
    assert len(merged_obs) == 8
    assert all(ob["outcome"] == "not_satisfied" for ob in merged_obs)

    # Single-obligation (N == 1) output-cap breach stops cleanly without looping
    single_pkg = deepcopy(packages)
    single_pkg[0]["proof_obligations"] = single_pkg[0]["proof_obligations"][:1]
    single_calls = 0

    def _always_over_cap(request: Any, *, timeout_seconds: int = 60) -> ModelResult:
        nonlocal single_calls
        single_calls += 1
        wire_req, codec = encode_request_for_wire(request)
        wpkg = wire_req.task_input["packages"][0]
        wob = wpkg["proof_obligations"][0]
        wire_proposal = {
            "schema": TURN_SCHEMA,
            "action": "final",
            "results": [{
                "row_id": wpkg["row_id"],
                "obligations": [{
                    "obligation_id": wob["obligation_id"],
                    "outcome": "not_satisfied",
                    "rationale": "Over cap.",
                    "supporting": [],
                    "contradictory": list(wob["decisive_evidence_ids"])[:1],
                    "assumptions": [],
                    "evidence_requests": [],
                    "hypotheses": [{"mechanism": "sql_concat", "severity": "high", "ship_blocking": True}],
                    "limitations": [],
                }],
            }],
        }
        return ModelResult(
            codec.reconstitute(wire_proposal),
            input_tokens=1000,
            output_tokens=40_000,
            cache_tokens=0,
            raw_response=json.dumps(wire_proposal),
            served_provider=request.provider,
            served_model=request.model,
        )

    single_outcome = investigate(
        repository_root=REPO_ROOT,
        run_root=tmp_path,
        batch=batch,
        packages=single_pkg,
        role="independent_reviewer",
        profile=reviewer_profile,
        settings=typed,
        resolver=boundary.resolver,
        infer=_always_over_cap,
        unit_id="verification.independent_review",
    )
    assert single_calls == 1
    assert single_outcome["status"] == "model_token_cap"
    assert single_outcome["proposal"] is None


def test_owasp_python_asvs_span_binding_and_token_identifier_redaction(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    identity_py = (
        "from flask import Flask, request\n"
        "app = Flask(__name__)\n"
        "codes, tokens = {}, {}\n"
        "\n"
        "def issue_session(row, data, access):\n"
        "    ticket_token = row['ticket_token']\n"
        "    _provider_token = data.get('provider_token')\n"
        "    meta = {\n"
        "        'authorization_endpoint': 'https://idp.example.test/oauth/authorize',\n"
        "        'token_type': 'Bearer',\n"
        "        'access_token': access,\n"
        "        'ticket_token': ticket_token,\n"
        "    }\n"
        "    return meta\n"
        "\n"
        "@app.route('/users')\n"
        "def lookup_user(db):\n"
        "    uid = request.args.get('id', '')\n"
        "    return db.execute('SELECT * FROM users WHERE id = ' + uid)\n\n"
    )
    redacted_text, changed = owasp_evidence.redact(identity_py)
    assert changed is False
    assert redacted_text == identity_py

    # Genuine hardcoded secrets must still redact
    _, secret_changed = owasp_evidence.redact('API_KEY = "sk-live-9876543210abcdef9876543210"\n')
    assert secret_changed is True

    config = load_config(REPO_ROOT / "appsec-review.toml", profile="copilot-prod-hybrid", overlay="")
    typed: OwaspSettings = config.job("job_owasp_control_assessment").typed_settings
    boundary = _make_owasp_boundary(
        monkeypatch,
        tmp_path,
        {"app/identity.py": identity_py, "app/__init__.py": ""},
        languages={"app/identity.py": "Python", "app/__init__.py": "Python"},
        max_source_lines=typed.max_source_lines,
    )
    selected, gaps = owasp_evidence.component_evidence(boundary.resolver, "component:0001", boundary.files, typed)
    assert all("app/identity.py" not in g for g in gaps)
    id_ev = next(ev for ev in selected if ev["reference"]["locator"].get("path") == "app/identity.py")
    assert id_ev["redaction"]["applied"] is False
    # Zero-byte __init__.py also materializes cleanly without raising span bounds errors
    empty_id = next(f.identity for f in boundary.files if f.path == "app/__init__.py")
    init_ev = boundary.resolver.materialize(empty_id, component_id="component:0001")
    assert init_ev["reference"]["locator"]["path"] == "app/__init__.py"

    sql_rule = next(item for item in PROCEDURES if item.control == "V1.2.4" and item.language == "python")
    obligations = instantiate(
        {"family": sql_rule.family, "version": sql_rule.version, "id": sql_rule.control},
        {
            "row_id": "row-identity-sql",
            "control_identity": f"{sql_rule.family}:{sql_rule.version}:{sql_rule.control}",
            "component_id": "component:0001",
            "run_id": boundary.run_id,
            "target_id": boundary.snapshot,
        },
        selected,
        max_subjects=16,
    )
    assert any(ob["supported"] is True for ob in obligations)


# ---------------------------------------------------------------------------
# 3. job_independent_review_club (ANOM-006, ANOM-007, BN-12, ANOM-005)
# ---------------------------------------------------------------------------


def _load_club_settings(*, teams: int = 1, max_areas: int = 1, bounces: int = 0) -> IndependentClubSettings:
    base_raw = tomllib.loads((REPO_ROOT / "appsec-review.toml").read_text(encoding="utf-8"))[
        "jobs"
    ]["job_independent_review_club"]["settings"]
    hybrid_raw = tomllib.loads(
        (REPO_ROOT / "profiles" / "copilot-prod-hybrid.toml").read_text(encoding="utf-8")
    )["jobs"]["job_independent_review_club"]["settings"]
    merged_raw = {
        **base_raw,
        **hybrid_raw,
        "coordination": {**base_raw.get("coordination", {}), **hybrid_raw.get("coordination", {})},
        "concurrency": {**base_raw.get("concurrency", {}), **hybrid_raw.get("concurrency", {})},
        "models": {**base_raw.get("models", {}), **hybrid_raw.get("models", {})},
        "roles": {**base_raw.get("roles", {}), **hybrid_raw.get("roles", {})},
        "budgets": {**base_raw.get("budgets", {}), **hybrid_raw.get("budgets", {})},
        "deadlines": {**base_raw.get("deadlines", {}), **hybrid_raw.get("deadlines", {})},
    }
    return replace(
        parse_independent_club_settings(merged_raw),
        teams=teams,
        max_areas_per_run=max_areas,
        max_concurrent_inflight_calls=4,
        max_reanalysis_bounces=bounces,
    )


def _seed_club_run(
    run_root: Path,
    *,
    include_source_span: bool = False,
    include_cpp_and_deploy: bool = False,
) -> tuple[RetrievalCore, Any]:
    cfg_dir = run_root / "data" / "configuration"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    resolved_bytes = canonical_json(
        {"jobs": {"job_inference_security_review": {"settings": {"source_dispositions": {}}}}}
    )
    (cfg_dir / "resolved.json").write_bytes(resolved_bytes)
    rsha = hashlib.sha256(resolved_bytes).hexdigest()
    (cfg_dir / "manifest.json").write_bytes(
        canonical_json(
            {
                "schema": "appsec-review/run-configuration/2",
                "resolved": {"path": "resolved.json", "sha256": rsha},
                "resolved_sha256": rsha,
            }
        )
    )
    target_root = run_root.parent / f"target_{run_root.name}"
    target_root.mkdir(parents=True, exist_ok=True)

    src_entities: list[EntityRecord] = []
    analysis_entities: list[EntityRecord] = []
    comp_entities: list[EntityRecord] = []

    if include_cpp_and_deploy:
        files_spec = {
            "src/server.cpp": "int run_server() { return 0; }\n",
            "deploy/k8s/rbac.yaml": "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nrules:\n- verbs: ['*']\n",
        }
    else:
        files_spec = {
            "identity/identity.py": (
                "def sink_op_0(conn, untrusted_0: str):\n"
                "    return conn.execute(f\"SELECT * FROM t_0 WHERE k = '{untrusted_0}'\")\n"
            ),
        }

    for rel_path, body in sorted(files_spec.items()):
        full = target_root / rel_path
        full.parent.mkdir(parents=True, exist_ok=True)
        full.write_text(body, encoding="utf-8")
        raw = body.encode("utf-8")
        fsha = hashlib.sha256(raw).hexdigest()
        loc = SourceLocation(
            SNAPSHOT, rel_path, fsha, 0, max(0, len(raw) - 1), 1, max(1, len(body.splitlines())), 1, 1,
            {"tool": "fixture"}, "exact", 1.0,
        )
        src_entities.append(
            EntityRecord(
                LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": rel_path}),
                rel_path,
                rel_path,
                body,
                {"path": rel_path, "sha256": fsha},
                loc,
            )
        )
        if rel_path.endswith(".py"):
            analysis_entities.append(
                EntityRecord(
                    LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"path": rel_path, "symbol": "sink_op_0"}),
                    "sink_op_0",
                    "sink_op_0",
                    "sink_op_0",
                    {"kind": "function", "scope": {"scope_id": "py:identity"}},
                    loc,
                )
            )
            if include_source_span:
                analysis_entities.append(
                    EntityRecord(
                        LogicalIdentity.derive(EntityKind.SOURCE_SPAN, SNAPSHOT, {"path": rel_path, "line": 2}),
                        f"{rel_path}:2",
                        "sql_sink_span",
                        "conn.execute",
                        {"kind": "source_span", "path": rel_path},
                        loc,
                    )
                )
        elif rel_path.endswith(".cpp"):
            analysis_entities.append(
                EntityRecord(
                    LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"path": rel_path, "symbol": "run_server"}),
                    "run_server",
                    "run_server",
                    "run_server",
                    {"kind": "function", "scope": {"scope_id": "cpp:root"}},
                    loc,
                )
            )
            # Unanchored CMake build_action (location=None)
            analysis_entities.append(
                EntityRecord(
                    LogicalIdentity.derive(EntityKind.BUILD_ACTION, SNAPSHOT, {"action": "cmake-build-root"}),
                    "cmake-build-root",
                    "cmake-build-root",
                    "clang++ -O2 src/server.cpp",
                    {"classification": "compiler", "build_points": ["src/server.cpp"]},
                    None,
                )
            )

    comp_entities.append(
        EntityRecord(
            LogicalIdentity.derive(EntityKind.COMPONENT, SNAPSHOT, {"component_id": "component:0001"}),
            "component:0001",
            "component:0001",
            "component:0001",
            {"component_id": "component:0001", "root": "."},
            None,
        )
    )

    shards: list[IndexIdentity] = []
    idx_dir = run_root / "data" / "indices"
    for name, shard_id, job_name, records in (
        ("source", "source-0", "job_source_indexing", src_entities),
        ("graph", "graph-0", "job_code_graph_index", analysis_entities),
        ("components", "components-0", "job_component_inventory", comp_entities),
    ):
        fp = index_fingerprint(
            name=name,
            target_snapshot=SNAPSHOT,
            producer_artifacts=[{"shard": shard_id}],
            tool_identity={"job": job_name},
            parser_identity="fixture/1",
            normalizer_identity="fixture/1",
            mapping_identity="fixture/1",
        )
        spath = idx_dir / name / f"{shard_id}.sqlite"
        builder = IndexBuilder(spath, name=name, fingerprint=fp, target_snapshot=SNAPSHOT, shard_id=shard_id)
        for rec in records:
            builder.add_entity(rec)
        builder.add_coverage(f"{name}:{shard_id}", "complete", None)
        digest = builder.build()
        shards.append(
            IndexIdentity(
                name,
                INDEX_SCHEMA,
                digest,
                fp,
                spath.relative_to(run_root).as_posix(),
                {"job": job_name},
                (),
                shard_id,
            )
        )

    manifest_path = run_root / "data" / "manifest.json"
    write_manifest(
        manifest_path,
        run_id=run_root.name,
        target_snapshot=SNAPSHOT,
        target_root=target_root,
        indexes=tuple(shards),
    )
    msha = sha256(manifest_path.read_bytes()).hexdigest()
    board = assemble_dissection_board(run_root=run_root, manifest_path=manifest_path, manifest_sha256=msha)
    core = open_club_retrieval_core(
        run_root,
        manifest_path=manifest_path,
        manifest_sha256=msha,
        selection=board.index_selection,
        read_view_sha256=board.read_view_sha256,
    )
    return core, board


def test_club_reconcile_construct_gate_source_span_preseed_and_iac_board_isolation(
    tmp_path: Path,
) -> None:
    schemas = ClubSchemaSet(REPO_ROOT / CLUB_SCHEMA_DIRECTORY)
    expander = _make_reconciliation_expander(schemas, tool_free=True)

    file_eid = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": "deploy/k8s/rbac.yaml"}).value
    sym_eid = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"path": "src/app.py", "symbol": "handle"}).value

    raw_payload = {
        "schema": "appsec-review/club-lead-reconciliation/1",
        "outcome": "propositions_emitted",
        "reconciliation_summary": "Wildcard ClusterRole grants cluster-admin verbs.",
        "propositions": [
            {
                "neutral_predicate": "ClusterRole rules grant wildcard verbs across resources.",
                "security_predicate": "command_injection",
                "cwe_id": "CWE-269",
                "affected_entities": ["A1"],
                "citations": ["A1"],
                "lead_position": "agrees_narrowed",
            }
        ],
        "cross_team_questions": [],
        "followup_requests": [],
    }
    # 0 construct-level labels in LabelTable -> file-only citation A1 is accepted!
    exp_iac = expander(raw_payload, LabelTable({"A1": file_eid}))
    assert exp_iac.errors == []
    assert exp_iac.result["propositions"][0]["affected_entities"] == [file_eid]

    # Construct-level label present (A2) -> file-only citation A1 is still rejected!
    exp_code = expander(raw_payload, LabelTable({"A1": file_eid, "A2": sym_eid}))
    assert any("cites only file-level/indirect labels" in err for err in exp_code.errors)

    # Pure IaC subarea does not inherit unanchored C++ CMake build_action, and source_span pre-seeds cleanly
    core_iac, board_iac = _seed_club_run(tmp_path / "2026-12-17-0001", include_cpp_and_deploy=True)
    try:
        deploy_areas = [a for a in board_iac.board_items if any("deploy/" in p for p in a.source_paths)]
        assert deploy_areas
        for d_area in deploy_areas:
            assert not any(eid.startswith("asr:build_action:") for eid in d_area.entity_ids)
    finally:
        core_iac.close()

    core_span, _ = _seed_club_run(tmp_path / "2026-12-17-0003", include_source_span=True)
    try:
        spans = lookup_sast_blind_area_source_spans(core_span, ["identity/identity.py"], area_id="area:identity")
        assert any(eid.startswith("asr:source_span:") for eid in spans)
    finally:
        core_span.close()


def test_club_reconcile_rescue_suppresses_retryable_gap_and_memoizes_area_scans_and_shuts_down_pool(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    pool_shutdowns: list[str] = []
    monkeypatch.setattr(club_manager_mod, "shutdown_copilot_worker_pool", lambda: pool_shutdowns.append("stopped"))

    core, board = _seed_club_run(tmp_path / "2026-12-17-0002", include_source_span=True)
    try:
        construct_scans = 0
        dfd_scans = 0
        orig_uncached_constructs = club_manager_mod._lookup_sast_blind_area_constructs_uncached
        orig_uncached_dfd = club_manager_mod._lookup_sast_blind_dfd_peer_entities_uncached

        def _counted_constructs(*args: Any, **kwargs: Any) -> Any:
            nonlocal construct_scans
            construct_scans += 1
            return orig_uncached_constructs(*args, **kwargs)

        def _counted_dfd(*args: Any, **kwargs: Any) -> Any:
            nonlocal dfd_scans
            dfd_scans += 1
            return orig_uncached_dfd(*args, **kwargs)

        monkeypatch.setattr(club_manager_mod, "_lookup_sast_blind_area_constructs_uncached", _counted_constructs)
        monkeypatch.setattr(club_manager_mod, "_lookup_sast_blind_dfd_peer_entities_uncached", _counted_dfd)

        # Direct repeated calls with same area_id hit single-flight memoization and resist caller mutation
        c1 = lookup_sast_blind_area_constructs(core, ["identity/identity.py"], area_id="area:memo")
        c2 = lookup_sast_blind_area_constructs(core, ["identity/identity.py"], area_id="area:memo")
        assert c1 == c2 and construct_scans == 1

        p_ids_1, p_sum_1 = lookup_sast_blind_dfd_peer_entities(
            core, ["identity/identity.py"], [{"path": "identity/identity.py", "text": "sink_op_0()"}], area_id="area:memo"
        )
        p_sum_1.append({"mutated": True})
        p_ids_2, p_sum_2 = lookup_sast_blind_dfd_peer_entities(
            core, ["identity/identity.py"], [{"path": "identity/identity.py", "text": "sink_op_0()"}], area_id="area:memo"
        )
        assert p_ids_1 == p_ids_2
        assert {"mutated": True} not in p_sum_2
        scans_after_memo_probe = dfd_scans

        settings = _load_club_settings(teams=1, max_areas=1, bounces=0)
        area_id = board.board_items[0].area_id
        first_rec_cell: list[str] = []
        reconcile_calls: list[str] = []

        def _fake_infer(req: ReviewModelRequest, *, timeout_seconds: int = 60) -> ModelResult:
            del timeout_seconds
            inner = dict(req.task_input.get("input") or {}) if isinstance(req.task_input, Mapping) else {}
            task_name = str(req.task_input.get("task") or "") if isinstance(req.task_input, Mapping) else ""
            area_entities = inner.get("area_entities") or []
            sym_lbl = next(
                (item["label"] for item in area_entities if str(item.get("kind", "")).lower() in {"symbol", "source_span"}),
                area_entities[0]["label"] if area_entities else "A1",
            )
            if req.role == "club_team_lead" and task_name == "select_and_frame_area":
                payload: dict[str, Any] = {
                    "schema": "appsec-review/club-lead-selection/1",
                    "area_id": area_id,
                    "selection_reason": "Select primary identity area.",
                    "outside_in_question": "What SQL parameterization contract applies?",
                    "inside_out_question": "How does sink_op_0 construct SQL?",
                    "shared_boundaries_noted": [],
                }
            elif req.role in {"club_outside_in_reviewer", "club_inside_out_reviewer"}:
                direction = "outside_in" if req.role == "club_outside_in_reviewer" else "inside_out"
                payload = {
                    "schema": "appsec-review/club-reviewer-observation/1",
                    "direction": direction,
                    "prediction": "SQL query formatting.",
                    "observation_summary": f"Observed {sym_lbl} interpolating untrusted_0.",
                    "citations": [sym_lbl],
                    "strongest_counterevidence": "None.",
                    "counterevidence_citations": [],
                    "uncertainty_and_limits": "Bounded.",
                    "missing_fact": None,
                    "missing_supplier": None,
                }
            elif req.role == "club_team_lead" and task_name == "reconcile_readings":
                if not first_rec_cell:
                    first_rec_cell.append(req.cell_id)
                is_rescue = req.cell_id != first_rec_cell[0]
                reconcile_calls.append(req.model)
                # Verify source_span pre-seeding reached area_entities!
                assert any("source_span" in str(item.get("kind", "")).lower() for item in area_entities)
                if not is_rescue:
                    raise TimeoutError("simulated primary neon reconcile timeout")
                payload = {
                    "schema": "appsec-review/club-lead-reconciliation/1",
                    "outcome": "no_claim",
                    "reconciliation_summary": f"Verified {sym_lbl} context cleanly via rescue.",
                    "propositions": [],
                    "cross_team_questions": [],
                    "followup_requests": [],
                }
            else:
                raise AssertionError(f"unexpected role/task: {req.role} / {task_name}")
            wrapped = {"schema": req.schema, "action": "final", "result": payload}
            raw_str = json.dumps(wrapped)
            return ModelResult(
                wrapped,
                input_tokens=400,
                output_tokens=120,
                cache_tokens=0,
                raw_response=raw_str,
                served_provider=req.provider,
                served_model=req.model,
            )

        attempt_root = core.run_root / "jobs" / "job_independent_review_club" / "default" / "attempt_0001"
        attempt_root.mkdir(parents=True, exist_ok=True)
        mgr = ClubManager(
            run_root=core.run_root,
            attempt_root=attempt_root,
            repository_root=REPO_ROOT,
            run_id=core.run_root.name,
            attempt_id="attempt_0001",
            settings=settings,
            scope=board,
            core=core,
            infer=_fake_infer,
            retry_backoff_seconds=(),
        )
        res = mgr.run()
        assert len(reconcile_calls) >= 2
        assert "gemini-4-hydrogen" in reconcile_calls
        # ANOM-007: 0 stale retryable=true gaps when rescue succeeds!
        assert [g for g in res.producer_gaps if g.get("retryable")] == []
        # BN-12: at most 1 area-construct scan for board.board_items[0].area_id across all rounds/roles!
        assert construct_scans <= 2  # 1 for area:memo + 1 for board area
        assert dfd_scans - scans_after_memo_probe <= 1
        # ANOM-005: shutdown_copilot_worker_pool invoked on run completion!
        assert pool_shutdowns == ["stopped"]

        # Complementary check: when BOTH primary and rescue fail, retryable=True gap IS retained
        def _both_fail_infer(req: ReviewModelRequest, *, timeout_seconds: int = 60) -> ModelResult:
            task_name = str(req.task_input.get("task") or "") if isinstance(req.task_input, Mapping) else ""
            if req.role == "club_team_lead" and task_name == "reconcile_readings":
                raise TimeoutError("simulated primary + rescue reconcile timeout")
            return _fake_infer(req, timeout_seconds=timeout_seconds)

        attempt_root_fail = core.run_root / "jobs" / "job_independent_review_club" / "default" / "attempt_0002"
        attempt_root_fail.mkdir(parents=True, exist_ok=True)
        res_fail = ClubManager(
            run_root=core.run_root,
            attempt_root=attempt_root_fail,
            repository_root=REPO_ROOT,
            run_id=core.run_root.name,
            attempt_id="attempt_0002",
            settings=settings,
            scope=board,
            core=core,
            infer=_both_fail_infer,
            retry_backoff_seconds=(),
        ).run()
        assert any(g.get("retryable") is True and "reconcile_readings" in g.get("reason", "") for g in res_fail.producer_gaps)
        assert len(pool_shutdowns) == 2
    finally:
        core.close()


# ---------------------------------------------------------------------------
# 4. job_evidence_collection (Semgrep/OpenGrep 3P) & job_debug_symbol_indexing
# ---------------------------------------------------------------------------


def test_semgrep_and_opengrep_exclude_third_party_vendor_and_extern(tmp_path: Path) -> None:
    files = tuple(
        {"path": p, "language": lang, "sha256": hashlib.sha256(p.encode("utf-8")).hexdigest()}
        for p, lang in (
            ("src/auth.cpp", "C++"),
            ("app/identity.py", "Python"),
            ("third_party/cjson/cJSON.c", "C"),
            ("vendor/bzip2/bzlib.c", "C"),
            ("extern/lz4/lib/lz4.c", "C"),
        )
    )
    catalog = ScanCatalog("f" * 64, "h" * 64, files, ())

    sg_sel = ADAPTERS["tool-semgrep"].applicability(catalog)
    og_sel = ADAPTERS["tool-opengrep"].applicability(catalog)
    assert sg_sel.files == ("app/identity.py", "src/auth.cpp")
    assert og_sel.files == ("src/auth.cpp",)

    for tool_id, sel in (("tool-semgrep", sg_sel), ("tool-opengrep", og_sel)):
        argv = ADAPTERS[tool_id].argv(f"/bin/{tool_id}", sel)
        for seg in ("third_party", "vendor", "extern"):
            assert ("--exclude", seg) in zip(argv, argv[1:])
        assert all(not arg.startswith(("/target/third_party/", "/target/vendor/", "/target/extern/")) for arg in argv)

    # Planned scope from upstream target_analysis_plan also strips vendor inputs cleanly
    planned_with_3p = ADAPTERS["tool-semgrep"].applicability(catalog)
    planned_raw = type(planned_with_3p)(
        True,
        "mandatory baseline coverage",
        tuple(item["path"] for item in files),
        "source_files",
    )
    filtered_sel, vendor_na = ec_job._filter_vendor_sast_inputs(planned_raw, ADAPTERS["tool-semgrep"], catalog)
    assert filtered_sel.files == ("src/auth.cpp", "app/identity.py")
    assert {d.path for d in vendor_na} == {
        "third_party/cjson/cJSON.c",
        "vendor/bzip2/bzlib.c",
        "extern/lz4/lib/lz4.c",
    }

    # 3P syntax errors and cli_exclude_flags_match skips do not create coverage gaps
    raw_report = json.dumps({
        "results": [],
        "errors": [
            {"level": "warn", "path": "/target/third_party/lz4/lib/lz4.c", "message": "Syntax error"},
            {"level": "warn", "path": "/target/src/auth.cpp", "message": "Macro parse warning"},
        ],
        "paths": {
            "scanned": ["/target/src/auth.cpp"],
            "skipped": [{"path": "/target/vendor/bzip2/bzlib.c", "reason": "cli_exclude_flags_match"}],
        },
    }).encode("utf-8")
    parsed = ADAPTERS["tool-opengrep"].parse(raw_report)
    gaps = [r["coverage_gap"] for r in parsed if r.get("coverage_gap")]
    assert len(gaps) == 1 and "/target/src/auth.cpp" in gaps[0]
    unscanned_gaps, unscanned_na = semgrep_unscanned_inputs(
        raw_report,
        ("src/auth.cpp", "third_party/cjson/cJSON.c"),
        frozenset({"c", "cpp"}),
        lambda p: p.removeprefix("/target/"),
    )
    assert unscanned_gaps == []
    assert unscanned_na[0][0] == "third_party/cjson/cJSON.c"

    # build_envelope and corroborate_sast_records drop residual 3P Semgrep/OpenGrep findings
    from appsec_review.storage import shared as shared_storage

    attempt_dir = tmp_path / "attempt_0001"
    attempt_dir.mkdir(parents=True, exist_ok=True)
    owner = shared_storage.SharedArtifacts(
        tmp_path,
        attempt_dir,
        {"job_id": "job_evidence_collection", "attempt_id": "attempt_0001"},
    )
    exec_json = tmp_path / "execution.json"
    exec_json.write_text("{}", encoding="utf-8")
    raw_out = tmp_path / "output.json"
    raw_out.write_text(json.dumps({"results": [{"id": 0}, {"id": 1}]}), encoding="utf-8")
    retained = retain_native_output(
        tmp_path,
        raw_out,
        parser_identity="undeclared",
        complete=True,
        native_result_count=2,
        execution_reference={"path": "execution.json", "sha256": sha256(b"{}").hexdigest(), "size_bytes": 2},
        owner=owner,
    )
    obs = [
        {
            "rule_id": "c.banned.strcpy",
            "severity": "WARNING",
            "category": "source_sast",
            "message": "3P strcpy",
            "path": "/target/third_party/cjson/cJSON.c",
            "start_line": 10,
            "end_line": 10,
            "_native_refs": [select_native(retained, json_selector("results", 0)).as_dict()],
        },
        {
            "rule_id": "cpp.sql-concat",
            "severity": "ERROR",
            "category": "source_sast",
            "message": "1P sql",
            "path": "/target/src/auth.cpp",
            "start_line": 20,
            "end_line": 21,
            "rule_mapping": {"cwe": "CWE-89"},
            "_native_refs": [select_native(retained, json_selector("results", 1)).as_dict()],
        },
    ]
    env = build_envelope(
        tool={"id": "tool-semgrep"},
        target_fingerprint="f" * 64,
        applicability={"applicable": True},
        coverage_scope={"kind": "source_files"},
        gaps=(),
        raw_artifacts=(),
        parser_identity="undeclared",
        observations=obs,
        cataloged_paths={item["path"] for item in files},
        terminal_status="SUCCEEDED",
        run_root=tmp_path,
    )
    assert [r["location"]["path"] for r in env["records"]] == ["src/auth.cpp"]

    corr = corroborate_sast_records(
        {
            "tool-semgrep": {
                "records": [
                    *env["records"],
                    {
                        "evidence_id": "evidence-" + "0" * 24,
                        "native_rule_id": "c.banned.strcpy",
                        "severity": "WARNING",
                        "category": "source_sast",
                        "message": "stale 3P",
                        "location": {"path": "vendor/bzip2/bzlib.c", "start_line": 5, "end_line": 5},
                        "common": {"evidence_refs": []},
                    },
                ]
            }
        },
        target_fingerprint="f" * 64,
    )
    assert [c["location"]["path"] for c in corr["clusters"]] == ["src/auth.cpp"]


def test_debug_symbol_indexing_filters_resource_and_zip_archives_from_clang_dwarf(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from tests.unit.job_debug_symbol_indexing.support import (
        ELF,
        SNAPSHOT as DSI_SNAPSHOT,
        artifact,
        job_context,
        manifest,
        source_shard,
        unit,
    )

    ctx = job_context(tmp_path)
    run_root = ctx.run_root
    exe = artifact(run_root, "build/smoke_server", ELF, "executable")
    roll_zip = artifact(run_root, "samples/roll.zip", b"PK\x03\x04zipdata", "resource")
    unnamed_zip = artifact(run_root, "samples/data.zip", b"PK\x03\x04zipdata2", "build-artifact")

    shard_path = run_root / "data" / "indices" / "artifacts" / "catalog-mixed.sqlite"
    builder = IndexBuilder(shard_path, name="artifacts", fingerprint="c" * 64, target_snapshot=DSI_SNAPSHOT, shard_id="catalog-mixed")
    for entity_kind, item in (
        (EntityKind.EXECUTABLE, exe),
        (EntityKind.BUILD_ARTIFACT, roll_zip),
        (EntityKind.BUILD_ARTIFACT, unnamed_zip),
    ):
        ref_doc = item["reference"]
        ident = LogicalIdentity.derive(entity_kind, DSI_SNAPSHOT, {"sha256": ref_doc["sha256"], "path": ref_doc["workspace_path"]})
        item["artifact_identity"] = ident.value
        ref_doc["canonical_identity"] = ident.value
        builder.add_entity(EntityRecord(ident, ref_doc["sha256"], ref_doc["workspace_path"], "", ref_doc))
    builder.add_coverage("fixture", "complete")
    mixed_shard = IndexIdentity(
        "artifacts", INDEX_SCHEMA, builder.build(), "c" * 64,
        shard_path.relative_to(run_root).as_posix(), {}, (), "catalog-mixed",
    )
    src_shard = source_shard(run_root, b"int main() { return 0; }\n")
    idx_ref = manifest(run_root, [mixed_shard, src_shard], snapshot=DSI_SNAPSHOT, run_id=ctx.run_id)
    accepted_doc = {
        "schema": "appsec-review/artifact-indexing/1",
        "source_fingerprint": DSI_SNAPSHOT,
        "target_artifacts": [exe["reference"], roll_zip["reference"], unnamed_zip["reference"]],
        "gaps": [
            "samples/roll.zip: target artifact delivery status is unknown",
            "build/smoke_server: delivery status is unknown (delivery_fact_unavailable)",
        ],
        "language_build_handoff_sha256": None,
        "index_manifest": idx_ref,
        "handoff_sha256": "7" * 64,
    }
    monkeypatch.setattr(dsi_job, "_read_catalog", lambda _root: accepted_doc)
    monkeypatch.setattr(dsi_job, "_has_language_build", lambda _root: False)

    accepted = dsi_job._accepted_inputs(unit(ctx, "decide.target"), {"max_artifacts": 128})
    assert [a["artifact_identity"] for a in accepted["artifacts"]] == [exe["artifact_identity"]]
    assert "samples/roll.zip: target artifact delivery status is unknown" not in accepted["gaps"]
    assert "build/smoke_server: delivery status is unknown (delivery_fact_unavailable)" in accepted["gaps"]

    # Direct _probe also marks resource and PK zip non-deliverables as not_applicable
    assert dsi_job._probe(run_root, roll_zip, 4096).get("is_not_applicable") is True
    assert dsi_job._probe(run_root, unnamed_zip, 4096).get("is_not_applicable") is True
    assert not dsi_job._probe(run_root, exe, 4096).get("is_not_applicable")


# ---------------------------------------------------------------------------
# 5. job_target_analysis_plan & job_codeql_analysis (BN-06)
# ---------------------------------------------------------------------------


def test_interpreted_scopes_subsume_nested_python_roots_3_to_1_preserving_distinct_roots() -> None:
    files = [
        {"path": "CMakeLists.txt", "language": "CMake", "sha256": "1" * 64, "size_bytes": 128},
        {"path": "src/main.cpp", "language": "C++", "sha256": "2" * 64, "size_bytes": 128},
        {"path": "app/identity.py", "language": "Python", "sha256": "3" * 64, "size_bytes": 128},
        {"path": "storage/catalog.py", "language": "Python", "sha256": "4" * 64, "size_bytes": 128},
        {"path": "tests/test_id.py", "language": "Python", "sha256": "5" * 64, "size_bytes": 128},
        {"path": "web/public/camera.js", "language": "JavaScript", "sha256": "6" * 64, "size_bytes": 128},
    ]
    cmake_receipt = {
        "build_unit_id": "build-unit-" + "b" * 20,
        "root": ".",
        "family": "native",
        "build_system": "cmake",
        "terminal_status": "SUCCEEDED",
        "build_outcome": "built",
        "fingerprint": "a" * 64,
        "workspace": {"path": "ws"},
        "recipe": {"configure_commands": [], "build_commands": [["clang++", "-c", "src/main.cpp"]]},
        "commands": [{"role": "build", "argv": ["clang++", "-c", "src/main.cpp"]}],
        "image": {"image_id": "sha256:" + "1" * 64},
    }
    plan = build_codeql_plan(
        source_fingerprint="f" * 64,
        files=files,
        receipts=[cmake_receipt],
        projects=(),
        supported_extractors=("cpp", "javascript", "python"),
        source_image_id="sha256:" + "1" * 64,
    )
    assert [(s.language, s.root, len(s.files)) for s in plan.scopes] == [
        ("cpp", ".", 1),
        ("javascript", "web/public", 1),
        ("python", ".", 3),
    ]
    assert [s["root"] for s in plan.subsumed_scopes] == ["app", "storage", "tests"]

    # Unrelated sibling roots without a shared parent root/project stay separate
    sibling_plan = build_codeql_plan(
        source_fingerprint="e" * 64,
        files=[
            {"path": "svc_a/app.py", "language": "Python", "sha256": "7" * 64},
            {"path": "svc_b/app.py", "language": "Python", "sha256": "8" * 64},
        ],
        receipts=(),
        projects=(),
        supported_extractors=("python",),
        source_image_id="sha256:" + "1" * 64,
    )
    assert [(s.language, s.root) for s in sibling_plan.scopes] == [
        ("python", "svc_a"),
        ("python", "svc_b"),
    ]

    # job_target_analysis_plan source_only_scopes parent-to-child subsumption (3 -> 1)
    raw_scopes = [
        {"scope_id": "source-scope-app", "root": "app", "language": "Python", "files": ["app/identity.py"]},
        {"scope_id": "source-scope-storage", "root": "storage", "language": "Python", "files": ["storage/catalog.py"]},
        {"scope_id": "source-scope-tests", "root": "tests", "language": "Python", "files": ["tests/test_id.py"]},
        {"scope_id": "source-scope-js", "root": "web/public", "language": "JavaScript", "files": ["web/public/camera.js"]},
    ]
    active_scopes, subsumed = subsume_interpreted_scopes(raw_scopes, parent_roots={"."})
    assert [(s["language"].lower(), s["root"]) for s in active_scopes] == [
        ("python", "."),
        ("javascript", "web/public"),
    ]
    assert [s["root"] for s in subsumed] == ["app", "storage", "tests"]

    catalog_doc = {
        "source_fingerprint": "f" * 64,
        "catalog_handoff_sha256": "c" * 64,
        "files": files,
        "build_files": [{"path": "CMakeLists.txt", "sha256": "1" * 64}],
        "accepted_artifacts": [],
        "components": [{"component_id": "comp:root", "root": "."}],
        "projects": [],
        "build_units": [
            {
                "build_unit_id": "build-unit-root",
                "root": ".",
                "family": "native",
                "build_system": "cmake",
                "markers": [{"path": "CMakeLists.txt", "sha256": "1" * 64}],
            }
        ],
        "source_only_scopes": raw_scopes,
        "compile_databases": [],
        "gaps": [],
    }
    summary_doc = summarize_catalog(catalog_doc, max_items=64, max_bytes=32_768, sample_per_prefix=4)
    det_plan = deterministic_plan(catalog_doc, summary_doc)
    assert [(s["language"].lower(), s["root"]) for s in det_plan["build_topology"]["source_only_scopes"]] == [
        ("python", "."),
        ("javascript", "web/public"),
    ]


def test_codeql_batch_export_runs_single_run_queries_and_isolates_broken_query_on_fallback(
    tmp_path: Path,
) -> None:
    pack_root = REPO_ROOT / "rules" / "codeql-graph-export"
    fixtures = REPO_ROOT / "tests" / "fixtures" / "graph" / "codeql_export"
    columns = json.loads((pack_root / "columns.json").read_text(encoding="utf-8"))
    queries = columns["languages"]["cpp"]["queries"]
    synthetic_rows = {
        qid: doc["rows"]
        for qid, doc in load_graph_exports(
            fixtures / "synthetic" / "exports",
            bytes_limit=graph_contract.GraphSettings().max_export_bytes,
        ).items()
    }

    def _stage_scratch(sub: str) -> Path:
        scratch = tmp_path / sub
        (scratch / "query-database").mkdir(parents=True)
        shutil.copytree(pack_root / "cpp", scratch / "export-pack")
        shutil.copyfile(pack_root / "columns.json", scratch / "export-columns.json")
        shutil.copyfile(REPO_ROOT / "containers" / "tools" / "codeql" / "assets.lock.json", scratch / "assets.lock.json")
        (scratch / "scope.csv").write_text("whole_program,0\n", encoding="utf-8")
        (scratch / "seeds.csv").write_text("", encoding="utf-8")
        return scratch

    argv = list(
        graph_export_arguments(
            database="query-database",
            pack="export-pack",
            columns="export-columns.json",
            asset_lock="assets.lock.json",
            language="cpp",
            output_dir="exports",
            scope_file="scope.csv",
            seeds_file="seeds.csv",
            row_limit=1000,
            max_bytes=1 << 24,
            threads=2,
            ram_mb=2048,
        )
    )

    # 1. Healthy batched run: 1 database run-queries call, 0 compile calls (precompiled=True), 9 cached bqrs info calls
    scratch_ok = _stage_scratch("batch_ok")
    calls_ok: list[list[str]] = []
    bqrs_by_set: dict[str, str] = {}

    def _run_ok(cmd: list[str], *, cwd: Path, environment: dict[str, str]) -> None:
        calls_ok.append(list(cmd))
        if cmd[1:3] == ["database", "run-queries"]:
            sep = cmd.index("--")
            db_dir = Path(cmd[sep + 1])
            qfiles = cmd[sep + 2:]
            results_dir = db_dir / "results" / "appsec-review" / "graph-export-cpp"
            results_dir.mkdir(parents=True, exist_ok=True)
            for qf in qfiles:
                q_rel = Path(qf).relative_to((scratch_ok / "export-pack").resolve())
                bqrs = results_dir / q_rel.with_suffix(".bqrs")
                bqrs.parent.mkdir(parents=True, exist_ok=True)
                bqrs.write_bytes(f"bqrs:{q_rel.as_posix()}".encode("utf-8"))
                for q in queries:
                    if q["query_file"] == q_rel.as_posix():
                        bqrs_by_set[q["result_set"]] = str(bqrs)
            return
        assert cmd[1:4] == ["bqrs", "decode", "--format=json"]
        rset = cmd[cmd.index("--result-set") + 1]
        limit = int(cmd[cmd.index("--rows") + 1])
        rows = list(synthetic_rows[rset])[:limit]
        Path(cmd[cmd.index("--output") + 1]).write_text(
            json.dumps({rset: {"columns": [], "tuples": rows}}),
            encoding="utf-8",
        )

    def _capture_ok(cmd: list[str], *, cwd: Path, environment: dict[str, str]) -> bytes:
        calls_ok.append(list(cmd))
        path = cmd[cmd.index("--") + 1]
        sets = [
            {
                "name": q["result_set"],
                "rows": len(synthetic_rows[q["result_set"]]),
                "columns": [{"name": col["name"]} for col in q["columns"]],
            }
            for q in queries
            if bqrs_by_set.get(q["result_set"]) == path
        ]
        return json.dumps({"result-sets": sets}).encode("utf-8")

    manifest_ok = batch_export.run_batch_export(
        argv,
        scratch=scratch_ok,
        precompiled=True,
        run_fn=_run_ok,
        capture_fn=_capture_ok,
    )
    run_query_calls = [c for c in calls_ok if c[1:3] == ["database", "run-queries"]]
    compile_calls = [c for c in calls_ok if c[1:3] == ["query", "compile"]]
    info_calls = [c for c in calls_ok if c[1:4] == ["bqrs", "info", "--format=json"]]
    assert len(run_query_calls) == 1
    assert len(run_query_calls[0][run_query_calls[0].index("--") + 2:]) == 9
    assert len(compile_calls) == 0
    assert len(info_calls) == 9
    assert not manifest_ok.get("batch_fallback", False)
    loaded = load_graph_exports(scratch_ok / "exports", bytes_limit=graph_contract.GraphSettings().max_export_bytes)
    assert len(loaded) == len(queries)

    # 2. Fallback isolation when one query (Guards.ql) fails
    scratch_fb = _stage_scratch("batch_fb")
    bqrs_fb: dict[str, str] = {}

    def _run_fb(cmd: list[str], *, cwd: Path, environment: dict[str, str]) -> None:
        if cmd[1:3] == ["database", "run-queries"]:
            sep = cmd.index("--")
            db_dir = Path(cmd[sep + 1])
            qfiles = cmd[sep + 2:]
            if any(qf.endswith("Guards.ql") for qf in qfiles):
                raise RuntimeError("simulated Guards.ql evaluation error")
            results_dir = db_dir / "results" / "appsec-review" / "graph-export-cpp"
            results_dir.mkdir(parents=True, exist_ok=True)
            for qf in qfiles:
                q_rel = Path(qf).relative_to((scratch_fb / "export-pack").resolve())
                bqrs = results_dir / q_rel.with_suffix(".bqrs")
                bqrs.parent.mkdir(parents=True, exist_ok=True)
                bqrs.write_bytes(f"bqrs:{q_rel.as_posix()}".encode("utf-8"))
                for q in queries:
                    if q["query_file"] == q_rel.as_posix():
                        bqrs_fb[q["result_set"]] = str(bqrs)
            return
        rset = cmd[cmd.index("--result-set") + 1]
        limit = int(cmd[cmd.index("--rows") + 1])
        Path(cmd[cmd.index("--output") + 1]).write_text(
            json.dumps({rset: {"columns": [], "tuples": list(synthetic_rows[rset])[:limit]}}),
            encoding="utf-8",
        )

    def _capture_fb(cmd: list[str], *, cwd: Path, environment: dict[str, str]) -> bytes:
        path = cmd[cmd.index("--") + 1]
        sets = [
            {
                "name": q["result_set"],
                "rows": len(synthetic_rows[q["result_set"]]),
                "columns": [{"name": col["name"]} for col in q["columns"]],
            }
            for q in queries
            if bqrs_fb.get(q["result_set"]) == path
        ]
        return json.dumps({"result-sets": sets}).encode("utf-8")

    manifest_fb = batch_export.run_batch_export(
        argv,
        scratch=scratch_fb,
        precompiled=True,
        run_fn=_run_fb,
        capture_fn=_capture_fb,
    )
    assert manifest_fb["batch_fallback"] is True
    assert any("Guards.ql" in str(fq) for fq in manifest_fb["failed_queries"])
    assert any("Guards.ql" in gap for gap in manifest_fb["gaps"])

    # Docker command rewrite targets staged batch runner with --precompiled on export only
    rewritten = codeql_job._rewrite_export_docker_command(
        ["docker", "run", "--rm", "codeql:pin", "python3", "/opt/appsec/codeql_runner.py", "export", "--database", "db"]
    )
    assert "/scratch/export/_batch_export_runner.py" in rewritten
    assert "--precompiled" in rewritten
