"""Focused unit tests for Wave-2 Chunk 4: peelf_dissection context in package_view and PoC brief."""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
import pytest

from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.jobs.job_poc_generation.brief import (
    BRIEF_SCHEMA,
    BriefTooLarge,
    PEELF_DISSECTION_PRODUCER,
    build_brief,
)
from appsec_review.jobs.job_poc_generation.buildctx import BuildUnit, CompileCommand, Headers
from appsec_review.jobs.job_poc_generation.candidates import parse_candidates
from appsec_review.jobs.job_poc_generation.settings import PocGenerationSettings
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    SourceLocation,
    index_fingerprint,
    write_manifest,
)
from appsec_review.retrieval.core import RetrievalCore
from appsec_review.review.package_view import (
    PEELF_DISSECTION_ROLE,
    ViewLimits,
    audit_scanner_blind_leakage,
    build_view,
)
from appsec_review.review.schemas import VIEW_SCHEMA_FILE, schema_path, validate as validate_schema
from appsec_review.storage import canonical_json
from tests import poc_support

ROOT = Path(__file__).resolve().parents[3]
RUN_ID = "2026-12-15-0001"
SNAPSHOT = "target-sha256:" + "7" * 64
CPP_REL = "src/packet.cpp"
HDR_REL = "include/packet.hpp"

CPP_SOURCE = (
    "#include \"packet.hpp\"\n"
    "#include <cstring>\n"
    "namespace relay {\n"
    "void parse_packet(const std::uint8_t *data, std::size_t len) {\n"
    "    char buf[640];\n"
    "    if (len < 1024) {\n"
    "        std::memcpy(buf, data, len);\n"
    "    }\n"
    "}\n"
    "}  // namespace relay\n"
)
HDR_SOURCE = (
    "#pragma once\n"
    "#include <cstddef>\n"
    "#include <cstdint>\n"
    "namespace relay {\n"
    "void parse_packet(const std::uint8_t *data, std::size_t len);\n"
    "}  // namespace relay\n"
)


def _loc(path: str, text: str, start_line: int, end_line: int) -> SourceLocation:
    raw = text.encode("utf-8")
    return SourceLocation(
        target_snapshot=SNAPSHOT,
        path=path,
        file_sha256=hashlib.sha256(raw).hexdigest(),
        start_byte=0,
        end_byte=max(1, len(raw) - 1),
        start_line=start_line,
        end_line=end_line,
        start_column=1,
        end_column=1,
        producer_location={"path": path, "line": start_line},
        mapping_method="dwarf_line_table",
        confidence=1.0,
    )


def _write_shard(
    run_root: Path,
    name: str,
    shard_id: str,
    producer: dict[str, Any],
    entities: list[EntityRecord],
) -> IndexIdentity:
    fp = index_fingerprint(
        name=name,
        target_snapshot=SNAPSHOT,
        producer_artifacts=[{"shard": shard_id}],
        tool_identity=producer,
        parser_identity="test/1",
        normalizer_identity="test/1",
        mapping_identity="test/1",
    )
    db_path = run_root / "data" / "indices" / name / shard_id / f"{fp}.sqlite"
    builder = IndexBuilder(db_path, name=name, fingerprint=fp, target_snapshot=SNAPSHOT, shard_id=shard_id)
    for ent in entities:
        builder.add_entity(ent)
    builder.add_coverage(f"{name}:{shard_id}", "complete", None)
    sha = builder.build()
    return IndexIdentity(
        name,
        "appsec-review/retrieval-index/2",
        sha,
        fp,
        db_path.relative_to(run_root).as_posix(),
        producer,
        (),
        shard_id,
    )


def _setup_workspace_and_cores(
    tmp_path: Path,
    *,
    extra_peelf_entities: list[EntityRecord] | None = None,
    custom_guard: Any = "cmp rdx, 0x280; jae bounds_fail",
    located: bool = True,
) -> dict[str, Any]:
    target = tmp_path / "target"
    (target / "src").mkdir(parents=True, exist_ok=True)
    (target / "include").mkdir(parents=True, exist_ok=True)
    (target / CPP_REL).write_text(CPP_SOURCE, encoding="utf-8")
    (target / HDR_REL).write_text(HDR_SOURCE, encoding="utf-8")

    cpp_sha = hashlib.sha256(CPP_SOURCE.encode("utf-8")).hexdigest()
    hdr_sha = hashlib.sha256(HDR_SOURCE.encode("utf-8")).hexdigest()

    src_cpp_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": CPP_REL})
    src_hdr_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": HDR_REL})
    sym_id = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"name": "relay::parse_packet"})
    lead_id = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"lead": "semgrep-memcpy"})
    entry_id = LogicalIdentity.derive(EntityKind.ENTRY_POINT, SNAPSHOT, {"entry": "parse_packet"})
    sink_id = LogicalIdentity.derive(EntityKind.SINK_SITE, SNAPSHOT, {"sink": "memcpy"})
    svf_obj_id = LogicalIdentity.derive(EntityKind.MEMORY_OBJECT, SNAPSHOT, {"obj": "stack:buf"})
    bs_obs_id = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"obs": "pie-check"})
    ghidra_fn_id = LogicalIdentity.derive(EntityKind.BINARY_FUNCTION, SNAPSHOT, {"ghidra": "parse_packet"})
    peelf_fn_id = LogicalIdentity.derive(EntityKind.BINARY_FUNCTION, SNAPSHOT, {"peelf": "parse_packet"})

    cpp_full_loc = _loc(CPP_REL, CPP_SOURCE, 1, len(CPP_SOURCE.splitlines()))
    hdr_full_loc = _loc(HDR_REL, HDR_SOURCE, 1, len(HDR_SOURCE.splitlines()))
    fn_loc = _loc(CPP_REL, CPP_SOURCE, 4, 9)
    sink_loc = _loc(CPP_REL, CPP_SOURCE, 7, 7)

    src_entities = [
        EntityRecord(src_cpp_id, CPP_REL, CPP_REL, CPP_REL, {"sha256": cpp_sha}, cpp_full_loc),
        EntityRecord(src_hdr_id, HDR_REL, HDR_REL, HDR_REL, {"sha256": hdr_sha}, hdr_full_loc),
    ]
    graph_entities = [
        EntityRecord(
            sym_id,
            "relay::parse_packet",
            "relay::parse_packet",
            "function relay::parse_packet",
            {"kind": "function", "qualified_name": "relay::parse_packet"},
            fn_loc,
        ),
        EntityRecord(
            entry_id,
            "relay::parse_packet",
            "relay::parse_packet",
            "entry relay::parse_packet",
            {"enclosing_function": {"symbol": sym_id.value, "display": "relay::parse_packet"}},
            fn_loc,
        ),
        EntityRecord(
            sink_id,
            "memcpy",
            "memcpy",
            "memory_write: memcpy",
            {"enclosing_function": {"symbol": sym_id.value, "display": "relay::parse_packet"}},
            sink_loc,
        ),
    ]
    obs_entities = [
        EntityRecord(
            lead_id,
            "cpp.lang.security.insecure-memcpy",
            "insecure-memcpy",
            "potential buffer overflow in memcpy",
            {"scanner": "semgrep", "rule_id": "cpp.insecure-memcpy"},
            sink_loc,
        ),
    ]
    analysis_entities = [
        EntityRecord(
            svf_obj_id,
            "obj:stack:buf",
            "obj:stack:buf",
            "stack object buf",
            {"producer": "svf", "kind": "stack", "name": "buf"},
            _loc(CPP_REL, CPP_SOURCE, 5, 5),
        ),
    ]

    peelf_payload = {
        "producer": PEELF_DISSECTION_PRODUCER,
        "function": "parse_packet",
        "demangled_name": "relay::parse_packet",
        "va": "0x4011a0",
        "size": 148,
        "stack_frame_bytes": 672,
        "has_stack_canary": False,
        "has_ibt_endbr": True,
        "parameters": [{"name": "data", "type": "const uint8_t*"}, {"name": "len", "type": "size_t"}],
        "local_buffers": [{"name": "buf", "type": "char[640]", "size_bytes": 640, "frame_offset": -648}],
        "cfg_summary": {"basic_blocks": 4, "edges": 5},
        "dominating_guards": [custom_guard],
        "sink_traces": [{"callee": "memcpy", "va": "0x4011f2"}],
        "decompiled_pseudo_c": "void parse_packet(const uint8_t *data, size_t len) { char buf[640]; ... }",
        "source_file": CPP_REL if located else None,
        "source_line": 4 if located else None,
        "binary_artifact_id": "bin-relay",
        "binary_sha256": "9" * 64,
    }
    peelf_record = EntityRecord(
        peelf_fn_id,
        "parse_packet",
        "relay::parse_packet",
        "parse_packet frame=672B canary=False buffers=buf:char[640]",
        peelf_payload,
        fn_loc if located else None,
    )
    bs_noise_entities = [
        EntityRecord(
            bs_obs_id,
            "hardening.stack_canary",
            "stack_canary",
            "FAIL: stack canary disabled",
            {"scanner": "deterministic-build-security-rules", "status": "FAIL"},
            fn_loc,
        ),
        EntityRecord(
            ghidra_fn_id,
            "parse_packet",
            "parse_packet",
            "ghidra function parse_packet",
            {"producer": "ghidra-decompile/1", "function": "parse_packet"},
            fn_loc,
        ),
    ]

    runs_dir = tmp_path / "runs"
    run_root = runs_dir / RUN_ID
    base_shards = [
        _write_shard(run_root, "source", "src-main", {"job": "job_target_catalog"}, src_entities),
        _write_shard(run_root, "graph", "graph-main", {"job": "job_code_graph_index"}, graph_entities),
        _write_shard(run_root, "observations", "obs-main", {"job": "job_evidence_collection"}, obs_entities),
        _write_shard(run_root, "analysis", "svf-main", {"job": "job_svf_alias_analysis"}, analysis_entities),
    ]
    bs_empty_shard = _write_shard(
        run_root,
        "build_security",
        "bs-noise",
        {"job": "job_post_build_security_assessment"},
        bs_noise_entities,
    )
    bs_peelf_shard = _write_shard(
        run_root,
        "build_security",
        "bs-peelf",
        {"job": "job_post_build_security_assessment"},
        [*bs_noise_entities, peelf_record, *(extra_peelf_entities or [])],
    )

    m_no_bs = run_root / "manifests" / "no_bs.json"
    m_empty_bs = run_root / "manifests" / "empty_bs.json"
    m_peelf_bs = run_root / "manifests" / "peelf_bs.json"
    write_manifest(m_no_bs, run_id=RUN_ID, target_snapshot=SNAPSHOT, target_root=target, indexes=base_shards)
    write_manifest(
        m_empty_bs,
        run_id=RUN_ID,
        target_snapshot=SNAPSHOT,
        target_root=target,
        indexes=[*base_shards, bs_empty_shard],
    )
    write_manifest(
        m_peelf_bs,
        run_id=RUN_ID,
        target_snapshot=SNAPSHOT,
        target_root=target,
        indexes=[*base_shards, bs_peelf_shard],
    )

    unit = BuildUnit(
        build_unit_id="bu-relay",
        build_system="cmake",
        root=".",
        receipt_fingerprint="f" * 64,
        workspace=target,
        workspace_manifest={CPP_REL: cpp_sha, HDR_REL: hdr_sha},
        manifest_sha256="e" * 64,
        image_tag="tool-native-cpp:1.0.0",
        image_id="sha256:" + "d" * 64,
        image_user="1000:1000",
        command=CompileCommand(
            argv=("clang++", "-std=c++17", "-Iinclude", "-c", f"/workspace/{CPP_REL}"),
            source=CPP_REL,
            language="cxx",
            working_directory=".",
            basis="exact",
        ),
        objects=("build/packet.o",),
        shared_libraries=(),
    )

    package = {
        "kind": "finding_lead",
        "lane": "lead",
        "lead_family": "source_sast",
        "scope": {"component_id": "comp-relay", "build_unit_id": "bu-relay", "partition_key": "lead/packet"},
        "lead_menu": [
            {
                "observation_id": lead_id.value,
                "lead_family": "source_sast",
                "scanner": "semgrep",
                "rule_id": "cpp.insecure-memcpy",
                "reported_severity": "high",
                "native_severity": "ERROR",
                "message": "unbounded memcpy",
                "rule_cwe": ["CWE-120"],
                "location_exact": True,
                "suppression_status": "active",
                "duplicate_of": None,
                "weaknesses": [{"cwe_id": "CWE-120", "name": "Buffer Copy without Checking Size of Input"}],
            }
        ],
        "context": [{"id": svf_obj_id.value, "role": "memory_object", "kind": "memory_object"}],
        "coverage_gaps": [],
        "proof_obligations": [],
        "retrieval": {
            "entity_ids": [src_cpp_id.value, src_hdr_id.value, sym_id.value, entry_id.value, sink_id.value, svf_obj_id.value],
            "graph_families": ["sink_site", "entry_point"],
        },
        "neighborhood": {
            "rule": "appsec-review/package-neighborhood/3",
            "call_depth": 2,
            "chain": {
                "reached": True,
                "depth_limit": 2,
                "hops": [],
                "entries": [{"ref": entry_id.value, "role": "entry_point", "summary": "entry relay::parse_packet"}],
            },
            "bound": {"kind": "call_depth"},
            "slice": None,
            "function": {
                "symbol": sym_id.value,
                "name": "relay::parse_packet",
                "path": CPP_REL,
                "start_line": 4,
                "file_sha256": cpp_sha,
                "basis": "enclosing_fact_on_line",
            },
            "sinks": [{"ref": sink_id.value, "role": "sink", "summary": "memory_write: memcpy"}],
            "ranges": [],
            "guards": [],
            "callers": [],
            "callees": [],
            "flows": [],
            "entries": [],
            "corroboration": [],
        },
    }

    return {
        "target": target,
        "unit": unit,
        "package": package,
        "peelf_id": peelf_fn_id.value,
        "svf_obj_id": svf_obj_id.value,
        "entry_id": entry_id.value,
        "sink_id": sink_id.value,
        "src_cpp_id": src_cpp_id.value,
        "cpp_sha": cpp_sha,
        "core_no_bs": RetrievalCore(runs_dir, RUN_ID, manifest_path=m_no_bs),
        "core_empty_bs": RetrievalCore(runs_dir, RUN_ID, manifest_path=m_empty_bs),
        "core_peelf": RetrievalCore(runs_dir, RUN_ID, manifest_path=m_peelf_bs),
    }


def _poc_candidate(entry_id: str, sink_id: str) -> Any:
    basis = {
        "entry": [entry_id],
        "path": [sink_id],
        "trigger": [
            {
                "field": "len",
                "where": "argument 2 of relay::parse_packet",
                "constraint": "len > 640",
                "why": "exceeds char buf[640] stack buffer",
            }
        ],
        "input_format": "byte buffer and length",
        "preconditions": ["local"],
        "expected_observation": "stack-buffer-overflow",
        "unknowns": [],
    }
    hex_id = "1" * 64
    cand_dict = {
        "claim_id": f"claim-{hex_id}",
        "package_id": f"finding_lead-{hex_id}",
        "state": "confirmed",
        "judge_verdict": "red_correct",
        "poc_basis": {"sha256": hashlib.sha256(canonical_json(basis)).hexdigest(), "brief": basis},
        "finding_package": {"finding_package_id": f"finding-{hex_id}", "sha256": "4" * 64},
        "evidence_refs": [f"evrel-{hex_id}"],
    }
    return parse_candidates([cand_dict])[0]


def test_package_view_surfaces_peelf_dissection_citable_label_and_passes_schema_and_blind_audit(
    tmp_path: Path,
) -> None:
    env = _setup_workspace_and_cores(tmp_path)
    package = env["package"]
    peelf_id = env["peelf_id"]
    svf_obj_id = env["svf_obj_id"]

    view = build_view(package, env["core_peelf"], ViewLimits())
    validate_schema(VIEW_SCHEMA_FILE, view.document, "package view")
    view_schema = json.loads(schema_path(VIEW_SCHEMA_FILE).read_text(encoding="utf-8"))
    Draft202012Validator(view_schema).validate(dict(view.document))

    memory_rows = view.document["neighborhood"]["memory"]
    # Existing SVF M1 label is preserved; peelf_dissection is appended as M2.
    assert [r["label"] for r in memory_rows] == ["M1", "M2"]
    assert memory_rows[0]["ref"] == svf_obj_id
    peelf_row = memory_rows[1]
    assert peelf_row["ref"] == peelf_id
    assert peelf_row["role"] == PEELF_DISSECTION_ROLE
    assert peelf_row["kind"] == "binary_function"
    assert len(peelf_row["summary"]) <= 180
    assert "parse_packet" in peelf_row["summary"]
    assert "frame=672B" in peelf_row["summary"]
    assert "canary=False" in peelf_row["summary"]
    assert "buffers=buf:char[640]" in peelf_row["summary"]
    assert "cmp rdx, 0x280; jae bounds_fail" in peelf_row["summary"]
    for forbidden in ("adequate", "sufficient", "effective", "protects", "safe"):
        assert forbidden not in peelf_row["summary"].lower()

    # Citable via LabelTable both by assigned M-label and raw logical ID.
    table = view.table()
    assert table.resolve("M2") == peelf_id
    assert table.resolve(peelf_id) == peelf_id
    assert peelf_id in view.packaged_refs

    # Scanner-blind view (both sanitized lead package and hunt operation package) passes audit_scanner_blind_leakage.
    blind_view = build_view(package, env["core_peelf"], ViewLimits(), scanner_blind=True)
    validate_schema(VIEW_SCHEMA_FILE, blind_view.document, "blind package view")
    assert audit_scanner_blind_leakage(blind_view.document) == ()
    assert blind_view.table().resolve("M2") == peelf_id

    hunt_pkg = {
        "kind": "hunt",
        "lane": "hunt",
        "lead_family": None,
        "scope": {
            "component_id": "comp-relay",
            "build_unit_id": "bu-relay",
            "partition_key": "bu-relay#op1",
            "operation": {
                "source_id": env["src_cpp_id"],
                "path": CPP_REL,
                "file_sha256": env["cpp_sha"],
                "start_line": 4,
                "end_line": 9,
                "questions": ["check buffer bounds"],
                "limitations": [],
                "model_context": [],
            },
        },
        "lead_menu": [],
        "context": [],
        "coverage_gaps": [],
        "proof_obligations": [],
        "retrieval": {"entity_ids": [env["src_cpp_id"]], "graph_families": []},
        "neighborhood": {},
    }
    hunt_blind_view = build_view(hunt_pkg, env["core_peelf"], ViewLimits(), scanner_blind=True)
    validate_schema(VIEW_SCHEMA_FILE, hunt_blind_view.document, "hunt blind view")
    assert audit_scanner_blind_leakage(hunt_pkg, dict(hunt_blind_view.document)) == ()
    assert hunt_blind_view.table().resolve("M1") == peelf_id


def test_package_view_byte_identical_without_peelf_entities_and_redacts_secrets(tmp_path: Path) -> None:
    env = _setup_workspace_and_cores(tmp_path / "compat")
    pkg = env["package"]

    v_no_bs = build_view(pkg, env["core_no_bs"], ViewLimits())
    v_empty_bs = build_view(pkg, env["core_empty_bs"], ViewLimits())

    assert v_empty_bs.document == v_no_bs.document
    assert v_empty_bs.labels == v_no_bs.labels
    assert v_empty_bs.packaged_refs == v_no_bs.packaged_refs
    assert v_empty_bs.view_sha256 == v_no_bs.view_sha256

    # Secret literal inside a dominating guard string is redacted via redact_source_line.
    secret = "sk_live_9f8e7d6c5b4a39281706f5e4d3c2b1a0"
    env_sec = _setup_workspace_and_cores(
        tmp_path / "sec",
        custom_guard={"instruction": f"cmp rdi, \"{secret}\"; jne reject"},
    )
    v_sec = build_view(env_sec["package"], env_sec["core_peelf"], ViewLimits())
    serialized = json.dumps(v_sec.document)
    assert secret not in serialized
    assert "<redacted" in serialized

    # Also verify package_view redacts directly if an in-memory core returns an unredacted guard string.
    class _RawGuardCore:
        indexes = {"build_security": ()}

        def find(self, **kwargs: Any) -> dict[str, Any]:
            if kwargs.get("kind") == "binary_function":
                return {
                    "results": [
                        {
                            "identity": env["peelf_id"],
                            "kind": "binary_function",
                            "name": "parse_packet",
                            "location": {"path": CPP_REL, "start_line": 4},
                            "payload": {
                                "producer": PEELF_DISSECTION_PRODUCER,
                                "function": "parse_packet",
                                "stack_frame_bytes": 672,
                                "has_stack_canary": False,
                                "local_buffers": [{"name": "buf", "type": "char[640]", "size_bytes": 640}],
                                "dominating_guards": [f"cmp rdi, \"{secret}\"; jne reject"],
                            },
                        }
                    ]
                }
            return env["core_no_bs"].find(**kwargs)

        def read_source_lines(self, *, identity: str) -> Any:
            return env["core_no_bs"].read_source_lines(identity=identity)

    v_raw_sec = build_view(pkg, _RawGuardCore(), ViewLimits())
    raw_serialized = json.dumps(v_raw_sec.document)
    assert secret not in raw_serialized
    assert "<redacted:" in raw_serialized


def test_poc_build_brief_includes_compiled_facts_supports_name_fallback_and_trims_gracefully(
    tmp_path: Path,
) -> None:
    extra_entities = [
        EntityRecord(
            LogicalIdentity.derive(EntityKind.BINARY_FUNCTION, SNAPSHOT, {"peelf": f"helper_{idx}"}),
            f"helper_{idx}",
            f"relay::helper_{idx}",
            f"helper_{idx} frame=128B canary=True",
            {
                "producer": PEELF_DISSECTION_PRODUCER,
                "function": f"helper_{idx}",
                "demangled_name": f"relay::helper_{idx}",
                "stack_frame_bytes": 128 + idx * 16,
                "has_stack_canary": True,
                "local_buffers": [{"name": f"tmp_{idx}", "type": "char[64]", "size_bytes": 64}],
                "dominating_guards": [f"cmp rsi, 0x40; jae fail_{idx}"],
            },
            _loc(CPP_REL, CPP_SOURCE, 4, 9),
        )
        for idx in (1, 2)
    ]
    env = _setup_workspace_and_cores(tmp_path / "brief", extra_peelf_entities=extra_entities)
    candidate = _poc_candidate(env["entry_id"], env["sink_id"])
    unit = env["unit"]
    headers = Headers(unit)
    sink = {"name": "relay::parse_packet", "path": CPP_REL, "line": 4}
    finding = {"label": "F1", "title": "Stack overflow in parse_packet", "lane": "lead", "missing_predicates": []}
    cfg = PocGenerationSettings.from_mapping(deepcopy(poc_support.settings_table()))

    base_view = build_view(env["package"], env["core_no_bs"], ViewLimits())

    # 1. Exact byte-identical Brief when build_security has no binary_function entities (or core has no build_security).
    brief_no_core = build_brief(
        candidate, finding=finding, package=env["package"], view=base_view,
        sink=sink, unit=unit, headers=headers, settings=cfg, core=None,
    )
    brief_no_bs = build_brief(
        candidate, finding=finding, package=env["package"], view=base_view,
        sink=sink, unit=unit, headers=headers, settings=cfg, core=env["core_no_bs"],
    )
    brief_empty_bs = build_brief(
        candidate, finding=finding, package=env["package"], view=base_view,
        sink=sink, unit=unit, headers=headers, settings=cfg, core=env["core_empty_bs"],
    )
    assert "compiled_functions" not in brief_no_core.document
    assert "compiled_functions" not in brief_no_bs.document
    assert canonical_json(brief_empty_bs.document) == canonical_json(brief_no_bs.document)
    assert brief_empty_bs == brief_no_bs

    # 2. Populated compiled_functions with frame, canary, buffer, and guard facts + schema validation.
    brief_peelf = build_brief(
        candidate, finding=finding, package=env["package"], view=base_view,
        sink=sink, unit=unit, headers=headers, settings=cfg, core=env["core_peelf"],
    )
    assert brief_peelf.document["schema"] == BRIEF_SCHEMA
    poc_schemas = SchemaSet(ROOT / "docs" / "schemas" / "poc-generation")
    if "poc-writer-brief.schema.json" in poc_schemas.documents:
        poc_schemas.validate("poc-writer-brief", brief_peelf.document)
    validate_schema(VIEW_SCHEMA_FILE, brief_peelf.document["package_view"], "embedded package view")

    compiled = brief_peelf.document["compiled_functions"]
    assert len(compiled) == 3
    primary = compiled[0]
    assert primary["ref"] == env["peelf_id"]
    assert primary["function"] == "relay::parse_packet"
    assert primary["stack_frame_bytes"] == 672
    assert primary["has_stack_canary"] is False
    assert primary["has_ibt_endbr"] is True
    assert primary["local_buffers"] == [
        {"name": "buf", "type": "char[640]", "size_bytes": 640, "frame_offset": -648}
    ]
    assert primary["dominating_guards"] == ["cmp rdx, 0x280; jae bounds_fail"]
    assert "frame=672B" in primary["summary"] and "buf:char[640]" in primary["summary"]

    # 3. Fallback lookup by bare/qualified function name when binary_function has no DWARF source location.
    env_unlocated = _setup_workspace_and_cores(tmp_path / "unloc", located=False)
    brief_by_name = build_brief(
        candidate, finding=finding, package=env_unlocated["package"], view=base_view,
        sink={"name": "relay::parse_packet", "path": HDR_REL, "line": 5},
        unit=unit, headers=headers, settings=cfg, core=env_unlocated["core_peelf"],
    )
    assert len(brief_by_name.document["compiled_functions"]) == 1
    assert brief_by_name.document["compiled_functions"][0]["ref"] == env_unlocated["peelf_id"]

    # 4. Graceful trimming / omission near max_brief_bytes instead of raising BriefTooLarge.
    base_size = len(canonical_json(brief_empty_bs.document))
    full_size = len(canonical_json(brief_peelf.document))
    assert full_size > base_size

    # Partial budget: room for at least 1 compiled entry, less than all 3.
    one_entry_size = len(canonical_json({**brief_empty_bs.document, "compiled_functions": compiled[:1]}))
    assert base_size < one_entry_size < full_size
    mid_table = deepcopy(poc_support.settings_table())
    mid_table["brief"]["max_brief_bytes"] = one_entry_size + 10
    mid_brief = build_brief(
        candidate, finding=finding, package=env["package"], view=base_view,
        sink=sink, unit=unit, headers=headers,
        settings=PocGenerationSettings.from_mapping(mid_table),
        core=env["core_peelf"],
    )
    assert 1 <= len(mid_brief.document["compiled_functions"]) < 3
    assert mid_brief.document["compiled_functions"][0]["ref"] == env["peelf_id"]
    assert len(canonical_json(mid_brief.document)) <= one_entry_size + 10

    # Zero-headroom budget: omits optional compiled_functions rather than failing BriefTooLarge.
    exact_table = deepcopy(poc_support.settings_table())
    exact_table["brief"]["max_brief_bytes"] = base_size
    exact_brief = build_brief(
        candidate, finding=finding, package=env["package"], view=base_view,
        sink=sink, unit=unit, headers=headers,
        settings=PocGenerationSettings.from_mapping(exact_table),
        core=env["core_peelf"],
    )
    assert "compiled_functions" not in exact_brief.document
    assert canonical_json(exact_brief.document) == canonical_json(brief_empty_bs.document)

    # Below base budget: still raises BriefTooLarge without dropping mandatory brief evidence.
    under_table = deepcopy(poc_support.settings_table())
    under_table["brief"]["max_brief_bytes"] = base_size - 1
    with pytest.raises(BriefTooLarge):
        build_brief(
            candidate, finding=finding, package=env["package"], view=base_view,
            sink=sink, unit=unit, headers=headers,
            settings=PocGenerationSettings.from_mapping(under_table),
            core=env["core_peelf"],
        )
