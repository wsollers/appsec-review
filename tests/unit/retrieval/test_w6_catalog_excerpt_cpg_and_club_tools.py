"""Focused Wave-6 Stream 4 regressions: IaC catalog/excerpt, shard/FileLock I/O, CPG sink_up, and Club tools."""
from __future__ import annotations

import json
from pathlib import Path
import sqlite3
from types import SimpleNamespace
from typing import Any

from jsonschema import Draft202012Validator

from appsec_review.config.exclusions import PathExclusions
from appsec_review.guidance.compose import compose_bundle, load_registry, verify_bundle
from appsec_review.jobs.job_code_graph_index.alternate_cpg import (
    ALTERNATE_CPG_SCHEMA,
    MAX_PATH_FRONTIER,
    find_interprocedural_paths,
    publish_alternate_cpg,
)
from appsec_review.jobs.job_independent_review_club.dissection_scope import (
    DISSECTION_ENTITY_PREFIXES,
    DISSECTION_INDEXES,
    DISSECTION_TOOLS,
    SAST_PRODUCER_JOBS,
)
from appsec_review.jobs.job_independent_review_club.manager import lookup_sast_blind_caller_entities
from appsec_review.jobs.job_security_tagging.crosswalk import load_crosswalk
from appsec_review.jobs.job_security_tagging.taxonomy import load_vocabulary
from appsec_review.jobs.job_target_catalog import build_job as build_target_catalog_job
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RelationKind,
    RelationRecord,
    RetrievalCore,
    SourceLocation,
    index_fingerprint,
    write_manifest,
)
from appsec_review.review.capability import (
    SCANNER_BLIND_FORBIDDEN_INDEXES,
    SCANNER_BLIND_FORBIDDEN_TOOLS,
    TOOL_INDEXES,
    TOOL_OBSERVATION_PREFIX,
    tool_has_granted_index,
)
from appsec_review.review.evidence import resolve_relation
from appsec_review.review.models import EvidenceRelation, Predicate
from appsec_review.review.models import RelationKind as EvidenceRelationKind
from appsec_review.runtime import UnitContext
from appsec_review.storage import file_sha256


REPO_ROOT = Path(__file__).resolve().parents[3]
RUN_ID = "2026-12-20-0001"
SNAPSHOT = "target-sha256:" + "4" * 64


def _build_shard(
    run_root: Path,
    *,
    name: str,
    shard_id: str,
    entities: list[EntityRecord],
    relations: list[RelationRecord] | None = None,
    producer: dict[str, Any] | None = None,
) -> IndexIdentity:
    fp = index_fingerprint(
        name=name,
        target_snapshot=SNAPSHOT,
        producer_artifacts=[{"sha256": "a" * 64}],
        tool_identity={"tool": "w6-s4", "name": name, "shard": shard_id},
        parser_identity="w6-parser/1",
        normalizer_identity="w6-normalizer/1",
        mapping_identity="w6-mapping/1",
    )
    shard_path = run_root / "data" / "indices" / name / shard_id / f"{fp}.sqlite"
    builder = IndexBuilder(
        shard_path,
        name=name,
        fingerprint=fp,
        target_snapshot=SNAPSHOT,
        shard_id=shard_id,
    )
    for ent in entities:
        builder.add_entity(ent)
    for rel in relations or ():
        builder.add_relation(rel)
    builder.add_coverage(name, "complete", None)
    sha = builder.build()
    return IndexIdentity(
        name,
        "appsec-review/retrieval-index/2",
        sha,
        fp,
        shard_path.relative_to(run_root).as_posix(),
        producer or {"job": "fixture", "shard": shard_id},
        (),
        shard_id,
    )


def _open_core(runs: Path, run_root: Path, target_root: Path, indexes: list[IndexIdentity]) -> RetrievalCore:
    manifest_path = run_root / "data" / "indices" / "manifests" / "w6.json"
    write_manifest(
        manifest_path,
        run_id=RUN_ID,
        target_snapshot=SNAPSHOT,
        target_root=target_root,
        indexes=indexes,
    )
    return RetrievalCore(
        runs,
        RUN_ID,
        manifest_path=manifest_path,
        manifest_sha256=file_sha256(manifest_path),
    )


def test_m2_18_catalog_language_none_iac_fts_and_legacy_excerpt_resilience(tmp_path: Path) -> None:
    target = tmp_path / "target"
    (target / "deploy" / "k8s").mkdir(parents=True)
    (target / "deploy" / "terraform").mkdir(parents=True)

    cmake_lines = [f"# cmake line {i}" for i in range(1, 56)] + [
        "set(W6_UNIQUE_CMAKE_FLAG ON)",
        "add_executable(studio_srv src/main.cpp)",
    ]
    (target / "CMakeLists.txt").write_text("\n".join(cmake_lines) + "\n", encoding="utf-8")

    k8s_lines = [f"# k8s manifest line {i}" for i in range(1, 48)] + [
        "serviceAccountName: w6-privileged-sa-token",
        "automountServiceAccountToken: true",
    ]
    k8s_file = target / "deploy" / "k8s" / "deployment.yaml"
    k8s_file.write_text("\n".join(k8s_lines) + "\n", encoding="utf-8")

    tf_lines = [f"# tf line {i}" for i in range(1, 42)] + ['cidr_blocks = ["0.0.0.0/0"] # w6_tf_open_ingress']
    (target / "deploy" / "terraform" / "main.tf").write_text("\n".join(tf_lines) + "\n", encoding="utf-8")

    docker_lines = [f"# docker line {i}" for i in range(1, 35)] + ["USER 0 # w6_docker_root_marker"]
    (target / "Dockerfile").write_text("\n".join(docker_lines) + "\n", encoding="utf-8")

    # Binary and non-UTF8 files with language=None must be safely skipped for FTS without crashing.
    (target / "fixture.bin").write_bytes(b"BIN\x00" + b"\xff\xfe" * 32)
    (target / "opaque.rawdata").write_bytes(b"\x80\x81\xfe\xff" * 16)

    runs = tmp_path / "runs"
    run_root = runs / RUN_ID
    attempt_root = run_root / "jobs" / "job_target_catalog" / "default" / "attempt_0001"
    attempt_root.mkdir(parents=True)

    cfg = SimpleNamespace(inventory_max_file_bytes=16 * 1024 * 1024, exclusions=PathExclusions())
    job_def = build_target_catalog_job()
    units_by_id = {u.unit_id: u for u in job_def.units}

    outputs: dict[str, Any] = {}
    fake_job = SimpleNamespace(
        run_root=run_root,
        attempt_root=attempt_root,
        target_root=target,
        source_fingerprint=SNAPSHOT,
        config=cfg,
    )
    part_ctx = UnitContext(
        fake_job, "repository_discovery.partition_repository",
        "repository_discovery", "partition_repository", attempt_root / "units" / "part", outputs,
    )
    outputs["repository_discovery.partition_repository"] = units_by_id[
        "repository_discovery.partition_repository"
    ].handler(part_ctx)

    idx_ctx = UnitContext(
        fake_job, "retrieval_indexes.build_path_index",
        "retrieval_indexes", "build_path_index", attempt_root / "units" / "path_idx", outputs,
    )
    path_idx_out = units_by_id["retrieval_indexes.build_path_index"].handler(idx_ctx)
    assert path_idx_out["gaps"] == []

    idx_ident = IndexIdentity(**{
        **path_idx_out["index_identity"],
        "gaps": tuple(path_idx_out["index_identity"]["gaps"]),
    })
    core = _open_core(runs, run_root, target, [idx_ident])

    for token, expected_path, min_lines in (
        ("W6_UNIQUE_CMAKE_FLAG", "CMakeLists.txt", len(cmake_lines)),
        ("w6-privileged-sa-token", "deploy/k8s/deployment.yaml", len(k8s_lines)),
        ("w6_tf_open_ingress", "deploy/terraform/main.tf", len(tf_lines)),
        ("w6_docker_root_marker", "Dockerfile", len(docker_lines)),
    ):
        hits = core.search(query=token, indexes=["source"])["results"]
        assert len(hits) == 1 and hits[0]["location"]["path"] == expected_path
        assert hits[0]["location"]["end_line"] == min_lines
        ex = core.read_excerpt(identity=hits[0]["identity"], context_lines=2)["results"][0]
        assert ex["excerpt_end_line"] == min_lines > 21
        assert token in ex["excerpt"]

    # Legacy end_line=1 source_file row resilience vs genuine line-1 symbol row:
    k8s_sha = file_sha256(k8s_file)
    legacy_sf_id = LogicalIdentity.derive(
        EntityKind.SOURCE_FILE, SNAPSHOT, {"path": "deploy/k8s/deployment.yaml", "legacy": True}
    )
    legacy_loc = SourceLocation(
        SNAPSHOT, "deploy/k8s/deployment.yaml", k8s_sha,
        0, k8s_file.stat().st_size, 1, 1, 1, 1,
        {"inventory_path": "deploy/k8s/deployment.yaml"}, "inventory-exact", 1.0,
    )
    line1_sym_id = LogicalIdentity.derive(
        EntityKind.SYMBOL, SNAPSHOT, {"path": "deploy/k8s/deployment.yaml", "sym": "line1"}
    )
    line1_loc = SourceLocation(
        SNAPSHOT, "deploy/k8s/deployment.yaml", k8s_sha,
        0, 18, 1, 1, 1, 18,
        {"line": 1}, "exact", 1.0,
    )
    legacy_runs = tmp_path / "legacy_runs"
    legacy_root = legacy_runs / RUN_ID
    s_src = _build_shard(
        legacy_root,
        name="source",
        shard_id="default",
        entities=[EntityRecord(legacy_sf_id, "deploy/k8s/deployment.yaml", "deploy/k8s/deployment.yaml", "", {}, legacy_loc)],
    )
    s_ana = _build_shard(
        legacy_root,
        name="analysis",
        shard_id="default",
        entities=[EntityRecord(line1_sym_id, "line1", "line1", "line1", {}, line1_loc)],
    )
    legacy_core = _open_core(legacy_runs, legacy_root, target, [s_src, s_ana])
    legacy_ex = legacy_core.read_excerpt(identity=legacy_sf_id.value, context_lines=2)["results"][0]
    assert legacy_ex["excerpt_end_line"] == len(k8s_lines) > 21
    assert "w6-privileged-sa-token" in legacy_ex["excerpt"]

    sym_ex = legacy_core.read_excerpt(identity=line1_sym_id.value, context_lines=2)["results"][0]
    assert sym_ex["excerpt_end_line"] == 3


def test_citation_in_windows_1252_source_resolves_against_original_bytes(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    first = b"// R\xe9sum\xe9 parser\r\n"
    body = b"void copy_name(char* out, const char* in) { strcpy(out, in); } // \xa9\r\n"
    path = target / "names.cpp"
    path.write_bytes(first + body)
    location = SourceLocation(
        SNAPSHOT, "names.cpp", file_sha256(path), len(first), len(first) + len(body), 2, 2, 1, 1,
        {"line": 2}, "source-line-exact", 1.0,
    )
    symbol = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"path": "names.cpp", "name": "copy_name"})
    runs = tmp_path / "runs"
    run_root = runs / RUN_ID
    shard = _build_shard(run_root, name="analysis", shard_id="default",
                         entities=[EntityRecord(symbol, "copy_name", "copy_name", "copy_name", {}, location)])
    core = _open_core(runs, run_root, target, [shard])

    excerpt = core.read_excerpt(identity=symbol.value, context_lines=0)
    assert excerpt["coverage_gaps"] == []
    assert "strcpy(out, in); } // \u00a9" in excerpt["results"][0]["excerpt"]
    relation = resolve_relation(
        core, claim_id="claim-" + "1" * 64, predicate=Predicate.AFFECTED_CONSTRUCT, kind=EvidenceRelationKind.SUPPORTS,
        entity_id=symbol.value, producing_cell_id="cell-" + "1" * 64, retrieval_receipt_sha256="a" * 64,
    )
    assert isinstance(relation, EvidenceRelation)
    assert relation.kind is EvidenceRelationKind.SUPPORTS and relation.complete


def test_narrow_read_excerpt_and_batched_resolve_identities_telemetry(tmp_path: Path) -> None:
    target = tmp_path / "target"
    (target / "src").mkdir(parents=True)
    src_file = target / "src" / "handler.cpp"
    src_file.write_text("int handle() {\n  return 42;\n}\n", encoding="utf-8")
    src_sha = file_sha256(src_file)
    loc = SourceLocation(
        SNAPSHOT, "src/handler.cpp", src_sha, 0, src_file.stat().st_size, 1, 3, 1, 1,
        {"path": "src/handler.cpp"}, "inventory-exact", 1.0,
    )

    sf_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": "src/handler.cpp"})
    fallback_sym_id = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"name": "in_inventory"})
    pii_span_id = LogicalIdentity.derive(EntityKind.SOURCE_SPAN, SNAPSHOT, {"pii": "1"})
    batch_ids = [
        LogicalIdentity.derive(EntityKind.AST_NODE, SNAPSHOT, {"idx": i})
        for i in range(12)
    ]

    runs = tmp_path / "runs"
    run_root = runs / RUN_ID
    shards = [
        _build_shard(
            run_root, name="source", shard_id="default",
            entities=[EntityRecord(sf_id, "src/handler.cpp", "src/handler.cpp", src_file.read_text(), {}, loc)],
        ),
        _build_shard(
            run_root, name="analysis", shard_id="ast",
            entities=[EntityRecord(bid, f"n{i}", f"n{i}", "node", {}, loc) for i, bid in enumerate(batch_ids[:8])],
        ),
        _build_shard(
            run_root, name="inventory", shard_id="fallback",
            entities=[EntityRecord(fallback_sym_id, "in_inventory", "in_inventory", "sym", {}, loc)],
        ),
        _build_shard(
            run_root, name="tags", shard_id="pii",
            entities=[EntityRecord(pii_span_id, "pii", "data:personal-flow:email", "", {"privacy_metadata_only": True}, loc)],
        ),
        _build_shard(run_root, name="observations", shard_id="obs", entities=[]),
    ]
    core = _open_core(runs, run_root, target, shards)

    ex = core.read_excerpt(identity=sf_id.value, context_lines=1)
    assert "return 42;" in ex["results"][0]["excerpt"]
    log_path = run_root / "data" / "logs" / "pipeline.jsonl"
    events = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    excerpt_find_subops = [
        e for e in events
        if e["event_type"] == "RETRIEVAL_SUBOP_COMPLETED" and e["details"].get("parent_tool") == "read_excerpt"
    ]
    assert len(excerpt_find_subops) == 1
    assert excerpt_find_subops[0]["details"]["filters"]["indexes"] == ["source"]
    assert excerpt_find_subops[0]["details"]["shards_candidate"] == 1

    # Fallback when symbol resides in non-default index ("inventory"):
    fb_ex = core.read_excerpt(identity=fallback_sym_id.value)
    assert len(fb_ex["results"]) == 1 and fb_ex["results"][0]["index"] == "inventory"

    # Privacy metadata withholding remains enforced:
    pii_ex = core.read_excerpt(identity=pii_span_id.value)
    assert pii_ex["results"] == []
    assert any("metadata, not source text" in g for g in pii_ex["coverage_gaps"])

    # Batch resolve_identities emits ONE aggregated subop event instead of N per-ID subops:
    before_count = len(log_path.read_text(encoding="utf-8").splitlines())
    req_ids = [b.value for b in batch_ids]
    resolved = core.resolve_identities(req_ids, indexes=("analysis",))
    assert len(resolved) == 12
    assert sum(len(v["results"]) for v in resolved.values()) == 8
    after_lines = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()[before_count:]]
    subops = [e for e in after_lines if e["event_type"] == "RETRIEVAL_SUBOP_COMPLETED"]
    queries = [e for e in after_lines if e["event_type"] == "RETRIEVAL_QUERY"]
    assert len(subops) == 1 and len(queries) == 1
    assert subops[0]["details"]["result_count"] == 8
    assert subops[0]["details"]["filters"]["identity_count"] == 12
    assert subops[0]["details"]["filters"]["hit_count"] == 8
    assert subops[0]["details"]["filters"]["miss_count"] == 4

    # Single-ID resolve_identities preserves exact single-call subop shape:
    single_before = len(log_path.read_text(encoding="utf-8").splitlines())
    single_res = core.resolve_identities([batch_ids[0].value], indexes=("analysis",))
    assert len(single_res[batch_ids[0].value]["results"]) == 1
    single_events = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()[single_before:]]
    single_subops = [e for e in single_events if e["event_type"] == "RETRIEVAL_SUBOP_COMPLETED"]
    assert len(single_subops) == 1
    assert single_subops[0]["details"]["filters"]["identity"] == batch_ids[0].value


def test_m2_09_fts_search_prioritizes_first_party_ahead_of_third_party(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    runs = tmp_path / "runs"
    run_root = runs / RUN_ID

    entities: list[EntityRecord] = []
    for i, prefix in enumerate(["third_party/lz4", "vendor/sdk", "external/fmt"] * 5):
        p = f"{prefix}/codec_{i}.cpp"
        loc = SourceLocation(SNAPSHOT, p, "b" * 64, 0, 100, 1, 10, 1, 1, {"p": p}, "exact", 1.0)
        eid = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"p": p})
        # Repeat search term heavily so raw BM25 favors 3P unless path_tier deprioritizes it!
        entities.append(EntityRecord(
            eid, f"parse_packet_{i}", f"parse_packet_{i}",
            "parse_packet " * 12 + "vendored_only_marker",
            {"disposition": "THIRD_PARTY"}, loc,
        ))

    for p in ("src/net/packet.cpp", "app/gateway.cpp"):
        loc = SourceLocation(SNAPSHOT, p, "c" * 64, 0, 100, 1, 10, 1, 1, {"p": p}, "exact", 1.0)
        eid = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"p": p})
        entities.append(EntityRecord(eid, "parse_packet", "parse_packet", "parse_packet once", {}, loc))

    shard = _build_shard(run_root, name="analysis", shard_id="clangd", entities=entities)
    core = _open_core(runs, run_root, target, [shard])

    top = core.search(query="parse_packet", indexes=["analysis"], limit=5)["results"]
    top_paths = [r["location"]["path"] for r in top]
    assert top_paths[:2] == ["app/gateway.cpp", "src/net/packet.cpp"] or set(top_paths[:2]) == {
        "src/net/packet.cpp", "app/gateway.cpp"
    }

    # Direct search for a vendored-only symbol still returns 3P matches when no 1P match exists:
    vendored = core.search(query="vendored_only_marker", indexes=["analysis"], limit=5)["results"]
    assert len(vendored) == 5
    assert all(
        any(seg in r["location"]["path"] for seg in ("third_party/", "vendor/", "external/"))
        for r in vendored
    )


def test_m2_07_tool_indexes_100_percent_parity() -> None:
    assert set(TOOL_INDEXES) <= set(RetrievalCore._TOOL_INDEXES)
    core_projected = {k: frozenset(v) for k, v in RetrievalCore._TOOL_INDEXES.items() if k in TOOL_INDEXES}
    assert core_projected == dict(TOOL_INDEXES)
    assert TOOL_INDEXES["query_observations"] == frozenset({"observations", "precomputed"})
    assert TOOL_INDEXES["query_codeql_neighborhood"] == frozenset({"graph"})
    assert TOOL_INDEXES["query_debug_symbols"] == frozenset({"debug_symbols"})
    assert TOOL_INDEXES["query_sanitizer_readiness"] == frozenset({"build_security", "inventory"})
    assert TOOL_INDEXES["query_engineering_signals"] == frozenset({
        "precomputed", "history", "priority", "analysis", "observations", "evidence"
    })


def test_m2_14_query_call_paths_sink_up_reverse_bfs_beats_alphabetical_frontier(tmp_path: Path) -> None:
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []

    # Create more alphabetically-earlier decoy functions than MAX_PATH_FRONTIER (555)!
    decoy_count = MAX_PATH_FRONTIER + 60
    for i in range(decoy_count):
        nid = f"cpg:fn:decoy_{i:04d}"
        nxt = f"cpg:fn:decoy_leaf_{i:04d}"
        nodes.append({
            "schema": ALTERNATE_CPG_SCHEMA, "record_type": "cpg_node",
            "node_id": nid, "node_kind": "function", "name": f"decoy_{i}",
            "qualified_name": f"decoy_{i}", "language": "cpp",
            "path": f"app/decoy_{i:04d}.cpp", "start_line": 1, "end_line": 5,
            "is_entrypoint": True, "resolution_tier": "clangd_semantic",
        })
        nodes.append({
            "schema": ALTERNATE_CPG_SCHEMA, "record_type": "cpg_node",
            "node_id": nxt, "node_kind": "function", "name": f"decoy_leaf_{i}",
            "qualified_name": f"decoy_leaf_{i}", "language": "cpp",
            "path": f"app/decoy_{i:04d}.cpp", "start_line": 10, "end_line": 15,
            "is_entrypoint": False, "resolution_tier": "clangd_semantic",
        })
        edges.append({
            "schema": ALTERNATE_CPG_SCHEMA, "record_type": "cpg_edge",
            "edge_id": f"e:decoy:{i}", "edge_kind": "CALLS",
            "source_id": nid, "target_id": nxt, "resolution_tier": "clangd_semantic",
            "path": f"app/decoy_{i:04d}.cpp", "line": 3, "exact": True,
            "evidence": [], "guard_dominators": [],
        })

    for nid, name, line, is_ep in (
        ("cpg:fn:src_entry", "handle_packet", 10, True),
        ("cpg:fn:src_mid", "dispatch_frame", 30, False),
        ("cpg:fn:src_sink", "append_segment", 60, False),
    ):
        nodes.append({
            "schema": ALTERNATE_CPG_SCHEMA, "record_type": "cpg_node",
            "node_id": nid, "node_kind": "function", "name": name,
            "qualified_name": f"wire::{name}", "language": "cpp",
            "path": "src/protocol.cpp", "start_line": line, "end_line": line + 10,
            "is_entrypoint": is_ep, "resolution_tier": "clangd_semantic",
        })
    edges.extend([
        {
            "schema": ALTERNATE_CPG_SCHEMA, "record_type": "cpg_edge",
            "edge_id": "e:src:1", "edge_kind": "CALLS",
            "source_id": "cpg:fn:src_entry", "target_id": "cpg:fn:src_mid",
            "resolution_tier": "clangd_semantic", "path": "src/protocol.cpp", "line": 14,
            "exact": True, "evidence": [], "guard_dominators": [],
        },
        {
            "schema": ALTERNATE_CPG_SCHEMA, "record_type": "cpg_edge",
            "edge_id": "e:src:2", "edge_kind": "CALLS",
            "source_id": "cpg:fn:src_mid", "target_id": "cpg:fn:src_sink",
            "resolution_tier": "clangd_semantic", "path": "src/protocol.cpp", "line": 35,
            "exact": True, "evidence": [], "guard_dominators": [],
        },
    ])

    cpg_doc = {
        "schema": ALTERNATE_CPG_SCHEMA,
        "run_id": RUN_ID,
        "target_snapshot": SNAPSHOT,
        "nodes": nodes,
        "edges": edges,
        "paths": [],
    }
    diag: dict[str, Any] = {}
    paths = find_interprocedural_paths(cpg_doc, source=None, sink="append_segment", max_hops=3, max_paths=10, diagnostics=diag)
    assert not diag["truncated"] and "frontier_limit" not in diag["cuts"]
    assert [(p["source_name"], p["sink_name"], p["hop_count"]) for p in paths] == [
        ("dispatch_frame", "append_segment", 1),
        ("handle_packet", "append_segment", 2),
    ]
    assert [h["source_name"] for h in paths[1]["hops"]] == ["handle_packet", "dispatch_frame"]
    assert [h["target_name"] for h in paths[1]["hops"]] == ["dispatch_frame", "append_segment"]

    schema = json.loads((REPO_ROOT / "docs/schemas/code-graph-index/alternate-cpg.schema.json").read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema)
    for p in paths:
        validator.validate(p)

    # Also verify through published SQLite shard + RetrievalCore.query_call_paths:
    runs = tmp_path / "runs"
    run_root = runs / RUN_ID
    run_root.mkdir(parents=True)
    _, cpg_idx = publish_alternate_cpg(
        run_root, run_root / "jobs/job_code_graph_index/default/attempt_0001/out",
        cpg_doc, job_id="job_code_graph_index", unit_id="test",
    )
    core = _open_core(runs, run_root, tmp_path, [cpg_idx])
    core.prepare_graph_lookup()
    queried = core.query_call_paths(source=None, sink="append_segment", max_hops=3, limit=10)
    assert len(queried["results"]) == 2
    assert queried["results"][1]["source_name"] == "handle_packet"


def test_m2_01_m2_02_club_verifier_callers_and_sast_blind_tool_grants(tmp_path: Path) -> None:
    target = tmp_path / "target"
    (target / "src").mkdir(parents=True)
    src = target / "src" / "udp.cpp"
    src.write_text("void handle_pkt() { verify_ticket(); }\nvoid verify_ticket() {}\n", encoding="utf-8")
    src_sha = file_sha256(src)
    loc_caller = SourceLocation(SNAPSHOT, "src/udp.cpp", src_sha, 0, 38, 1, 1, 1, 1, {"l": 1}, "exact", 1.0)
    loc_callee = SourceLocation(SNAPSHOT, "src/udp.cpp", src_sha, 39, 62, 2, 2, 1, 1, {"l": 2}, "exact", 1.0)

    caller_sym = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"sym": "handle_pkt"})
    callee_sym = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"sym": "verify_ticket_graph"})
    exe_id = LogicalIdentity.derive(EntityKind.EXECUTABLE, SNAPSHOT, {"exe": "udp-srv"})
    bin_fn_id = LogicalIdentity.derive(EntityKind.BINARY_FUNCTION, SNAPSHOT, {"bf": "verify_ticket"})
    ir_id = LogicalIdentity.derive(EntityKind.IR_ENTITY, SNAPSHOT, {"ir": "verify_ticket"})
    obs_id = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"obs": "sast-1"})

    cpg_doc = {
        "schema": ALTERNATE_CPG_SCHEMA,
        "run_id": RUN_ID,
        "target_snapshot": SNAPSHOT,
        "nodes": [
            {
                "schema": ALTERNATE_CPG_SCHEMA, "record_type": "cpg_node",
                "node_id": "cpg:fn:caller", "node_kind": "function",
                "name": "handle_pkt", "qualified_name": "udp::handle_pkt",
                "language": "cpp", "path": "src/udp.cpp", "start_line": 1, "end_line": 1,
                "is_entrypoint": True, "resolution_tier": "clangd_semantic",
            },
            {
                "schema": ALTERNATE_CPG_SCHEMA, "record_type": "cpg_node",
                "node_id": "cpg:fn:callee", "node_kind": "function",
                "name": "verify_ticket", "qualified_name": "udp::verify_ticket",
                "language": "cpp", "path": "src/udp.cpp", "start_line": 2, "end_line": 2,
                "is_entrypoint": False, "resolution_tier": "clangd_semantic",
            },
        ],
        "edges": [
            {
                "schema": ALTERNATE_CPG_SCHEMA, "record_type": "cpg_edge",
                "edge_id": "e:call:1", "edge_kind": "CALLS",
                "source_id": "cpg:fn:caller", "target_id": "cpg:fn:callee",
                "resolution_tier": "clangd_semantic", "path": "src/udp.cpp", "line": 1,
                "exact": True, "evidence": [{"identity": obs_id.value}], "guard_dominators": [],
            }
        ],
        "paths": [],
    }

    runs = tmp_path / "runs"
    run_root = runs / RUN_ID
    run_root.mkdir(parents=True)
    _, cpg_idx = publish_alternate_cpg(
        run_root, run_root / "jobs/job_code_graph_index/default/attempt_0001/out",
        cpg_doc, job_id="job_code_graph_index", unit_id="test",
    )
    graph_shard = _build_shard(
        run_root, name="graph", shard_id="syms",
        entities=[
            EntityRecord(caller_sym, "handle_pkt", "udp::handle_pkt", "", {"qualified_name": "udp::handle_pkt"}, loc_caller),
            EntityRecord(callee_sym, "verify_ticket", "udp::verify_ticket", "", {"qualified_name": "udp::verify_ticket"}, loc_callee),
        ],
    )
    art_shard = _build_shard(
        run_root, name="artifacts", shard_id="exec",
        entities=[EntityRecord(exe_id, "udp-srv", "udp-srv", "", {"kind": "executable"}, None)],
        relations=[RelationRecord(RelationKind.DERIVED_FROM, ir_id.value, exe_id.value, True, 1.0)],
    )
    comp_shard = _build_shard(
        run_root, name="compiled", shard_id="ir",
        entities=[EntityRecord(ir_id, "verify_ticket", "udp::verify_ticket(int)", "", {"demangled_name": "udp::verify_ticket(int)"}, loc_callee)],
    )
    bs_shard = _build_shard(
        run_root, name="build_security", shard_id="bf",
        entities=[EntityRecord(bin_fn_id, "verify_ticket", "udp::verify_ticket(int)", "", {"demangled_name": "udp::verify_ticket(int)"}, loc_callee)],
    )
    core = _open_core(runs, run_root, target, [cpg_idx, graph_shard, art_shard, comp_shard, bs_shard])
    core.prepare_graph_lookup()

    for cand_eid in (callee_sym.value, exe_id.value, bin_fn_id.value):
        c_ids, c_edges = lookup_sast_blind_caller_entities(core, [cand_eid, obs_id.value])
        assert caller_sym.value in c_ids
        assert all(not cid.startswith(TOOL_OBSERVATION_PREFIX) for cid in c_ids)
        assert len(c_edges) >= 1

    # SAST-blind dissection invariants & registry bundle composition:
    assert {"query_doc_drift", "query_change_context", "query_owasp_gaps"} <= set(DISSECTION_TOOLS)
    assert set(DISSECTION_TOOLS).isdisjoint({
        "query_observations", "query_codeql", "query_sca_reachability", "query_hotspots", "query_owasp_workbench"
    })
    assert set(DISSECTION_TOOLS).isdisjoint(SCANNER_BLIND_FORBIDDEN_TOOLS)
    assert set(DISSECTION_INDEXES).isdisjoint(SCANNER_BLIND_FORBIDDEN_INDEXES)
    assert SAST_PRODUCER_JOBS >= {
        "job_evidence_collection", "job_codeql_analysis", "job_clang_static_analysis",
        "job_cbmc_analysis", "job_artifact_security_analysis",
    }
    assert TOOL_OBSERVATION_PREFIX not in DISSECTION_ENTITY_PREFIXES
    for tool in DISSECTION_TOOLS:
        assert tool_has_granted_index(tool, DISSECTION_INDEXES, scanner_blind=True)

    registry = load_registry(REPO_ROOT)
    tax_dir = REPO_ROOT / "data" / "reference" / "taxonomy"
    vocab = load_vocabulary(tax_dir / "vocabulary.json", file_sha256(tax_dir / "vocabulary.json"))
    xwalk = load_crosswalk(tax_dir / "crosswalk.json", file_sha256(tax_dir / "crosswalk.json"), vocab)

    for club_role, club_task in (
        ("club_team_lead", "select_and_frame_area"),
        ("club_outside_in_reviewer", "outside_in_reading"),
        ("club_inside_out_reviewer", "inside_out_reading"),
        ("club_blue_challenger", "embedded_blue_challenge"),
    ):
        r_tools = set(registry["roles"][club_role]["tools"])
        assert {"query_doc_drift", "query_change_context", "query_owasp_gaps"} <= r_tools
        assert r_tools.isdisjoint({"query_observations", "query_codeql", "query_sca_reachability"})
        bundle = compose_bundle(
            REPO_ROOT, role=club_role, persona="memory_safety_native", stack="cpp_rpc_service",
            task=club_task, task_input={"cohort": "w6-s4"},
            capability={
                "granted_tools": ["find", "query_change_context", "query_doc_drift", "query_owasp_gaps", "read_excerpt"],
                "receipt_id": f"cap-{club_role}",
            },
            vocabulary=vocab, crosswalk=xwalk, job="independent-review-club",
        )
        assert verify_bundle(bundle) == bundle["sha256"]

    for isr_role, isr_task in (
        ("hypothesis_hunter", "sink_up"),
        ("red_team_analyst", "lead_red_stack"),
        ("blue_team_refuter", "blue_control"),
        ("independent_verifier", "blind_verifier"),
        ("adjudication_judge", "adjudicate_claim"),
        ("attack_chain_analyst", "chain_composer"),
    ):
        assert "query_precomputed" in registry["roles"][isr_role]["tools"]
        bundle = compose_bundle(
            REPO_ROOT, role=isr_role,
            persona="generalist" if isr_role == "adjudication_judge" else "memory_safety_native",
            stack="cpp_rpc_service", task=isr_task, task_input={"package_id": "pkg-w6-s4"},
            capability={"granted_tools": ["find", "query_precomputed", "read_excerpt"], "receipt_id": f"cap-{isr_role}"},
            vocabulary=vocab, crosswalk=xwalk,
        )
        assert verify_bundle(bundle) == bundle["sha256"]


def test_an_advisory_is_found_by_every_name_it_is_published_under(tmp_path: Path) -> None:
    from appsec_review.review.packages import _ScaReachabilityContext

    run_root, target = tmp_path / "runs" / RUN_ID, tmp_path / "target"
    run_root.mkdir(parents=True)
    target.mkdir()
    payload = {"signal_kind": "sca_reachability", "advisory_id": "CVE-2020-0001", "cve_ids": ["CVE-2020-0001"],
               "aliases": ["GHSA-aaaa-aaaa-aaaa", "PYSEC-2020-1"], "package_name": "danger",
               "reachability": "reachability_unknown"}
    identity = LogicalIdentity.derive(EntityKind.REVIEW_SIGNAL, SNAPSHOT, {"advisory": "CVE-2020-0001"})
    shard = _build_shard(run_root, name="inventory", shard_id="dependency-intelligence",
                         entities=[EntityRecord(identity, "sca:1", "SCA", "SCA", payload)],
                         producer={"job": "job_dependency_intelligence"})
    core = _open_core(tmp_path / "runs", run_root, target, [shard])
    for name in ("CVE-2020-0001", "GHSA-aaaa-aaaa-aaaa", "PYSEC-2020-1"):
        assert len(core.query_sca_reachability(advisory_id=name)["results"]) == 1
    assert core.query_sca_reachability(advisory_id="GHSA-bbbb-bbbb-bbbb")["results"] == []

    dependency_shard = {"name": "inventory", "producer": {"job": "job_dependency_intelligence"}}
    row = {"identity": identity.value, "kind": "review_signal", "name": "SCA", "payload": payload}
    context = _ScaReachabilityContext(SimpleNamespace(
        source_files=(), select=lambda accept: [dependency_shard] if accept(dependency_shard) else [],
        shard_sha256=lambda _: "a" * 64, store=SimpleNamespace(
            entities=lambda shards, kinds=None: [row] if kinds is None else [], relations=lambda shards, kinds=None: [])))
    lead = SimpleNamespace(family="dependency_advisory", rule_id="GHSA-aaaa-aaaa-aaaa", advisory=None,
                           observation_id="missing")
    assert [match[0] for match in context.matching_signals(lead)] == [identity.value]
