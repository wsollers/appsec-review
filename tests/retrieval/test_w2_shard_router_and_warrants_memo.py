"""Focused unit tests for Wave-2 Stream 3 retrieval shard routing, LRU query cache,
warrant obligation memoization, and Alternate CPG call-site coverage-gap bucketing.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import sqlite3
import sys
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.graph.contract import (
    ADMISSIBILITY_RULE as GRAPH_ADMISSIBILITY_RULE,
    GRAPH_FACT_SCHEMA,
)
from appsec_review.indexing.store import (
    ENTITIES_IDENTITY_INDEX_SQL,
    ensure_entities_identity_index,
)
from appsec_review.jobs.job_code_graph_index.alternate_cpg import (
    ALTERNATE_CPG_SCHEMA,
    ALTERNATE_CPG_SHARD_ID,
    bucket_call_site_coverage_gaps,
    publish_alternate_cpg,
)
from appsec_review.retrieval import (
    BoundedQueryCache,
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RelationKind,
    RelationRecord,
    RetrievalCore,
    RetrievalLimits,
    SourceLocation,
    index_fingerprint,
    write_manifest,
)
from appsec_review.retrieval.core import RetrievalIntegrityError
from appsec_review.retrieval.router import make_cached_query_entry
from appsec_review.review.cell_retrieval import ScannerBlindRetrievalCore
from appsec_review.review.models import (
    Admissibility,
    Claim,
    ClaimState,
    Lane,
    Predicate,
    RelationKind as ReviewRelationKind,
    SecurityPredicate,
)
from appsec_review.review.warrants import (
    WarrantScope,
    _safe_find_one,
    _safe_trace,
    bind_claim_subject,
    evaluate_warrant,
    sinks_in_file,
)
from appsec_review.storage import file_sha256

RUN_ID = "2026-12-17-9903"
SNAPSHOT = "target-sha256:" + "3" * 64


def _build_multi_shard_fixture(
    tmp_path: Path,
    *,
    legacy_mega_gap: str | None = None,
) -> tuple[Path, Path, str, dict[str, str]]:
    runs = tmp_path / "runs"
    run_root = runs / RUN_ID
    target = tmp_path / "target"
    (target / "app" / "src").mkdir(parents=True)
    (target / "other").mkdir(parents=True)

    f_app = target / "app" / "src" / "economy.cpp"
    f_app.write_text(
        "void copy_buf(char *dst, const char *src, int n) {\n  memcpy(dst, src, n);\n}\n",
        encoding="utf-8",
    )
    f_other = target / "other" / "util.cpp"
    f_other.write_text("int add_one(int x) { return x + 1; }\n", encoding="utf-8")

    sha_app = file_sha256(f_app)
    sha_other = file_sha256(f_other)

    loc_app = SourceLocation(
        SNAPSHOT, "app/src/economy.cpp", sha_app, 0, f_app.stat().st_size,
        1, 3, 1, 1, {"line": 2}, "exact", 1.0,
    )
    loc_sink = SourceLocation(
        SNAPSHOT, "app/src/economy.cpp", sha_app, 50, 72,
        2, 2, 3, 22, {"line": 2}, "exact", 1.0,
    )
    loc_other = SourceLocation(
        SNAPSHOT, "other/util.cpp", sha_other, 0, f_other.stat().st_size,
        1, 1, 1, 36, {"line": 1}, "exact", 1.0,
    )

    ids = {
        "file_app": LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"p": "app/src/economy.cpp"}).value,
        "file_other": LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"p": "other/util.cpp"}).value,
        "sym_copy": LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"fn": "copy_buf"}).value,
        "sym_add": LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"fn": "add_one"}).value,
        "sink_memcpy": LogicalIdentity.derive(EntityKind.SINK_SITE, SNAPSHOT, {"sink": "memcpy:2"}).value,
        "guard_len": LogicalIdentity.derive(EntityKind.GUARD_FACT, SNAPSHOT, {"guard": "n_lt_64"}).value,
        "obs_tool": LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"obs": "semgrep:1"}).value,
        "bs_exec": LogicalIdentity.derive(EntityKind.EXECUTABLE, SNAPSHOT, {"bin": "gameserver"}).value,
        "bs_other": LogicalIdentity.derive(EntityKind.LIBRARY, SNAPSHOT, {"lib": "libutil.so"}).value,
        "artifact_bin": LogicalIdentity.derive(EntityKind.EXECUTABLE, SNAPSHOT, {"dwarf_bin": "app_bin"}).value,
        "dbg_sym": LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"dwarf_sym": "copy_buf"}).value,
        "missing": LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"fn": "does_not_exist"}).value,
    }

    shards: list[IndexIdentity] = []

    def add_shard(
        name: str,
        shard_id: str,
        entities: list[EntityRecord],
        relations: list[RelationRecord],
        *,
        producer: dict[str, Any] | None = None,
        gap: str | None = None,
        coverage_area: str | None = None,
    ) -> None:
        fp = index_fingerprint(
            name=name,
            target_snapshot=SNAPSHOT,
            producer_artifacts=[{"sha256": "a" * 64}],
            tool_identity={"tool": "fixture", "shard": shard_id},
            parser_identity="p/1",
            normalizer_identity="n/1",
            mapping_identity="m/1",
        )
        db_path = run_root / "data" / "indices" / name / shard_id / f"{fp}.sqlite"
        builder = IndexBuilder(db_path, name=name, fingerprint=fp, target_snapshot=SNAPSHOT, shard_id=shard_id)
        for ent in entities:
            builder.add_entity(ent)
        for rel in relations:
            builder.add_relation(rel)
        builder.add_coverage(coverage_area or shard_id, "partial" if gap else "complete", gap)
        sha = builder.build()
        shards.append(
            IndexIdentity(
                name,
                "appsec-review/retrieval-index/2",
                sha,
                fp,
                db_path.relative_to(run_root).as_posix(),
                producer or {"job": f"fixture_{name}"},
                (gap,) if gap else (),
                shard_id,
            )
        )

    add_shard(
        "source",
        "default",
        [
            EntityRecord(LogicalIdentity.parse(ids["file_app"]), "economy.cpp", "economy.cpp", "void copy_buf", {}, loc_app),
            EntityRecord(LogicalIdentity.parse(ids["file_other"]), "util.cpp", "util.cpp", "int add_one", {}, loc_other),
        ],
        [],
    )

    for idx in range(3):
        ast_id = LogicalIdentity.derive(EntityKind.AST_NODE, SNAPSHOT, {"ast": idx}).value
        add_shard(
            "analysis",
            f"ast-{idx}",
            [EntityRecord(LogicalIdentity.parse(ast_id), f"ast:{idx}", f"node_{idx}", "ast", {}, loc_other)],
            [],
            producer={"job": "job_tree_sitter_ast"},
            gap=f"ast-{idx} partial note",
        )

    sink_payload = {
        "schema": GRAPH_FACT_SCHEMA,
        "admissibility_rule": GRAPH_ADMISSIBILITY_RULE,
        "family": "sink_site",
        "scope": {"scope_id": "cpp-s1", "build_unit_id": "bu-app"},
        "result": {
            "sink_class": "memory_copy_length",
            "enclosing_function": {"symbol": ids["sym_copy"]},
            "destination": {"byte_size": 64},
            "length_operand": {"operand_index": 2, "signed": True},
        },
    }
    guard_payload = {
        "schema": GRAPH_FACT_SCHEMA,
        "admissibility_rule": GRAPH_ADMISSIBILITY_RULE,
        "family": "guard_fact",
        "scope": {"scope_id": "cpp-s1", "build_unit_id": "bu-app"},
        "result": {
            "guard_state": "explicit_upper_and_lower_bound",
            "sink": {"identity": ids["sink_memcpy"]},
            "operand_index": 2,
            "upper_bound": 64,
            "lower_bound": 0,
            "enclosing_function": {"symbol": ids["sym_copy"]},
        },
    }
    add_shard(
        "graph",
        "cpp-s1-call_site",
        [
            EntityRecord(LogicalIdentity.parse(ids["sym_copy"]), "copy_buf", "copy_buf", "copy_buf", {"scope": {"scope_id": "cpp-s1", "build_unit_id": "bu-app"}}, loc_app),
            EntityRecord(LogicalIdentity.parse(ids["sym_add"]), "add_one", "add_one", "add_one", {"scope": {"scope_id": "cpp-s1", "build_unit_id": "bu-other"}}, loc_other),
        ],
        [RelationRecord(RelationKind.CONTAINS, ids["sym_copy"], ids["sink_memcpy"], True, 1.0)],
        producer={"job": "job_code_graph_index", "family": "call_site", "scope_id": "cpp-s1"},
    )
    add_shard(
        "graph",
        "cpp-s1-sink_site",
        [EntityRecord(LogicalIdentity.parse(ids["sink_memcpy"]), "memcpy", "memcpy", "memcpy(dst, src, n)", sink_payload, loc_sink)],
        [],
        producer={"job": "job_code_graph_index", "family": "sink_site", "scope_id": "cpp-s1"},
    )
    add_shard(
        "graph",
        "cpp-s1-guard_fact",
        [EntityRecord(LogicalIdentity.parse(ids["guard_len"]), "guard:n", "n <= 64", "if (n >= 0 && n <= 64)", guard_payload, loc_app)],
        [RelationRecord(RelationKind.GUARDS, ids["guard_len"], ids["sink_memcpy"], True, 1.0)],
        producer={"job": "job_code_graph_index", "family": "guard_fact", "scope_id": "cpp-s1"},
    )
    for fam in ("entry_point", "dataflow_path", "range_fact"):
        add_shard(
            "graph",
            f"cpp-s1-{fam}",
            [],
            [],
            producer={"job": "job_code_graph_index", "family": fam, "scope_id": "cpp-s1"},
        )

    add_shard(
        "observations",
        "semgrep",
        [EntityRecord(LogicalIdentity.parse(ids["obs_tool"]), "semgrep:1", "c-memcpy", "memcpy", {"producer": "semgrep"}, loc_sink)],
        [RelationRecord(RelationKind.OBSERVED_AT, ids["obs_tool"], ids["file_app"], True, 1.0)],
    )
    add_shard("observations", "empty-scanner", [], [], gap="empty scanner partial")

    add_shard(
        "build_security",
        "default",
        [
            EntityRecord(LogicalIdentity.parse(ids["bs_exec"]), "gameserver", "gameserver", "pie", {"project": "proj-game", "configuration": "release"}),
            EntityRecord(LogicalIdentity.parse(ids["bs_other"]), "libutil", "libutil", "relro", {"project": "proj-util", "configuration": "debug"}),
        ],
        [],
    )

    add_shard(
        "artifacts",
        "default",
        [EntityRecord(LogicalIdentity.parse(ids["artifact_bin"]), "app_bin", "app_bin", "elf", {"sha256": "d" * 64})],
        [],
    )
    add_shard(
        "debug_symbols",
        "symbols-clang_dwarf",
        [
            EntityRecord(
                LogicalIdentity.parse(ids["dbg_sym"]),
                "dwarf:copy_buf",
                "copy_buf",
                "copy_buf",
                {
                    "record_kind": "symbol",
                    "artifact_identity": ids["artifact_bin"],
                    "artifact_sha256": "d" * 64,
                    "debug_sha256": "e" * 64,
                    "native_key": "die:1",
                    "lookup_names": ["copy_buf"],
                    "compiler_target": "clang",
                },
                loc_app,
            )
        ],
        [RelationRecord(RelationKind.SAME_AS, ids["dbg_sym"], ids["sink_memcpy"], True, 1.0)],
        producer={"job": "job_debug_symbol_indexing", "compiler_target": "clang"},
        coverage_area=ids["artifact_bin"],
    )

    cpg_doc = {
        "schema": ALTERNATE_CPG_SCHEMA,
        "run_id": RUN_ID,
        "target_snapshot": SNAPSHOT,
        "languages": ["cpp"],
        "max_hops": 6,
        "max_slice_depth": 8,
        "counts": {"nodes": 2, "edges": 1, "paths": 1},
        "resolution_breakdown": {"codeql_semantic": 1},
        "traversal": {"visited_states": 2, "inspected_edges": 1, "cuts": {}, "truncated": False, "gaps": []},
        "gaps": [legacy_mega_gap] if legacy_mega_gap else [],
        "nodes": [
            {
                "schema": ALTERNATE_CPG_SCHEMA,
                "record_type": "cpg_node",
                "node_id": "fn:copy_buf",
                "node_kind": "function",
                "name": "copy_buf",
                "qualified_name": "copy_buf",
                "language": "cpp",
                "path": "app/src/economy.cpp",
                "start_line": 1,
                "end_line": 3,
                "function_id": "fn:copy_buf",
                "resolution_tier": "codeql_semantic",
                "producers": ["codeql"],
                "evidence": [{"producer": "codeql", "exact": True, "confidence": 0.95}],
                "guard_dominators": [],
                "is_entrypoint": True,
            },
            {
                "schema": ALTERNATE_CPG_SCHEMA,
                "record_type": "cpg_node",
                "node_id": "sink:memcpy",
                "node_kind": "sink",
                "name": "memcpy",
                "qualified_name": "memcpy",
                "language": "cpp",
                "path": "app/src/economy.cpp",
                "start_line": 2,
                "end_line": 2,
                "function_id": "fn:copy_buf",
                "sink_class": "memory_copy_length",
                "resolution_tier": "codeql_semantic",
                "producers": ["codeql"],
                "evidence": [{"producer": "codeql", "exact": True, "confidence": 0.95}],
                "guard_dominators": [],
                "is_entrypoint": False,
            },
        ],
        "edges": [
            {
                "schema": ALTERNATE_CPG_SCHEMA,
                "record_type": "cpg_edge",
                "edge_id": "edge:1",
                "edge_kind": "FN_TO_SINK",
                "source_id": "fn:copy_buf",
                "target_id": "sink:memcpy",
                "language": "cpp",
                "path": "app/src/economy.cpp",
                "line": 2,
                "resolution_tier": "codeql_semantic",
                "producers": ["codeql"],
                "exact": True,
                "evidence": [{"producer": "codeql", "exact": True, "confidence": 0.95}],
                "guard_dominators": [],
            }
        ],
        "paths": [
            {
                "schema": ALTERNATE_CPG_SCHEMA,
                "record_type": "cpg_path",
                "path_id": "cpg:path:1",
                "source_id": "fn:copy_buf",
                "source_name": "copy_buf",
                "sink_id": "sink:memcpy",
                "sink_name": "memcpy",
                "sink_class": "memory_copy_length",
                "language": "cpp",
                "hop_count": 1,
                "entrypoint_linked": True,
                "resolution_tier": "codeql_semantic",
                "hops": [{"from": "fn:copy_buf", "to": "sink:memcpy", "edge_kind": "FN_TO_SINK", "path": "app/src/economy.cpp", "line": 2}],
                "guard_dominators": [],
            }
        ],
    }
    _, alt_identity = publish_alternate_cpg(
        run_root=run_root,
        unit_root=run_root / "jobs" / "job_code_graph_index" / "default" / "attempt_0001",
        job_id="job_code_graph_index",
        unit_id="correlate.alternate_cpg",
        attempt_id="attempt_0001",
        cpg=cpg_doc,
        file_shas={"app/src/economy.cpp": sha_app, "other/util.cpp": sha_other},
    )
    if legacy_mega_gap is not None:
        alt_db = run_root / alt_identity.relative_path
        alt_db.chmod(0o644)
        with sqlite3.connect(alt_db) as acon:
            acon.execute("DELETE FROM coverage")
            acon.execute("INSERT INTO coverage VALUES ('alternate_cpg', 'partial', ?)", (legacy_mega_gap,))
        alt_db.chmod(0o444)
        alt_identity = IndexIdentity(
            alt_identity.name,
            alt_identity.schema,
            file_sha256(alt_db),
            alt_identity.fingerprint,
            alt_identity.relative_path,
            alt_identity.producer,
            (legacy_mega_gap,),
            ALTERNATE_CPG_SHARD_ID,
        )
    shards.append(alt_identity)

    manifest_path = run_root / "data" / "indices" / "manifests" / "accepted.json"
    write_manifest(
        manifest_path,
        run_id=RUN_ID,
        target_snapshot=SNAPSHOT,
        target_root=target,
        indexes=shards,
    )
    return runs, manifest_path, file_sha256(manifest_path), ids


def _audit_events(core: RetrievalCore) -> list[dict[str, Any]]:
    log_file = core.run_root / "data" / "logs" / "pipeline.jsonl"
    if not log_file.is_file():
        return []
    return [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_sqlite_shard_has_entities_identity_index_and_ensure_helper(tmp_path: Path) -> None:
    db_path = tmp_path / "shard.sqlite"
    builder = IndexBuilder(db_path, name="source", fingerprint="f" * 64, target_snapshot=SNAPSHOT)
    ent_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"p": "a.c"})
    builder.add_entity(EntityRecord(ent_id, "a.c", "a.c", "int main();", {}))
    builder.add_coverage("source", "complete")
    builder.build()

    with sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro", uri=True) as conn:
        indexes = {
            row[0]: row[1]
            for row in conn.execute("SELECT name, sql FROM sqlite_master WHERE type='index'")
        }
        assert "entities_identity" in indexes
        assert "ON entities(identity)" in (indexes["entities_identity"] or "")
        plan = conn.execute("EXPLAIN QUERY PLAN SELECT identity FROM entities").fetchall()
        plan_detail = " | ".join(str(r[-1]) for r in plan)
        assert "entities_identity" in plan_detail

    bare = sqlite3.connect(":memory:")
    try:
        bare.execute(
            "CREATE TABLE entities(identity TEXT PRIMARY KEY, kind TEXT NOT NULL, "
            "native_id TEXT NOT NULL, name TEXT NOT NULL, text TEXT NOT NULL, "
            "payload_json TEXT NOT NULL) WITHOUT ROWID"
        )
        assert ENTITIES_IDENTITY_INDEX_SQL.startswith("CREATE INDEX IF NOT EXISTS entities_identity")
        ensure_entities_identity_index(bare)
        ensure_entities_identity_index(bare)
        names = {r[0] for r in bare.execute("SELECT name FROM sqlite_master WHERE type='index'")}
        assert "entities_identity" in names
    finally:
        bare.close()


def test_shard_router_routes_only_matching_shards_with_exact_result_parity(tmp_path: Path) -> None:
    runs, manifest_path, manifest_sha, ids = _build_multi_shard_fixture(tmp_path)
    core = RetrievalCore(runs, RUN_ID, manifest_path=manifest_path, manifest_sha256=manifest_sha)
    unrouted = RetrievalCore(runs, RUN_ID, manifest_path=manifest_path, manifest_sha256=manifest_sha)
    unrouted._database = unrouted._database  # type: ignore[method-assign]

    try:
        total_shards = sum(len(g) for g in core.indexes.values())
        assert total_shards >= 13
        core.prepare_graph_lookup()

        _ = core.find(kind="sink_site", path="app/src/economy.cpp", limit=10)
        _ = core.trace(identity=ids["sink_memcpy"], relations=("GUARDS",), depth=1)
        _ = core.query_cpg_slice(path="app/src/economy.cpp", line=2)
        _ = core.query_build_security(project="proj-game", limit=5)
        core.query_cache.clear()

        before_len = len(_audit_events(core))
        routed_find = core.find(kind="sink_site", path="app/src/economy.cpp", limit=10)
        base_find = unrouted.find(kind="sink_site", path="app/src/economy.cpp", limit=10)
        assert routed_find["results"] == base_find["results"]
        assert routed_find["coverage_gaps"] == base_find["coverage_gaps"]
        find_audit = _audit_events(core)[before_len]["details"]
        # At most two shards match; each is opened for its identities and again for this page's rows.
        assert 1 <= find_audit["shards_opened"] <= 4

        before_len = len(_audit_events(core))
        routed_trace = core.trace(identity=ids["sink_memcpy"], relations=("GUARDS",), depth=1)
        base_trace = unrouted.trace(identity=ids["sink_memcpy"], relations=("GUARDS",), depth=1)
        assert routed_trace["results"] == base_trace["results"]
        assert len(routed_trace["results"]) == 1
        trace_audit = _audit_events(core)[before_len]["details"]
        assert trace_audit["shards_opened"] == 1

        before_len = len(_audit_events(core))
        routed_slice = core.query_cpg_slice(path="app/src/economy.cpp", line=2)
        base_slice = unrouted.query_cpg_slice(path="app/src/economy.cpp", line=2)
        assert routed_slice["results"] == base_slice["results"]
        assert _audit_events(core)[before_len]["details"]["shards_opened"] <= 1

        before_len = len(_audit_events(core))
        routed_paths = core.query_call_paths(max_hops=4, limit=10)
        base_paths = unrouted.query_call_paths(max_hops=4, limit=10)
        assert routed_paths["results"] == base_paths["results"]
        assert len(routed_paths["results"]) == 1
        assert _audit_events(core)[before_len]["details"]["shards_opened"] <= 1

        routed_bs = core.query_build_security(project="proj-game", limit=5)
        base_bs = unrouted.query_build_security(project="proj-game", limit=5)
        assert routed_bs["results"] == base_bs["results"]
        assert [r["identity"] for r in routed_bs["results"]] == [ids["bs_exec"]]

        routed_dbg = core.query_debug_symbols(
            mode="graph_links",
            artifact_identity=ids["artifact_bin"],
            subject=ids["dbg_sym"],
        )
        base_dbg = unrouted.query_debug_symbols(
            mode="graph_links",
            artifact_identity=ids["artifact_bin"],
            subject=ids["dbg_sym"],
        )
        assert routed_dbg["results"] == base_dbg["results"]
        assert len(routed_dbg["results"]) == 1
    finally:
        core.close()
        unrouted.close()


def test_bounded_query_cache_lru_bytes_defensive_copy_and_tamper_detection(tmp_path: Path) -> None:
    tiny_cache = BoundedQueryCache(max_entries=2, max_bytes=2_048)
    e1 = make_cached_query_entry(
        results=[{"identity": "a", "pad": "x" * 100}],
        gaps=["g1"],
        has_more=False,
        offset=0,
        operation_truncated=False,
        page_cursors=None,
        verified_shards=(),
        snapshot_hits=1,
        route_cache_hit=True,
    )
    e2 = make_cached_query_entry(
        results=[{"identity": "b", "pad": "y" * 100}],
        gaps=["g2"],
        has_more=False,
        offset=0,
        operation_truncated=False,
        page_cursors=None,
        verified_shards=(),
        snapshot_hits=1,
        route_cache_hit=True,
    )
    e3 = make_cached_query_entry(
        results=[{"identity": "c", "pad": "z" * 100}],
        gaps=["g3"],
        has_more=False,
        offset=0,
        operation_truncated=False,
        page_cursors=None,
        verified_shards=(),
        snapshot_hits=1,
        route_cache_hit=True,
    )
    tiny_cache.put(("k1",), e1)
    tiny_cache.put(("k2",), e2)
    assert tiny_cache.get(("k1",)) is not None
    tiny_cache.put(("k3",), e3)
    assert len(tiny_cache) == 2
    assert tiny_cache.get(("k2",)) is None
    assert tiny_cache.get(("k1",)) is not None
    assert tiny_cache.total_bytes <= 2_048

    oversized = make_cached_query_entry(
        results=[{"huge": "w" * 5_000}],
        gaps=[],
        has_more=False,
        offset=0,
        operation_truncated=False,
        page_cursors=None,
        verified_shards=(),
        snapshot_hits=0,
        route_cache_hit=None,
    )
    tiny_cache.put(("huge",), oversized)
    assert tiny_cache.get(("huge",)) is None
    assert tiny_cache.total_bytes <= 2_048

    clock_val = [1.0]
    step_val = [0.0]

    def fake_clock() -> float:
        clock_val[0] += step_val[0]
        return clock_val[0]

    runs, manifest_path, manifest_sha, ids = _build_multi_shard_fixture(tmp_path)
    core = RetrievalCore(
        runs,
        RUN_ID,
        manifest_path=manifest_path,
        manifest_sha256=manifest_sha,
        limits=RetrievalLimits(timeout_ms=1_000),
        clock=fake_clock,
    )
    try:
        step_val[0] = 2.0
        timed = core.find(identity=ids["sym_copy"], limit=1)
        assert timed["status"] == "timeout"
        assert len(core.query_cache) == 0

        step_val[0] = 0.0
        first = core.find(identity=ids["sym_copy"], limit=1)
        assert first["status"] == "ok" and len(first["results"]) == 1
        first["results"][0]["payload"]["corrupted"] = True
        first["results"].clear()
        first["coverage_gaps"].clear()

        before_events = len(_audit_events(core))
        second = core.find(identity=ids["sym_copy"], limit=1)
        assert len(second["results"]) == 1
        assert "corrupted" not in second["results"][0]["payload"]
        assert _audit_events(core)[before_events]["details"]["shards_opened"] == 0

        _ = core.trace(identity=ids["sink_memcpy"], relations=("GUARDS",), depth=1)
        ev_idx = len(_audit_events(core))
        tr_cached = core.trace(identity=ids["sink_memcpy"], relations=("GUARDS",), depth=1)
        assert len(tr_cached["results"]) == 1
        assert _audit_events(core)[ev_idx]["details"]["shards_opened"] == 0

        res1 = core.resolve_identities([ids["sym_copy"], ids["missing"]])
        res1[ids["sym_copy"]]["results"].clear()
        ev_idx = len(_audit_events(core))
        res2 = core.resolve_identities([ids["sym_copy"], ids["missing"]])
        assert len(res2[ids["sym_copy"]]["results"]) == 1
        assert _audit_events(core)[ev_idx]["details"]["shards_opened"] == 0

        exp1 = core.expand(ref=ids["sink_memcpy"])
        assert any(r["identity"] == ids["guard_len"] for r in exp1["results"])
        exp1["results"].clear()
        ev_idx = len(_audit_events(core))
        exp2 = core.expand(ref=ids["sink_memcpy"])
        assert any(r["identity"] == ids["guard_len"] for r in exp2["results"])
        assert _audit_events(core)[ev_idx]["details"]["shards_opened"] == 0

        distractor_shard = core.indexes["observations"][0]
        distractor_path = core.run_root / distractor_shard["relative_path"]
        old_stat = distractor_path.stat()
        distractor_path.chmod(0o644)
        with distractor_path.open("r+b") as fh:
            fh.write(b"TAMPER")
        os.utime(distractor_path, ns=(old_stat.st_atime_ns, old_stat.st_mtime_ns))

        with pytest.raises(RetrievalIntegrityError):
            core.find(identity=ids["sym_copy"], limit=1)
        with pytest.raises(RetrievalIntegrityError):
            core.resolve_identities([ids["sym_copy"]])
        with pytest.raises(RetrievalIntegrityError):
            core.trace(identity=ids["sink_memcpy"], relations=("GUARDS",), depth=1)
    finally:
        core.close()


def test_warrants_memoizes_find_one_trace_and_sinks_in_file_safely(tmp_path: Path) -> None:
    runs, manifest_path, manifest_sha, ids = _build_multi_shard_fixture(tmp_path)
    raw_core = RetrievalCore(runs, RUN_ID, manifest_path=manifest_path, manifest_sha256=manifest_sha)
    try:
        find_calls = 0
        trace_calls = 0
        orig_find = raw_core.find
        orig_trace = raw_core.trace

        def counting_find(*args: Any, **kwargs: Any) -> dict[str, Any]:
            nonlocal find_calls
            find_calls += 1
            return orig_find(*args, **kwargs)

        def counting_trace(*args: Any, **kwargs: Any) -> dict[str, Any]:
            nonlocal trace_calls
            trace_calls += 1
            return orig_trace(*args, **kwargs)

        counting_core = SimpleNamespace(
            find=counting_find,
            trace=counting_trace,
            manifest=raw_core.manifest,
            manifest_sha256=raw_core.manifest_sha256,
            read_view_sha256=raw_core.read_view_sha256,
            limits=raw_core.limits,
            scanner_blind=False,
        )

        claim = Claim(
            claim_id="claim-" + ("1" * 64),
            lane=Lane.LEAD,
            package_id="package-" + ("a" * 64),
            affected_entities=(ids["sym_copy"], ids["obs_tool"]),
            weakness_cwe="CWE-787",
            security_predicate=SecurityPredicate.MEMORY_CORRUPTION,
            preconditions=(),
            statement="Check memcpy length guard",
            state=ClaimState.PROPOSED,
        )
        guard_entity = raw_core.find(identity=ids["guard_len"], limit=1)["results"][0]
        scope = WarrantScope(build_scope_id="bu-app", operation_id=ids["sym_copy"])

        for _ in range(100):
            subj = bind_claim_subject(counting_core, claim, scope)  # type: ignore[arg-type]
            assert subj.sink_id == ids["sink_memcpy"]
            warrant = evaluate_warrant(
                counting_core,  # type: ignore[arg-type]
                claim=claim,
                predicate=Predicate.MISSING_OR_INEFFECTIVE_GUARD,
                requested_relation=ReviewRelationKind.CONTRADICTS,
                entity=guard_entity,
                admissibility=Admissibility.DIRECT,
                complete=True,
                shard_id="cpp-s1-guard_fact",
                content_sha256="b" * 64,
                locator="app/src/economy.cpp:2",
                retrieval_receipt_sha256="c" * 64,
                role="blue_team_refuter",
                scope=scope,
            )
            assert warrant.subject_binding.sink_id == ids["sink_memcpy"]

        assert find_calls <= 5
        assert trace_calls <= 4

        ent_a = _safe_find_one(counting_core, ids["sym_copy"])  # type: ignore[arg-type]
        assert ent_a is not None
        ent_a["payload"]["mutated"] = True  # type: ignore[index]
        ent_b = _safe_find_one(counting_core, ids["sym_copy"])  # type: ignore[arg-type]
        assert ent_b is not None and "mutated" not in ent_b["payload"]

        sinks_a = sinks_in_file(counting_core, "app/src/economy.cpp")  # type: ignore[arg-type]
        assert len(sinks_a) == 2
        sinks_a[0]["payload"]["mutated"] = True  # type: ignore[index]
        sinks_a.clear()
        sinks_b = sinks_in_file(counting_core, "app/src/economy.cpp")  # type: ignore[arg-type]
        assert len(sinks_b) == 2 and "mutated" not in sinks_b[0]["payload"]

        tr_a = _safe_trace(counting_core, ids["sym_copy"], ("CONTAINS",), depth=1)  # type: ignore[arg-type]
        assert len(tr_a) == 1
        tr_a.clear()
        tr_b = _safe_trace(counting_core, ids["sym_copy"], ("CONTAINS",), depth=1)  # type: ignore[arg-type]
        assert len(tr_b) == 1

        before_miss = find_calls
        assert _safe_find_one(counting_core, ids["missing"]) is None  # type: ignore[arg-type]
        assert _safe_find_one(counting_core, ids["missing"]) is None  # type: ignore[arg-type]
        assert find_calls == before_miss + 1

        timeout_state = {"timed_out": True}
        stub_timeout = SimpleNamespace(
            find=lambda **_kw: (
                {"status": "timeout", "results": []}
                if timeout_state["timed_out"]
                else {"status": "ok", "results": [{"identity": ids["sym_add"], "kind": "symbol", "payload": {}}]}
            ),
            trace=lambda **_kw: (
                {"status": "timeout", "results": []}
                if timeout_state["timed_out"]
                else {"status": "ok", "results": [{"relation_id": "r1"}]}
            ),
            limits=RetrievalLimits(max_results=100),
        )
        assert _safe_find_one(stub_timeout, ids["sym_add"]) is None  # type: ignore[arg-type]
        assert _safe_trace(stub_timeout, ids["sym_add"], ("CALLS",)) == []  # type: ignore[arg-type]
        assert sinks_in_file(stub_timeout, "other/util.cpp") == []  # type: ignore[arg-type]
        timeout_state["timed_out"] = False
        assert _safe_find_one(stub_timeout, ids["sym_add"]) is not None  # type: ignore[arg-type]
        assert len(_safe_trace(stub_timeout, ids["sym_add"], ("CALLS",))) == 1  # type: ignore[arg-type]
        assert len(sinks_in_file(stub_timeout, "other/util.cpp")) == 1  # type: ignore[arg-type]

        assert _safe_find_one(raw_core, ids["obs_tool"]) is not None
        blind_core = ScannerBlindRetrievalCore(raw_core)
        with pytest.raises(PermissionError):
            _safe_find_one(blind_core, ids["obs_tool"])  # type: ignore[arg-type]
    finally:
        raw_core.close()


def test_alternate_cpg_call_site_coverage_gaps_bucketing_and_envelope_bound(tmp_path: Path) -> None:
    raw_gaps: list[str] = [
        "tree_sitter_cfg_unavailable: python-s1 has no accepted CFG artifacts",
        "sarif_unmapped_step: asr:tool_observation:" + "a" * 64 + ":0:15",
    ]
    dirs = ("app", "gameserver", "src", "storage", "web")
    for idx in range(6_867):
        comp = dirs[idx % len(dirs)]
        line_no = (idx % 400) + 1
        fake_id = f"asr:call_site:{idx:064x}"
        if idx % 3 == 0:
            raw_gaps.append(f"unresolved_call_context: {comp}/mod_{idx % 7}.cpp:{line_no} ({fake_id})")
        elif idx % 3 == 1:
            raw_gaps.append(f"ambiguous_call_target: {comp}/mod_{idx % 5}.cpp:{line_no} ({fake_id})")
        else:
            raw_gaps.append(f"disputed_call_target: {comp}/mod_{idx % 4}.cpp:{line_no} ({fake_id})")

    assert len(raw_gaps) == 6_869
    assert len(json.dumps(raw_gaps).encode("utf-8")) > 700_000

    bucketed = bucket_call_site_coverage_gaps(raw_gaps)
    assert bucket_call_site_coverage_gaps(bucketed) == bucketed
    assert len(json.dumps(bucketed).encode("utf-8")) < 4_096

    assert "tree_sitter_cfg_unavailable: python-s1 has no accepted CFG artifacts" in bucketed
    assert any(g.startswith("sarif_unmapped_step:") for g in bucketed)

    total_accounted = 0
    for entry in bucketed:
        m = re.match(r"^([a-z0-9_]+): component=([^\s]+) count=([0-9]+) samples=\[(.*)\]$", entry)
        if m is not None:
            total_accounted += int(m.group(3))
            samples = [s.strip() for s in m.group(4).split(",") if s.strip()]
            assert 1 <= len(samples) <= 3
            assert samples == sorted(samples)
        else:
            total_accounted += 1
    assert total_accounted == 6_869

    legacy_mega = "; ".join(
        f"unresolved_call_context: asr:call_site:{idx:064x}" for idx in range(6_834)
    )
    assert len(legacy_mega) > 650_000
    runs, manifest_path, manifest_sha, ids = _build_multi_shard_fixture(
        tmp_path / "legacy_run",
        legacy_mega_gap=legacy_mega,
    )
    core = RetrievalCore(runs, RUN_ID, manifest_path=manifest_path, manifest_sha256=manifest_sha)
    try:
        resolved = core.resolve_identities([ids["sym_copy"], ids["sink_memcpy"]])
        for eid in (ids["sym_copy"], ids["sink_memcpy"]):
            resp_gaps = resolved[eid]["coverage_gaps"]
            assert len(json.dumps(resp_gaps).encode("utf-8")) < 4_096
            assert any("unresolved_call_context: component=unscoped count=6834" in g for g in resp_gaps)
    finally:
        core.close()


def test_thread_safety_of_router_query_cache_and_warrant_memo(tmp_path: Path) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from appsec_review.retrieval.core import close_current_thread_retrieval_pools

    runs, manifest_path, manifest_sha, ids = _build_multi_shard_fixture(tmp_path)
    mem_log = SimpleNamespace(write=lambda *_a, **_kw: None)
    core = RetrievalCore(
        runs, RUN_ID, manifest_path=manifest_path, manifest_sha256=manifest_sha, log=mem_log,  # type: ignore[arg-type]
    )
    try:
        def worker(idx: int) -> tuple[int, int, int]:
            try:
                f = core.find(kind="sink_site", path="app/src/economy.cpp", limit=10)
                t = core.trace(identity=ids["sink_memcpy"], relations=("GUARDS",), depth=1)
                r = core.resolve_identities([ids["sym_copy"], ids["sink_memcpy"]])
                e = _safe_find_one(core, ids["sym_copy"])
                s = sinks_in_file(core, "app/src/economy.cpp")
                tr = _safe_trace(core, ids["sym_copy"], ("CONTAINS",), depth=1)
                assert e is not None and len(s) == 2 and len(tr) == 1
                assert len(r[ids["sym_copy"]]["results"]) == 1
                return len(f["results"]), len(t["results"]), idx % 4
            finally:
                close_current_thread_retrieval_pools()

        with ThreadPoolExecutor(max_workers=4) as pool:
            outcomes = list(pool.map(worker, range(12)))
        assert all(f_cnt == 2 and t_cnt == 1 for f_cnt, t_cnt, _ in outcomes)
        assert core.query_cache.hits > 0
    finally:
        core.close()


def test_threads_share_the_query_cache_when_the_keys_hash_in_python() -> None:
    """A real key holds ``RetrievalLimits``: hashing and comparing it lets other threads in between."""
    from concurrent.futures import ThreadPoolExecutor

    entry = make_cached_query_entry(
        results=[{"identity": "a"}], gaps=(), has_more=False, offset=0, operation_truncated=False,
        page_cursors=None, verified_shards=(), snapshot_hits=0, route_cache_hit=None,
    )
    limits = RetrievalLimits()
    cache = BoundedQueryCache(max_entries=64)
    threads, rounds, names = 8, 1_500, 96

    def ask(thread: int) -> None:
        for step in range(rounds):
            key = ("find", f"{(thread * 7 + step) % names}", None, limits)
            if cache.get(key) is None:
                cache.put(key, entry)

    switching = sys.getswitchinterval()
    sys.setswitchinterval(1e-5)
    try:
        with ThreadPoolExecutor(max_workers=threads) as pool:
            for done in [pool.submit(ask, thread) for thread in range(threads)]:
                done.result()
    finally:
        sys.setswitchinterval(switching)

    stats = cache.stats()
    assert stats["hits"] + stats["misses"] == threads * rounds
    assert stats["evictions"] > 0
    assert stats["entries"] == len(cache) == 64
    assert stats["total_bytes"] == cache.total_bytes == 64 * max(64, entry.size_bytes)


def test_the_query_cache_counts_bytes_through_replacing_evicting_and_clearing() -> None:
    def entry(pad: int) -> Any:
        return make_cached_query_entry(
            results=[{"pad": "x" * pad}], gaps=(), has_more=False, offset=0, operation_truncated=False,
            page_cursors=None, verified_shards=(), snapshot_hits=0, route_cache_hit=None,
        )

    small, large = entry(10), entry(1_000)
    cache = BoundedQueryCache(max_entries=10, max_bytes=large.size_bytes + small.size_bytes)
    cache.put(("a",), large)
    cache.put(("a",), small)
    assert cache.total_bytes == small.size_bytes
    cache.put(("b",), large)
    assert cache.total_bytes == small.size_bytes + large.size_bytes
    cache.put(("c",), small)
    assert cache.get(("a",)) is None and cache.get(("b",)) is large
    assert cache.total_bytes == small.size_bytes + large.size_bytes
    cache.clear()
    assert (len(cache), cache.total_bytes) == (0, 0)
