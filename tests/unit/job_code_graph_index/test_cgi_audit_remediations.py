"""Focused unit regressions for Stream B Item 6: CGI-F01..F05, CSI-F01, CGI-F12/OCA-F01."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import sqlite3
from types import SimpleNamespace

from jsonschema import Draft202012Validator
import pytest

from appsec_review.config import load_config
from appsec_review.graph import contract as graph_contract
from appsec_review.graph.catalog import load_catalog
from appsec_review.graph.crosscheck import CrossCheckInputs, SecondaryShard, SourceFile, cross_check
from appsec_review.graph.normalize import export_columns, normalize_scope
from appsec_review.indexing.store import ShardSet
from appsec_review.jobs.artifacts import ALTERNATE_CPG, ALTERNATE_CPG_INDEX
from appsec_review.jobs.job_code_graph_index import alternate_cpg as alt
from appsec_review.jobs.job_code_graph_index import extract_file_model_facts
from appsec_review.jobs.job_tree_sitter_ast.cfg import synthesize_file_cfg
from appsec_review.observability import EventLog
from appsec_review.retrieval import (
    INDEX_SCHEMA,
    EntityKind,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RelationKind,
    RetrievalCore,
    SourceLocation,
    write_manifest,
)
from appsec_review.review.models import IntegrityError
from appsec_review.runtime.job import JobContext
from appsec_review.runtime.registry import builtin_registry
from appsec_review.storage import file_sha256
from appsec_review.threat_model.index_view import DECLARED_INPUTS as TM_DECLARED_INPUTS

REPO_ROOT = Path(__file__).resolve().parents[3]
ALT_SCHEMA_PATH = REPO_ROOT / "docs" / "schemas" / "code-graph-index" / "alternate-cpg.schema.json"
SNAPSHOT = "target-sha256:" + ("9" * 64)


def _schema_validator() -> Draft202012Validator:
    return Draft202012Validator(json.loads(ALT_SCHEMA_PATH.read_text(encoding="utf-8")))


# ---------------------------------------------------------------------------
# 1. CGI-F01: Never fabricate source digests when catalog shards are absent
# ---------------------------------------------------------------------------


def test_cgi_f01_rejects_placeholder_and_path_hashed_digests_and_keeps_missing_digest_none(
    tmp_path: Path,
) -> None:
    rel_path = "app/handler.py"
    ast_tree = {
        "type": "module",
        "start_line": 1,
        "end_line": 6,
        "children": [
            {
                "type": "function_definition",
                "start_line": 1,
                "end_line": 4,
                "children": [
                    {"type": "identifier", "field": "name", "text": "handle_req", "start_line": 1, "end_line": 1},
                    {"type": "parameters", "field": "parameters", "start_line": 1, "end_line": 1, "children": []},
                    {
                        "type": "block",
                        "field": "body",
                        "start_line": 2,
                        "end_line": 4,
                        "children": [
                            {
                                "type": "call",
                                "text": "eval(x)",
                                "start_line": 3,
                                "end_line": 3,
                                "children": [
                                    {"type": "identifier", "field": "function", "text": "eval", "start_line": 3, "end_line": 3},
                                ],
                            }
                        ],
                    },
                ],
            }
        ],
    }
    # Default synthesize_file_cfg uses file_sha256="0"*64 placeholder when source catalog is absent.
    cfg_default = synthesize_file_cfg(ast_tree, language="python", path=rel_path)
    fake_path_sha = hashlib.sha256(rel_path.encode("utf-8")).hexdigest()
    fake_snap_path_sha = hashlib.sha256(f"{SNAPSHOT}:{rel_path}".encode("utf-8")).hexdigest()

    cpg = alt.synthesize_alternate_cpg(
        tree_sitter_files=[cfg_default],
        codeql_facts=[
            {
                "identity": "ep-fake-1",
                "kind": "entry_point",
                "name": "fake_ep",
                "path": rel_path,
                "start_line": 1,
                "location": {"path": rel_path, "file_sha256": fake_path_sha, "start_line": 1, "end_line": 1},
                "payload": {"producer": {"name": "codeql-export"}, "result": {"source_class": "remote"}},
            },
            {
                "identity": "sk-fake-1",
                "kind": "sink_site",
                "name": "fake_sink",
                "path": rel_path,
                "start_line": 3,
                "location": {"path": rel_path, "file_sha256": fake_snap_path_sha, "start_line": 3, "end_line": 3},
                "payload": {"producer": {"name": "codeql-export"}, "result": {"sink_class": "code_injection"}},
            },
        ],
        run_id="2026-12-16-0001",
        target_snapshot=SNAPSHOT,
    )
    assert cpg["nodes"]
    assert all(node.get("location") is None for node in cpg["nodes"])

    run_a = tmp_path / "run_absent"
    summary_a, shard_a = alt.publish_alternate_cpg(
        run_a,
        run_a / "unit",
        deepcopy(cpg),
        job_id="job_code_graph_index",
        unit_id="acceptance.publish_handoff",
    )
    with sqlite3.connect(run_a / shard_a.relative_path) as db:
        assert db.execute("SELECT COUNT(*) FROM locations").fetchone()[0] == 0
    assert any("source_identity_unavailable" in g for g in shard_a.gaps)
    assert any("source_identity_unavailable" in g for g in summary_a["gaps"])

    # When verified file_shas IS supplied, partial/null original locations do not overwrite file_sha256.
    target_dir = tmp_path / "target"
    src_file = target_dir / rel_path
    src_file.parent.mkdir(parents=True, exist_ok=True)
    src_file.write_text("def handle_req():\n    x = '1'\n    eval(x)\n", encoding="utf-8")
    real_sha = file_sha256(src_file)

    cpg_partial_loc = deepcopy(cpg)
    cpg_partial_loc["nodes"][0]["location"] = {"path": rel_path, "start_line": 1, "file_sha256": None}
    run_b = tmp_path / "2026-12-16-0002"
    run_b.mkdir()
    _, shard_b = alt.publish_alternate_cpg(
        run_b,
        run_b / "unit",
        cpg_partial_loc,
        job_id="job_code_graph_index",
        unit_id="acceptance.publish_handoff",
        file_shas={rel_path: real_sha},
    )
    manifest = run_b / "manifest.json"
    write_manifest(manifest, run_id=run_b.name, target_snapshot=SNAPSHOT, target_root=target_dir, indexes=[shard_b])
    core = RetrievalCore(run_b.parent, run_b.name, manifest_path=manifest, manifest_sha256=file_sha256(manifest))
    found = core.find(name="handle_req", kind="symbol", indexes=["analysis"])["results"]
    assert found
    excerpt = core.read_excerpt(identity=found[0]["identity"])
    assert excerpt["results"]
    assert any("source_span_unavailable" in g for g in shard_b.gaps)


def test_cgi_f01_b3_synthesized_facts_preserve_verified_source_digests_without_catalog(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    validator = _schema_validator()
    run_root = tmp_path / "2026-12-16-0003"
    run_root.mkdir()
    target_dir = tmp_path / "target"
    cpp_rel = "svc/api.cpp"
    py_rel = "svc/web.py"
    (target_dir / "svc").mkdir(parents=True)
    cpp_text = (
        "#include <cstring>\n"
        "#include <openssl/evp.h>\n"
        "void handle_body(const char* s) { char b[16]; strcpy(b, s); const EVP_MD* m = EVP_md5(); (void)m; }\n"
        "void bind_http(httplib::Server& svr) {\n"
        "    svr.Post(\"/in\", [&](const Request& req, Response& res) { handle_body(req.body.c_str()); });\n"
        "}\n"
    )
    py_text = (
        "from http.server import BaseHTTPRequestHandler\n"
        "class H(BaseHTTPRequestHandler):\n"
        "    def do_POST(self):\n"
        "        q = self.rfile.read(8).decode('utf-8')\n"
        "        cursor.execute(f\"SELECT * FROM t WHERE k='{q}'\")\n"
    )
    (target_dir / cpp_rel).write_text(cpp_text, encoding="utf-8")
    (target_dir / py_rel).write_text(py_text, encoding="utf-8")
    cpp_sha = file_sha256(target_dir / cpp_rel)
    py_sha = file_sha256(target_dir / py_rel)

    cpp_res = extract_file_model_facts(path=cpp_rel, source=cpp_text, target_snapshot=SNAPSHOT)
    py_res = extract_file_model_facts(path=py_rel, source=py_text, target_snapshot=SNAPSHOT)

    g_shard_path = run_root / "b3-facts.sqlite"
    builder = IndexBuilder(
        g_shard_path, name="graph", fingerprint="b" * 64, target_snapshot=SNAPSHOT, shard_id="graph-b3"
    )
    for res in (cpp_res, py_res):
        for sym in res.symbols:
            builder.add_entity(sym)
        for fact in res.facts:
            builder.add_entity(fact.to_entity())
        for rel in res.relations:
            builder.add_relation(rel)
    g_sha = builder.build()
    g_identity = asdict(
        IndexIdentity(
            "graph",
            INDEX_SCHEMA,
            g_sha,
            "b" * 64,
            g_shard_path.relative_to(run_root).as_posix(),
            {"job": "job_code_graph_index", "family": "mixed"},
            (),
            "graph-b3",
        )
    )

    monkeypatch.setattr(alt, "_accepted_cfg", lambda *_a, **_kw: [])
    cpg, harvested_shas = alt.build_run_alternate_cpg(
        run_root,
        run_id=run_root.name,
        target_snapshot=SNAPSHOT,
        upstream_shards=[],
        graph_shards=[g_identity],
    )
    assert harvested_shas == {cpp_rel: cpp_sha, py_rel: py_sha}
    for rec in (*cpg["nodes"], *cpg["edges"], *cpg["paths"]):
        validator.validate(rec)

    _, alt_shard = alt.publish_alternate_cpg(
        run_root,
        run_root / "unit",
        cpg,
        job_id="job_code_graph_index",
        unit_id="acceptance.publish_handoff",
        file_shas=harvested_shas,
    )
    assert not any("source_identity_unavailable" in g for g in alt_shard.gaps)
    with sqlite3.connect(run_root / alt_shard.relative_path) as db:
        rows = db.execute("SELECT path, file_sha256 FROM locations").fetchall()
    assert rows
    assert {(p, s) for p, s in rows} == {(cpp_rel, cpp_sha), (py_rel, py_sha)}


# ---------------------------------------------------------------------------
# 2. CGI-F02: Content-based shard & JSONL identity (never overwrite same-count)
# ---------------------------------------------------------------------------


def test_cgi_f02_content_based_identity_with_explicit_cpg_dir_and_shard_dir_never_overwrites(
    tmp_path: Path,
) -> None:
    run_root = tmp_path / "run"
    unit_root = run_root / "unit"
    cpg_dir = run_root / "jobs" / "job_code_graph_index" / "default" / "attempt_0001" / "out" / "alternate_cpg"
    shard_dir = run_root / "jobs" / "job_code_graph_index" / "default" / "attempt_0001" / "out" / "alternate_cpg_index"

    base_decls = [
        {
            "identity": "sym-1",
            "name": "entry_main",
            "location": {"path": "svc.py", "start_line": 1, "end_line": 5, "file_sha256": "a" * 64},
            "payload": {"kind": "function", "qualified_name": "pkg_a::entry_main"},
        },
        {
            "identity": "sym-2",
            "name": "run_sink",
            "location": {"path": "svc.py", "start_line": 7, "end_line": 10, "file_sha256": "a" * 64},
            "payload": {"kind": "function", "qualified_name": "pkg_a::run_sink"},
        },
    ]
    cpg_v1 = alt.synthesize_alternate_cpg(
        symbol_declarations=base_decls, run_id="r1", target_snapshot=SNAPSHOT
    )
    modified_decls = deepcopy(base_decls)
    modified_decls[1]["payload"]["qualified_name"] = "pkg_b::run_sink"
    cpg_v2 = alt.synthesize_alternate_cpg(
        symbol_declarations=modified_decls, run_id="r1", target_snapshot=SNAPSHOT
    )
    # Identical node/edge/path counts, different content!
    assert cpg_v1["counts"] == cpg_v2["counts"]

    sum_1, id_1 = alt.publish_alternate_cpg(
        run_root,
        unit_root,
        deepcopy(cpg_v1),
        job_id="job_code_graph_index",
        unit_id="acceptance.publish_handoff",
        cpg_dir=cpg_dir,
        shard_dir=shard_dir,
        summary_path=unit_root / "summary-1.json",
    )
    first_files = {rel: (run_root / rel).read_bytes() for rel in sum_1["artifacts"].values()}

    sum_2, id_2 = alt.publish_alternate_cpg(
        run_root,
        unit_root,
        deepcopy(cpg_v2),
        job_id="job_code_graph_index",
        unit_id="acceptance.publish_handoff",
        cpg_dir=cpg_dir,
        shard_dir=shard_dir,
        summary_path=unit_root / "summary-2.json",
    )
    assert id_1.fingerprint != id_2.fingerprint
    assert id_1.relative_path != id_2.relative_path
    for key in ("nodes", "edges", "paths", "shard"):
        assert sum_1["artifacts"][key] != sum_2["artifacts"][key]
    # Earlier published shard and JSONL artifacts are untouched byte-for-byte.
    for rel, expected_bytes in first_files.items():
        assert (run_root / rel).read_bytes() == expected_bytes

    # Exact repeat reuses/verifies identical identity cleanly.
    _, id_1_repeat = alt.publish_alternate_cpg(
        run_root,
        unit_root,
        deepcopy(cpg_v1),
        job_id="job_code_graph_index",
        unit_id="acceptance.publish_handoff",
        cpg_dir=cpg_dir,
        shard_dir=shard_dir,
        summary_path=unit_root / "summary-1b.json",
    )
    assert id_1_repeat == id_1

    # Conflicting bytes at an existing immutable JSONL path fail closed instead of overwriting.
    nodes_file = run_root / sum_1["artifacts"]["nodes"]
    nodes_file.write_text('{"corrupted": true}\n', encoding="utf-8")
    with pytest.raises(IntegrityError, match="conflicts with existing bytes"):
        alt.publish_alternate_cpg(
            run_root,
            unit_root,
            deepcopy(cpg_v1),
            job_id="job_code_graph_index",
            unit_id="acceptance.publish_handoff",
            cpg_dir=cpg_dir,
            shard_dir=shard_dir,
            summary_path=unit_root / "summary-1c.json",
        )


# ---------------------------------------------------------------------------
# 3. CGI-F03: Preserve call & source disagreement (never republish as exact)
# ---------------------------------------------------------------------------


def test_cgi_f03_contract_rejects_erased_producer_disagreement() -> None:
    sha = "a" * 64
    payload = {
        "schema": graph_contract.GRAPH_FACT_SCHEMA,
        "family": graph_contract.Family.CALL_SITE.value,
        "producer": {
            "name": "codeql-export",
            "tool_version": "2.27.0",
            "export_pack_sha256": sha,
            "catalog_version": graph_contract.CATALOG_SCHEMA,
            "rule_version": graph_contract.NORMALIZE_RULE,
        },
        "scope": {"scope_id": "s1", "language": "cpp", "build_unit_id": "bu1", "component_id": None},
        "exact": True,
        "coverage_status": "complete",
        "gaps": [],
        "cross_check": {
            "rule": graph_contract.CROSS_CHECK_RULE,
            "state": "agree",
            "producers": [{"name": "clangd", "state": "disagree", "method": "clangd-reference-in-span"}],
        },
        "result": {"caller": {"symbol": "s1"}, "callee": {"symbol": "s2", "dispatch": "direct"}},
        "upstream": [{"index": "graph", "shard_id": "g1", "sha256": sha}],
        "authority": graph_contract.AUTHORITY,
    }
    assert "cross_check_disagree" in graph_contract.ineligibility_reasons(payload)
    payload["admissibility"] = graph_contract.admissibility(payload)
    assert payload["admissibility"]["direct_eligible"] is False
    with pytest.raises(graph_contract.GraphContractError, match="cannot erase producer disagreement"):
        graph_contract.validate_payload(payload)


def test_cgi_f03_contradicts_and_cross_producer_call_and_source_disagreements_survive(
    tmp_path: Path,
) -> None:
    src_text = (
        "int target_a() { return 1; }\n"
        "int target_b() { return 2; }\n"
        "int caller() { return target_a(); }\n"
    )
    source = SourceFile.from_bytes(src_text.encode("utf-8"))
    path = "src/dispute.cpp"
    cols = export_columns("cpp")

    def _exp(qid: str, rows: list[list[object]]) -> dict[str, object]:
        return {
            "schema": graph_contract.EXPORT_SCHEMA,
            "query_id": qid,
            "columns": list(cols[qid]),
            "rows": sorted(rows, key=lambda r: tuple(str(v) for v in r)),
            "row_count": len(rows),
            "truncated": False,
            "bqrs_sha256": hashlib.sha256(qid.encode("utf-8")).hexdigest(),
        }

    # Line 3: "int caller() { return target_a(); }" -> call `target_a()` at cols 23..32
    call_row_map = {name: "" for name in cols["call_sites"]}
    call_row_map.update(
        call_path=path,
        call_start_line=3,
        call_start_column=23,
        call_end_line=3,
        call_end_column=32,
        caller_name="caller",
        caller_path=path,
        caller_start_line=3,
        caller_start_column=5,
        callee_name="target_a",
        callee_path=path,
        callee_start_line=1,
        callee_start_column=5,
        callee_declared_in="",
        dispatch="direct",
        candidate_count=1,
        argument_count=0,
        in_loop="false",
    )
    exports = {"call_sites": _exp("call_sites", [[call_row_map[c] for c in cols["call_sites"]]])}
    scope = {"scope_id": "cpp-s1", "language": "cpp", "build_unit_id": "bu-1", "component_id": None, "root": "."}
    norm = normalize_scope(
        exports,
        scope=scope,
        target_snapshot=SNAPSHOT,
        sources={path: source},
        catalog=load_catalog(),
        tool_version="2.27.0",
        export_pack_sha256="e" * 64,
    )

    # clangd resolves the SAME call span (line 3, col 23) to target_b instead of target_a!
    cl_caller = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"cl": "caller"}).value
    cl_b = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"cl": "target_b"}).value
    cl_entities = (
        {
            "identity": cl_caller,
            "kind": "symbol",
            "name": "caller",
            "location": {
                "path": path, "file_sha256": source.sha256,
                "start_line": 3, "end_line": 3, "start_column": 5, "end_column": 11,
                "start_byte": 58 + 4, "end_byte": 58 + 10,
            },
            "payload": {
                "producer": "clangd",
                "kind": "Function",
                "definition": {"path": path, "line": 3, "column": 5, "end_line": 3, "end_column": 11},
            },
        },
        {
            "identity": cl_b,
            "kind": "symbol",
            "name": "target_b",
            "location": {
                "path": path, "file_sha256": source.sha256,
                "start_line": 2, "end_line": 2, "start_column": 5, "end_column": 13,
                "start_byte": 29 + 4, "end_byte": 29 + 12,
            },
            "payload": {
                "producer": "clangd",
                "kind": "Function",
                "definition": {"path": path, "line": 2, "column": 5, "end_line": 2, "end_column": 13},
            },
        },
    )
    cl_relations = (
        {
            "relation_id": "rel:cl:dispute",
            "kind": "CALLS",
            "source_id": cl_caller,
            "target_id": cl_b,
            "exact": True,
            "confidence": 1.0,
            "ambiguity": None,
            "payload": {
                "producer": "clangd",
                "occurrences": 1,
                "locations": [{"path": path, "line": 3, "column": 23, "ref_kind": 28}],
            },
        },
    )
    cl_sec = SecondaryShard(
        graph_contract.Producer.CLANGD, "analysis", "clangd-s1", "c" * 64, cl_entities, cl_relations, "18"
    )
    checked = cross_check(
        norm.facts,
        CrossCheckInputs(clangd=(cl_sec,)),
        target_snapshot=SNAPSHOT,
        scope=scope,
        sources={path: source},
        graph_symbols=norm.symbols,
    )
    assert any(r.kind is RelationKind.CONTRADICTS for r in checked.relations)

    # Also include conflicting source_class entry_point facts at line 3.
    ep_remote = {
        "identity": "ep-remote",
        "kind": "entry_point",
        "name": "entry_src",
        "location": {"path": path, "file_sha256": source.sha256, "start_line": 3, "end_line": 3},
        "payload": {"exact": True, "producer": {"name": "codeql-export"}, "result": {"source_class": "remote"}},
    }
    ep_internal = {
        "identity": "ep-internal",
        "kind": "entry_point",
        "name": "entry_src",
        "location": {"path": path, "file_sha256": source.sha256, "start_line": 3, "end_line": 3},
        "payload": {"exact": True, "producer": {"name": "tree-sitter"}, "result": {"source_class": "internal"}},
    }

    g_builder = IndexBuilder(
        tmp_path / "g.sqlite", name="graph", fingerprint="d" * 64, target_snapshot=SNAPSHOT, shard_id="g"
    )
    for sym in norm.symbols:
        g_builder.add_entity(sym)
    for fact in checked.facts:
        g_builder.add_entity(fact.to_entity())
    for rel in (*norm.relations, *checked.relations):
        g_builder.add_relation(rel)
    g_sha = g_builder.build()
    g_ident = asdict(IndexIdentity("graph", INDEX_SCHEMA, g_sha, "d" * 64, "g.sqlite", {"job": "job_code_graph_index"}, (), "g"))
    g_set = ShardSet(tmp_path, [g_ident])

    cpg = alt.synthesize_alternate_cpg(
        codeql_facts=[*g_set.entities(g_set.shards), ep_remote, ep_internal],
        codeql_relations=list(g_set.relations(g_set.shards)),
        clangd_symbols=list(cl_entities),
        clangd_relations=list(cl_relations),
        run_id="r-dispute",
        target_snapshot=SNAPSHOT,
    )
    call_edges = [e for e in cpg["edges"] if e["edge_kind"] == "CALLS"]
    assert len(call_edges) == 2
    # Neither the CodeQL call edge NOR the contradicting clangd call edge may remain exact!
    assert all(e["exact"] is False for e in call_edges)
    assert all(alt._edge_is_disputed(e) for e in call_edges)
    assert any("disputed_call_target" in g for g in cpg["gaps"])
    assert any("disputed_entry_point_source" in g for g in cpg["gaps"])
    ep_nodes = [n for n in cpg["nodes"] if n["node_kind"] == "entrypoint" and n["name"] == "entry_src"]
    assert len(ep_nodes) == 1
    assert ep_nodes[0]["evidence"][0]["conflicting_source_classes"] == ["internal", "remote"]

    _, pub_shard = alt.publish_alternate_cpg(
        tmp_path, tmp_path / "pub", cpg, job_id="job_code_graph_index", unit_id="publish"
    )
    with sqlite3.connect(tmp_path / pub_shard.relative_path) as db:
        rel_rows = db.execute(
            "SELECT exact, confidence, ambiguity, payload_json FROM relations WHERE kind='CALLS'"
        ).fetchall()
    assert len(rel_rows) == 2
    for exact_col, conf_col, amb_col, pjson in rel_rows:
        assert not exact_col
        assert conf_col <= 0.50
        assert amb_col and "disputed_call_evidence" in amb_col
        assert json.loads(pjson).get("disputed") is True


# ---------------------------------------------------------------------------
# 4. CGI-F04: Canonical call-site positions and per-call occurrence guards
# ---------------------------------------------------------------------------


def test_cgi_f04_same_line_and_multi_occurrence_calls_keep_distinct_spans_and_own_guards() -> None:
    sha = "e" * 64
    # Single-line conditional with two distinct calls to helper on line 2:
    # bytes 10..19 (true_branch) and bytes 28..37 (false_branch), plus synthetic entry/exit blocks on lines 1..3.
    fn_loc = {
        "path": "app.py", "file_sha256": sha,
        "start_line": 1, "end_line": 3, "start_byte": 0, "end_byte": 50,
        "start_column": 1, "end_column": 1,
    }
    helper_loc = {
        "path": "app.py", "file_sha256": sha,
        "start_line": 5, "end_line": 6, "start_byte": 55, "end_byte": 80,
        "start_column": 1, "end_column": 1,
    }
    ts_file = {
        "path": "app.py",
        "language": "python",
        "functions": [
            {"function_id": "fn:handle", "name": "handle", "qualified_name": "handle",
             "start_line": 1, "end_line": 3, "parameters": ["x"], "location": fn_loc},
            {"function_id": "fn:helper", "name": "helper", "qualified_name": "helper",
             "start_line": 5, "end_line": 6, "parameters": ["v"], "location": helper_loc},
        ],
        "cfg_nodes": [
            {
                "node_id": "blk:entry", "function_id": "fn:handle", "function_name": "handle",
                "block_kind": "entry", "start_line": 1, "end_line": 3,
                "start_byte": 0, "end_byte": 50, "file_sha256": sha, "path": "app.py",
                "calls": [], "defs": ["x"], "uses": [], "guard_dominators": [],
            },
            {
                "node_id": "blk:true", "function_id": "fn:handle", "function_name": "handle",
                "block_kind": "statement", "start_line": 2, "end_line": 2,
                "start_byte": 8, "end_byte": 20, "file_sha256": sha, "path": "app.py",
                "calls": ["helper"], "defs": [], "uses": ["x"],
                "guard_dominators": [{"node_id": "G1", "branch": "true_branch", "guard_expression": "x > 0", "guard_polarity": "bounds_check"}],
            },
            {
                "node_id": "blk:false", "function_id": "fn:handle", "function_name": "handle",
                "block_kind": "statement", "start_line": 2, "end_line": 2,
                "start_byte": 26, "end_byte": 40, "file_sha256": sha, "path": "app.py",
                "calls": ["helper"], "defs": [], "uses": ["x"],
                "guard_dominators": [{"node_id": "G1", "branch": "false_branch", "guard_expression": "x > 0", "guard_polarity": "bounds_check"}],
            },
        ],
        "cfg_edges": [],
        "calls": [
            {
                "name": "helper", "start_line": 2, "identity": "ast:call:1",
                "location": {"path": "app.py", "file_sha256": sha, "start_line": 2, "end_line": 2,
                             "start_column": 9, "end_column": 18, "start_byte": 10, "end_byte": 19},
            },
            {
                "name": "helper", "start_line": 2, "identity": "ast:call:2",
                "location": {"path": "app.py", "file_sha256": sha, "start_line": 2, "end_line": 2,
                             "start_column": 27, "end_column": 36, "start_byte": 28, "end_byte": 37},
            },
        ],
    }
    codeql_facts = [
        {"identity": "sym:handle", "kind": "symbol", "name": "handle", "location": fn_loc,
         "payload": {"kind": "function", "scope": {"language": "python"}}},
        {"identity": "sym:helper", "kind": "symbol", "name": "helper", "location": helper_loc,
         "payload": {"kind": "function", "scope": {"language": "python"}}},
        {
            "identity": "cs:1", "kind": "call_site", "name": "handle -> helper",
            "location": {"path": "app.py", "file_sha256": sha, "start_line": 2, "end_line": 2,
                         "start_column": 9, "end_column": 18, "start_byte": 10, "end_byte": 19},
            "payload": {
                "exact": True, "admissibility": {"direct_eligible": True},
                "producer": {"name": "codeql-export"}, "scope": {"language": "python"},
                "result": {"caller": {"symbol": "sym:handle"}, "callee": {"symbol": "sym:helper", "display": "helper"}},
            },
        },
        {
            "identity": "cs:2", "kind": "call_site", "name": "handle -> helper",
            "location": {"path": "app.py", "file_sha256": sha, "start_line": 2, "end_line": 2,
                         "start_column": 27, "end_column": 36, "start_byte": 28, "end_byte": 37},
            "payload": {
                "exact": True, "admissibility": {"direct_eligible": True},
                "producer": {"name": "codeql-export"}, "scope": {"language": "python"},
                "result": {"caller": {"symbol": "sym:handle"}, "callee": {"symbol": "sym:helper", "display": "helper"}},
            },
        },
    ]
    cpg = alt.synthesize_alternate_cpg(
        tree_sitter_files=[ts_file],
        codeql_facts=codeql_facts,
        run_id="r-f04",
        target_snapshot=SNAPSHOT,
    )
    assert not any("ambiguous_guard_context" in g for g in cpg["gaps"])
    calls = sorted(
        (e for e in cpg["edges"] if e["edge_kind"] == "CALLS"),
        key=lambda e: int(e["location"]["start_byte"]),
    )
    assert len(calls) == 2
    assert [(c["location"]["start_byte"], c["location"]["end_byte"], c["location"]["start_column"]) for c in calls] == [
        (10, 19, 9),
        (28, 37, 27),
    ]
    assert [[g["branch"] for g in c["guard_dominators"]] for c in calls] == [
        ["true_branch"],
        ["false_branch"],
    ]
    arg_edges = [e for e in cpg["edges"] if e["edge_kind"] == "ARG_TO_PARAM"]
    assert len(arg_edges) == 2
    assert {tuple(g["branch"] for g in e["guard_dominators"]) for e in arg_edges} == {
        ("true_branch",),
        ("false_branch",),
    }


def test_cgi_f04_normalize_preserves_same_line_call_sites_and_multifile_step_symbols() -> None:
    src_a = SourceFile.from_bytes(b"static int helper(int x) { return x; }\nint run_a(int v) { return helper(v) + helper(v + 1); }\n")
    src_b = SourceFile.from_bytes(b"static int helper(int y) { return y + 2; }\nvoid sink_fn(int z) { char b[4]; memcpy(b, &z, z); }\n")
    cols = export_columns("cpp")

    def _exp(qid: str, rows: list[list[object]]) -> dict[str, object]:
        return {
            "schema": graph_contract.EXPORT_SCHEMA,
            "query_id": qid,
            "columns": list(cols[qid]),
            "rows": sorted(rows, key=lambda r: tuple(str(v) for v in r)),
            "row_count": len(rows),
            "truncated": False,
            "bqrs_sha256": hashlib.sha256(qid.encode("utf-8")).hexdigest(),
        }

    def _call_row(cstart: int, cend: int) -> list[object]:
        m = {name: "" for name in cols["call_sites"]}
        m.update(
            call_path="a.c", call_start_line=2, call_start_column=cstart, call_end_line=2, call_end_column=cend,
            caller_name="run_a", caller_path="a.c", caller_start_line=2, caller_start_column=5,
            callee_name="helper", callee_path="a.c", callee_start_line=1, callee_start_column=12,
            dispatch="direct", candidate_count=1, argument_count=1, in_loop="false",
        )
        return [m[c] for c in cols["call_sites"]]

    # Also register b.c's helper via call_sites so symbol_names["helper"] has 2 symbols across a.c and b.c
    m_b = {name: "" for name in cols["call_sites"]}
    m_b.update(
        call_path="b.c", call_start_line=2, call_start_column=34, call_end_line=2, call_end_column=48,
        caller_name="helper", caller_path="b.c", caller_start_line=1, caller_start_column=12,
        callee_name="memcpy", callee_path="", callee_start_line=0, callee_start_column=0,
        dispatch="external_undefined", candidate_count=1, argument_count=3, in_loop="false",
    )
    exports = {"call_sites": _exp("call_sites", [_call_row(27, 35), _call_row(39, 51), [m_b[c] for c in cols["call_sites"]]])}
    scope = {
        "scope_id": "s-multi", "language": "cpp", "build_unit_id": "bu", "component_id": None, "root": ".",
        "files": [{"path": "a.c", "sha256": src_a.sha256}, {"path": "b.c", "sha256": src_b.sha256}],
    }
    res = normalize_scope(
        exports,
        scope=scope,
        target_snapshot=SNAPSHOT,
        sources={"a.c": src_a, "b.c": src_b},
        catalog=load_catalog(),
        tool_version="2.27.0",
        export_pack_sha256="f" * 64,
    )
    a_calls = sorted(
        (f for f in res.facts if f.family is graph_contract.Family.CALL_SITE and f.location.path == "a.c"),
        key=lambda f: f.location.start_byte,
    )
    assert len(a_calls) == 2
    assert a_calls[0].identity != a_calls[1].identity
    assert a_calls[0].location.start_column == 27 and a_calls[1].location.start_column == 39
    helper_syms = [s for s in res.symbols if s.name == "helper"]
    assert len(helper_syms) == 2


# ---------------------------------------------------------------------------
# 5. CGI-F05: Same-name functions disambiguated by scope/params/linkage/span
# ---------------------------------------------------------------------------


def test_cgi_f05_overloads_namespaces_closures_nested_locals_and_linkage_stay_distinct() -> None:
    sha = "7" * 64
    # 1) Same-line overloads differing only by parameter list (no location/evidence) +
    #    same-line closures at disjoint byte spans + nested local functions inside sibling outer functions.
    ts_file = {
        "path": "src/overloads.py",
        "language": "python",
        "functions": [
            {"function_id": "ov:1", "name": "parse", "qualified_name": "parse", "start_line": 1, "end_line": 1, "parameters": ["x"]},
            {"function_id": "ov:2", "name": "parse", "qualified_name": "parse", "start_line": 1, "end_line": 1, "parameters": ["x", "y"]},
            {
                "function_id": "lam:1", "name": "<anonymous@3>", "qualified_name": "<anonymous@3>",
                "start_line": 3, "end_line": 3, "parameters": ["a"],
                "location": {"path": "src/overloads.py", "file_sha256": sha, "start_line": 3, "end_line": 3,
                             "start_column": 5, "end_column": 20, "start_byte": 40, "end_byte": 55},
            },
            {
                "function_id": "lam:2", "name": "<anonymous@3>", "qualified_name": "<anonymous@3>",
                "start_line": 3, "end_line": 3, "parameters": ["b"],
                "location": {"path": "src/overloads.py", "file_sha256": sha, "start_line": 3, "end_line": 3,
                             "start_column": 25, "end_column": 42, "start_byte": 60, "end_byte": 77},
            },
            {"function_id": "out:a", "name": "outer_a", "qualified_name": "outer_a", "start_line": 10, "end_line": 16, "parameters": []},
            {"function_id": "in:a", "name": "local_fn", "qualified_name": "local_fn", "start_line": 11, "end_line": 14, "parameters": ["p"]},
            {"function_id": "out:b", "name": "outer_b", "qualified_name": "outer_b", "start_line": 20, "end_line": 26, "parameters": []},
            {"function_id": "in:b", "name": "local_fn", "qualified_name": "local_fn", "start_line": 21, "end_line": 24, "parameters": ["p"]},
        ],
        "cfg_nodes": [],
        "cfg_edges": [],
    }
    # 2) Clangd C++ sibling scopes, template specializations, and static vs external linkage on line 1.
    clangd_syms = [
        {
            "identity": "cl:t1", "name": "eval_t",
            "location": {"path": "src/t.hpp", "file_sha256": sha, "start_line": 1, "end_line": 1, "start_byte": 10, "end_byte": 16},
            "payload": {"kind": "Function", "scope": "ns_a::", "signature": "(int)", "template_arguments": "<int>"},
        },
        {
            "identity": "cl:t2", "name": "eval_t",
            "location": {"path": "src/t.hpp", "file_sha256": sha, "start_line": 1, "end_line": 1, "start_byte": 10, "end_byte": 16},
            "payload": {"kind": "Function", "scope": "ns_a::", "signature": "(int)", "template_arguments": "<double>"},
        },
        {
            "identity": "cl:anon", "name": "(anonymous namespace)::worker",
            "location": {"path": "src/u.cpp", "file_sha256": sha, "start_line": 1, "end_line": 2, "start_byte": 5, "end_byte": 11},
            "payload": {"kind": "Function", "linkage": "internal"},
        },
        {
            "identity": "cl:ext", "name": "worker",
            "location": {"path": "src/u.cpp", "file_sha256": sha, "start_line": 1, "end_line": 2, "start_byte": 5, "end_byte": 11},
            "payload": {"kind": "Function", "linkage": "external"},
        },
    ]
    # Call inside lam:2 at bytes 65..74 must attach to lam:2, not lam:1!
    call_in_lam2 = {
        "identity": "cs:lam2",
        "kind": "sink_site",
        "name": "eval",
        "location": {"path": "src/overloads.py", "file_sha256": sha, "start_line": 3, "end_line": 3,
                     "start_column": 30, "end_column": 39, "start_byte": 65, "end_byte": 74},
        "payload": {"exact": True, "producer": {"name": "codeql-export"}, "result": {"sink_class": "code_injection"}},
    }

    cpg = alt.synthesize_alternate_cpg(
        tree_sitter_files=[ts_file],
        clangd_symbols=clangd_syms,
        codeql_facts=[call_in_lam2],
        run_id="r-f05",
        target_snapshot=SNAPSHOT,
    )
    fn_nodes = [n for n in cpg["nodes"] if n["node_kind"] == "function"]
    parse_nodes = [n for n in fn_nodes if n["name"] == "parse"]
    assert len(parse_nodes) == 2
    assert {tuple(n["parameters"]) for n in parse_nodes} == {("x",), ("x", "y")}

    lam_nodes = sorted(
        (n for n in fn_nodes if n["name"] == "<anonymous@3>"),
        key=lambda n: int(n["location"]["start_byte"]),
    )
    assert len(lam_nodes) == 2
    sink_node = next(n for n in cpg["nodes"] if n["node_kind"] == "sink" and n["name"] == "eval")
    assert sink_node["function_id"] == lam_nodes[1]["node_id"]

    local_qnames = {n["qualified_name"] for n in fn_nodes if n["name"] == "local_fn"}
    assert local_qnames == {"outer_a::local_fn", "outer_b::local_fn"}

    tmpl_qnames = {n["qualified_name"] for n in fn_nodes if n["path"] == "src/t.hpp"}
    assert tmpl_qnames == {"ns_a::eval_t<int>", "ns_a::eval_t<double>"}

    u_workers = [n for n in fn_nodes if n["path"] == "src/u.cpp" and n["name"] == "worker"]
    assert len(u_workers) == 2
    assert not any("ambiguous_enclosing_function: src/overloads.py:3" in g for g in cpg["gaps"])


# ---------------------------------------------------------------------------
# 6. CSI-F01: Variable/field/type references never become CALLS edges
# ---------------------------------------------------------------------------


def test_csi_f01_noncallable_symbols_and_variable_references_stay_distinct_from_calls() -> None:
    sha = "8" * 64
    clangd_symbols = [
        {
            "identity": "cl:fn:main", "name": "main",
            "location": {"path": "src/app.cpp", "file_sha256": sha, "start_line": 10, "end_line": 20},
            "payload": {"kind": "Function"},
        },
        {
            "identity": "cl:fn:helper", "name": "helper",
            "location": {"path": "src/app.cpp", "file_sha256": sha, "start_line": 4, "end_line": 8},
            "payload": {"kind": "Function"},
        },
        {
            "identity": "cl:var:g_flag", "name": "g_flag",
            "location": {"path": "src/app.cpp", "file_sha256": sha, "start_line": 1, "end_line": 1},
            "payload": {"kind": "Variable"},
        },
        {
            "identity": "cl:fld:cb_ptr", "name": "Ctx::cb_ptr",
            "location": {"path": "src/app.cpp", "file_sha256": sha, "start_line": 2, "end_line": 2},
            "payload": {"kind": "Field", "scope": "Ctx::"},
        },
        {
            "identity": "cl:typ:Ctx", "name": "Ctx",
            "location": {"path": "src/app.cpp", "file_sha256": sha, "start_line": 2, "end_line": 3},
            "payload": {"kind": "Struct"},
        },
    ]
    clangd_relations = [
        # Non-call variable read -> REFERENCES
        {
            "relation_id": "rel:var", "kind": "REFERENCES",
            "source_id": "cl:fn:main", "target_id": "cl:var:g_flag", "exact": True,
            "payload": {"occurrences": 1, "locations": [{"path": "src/app.cpp", "line": 12, "column": 9, "ref_kind": 4}]},
        },
        # Function-pointer field invoked -> non-function symbol must demote to REFERENCES, never CALLS
        {
            "relation_id": "rel:fld", "kind": "CALLS",
            "source_id": "cl:fn:main", "target_id": "cl:fld:cb_ptr", "exact": True,
            "payload": {"occurrences": 1, "locations": [{"path": "src/app.cpp", "line": 13, "column": 5, "ref_kind": 20}]},
        },
        # Taking address of helper (ref_kind=4, no CALL_BIT=16) vs calling helper (ref_kind=28)
        {
            "relation_id": "rel:fn:mixed", "kind": "CALLS",
            "source_id": "cl:fn:main", "target_id": "cl:fn:helper", "exact": True,
            "payload": {
                "occurrences": 2,
                "locations": [
                    {"path": "src/app.cpp", "line": 14, "column": 12, "ref_kind": 4},
                    {"path": "src/app.cpp", "line": 15, "column": 5, "ref_kind": 28},
                ],
            },
        },
    ]
    symbol_declarations = [
        {
            "identity": "cat:cls", "name": "Widget", "text": "class Widget:",
            "location": {"path": "src/app.cpp", "file_sha256": sha, "start_line": 25, "end_line": 30},
            "payload": {"language": "cpp"},
        },
        {
            "identity": "cat:var", "name": "local_buf",
            "location": {"path": "src/app.cpp", "file_sha256": sha, "start_line": 5, "end_line": 5},
            "payload": {"kind": "variable", "language": "cpp"},
        },
    ]
    # Variable reference whose target_line=5 lies inside helper (lines 4..8) must NOT resolve to helper!
    symbol_references = [
        {
            "kind": "reference",
            "target_kind": "variable",
            "caller_path": "src/app.cpp",
            "caller_line": 16,
            "callee_name": "local_buf",
            "target_path": "src/app.cpp",
            "target_line": 5,
            "ref_kind": 4,
        }
    ]
    ts_files = [
        {
            "path": "src/app.cpp",
            "language": "cpp",
            "functions": [
                {"function_id": "ts:main", "name": "main", "qualified_name": "main", "start_line": 10, "end_line": 20},
                {"function_id": "ts:helper", "name": "helper", "qualified_name": "helper", "start_line": 4, "end_line": 8},
            ],
            "cfg_nodes": [],
            "cfg_edges": [],
            "calls": [{"name": "local_buf", "start_line": 16, "identity": "bogus-macro-or-expr"}],
        }
    ]

    cpg = alt.synthesize_alternate_cpg(
        tree_sitter_files=ts_files,
        clangd_symbols=clangd_symbols,
        clangd_relations=clangd_relations,
        symbol_declarations=symbol_declarations,
        symbol_references=symbol_references,
        run_id="r-csi-f01",
        target_snapshot=SNAPSHOT,
    )
    by_id = {n["node_id"]: n for n in cpg["nodes"]}
    fn_names = {n["name"] for n in cpg["nodes"] if n["node_kind"] == "function"}
    assert fn_names == {"main", "helper"}
    sym_names = {n["name"] for n in cpg["nodes"] if n["node_kind"] == "symbol"}
    assert {"g_flag", "cb_ptr", "Ctx", "Widget", "local_buf"} <= sym_names

    call_edges = [e for e in cpg["edges"] if e["edge_kind"] == "CALLS"]
    # Only line 15 (ref_kind=28 call to helper) is a CALLS edge!
    assert [(by_id[e["source_id"]]["name"], by_id[e["target_id"]]["name"], e["line"]) for e in call_edges] == [
        ("main", "helper", 15)
    ]
    ref_targets = {(by_id[e["target_id"]]["name"], e["line"]) for e in cpg["edges"] if e["edge_kind"] == "REFERENCES"}
    assert ("g_flag", 12) in ref_targets
    assert ("cb_ptr", 13) in ref_targets
    assert ("helper", 14) in ref_targets
    assert ("local_buf", 16) in ref_targets


# ---------------------------------------------------------------------------
# 7. CGI-F12 / OCA-F01: Explicit CONSUMES declarations across all consumers
# ---------------------------------------------------------------------------


def test_cgi_f12_oca_f01_all_alternate_cpg_consumers_declare_explicit_artifact_contracts(
    tmp_path: Path,
) -> None:
    reg = builtin_registry()
    loaded_cfg = load_config(REPO_ROOT / "appsec-review.toml")

    expected_index_consumers = (
        "job_review_package_assembly",
        "job_inference_security_review",
        "job_owasp_control_assessment",
        "job_security_tagging",
        "job_review_data_indexing",
        "job_independent_review_club",
        "job_remediation_planning",
        "job_poc_generation",
        "job_document_issue_analysis",
        "job_dossier_publication",
    )
    for job_id in expected_index_consumers:
        job = reg.build(job_id)
        assert ALTERNATE_CPG_INDEX in job.consumes, f"{job_id} must declare ALTERNATE_CPG_INDEX in CONSUMES"
        attempt_dir = tmp_path / "jobs" / job_id / "default" / "attempt_0001"
        attempt_dir.mkdir(parents=True, exist_ok=True)
        ctx = JobContext(
            run_id="2026-12-16-0099",
            attempt_id="attempt_0001",
            trigger="unit_test",
            repository_root=REPO_ROOT,
            run_root=tmp_path,
            attempt_root=attempt_dir,
            metadata_root=attempt_dir / "meta",
            orchestration={},
            config=loaded_cfg.job(job_id),
            events=EventLog(attempt_dir / "events.jsonl"),
            produces=job.produces,
            consumes=job.consumes,
        )
        assert ctx.sqlite_inputs(ALTERNATE_CPG_INDEX) == []

    expected_jsonl_consumers = (
        "job_detailed_finding_report",
        "job_independent_review_club",
        "job_review_data_indexing",
    )
    for job_id in expected_jsonl_consumers:
        job = reg.build(job_id)
        assert ALTERNATE_CPG in job.consumes, f"{job_id} must declare ALTERNATE_CPG in CONSUMES"

    # Threat model generation reads the index for the entry points an operator declared, never the raw records,
    # and JobContext fails closed if an undeclared ALTERNATE_CPG read is attempted.
    assert ("job_code_graph_index", "alternate_cpg_index") in TM_DECLARED_INPUTS
    assert ("job_code_graph_index", "alternate_cpg") not in TM_DECLARED_INPUTS
    tm_job = reg.build("job_threat_model_generation")
    assert ALTERNATE_CPG_INDEX in tm_job.consumes and ALTERNATE_CPG not in tm_job.consumes
    tm_attempt = tmp_path / "jobs" / "job_threat_model_generation" / "default" / "attempt_0001"
    tm_attempt.mkdir(parents=True, exist_ok=True)
    tm_ctx = JobContext(
        run_id="2026-12-16-0099",
        attempt_id="attempt_0001",
        trigger="unit_test",
        repository_root=REPO_ROOT,
        run_root=tmp_path,
        attempt_root=tm_attempt,
        metadata_root=tm_attempt / "meta",
        orchestration={},
        config=loaded_cfg.job("job_threat_model_generation"),
        events=EventLog(tm_attempt / "events.jsonl"),
        produces=tm_job.produces,
        consumes=tm_job.consumes,
    )
    with pytest.raises(ValueError, match="undeclared upstream artifact"):
        tm_ctx.inputs(ALTERNATE_CPG)
