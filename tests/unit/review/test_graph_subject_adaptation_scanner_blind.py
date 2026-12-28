"""Focused unit tests for deterministic scanner-blind ``query_code_graph`` subject adaptation."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping

import pytest

from appsec_review.graph.contract import GraphSettings
from appsec_review.inference import ModelResult, ReviewModelRequest
from appsec_review.retrieval import EntityKind, LogicalIdentity, RetrievalCore
from appsec_review.review.capability import AuthorityDenied, Authorized, CellCapability
from appsec_review.review.cell_retrieval import (
    ScannerBlindRetrievalCore,
    adapt_graph_request,
    bind_cell_core,
    corrected_shape,
)
from appsec_review.review.cells import TURN_SCHEMA, CellSpec, run_cell
from appsec_review.review.models import CellStatus, Lane, Role
from appsec_review.review.package_view import PackageView
from tests.test_retrieval_code_graph import RUN_ID as GRAPH_RUN_ID, SCOPE as GRAPH_SCOPE, SNAPSHOT, build_graph_run

OUTER_SYM = "asr:symbol:" + "10" * 32
INNER_SYM = "asr:symbol:" + "11" * 32
SECOND_SYM = "asr:symbol:" + "12" * 32
CLANGD_DUP_SYM = "asr:symbol:" + "13" * 32
DECL_DUP_SYM = "asr:symbol:" + "14" * 32

AST_FN_DEF = "asr:ast_node:" + "20" * 32
AST_INNER_CALL = "asr:ast_node:" + "21" * 32
AST_INNER_EXPR = "asr:ast_node:" + "22" * 32
AST_MULTI_SINK_FN = "asr:ast_node:" + "23" * 32
AST_GLOBAL = "asr:ast_node:" + "24" * 32
AST_OUTSIDE = "asr:ast_node:" + "25" * 32

SPAN_INNER = "asr:source_span:" + "30" * 32
CALL_SINGLE_SINK = "asr:call_site:" + "40" * 32
CALL_DUAL_SINK = "asr:call_site:" + "41" * 32

SINK_ONE = "asr:sink_site:" + "50" * 32
SINK_TWO_A = "asr:sink_site:" + "51" * 32
SINK_TWO_B = "asr:sink_site:" + "52" * 32

FILE_SINGLE = "asr:source_file:" + "60" * 32
FILE_MULTI = "asr:source_file:" + "61" * 32
FILE_EMPTY = "asr:source_file:" + "62" * 32

OBS_AT_SINK = "asr:tool_observation:" + "70" * 32


class _BlindFixtureCore:
    """Deterministic multi-index fixture modeling Tree-sitter AST, source spans, files, symbols, and sinks."""

    def __init__(self, *, point_span_symbols: bool = False) -> None:
        self.point_span_symbols = point_span_symbols
        inner_end = 36 if point_span_symbols else 52
        second_end = 70 if point_span_symbols else 85
        self._by_id: dict[str, dict[str, Any]] = {
            AST_FN_DEF: {
                "identity": AST_FN_DEF,
                "index": "analysis",
                "kind": "ast_node",
                "name": "function_definition",
                "location": {"path": "src/proto.cpp", "start_line": 36, "end_line": 52},
                "payload": {
                    "language": "C++",
                    "cfg": {"function_id": "cfgfn:fn36", "start_line": 36, "end_line": 52},
                },
            },
            AST_INNER_CALL: {
                "identity": AST_INNER_CALL,
                "index": "analysis",
                "kind": "ast_node",
                "name": "call_expression",
                "location": {"path": "src/proto.cpp", "start_line": 49, "end_line": 49},
                "payload": {"language": "C++", "cfg_block_id": "cfgfn:fn36:n4"},
            },
            AST_INNER_EXPR: {
                "identity": AST_INNER_EXPR,
                "index": "analysis",
                "kind": "ast_node",
                "name": "binary_expression",
                "location": {"path": "src/proto.cpp", "start_line": 44, "end_line": 44},
                "payload": {"language": "C++", "cfg_block_id": "cfgfn:fn36:n2"},
            },
            AST_MULTI_SINK_FN: {
                "identity": AST_MULTI_SINK_FN,
                "index": "analysis",
                "kind": "ast_node",
                "name": "function_definition",
                "location": {"path": "src/proto.cpp", "start_line": 70, "end_line": 85},
                "payload": {
                    "language": "C++",
                    "cfg": {"function_id": "cfgfn:fn70", "start_line": 70, "end_line": 85},
                },
            },
            AST_GLOBAL: {
                "identity": AST_GLOBAL,
                "index": "analysis",
                "kind": "ast_node",
                "name": "declaration",
                "location": {"path": "src/proto.cpp", "start_line": 5, "end_line": 5},
                "payload": {"language": "C++"},
            },
            SPAN_INNER: {
                "identity": SPAN_INNER,
                "index": "source",
                "kind": "source_span",
                "location": {"path": "src/proto.cpp", "start_line": 49, "end_line": 49},
                "payload": {},
            },
            CALL_SINGLE_SINK: {
                "identity": CALL_SINGLE_SINK,
                "index": "graph",
                "kind": "call_site",
                "location": {"path": "src/proto.cpp", "start_line": 49, "end_line": 49},
                "payload": {
                    "scope": {"scope_id": GRAPH_SCOPE},
                    "result": {"caller": {"symbol": INNER_SYM}, "callee": {"symbol": None}},
                },
            },
            CALL_DUAL_SINK: {
                "identity": CALL_DUAL_SINK,
                "index": "graph",
                "kind": "call_site",
                "location": {"path": "src/proto.cpp", "start_line": 78, "end_line": 78},
                "payload": {
                    "scope": {"scope_id": GRAPH_SCOPE},
                    "result": {"caller": {"symbol": SECOND_SYM}, "callee": {"symbol": None}},
                },
            },
            INNER_SYM: {
                "identity": INNER_SYM,
                "index": "graph",
                "kind": "symbol",
                "name": "append_segment",
                "location": {"path": "src/proto.cpp", "start_line": 36, "end_line": inner_end},
                "payload": {"producer": "codeql-export", "scope": {"scope_id": GRAPH_SCOPE}},
            },
            SECOND_SYM: {
                "identity": SECOND_SYM,
                "index": "graph",
                "kind": "symbol",
                "name": "format_headers",
                "location": {"path": "src/proto.cpp", "start_line": 70, "end_line": second_end},
                "payload": {"producer": "codeql-export", "scope": {"scope_id": GRAPH_SCOPE}},
            },
            FILE_SINGLE: {
                "identity": FILE_SINGLE,
                "index": "source",
                "kind": "source_file",
                "name": "src/single.cpp",
                "location": {"path": "src/single.cpp", "start_line": 1, "end_line": 30},
                "payload": {},
            },
            FILE_MULTI: {
                "identity": FILE_MULTI,
                "index": "source",
                "kind": "source_file",
                "name": "src/proto.cpp",
                "location": {"path": "src/proto.cpp", "start_line": 1, "end_line": 90},
                "payload": {},
            },
            FILE_EMPTY: {
                "identity": FILE_EMPTY,
                "index": "source",
                "kind": "source_file",
                "name": "app/run.sh",
                "location": {"path": "app/run.sh", "start_line": 1, "end_line": 16},
                "payload": {},
            },
            OBS_AT_SINK: {
                "identity": OBS_AT_SINK,
                "index": "observations",
                "kind": "tool_observation",
                "location": {"path": "src/proto.cpp", "start_line": 49, "end_line": 49},
                "payload": {"producer": "semgrep"},
            },
        }
        self._symbols_by_path: dict[str, list[dict[str, Any]]] = {
            "src/proto.cpp": [
                *(
                    [
                        {
                            "identity": OUTER_SYM,
                            "index": "graph",
                            "kind": "symbol",
                            "name": "StreamNamespace",
                            "location": {"path": "src/proto.cpp", "start_line": 10, "end_line": 90},
                            "payload": {"producer": "codeql-export", "scope": {"scope_id": GRAPH_SCOPE}},
                        }
                    ]
                    if not point_span_symbols
                    else []
                ),
                self._by_id[INNER_SYM],
                # Duplicate clangd + declaration symbol rows at the same line must deduplicate to codeql-export.
                {
                    "identity": CLANGD_DUP_SYM,
                    "index": "graph",
                    "kind": "symbol",
                    "name": "append_segment",
                    "location": {"path": "src/proto.cpp", "start_line": 36, "end_line": 36},
                    "payload": {"producer": "clangd", "fact": "symbols", "scope": {"scope_id": GRAPH_SCOPE}},
                },
                {
                    "identity": DECL_DUP_SYM,
                    "index": "symbols",
                    "kind": "symbol",
                    "name": "append_segment",
                    "location": {"path": "src/proto.cpp", "start_line": 36, "end_line": 36},
                    "payload": {},
                },
                self._by_id[SECOND_SYM],
            ],
            "src/single.cpp": [
                {
                    "identity": INNER_SYM,
                    "index": "graph",
                    "kind": "symbol",
                    "name": "only_fn",
                    "location": {"path": "src/single.cpp", "start_line": 5, "end_line": 25},
                    "payload": {"producer": "codeql-export", "scope": {"scope_id": GRAPH_SCOPE}},
                },
            ],
            "app/run.sh": [],
        }
        self._sinks_by_path: dict[str, list[dict[str, Any]]] = {
            "src/proto.cpp": [
                {
                    "identity": SINK_ONE,
                    "index": "graph",
                    "kind": "sink_site",
                    "location": {"path": "src/proto.cpp", "start_line": 49, "end_line": 49},
                    "payload": {
                        "scope": {"scope_id": GRAPH_SCOPE},
                        "result": {"enclosing_function": {"symbol": INNER_SYM}},
                    },
                },
                # SECOND_SYM (70..85) has two sinks, including one on line 70 and two on line 78.
                {
                    "identity": SINK_TWO_A,
                    "index": "graph",
                    "kind": "sink_site",
                    "location": {"path": "src/proto.cpp", "start_line": 78, "end_line": 78},
                    "payload": {
                        "scope": {"scope_id": GRAPH_SCOPE},
                        "result": {"enclosing_function": {"symbol": SECOND_SYM}},
                    },
                },
                {
                    "identity": SINK_TWO_B,
                    "index": "graph",
                    "kind": "sink_site",
                    "location": {"path": "src/proto.cpp", "start_line": 78, "end_line": 78},
                    "payload": {
                        "scope": {"scope_id": GRAPH_SCOPE},
                        "result": {"enclosing_function": {"symbol": SECOND_SYM}},
                    },
                },
            ],
            "src/single.cpp": [
                {
                    "identity": SINK_ONE,
                    "index": "graph",
                    "kind": "sink_site",
                    "location": {"path": "src/single.cpp", "start_line": 12, "end_line": 12},
                    "payload": {
                        "scope": {"scope_id": GRAPH_SCOPE},
                        "result": {"enclosing_function": {"symbol": INNER_SYM}},
                    },
                },
            ],
            "app/run.sh": [],
        }

    def find(self, **kwargs: Any) -> dict[str, Any]:
        identity = kwargs.get("identity")
        if identity is not None:
            row = self._by_id.get(identity)
            return {"results": [row] if row is not None else [], "truncated": False}
        kind = kwargs.get("kind")
        path = kwargs.get("path")
        name = kwargs.get("name")
        if kind == "symbol" and isinstance(path, str):
            return {"results": list(self._symbols_by_path.get(path, ())), "truncated": False}
        if kind == "sink_site" and isinstance(path, str):
            return {"results": list(self._sinks_by_path.get(path, ())), "truncated": False}
        if kind == "ast_node" and isinstance(path, str):
            rows = [
                row
                for row in self._by_id.values()
                if row.get("kind") == "ast_node"
                and (row.get("location") or {}).get("path") == path
                and (name is None or row.get("name") == name)
            ]
            return {"results": rows, "truncated": False}
        return {"results": [], "truncated": False}


def _blind_cap(**overrides: Any) -> CellCapability:
    params: dict[str, Any] = {
        "run_id": GRAPH_RUN_ID,
        "manifest_sha256": "1" * 64,
        "package_id": "pkg-blind",
        "package_sha256": "2" * 64,
        "role": Role.INDEPENDENT_VERIFIER,
        "round": 0,
        "tools": ("find", "expand", "query_code_graph"),
        "indexes": ("source", "graph", "analysis"),
        "entities": (
            AST_FN_DEF,
            AST_INNER_CALL,
            AST_INNER_EXPR,
            AST_MULTI_SINK_FN,
            AST_GLOBAL,
            SPAN_INNER,
            CALL_SINGLE_SINK,
            CALL_DUAL_SINK,
            INNER_SYM,
            SECOND_SYM,
            FILE_SINGLE,
            FILE_MULTI,
            FILE_EMPTY,
        ),
        "graph_scopes": (GRAPH_SCOPE,),
        "max_queries": 12,
        "max_turns": 3,
        "page_size": 20,
        "max_depth": 3,
        "max_result_bytes": 65_536,
        "scanner_blind": True,
    }
    params.update(overrides)
    return CellCapability.issue(**params)


@pytest.mark.parametrize("mode", ["callers", "callees", "sinks", "entry_points", "paths", "summary"])
@pytest.mark.parametrize("point_span", [False, True], ids=["full-span-sym", "point-span-sym"])
def test_scanner_blind_ast_node_and_source_span_adapt_to_enclosing_symbol(
    mode: str,
    point_span: bool,
) -> None:
    core = ScannerBlindRetrievalCore(_BlindFixtureCore(point_span_symbols=point_span), capability=_blind_cap())
    for subj in (AST_FN_DEF, AST_INNER_CALL, AST_INNER_EXPR, SPAN_INNER):
        req = {"tool": "query_code_graph", "parameters": {"mode": mode, "subject": subj}}
        adapted, notes = adapt_graph_request(core, req, scanner_blind=True)
        assert adapted["parameters"]["subject"] == INNER_SYM
        assert notes and mode in notes[0]

    # Top-level AST node outside every function span never guesses a symbol.
    global_req = {"tool": "query_code_graph", "parameters": {"mode": mode, "subject": AST_GLOBAL}}
    adapted_global, global_notes = adapt_graph_request(core, global_req, scanner_blind=True)
    assert adapted_global == global_req and global_notes == []


@pytest.mark.parametrize("mode", ["guards", "ranges"])
@pytest.mark.parametrize("point_span", [False, True], ids=["full-span-sym", "point-span-sym"])
def test_scanner_blind_call_site_ast_node_span_and_single_sink_symbol_adapt_to_sink_site(
    mode: str,
    point_span: bool,
) -> None:
    core = ScannerBlindRetrievalCore(_BlindFixtureCore(point_span_symbols=point_span), capability=_blind_cap())
    for subj in (CALL_SINGLE_SINK, AST_INNER_CALL, AST_FN_DEF, SPAN_INNER, INNER_SYM):
        req = {"tool": "query_code_graph", "parameters": {"mode": mode, "subject": subj, "depth": 2}}
        adapted, notes = adapt_graph_request(core, req, scanner_blind=True)
        assert adapted["parameters"]["subject"] == SINK_ONE
        assert "depth" not in adapted["parameters"]
        assert len(notes) == 2


@pytest.mark.parametrize("mode", ["guards", "ranges"])
@pytest.mark.parametrize("point_span", [False, True], ids=["full-span-sym", "point-span-sym"])
def test_multi_sink_symbol_ast_node_and_dual_sink_call_site_refuse_to_guess(
    mode: str,
    point_span: bool,
) -> None:
    core = ScannerBlindRetrievalCore(_BlindFixtureCore(point_span_symbols=point_span), capability=_blind_cap())
    for ambiguous_subj in (SECOND_SYM, AST_MULTI_SINK_FN, CALL_DUAL_SINK):
        req = {"tool": "query_code_graph", "parameters": {"mode": mode, "subject": ambiguous_subj}}
        adapted, notes = adapt_graph_request(core, req, scanner_blind=True)
        assert adapted == req and notes == []


def test_scanner_blind_strictly_blocks_tool_observation_subject_and_label_mapping() -> None:
    raw_core = _BlindFixtureCore()
    cap_blind = _blind_cap()
    cap_assisted = _blind_cap(
        scanner_blind=False,
        indexes=("source", "graph", "analysis", "observations"),
        entities=(OBS_AT_SINK, SINK_ONE),
    )
    obs_req = {"tool": "query_code_graph", "parameters": {"mode": "guards", "subject": OBS_AT_SINK}}
    adapted_ok, notes_ok = adapt_graph_request(raw_core, obs_req, capability=cap_assisted)
    assert adapted_ok["parameters"]["subject"] == SINK_ONE and notes_ok

    for blind_kwargs in (
        {"scanner_blind": True},
        {"capability": cap_blind},
    ):
        unchanged, notes = adapt_graph_request(raw_core, obs_req, **blind_kwargs)
        assert unchanged == obs_req and notes == []
        denied = cap_blind.authorize(unchanged)
        assert isinstance(denied, AuthorityDenied) and denied.code == "entity_out_of_scope"

    blind_core = ScannerBlindRetrievalCore(raw_core, capability=cap_blind)
    unchanged_core, notes_core = adapt_graph_request(blind_core, obs_req)
    assert unchanged_core == obs_req and notes_core == []

    # Even a forged label pointing at a tool_observation is rejected when scanner_blind=True.
    label_obs_req = {"tool": "query_code_graph", "parameters": {"mode": "guards", "subject": "A9"}}
    unchanged_lbl, notes_lbl = adapt_graph_request(
        blind_core,
        label_obs_req,
        capability=cap_blind,
        labels={"A9": OBS_AT_SINK},
    )
    assert unchanged_lbl == label_obs_req and notes_lbl == []


def test_live_run_source_file_subject_patterns_adapt_when_unique_and_guide_when_ambiguous() -> None:
    """Covers the exact Turn-1 independent_club_verification patterns observed in run 2026-12-15-0001."""
    core = ScannerBlindRetrievalCore(_BlindFixtureCore(), capability=_blind_cap())

    # Single-symbol / single-sink source_file adapts deterministically.
    for mode in ("callers", "callees", "summary"):
        req = {"tool": "query_code_graph", "parameters": {"mode": mode, "subject": FILE_SINGLE}}
        adapted, notes = adapt_graph_request(core, req, scanner_blind=True)
        assert adapted["parameters"]["subject"] == INNER_SYM and notes

    for mode in ("guards", "ranges"):
        req = {"tool": "query_code_graph", "parameters": {"mode": mode, "subject": FILE_SINGLE}}
        adapted, notes = adapt_graph_request(core, req, scanner_blind=True)
        assert adapted["parameters"]["subject"] == SINK_ONE and notes

    # Multi-symbol / multi-sink (api.cpp, protocol.cpp, session.cpp) and empty (run.sh) source_file subjects
    # refuse to guess and emit actionable corrected_shape guidance.
    for bad_file in (FILE_MULTI, FILE_EMPTY):
        for mode in ("guards", "callees", "callers", "summary"):
            req = {"tool": "query_code_graph", "parameters": {"mode": mode, "subject": bad_file}}
            adapted, notes = adapt_graph_request(core, req, scanner_blind=True)
            assert adapted == req and notes == []
            shape = corrected_shape(req, "schema_violation", _blind_cap())
            assert shape["parameters"]["mode"] == mode
            assert "source_file" in shape["note"]


def test_run_cell_executes_label_and_ast_adapted_graph_queries_and_denies_out_of_scope_ast(
    tmp_path: Path,
) -> None:
    from appsec_review.graph import contract as c
    from appsec_review.retrieval import (
        IndexBuilder,
        IndexIdentity,
        RelationKind,
        RelationRecord,
        SourceLocation,
        index_fingerprint,
        write_manifest,
    )
    from appsec_review.storage import file_sha256

    runs, ids = build_graph_run(tmp_path)
    run_root = runs / GRAPH_RUN_ID
    helper_src = tmp_path / "target" / "src" / "helper.c"
    helper_src.write_text(
        "void run_helper(char *dst, const char *src, size_t n) {\n"
        "    if (n < 16) {\n"
        "        memcpy(dst, src, n);\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    h_sha = file_sha256(helper_src)

    def h_loc(start_line: int, end_line: int) -> SourceLocation:
        return SourceLocation(
            SNAPSHOT, "src/helper.c", h_sha, 0, 32, start_line, end_line, 1, 2, {}, "exact", 1.0
        )

    sym_run_helper = LogicalIdentity.derive(
        EntityKind.SYMBOL, SNAPSHOT, {"scope_id": GRAPH_SCOPE, "function": "run_helper"}
    ).value
    ast_fn_helper = LogicalIdentity.derive(
        EntityKind.AST_NODE, SNAPSHOT, {"path": "src/helper.c", "node": "fn_run_helper"}
    ).value
    ast_call_memcpy = LogicalIdentity.derive(
        EntityKind.AST_NODE, SNAPSHOT, {"path": "src/helper.c", "node": "call_memcpy"}
    ).value
    ast_outside = AST_OUTSIDE

    sink_helper_ent = c.GraphFact(
        c.fact_identity(c.Family.SINK_SITE, SNAPSHOT, {"scope_id": GRAPH_SCOPE, "path": "src/helper.c", "start_byte": 10, "end_byte": 18, "sink_class": "memory_write", "argument_index": 2}),
        "memcpy",
        {
            "schema": c.GRAPH_FACT_SCHEMA,
            "family": c.Family.SINK_SITE.value,
            "producer": {
                "name": "codeql-export",
                "tool_version": "2.27.0",
                "export_pack_sha256": "e" * 64,
                "catalog_version": c.CATALOG_SCHEMA,
                "rule_version": c.NORMALIZE_RULE,
            },
            "scope": {
                "scope_id": GRAPH_SCOPE,
                "language": "c/c++",
                "build_unit_id": "native-main",
                "component_id": "cmp-net",
            },
            "exact": True,
            "coverage_status": "complete",
            "gaps": [],
            "cross_check": {"rule": c.CROSS_CHECK_RULE, "state": "not_covered", "producers": []},
            "result": {
                "sink_class": "memory_write",
                "cwe_family": "CWE-787",
                "api": {"display": "memcpy", "declared_in": "string.h"},
                "argument_index": 2,
                "enclosing_function": {"symbol": sym_run_helper},
                "dominating_sanitizer_count": 1,
                "catalog_rule": "fixture",
            },
            "upstream": [],
            "authority": c.AUTHORITY,
            "admissibility": {"rule": c.ADMISSIBILITY_RULE, "direct_eligible": True, "ineligibility_reasons": []},
        },
        h_loc(3, 3),
    ).to_entity()
    sink_helper_id = sink_helper_ent.identity.value

    guard_helper_ent = c.GraphFact(
        c.fact_identity(c.Family.GUARD_FACT, SNAPSHOT, {"scope_id": GRAPH_SCOPE, "sink_identity": sink_helper_id, "condition_path": "src/helper.c", "condition_start_byte": 4, "condition_end_byte": 8}),
        "guard-dominating",
        {
            "schema": c.GRAPH_FACT_SCHEMA,
            "family": c.Family.GUARD_FACT.value,
            "producer": {
                "name": "codeql-export",
                "tool_version": "2.27.0",
                "export_pack_sha256": "e" * 64,
                "catalog_version": c.CATALOG_SCHEMA,
                "rule_version": c.NORMALIZE_RULE,
            },
            "scope": {
                "scope_id": GRAPH_SCOPE,
                "language": "c/c++",
                "build_unit_id": "native-main",
                "component_id": "cmp-net",
            },
            "exact": True,
            "coverage_status": "complete",
            "gaps": [],
            "cross_check": {"rule": c.CROSS_CHECK_RULE, "state": "not_covered", "producers": []},
            "result": {
                "sink": {"sink_site": sink_helper_id},
                "guard_state": "dominating",
                "polarity": "true_branch",
                "condition": {"display": "n < 16", "location": {"path": "src/helper.c", "start_line": 2}},
                "constrains_sink_operand": True,
                "comparison": None,
                "destination": {"object_bytes": None},
            },
            "upstream": [],
            "authority": c.AUTHORITY,
            "admissibility": {"rule": c.ADMISSIBILITY_RULE, "direct_eligible": True, "ineligibility_reasons": []},
        },
        h_loc(2, 2),
    ).to_entity()

    call_into_helper_ent = c.GraphFact(
        c.fact_identity(c.Family.CALL_SITE, SNAPSHOT, {"scope_id": GRAPH_SCOPE, "caller_symbol": ids["sym_main"], "path": "src/helper.c", "start_byte": 1, "end_byte": 9, "callee_name": "run_helper"}),
        "main->run_helper",
        {
            "schema": c.GRAPH_FACT_SCHEMA,
            "family": c.Family.CALL_SITE.value,
            "producer": {
                "name": "codeql-export",
                "tool_version": "2.27.0",
                "export_pack_sha256": "e" * 64,
                "catalog_version": c.CATALOG_SCHEMA,
                "rule_version": c.NORMALIZE_RULE,
            },
            "scope": {
                "scope_id": GRAPH_SCOPE,
                "language": "c/c++",
                "build_unit_id": "native-main",
                "component_id": "cmp-net",
            },
            "exact": True,
            "coverage_status": "complete",
            "gaps": [],
            "cross_check": {"rule": c.CROSS_CHECK_RULE, "state": "not_covered", "producers": []},
            "result": {
                "caller": {"symbol": ids["sym_main"], "display": "main"},
                "callee": {"symbol": sym_run_helper, "display": "run_helper", "dispatch": "direct", "candidate_count": 1},
                "argument_count": 3,
                "in_loop": False,
            },
            "upstream": [],
            "authority": c.AUTHORITY,
            "admissibility": {"rule": c.ADMISSIBILITY_RULE, "direct_eligible": True, "ineligibility_reasons": []},
        },
        h_loc(1, 1),
    ).to_entity()

    from appsec_review.retrieval import EntityRecord
    sym_helper_ent = EntityRecord(
        LogicalIdentity.parse(sym_run_helper),
        "run_helper",
        "run_helper",
        "function run_helper",
        {"producer": "codeql-export", "scope": {"scope_id": GRAPH_SCOPE}},
        h_loc(1, 1),
    )
    ast_fn_ent = EntityRecord(
        LogicalIdentity.parse(ast_fn_helper),
        "0",
        "function_definition",
        "function_definition run_helper",
        {"language": "C", "cfg": {"function_id": "cfgfn:run_helper", "start_line": 1, "end_line": 5}},
        h_loc(1, 5),
    )
    ast_call_ent = EntityRecord(
        LogicalIdentity.parse(ast_call_memcpy),
        "0/1",
        "call_expression",
        "call_expression memcpy",
        {"language": "C", "cfg_block_id": "cfgfn:run_helper:n2"},
        h_loc(3, 3),
    )
    ast_out_ent = EntityRecord(
        LogicalIdentity.parse(ast_outside),
        "0/2",
        "call_expression",
        "call_expression memcpy",
        {"language": "C", "cfg_block_id": "cfgfn:run_helper:n2"},
        h_loc(3, 3),
    )

    import json
    from appsec_review.storage import atomic_json
    from tests.handoff_fixture import write_fixture_handoff
    manifest_path = run_root / "data" / "indices" / "manifests" / "graph-fixture.json"
    existing_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    existing_identities = [
        IndexIdentity(
            row["name"],
            row["schema"],
            row["sha256"],
            row["fingerprint"],
            row["relative_path"],
            row["producer"],
            tuple(row.get("gaps", ())),
            row["shard_id"],
        )
        for row in existing_manifest["indexes"]
    ]

    def _add_shard(
        idx_name: str,
        shard_id: str,
        ents: list[EntityRecord],
        rels: list[RelationRecord],
        producer: Mapping[str, Any],
    ) -> None:
        fp = index_fingerprint(
            name=idx_name,
            target_snapshot=SNAPSHOT,
            producer_artifacts=[{"sha256": "b" * 64, "shard": shard_id}],
            tool_identity={"tool": "fixture"},
            parser_identity="fixture/1",
            normalizer_identity="fixture/1",
            mapping_identity="fixture/1",
        )
        db_loc = run_root / "data" / "indices" / idx_name / shard_id / f"{fp}.sqlite"
        b = IndexBuilder(db_loc, name=idx_name, fingerprint=fp, target_snapshot=SNAPSHOT, shard_id=shard_id)
        for ent in ents:
            b.add_entity(ent)
        for rel in rels:
            b.add_relation(rel)
        b.add_coverage(idx_name, "complete", None)
        sha = b.build()
        existing_identities.append(
            IndexIdentity(
                idx_name,
                "appsec-review/retrieval-index/2",
                sha,
                fp,
                db_loc.relative_to(run_root).as_posix(),
                dict(producer),
                (),
                shard_id,
            )
        )

    _add_shard("analysis", "tree-sitter-helper", [ast_fn_ent, ast_call_ent, ast_out_ent], [], {"fixture": "ast"})
    _add_shard(
        "graph",
        f"{GRAPH_SCOPE}-helper-call",
        [sym_helper_ent, call_into_helper_ent],
        [
            RelationRecord(RelationKind.CONTAINS, ids["sym_main"], call_into_helper_ent.identity.value, True, 1.0),
            RelationRecord(RelationKind.CALLS, call_into_helper_ent.identity.value, sym_run_helper, True, 1.0),
        ],
        {"family": c.Family.CALL_SITE.value, "scope_id": GRAPH_SCOPE},
    )
    _add_shard(
        "graph",
        f"{GRAPH_SCOPE}-helper-sink",
        [sink_helper_ent],
        [RelationRecord(RelationKind.CONTAINS, sym_run_helper, sink_helper_id, True, 1.0)],
        {"family": c.Family.SINK_SITE.value, "scope_id": GRAPH_SCOPE},
    )
    _add_shard(
        "graph",
        f"{GRAPH_SCOPE}-helper-guard",
        [guard_helper_ent],
        [RelationRecord(RelationKind.GUARDS, guard_helper_ent.identity.value, sink_helper_id, True, 1.0)],
        {"family": c.Family.GUARD_FACT.value, "scope_id": GRAPH_SCOPE},
    )
    write_manifest(
        manifest_path,
        run_id=GRAPH_RUN_ID,
        target_snapshot=SNAPSHOT,
        target_root=tmp_path / "target",
        indexes=existing_identities,
    )
    artifact = {
        "path": manifest_path.relative_to(run_root).as_posix(),
        "sha256": file_sha256(manifest_path),
        "size_bytes": manifest_path.stat().st_size,
    }
    handoff = run_root / "data" / "jobs" / "fixture" / "attempts" / "attempt_0002" / "handoff.json"
    write_fixture_handoff(
        run_root,
        handoff,
        {
            "source_fingerprint": SNAPSHOT,
            "status": "ACCEPTED",
            "job_id": "fixture",
            "attempt_id": "attempt_0002",
            "artifacts": [artifact],
            "outputs": {},
        },
    )
    atomic_json(
        run_root / "data" / "indices" / "accepted.json",
        {
            "schema": "appsec-review/accepted-index-set/1",
            "run_id": GRAPH_RUN_ID,
            "handoff_path": handoff.relative_to(run_root).as_posix(),
            "handoff_sha256": file_sha256(handoff),
            "manifest_path": artifact["path"],
            "manifest_sha256": artifact["sha256"],
        },
    )

    raw_core = RetrievalCore(runs, GRAPH_RUN_ID, graph_settings=GraphSettings(max_call_depth=3))
    cap = CellCapability.issue(
        run_id=GRAPH_RUN_ID,
        manifest_sha256=raw_core.manifest_sha256,
        package_id="pkg-hunt-blind",
        package_sha256="3" * 64,
        role=Role.HYPOTHESIS_HUNTER,
        round=0,
        tools=("find", "expand", "query_code_graph"),
        indexes=("source", "graph", "analysis"),
        entities=(ast_call_memcpy, ids["sym_helper"], ids["sym_parse"], ids["file"]),
        graph_scopes=(GRAPH_SCOPE,),
        max_queries=10,
        max_turns=3,
        page_size=20,
        max_depth=3,
        max_result_bytes=65_536,
        scanner_blind=True,
    )
    bound_core = bind_cell_core(raw_core, capability=cap, scanner_blind=True)
    view = PackageView(
        document={},
        labels={"A1": ast_call_memcpy, "A2": ids["sym_helper"], "A3": ids["sym_parse"]},
        files={},
        locator_paths=frozenset({"src/helper.c", "src/net.c"}),
        lead_refs=(),
        packaged_refs=frozenset({ast_call_memcpy, ids["sym_helper"], ids["sym_parse"], ids["file"]}),
    )
    spec = CellSpec(
        manifest_sha256=raw_core.manifest_sha256,
        lane=Lane.HUNT,
        package_id="pkg-hunt-blind",
        package_sha256="3" * 64,
        claim_id=None,
        role=Role.HYPOTHESIS_HUNTER,
        persona="native_memory_safety",
        stack_profile="c_cpp",
        strategy="sink_up",
        task="hunt/sink_up",
        task_input={"area": ["A1", "A2", "A3"]},
        round=0,
        round_delta_sha256=None,
        evidence_set=(ast_call_memcpy, ids["sym_helper"], ids["sym_parse"], ids["file"]),
        guidance_bundle_sha256="4" * 64,
        guidance_text="guidance",
        provider="copilot-sdk",
        model="gpt-5.4",
        reasoning="high",
        max_input_tokens=32_000,
        max_output_tokens=8_000,
        timeout_seconds=60,
        output_schema="appsec-review/red-discovery-result/1",
        validator_version="test/1",
        view=view,
    )

    turns: list[dict[str, Any]] = [
        {
            "action": "retrieve",
            "requests": [
                # 0: label "A1" (ast_node call_memcpy at line 3) -> sink_helper_id for mode="guards"
                {"tool": "query_code_graph", "parameters": {"mode": "guards", "subject": "A1"}},
                # 1: raw ast_call_memcpy -> point-span sym_run_helper (via ast_fn_helper/sink) for mode="callers"
                {"tool": "query_code_graph", "parameters": {"mode": "callers", "subject": ast_call_memcpy}},
                # 2: label "A2" (single-sink sym_helper in net.c) -> sink_printf for mode="guards"
                {"tool": "query_code_graph", "parameters": {"mode": "guards", "subject": "A2"}},
                # 3: label "A3" (multi-sink sym_parse in net.c: memcpy + odd) -> denied schema_violation
                {"tool": "query_code_graph", "parameters": {"mode": "guards", "subject": "A3"}},
                # 4: out-of-scope sym_handle -> denied entity_out_of_scope
                {"tool": "query_code_graph", "parameters": {"mode": "callers", "subject": ids["sym_handle"]}},
                # 5: out-of-scope ast_outside -> never adapted to sym_run_helper even after sym_run_helper is seen!
                {"tool": "query_code_graph", "parameters": {"mode": "callers", "subject": ast_outside}},
            ],
        },
        {"action": "final", "result": {"cited": [ids["file"]]}},
    ]
    seen_requests: list[ReviewModelRequest] = []

    def _infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        seen_requests.append(req)
        return ModelResult({"schema": TURN_SCHEMA, **turns.pop(0)}, input_tokens=80, output_tokens=20)

    outcome = run_cell(
        spec,
        infer=_infer,
        core=bound_core,
        capability=cap,
        receipts_root=tmp_path / "cells",
        validate_final=lambda _doc: [],
    )
    assert outcome.record.status is CellStatus.SUCCEEDED
    responses = seen_requests[1].transcript[1]["responses"]

    assert responses[0]["status"] == "ok"
    assert any("A1" in note for note in responses[0].get("adapted", ()))
    assert [row["identity"] for row in responses[0]["results"]] == [guard_helper_ent.identity.value]

    assert responses[1]["status"] == "ok"
    labels = json.loads(outcome.receipt_paths[-1].read_text(encoding="utf-8"))["label_table"]["retrieved"]
    assert [labels[row.split(" | ")[0]] for row in responses[1]["results"]] == [call_into_helper_ent.identity.value]

    assert responses[2]["status"] == "ok"
    assert any("A2" in note for note in responses[2].get("adapted", ()))

    assert responses[3]["status"] == "denied"
    assert responses[3]["code"] == "schema_violation"

    assert responses[4]["status"] == "denied"
    assert responses[4]["code"] == "entity_out_of_scope"

    assert responses[5]["status"] == "denied"
    assert responses[5]["code"] == "schema_violation"
