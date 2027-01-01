"""Focused regressions for Chunk 48: bridge/dissection tool-index filtering and filterless find() guard."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.config.inference_review import parse_inference_review_settings
from appsec_review.graph import contract as graph_contract
from appsec_review.inference import ModelResult, ReviewModelRequest
from appsec_review.jobs.bound_artifacts import read_bound_json
from appsec_review.jobs.job_independent_review_club.dissection_scope import (
    DISSECTION_TOOLS,
    assemble_dissection_board,
    issue_area_capability,
)
from appsec_review.jobs.job_inference_security_review.independent_club_bridge import (
    verify_independent_club_propositions,
)
from appsec_review.jobs.job_inference_security_review.schemas import SCHEMA_DIRECTORY, SchemaSet
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RelationKind,
    RelationRecord,
    SourceLocation,
    write_manifest,
)
from appsec_review.retrieval.index import IndexSelection
from appsec_review.review.capability import (
    NAVIGATION_TOOLS,
    TOOL_INDEXES,
    AuthorityDenied,
    Authorized,
    CellCapability,
    _precondition_error,
    tool_has_granted_index,
)
from appsec_review.review.cell_retrieval import corrected_shape
from appsec_review.review.cells import TURN_SCHEMA
from appsec_review.review.claims import claim_identity
from appsec_review.review.identity import sha256_hex
from appsec_review.review.independent_club import (
    BOARD_SCHEMA,
    COHORT_ACCOUNTING_SCHEMA,
    FOLLOWUP_LEDGER_SCHEMA,
    HANDOFF_SCHEMA as CLUB_HANDOFF_SCHEMA,
    JOB_ID as CLUB_JOB_ID,
    JOB_SCHEMA as CLUB_JOB_SCHEMA,
    PROPOSITION_HANDOFF_SCHEMA,
    NeutralVerifierProposition,
)
from appsec_review.review.ledger import Projection
from appsec_review.review.models import Predicate, Role, SecurityPredicate
from appsec_review.review.scope import AcceptedScope, SourceFile
from appsec_review.runtime.artifacts import flip_current_symlink, write_instance_status
from appsec_review.storage import atomic_json, file_sha256
from tests.config_support import toml_document

REPO_ROOT = Path(__file__).resolve().parents[3]
SNAPSHOT = "a" * 64
FINGERPRINT = "b" * 64
LEDGER_HEAD = "d" * 64
BRIDGE_SCOPE = "cpp-wire"

SPAN_ID = "asr:source_span:" + "1" * 64
SRC_FILE_ID = "asr:source_file:" + "2" * 64
SYM_ID = "asr:symbol:" + "3" * 64
DB_ID = "asr:codeql_database:" + "4" * 64
BUILD_ACT_ID = "asr:build_action:" + "5" * 64


def _loc(path: str, file_sha: str, start_line: int = 1, end_line: int = 8) -> SourceLocation:
    return SourceLocation(
        SNAPSHOT, path, file_sha, 0, 64, start_line, end_line, 1, 2, {"tool": "fixture"}, "exact", 1.0
    )


def _write_bound_ref(run_root: Path, rel_path: str, doc: Mapping[str, Any]) -> dict[str, Any]:
    path = run_root / rel_path
    atomic_json(path, doc)
    return {"path": rel_path, "sha256": file_sha256(path), "size_bytes": path.stat().st_size}


def _publish_completed_instance(run_root: Path, job_id: str, *, outputs: Mapping[str, Any]) -> None:
    inst_dir = run_root / "jobs" / job_id / "default"
    attempt_dir = inst_dir / "attempt_0001"
    attempt_dir.mkdir(parents=True, exist_ok=True)
    atomic_json(attempt_dir / "result.json", {"outputs": dict(outputs)})
    write_instance_status(
        attempt_dir,
        run_id=run_root.name,
        job_id=job_id,
        instance="default",
        attempt_id="attempt_0001",
        terminal_status="SUCCEEDED",
        source_fingerprint=SNAPSHOT,
        started_at="2026-12-15T00:00:00Z",
        completed_at="2026-12-15T00:00:05Z",
        duration_ms=5000,
    )
    flip_current_symlink(inst_dir, "attempt_0001")


def test_tool_has_granted_index_matches_capability_authorize_semantics() -> None:
    for non_fixed in ("expand", "find", "search", "coverage", "read_excerpt", "trace"):
        assert non_fixed not in TOOL_INDEXES
        assert tool_has_granted_index(non_fixed, ("source",), scanner_blind=True) is True
        assert tool_has_granted_index(non_fixed, (), scanner_blind=False) is True

    assert "resolve_evidence" not in TOOL_INDEXES
    assert tool_has_granted_index("resolve_evidence", ("source", "graph"), scanner_blind=True) is False
    assert tool_has_granted_index("resolve_evidence", ("source", "observations"), scanner_blind=True) is False
    assert tool_has_granted_index("resolve_evidence", ("source", "evidence"), scanner_blind=True) is True
    assert tool_has_granted_index("resolve_evidence", ("observations",), scanner_blind=False) is True
    assert tool_has_granted_index("resolve_evidence", (), scanner_blind=False) is False

    assert TOOL_INDEXES["query_doc_drift"] == frozenset({"precomputed", "observations"})
    assert tool_has_granted_index("query_doc_drift", ("source", "observations"), scanner_blind=True) is False
    assert tool_has_granted_index("query_doc_drift", ("observations",), scanner_blind=False) is True
    assert tool_has_granted_index("query_doc_drift", ("precomputed",), scanner_blind=False) is True
    assert tool_has_granted_index("query_doc_drift", ("source",), scanner_blind=False) is False

    assert tool_has_granted_index("query_ci_configuration", ("source", "graph"), scanner_blind=True) is False
    assert tool_has_granted_index("query_ci_configuration", ("source", "evidence"), scanner_blind=True) is True
    assert tool_has_granted_index("query_artifacts", ("artifacts",), scanner_blind=True) is True
    assert tool_has_granted_index("query_artifacts", ("source",), scanner_blind=True) is False

    assert tool_has_granted_index("query_threat_boundaries", ("source", "graph"), scanner_blind=True) is False
    assert tool_has_granted_index("query_threat_boundaries", ("precomputed",), scanner_blind=True) is True
    assert tool_has_granted_index("query_sanitizer_readiness", ("source",), scanner_blind=True) is False
    assert tool_has_granted_index("query_sanitizer_readiness", ("inventory",), scanner_blind=True) is True
    assert tool_has_granted_index("list_codeql_databases", ("source",), scanner_blind=True) is False
    assert tool_has_granted_index("list_codeql_databases", ("graph",), scanner_blind=True) is True


def test_authorize_rejects_filterless_find_with_schema_violation_and_corrected_shape() -> None:
    cap = CellCapability.issue(
        run_id="2026-12-15-0001",
        manifest_sha256="m" * 64,
        package_id="pkg-find",
        package_sha256="p" * 64,
        role=Role.INDEPENDENT_VERIFIER,
        round=0,
        tools=("find", "expand", "read_excerpt"),
        indexes=("source", "graph"),
        entities=(SPAN_ID,),
        graph_scopes=("scope-a",),
        max_queries=8,
        max_turns=4,
        page_size=20,
        max_depth=3,
        max_result_bytes=32768,
        scanner_blind=True,
    )
    locator_paths = frozenset({"src/wire/packet.cpp"})

    for filterless_params in ({}, {"limit": 10}, {"indexes": ["source"], "limit": 5}):
        req = {"tool": "find", "parameters": filterless_params}
        denied = cap.authorize(req, locator_paths=locator_paths)
        assert isinstance(denied, AuthorityDenied)
        assert denied.code == "schema_violation"
        assert "identity, kind, name, path or locator" in denied.reason

        hint = corrected_shape(req, denied.code, cap)
        assert isinstance(hint, Mapping)
        assert hint["tool"] == "find"
        assert isinstance(hint["parameters"], Mapping) and hint["parameters"]

    by_id = cap.authorize({"tool": "find", "parameters": {"identity": SPAN_ID}}, locator_paths=locator_paths)
    assert isinstance(by_id, Authorized) and by_id.parameters["identity"] == SPAN_ID

    by_kind = cap.authorize({"tool": "find", "parameters": {"kind": "source_span"}}, locator_paths=locator_paths)
    assert isinstance(by_kind, Authorized) and by_kind.parameters["kind"] == "source_span"

    by_name = cap.authorize({"tool": "find", "parameters": {"name": "serve_once"}}, locator_paths=locator_paths)
    assert isinstance(by_name, Authorized) and by_name.parameters["name"] == "serve_once"

    by_loc = cap.authorize(
        {"tool": "find", "parameters": {"locator": {"path": "src/wire/packet.cpp", "line": 4}}},
        locator_paths=locator_paths,
    )
    assert isinstance(by_loc, Authorized)
    assert by_loc.parameters["path"] == "src/wire/packet.cpp"
    assert by_loc.line == 4
    assert _precondition_error("find", {"path": "src/wire/packet.cpp"}) is None

    raw_path = cap.authorize({"tool": "find", "parameters": {"path": "src/wire/packet.cpp"}}, locator_paths=locator_paths)
    assert isinstance(raw_path, AuthorityDenied) and raw_path.code == "forbidden_parameter"


@pytest.mark.parametrize(
    ("request_value", "expected_code"),
    [
        ({"tool": "find", "parameters": {"kind": "not_an_entity_kind"}}, "schema_violation"),
        ({"tool": "find", "parameters": {"name": ""}}, "schema_violation"),
        ({"tool": "search", "parameters": {"query": "   "}}, "schema_violation"),
        ({"tool": "search", "parameters": {"query": "memcpy", "kinds": ["bogus_kind"]}}, "schema_violation"),
        ({"tool": "trace", "parameters": {"identity": SPAN_ID, "relations": ["bogus_rel"]}}, "schema_violation"),
        ({"tool": "query_cfg_function", "parameters": {}}, "schema_violation"),
        ({"tool": "query_guard_dominators", "parameters": {"line": 12}}, "schema_violation"),
        (
            {
                "tool": "query_guard_dominators",
                "parameters": {"subject": SRC_FILE_ID, "polarity": "not_a_polarity"},
            },
            "schema_violation",
        ),
        ({"tool": "query_cpg_slice", "parameters": {"direction": "backward"}}, "schema_violation"),
        ({"tool": "query_codeql_neighborhood", "parameters": {"database": DB_ID}}, "schema_violation"),
        (
            {
                "tool": "query_codeql_neighborhood",
                "parameters": {"database": DB_ID, "seed": "src/a.c:10", "symbol": "parse"},
            },
            "schema_violation",
        ),
        ({"tool": "query_owasp_gaps", "parameters": {"status": "satisfied"}}, "schema_violation"),
        ({"tool": "query_doc_drift", "parameters": {"drift_kind": "invented_kind"}}, "schema_violation"),
        (
            {"tool": "query_engineering_signals", "parameters": {"signal_family": "invented_family"}},
            "schema_violation",
        ),
        ({"tool": "query_observations", "parameters": {"start_line": 10}}, "schema_violation"),
        ({"tool": "query_observations", "parameters": {"source": SPAN_ID}}, "schema_violation"),
        ({"tool": "query_artifacts", "parameters": {"kind": "bogus_kind"}}, "schema_violation"),
        ({"tool": "query_artifacts", "parameters": {"producing_build_action": SPAN_ID}}, "schema_violation"),
        ({"tool": "query_ci_configuration", "parameters": {"job": ""}}, "schema_violation"),
    ],
)
def test_authorize_guards_retrieval_core_preconditions_as_schema_violation(
    request_value: Mapping[str, Any],
    expected_code: str,
) -> None:
    cap = CellCapability.issue(
        run_id="2026-12-15-0001",
        manifest_sha256="m" * 64,
        package_id="pkg-precond",
        package_sha256="p" * 64,
        role=Role.RED_TEAM_ANALYST,
        round=0,
        tools=(
            "find",
            "search",
            "trace",
            "query_cfg_function",
            "query_guard_dominators",
            "query_cpg_slice",
            "query_codeql_neighborhood",
            "query_owasp_gaps",
            "query_doc_drift",
            "query_engineering_signals",
            "query_observations",
            "query_artifacts",
            "query_ci_configuration",
        ),
        indexes=("source", "analysis", "graph", "precomputed", "observations", "artifacts", "evidence"),
        entities=(SPAN_ID, SRC_FILE_ID, SYM_ID, DB_ID, BUILD_ACT_ID),
        graph_scopes=("scope-a",),
        max_queries=8,
        max_turns=4,
        page_size=20,
        max_depth=3,
        max_result_bytes=32768,
    )
    decision = cap.authorize(request_value, locator_paths={"src/a.c"})
    assert isinstance(decision, AuthorityDenied)
    assert decision.code == expected_code


def test_dissection_issue_area_capability_filters_tools_to_admitted_indexes(tmp_path: Path) -> None:
    run_root = tmp_path / "2026-12-15-0001"
    target_root = tmp_path / "target"
    src_rel = "app/handler.cpp"
    disk_file = target_root / src_rel
    disk_file.parent.mkdir(parents=True, exist_ok=True)
    src_bytes = b"int handle_req() { return 0; }\n"
    disk_file.write_bytes(src_bytes)
    src_sha = hashlib.sha256(src_bytes).hexdigest()

    src_ent = EntityRecord(
        LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": src_rel}),
        src_rel,
        src_rel,
        src_bytes.decode("utf-8"),
        {"path": src_rel, "sha256": src_sha},
        _loc(src_rel, src_sha, 1, 1),
    )
    src_shard_path = run_root / "data" / "indices" / "source" / "source-default.sqlite"
    src_shard_path.parent.mkdir(parents=True, exist_ok=True)
    src_builder = IndexBuilder(
        src_shard_path, name="source", fingerprint=FINGERPRINT, target_snapshot=SNAPSHOT, shard_id="source-default"
    )
    src_builder.add_entity(src_ent)
    src_index = IndexIdentity(
        "source",
        "appsec-review/retrieval-index/2",
        src_builder.build(),
        FINGERPRINT,
        src_shard_path.relative_to(run_root).as_posix(),
        {"job": "job_target_catalog"},
        (),
        "source-default",
    )

    manifest_path = run_root / "data" / "indices" / "manifests" / "accepted.json"
    write_manifest(
        manifest_path,
        run_id=run_root.name,
        target_snapshot=SNAPSHOT,
        target_root=target_root,
        indexes=(src_index,),
    )
    scope = assemble_dissection_board(
        run_root=run_root,
        manifest_path=manifest_path,
        manifest_sha256=file_sha256(manifest_path),
    )
    cap = issue_area_capability(
        scope,
        scope.board_items[0],
        role=Role.CLUB_OUTSIDE_IN_REVIEWER,
        round_num=1,
        max_queries=10,
        max_turns=3,
        page_size=20,
        max_depth=3,
        max_result_bytes=32768,
        role_allowed_tools=(*DISSECTION_TOOLS, "query_doc_drift"),
    )
    assert cap.indexes == ("source",)
    assert "query_doc_drift" not in cap.tools
    assert "query_ci_configuration" not in cap.tools
    assert "query_sanitizer_readiness" not in cap.tools
    assert "query_engineering_signals" not in cap.tools
    assert "query_threat_boundaries" not in cap.tools
    assert "resolve_evidence" not in cap.tools
    assert {"coverage", "expand", "find", "read_excerpt", "search", "trace"} <= set(cap.tools)
    for tool_name in cap.tools:
        assert tool_has_granted_index(tool_name, cap.indexes, scanner_blind=True)


def test_independent_club_bridge_strips_ungranted_index_tools_from_capability_and_pinned_bundle_and_denies_filterless_find(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    run_root = tmp_path / "2026-12-15-0001"
    target_root = tmp_path / "target"
    src_rel = "src/wire/stream_assembler.cpp"
    src_text = (
        "int serve_once(char* raw_buf, unsigned len) {\n"
        "    return append_segment(raw_buf, len);\n"
        "}\n"
        "int append_segment(char* buf, unsigned len) {\n"
        "    return write_checksum_slot(buf, len);\n"
        "}\n"
    )
    disk_src = target_root / src_rel
    disk_src.parent.mkdir(parents=True, exist_ok=True)
    disk_src.write_bytes(src_text.encode("utf-8"))
    src_sha = hashlib.sha256(src_text.encode("utf-8")).hexdigest()

    src_ident = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": src_rel})
    src_id = src_ident.value
    src_shard_path = run_root / "data" / "indices" / "source" / "source-default.sqlite"
    src_shard_path.parent.mkdir(parents=True, exist_ok=True)
    src_builder = IndexBuilder(
        src_shard_path, name="source", fingerprint=FINGERPRINT, target_snapshot=SNAPSHOT, shard_id="source-default"
    )
    src_builder.add_entity(
        EntityRecord(src_ident, src_rel, src_rel, src_text, {"path": src_rel, "sha256": src_sha}, _loc(src_rel, src_sha, 1, 6))
    )
    src_index = IndexIdentity(
        "source",
        "appsec-review/retrieval-index/2",
        src_builder.build(),
        FINGERPRINT,
        src_shard_path.relative_to(run_root).as_posix(),
        {"job": "job_target_catalog"},
        (),
        "source-default",
    )

    sym_serve = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"scope_id": BRIDGE_SCOPE, "fn": "serve_once"}).value
    sym_append = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"scope_id": BRIDGE_SCOPE, "fn": "append_segment"}).value
    ent_entry = LogicalIdentity.derive(EntityKind.ENTRY_POINT, SNAPSHOT, {"slug": "uaf", "k": "entry"}).value
    ent_sink = LogicalIdentity.derive(EntityKind.SINK_SITE, SNAPSHOT, {"slug": "uaf", "k": "sink"}).value

    call_payload = {
        "schema": graph_contract.GRAPH_FACT_SCHEMA,
        "family": graph_contract.Family.CALL_SITE.value,
        "producer": {
            "name": "codeql-export",
            "tool_version": "2.27.0",
            "export_pack_sha256": "e" * 64,
            "catalog_version": graph_contract.CATALOG_SCHEMA,
            "rule_version": graph_contract.NORMALIZE_RULE,
        },
        "scope": {
            "scope_id": BRIDGE_SCOPE,
            "language": "c/c++",
            "build_unit_id": "native-wire",
            "component_id": "component:wire",
        },
        "exact": True,
        "coverage_status": "complete",
        "gaps": [],
        "cross_check": {"rule": graph_contract.CROSS_CHECK_RULE, "state": "not_covered", "producers": []},
        "result": {
            "caller": {"symbol": sym_serve, "display": "serve_once"},
            "callee": {"symbol": sym_append, "display": "append_segment", "dispatch": "direct", "candidate_count": 1},
            "argument_count": 2,
            "in_loop": False,
        },
        "upstream": [{"index": "observations", "shard_id": "codeql-cpp", "sha256": "f" * 64}],
        "authority": graph_contract.AUTHORITY,
    }
    call_payload["admissibility"] = graph_contract.admissibility(call_payload)
    call_ident = graph_contract.fact_identity(
        graph_contract.Family.CALL_SITE,
        SNAPSHOT,
        {
            "scope_id": BRIDGE_SCOPE,
            "caller_symbol": sym_serve,
            "path": src_rel,
            "start_byte": 10,
            "end_byte": 18,
            "callee_name": "append_segment",
        },
    )
    call_ent = graph_contract.GraphFact(
        call_ident, "serve_once->append_segment", call_payload, _loc(src_rel, src_sha, 2, 2)
    ).to_entity()

    graph_entities = [
        call_ent,
        EntityRecord(
            LogicalIdentity.parse(sym_serve),
            "symbol:serve_once",
            "serve_once",
            "serve_once",
            {"producer": "codeql-export", "scope": {"scope_id": BRIDGE_SCOPE}, "admissibility": {"direct_eligible": True}, "result": {"function": "serve_once"}},
            _loc(src_rel, src_sha, 1, 3),
        ),
        EntityRecord(
            LogicalIdentity.parse(sym_append),
            "symbol:append_segment",
            "append_segment",
            "append_segment",
            {"producer": "codeql-export", "scope": {"scope_id": BRIDGE_SCOPE}, "admissibility": {"direct_eligible": True}, "result": {"function": "append_segment"}},
            _loc(src_rel, src_sha, 4, 6),
        ),
        EntityRecord(
            LogicalIdentity.parse(ent_entry),
            "entry:serve_once",
            "serve_once",
            "entry",
            {"scope": {"scope_id": BRIDGE_SCOPE}, "admissibility": {"direct_eligible": True}, "result": {"function": "serve_once"}},
            _loc(src_rel, src_sha, 1, 3),
        ),
        EntityRecord(
            LogicalIdentity.parse(ent_sink),
            "sink:write_checksum_slot",
            "write_checksum_slot",
            "sink",
            {"scope": {"scope_id": BRIDGE_SCOPE}, "admissibility": {"direct_eligible": True}, "result": {"function": "append_segment"}},
            _loc(src_rel, src_sha, 5, 6),
        ),
    ]
    graph_shard_path = run_root / "data" / "indices" / "graph" / f"{BRIDGE_SCOPE}-call_site.sqlite"
    graph_shard_path.parent.mkdir(parents=True, exist_ok=True)
    graph_builder = IndexBuilder(
        graph_shard_path, name="graph", fingerprint=FINGERPRINT, target_snapshot=SNAPSHOT, shard_id=f"{BRIDGE_SCOPE}-call_site"
    )
    for ent in sorted(graph_entities, key=lambda item: item.identity.value):
        graph_builder.add_entity(ent)
    graph_builder.add_relation(RelationRecord(RelationKind.CONTAINS, sym_serve, call_ent.identity.value, True, 1.0))
    graph_builder.add_relation(RelationRecord(RelationKind.CALLS, call_ent.identity.value, sym_append, True, 1.0))
    graph_builder.add_coverage(f"graph:{BRIDGE_SCOPE}:call_site", "complete")
    graph_index = IndexIdentity(
        "graph",
        "appsec-review/retrieval-index/2",
        graph_builder.build(),
        FINGERPRINT,
        graph_shard_path.relative_to(run_root).as_posix(),
        {"job": "job_code_graph_index", "family": "call_site", "scope_id": BRIDGE_SCOPE},
        (),
        f"{BRIDGE_SCOPE}-call_site",
    )

    prod_pairs = (("job_target_catalog", "source"), ("job_code_graph_index", "graph"))
    manifest_path = run_root / "data" / "indices" / "manifests" / "accepted.json"
    write_manifest(
        manifest_path,
        run_id=run_root.name,
        target_snapshot=SNAPSHOT,
        target_root=target_root,
        indexes=(src_index, graph_index),
    )
    manifest_sha = file_sha256(manifest_path)
    selection = IndexSelection(producer_indexes=prod_pairs, custody_outputs=())
    read_view_sha = selection.view_identity(manifest_sha)

    affected = (sym_append, ent_sink)
    cid = claim_identity(affected, "CWE-416", SecurityPredicate.USE_AFTER_FREE)
    prop = NeutralVerifierProposition(
        proposition_id="prop-uaf-0",
        claim_id=cid,
        area_id="area:wire",
        component_id="component:wire",
        neutral_predicate="append_segment reallocates buf_ without refreshing checksum_slot_.",
        security_predicate=SecurityPredicate.USE_AFTER_FREE,
        cwe_id="CWE-416",
        required_predicates=(
            Predicate.AFFECTED_CONSTRUCT,
            Predicate.ATTACKER_INPUT_CONTROL,
            Predicate.SOURCE_TO_SINK_REACHABILITY,
            Predicate.MISSING_OR_INEFFECTIVE_GUARD,
        ),
        affected_entities=affected,
        admitted_evidence_ids=(ent_entry, call_ent.identity.value, sym_append, ent_sink),
        graph_scopes=(BRIDGE_SCOPE,),
        disputed_by_embedded_blue=False,
        blue_disposition=None,
        forbidden_markers=("secret-club-marker",),
        origin_actor_records=(
            {
                "actor_id": "actor-" + sha256_hex({"origin": "prop-uaf-0"}),
                "provider": "origin-provider",
                "model": "origin-club-model",
                "conversation_id": "club-conv-prop-uaf-0",
            },
        ),
    )

    club_base = "jobs/job_independent_review_club/default/attempt_0001/out"
    all_entity_ids = sorted({src_id, sym_serve, sym_append, ent_entry, ent_sink, call_ent.identity.value})
    board_ref = _write_bound_ref(
        run_root,
        f"{club_base}/club_board_and_coverage/board.json",
        {
            "schema": BOARD_SCHEMA,
            "run_id": run_root.name,
            "read_view_sha256": read_view_sha,
            "binary_evidence_present": False,
            "index_selection": {"producer_indexes": [list(p) for p in prod_pairs], "custody_outputs": []},
            "board_items": [{"area_id": "area:wire", "component_id": "component:wire", "source_paths": [src_rel], "entity_ids": all_entity_ids}],
        },
    )
    obs_ref = _write_bound_ref(run_root, f"{club_base}/sealed_observations/observations.json", {"schema": "appsec-review/independent-club-observation/1", "items": []})
    blue_ref = _write_bound_ref(run_root, f"{club_base}/embedded_blue_challenges/challenges.json", {"schema": "appsec-review/independent-club-challenge/1", "items": [
        {"proposition_id": "prop-uaf-0", "disposition": "unresolved", "scope_critique": "The caller's check isn't in the sources.",
         "alternative_explanation": "The caller could check the length."}]})
    followup_ref = _write_bound_ref(run_root, f"{club_base}/autonomous_followup_ledger/followup-ledger.json", {"schema": FOLLOWUP_LEDGER_SCHEMA, "items": []})
    vh_ref = _write_bound_ref(
        run_root,
        f"{club_base}/verifier_handoffs/verifier-handoffs.json",
        {"schema": PROPOSITION_HANDOFF_SCHEMA, "propositions": [prop.to_dict()], "verifier_views": [prop.verifier_view()]},
    )
    acct_ref = _write_bound_ref(
        run_root,
        f"{club_base}/club_accounting_and_metrics/accounting.json",
        {"schema": COHORT_ACCOUNTING_SCHEMA, "sast_blind": True, "leaked_sast_fields": [], "verifier_handoffs_emitted": 1},
    )
    metrics_ref = _write_bound_ref(run_root, f"{club_base}/club_accounting_and_metrics/metrics.json", {"schema": "appsec-review/independent-club-metrics/1"})
    timeline_ref = _write_bound_ref(run_root, f"{club_base}/club_operator_timeline/timeline.json", {"schema": "appsec-review/independent-club-timeline/1", "events": []})
    summary_ref = _write_bound_ref(
        run_root,
        f"{club_base}/club_accounting_and_metrics/handoff.json",
        {
            "schema": CLUB_HANDOFF_SCHEMA,
            "run_id": run_root.name,
            "attempt_id": "attempt_0001",
            "target_snapshot": SNAPSHOT,
            "accepted_manifest_sha256": manifest_sha,
            "read_view_sha256": read_view_sha,
            "semantic_settings_sha256": "e" * 64,
            "sast_blind": True,
            "board": board_ref,
            "sealed_observations": obs_ref,
            "blue_challenges": blue_ref,
            "followup_ledger": followup_ref,
            "verifier_handoffs": vh_ref,
            "accounting": acct_ref,
            "metrics": metrics_ref,
            "timeline": timeline_ref,
            "gap_ids": [],
        },
    )
    _publish_completed_instance(
        run_root, CLUB_JOB_ID, outputs={"publication.publish_handoff": {"schema": CLUB_JOB_SCHEMA, "artifact": summary_ref}}
    )

    isr_attempt = run_root / "jobs" / "job_inference_security_review" / "default" / "attempt_0001"
    unit = SimpleNamespace(
        job=SimpleNamespace(
            run_root=run_root,
            run_id=run_root.name,
            attempt_id="attempt_0001",
            attempt_root=isr_attempt,
            output_dir=lambda art: isr_attempt / "out" / art.name,
        )
    )
    scope = AcceptedScope(
        run_id=run_root.name,
        run_root=run_root,
        manifest_path=manifest_path,
        manifest_sha256=manifest_sha,
        target_snapshot=SNAPSHOT,
        shards=(),
        components=(),
        build_units=(),
        source_files=(SourceFile(src_rel, src_id, "cpp"),),
        producers=(),
        freshness={},
        gaps=(),
    )
    raw_toml = toml_document(REPO_ROOT / "appsec-review.toml")
    base_settings = parse_inference_review_settings(raw_toml["jobs"]["job_inference_security_review"]["settings"])
    verifier_role = replace(base_settings.roles[Role.INDEPENDENT_VERIFIER], workers=1)
    settings = replace(base_settings, roles={**base_settings.roles, Role.INDEPENDENT_VERIFIER: verifier_role})
    schemas = SchemaSet(REPO_ROOT / SCHEMA_DIRECTORY)
    projection = Projection(head=LEDGER_HEAD, claims={}, relations={}, gaps=(), cells={})

    captured_caps: list[CellCapability] = []
    orig_issue = CellCapability.issue

    def _spy_issue(*args: Any, **kwargs: Any) -> CellCapability:
        cap = orig_issue(*args, **kwargs)
        captured_caps.append(cap)
        return cap

    monkeypatch.setattr(CellCapability, "issue", _spy_issue)

    turn_requests: list[ReviewModelRequest] = []

    def _infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        turn_requests.append(req)
        if not req.transcript:
            return ModelResult(
                {
                    "schema": TURN_SCHEMA,
                    "action": "retrieve",
                    "requests": [
                        {"tool": "find", "parameters": {}},
                        {"tool": "find", "parameters": {"limit": 10}},
                    ],
                },
                input_tokens=400,
                output_tokens=80,
            )
        if len(req.transcript) == 2:
            return ModelResult(
                {
                    "schema": TURN_SCHEMA,
                    "action": "retrieve",
                    "requests": [{"tool": "find", "parameters": {"kind": "symbol", "limit": 10}}],
                },
                input_tokens=500,
                output_tokens=60,
            )

        by_kind: dict[str, str] = {}
        for row in req.task_input["input"]["area_entities"]:
            by_kind.setdefault(str(row["kind"]), str(row["label"]))
        return ModelResult(
            {
                "schema": TURN_SCHEMA,
                "action": "final",
                "result": {
                    "schema": "appsec-review/verifier-compact/1",
                    "disposition": "confirmed",
                    "why": "Confirmed unrefreshed slot across realloc.",
                    "per_predicate": {
                        "affected_construct": {"stance": "supports", "cites": [by_kind["sink_site"], by_kind["symbol"]], "why": "Confirmed."},
                        "attacker_input_control": {"stance": "supports", "cites": [by_kind["entry_point"]], "why": "Confirmed."},
                        "source_to_sink_reachability": {"stance": "supports", "cites": [by_kind["call_site"]], "why": "Confirmed."},
                        "missing_or_ineffective_guard": {"stance": "supports", "cites": [by_kind["symbol"]], "why": "Confirmed."},
                    },
                },
            },
            input_tokens=600,
            output_tokens=120,
        )

    res = verify_independent_club_propositions(
        unit=unit,
        scope=scope,
        settings=settings,
        repository_root=REPO_ROOT,
        schemas=schemas,
        projection=projection,
        infer=_infer,
    )

    assert res is not None
    assert len(captured_caps) == 1
    cap = captured_caps[0]
    assert cap.indexes == ("graph", "source")

    ungranted_tools = {
        "query_doc_drift",
        "query_threat_boundaries",
        "query_owasp_gaps",
        "query_build_security",
        "query_debug_symbols",
        "query_syntax",
        "query_cfg_function",
        "query_cpg_slice",
        "query_call_paths",
        "query_guard_dominators",
    }
    assert ungranted_tools.isdisjoint(cap.tools)
    for tool_name in cap.tools:
        assert tool_has_granted_index(tool_name, cap.indexes, scanner_blind=True)

    catalog_names = [entry["name"] for entry in turn_requests[0].task_input["turn_protocol"]["tool_catalog"]]
    assert catalog_names == list(cap.tools)
    assert ungranted_tools.isdisjoint(catalog_names)

    guidance_bundles = list((run_root / "data" / "guidance").glob("*/bundle.json"))
    assert len(guidance_bundles) == 1
    pinned_bundle = json.loads(guidance_bundles[0].read_text(encoding="utf-8"))
    pinned_granted = next(sec["capability"]["granted_tools"] for sec in pinned_bundle["sections"] if "capability" in sec)
    assert pinned_granted == sorted(name for name in cap.tools if name not in NAVIGATION_TOOLS)
    assert ungranted_tools.isdisjoint(pinned_granted)
    receipt_block = turn_requests[0].guidance_text.split("<<<receipt ", 1)[1]
    assert "query_doc_drift" not in receipt_block

    turn1_responses = turn_requests[1].transcript[1]["responses"]
    assert len(turn1_responses) == 2
    for resp in turn1_responses:
        assert resp["status"] == "denied"
        assert resp["code"] == "schema_violation"
        assert "identity, kind, name, path or locator" in resp["reason"]
        assert resp["corrected"]["tool"] == "find"

    assert res.gaps == ()
    report_doc = read_bound_json(run_root, res.report_ref)
    assert report_doc["propositions"][0]["state"] == "confirmed"
