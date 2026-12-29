"""Focused unit tests for Independent Club bridge depth clamping, page_size, and max_result_bytes caps."""
from __future__ import annotations

from dataclasses import replace
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Mapping

import pytest

from appsec_review.config.inference_review import parse_inference_review_settings
from appsec_review.graph import contract as graph_contract
from appsec_review.graph.contract import MAX_TOOL_DEPTH, GraphSettings
from appsec_review.inference import ModelResult, ReviewModelRequest
from appsec_review.jobs.artifacts import INDEPENDENT_CLUB_VERIFICATION
from appsec_review.jobs.bound_artifacts import read_bound_json
from appsec_review.jobs.job_inference_security_review import chains
from appsec_review.jobs.job_inference_security_review.independent_club_bridge import (
    MAX_RESULT_BYTES,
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
    RetrievalCore,
    SourceLocation,
    write_manifest,
)
from appsec_review.retrieval.index import IndexSelection
from appsec_review.review.capability import CellCapability
from appsec_review.review.cell_retrieval import adapt_graph_request, bind_cell_core, graph_depth_cap
from appsec_review.review.cells import TURN_SCHEMA, CellSpec, run_cell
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
from appsec_review.review.models import CellStatus, Lane, Predicate, Role, SecurityPredicate
from appsec_review.review.scope import AcceptedScope, SourceFile
from appsec_review.runtime.artifacts import flip_current_symlink, write_instance_status
from appsec_review.storage import atomic_bytes, atomic_json, file_sha256
from tests.config_support import toml_document
from tests.test_retrieval_code_graph import RUN_ID as GRAPH_RUN_ID, SCOPE as GRAPH_SCOPE, build_graph_run

REPO_ROOT = Path(__file__).resolve().parents[3]
SNAPSHOT = "a" * 64
FINGERPRINT = "b" * 64
LEDGER_HEAD = "d" * 64
BRIDGE_SCOPE = "cpp-wire"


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


def _bind_run_graph_settings(run_root: Path, max_call_depth: int) -> None:
    resolved = json.dumps(
        {"jobs": {"job_code_graph_index": {"settings": {"graph": {"max_call_depth": max_call_depth}}}}}
    ).encode("utf-8")
    cfg_dir = run_root / "data" / "configuration"
    atomic_bytes(cfg_dir / "resolved.json", resolved)
    atomic_json(
        cfg_dir / "manifest.json",
        {"schema": "appsec-review/run-configuration/2", "resolved_sha256": hashlib.sha256(resolved).hexdigest()},
    )


def _graph_call_site(
    caller_sym: str,
    caller_name: str,
    callee_sym: str,
    callee_name: str,
    *,
    src_rel: str,
    src_sha: str,
    start_byte: int,
    line_no: int,
) -> EntityRecord:
    native = {
        "scope_id": BRIDGE_SCOPE,
        "caller_symbol": caller_sym,
        "path": src_rel,
        "start_byte": start_byte,
        "end_byte": start_byte + 8,
        "callee_name": callee_name,
    }
    payload = {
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
            "caller": {"symbol": caller_sym, "display": caller_name},
            "callee": {"symbol": callee_sym, "display": callee_name, "dispatch": "direct", "candidate_count": 1},
            "argument_count": 2,
            "in_loop": False,
        },
        "upstream": [{"index": "observations", "shard_id": "codeql-cpp", "sha256": "f" * 64}],
        "authority": graph_contract.AUTHORITY,
    }
    payload["admissibility"] = graph_contract.admissibility(payload)
    ident = graph_contract.fact_identity(graph_contract.Family.CALL_SITE, SNAPSHOT, native)
    return graph_contract.GraphFact(
        ident, f"{caller_name}->{callee_name}", payload, _loc(src_rel, src_sha, line_no, line_no)
    ).to_entity()


def _build_club_bridge_fixture(
    root_dir: Path,
    *,
    max_call_depth: int = 3,
    packages_max_depth: int = 6,
    packages_max_page_size: int = 20,
    budgets_page_size: int | None = 100,
) -> dict[str, Any]:
    run_root = root_dir / "2026-12-15-0001"
    target_root = root_dir / "target"
    src_rel = "src/wire/stream_assembler.cpp"
    src_text = (
        "int serve_once(int fd, char* raw_buf, unsigned len) {\n"
        "    return handle_packet(raw_buf, len);\n"
        "}\n"
        "int handle_packet(char* buf, unsigned len) {\n"
        "    return append_segment(buf, len);\n"
        "}\n"
        "int append_segment(char* buf, unsigned len) {\n"
        "    return write_checksum_slot(buf, len);\n"
        "}\n"
    )
    disk_src = target_root / src_rel
    disk_src.parent.mkdir(parents=True, exist_ok=True)
    disk_src.write_bytes(src_text.encode("utf-8"))
    src_sha = hashlib.sha256(src_text.encode("utf-8")).hexdigest()

    _bind_run_graph_settings(run_root, max_call_depth=max_call_depth)

    src_ident = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": src_rel})
    src_id = src_ident.value
    src_entities: list[EntityRecord] = [
        EntityRecord(src_ident, src_rel, src_rel, src_text, {"path": src_rel, "sha256": src_sha}, _loc(src_rel, src_sha, 1, 9))
    ]
    for idx in range(10):
        span_ident = LogicalIdentity.derive(EntityKind.SOURCE_SPAN, SNAPSHOT, {"path": src_rel, "span": idx})
        src_entities.append(
            EntityRecord(
                span_ident,
                f"{src_rel}#span-{idx}",
                f"segment_span_{idx}",
                "span",
                {"path": src_rel, "detail": "D" * 18_000},
                _loc(src_rel, src_sha, 1, 9),
            )
        )

    source_shard_path = run_root / "data" / "indices" / "source" / "source-default.sqlite"
    source_shard_path.parent.mkdir(parents=True, exist_ok=True)
    src_builder = IndexBuilder(
        source_shard_path, name="source", fingerprint=FINGERPRINT, target_snapshot=SNAPSHOT, shard_id="source-default"
    )
    for ent in sorted(src_entities, key=lambda item: item.identity.value):
        src_builder.add_entity(ent)
    src_shard_sha = src_builder.build()
    src_index = IndexIdentity(
        "source",
        "appsec-review/retrieval-index/2",
        src_shard_sha,
        FINGERPRINT,
        source_shard_path.relative_to(run_root).as_posix(),
        {"job": "job_target_catalog"},
        (),
        "source-default",
    )

    sym_serve = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"scope_id": BRIDGE_SCOPE, "fn": "serve_once"}).value
    sym_handle = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"scope_id": BRIDGE_SCOPE, "fn": "handle_packet"}).value
    sym_append = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"scope_id": BRIDGE_SCOPE, "fn": "append_segment"}).value
    ent_entry = LogicalIdentity.derive(EntityKind.ENTRY_POINT, SNAPSHOT, {"slug": "uaf", "k": "entry"}).value
    ent_sink = LogicalIdentity.derive(EntityKind.SINK_SITE, SNAPSHOT, {"slug": "uaf", "k": "sink"}).value

    call_1 = _graph_call_site(
        sym_serve, "serve_once", sym_handle, "handle_packet", src_rel=src_rel, src_sha=src_sha, start_byte=10, line_no=2
    )
    call_2 = _graph_call_site(
        sym_handle, "handle_packet", sym_append, "append_segment", src_rel=src_rel, src_sha=src_sha, start_byte=60, line_no=5
    )

    sym_entities = [
        EntityRecord(
            LogicalIdentity.parse(sym_id),
            f"symbol:{fn_name}",
            fn_name,
            f"{fn_name} in {src_rel}",
            {"producer": "codeql-export", "scope": {"scope_id": BRIDGE_SCOPE}, "admissibility": {"direct_eligible": True}, "result": {"function": fn_name}},
            _loc(src_rel, src_sha, line_no, line_no + 1),
        )
        for sym_id, fn_name, line_no in (
            (sym_serve, "serve_once", 1),
            (sym_handle, "handle_packet", 4),
            (sym_append, "append_segment", 7),
        )
    ]
    call_shard_path = run_root / "data" / "indices" / "graph" / f"{BRIDGE_SCOPE}-call_site.sqlite"
    call_shard_path.parent.mkdir(parents=True, exist_ok=True)
    call_builder = IndexBuilder(
        call_shard_path, name="graph", fingerprint=FINGERPRINT, target_snapshot=SNAPSHOT, shard_id=f"{BRIDGE_SCOPE}-call_site"
    )
    for ent in sorted((*sym_entities, call_1, call_2), key=lambda item: item.identity.value):
        call_builder.add_entity(ent)
    for call_rec in (call_1, call_2):
        caller_s = call_rec.payload["result"]["caller"]["symbol"]
        callee_s = call_rec.payload["result"]["callee"]["symbol"]
        call_builder.add_relation(RelationRecord(RelationKind.CONTAINS, caller_s, call_rec.identity.value, True, 1.0))
        call_builder.add_relation(RelationRecord(RelationKind.CALLS, call_rec.identity.value, callee_s, True, 1.0))
    call_builder.add_coverage(f"graph:{BRIDGE_SCOPE}:call_site", "complete")
    call_shard_sha = call_builder.build()
    call_graph_index = IndexIdentity(
        "graph",
        "appsec-review/retrieval-index/2",
        call_shard_sha,
        FINGERPRINT,
        call_shard_path.relative_to(run_root).as_posix(),
        {"job": "job_code_graph_index", "family": "call_site", "scope_id": BRIDGE_SCOPE},
        (),
        f"{BRIDGE_SCOPE}-call_site",
    )

    graph_aux_entities = [
        EntityRecord(
            LogicalIdentity.parse(ent_entry),
            "entry:serve_once",
            "serve_once",
            f"entry at {src_rel}:1",
            {"scope": {"scope_id": BRIDGE_SCOPE}, "admissibility": {"direct_eligible": True}, "result": {"function": "serve_once"}},
            _loc(src_rel, src_sha, 1, 3),
        ),
        EntityRecord(
            LogicalIdentity.parse(ent_sink),
            "sink:write_checksum_slot",
            "write_checksum_slot",
            f"sink at {src_rel}:8",
            {"scope": {"scope_id": BRIDGE_SCOPE}, "admissibility": {"direct_eligible": True}, "result": {"function": "append_segment"}},
            _loc(src_rel, src_sha, 7, 9),
        ),
    ]
    aux_shard_path = run_root / "data" / "indices" / "graph" / f"{BRIDGE_SCOPE}-symbols.sqlite"
    aux_builder = IndexBuilder(
        aux_shard_path, name="graph", fingerprint=FINGERPRINT, target_snapshot=SNAPSHOT, shard_id=f"{BRIDGE_SCOPE}-symbols"
    )
    for ent in sorted(graph_aux_entities, key=lambda item: item.identity.value):
        aux_builder.add_entity(ent)
    aux_shard_sha = aux_builder.build()
    aux_graph_index = IndexIdentity(
        "graph",
        "appsec-review/retrieval-index/2",
        aux_shard_sha,
        FINGERPRINT,
        aux_shard_path.relative_to(run_root).as_posix(),
        {"job": "job_code_graph_index", "scope_id": BRIDGE_SCOPE},
        (),
        f"{BRIDGE_SCOPE}-symbols",
    )

    pre_shard_path = run_root / "data" / "indices" / "precomputed" / "qs-threat_boundaries.sqlite"
    pre_shard_path.parent.mkdir(parents=True, exist_ok=True)
    pre_builder = IndexBuilder(
        pre_shard_path, name="precomputed", fingerprint=FINGERPRINT, target_snapshot=SNAPSHOT, shard_id="qs-threat_boundaries"
    )
    tb_entities: list[EntityRecord] = []
    for idx in range(10):
        tb_ident = LogicalIdentity.derive(
            EntityKind.PRECOMPUTED_FACT, SNAPSHOT, {"query_set": "threat_boundaries", "boundary_id": f"tb-{idx:02d}"}
        )
        tb_entities.append(
            EntityRecord(
                tb_ident,
                f"threat_boundary:{idx:02d}",
                f"wire_boundary_{idx:02d}",
                f"Untrusted wire boundary {idx:02d}",
                {
                    "query_set": "threat_boundaries",
                    "subject_path": src_rel,
                    "result": {
                        "boundary_id": f"tb-{idx:02d}",
                        "trust_level": "untrusted",
                        "source_paths": [src_rel],
                        "narrative": "T" * 18_000,
                    },
                },
                _loc(src_rel, src_sha, 1, 3),
            )
        )
    for ent in sorted(tb_entities, key=lambda item: item.identity.value):
        pre_builder.add_entity(ent)
    pre_builder.add_coverage("threat_boundaries", "complete")
    pre_shard_sha = pre_builder.build()
    pre_index = IndexIdentity(
        "precomputed",
        "appsec-review/retrieval-index/2",
        pre_shard_sha,
        FINGERPRINT,
        pre_shard_path.relative_to(run_root).as_posix(),
        {"job": "job_review_data_indexing", "query_set": "threat_boundaries"},
        (),
        "qs-threat_boundaries",
    )

    prod_pairs = (
        ("job_target_catalog", "source"),
        ("job_code_graph_index", "graph"),
        ("job_review_data_indexing", "precomputed"),
    )
    manifest_path = run_root / "data" / "indices" / "manifests" / "accepted.json"
    write_manifest(
        manifest_path,
        run_id=run_root.name,
        target_snapshot=SNAPSHOT,
        target_root=target_root,
        indexes=(src_index, call_graph_index, aux_graph_index, pre_index),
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
        admitted_evidence_ids=(ent_entry, call_2.identity.value, sym_append, ent_sink),
        graph_scopes=(BRIDGE_SCOPE,),
        disputed_by_embedded_blue=False,
        blue_disposition=None,
        forbidden_markers=("secret-club-marker-prop-uaf-0",),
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
    all_entity_ids = sorted({src_id, sym_serve, sym_handle, sym_append, ent_entry, ent_sink, call_1.identity.value, call_2.identity.value})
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
    blue_ref = _write_bound_ref(run_root, f"{club_base}/embedded_blue_challenges/challenges.json", {"schema": "appsec-review/independent-club-challenge/1", "items": []})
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
    settings = replace(
        base_settings,
        packages=replace(base_settings.packages, max_depth=packages_max_depth, max_page_size=packages_max_page_size),
        budgets=replace(base_settings.budgets, page_size=budgets_page_size),
        roles={**base_settings.roles, Role.INDEPENDENT_VERIFIER: verifier_role},
    )
    schemas = SchemaSet(REPO_ROOT / SCHEMA_DIRECTORY)
    projection = Projection(head=LEDGER_HEAD, claims={}, relations={}, gaps=(), cells={})
    return {
        "run_root": run_root,
        "unit": unit,
        "scope": scope,
        "settings": settings,
        "schemas": schemas,
        "projection": projection,
        "out_dir": isr_attempt / "out" / INDEPENDENT_CLUB_VERIFICATION.name,
        "src_rel": src_rel,
        "sym_append": sym_append,
        "call_1_id": call_1.identity.value,
        "call_2_id": call_2.identity.value,
    }


def _labels_by_kind(req: ReviewModelRequest) -> dict[str, str]:
    inp = req.task_input["input"]
    admitted = set(inp["claim"]["hypothesis"]["admitted_evidence_labels"])
    by_kind: dict[str, str] = {}
    for row in inp["area_entities"]:
        if str(row["label"]) in admitted:
            by_kind.setdefault(str(row["kind"]), str(row["label"]))
    for row in inp["area_entities"]:
        by_kind.setdefault(str(row["kind"]), str(row["label"]))
    return by_kind


def test_bind_cell_core_and_cell_executor_clamp_query_code_graph_depth_above_graph_cap(
    tmp_path: Path,
) -> None:
    runs, ids = build_graph_run(tmp_path)
    core_cap4 = RetrievalCore(runs, GRAPH_RUN_ID, graph_settings=GraphSettings(max_call_depth=4))
    assert graph_depth_cap(core_cap4) == 4

    # Direct RetrievalCore still enforces ValueError above cap (retrieval/graph.py untouched).
    with pytest.raises(ValueError):
        core_cap4.query_code_graph(mode="callers", subject=ids["sym_helper"], depth=6)

    # A teams.py-style cell with capability.max_depth == 6 (both non-blind and scanner-blind) clamps depth=6 -> 4
    # in bind_cell_core AND returns real multi-hop graph facts instead of crashing with ValueError.
    for blind in (False, True):
        cap6 = CellCapability.issue(
            run_id=GRAPH_RUN_ID,
            manifest_sha256=core_cap4.manifest_sha256,
            package_id="pkg-depth-6",
            package_sha256="3" * 64,
            role=Role.INDEPENDENT_VERIFIER,
            round=0,
            tools=("query_code_graph", "trace", "find"),
            indexes=("graph", "source"),
            entities=(ids["sym_helper"], ids["sink_memcpy"]),
            graph_scopes=(GRAPH_SCOPE,),
            max_queries=6,
            max_turns=3,
            page_size=20,
            max_depth=6,
            max_result_bytes=65_536,
            scanner_blind=blind,
        )
        bound = bind_cell_core(core_cap4, capability=cap6, scanner_blind=blind)
        resp = bound.query_code_graph(mode="callers", subject=ids["sym_helper"], depth=6)
        returned_ids = {row["identity"] for row in resp["results"]}
        assert ids["call_parse_helper"] in returned_ids
        assert ids["call_main_handle"] in returned_ids
        assert resp["clamped_depth"] == 4
        assert any("clamped to 4" in note for note in resp["adapted"])

    # Also verify run_cell (where teams.py passes raw core with capability.max_depth == 6) adapts depth=6 -> 4
    # cleanly on Turn 1 with zero tool_error:query_code_graph:ValueError gaps.
    cap6_team = CellCapability.issue(
        run_id=GRAPH_RUN_ID,
        manifest_sha256=core_cap4.manifest_sha256,
        package_id="pkg-team-6",
        package_sha256="4" * 64,
        role=Role.INDEPENDENT_VERIFIER,
        round=0,
        tools=("query_code_graph", "trace", "find"),
        indexes=("graph", "source"),
        entities=(ids["sym_helper"],),
        graph_scopes=(GRAPH_SCOPE,),
        max_queries=4,
        max_turns=3,
        page_size=20,
        max_depth=6,
        max_result_bytes=65_536,
    )
    spec = CellSpec(
        manifest_sha256=core_cap4.manifest_sha256,
        lane=Lane.HUNT,
        package_id="pkg-team-6",
        package_sha256="4" * 64,
        claim_id=None,
        role=Role.INDEPENDENT_VERIFIER,
        persona="generalist",
        stack_profile="c_cpp",
        strategy=None,
        task="blind_verifier",
        task_input={},
        round=0,
        round_delta_sha256=None,
        evidence_set=(ids["sym_helper"],),
        guidance_bundle_sha256="5" * 64,
        guidance_text="rules",
        provider="fixture",
        model="fixture",
        reasoning="low",
        max_input_tokens=50_000,
        max_output_tokens=4_000,
        timeout_seconds=30,
        output_schema="appsec-review/verifier-result/1",
        validator_version="fixture/1",
    )
    turns = [
        {
            "action": "retrieve",
            "requests": [
                {
                    "tool": "query_code_graph",
                    "parameters": {"mode": "callers", "subject": ids["sym_helper"], "depth": 6},
                }
            ],
        },
        {"action": "final", "result": {"ok": True}},
    ]
    seen_requests: list[ReviewModelRequest] = []

    def _infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        seen_requests.append(req)
        return ModelResult({"schema": TURN_SCHEMA, **turns.pop(0)}, input_tokens=100, output_tokens=20)

    outcome = run_cell(
        spec,
        infer=_infer,
        core=core_cap4,
        capability=cap6_team,
        receipts_root=tmp_path / "cells",
        validate_final=lambda _res: [],
    )
    assert outcome.record.status is CellStatus.SUCCEEDED
    assert outcome.gaps == ()
    first_resp = seen_requests[1].transcript[1]["responses"][0]
    assert first_resp["status"] == "ok"
    assert any("clamped to 4" in note for note in first_resp.get("adapted", ()))
    labels = json.loads(outcome.receipt_paths[-1].read_text(encoding="utf-8"))["label_table"]["retrieved"]
    assert {labels[row.split(" | ")[0]] for row in first_resp["results"]} >= {
        ids["call_parse_helper"],
        ids["call_main_handle"],
    }

    # And when run-bound max_call_depth == 3 (the exact live 2026-12-15-0001 config), depth=4 clamps to 3.
    core_cap3 = RetrievalCore(runs, GRAPH_RUN_ID, graph_settings=GraphSettings(max_call_depth=3))
    adapted_req, notes = adapt_graph_request(
        core_cap3,
        {"tool": "query_code_graph", "parameters": {"mode": "callers", "subject": ids["sym_helper"], "depth": 4}},
    )
    assert adapted_req["parameters"]["depth"] == 3
    assert any("clamped to 3" in note for note in notes)

    # Requests exceeding the cell's own capability.max_depth are NOT silently widened past capability.max_depth.
    cap2 = CellCapability.issue(
        run_id=GRAPH_RUN_ID,
        manifest_sha256=core_cap3.manifest_sha256,
        package_id="pkg-cap-2",
        package_sha256="7" * 64,
        role=Role.INDEPENDENT_VERIFIER,
        round=0,
        tools=("query_code_graph",),
        indexes=("graph",),
        entities=(ids["sym_helper"],),
        graph_scopes=(GRAPH_SCOPE,),
        max_queries=2,
        max_turns=2,
        page_size=10,
        max_depth=2,
        max_result_bytes=65_536,
    )
    bound_cap2 = bind_cell_core(core_cap3, capability=cap2)
    unchanged_req, unchanged_notes = adapt_graph_request(
        bound_cap2,
        {"tool": "query_code_graph", "parameters": {"mode": "callers", "subject": ids["sym_helper"], "depth": 4}},
    )
    assert unchanged_req["parameters"]["depth"] == 4 and unchanged_notes == []
    assert cap2.authorize(unchanged_req).code == "depth_cap_exceeded"


def test_chains_cell_clamps_capability_max_depth_to_executable_graph_bound(tmp_path: Path) -> None:
    runs, ids = build_graph_run(tmp_path)
    core = RetrievalCore(runs, GRAPH_RUN_ID, graph_settings=GraphSettings(max_call_depth=3))
    raw_toml = toml_document(REPO_ROOT / "appsec-review.toml")
    settings = parse_inference_review_settings(raw_toml["jobs"]["job_inference_security_review"]["settings"])
    settings_wide = replace(settings, packages=replace(settings.packages, max_depth=8))
    ctx = SimpleNamespace(
        run_id=GRAPH_RUN_ID,
        core=core,
        settings=settings_wide,
        max_page_size=100,
        max_depth=8,
        index_names=("graph", "source"),
        role_tools={Role.INDEPENDENT_VERIFIER.value: ("query_code_graph", "find")},
        bundle=lambda **_kw: {"bundle": {"sha256": "6" * 64}, "text": "guidance"},
    )
    cell = chains._cell(ctx, "weakest_link_verifier", {"chain": "c1"}, (ids["sym_helper"],), "chain-pkg-1")
    assert cell.capability.max_depth == 3
    assert cell.capability.max_depth <= MAX_TOOL_DEPTH


def test_club_bridge_issues_bounded_capability_and_caps_oversized_turn1_results(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert MAX_RESULT_BYTES == 65_536

    captured_caps: list[CellCapability] = []
    orig_issue = CellCapability.issue

    def _spy_issue(*args: Any, **kwargs: Any) -> CellCapability:
        cap = orig_issue(*args, **kwargs)
        captured_caps.append(cap)
        return cap

    monkeypatch.setattr(CellCapability, "issue", _spy_issue)

    fx = _build_club_bridge_fixture(
        tmp_path / "live_repro",
        max_call_depth=3,
        packages_max_depth=6,
        packages_max_page_size=20,
        budgets_page_size=100,
    )

    turn_requests: list[ReviewModelRequest] = []

    def _infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        turn_requests.append(req)
        if not req.transcript:
            return ModelResult(
                {
                    "schema": TURN_SCHEMA,
                    "action": "retrieve",
                    "requests": [
                        {
                            "tool": "query_code_graph",
                            "parameters": {
                                "mode": "callers",
                                "subject": fx["sym_append"],
                                "depth": 3,
                                "limit": 20,
                            },
                        },
                        {
                            "tool": "find",
                            "parameters": {
                                "kind": "source_span",
                                "limit": 100,
                            },
                        },
                        {
                            "tool": "query_threat_boundaries",
                            "parameters": {
                                "locator": {"path": fx["src_rel"], "line": 1},
                                "limit": 100,
                            },
                        },
                    ],
                },
                input_tokens=18_000,
                output_tokens=900,
            )

        by_kind = _labels_by_kind(req)
        return ModelResult(
            {
                "schema": TURN_SCHEMA,
                "action": "final",
                "result": {
                    "schema": "appsec-review/verifier-compact/1",
                    "disposition": "confirmed",
                    "why": "Independent source and call-graph verification confirms unrefreshed checksum_slot_ across realloc.",
                    "per_predicate": {
                        "affected_construct": {
                            "stance": "supports",
                            "cites": [by_kind["sink_site"], by_kind["symbol"]],
                            "why": "Confirmed.",
                        },
                        "attacker_input_control": {
                            "stance": "supports",
                            "cites": [by_kind["entry_point"]],
                            "why": "Confirmed.",
                        },
                        "source_to_sink_reachability": {
                            "stance": "supports",
                            "cites": [by_kind["call_site"]],
                            "why": "Confirmed.",
                        },
                        "missing_or_ineffective_guard": {
                            "stance": "supports",
                            "cites": [by_kind["symbol"]],
                            "why": "Confirmed.",
                        },
                    },
                },
            },
            input_tokens=32_000,
            output_tokens=600,
        )

    res = verify_independent_club_propositions(
        unit=fx["unit"],
        scope=fx["scope"],
        settings=fx["settings"],
        repository_root=REPO_ROOT,
        schemas=fx["schemas"],
        projection=fx["projection"],
        infer=_infer,
    )

    assert len(captured_caps) == 1
    cap = captured_caps[0]
    assert cap.max_depth == 3
    assert cap.max_depth <= MAX_TOOL_DEPTH
    assert cap.max_result_bytes == 65_536
    assert cap.page_size == 100

    assert res is not None
    report_doc = read_bound_json(fx["run_root"], res.report_ref)
    assert (report_doc["propositions"][0]["state"], report_doc["propositions"][0]["deciding_row"]) == (
        "confirmed",
        "r5_confirmed",
    )
    assert res.counts["promoted_findings"] == 1
    assert not any("tool_error:query_code_graph" in g for g in res.gaps)

    assert len(turn_requests) == 2
    turn1_responses = turn_requests[1].transcript[1]["responses"]
    assert len(turn1_responses) == 3

    graph_resp, find_resp, tb_resp = turn1_responses
    assert graph_resp["status"] == "ok"
    assert graph_resp["list_complete"] and graph_resp["totals"]["rows"] == len(graph_resp["results"]) == 2

    for heavy_resp in (find_resp, tb_resp):
        assert heavy_resp["status"] == "ok"
        assert heavy_resp["truncated"] is True
        encoded = json.dumps(heavy_resp, sort_keys=True, default=str).encode("utf-8")
        assert len(encoded) <= 65_600
        assert len(heavy_resp["results"]) >= 1

    total_transcript_bytes = len(json.dumps(turn_requests[1].transcript, sort_keys=True, default=str).encode("utf-8"))
    assert total_transcript_bytes < 160_000

    receipt_files = list((fx["out_dir"] / "cells").glob("cell-*/attempt-1.json"))
    assert len(receipt_files) == 1
    receipt = json.loads(receipt_files[0].read_text(encoding="utf-8"))
    assert receipt["status"] == "succeeded"
    assert receipt["gaps"] == []
    for call_rec in receipt["turns"][0]["retrievals"]:
        assert call_rec["status"] == "executed"
        assert call_rec["bytes"] <= 65_536
