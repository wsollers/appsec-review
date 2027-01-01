"""Focused unit tests for cooperating streaming teams, lock-free Maildir handoff, and bounded re-analysis."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict, replace
import json
from pathlib import Path
import random
import threading
import time
from types import MappingProxyType
from typing import Any

import pytest

from appsec_review.config.inference_review import (
    InferenceSecurityReviewSettings,
    RoleSettings,
    parse_inference_review_settings,
)
from appsec_review.graph.contract import (
    AUTHORITY,
    CATALOG_SCHEMA,
    CROSS_CHECK_RULE,
    GRAPH_FACT_SCHEMA,
    NORMALIZE_RULE,
    Family,
    GraphFact,
    admissibility as graph_admissibility,
    fact_identity,
)
from appsec_review.guidance import load_persona_covers, load_registry
from appsec_review.inference import ModelResult, ProviderError, ReviewModelRequest
from appsec_review.inference.recording import request_key
from appsec_review.jobs import job_poc_generation  # noqa: F401 - slow import that run_lane makes on first use
from appsec_review.jobs.job_inference_security_review import teams
from appsec_review.jobs.job_inference_security_review.job import _taxonomy
from appsec_review.jobs.job_inference_security_review.schemas import SCHEMA_DIRECTORY, SchemaSet
from appsec_review.jobs.job_inference_security_review.teams import (
    PackageWork,
    ReviewContext,
    _actor,
    _claim_adjudications,
    run_lane,
    run_team,
)
from appsec_review.observability.events import PipelineLog
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RelationKind as IndexRelation,
    RelationRecord,
    RetrievalCore,
    SourceLocation,
    index_fingerprint,
    write_manifest,
)
from appsec_review.review.adjudication import DecidingRow
from appsec_review.review.asked_source import next_source
from appsec_review.review.budget import JobBudget
from appsec_review.review.identity import sha256_hex
from appsec_review.review.ledger import merge_shards, project
from appsec_review.review.models import CellStatus, ClaimState, Lane, Role
from appsec_review.review.streaming_pipeline import AtomicMaildirSpool
from appsec_review.review.teams import ReviewTeamSemaphore
from appsec_review.review.value_checks import CHECK, Spot
from appsec_review.storage import file_sha256
from tests.config_support import toml_document

REPO_ROOT = Path(__file__).resolve().parents[3]
SNAPSHOT = "target-sha256:" + "9" * 64
TURN_SCHEMA = "appsec-review/worker-turn/1"
_POINTS = ("affected_construct", "attacker_input_control", "source_to_sink_reachability", "missing_or_ineffective_guard")


@pytest.fixture(autouse=True)
def _fast_unit_fsync(monkeypatch: pytest.MonkeyPatch) -> None:
    """Unit tests verify streaming semantics and determinism, not ext4 fsync latency."""
    import os
    monkeypatch.setattr(os, "fsync", lambda _fd: None)


@pytest.fixture(scope="module")
def shared_review_assets() -> dict[str, Any]:
    raw_toml = toml_document(REPO_ROOT / "appsec-review.toml")
    base_settings = parse_inference_review_settings(
        raw_toml["jobs"]["job_inference_security_review"]["settings"]
    )
    registry = load_registry(REPO_ROOT)
    vocabulary, crosswalk = _taxonomy(REPO_ROOT)
    covers = load_persona_covers(REPO_ROOT, registry)
    role_tools = {name: tuple(val.get("tools", ())) for name, val in registry["roles"].items()}
    schemas = SchemaSet(REPO_ROOT / SCHEMA_DIRECTORY)
    return {
        "base_settings": base_settings,
        "vocabulary": vocabulary,
        "crosswalk": crosswalk,
        "covers": covers,
        "role_tools": role_tools,
        "schemas": schemas,
        "bundles": {},
        "populations": {},
        "population_lock": threading.Lock(),
    }


@pytest.fixture(scope="module")
def multi_hop_fixture(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    """Real SQLite RetrievalCore with 2-hop cross-file call chain + isolated package files."""
    base = tmp_path_factory.mktemp("streaming-teams-core")
    run_id = "2026-12-15-0099"
    runs_dir = base / "runs"
    run_root = runs_dir / run_id
    target_root = base / "target"

    file_contents = {
        "src/rpc_entry.cpp": [
            "int handle_packet(const char* raw_input) {",
            "    return route_query(raw_input);",
            "}",
        ],
        "src/auth_router.cpp": [
            "int route_query(const char* untrusted_sql) {",
            "    return exec_raw_sql(untrusted_sql);",
            "}",
        ],
        "src/sql_sink.cpp": [
            "int exec_raw_sql(const char* sql_query) {",
            "    // Unparameterized sink execution without guard",
            "    return db_exec_direct(sql_query);",
            "}",
        ],
        "src/isolated_svc.cpp": [
            "int isolated_parse(const char* buf) {",
            "    return external_unknown_helper(buf);",
            "}",
        ],
    }

    files_meta: dict[str, tuple[Path, str]] = {}
    for rel_path, lines in file_contents.items():
        fpath = target_root / rel_path
        fpath.parent.mkdir(parents=True, exist_ok=True)
        fpath.write_text("\n".join(lines) + "\n", encoding="utf-8")
        files_meta[rel_path] = (fpath, file_sha256(fpath))

    def _loc(rel_path: str, start_line: int, end_line: int, tag: str) -> SourceLocation:
        fpath, fsha = files_meta[rel_path]
        size = fpath.stat().st_size
        return SourceLocation(
            SNAPSHOT,
            rel_path,
            fsha,
            0,
            max(0, size - 1),
            start_line,
            end_line,
            1,
            1,
            {"native": tag},
            "fixture-exact",
            1.0,
            False,
        )

    scope_id = "codeql:c/c++:svc:" + "4" * 16
    graph_fp = index_fingerprint(
        name="graph",
        target_snapshot=SNAPSHOT,
        producer_artifacts=[{"sha256": "1" * 64}],
        tool_identity={"tool": "codeql-fixture"},
        parser_identity="p/1",
        normalizer_identity="n/1",
        mapping_identity="m/1",
    )
    graph_db = run_root / "data" / "indices" / "graph" / "cpp-main.sqlite"
    gb = IndexBuilder(
        graph_db,
        name="graph",
        fingerprint=graph_fp,
        target_snapshot=SNAPSHOT,
        shard_id="cpp-main",
    )

    sym_entry = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"path": "src/rpc_entry.cpp", "name": "handle_packet"})
    sym_router = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"path": "src/auth_router.cpp", "name": "route_query"})
    sym_sink = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"path": "src/sql_sink.cpp", "name": "exec_raw_sql"})
    sym_isolated = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"path": "src/isolated_svc.cpp", "name": "isolated_parse"})

    def _entry_fact(rel_path: str, fn_ident: LogicalIdentity, fn_name: str) -> LogicalIdentity:
        e_ident = LogicalIdentity.derive(
            EntityKind.ENTRY_POINT,
            SNAPSHOT,
            {"path": rel_path, "entry": fn_name},
        )
        gb.add_entity(
            EntityRecord(
                e_ident,
                fn_name,
                fn_name,
                f"entry {fn_name}",
                {"admissibility": {"direct_eligible": True}},
                _loc(rel_path, 1, 3, f"entry_{fn_name}"),
            )
        )
        return e_ident

    entry_packet = _entry_fact("src/rpc_entry.cpp", sym_entry, "handle_packet")
    entry_router = _entry_fact("src/auth_router.cpp", sym_router, "route_query")
    entry_isolated = _entry_fact("src/isolated_svc.cpp", sym_isolated, "isolated_parse")

    gb.add_entity(
        EntityRecord(
            sym_entry,
            "handle_packet",
            "svc::handle_packet",
            "handle_packet",
            {"qualified_name": "svc::handle_packet", "resolution_tier": "hybrid_fused"},
            _loc("src/rpc_entry.cpp", 1, 3, "handle_packet"),
        )
    )
    gb.add_entity(
        EntityRecord(
            sym_router,
            "route_query",
            "svc::route_query",
            "route_query",
            {"qualified_name": "svc::route_query", "resolution_tier": "hybrid_fused"},
            _loc("src/auth_router.cpp", 1, 3, "route_query"),
        )
    )
    gb.add_entity(
        EntityRecord(
            sym_sink,
            "exec_raw_sql",
            "svc::exec_raw_sql",
            "exec_raw_sql",
            {"qualified_name": "svc::exec_raw_sql", "resolution_tier": "hybrid_fused"},
            _loc("src/sql_sink.cpp", 1, 4, "exec_raw_sql"),
        )
    )
    gb.add_entity(
        EntityRecord(
            sym_isolated,
            "isolated_parse",
            "svc::isolated_parse",
            "isolated_parse",
            {"qualified_name": "svc::isolated_parse", "resolution_tier": "hybrid_fused"},
            _loc("src/isolated_svc.cpp", 1, 3, "isolated_parse"),
        )
    )

    # 2-hop call chain: handle_packet -> route_query -> exec_raw_sql
    gb.add_relation(RelationRecord(IndexRelation.CALLS, sym_entry.value, sym_router.value, True, 1.0))
    gb.add_relation(RelationRecord(IndexRelation.CALLS, sym_router.value, sym_sink.value, True, 1.0))
    gb.add_coverage("graph:cpp-main", "complete")
    graph_sha = gb.build()
    graph_shard = IndexIdentity(
        "graph",
        "appsec-review/retrieval-index/2",
        graph_sha,
        graph_fp,
        graph_db.relative_to(run_root).as_posix(),
        {"producer": "codeql"},
        (),
        "cpp-main",
    )

    source_fp = index_fingerprint(
        name="source",
        target_snapshot=SNAPSHOT,
        producer_artifacts=[{"sha256": "2" * 64}],
        tool_identity={"tool": "catalog-fixture"},
        parser_identity="p/1",
        normalizer_identity="n/1",
        mapping_identity="m/1",
    )
    source_db = run_root / "data" / "indices" / "source" / "source-main.sqlite"
    sb = IndexBuilder(
        source_db,
        name="source",
        fingerprint=source_fp,
        target_snapshot=SNAPSHOT,
        shard_id="source-main",
    )
    src_ids: dict[str, str] = {}
    for rel_path, (fpath, fsha) in files_meta.items():
        s_ident = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": rel_path})
        src_ids[rel_path] = s_ident.value
        raw_text = fpath.read_text(encoding="utf-8")
        lines = raw_text.splitlines()
        sb.add_entity(
            EntityRecord(
                s_ident,
                rel_path,
                rel_path,
                Path(rel_path).stem,
                {"language": "cpp", "lines": lines},
                _loc(rel_path, 1, len(lines), f"src_{Path(rel_path).stem}"),
            )
        )
    sb.add_coverage("source:source-main", "complete")
    source_sha = sb.build()
    source_shard = IndexIdentity(
        "source",
        "appsec-review/retrieval-index/2",
        source_sha,
        source_fp,
        source_db.relative_to(run_root).as_posix(),
        {"producer": "catalog"},
        (),
        "source-main",
    )

    manifest_path = run_root / "data" / "manifest.json"
    write_manifest(
        manifest_path,
        run_id=run_id,
        target_snapshot=SNAPSHOT,
        target_root=target_root,
        indexes=[graph_shard, source_shard],
    )
    core = RetrievalCore(runs_dir, run_id, manifest_path=manifest_path, manifest_sha256=file_sha256(manifest_path))
    return {
        "run_root": run_root,
        "run_id": run_id,
        "core": core,
        "files_meta": files_meta,
        "src_ids": src_ids,
        "ids": {
            "sym_entry": sym_entry.value,
            "sym_router": sym_router.value,
            "sym_sink": sym_sink.value,
            "sym_isolated": sym_isolated.value,
            "entry_packet": entry_packet.value,
            "entry_router": entry_router.value,
            "entry_isolated": entry_isolated.value,
        },
    }


def _make_hunt_work(
    fx: Mapping[str, Any],
    pkg_id: str,
    *,
    rel_path: str,
    fn_id: str,
    fn_name: str,
    entry_id: str,
    rank_idx: int = 0,
) -> PackageWork:
    _, fsha = fx["files_meta"][rel_path]
    src_id = fx["src_ids"][rel_path]
    doc = {
        "schema": "appsec-review/review-package/7",
        "kind": "hunt",
        "lane": "hunt",
        "lead_family": None,
        "package_id": pkg_id,
        "scope": {
            "component_id": "component:svc",
            "build_unit_id": "svc",
            "partition_key": f"svc#{pkg_id}",
            "source_ids": [src_id],
            "operation": {
                "source_id": src_id,
                "path": rel_path,
                "file_sha256": fsha,
                "start_line": 1,
                "end_line": 3,
                "questions": [f"audit {fn_name}"],
                "limitations": [],
                "model_context": [],
            },
        },
        "lead_menu": [],
        "context": [],
        "coverage_gaps": [],
        "proof_obligations": [],
        "retrieval": {
            "entity_ids": [src_id, entry_id, fn_id],
            "graph_families": ["entry_point"],
        },
        "neighborhood": {
            "rule": "appsec-review/package-neighborhood/3",
            "function": {
                "symbol": fn_id,
                "name": fn_name,
                "path": rel_path,
                "start_line": 1,
                "file_sha256": fsha,
                "basis": "exact",
            },
            "entries": [{"ref": entry_id, "role": "entry_point", "summary": f"entry {fn_name}"}],
            "sinks": [],
            "ranges": [],
            "guards": [],
            "callers": [],
            "callees": [],
            "flows": [],
            "corroboration": [],
        },
    }
    return PackageWork(
        package_id=pkg_id,
        lane=Lane.HUNT,
        sha256=sha256_hex(doc),
        document=doc,
        rank=(rank_idx, pkg_id),
        basis=sha256_hex({"pkg": pkg_id, "fn": fn_id}),
        entities=(src_id, entry_id, fn_id),
        unit_key=f"unit:{pkg_id}",
    )


def _find_label_in_view(pkg_view_doc: Mapping[str, Any], needle: str) -> str | None:
    matches: list[str] = []

    def _walk(node: Any) -> None:
        if isinstance(node, Mapping):
            lbl = node.get("label")
            if isinstance(lbl, str) and (
                needle in str(node.get("name") or "")
                or needle in str(node.get("function") or "")
                or node.get("ref") == needle
                or needle in str(node.get("summary") or "")
            ):
                matches.append(lbl)
            for v in node.values():
                _walk(v)
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    _walk(pkg_view_doc)
    return matches[0] if matches else None


def _build_ctx(
    tmp_dir: Path,
    fx: Mapping[str, Any],
    assets: Mapping[str, Any],
    settings: InferenceSecurityReviewSettings,
    infer_fn: Any,
    *,
    admitted_scope_entities: tuple[str, ...] | None = None,
) -> ReviewContext:
    import shutil

    run_copy = tmp_dir / fx["run_id"]
    if not run_copy.exists():
        shutil.copytree(fx["run_root"], run_copy)
    manifest_path = run_copy / "data" / "manifest.json"
    local_core = RetrievalCore(
        tmp_dir,
        fx["run_id"],
        manifest_path=manifest_path,
        manifest_sha256=file_sha256(manifest_path),
    )
    return ReviewContext(
        run_root=run_copy,
        run_id=fx["run_id"],
        repository_root=REPO_ROOT,
        settings=settings,
        core=local_core,
        infer=infer_fn,
        receipts_root=run_copy / "data" / "cells",
        budget=JobBudget(tmp_dir / "budget", settings.budgets),
        semaphore=ReviewTeamSemaphore.for_run(tmp_dir, settings.teams.review_teams),
        vocabulary=assets["vocabulary"],
        crosswalk=assets["crosswalk"],
        covers=assets["covers"],
        role_tools=assets["role_tools"],
        schemas=assets["schemas"],
        accepted_cwe_ids=frozenset({"CWE-89", "CWE-345"}),
        rule_predicates={},
        source_languages={sid: "cpp" for sid in fx["src_ids"].values()},
        build_unit_languages={"svc": ("cpp",)},
        index_names=("source", "graph"),
        available_sources=(),
        admitted_scope_entities=admitted_scope_entities,
        _bundles=assets["bundles"],
        _populations=assets["populations"],
        _population_lock=assets["population_lock"],
    )


def _configure_settings(
    base: InferenceSecurityReviewSettings,
    *,
    review_teams: int = 2,
    red_per_team: int = 1,
    blue_per_team: int = 1,
    verifier_per_team: int = 1,
    judge_enabled: bool = True,
    judge_when: str = "all",
    max_reanalysis_bounces: int = 0,
    max_model_turns: int | None = None,
) -> InferenceSecurityReviewSettings:
    judge_cfg = base.roles[Role.ADJUDICATION_JUDGE]
    ver_prof_name = base.roles[Role.INDEPENDENT_VERIFIER].model_profile
    models_map = MappingProxyType({
        **base.models,
        ver_prof_name: replace(base.models[ver_prof_name], max_queries=max(4, base.models[ver_prof_name].max_queries)),
    })
    roles_map = MappingProxyType({
        **base.roles,
        Role.ADJUDICATION_JUDGE: replace(
            judge_cfg,
            enabled=judge_enabled,
            when=judge_when,
            judges_per_claim=1,
            workers=1,
        ),
    })
    budgets = (
        replace(base.budgets, max_model_turns=max_model_turns)
        if max_model_turns is not None
        else base.budgets
    )
    return replace(
        base,
        teams=replace(
            base.teams,
            review_teams=review_teams,
            red_per_team=red_per_team,
            blue_per_team=blue_per_team,
            verifier_per_team=verifier_per_team,
        ),
        rounds=replace(
            base.rounds,
            max_rounds=1,
            stable_rounds_required=1,
            selective_followup_enabled=False,
            max_reanalysis_bounces=max_reanalysis_bounces,
        ),
        roles=roles_map,
        models=models_map,
        budgets=budgets,
        retry=replace(base.retry, max_attempts=1),
    )


def test_streaming_overlap_fast_finding_completes_blue_verifier_judge_before_slow_discovery(
    tmp_path: Path,
    multi_hop_fixture: Mapping[str, Any],
    shared_review_assets: Mapping[str, Any],
) -> None:
    """Prove both cross-package and intra-package Red -> Blue+Verifier -> Judge streaming overlap."""
    ids = multi_hop_fixture["ids"]

    # 1. Cross-package overlap with review_teams=1 (proving ReviewTeamSemaphore releases after Red).
    pkg_fast = _make_hunt_work(
        multi_hop_fixture,
        "hunt_pkg-0001-fast",
        rel_path="src/sql_sink.cpp",
        fn_id=ids["sym_sink"],
        fn_name="exec_raw_sql",
        entry_id=ids["entry_router"],
        rank_idx=0,
    )
    pkg_slow = _make_hunt_work(
        multi_hop_fixture,
        "hunt_pkg-0002-slow",
        rel_path="src/isolated_svc.cpp",
        fn_id=ids["sym_isolated"],
        fn_name="isolated_parse",
        entry_id=ids["entry_isolated"],
        rank_idx=1,
    )

    fast_judge_finished = threading.Event()
    slow_red_entered = threading.Event()

    def cross_pkg_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        assert timeout_seconds > 0
        inp = req.task_input["input"]
        if req.role == Role.HYPOTHESIS_HUNTER.value:
            pkg_doc = inp["package"]
            part_key = str(pkg_doc.get("partition") or (pkg_doc.get("scope") or {}).get("partition_key") or "")
            if "slow" in part_key:
                slow_red_entered.set()
                assert fast_judge_finished.wait(timeout=5.0), (
                    "pkg-fast claim did not complete Blue+Verifier+Judge while pkg-slow Red was running"
                )
                return ModelResult(
                    proposal={"schema": TURN_SCHEMA, "action": "final", "result": {"claims": []}},
                    input_tokens=40,
                    output_tokens=20,
                )
            fn_lbl = _find_label_in_view(pkg_doc, "exec_raw_sql") or "F1"
            ent_lbl = _find_label_in_view(pkg_doc, "entry route_query") or fn_lbl
            return ModelResult(
                proposal={
                    "schema": TURN_SCHEMA,
                    "action": "final",
                    "result": {
                        "claims": [{
                            "id": "c_fast",
                            "leads": [],
                            "cwe": "CWE-89",
                            "security_predicate": "sql_injection",
                            "statement": "Fast package SQL sink executes raw untrusted query.",
                            "affected": [fn_lbl],
                            "support": {
                                "affected_construct": [fn_lbl],
                                "attacker_input_control": [ent_lbl],
                                "source_to_sink_reachability": [fn_lbl],
                                "missing_or_ineffective_guard": [fn_lbl],
                            },
                        }],
                    },
                },
                input_tokens=50,
                output_tokens=30,
            )
        if req.role == Role.BLUE_TEAM_REFUTER.value:
            return ModelResult(
                proposal={
                    "schema": TURN_SCHEMA,
                    "action": "final",
                    "result": {"stance": "unresolved", "why": "No SQL parameterization guard present."},
                },
                input_tokens=40,
                output_tokens=20,
            )
        if req.role == Role.INDEPENDENT_VERIFIER.value:
            if not req.transcript:
                return ModelResult(
                    proposal={
                        "schema": TURN_SCHEMA,
                        "action": "retrieve",
                        "requests": [
                            {"tool": "find", "parameters": {"identity": ids["sym_sink"]}},
                            {"tool": "find", "parameters": {"identity": ids["entry_router"]}},
                        ],
                    },
                    input_tokens=40,
                    output_tokens=20,
                )
            aff_lbl = inp["claim"]["hypothesis"]["affected_labels"][0]
            return ModelResult(
                proposal={
                    "schema": TURN_SCHEMA,
                    "action": "final",
                    "result": {
                        "disposition": "confirmed",
                        "why": "Independently verified sink construct and reachability.",
                        "per_predicate": {
                            "affected_construct": {"stance": "supports", "cites": [aff_lbl], "why": "Sink verified."},
                            "attacker_input_control": {"stance": "supports", "cites": [aff_lbl], "why": "Entry verified."},
                            "source_to_sink_reachability": {"stance": "supports", "cites": [aff_lbl], "why": "Direct call."},
                            "missing_or_ineffective_guard": {"stance": "supports", "cites": [aff_lbl], "why": "No guard."},
                        },
                    },
                },
                input_tokens=50,
                output_tokens=25,
            )
        assert req.role == Role.ADJUDICATION_JUDGE.value
        assert slow_red_entered.wait(timeout=5.0), "pkg-slow Red should hold semaphore concurrently with Judge"
        sides = inp["sides"]
        side_letter = next(k for k, v in sides.items() if v["stance"] == "supports")
        return ModelResult(
            proposal={
            "schema": TURN_SCHEMA,
            "action": "final",
            "result": {"verdict": side_letter, "per_predicate": {}, "reason": "Sink construct supports claim."},
            },
            input_tokens=40,
            output_tokens=20,
        )

    cross_settings = _configure_settings(
        shared_review_assets["base_settings"],
        review_teams=1,
        red_per_team=1,
        blue_per_team=1,
        verifier_per_team=1,
        judge_enabled=True,
        judge_when="all",
        max_reanalysis_bounces=0,
    )
    cross_ctx = _build_ctx(tmp_path / "cross", multi_hop_fixture, shared_review_assets, cross_settings, cross_pkg_infer)
    cross_ctx._on_transition = lambda ev: (
        fast_judge_finished.set()
        if ev.stage == "claim_settled" and ev.package_id == pkg_fast.package_id
        else None
    )
    ledger_path = tmp_path / "cross" / "hunt-ledger.jsonl"
    lane_doc = run_lane(
        cross_ctx,
        Lane.HUNT,
        [pkg_fast, pkg_slow],
        other_lane_count=0,
        ledger_path=ledger_path,
        stream="hunt_review.teams",
        signal_dir=tmp_path / "cross" / "signals",
    )
    assert lane_doc["counts"]["claims"] == 1
    transitions = cross_ctx._last_stage_transitions
    assert [ev.seq for ev in transitions] == sorted(ev.seq for ev in transitions)

    def _seq_of(stage: str, *, package_id: str | None = None) -> int:
        return next(
            ev.seq for ev in transitions
            if ev.stage == stage and (package_id is None or ev.package_id == package_id)
        )

    assert _seq_of("discovery_semaphore_released", package_id=pkg_fast.package_id) < _seq_of(
        "red_cell_completed", package_id=pkg_slow.package_id
    )
    assert _seq_of("claim_admitted", package_id=pkg_fast.package_id) < _seq_of(
        "verify_refute_completed", package_id=pkg_fast.package_id
    )
    assert _seq_of("verify_refute_completed", package_id=pkg_fast.package_id) < _seq_of(
        "judge_completed", package_id=pkg_fast.package_id
    )
    assert _seq_of("judge_completed", package_id=pkg_fast.package_id) < _seq_of(
        "red_cell_completed", package_id=pkg_slow.package_id
    )

    spool_dir = ledger_path.parent / "hunt-handoff-spool"
    spool = AtomicMaildirSpool(spool_dir, fsync=False)
    for stage_name in ("analysis", "judging", "settled"):
        assert list((spool_dir / f"{stage_name}_inbox").glob("*.json")) == []
        assert list((spool_dir / f"{stage_name}_claimed").glob("*.json*")) == []
    assert len(spool.read_done("analysis")) == 2
    assert len(spool.read_done("judging")) == 2
    assert len(spool.read_done("settled")) == 1

    # 2. Intra-package overlap: red_per_team=2 where fast hunter completes Blue+Verifier+Judge before slow hunter.
    intra_pkg = _make_hunt_work(
        multi_hop_fixture,
        "hunt_pkg-0003-intra",
        rel_path="src/sql_sink.cpp",
        fn_id=ids["sym_sink"],
        fn_name="exec_raw_sql",
        entry_id=ids["entry_router"],
    )
    intra_judge_done = threading.Event()
    hunter_lock = threading.Lock()
    hunter_idx = [0]
    fast_hunter_strategy: list[str] = []
    slow_hunter_strategy: list[str] = []

    def intra_pkg_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        assert timeout_seconds > 0
        inp = req.task_input["input"]
        if req.role == Role.HYPOTHESIS_HUNTER.value:
            with hunter_lock:
                my_idx = hunter_idx[0]
                hunter_idx[0] += 1
            strategy_name = str(inp.get("strategy", req.task_input.get("task", "")))
            if my_idx == 1:
                slow_hunter_strategy.append(strategy_name)
                assert intra_judge_done.wait(timeout=5.0), (
                    "Fast sibling Red cell's claim did not finish Blue+Verifier+Judge before slow sibling Red cell"
                )
                return ModelResult(
                    proposal={"schema": TURN_SCHEMA, "action": "final", "result": {"claims": []}},
                    input_tokens=30,
                    output_tokens=15,
                )
            fast_hunter_strategy.append(strategy_name)
            fn_lbl = ids["sym_sink"]
            ent_lbl = ids["sym_sink"]
            return ModelResult(
                proposal={
                    "schema": TURN_SCHEMA,
                    "action": "final",
                    "result": {
                        "claims": [{
                            "id": "c_intra",
                            "leads": [],
                            "cwe": "CWE-89",
                            "security_predicate": "sql_injection",
                            "statement": "Intra-package fast hunter SQL sink.",
                            "affected": [fn_lbl],
                            "support": {
                                "affected_construct": [fn_lbl],
                                "attacker_input_control": [ent_lbl],
                                "source_to_sink_reachability": [fn_lbl],
                                "missing_or_ineffective_guard": [fn_lbl],
                            },
                        }],
                    },
                },
                input_tokens=45,
                output_tokens=25,
            )
        if req.role == Role.BLUE_TEAM_REFUTER.value:
            return ModelResult(
                proposal={
                    "schema": TURN_SCHEMA,
                    "action": "final",
                    "result": {"stance": "unresolved", "why": "No guard in SQL sink."},
                },
                input_tokens=35,
                output_tokens=15,
            )
        if req.role == Role.INDEPENDENT_VERIFIER.value:
            aff_lbl = inp["claim"]["hypothesis"]["affected_labels"][0]
            return ModelResult(
                proposal={
                    "schema": TURN_SCHEMA,
                    "action": "final",
                    "result": {
                        "disposition": "supported",
                        "why": "Construct present.",
                        "per_predicate": {
                            "affected_construct": {"stance": "supports", "cites": [aff_lbl], "why": "Present."},
                        },
                    },
                },
                input_tokens=35,
                output_tokens=15,
            )
        assert req.role == Role.ADJUDICATION_JUDGE.value
        sides = inp["sides"]
        side_letter = next(k for k, v in sides.items() if v["stance"] == "supports")
        return ModelResult(
            proposal={
                "schema": TURN_SCHEMA,
                "action": "final",
                "result": {"verdict": side_letter, "per_predicate": {}, "reason": "Confirmed fast side."},
            },
            input_tokens=35,
            output_tokens=15,
        )

    intra_settings = _configure_settings(
        shared_review_assets["base_settings"],
        review_teams=1,
        red_per_team=2,
        blue_per_team=1,
        verifier_per_team=1,
        judge_enabled=True,
        judge_when="all",
        max_reanalysis_bounces=0,
    )
    intra_ctx = _build_ctx(tmp_path / "intra", multi_hop_fixture, shared_review_assets, intra_settings, intra_pkg_infer)
    intra_ctx._on_transition = lambda ev: (
        intra_judge_done.set() if ev.stage == "claim_settled" else None
    )
    intra_res = run_team(intra_ctx, intra_pkg, launch=True)
    assert len(intra_res.claims) == 1
    red_events = [ev for ev in intra_res.stage_transitions if ev.stage == "red_cell_completed"]
    assert len(red_events) == 2
    judge_ev = next(ev for ev in intra_res.stage_transitions if ev.stage == "judge_completed")
    settled_ev = next(ev for ev in intra_res.stage_transitions if ev.stage == "claim_settled")
    assert red_events[0].seq < judge_ev.seq < settled_ev.seq < red_events[1].seq


def test_one_and_two_bounce_reanalysis_upgrades_supported_to_confirmed_preserving_blindness(
    tmp_path: Path,
    multi_hop_fixture: Mapping[str, Any],
    shared_review_assets: Mapping[str, Any],
) -> None:
    """Verify 1-bounce and 2-bounce cross-file SQLite expansion upgrades SUPPORTED -> CONFIRMED with 0 leakage."""
    ids = multi_hop_fixture["ids"]
    all_scope = tuple([
        *multi_hop_fixture["src_ids"].values(),
        *ids.values(),
    ])

    red_secret_p0 = "RED_PASS0_SECRET_NARRATIVE_MARKER_9911"
    red_secret_b1 = "RED_BOUNCE1_SECRET_NARRATIVE_MARKER_7733"
    red_secret_b2 = "RED_BOUNCE2_SECRET_NARRATIVE_MARKER_6644"
    blue_secret_p0 = "BLUE_PASS0_SECRET_RATIONALE_MARKER_8822"
    blue_secret_b1 = "BLUE_BOUNCE1_SECRET_RATIONALE_MARKER_5511"
    question_marker = "trace_cross_file_sql_chain_obligation_token"

    def _run_bounce_scenario(sub: str, start_pkg: PackageWork, max_bounces: int) -> tuple[Any, list[bytes], list[dict[str, Any]]]:
        verifier_wire_bytes: list[bytes] = []
        seen_tickets: list[dict[str, Any]] = []
        cap_lock = threading.Lock()

        def bounce_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
            assert timeout_seconds > 0
            inp = req.task_input["input"]
            if req.role == Role.HYPOTHESIS_HUNTER.value:
                pkg_doc = inp["package"]
                r_idx = int(inp["round"])
                if "reanalysis_ticket" in inp:
                    with cap_lock:
                        seen_tickets.append(dict(inp["reanalysis_ticket"]))
                part_key = str(pkg_doc.get("partition") or (pkg_doc.get("scope") or {}).get("partition_key") or "")
                base_fn_ref = ids["sym_router"] if "1hop" in part_key else ids["sym_entry"]
                entry_lbl = (
                    _find_label_in_view(pkg_doc, "entry handle_packet")
                    or _find_label_in_view(pkg_doc, "entry route_query")
                    or base_fn_ref
                )
                base_fn_lbl = base_fn_ref
                router_lbl = _find_label_in_view(pkg_doc, "svc::route_query") if "2hop" in part_key else base_fn_ref
                sink_lbl = _find_label_in_view(pkg_doc, "svc::exec_raw_sql")

                support_map: dict[str, list[str]] = {
                    "affected_construct": [base_fn_lbl],
                    "attacker_input_control": [entry_lbl],
                }
                ev_reqs: list[dict[str, Any]] = []
                if sink_lbl is not None:
                    support_map["source_to_sink_reachability"] = [router_lbl or sink_lbl]
                    support_map["missing_or_ineffective_guard"] = [sink_lbl]
                    stmt = f"{red_secret_b2}: SQL query flows unguarded into exec_raw_sql."
                elif router_lbl is not None and r_idx >= 1:
                    support_map["source_to_sink_reachability"] = [router_lbl]
                    stmt = f"{red_secret_b1}: Packet forwarded through route_query toward SQL layer."
                    ev_reqs.append({
                        "predicate": "missing_or_ineffective_guard",
                        "requested_kind": "guard_fact",
                        "anchors": [router_lbl],
                        "question": f"{question_marker} check exec_raw_sql callee by hypothesis_hunter",
                    })
                else:
                    stmt = f"{red_secret_p0}: Entry handler forwards raw SQL input."
                    target_callee = "exec_raw_sql" if "1hop" in part_key else "route_query"
                    ev_reqs.append({
                        "predicate": "source_to_sink_reachability",
                        "requested_kind": "dataflow",
                        "anchors": [base_fn_lbl],
                        "question": f"{question_marker} {target_callee} by red_team_analyst",
                    })

                claim_obj: dict[str, Any] = {
                    "id": "c_sql",
                    "leads": [],
                    "cwe": "CWE-89",
                    "security_predicate": "sql_injection",
                    "statement": stmt,
                    "affected": [base_fn_lbl],
                    "support": support_map,
                }
                if ev_reqs:
                    claim_obj["evidence_requests"] = ev_reqs
                return ModelResult(
                    proposal={"schema": TURN_SCHEMA, "action": "final", "result": {"claims": [claim_obj]}},
                    input_tokens=60,
                    output_tokens=30,
                )

            if req.role == Role.BLUE_TEAM_REFUTER.value:
                why = blue_secret_p0 if len(seen_tickets) == 0 else blue_secret_b1
                aff_lbl = inp["claim"]["affected"][0]["label"]
                return ModelResult(
                    proposal={
                        "schema": TURN_SCHEMA,
                        "action": "final",
                        "result": {
                            "stance": "qualifies",
                            "predicate": "missing_or_ineffective_guard",
                            "cites": [aff_lbl],
                            "why": f"{why}: callee guard outside local file.",
                        },
                    },
                    input_tokens=45,
                    output_tokens=20,
                )

            assert req.role == Role.INDEPENDENT_VERIFIER.value
            raw_bytes = json.dumps(asdict(req), sort_keys=True, default=str).encode("utf-8")
            with cap_lock:
                verifier_wire_bytes.append(raw_bytes)

            pkg_doc = inp["package"]
            scope_adds = pkg_doc.get("scope_additions", ())
            sink_add = next((row for row in scope_adds if "svc::exec_raw_sql" in str(row.get("name") or "")), None)
            router_add = next((row for row in scope_adds if "svc::route_query" in str(row.get("name") or "")), None)
            aff_lbl = inp["claim"]["hypothesis"]["affected_labels"][0]
            base_fn_ref = (
                ids["sym_router"]
                if "auth_router.cpp" in json.dumps(pkg_doc.get("source") or ())
                else ids["sym_entry"]
            )
            entry_ref = ids["entry_router"] if base_fn_ref == ids["sym_router"] else ids["entry_packet"]

            if sink_add is not None:
                retrieve_ids = [base_fn_ref, sink_add["ref"]]
                if router_add is not None:
                    retrieve_ids.append(router_add["ref"])
                if not req.transcript:
                    return ModelResult(
                        proposal={
                            "schema": TURN_SCHEMA,
                            "action": "retrieve",
                            "requests": [
                                {"tool": "find", "parameters": {"identity": eid}}
                                for eid in sorted(set(retrieve_ids))
                            ],
                        },
                        input_tokens=50,
                        output_tokens=20,
                    )
                sink_lbl = sink_add["label"]
                reach_lbl = router_add["label"] if router_add is not None else sink_lbl
                return ModelResult(
                    proposal={
                        "schema": TURN_SCHEMA,
                        "action": "final",
                        "result": {
                            "disposition": "confirmed",
                            "why": "Independently retrieved entry, router, and unguarded SQL sink.",
                            "per_predicate": {
                                "affected_construct": {"stance": "supports", "cites": [aff_lbl], "why": "Entry symbol."},
                                "attacker_input_control": {"stance": "supports", "cites": [aff_lbl], "why": "RPC input."},
                                "source_to_sink_reachability": {"stance": "supports", "cites": [reach_lbl], "why": "Call edge."},
                                "missing_or_ineffective_guard": {"stance": "supports", "cites": [sink_lbl], "why": "Raw exec."},
                            },
                        },
                    },
                    input_tokens=60,
                    output_tokens=30,
                )

            if not req.transcript:
                retrieve_ids = [base_fn_ref, entry_ref]
                if router_add is not None:
                    retrieve_ids.append(router_add["ref"])
                return ModelResult(
                    proposal={
                        "schema": TURN_SCHEMA,
                        "action": "retrieve",
                        "requests": [
                            {"tool": "find", "parameters": {"identity": eid}}
                            for eid in sorted(set(retrieve_ids))
                        ],
                    },
                    input_tokens=45,
                    output_tokens=20,
                )
            per_pred: dict[str, Any] = {
                "affected_construct": {"stance": "supports", "cites": [aff_lbl], "why": "Entry symbol."},
                "attacker_input_control": {"stance": "supports", "cites": [aff_lbl], "why": "RPC input."},
            }
            if router_add is not None:
                per_pred["source_to_sink_reachability"] = {
                    "stance": "supports",
                    "cites": [router_add["label"]],
                    "why": "Router hop.",
                }
            return ModelResult(
                proposal={
                    "schema": TURN_SCHEMA,
                    "action": "final",
                    "result": {
                        "disposition": "supported",
                        "why": "Downstream SQL sink outside current slice.",
                        "per_predicate": per_pred,
                    },
                },
                input_tokens=50,
                output_tokens=25,
            )

        cfg = _configure_settings(
            shared_review_assets["base_settings"],
            review_teams=1,
            red_per_team=1,
            blue_per_team=1,
            verifier_per_team=1,
            judge_enabled=False,
            max_reanalysis_bounces=max_bounces,
        )
        ctx = _build_ctx(
            tmp_path / sub,
            multi_hop_fixture,
            shared_review_assets,
            cfg,
            bounce_infer,
            admitted_scope_entities=all_scope,
        )
        res = run_team(ctx, start_pkg, launch=True)
        return res, verifier_wire_bytes, seen_tickets

    # Case A: 1-bounce cross-file upgrade (auth_router.cpp -> 1-hop sql_sink.cpp).
    pkg_1hop = _make_hunt_work(
        multi_hop_fixture,
        "hunt_pkg-1hop",
        rel_path="src/auth_router.cpp",
        fn_id=ids["sym_router"],
        fn_name="route_query",
        entry_id=ids["entry_router"],
    )
    res_1hop, ver_bytes_1hop, tickets_1hop = _run_bounce_scenario("one-bounce", pkg_1hop, max_bounces=2)
    assert len(tickets_1hop) == 1
    assert tickets_1hop[0]["bounce_index"] == 1
    assert len(res_1hop.rounds) == 2
    [(claim_1, _, adj_1)] = _claim_adjudications(
        _build_ctx(tmp_path / "adj1", multi_hop_fixture, shared_review_assets, _configure_settings(shared_review_assets["base_settings"], judge_enabled=False), lambda *a, **k: None),
        replace(pkg_1hop, entities=tuple(res_1hop.package_entities or ())),
        res_1hop,
    )
    assert adj_1.state is ClaimState.CONFIRMED
    assert adj_1.deciding_row is DecidingRow.CONFIRMED
    assert res_1hop.independence[claim_1.claim_id][-1]["independent"] is True

    # Case B: 2-bounce cross-file upgrade (rpc_entry.cpp -> hop1 auth_router.cpp -> hop2 sql_sink.cpp).
    pkg_2hop = _make_hunt_work(
        multi_hop_fixture,
        "hunt_pkg-2hop",
        rel_path="src/rpc_entry.cpp",
        fn_id=ids["sym_entry"],
        fn_name="handle_packet",
        entry_id=ids["entry_packet"],
    )
    res_2hop, ver_bytes_2hop, tickets_2hop = _run_bounce_scenario("two-bounce", pkg_2hop, max_bounces=2)
    assert [t["bounce_index"] for t in tickets_2hop] == [1, 2]
    for ticket_doc in tickets_2hop:
        for q_text in ticket_doc["questions"]:
            assert "red_team_analyst" not in q_text.lower()
            assert "hypothesis_hunter" not in q_text.lower()

    assert len(res_2hop.rounds) == 3
    assert ids["sym_router"] in (res_2hop.package_entities or frozenset())
    assert ids["sym_sink"] in (res_2hop.package_entities or frozenset())

    [(claim_2, _, adj_2)] = _claim_adjudications(
        _build_ctx(tmp_path / "adj2", multi_hop_fixture, shared_review_assets, _configure_settings(shared_review_assets["base_settings"], judge_enabled=False), lambda *a, **k: None),
        replace(pkg_2hop, entities=tuple(res_2hop.package_entities or ())),
        res_2hop,
    )
    assert adj_2.state is ClaimState.CONFIRMED
    assert adj_2.deciding_row is DecidingRow.CONFIRMED
    indep_rows = res_2hop.independence[claim_2.claim_id]
    assert len(indep_rows) == 3
    assert indep_rows[0]["independent"] is False
    assert indep_rows[1]["independent"] is False
    assert indep_rows[2]["independent"] is True

    # Strict R6 blindness check on EVERY captured Verifier wire request across all bounces.
    assert ver_bytes_1hop and ver_bytes_2hop
    non_verifier_cells = [c for c in res_2hop.cells if c.role is not Role.INDEPENDENT_VERIFIER]
    prior_verifier_ids = [indep_rows[0]["verifier_cell_id"], indep_rows[1]["verifier_cell_id"]]
    forbidden_substrings = [
        red_secret_p0.encode("utf-8"),
        red_secret_b1.encode("utf-8"),
        red_secret_b2.encode("utf-8"),
        blue_secret_p0.encode("utf-8"),
        blue_secret_b1.encode("utf-8"),
        question_marker.encode("utf-8"),
        b"reanalysis_ticket",
        b"fulfilled_evidence",
        b"known_claims",
        *(c.cell_id.encode("utf-8") for c in non_verifier_cells),
        *(
            f"actor-1-{sha256_hex({'cell_id': c.cell_id})}".encode("utf-8")
            for c in non_verifier_cells
        ),
    ]
    for raw in ver_bytes_2hop:
        doc = json.loads(raw.decode("utf-8"))
        assert "statement" not in doc["task_input"]["input"]["claim"]
        for forbidden in forbidden_substrings:
            assert forbidden not in raw, f"Verifier leaked forbidden marker: {forbidden!r}"

    # Final bounce Verifier must also contain zero prior-bounce Verifier cell/actor IDs.
    final_bounce_ver_id = indep_rows[2]["verifier_cell_id"]
    for raw in ver_bytes_2hop:
        doc = json.loads(raw.decode("utf-8"))
        if doc["cell_id"] == final_bounce_ver_id:
            for pv_id in prior_verifier_ids:
                assert pv_id.encode("utf-8") not in raw


def test_reanalysis_short_circuits_immediately_on_unchanged_evidence_or_budget_exhaustion(
    tmp_path: Path,
    multi_hop_fixture: Mapping[str, Any],
    shared_review_assets: Mapping[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Prove bounce 2 is skipped on unchanged evidence digest, budget exhaustion stops bounces, and pin_bundle is unlocked."""
    ids = multi_hop_fixture["ids"]
    pkg_iso = _make_hunt_work(
        multi_hop_fixture,
        "hunt_pkg-isolated",
        rel_path="src/isolated_svc.cpp",
        fn_id=ids["sym_isolated"],
        fn_name="isolated_parse",
        entry_id=ids["entry_isolated"],
    )

    red_rounds_seen: list[int] = []
    ver_rounds_seen: list[int] = []

    def unchanged_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        assert timeout_seconds > 0
        inp = req.task_input["input"]
        if req.role == Role.HYPOTHESIS_HUNTER.value:
            red_rounds_seen.append(int(inp["round"]))
            fn_lbl = ids["sym_isolated"]
            ent_lbl = ids["sym_isolated"]
            return ModelResult(
                proposal={
                    "schema": TURN_SCHEMA,
                    "action": "final",
                    "result": {
                        "claims": [{
                            "id": "c_iso",
                            "leads": [],
                            "cwe": "CWE-89",
                            "security_predicate": "sql_injection",
                            "statement": "Isolated handler lacks callee graph nodes.",
                            "affected": [fn_lbl],
                            "support": {
                                "affected_construct": [fn_lbl],
                                "attacker_input_control": [ent_lbl],
                            },
                        }],
                    },
                },
                input_tokens=40,
                output_tokens=20,
            )
        assert req.role == Role.INDEPENDENT_VERIFIER.value
        ver_rounds_seen.append(len(ver_rounds_seen))
        aff_lbl = inp["claim"]["hypothesis"]["affected_labels"][0]
        return ModelResult(
            proposal={
                "schema": TURN_SCHEMA,
                "action": "final",
                "result": {
                    "disposition": "supported",
                    "why": "Only local entry construct available.",
                    "per_predicate": {
                        "affected_construct": {"stance": "supports", "cites": [aff_lbl], "why": "Local."},
                    },
                },
            },
            input_tokens=35,
            output_tokens=15,
        )

    # 1. Unchanged digest short-circuit: max_reanalysis_bounces=2 runs Bounce 1 Red once, skips Bounce 2!
    sc_cfg = _configure_settings(
        shared_review_assets["base_settings"],
        review_teams=1,
        red_per_team=1,
        blue_per_team=0,
        verifier_per_team=1,
        judge_enabled=False,
        max_reanalysis_bounces=2,
    )
    sc_ctx = _build_ctx(tmp_path / "unchanged", multi_hop_fixture, shared_review_assets, sc_cfg, unchanged_infer)
    sc_ctx._bundles = {}
    sc_ctx._pinned = set()

    # Verify Requirement 4.A.1: pin_bundle is invoked OUTSIDE ctx._lock!
    real_pin = teams.pin_bundle
    lock_states_during_pin: list[bool] = []

    def checked_pin(run_root: Path, bundle: Mapping[str, Any], **kw: Any) -> dict[str, str]:
        lock_states_during_pin.append(sc_ctx._lock.locked())
        return real_pin(run_root, bundle, **kw)

    monkeypatch.setattr(teams, "pin_bundle", checked_pin)
    sc_res = run_team(sc_ctx, pkg_iso, launch=True)
    monkeypatch.setattr(teams, "pin_bundle", real_pin)

    assert lock_states_during_pin and all(locked is False for locked in lock_states_during_pin)
    assert red_rounds_seen == [0, 1], f"Expected Pass 0 + 1 reanalysis bounce only, got {red_rounds_seen}"
    assert ver_rounds_seen == [0], "Bounce 1 unchanged evidence with 0 new entities must skip Verifier & Bounce 2"
    settled_events = [ev for ev in sc_res.stage_transitions if ev.stage == "claim_settled"]
    assert len(settled_events) == 1
    assert settled_events[0].bounce_index == 1
    assert settled_events[0].detail == "unchanged_evidence_digest"

    # 2. JobBudget exhaustion stops bounce cleanly at bounce_index=0 without FAULT_CONTEXT.
    budget_red_rounds: list[int] = []

    def tight_budget_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        if req.role == Role.HYPOTHESIS_HUNTER.value:
            budget_red_rounds.append(int(req.task_input["input"]["round"]))
        return unchanged_infer(req, timeout_seconds=timeout_seconds)

    tight_cfg = _configure_settings(
        shared_review_assets["base_settings"],
        review_teams=1,
        red_per_team=1,
        blue_per_team=0,
        verifier_per_team=1,
        judge_enabled=False,
        max_reanalysis_bounces=2,
        max_model_turns=2,  # Exactly 1 Red + 1 Verifier in Pass 0 -> 0 turns left for Bounce 1
    )
    tight_ctx = _build_ctx(tmp_path / "tight-budget", multi_hop_fixture, shared_review_assets, tight_cfg, tight_budget_infer)
    baseline_logs = len(list(PipelineLog(tight_ctx.run_root).iterate()))
    tight_res = run_team(tight_ctx, pkg_iso, launch=True)
    new_logs = list(PipelineLog(tight_ctx.run_root).iterate())[baseline_logs:]

    assert budget_red_rounds == [0]
    assert [e for e in new_logs if e["event_type"] == "FAULT_CONTEXT"] == []
    settled_tight = [ev for ev in tight_res.stage_transitions if ev.stage == "claim_settled"]
    assert len(settled_tight) == 1
    assert settled_tight[0].bounce_index == 0
    assert settled_tight[0].detail == "budget_exhausted"


def test_streaming_lane_output_and_ledger_shard_byte_identical_under_random_jitter(
    tmp_path: Path,
    multi_hop_fixture: Mapping[str, Any],
    shared_review_assets: Mapping[str, Any],
) -> None:
    """Run 4-package lane twice with different random worker jitter and prove byte-identical ledger shard."""
    ids = multi_hop_fixture["ids"]
    all_scope = tuple([*multi_hop_fixture["src_ids"].values(), *ids.values()])
    packages = [
        _make_hunt_work(
            multi_hop_fixture,
            "hunt_pkg-j0-router",
            rel_path="src/auth_router.cpp",
            fn_id=ids["sym_router"],
            fn_name="route_query",
            entry_id=ids["entry_router"],
            rank_idx=0,
        ),
        _make_hunt_work(
            multi_hop_fixture,
            "hunt_pkg-j1-sink",
            rel_path="src/sql_sink.cpp",
            fn_id=ids["sym_sink"],
            fn_name="exec_raw_sql",
            entry_id=ids["entry_router"],
            rank_idx=1,
        ),
        _make_hunt_work(
            multi_hop_fixture,
            "hunt_pkg-j2-iso",
            rel_path="src/isolated_svc.cpp",
            fn_id=ids["sym_isolated"],
            fn_name="isolated_parse",
            entry_id=ids["entry_isolated"],
            rank_idx=2,
        ),
        _make_hunt_work(
            multi_hop_fixture,
            "hunt_pkg-j3-entry",
            rel_path="src/rpc_entry.cpp",
            fn_id=ids["sym_entry"],
            fn_name="handle_packet",
            entry_id=ids["entry_packet"],
            rank_idx=3,
        ),
    ]

    def _run_jittered_lane(label: str, seed: int) -> tuple[bytes, dict[str, Any]]:
        rng = random.Random(seed)
        rng_lock = threading.Lock()

        def _jitter() -> None:
            with rng_lock:
                delay = rng.uniform(0.0002, 0.002)
            time.sleep(delay)

        def jitter_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
            assert timeout_seconds > 0
            _jitter()
            inp = req.task_input["input"]
            if req.role == Role.HYPOTHESIS_HUNTER.value:
                pkg_doc = inp["package"]
                part_key = str(pkg_doc.get("partition") or (pkg_doc.get("scope") or {}).get("partition_key") or "")
                if "j2-iso" in part_key:
                    return ModelResult(
                        proposal={"schema": TURN_SCHEMA, "action": "final", "result": {"claims": []}},
                        input_tokens=30,
                        output_tokens=15,
                    )
                sink_lbl = _find_label_in_view(pkg_doc, "exec_raw_sql")
                part_fn = (
                    ids["sym_router"] if "j0-router" in part_key
                    else ids["sym_sink"] if "j1-sink" in part_key
                    else ids["sym_entry"]
                )
                fn_lbl = part_fn
                ent_lbl = part_fn
                support_map: dict[str, list[str]] = {
                    "affected_construct": [fn_lbl],
                    "attacker_input_control": [ent_lbl],
                }
                if sink_lbl is not None or "j1-sink" in part_key:
                    target_sink = sink_lbl or fn_lbl
                    support_map["source_to_sink_reachability"] = [target_sink]
                    support_map["missing_or_ineffective_guard"] = [target_sink]
                return ModelResult(
                    proposal={
                        "schema": TURN_SCHEMA,
                        "action": "final",
                        "result": {
                            "claims": [{
                                "id": "c1",
                                "leads": [],
                                "cwe": "CWE-89",
                                "security_predicate": "sql_injection",
                                "statement": f"SQL flow in {part_key}.",
                                "affected": [fn_lbl],
                                "support": support_map,
                            }],
                        },
                    },
                    input_tokens=45,
                    output_tokens=25,
                )

            if req.role == Role.BLUE_TEAM_REFUTER.value:
                return ModelResult(
                    proposal={
                        "schema": TURN_SCHEMA,
                        "action": "final",
                        "result": {"stance": "unresolved", "why": "Guard check inconclusive."},
                    },
                    input_tokens=35,
                    output_tokens=15,
                )

            if req.role == Role.INDEPENDENT_VERIFIER.value:
                aff_lbl = inp["claim"]["hypothesis"]["affected_labels"][0]
                return ModelResult(
                    proposal={
                        "schema": TURN_SCHEMA,
                        "action": "final",
                        "result": {
                            "disposition": "supported",
                            "why": "Construct confirmed.",
                            "per_predicate": {
                                "affected_construct": {"stance": "supports", "cites": [aff_lbl], "why": "Verified."},
                            },
                        },
                    },
                    input_tokens=35,
                    output_tokens=15,
                )

            assert req.role == Role.ADJUDICATION_JUDGE.value
            sides = inp["sides"]
            side_letter = next(k for k, v in sides.items() if v["stance"] == "supports")
            return ModelResult(
                proposal={
                    "schema": TURN_SCHEMA,
                    "action": "final",
                    "result": {"verdict": side_letter, "per_predicate": {}, "reason": "Supported construct."},
                },
                input_tokens=35,
                output_tokens=15,
            )

        cfg = _configure_settings(
            shared_review_assets["base_settings"],
            review_teams=3,
            red_per_team=2,
            blue_per_team=1,
            verifier_per_team=1,
            judge_enabled=True,
            judge_when="all",
            max_reanalysis_bounces=1,
        )
        sub_dir = tmp_path / label
        ctx = _build_ctx(
            sub_dir,
            multi_hop_fixture,
            shared_review_assets,
            cfg,
            jitter_infer,
            admitted_scope_entities=all_scope,
        )
        ledger_file = sub_dir / "ledger.jsonl"
        doc = run_lane(
            ctx,
            Lane.HUNT,
            packages,
            other_lane_count=0,
            ledger_path=ledger_file,
            stream="hunt_review.teams",
            signal_dir=sub_dir / "signals",
        )
        return ledger_file.read_bytes(), doc

    bytes_a, doc_a = _run_jittered_lane("jitter-a", seed=101)
    bytes_b, doc_b = _run_jittered_lane("jitter-b", seed=99991)

    def _normalize_ledger_receipt_hashes(raw: bytes) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for line in raw.decode("utf-8").splitlines():
            ev = json.loads(line)
            ev.pop("event_id", None)
            ev.pop("prev_event_sha256", None)
            body = ev.get("body")
            if isinstance(body, dict):
                if isinstance(body.get("cell"), dict):
                    body["cell"]["receipt_sha256"] = "<receipt>"
                if isinstance(body.get("relation"), dict) and body["relation"].get("retrieval_receipt_sha256"):
                    body["relation"]["retrieval_receipt_sha256"] = "<receipt>"
            rows.append(ev)
        return rows

    def _strip_receipt_hashes(obj: Any) -> Any:
        if isinstance(obj, dict):
            return {
                k: ("<receipt>" if k in {"receipt_sha256", "retrieval_receipt_sha256"} and v is not None else _strip_receipt_hashes(v))
                for k, v in obj.items()
            }
        if isinstance(obj, list):
            return [_strip_receipt_hashes(x) for x in obj]
        return obj

    assert _normalize_ledger_receipt_hashes(bytes_a) == _normalize_ledger_receipt_hashes(bytes_b), (
        "Canonical ledger event sequence or content differed under worker timing jitter!"
    )
    for key in (
        "allocation",
        "packages",
        "launched",
        "expected_cells",
        "proposals",
        "triage",
        "proposal_audit",
        "judging",
        "rounds",
        "variant_seeds",
        "coverage",
        "capabilities",
        "counts",
    ):
        assert _strip_receipt_hashes(doc_a[key]) == _strip_receipt_hashes(doc_b[key]), (
            f"Lane document key {key!r} differed under worker timing jitter"
        )

    obs_a = json.loads(Path(doc_a["evidence_obligations"]["path"]).read_text(encoding="utf-8"))
    obs_b = json.loads(Path(doc_b["evidence_obligations"]["path"]).read_text(encoding="utf-8"))
    assert _strip_receipt_hashes(obs_a) == _strip_receipt_hashes(obs_b)

    proj_a = project(merge_shards([tmp_path / "jitter-a" / "ledger.jsonl"]).events)
    proj_b = project(merge_shards([tmp_path / "jitter-b" / "ledger.jsonl"]).events)
    assert proj_a.claims == proj_b.claims
    assert {
        cid: [(r.relation_id, r.predicate, r.kind, r.entity_id, r.admissibility, r.producing_cell_id) for r in rels]
        for cid, rels in proj_a.relations.items()
    } == {
        cid: [(r.relation_id, r.predicate, r.kind, r.entity_id, r.admissibility, r.producing_cell_id) for r in rels]
        for cid, rels in proj_b.relations.items()
    }
    assert proj_a.judge_verdicts == proj_b.judge_verdicts
    assert proj_a.gaps == proj_b.gaps


def test_a_second_attempt_asks_every_question_of_the_first_unchanged(
    tmp_path: Path,
    multi_hop_fixture: Mapping[str, Any],
    shared_review_assets: Mapping[str, Any],
) -> None:
    """Request keys may depend on neither the number of teams, the timing, the folder nor the receipts."""
    ids = multi_hop_fixture["ids"]
    scope = (*multi_hop_fixture["src_ids"].values(), *ids.values())
    functions = {
        "router": ("src/auth_router.cpp", ids["sym_router"], "route_query", ids["entry_router"]),
        "entry": ("src/rpc_entry.cpp", ids["sym_entry"], "handle_packet", ids["entry_packet"]),
    }
    packages = [
        _make_hunt_work(multi_hop_fixture, f"hunt_pkg-{name}", rel_path=path, fn_id=fn_id, fn_name=fn_name,
                        entry_id=entry_id, rank_idx=rank)
        for rank, (name, (path, fn_id, fn_name, entry_id)) in enumerate(functions.items())
    ]

    def _attempt(number: int, review_teams: int, tokens: int) -> tuple[list[str], int]:
        rng = random.Random(number)
        lock = threading.Lock()
        keys: list[str] = []
        with_known_claims = 0

        def _answer(req: ReviewModelRequest) -> dict[str, Any]:
            inp = req.task_input["input"]
            if req.role == Role.HYPOTHESIS_HUNTER.value:
                package = inp["package"]
                partition = str(package.get("partition") or package["scope"]["partition_key"])
                _, fn_id, _, entry_id = functions[partition.rsplit("-", 1)[-1]]
                sink = _find_label_in_view(inp["package"], "svc::exec_raw_sql")
                support = {"affected_construct": [fn_id], "attacker_input_control": [entry_id]}
                claim = {"id": "c1", "leads": [], "cwe": "CWE-89", "security_predicate": "sql_injection",
                         "statement": "Raw SQL reaches the sink.", "affected": [fn_id], "support": support}
                if sink is not None:
                    support.update(source_to_sink_reachability=[sink], missing_or_ineffective_guard=[sink])
                else:
                    claim["evidence_requests"] = [{
                        "predicate": "source_to_sink_reachability", "requested_kind": "dataflow",
                        "anchors": [fn_id], "question": "trace the call to exec_raw_sql",
                    }]
                return {"claims": [claim]}
            if req.role == Role.BLUE_TEAM_REFUTER.value:
                return {"stance": "qualifies", "predicate": "missing_or_ineffective_guard",
                        "cites": [inp["claim"]["affected"][0]["label"]], "why": "The guard is outside this file."}
            if req.role == Role.INDEPENDENT_VERIFIER.value:
                supports = {"stance": "supports", "cites": inp["claim"]["hypothesis"]["affected_labels"][:1],
                            "why": "Read in the source."}
                return {"disposition": "supported", "why": "The sink is outside this slice.",
                        "per_predicate": {"affected_construct": supports, "attacker_input_control": supports}}
            side = next(letter for letter, row in inp["sides"].items() if row["stance"] == "supports")
            return {"verdict": side, "per_predicate": {}, "reason": "The construct is supported."}

        def infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
            nonlocal with_known_claims
            with lock:
                keys.append(request_key(req)[0])
                with_known_claims += bool(req.task_input["input"].get("known_claims"))
                delay = rng.uniform(0.0002, 0.004)
            time.sleep(delay)
            if req.role == Role.INDEPENDENT_VERIFIER.value and not req.transcript:
                turn = {"action": "retrieve",
                        "requests": [{"tool": "find", "parameters": {"identity": ids["sym_router"]}}]}
            else:
                turn = {"action": "final", "result": _answer(req)}
            return ModelResult(proposal={"schema": TURN_SCHEMA, **turn}, input_tokens=tokens, output_tokens=tokens)

        folder = tmp_path / f"attempt-{number}"
        ctx = _build_ctx(folder, multi_hop_fixture, shared_review_assets,
                         _configure_settings(shared_review_assets["base_settings"], review_teams=review_teams,
                                             max_reanalysis_bounces=1),
                         infer, admitted_scope_entities=scope)
        run_lane(ctx, Lane.HUNT, packages, other_lane_count=0, ledger_path=folder / "ledger.jsonl",
                 stream="hunt_review.teams", signal_dir=folder / "signals")
        return sorted(keys), with_known_claims

    first, with_known_claims = _attempt(1, review_teams=1, tokens=40)
    second, _ = _attempt(2, review_teams=2, tokens=0)  # a replayed answer costs no tokens
    assert with_known_claims
    assert second == first


@pytest.mark.parametrize("stopped_by", ["failed_early", "aborted"])
@pytest.mark.parametrize("handler", ["verify_refute", "judge_settle", "reanalysis"])
def test_claim_of_a_stopped_package_settles_without_hanging_its_worker(
    monkeypatch: pytest.MonkeyPatch, handler: str, stopped_by: str
) -> None:
    from types import SimpleNamespace

    monkeypatch.setattr(teams, "_close_thread_retrieval_pools", lambda ctx: None)
    ctx = SimpleNamespace(_abort_event=threading.Event())
    claim_state = SimpleNamespace(settled=False, inflight_token_held=True)
    package = SimpleNamespace(
        lock=threading.Lock(),
        ctx=ctx,
        failed_early=stopped_by == "failed_early",
        claims_by_id={"claim-1": claim_state},
        work=SimpleNamespace(package_id="hunt_pkg-0001"),
    )
    if stopped_by == "aborted":
        ctx._abort_event.set()
    released: list[str] = []
    reasons: list[str] = []
    coordinator = SimpleNamespace(
        ctx=ctx,
        spool=None,
        dec_inflight_claim=lambda: released.append("claim-1"),
        emit_transition=lambda *args, detail, **_: reasons.append(detail),
    )
    payload: tuple[Any, ...] = (
        (package, "claim-1", SimpleNamespace(bounce_index=1), ())
        if handler == "reanalysis"
        else (package, "claim-1", 0)
    )

    worker = threading.Thread(
        target=getattr(teams, f"_on_streaming_{handler}_inner"),
        args=(coordinator, payload, None),
        daemon=True,
    )
    worker.start()
    worker.join(timeout=5.0)

    assert not worker.is_alive()
    assert claim_state.settled and not claim_state.inflight_token_held
    assert released == ["claim-1"]
    assert reasons == ["aborted"]


@pytest.mark.parametrize("listed, answers, independent", [
    (("gemini-4-neon", "gemini-helium"), "gemini-helium", True),
    (("gemini-4-neon",), "gemini-4-neon", False),
], ids=["another-model", "only-the-author"])
def test_a_refused_challenge_goes_to_a_model_that_did_not_write_the_claim(
    tmp_path: Path, multi_hop_fixture: Mapping[str, Any], shared_review_assets: Mapping[str, Any],
    monkeypatch: pytest.MonkeyPatch, listed: tuple[str, ...], answers: str, independent: bool,
) -> None:
    ids = multi_hop_fixture["ids"]
    monkeypatch.setattr(teams, "resolve_refusal_fallback_models", lambda **_options: listed)
    asked: list[tuple[str, str]] = []

    def infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        asked.append((req.role, req.model))
        here = ids["sym_router"]
        if req.role == Role.HYPOTHESIS_HUNTER.value:
            result: dict[str, Any] = {"claims": [{
                "id": "c", "leads": [], "cwe": "CWE-89", "security_predicate": "sql_injection", "statement": "Unchecked.",
                "affected": [here], "support": {name: [here] for name in _POINTS}}]}
        elif req.role == Role.BLUE_TEAM_REFUTER.value:
            label = req.task_input["input"]["claim"]["affected"][0]["label"]
            why = ("Targeted assessment declined. Not assessed." if req.model == "gpt-6.3-astra"
                   else "The guard may be in the caller, which the excerpt omits.")
            result = {"stance": "unresolved", "predicate": "missing_or_ineffective_guard", "cites": [label], "why": why}
        else:
            raise ProviderError("invalid_response", retryable=False)
        return ModelResult(proposal={"schema": TURN_SCHEMA, "action": "final", "result": result},
                           input_tokens=9, output_tokens=9)

    settings = _configure_settings(shared_review_assets["base_settings"], review_teams=1, judge_enabled=False)
    models = {role: settings.profile_for(role) for role in (Role.HYPOTHESIS_HUNTER, Role.BLUE_TEAM_REFUTER)}
    settings = replace(settings, models=MappingProxyType({
        **settings.models,
        **{f"test-{role.value}": replace(profile, provider="copilot-sdk", model=model)
           for (role, profile), model in zip(models.items(), ("gemini-4-neon", "gpt-6.3-astra"))}}),
        roles=MappingProxyType({**settings.roles, **{
            role: RoleSettings(model_profile=f"test-{role.value}", workers=1) for role in models}}))
    ctx = _build_ctx(tmp_path / "run", multi_hop_fixture, shared_review_assets, settings, infer,
                     admitted_scope_entities=(*multi_hop_fixture["src_ids"].values(), *ids.values()))
    package = _make_hunt_work(multi_hop_fixture, "hunt_pkg-refused", rel_path="src/auth_router.cpp",
                              fn_id=ids["sym_router"], fn_name="route_query", entry_id=ids["entry_router"])
    result = run_team(ctx, package, launch=True)

    challenges = [model for role, model in asked if role == Role.BLUE_TEAM_REFUTER.value]
    assert set(challenges) == {"gpt-6.3-astra", answers}
    marked = [gap for gap in result.gaps if gap.reason.startswith("blue_challenge_not_independent:")]
    assert bool(marked) is not independent
    assert all(gap.gap_class.value == "independence_gap" and answers in gap.reason for gap in marked)


_LEFT_OUT = Spot(CHECK, "src/isolated_svc.cpp", 2, "isolated_parse", (1, 3), ("raw_input",), entry=True)


@pytest.mark.parametrize("case, looks, state, unread", [
    ("confirms", 2, ClaimState.CONFIRMED, None),
    ("undecided_at_first", 2, ClaimState.CONFIRMED, None),
    ("no_room_again", 2, ClaimState.CONFIRMED, "named"),
    ("second_look_fails", 2, ClaimState.SUPPORTED, "blocks"),
    ("rejects", 1, ClaimState.INSUFFICIENT_EVIDENCE, "blocks"),
    ("in_no_index", 1, ClaimState.CONFIRMED, "named"),
    ("no_budget", 1, ClaimState.SUPPORTED, "blocks"),
    ("nothing_left_out", 1, ClaimState.CONFIRMED, None),
])
def test_a_check_left_out_for_room_gets_one_more_look_without_any_reanalysis(
    tmp_path: Path, multi_hop_fixture: Mapping[str, Any], shared_review_assets: Mapping[str, Any],
    monkeypatch: pytest.MonkeyPatch, case: str, looks: int, state: ClaimState, unread: str | None,
) -> None:
    ids = multi_hop_fixture["ids"]
    first_context = teams.claim_context

    def context(*args: Any, **options: Any) -> Any:
        found = first_context(*args, **options)
        change = {"hidden": ("limit_of() is in no index",)} if case == "in_no_index" else {"spots": (_LEFT_OUT,)}
        return found if case == "nothing_left_out" else replace(
            found, checks=replace(found.checks, values=("raw_input",), **change))

    monkeypatch.setattr(teams, "claim_context", context)
    if case == "no_room_again":
        monkeypatch.setattr(teams, "next_source", lambda *args, **options: next_source(*args, **{**options, "room": 10}))
    seen: list[ReviewModelRequest] = []
    ctx: ReviewContext

    def infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        def answer(action: str, **body: Any) -> ModelResult:
            return ModelResult(proposal={"schema": TURN_SCHEMA, "action": action, **body}, input_tokens=9, output_tokens=9)

        inp = req.task_input["input"]
        if not req.transcript:
            seen.append(req)
        if req.role == Role.HYPOTHESIS_HUNTER.value:
            here = ids["sym_router"]
            return answer("final", result={"claims": [{
                "id": "c", "leads": [], "cwe": "CWE-89", "security_predicate": "sql_injection", "statement": "Unchecked.",
                "affected": [here], "support": {name: [here] for name in _POINTS}}]})
        if req.role == Role.BLUE_TEAM_REFUTER.value:
            return answer("final", result={"stance": "qualifies", "predicate": "missing_or_ineffective_guard",
                                           "cites": [inp["claim"]["affected"][0]["label"]], "why": "Elsewhere perhaps."})
        if req.role == Role.ADJUDICATION_JUDGE.value:
            side = next(name for name, value in inp["sides"].items() if value["stance"] == "supports")
            return answer("final", result={"verdict": side, "per_predicate": {}, "reason": "Holds."})
        if not req.transcript:
            return answer("retrieve", requests=[{"tool": "find", "parameters": {"identity": ids[name]}}
                                                for name in ("sym_router", "entry_router")])
        look = sum(item.role == req.role for item in seen)
        if case == "no_budget":
            monkeypatch.setattr(teams, "_can_afford_cell_turn", lambda *_args, **_options: False)
        if case == "second_look_fails" and look == 2:
            raise ProviderError("invalid_response", retryable=False)
        label = inp["claim"]["hypothesis"]["affected_labels"][0]
        points = {name: {"stance": "supports", "cites": [label], "why": "Read."} for name in _POINTS}
        disposition = "confirmed"
        if case == "undecided_at_first" and look == 1:
            disposition = "insufficient_evidence"
            points["missing_or_ineffective_guard"] = {"stance": "unresolved", "cites": [], "why": "The check is not shown."}
        if case == "rejects":
            disposition = "contradicted"
            points["missing_or_ineffective_guard"] = {"stance": "contradicts", "cites": [label], "why": "It is checked."}
        return answer("final", result={"disposition": disposition, "why": "Read.", "per_predicate": points})

    settings = _configure_settings(shared_review_assets["base_settings"], review_teams=1, max_reanalysis_bounces=0)
    scope = (*multi_hop_fixture["src_ids"].values(), *ids.values())
    ctx = _build_ctx(tmp_path / "run", multi_hop_fixture, shared_review_assets, settings, infer, admitted_scope_entities=scope)
    package = _make_hunt_work(multi_hop_fixture, "hunt_pkg-left-out", rel_path="src/auth_router.cpp", fn_id=ids["sym_router"],
                              fn_name="route_query", entry_id=ids["entry_router"])
    result = run_team(ctx, package, launch=True)

    asked = [req.role for req in seen]
    assert [asked.count(role.value) for role in (
        Role.HYPOTHESIS_HUNTER, Role.BLUE_TEAM_REFUTER, Role.ADJUDICATION_JUDGE)] == [1, 2, int(case != "no_budget")]
    questions = [req.task_input["input"] for req in seen if req.role == Role.INDEPENDENT_VERIFIER.value]
    assert len(questions) == looks == 1 + sum(event.stage == "checks_handed_over" for event in result.stage_transitions)
    assert "external_unknown_helper" not in json.dumps(questions[0])
    assert ("external_unknown_helper" in json.dumps(questions[-1])) == (looks == 2 and case != "no_room_again")

    [(_claim, _relations, adjudication)] = _claim_adjudications(
        ctx, replace(package, entities=tuple(result.package_entities or ())), result)
    elsewhere = adjudication.checks_elsewhere or {}
    place = "limit_of() is in no index" if case == "in_no_index" else "src/isolated_svc.cpp:2 in isolated_parse"
    assert adjudication.state is state
    assert (place in json.dumps(elsewhere.get("not_read", ()))) == (unread == "named")
    assert (place in elsewhere.get("unread", ())) == (unread == "blocks" and case != "rejects")
    assert (adjudication.verifier_objection is not None) == (case == "rejects")
