"""Focused unit regressions for Wave-2 Stream 1 resilience, byte ceilings, lane salvage, and handoff contracts."""
from __future__ import annotations

from dataclasses import replace
import hashlib
import importlib
import json
from pathlib import Path
import runpy
from types import SimpleNamespace
from typing import Any, Mapping

import pytest

from appsec_review.config import load_config
from appsec_review.config.host_pins import HostPins, host_pins_path, serialize_host_pins
from appsec_review.config.inference_review import parse_inference_review_settings
from appsec_review.guidance import load_persona_covers, load_registry
from appsec_review.inference.errors import ProviderError
from appsec_review.inference.request import ModelResult, ReviewModelRequest
from appsec_review.interchange import ProducerStatus
from appsec_review.runtime.artifacts import iter_instance_gaps
from appsec_review.jobs import (
    job_dossier_publication,
    job_final_publication_gate,
    job_inference_security_review,
    job_poc_generation,
    job_remediation_planning,
    job_remediation_validation,
)
from appsec_review.jobs.accepted_review import (
    DEGRADED_REVIEW_HANDOFF_SCHEMA,
    load_accepted_review,
)
from appsec_review.jobs.artifacts import REVIEW_INDEX_MANIFEST, VALIDATION_SNAPSHOT
from appsec_review.jobs.job_final_publication_gate.verify import load_accepted_gate
from appsec_review.jobs.job_inference_security_review import (
    evidence_fulfillment as ef,
    independent_club_bridge as icb,
    teams as teams_mod,
)
from appsec_review.jobs.job_inference_security_review.job import _taxonomy
from appsec_review.jobs.job_inference_security_review.schemas import SCHEMA_DIRECTORY, SchemaSet
from appsec_review.jobs.job_inference_security_review.teams import (
    MAX_FULFILLED_EVIDENCE_BYTES,
    MAX_ROUTED_VIEW_BYTES,
    CrossLaneTeamSemaphore,
    PackageWork,
    ReviewContext,
    TeamResult,
    _bound_fulfilled_evidence,
    _bound_routed_view,
    _open_maildir_spool,
    _routed,
    _run_lane_scoped,
    _run_packages_streaming,
    _seal,
    lane_completed_marker_path,
    lane_failure,
    requeue_orphaned_claimed_tickets,
)
from appsec_review.orchestration.dagster.adapter import (
    MIN_PARALLEL_INFERENCE_TEAMS_POOL,
    _ExecutorRunConfigurations,
    _sync_instance_inference_teams_pool,
)
from appsec_review.orchestration.dagster.fail_fast import _executor_settings
from appsec_review.retrieval.core import RetrievalCore
from appsec_review.retrieval.index import IndexBuilder, IndexIdentity, index_fingerprint, write_manifest
from appsec_review.retrieval.model import EntityKind, EntityRecord, LogicalIdentity, SourceLocation
from appsec_review.review.budget import JobBudget
from appsec_review.review.capability import CellCapability, with_entities
from appsec_review.review.cells import TURN_SCHEMA
from appsec_review.review.evidence_obligations import (
    BudgetDisposition,
    EvidenceObligation,
    OBLIGATION_POLICY_VERSION,
    ObligationReasonCode,
    ObligationResolution,
    ObligationState,
)
from appsec_review.review.identity import make_id, sha256_hex
from appsec_review.review.independent_club import (
    BOARD_SCHEMA,
    COHORT_ACCOUNTING_SCHEMA,
    FOLLOWUP_LEDGER_SCHEMA,
    HANDOFF_SCHEMA as CLUB_SUMMARY_SCHEMA,
    JOB_ID as CLUB_JOB_ID,
    JOB_SCHEMA as CLUB_JOB_SCHEMA,
)
from appsec_review.review.ledger import cell_json, claim_json, merge_shards, project, relation_json
from appsec_review.review.models import (
    Admissibility,
    CellRecord,
    CellStatus,
    Claim,
    ClaimState,
    EvidenceRelation,
    IntegrityError,
    Lane,
    Predicate,
    RelationKind,
    Role,
    SecurityPredicate,
)
from appsec_review.review.package_view import PackageView
from appsec_review.review.scope import accept_manifest
from appsec_review.review.streaming_pipeline import AtomicMaildirSpool
from appsec_review.runtime import Job, JobRunner, TargetAccess, Unit, oom_guard
from appsec_review.runtime.oom_guard import FaultRecord, GuardedExecutionOutcome, sample_memory_telemetry
from appsec_review.storage import atomic_json, canonical_json, file_sha256
from appsec_review.storage.validation_snapshot import SNAPSHOT_SCHEMA
from tests.config_support import toml_document
from tests.host_pins_support import fixture_bindings, fixture_preinstalled

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_test_config(tmp_path: Path) -> Any:
    pins = HostPins(
        host_pins_path(REPO_ROOT),
        serialize_host_pins(fixture_bindings(), fixture_preinstalled()),
    )
    cfg = load_config(REPO_ROOT / "appsec-review.toml", host_pins=pins)
    runs_dir = tmp_path / "runs"
    meta_dir = tmp_path / "meta"
    runs_dir.mkdir(parents=True, exist_ok=True)
    meta_dir.mkdir(parents=True, exist_ok=True)
    return replace(
        cfg,
        runtime=replace(
            cfg.runtime,
            repository_root=REPO_ROOT,
            runs_dir=runs_dir,
            metadata_dir=meta_dir,
        ),
    )


def _build_minimal_index_scope(run_root: Path, run_id: str, target_root: Path) -> dict[str, Any]:
    target_snap = "target-sha256:" + "a" * 64
    src_rel = "src/service.cpp"
    src_file = target_root / src_rel
    src_file.parent.mkdir(parents=True, exist_ok=True)
    src_lines = [
        "int handle_packet(const char* untrusted) {",
        "    return exec_raw(untrusted);",
        "}",
    ]
    src_bytes = ("\n".join(src_lines) + "\n").encode("utf-8")
    src_file.write_bytes(src_bytes)
    src_sha = hashlib.sha256(src_bytes).hexdigest()

    def _loc(tag: str) -> SourceLocation:
        return SourceLocation(
            target_snap,
            src_rel,
            src_sha,
            0,
            max(0, len(src_bytes) - 1),
            1,
            3,
            1,
            1,
            {"native": tag},
            "fixture-exact",
            1.0,
            False,
        )

    graph_fp = index_fingerprint(
        name="graph",
        target_snapshot=target_snap,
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
        target_snapshot=target_snap,
        shard_id="cpp-main",
    )
    sym_ident = LogicalIdentity.derive(EntityKind.SYMBOL, target_snap, {"path": src_rel, "name": "handle_packet"})
    entry_ident = LogicalIdentity.derive(
        EntityKind.ENTRY_POINT, target_snap, {"path": src_rel, "entry": "handle_packet"}
    )
    sink_ident = LogicalIdentity.derive(EntityKind.SINK_SITE, target_snap, {"path": src_rel, "sink": "exec_raw"})
    gb.add_entity(
        EntityRecord(
            entry_ident,
            "handle_packet",
            "handle_packet",
            "entry handle_packet",
            {"admissibility": {"direct_eligible": True}},
            _loc("entry_handle_packet"),
        )
    )
    gb.add_entity(
        EntityRecord(
            sym_ident,
            "handle_packet",
            "svc::handle_packet",
            "handle_packet",
            {"qualified_name": "svc::handle_packet", "resolution_tier": "hybrid_fused"},
            _loc("sym_handle_packet"),
        )
    )
    gb.add_entity(
        EntityRecord(
            sink_ident,
            "exec_raw",
            "svc::exec_raw",
            "sink exec_raw",
            {"admissibility": {"direct_eligible": True}},
            _loc("sink_exec_raw"),
        )
    )
    gb.add_coverage("graph:cpp-main", "complete")
    graph_sha = gb.build()
    graph_shard = IndexIdentity(
        "graph",
        "appsec-review/retrieval-index/2",
        graph_sha,
        graph_fp,
        graph_db.relative_to(run_root).as_posix(),
        {"job": "job_code_graph_index", "producer": "code_graph"},
        (),
        "cpp-main",
    )

    source_fp = index_fingerprint(
        name="source",
        target_snapshot=target_snap,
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
        target_snapshot=target_snap,
        shard_id="source-main",
    )
    src_ident = LogicalIdentity.derive(EntityKind.SOURCE_FILE, target_snap, {"path": src_rel})
    sb.add_entity(
        EntityRecord(
            src_ident,
            src_rel,
            src_rel,
            "service",
            {"language": "cpp", "lines": src_lines},
            _loc("src_service"),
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
        {"job": "job_target_catalog", "producer": "catalog"},
        (),
        "source-main",
    )

    obs_fp = index_fingerprint(
        name="observations",
        target_snapshot=target_snap,
        producer_artifacts=[{"sha256": "3" * 64}],
        tool_identity={"tool": "semgrep-fixture"},
        parser_identity="p/1",
        normalizer_identity="n/1",
        mapping_identity="m/1",
    )
    obs_db = run_root / "data" / "indices" / "observations" / "obs-main.sqlite"
    ob = IndexBuilder(
        obs_db,
        name="observations",
        fingerprint=obs_fp,
        target_snapshot=target_snap,
        shard_id="obs-main",
    )
    obs_ident = LogicalIdentity.derive(
        EntityKind.TOOL_OBSERVATION, target_snap, {"path": src_rel, "rule": "cpp.cmdi"}
    )
    comp_ident = LogicalIdentity.derive(EntityKind.PACKAGE, target_snap, {"component": "svc"})
    ob.add_entity(
        EntityRecord(
            comp_ident,
            "svc",
            "svc",
            "first-party service component",
            {"first_party": True, "component_id": comp_ident.value, "build_unit_id": "svc"},
            _loc("pkg_svc"),
        )
    )
    ob.add_entity(
        EntityRecord(
            obs_ident,
            "cpp.cmdi",
            "cpp.cmdi",
            "command injection sink",
            {
                "producer": "semgrep",
                "lead_family": "sast",
                "rule_id": "cpp.cmdi",
                "severity": "high",
                "cwe": ["CWE-78"],
                "message": "Potential command injection in exec_raw",
            },
            _loc("obs_cmdi"),
        )
    )
    ob.add_coverage("observations:obs-main", "complete")
    obs_sha = ob.build()
    obs_shard = IndexIdentity(
        "observations",
        "appsec-review/retrieval-index/2",
        obs_sha,
        obs_fp,
        obs_db.relative_to(run_root).as_posix(),
        {"job": "job_evidence_collection", "producer": "semgrep"},
        (),
        "obs-main",
    )

    manifest_path = run_root / "data" / "index-manifest.json"
    write_manifest(
        manifest_path,
        run_id=run_id,
        target_snapshot=target_snap,
        target_root=target_root,
        indexes=[graph_shard, source_shard, obs_shard],
    )
    return {
        "target_snap": target_snap,
        "manifest_path": manifest_path,
        "manifest_sha256": file_sha256(manifest_path),
        "src_rel": src_rel,
        "src_sha": src_sha,
        "src_id": src_ident.value,
        "sym_id": sym_ident.value,
        "entry_id": entry_ident.value,
        "sink_id": sink_ident.value,
        "obs_id": obs_ident.value,
        "comp_id": comp_ident.value,
        "shards": [graph_shard, source_shard, obs_shard],
    }


def _seed_upstream_gather_and_index(
    runner: JobRunner,
    run_id: str,
    target_root: Path,
    idx_info: Mapping[str, Any],
) -> None:
    """Publish minimal sealed validation_snapshot and index_manifest producer attempts."""
    run_root = runner.runs.resolve(run_id)

    def _index_handler(ctx: Any) -> dict[str, Any]:
        dest = ctx.output_file(REVIEW_INDEX_MANIFEST, "index-manifest.json")
        write_manifest(
            dest,
            run_id=run_id,
            target_snapshot=idx_info["target_snap"],
            target_root=target_root,
            indexes=list(idx_info["shards"]),
        )
        snap_doc = {
            "schema": SNAPSHOT_SCHEMA,
            "run_id": run_id,
            "target_root": str(target_root.resolve()),
            "target_snapshot": idx_info["target_snap"],
            "resolved_config_sha256": runner.config.resolved_sha256,
            "swift_enabled": False,
            "gather_job_id": "job_review_data_indexing",
            "files": [
                {
                    "path": idx_info["src_rel"],
                    "sha256": idx_info["src_sha"],
                    "size_bytes": (target_root / idx_info["src_rel"]).stat().st_size,
                }
            ],
            "target_files": [idx_info["src_rel"]],
            "shards": [],
            "manifests": [],
            "handoffs": [],
        }
        ctx.write_json(VALIDATION_SNAPSHOT, "validation-snapshot.json", snap_doc)
        return {"schema": "appsec-review/index/1", "terminal_status": "SUCCEEDED", "gaps": []}

    index_job = Job(
        "job_review_data_indexing",
        "review_data_indexing",
        _index_handler,
        produces=(REVIEW_INDEX_MANIFEST, VALIDATION_SNAPSHOT),
        consumes=(),
        target_access=TargetAccess.CHECKOUT,
        schema_identity="appsec-review/index/1",
    )
    c2 = runner.begin_attempt(
        index_job,
        run_id=run_id,
        target_root=target_root,
        source_fingerprint=idx_info["target_snap"],
    )
    runner.execute_handler_attempt(index_job, c2, oom_guard=False)
    assert (run_root / "jobs" / "job_review_data_indexing" / "default" / "current").exists()


# ---------------------------------------------------------------------------
# 1. ANOM-011: Strip per-citation coverage_gaps + 256 KiB byte ceilings
# ---------------------------------------------------------------------------


def test_citation_strips_raw_coverage_gaps_and_enforces_256kib_ceilings() -> None:
    huge_gaps = [f"analysis_gap_{idx % 12}:unindexed_symbol_{idx:05d}_" + ("x" * 90) for idx in range(6869)]
    assert len(json.dumps(huge_gaps).encode("utf-8")) > 700_000

    eids = [f"asr:guard_fact:{str(i).zfill(64)}" for i in range(1, 4)]

    class _FakeCore:
        scanner_blind = False
        indexes = {"graph": (), "source": ()}

        def resolve_identities(self, requested: list[str]) -> dict[str, Any]:
            out: dict[str, Any] = {}
            for eid in requested:
                out[eid] = {
                    "status": "ok",
                    "indexes": [{"name": "graph", "shard_id": "g1", "sha256": "1" * 64}],
                    "index_manifest": {"sha256": "2" * 64},
                    "coverage_gaps": list(huge_gaps),
                    "truncated": False,
                    "results": [
                        {
                            "identity": eid,
                            "kind": "guard_fact",
                            "name": f"guard_{eid[-4:]}",
                            "index": "graph",
                            "shard_id": "g1",
                            "location": {"path": "src/auth.cpp", "start_line": 42, "end_line": 45},
                            "payload": {"guard_polarity": "enforcing"},
                        }
                    ],
                }
            return out

    outcome = ef.fulfill_evidence_requests(
        _FakeCore(),
        eids,
        [
            {
                "obligation_id": "ob-1",
                "claim_id": "claim-" + "a" * 64,
                "predicate": "missing_or_ineffective_guard",
                "requested_kind": "guard_fact",
                "anchors": eids,
                "question": "Verify guard in src/auth.cpp:42",
            }
        ],
    )
    assert outcome.fulfilled_count == 1
    assert len(outcome.fulfilled_items) == 1
    item = outcome.fulfilled_items[0]
    assert len(item["resolved_citations"]) == 3
    for cit in item["resolved_citations"]:
        assert "coverage_gaps" not in cit

    summary = item.get("coverage_gaps_summary")
    assert isinstance(summary, Mapping)
    assert summary["count"] == 6869 * 3
    assert len(canonical_json(summary)) <= 512
    assert len(canonical_json(outcome.fulfilled_items)) < 8192

    # Legacy/oversized fulfilled_evidence (> 2 MB) is deterministically bounded <= 256 KiB.
    bloated_items = [
        {
            "obligation_id": f"ob-{idx}",
            "claim_id": "claim-" + "b" * 64,
            "predicate": "source_to_sink_reachability",
            "requested_kind": "dataflow",
            "question": "Q" * 500,
            "resolved_citations": [
                {
                    "entity_id": eids[0],
                    "summary": "S" * 400,
                    "coverage_gaps": huge_gaps[:1500],
                }
                for _ in range(3)
            ],
        }
        for idx in range(400)
    ]
    bounded_fe = _bound_fulfilled_evidence(bloated_items)
    assert len(canonical_json(bounded_fe)) <= MAX_FULFILLED_EVIDENCE_BYTES
    assert all(
        "coverage_gaps" not in cit
        for entry in bounded_fe
        for cit in entry.get("resolved_citations", ())
    )

    # Oversized routed PackageView (> 1 MB) is deterministically bounded <= 256 KiB.
    oversized_view_doc = {
        "schema": "appsec-review/package-view/1",
        "package_id": "hunt-" + "c" * 64,
        "kind": "hunt",
        "scope_additions": [
            {"label": f"E{i}", "ref": f"asr:symbol:{i:064x}", "name": "fn_" + ("z" * 300)}
            for i in range(2500)
        ],
        "files": [{"path": f"src/f_{i}.cpp", "text": "code_line();" * 200} for i in range(400)],
    }
    pview = SimpleNamespace(document=oversized_view_doc)
    routed_doc = _routed(pview, {"stack": "cpp_native_service"}, "memory_safety")  # type: ignore[arg-type]
    assert len(canonical_json(routed_doc)) <= MAX_ROUTED_VIEW_BYTES
    assert routed_doc["view_truncated"] is True
    assert routed_doc["persona"] == "memory_safety"
    assert len(canonical_json(_bound_routed_view(oversized_view_doc))) <= MAX_ROUTED_VIEW_BYTES


# ---------------------------------------------------------------------------
# 2. BN-16, BN-17, BN-18, BN-19: Pools, _seal obligations, spool requeue, slots
# ---------------------------------------------------------------------------


def test_worker_pool_exits_before_finalize_and_seal_reuses_terminal_obligations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import appsec_review.inference as inf_mod

    events: list[str] = []
    pool_states_during_finalize: list[tuple[Any, Any, Any]] = []

    def _fake_shutdown() -> None:
        events.append("copilot_pool_shutdown")

    monkeypatch.setattr(inf_mod, "shutdown_copilot_worker_pool", _fake_shutdown, raising=False)

    orig_finalize = teams_mod._finalize_streaming_package

    def _spy_finalize(pkg_state: Any, transitions: Any) -> None:
        c = pkg_state.ctx
        pool_states_during_finalize.append((c._red_pool, c._review_pool, c._judge_pool))
        events.append(f"finalize:{pkg_state.work.package_id}")
        orig_finalize(pkg_state, transitions)

    monkeypatch.setattr(teams_mod, "_finalize_streaming_package", _spy_finalize)
    monkeypatch.setattr(
        teams_mod,
        "_on_streaming_discovery",
        lambda coord, ps, handle: events.append(f"discover:{ps.work.package_id}"),
    )

    raw_toml = toml_document(REPO_ROOT / "appsec-review.toml")
    settings = parse_inference_review_settings(raw_toml["jobs"]["job_inference_security_review"]["settings"])
    sem = CrossLaneTeamSemaphore.for_run(tmp_path / "run", 3, attempt_root=tmp_path / "att", poll_seconds=0.01)
    pkg_doc = {
        "schema": "appsec-review/review-package/7",
        "kind": "hunt",
        "lane": "hunt",
        "package_id": "hunt-" + "1" * 64,
        "lead_menu": [],
        "retrieval": {"entity_ids": []},
    }
    work = PackageWork(
        package_id=pkg_doc["package_id"],
        lane=Lane.HUNT,
        sha256=sha256_hex(pkg_doc),
        document=pkg_doc,
        unit_key="u1",
        rank=(0, pkg_doc["package_id"]),
        basis="b" * 64,
        entities=(),
    )
    fake_ctx = SimpleNamespace(
        settings=settings,
        semaphore=sem,
        budget=SimpleNamespace(
            cell_launch_allowed=lambda: True,
            usage_exhausted=lambda: None,
        ),
        _red_pool=None,
        _review_pool=None,
        _judge_pool=None,
        _abort_event=None,
        _aborted=False,
    )

    results = _run_packages_streaming(
        fake_ctx,  # type: ignore[arg-type]
        Lane.HUNT,
        [work],
        launches=1,
        spool_root=tmp_path / "spool",
    )
    assert len(results) == 1
    assert events.index("discover:" + work.package_id) < events.index("copilot_pool_shutdown")
    assert events.index("copilot_pool_shutdown") < events.index("finalize:" + work.package_id)
    assert pool_states_during_finalize == [(None, None, None)]

    # Verify _seal reuses terminal obligations without invoking _reconcile_team again.
    claim_id = "claim-" + "2" * 64
    cell_id = "cell-" + "3" * 64
    req_id = "evreq-" + "4" * 64
    ob_id = "evob-" + "5" * 64
    team = TeamResult(package_id=work.package_id, lane=Lane.HUNT, unit_key="u1", launched=True)
    team.cells.append(
        CellRecord(
            cell_id=cell_id,
            lane=Lane.HUNT,
            package_id=work.package_id,
            role=Role.HYPOTHESIS_HUNTER,
            persona="memory_safety",
            stack_profile="cpp_native_service",
            task="sink_to_source",
            claim_id=None,
            status=CellStatus.SUCCEEDED,
            attempts=1,
        )
    )
    team.capabilities.append({"cell_id": cell_id, "role": Role.HYPOTHESIS_HUNTER.value, "round": 0})
    team.claims.append(
        Claim(
            claim_id=claim_id,
            lane=Lane.HUNT,
            package_id=work.package_id,
            affected_entities=("asr:symbol:" + "6" * 64,),
            weakness_cwe="CWE-78",
            security_predicate=SecurityPredicate.COMMAND_INJECTION,
            preconditions=(),
            statement="test claim",
            origin_cell_ids=(cell_id,),
        )
    )
    team.requests.append(
        {
            "request_id": req_id,
            "claim_id": claim_id,
            "predicate": Predicate.MISSING_OR_INEFFECTIVE_GUARD.value,
            "requested_kind": "guard_fact",
            "origin_cell_id": cell_id,
            "round": 0,
            "anchors": ("asr:symbol:" + "6" * 64,),
            "question": "check guard",
        }
    )
    # Precompute terminal obligations once, then verify _seal reuses them without calling _reconcile_team again.
    team.obligations = teams_mod._reconcile_team(None, team, current_round=0, terminal=True)
    assert len(team.obligations) == 1
    team.terminal_obligations_reconciled = True

    def _forbid_reconcile(*_a: Any, **_kw: Any) -> Any:
        pytest.fail("_seal should reuse terminal team.obligations instead of calling _reconcile_team")

    monkeypatch.setattr(teams_mod, "_reconcile_team", _forbid_reconcile)
    sealed = _seal(
        None,
        Lane.HUNT,
        [team],
        {Lane.LEAD: 0, Lane.HUNT: 1},
        tmp_path / "seal-ledger.jsonl",
        "hunt_review.teams",
    )
    assert sealed["counts"]["claims"] == 1


@pytest.mark.parametrize("case", ["no request", "request", "no core to be had"])
def test_a_failed_lane_looks_up_open_requests_with_a_new_core_only(tmp_path, monkeypatch, case) -> None:
    class Core:
        def __init__(self, closed: bool) -> None:
            self.closed, self.asked = closed, 0

        def find(self, **_query: Any) -> dict[str, Any]:
            assert not self.closed, "the core of the failed lane is closed"
            self.asked += 1
            return {"status": "ok", "results": []}

        trace = find

    symbol, claim_id, cell_id = "asr:symbol:" + "6" * 64, "claim-" + "2" * 64, "cell-" + "3" * 64
    work = PackageWork(package_id="hunt-" + "1" * 64, lane=Lane.HUNT, sha256="a" * 64,
                       document={"retrieval": {"entity_ids": [symbol]}}, unit_key="u1", rank=(0, "1"), basis="b" * 64,
                       entities=(symbol,))
    team = TeamResult(package_id=work.package_id, lane=Lane.HUNT, unit_key="u1", launched=True)
    team.cells.append(CellRecord(cell_id=cell_id, lane=Lane.HUNT, package_id=work.package_id,
                                 role=Role.HYPOTHESIS_HUNTER, persona="memory_safety", stack_profile="cpp_native_service",
                                 task="sink_to_source", claim_id=None, status=CellStatus.SUCCEEDED, attempts=1))
    team.capabilities.append({"cell_id": cell_id, "role": Role.HYPOTHESIS_HUNTER.value, "round": 0})
    team.claims.append(Claim(claim_id=claim_id, lane=Lane.HUNT, package_id=work.package_id, affected_entities=(symbol,),
                             weakness_cwe="CWE-78", security_predicate=SecurityPredicate.COMMAND_INJECTION,
                             preconditions=(), statement="test claim", origin_cell_ids=(cell_id,)))
    if case != "no request":
        team.requests.append({"request_id": "evreq-" + "4" * 64, "claim_id": claim_id,
                              "predicate": Predicate.MISSING_OR_INEFFECTIVE_GUARD.value, "requested_kind": "guard_fact",
                              "origin_cell_id": cell_id, "round": 0, "anchors": (symbol,), "question": "check guard"})
    monkeypatch.setattr(teams_mod, "harvest_settled_spool_claims", lambda *_a, **_kw: ({work.package_id: team}, 1))
    settings = parse_inference_review_settings(
        toml_document(REPO_ROOT / "appsec-review.toml")["jobs"]["job_inference_security_review"]["settings"])
    ctx, opened = SimpleNamespace(core=Core(closed=True), settings=settings, rule_predicates={}), []

    def reopen() -> Core:
        opened.append(Core(closed=False))
        if case == "no core to be had":
            raise OSError(24, "Too many open files")
        return opened[-1]

    document = lane_failure(Lane.HUNT, [work], "OSError", tmp_path / "ledger.jsonl", "hunt_review.teams",
                            ctx=ctx, reopen_core=reopen)
    assert document["counts"]["claims"] == document["salvaged_claims"] == 1
    assert len(opened) == (case != "no request")
    assert bool(opened and opened[0].asked) == (case == "request")
    reasons = [gap.reason for gap in project(merge_shards([tmp_path / "ledger.jsonl"]).events).gaps]
    assert (case == "no core to be had") == any("evidence requests not looked up" in reason for reason in reasons)


def test_spool_requeues_orphans_and_writes_lane_completed_on_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spool_dir = tmp_path / "hunt-handoff-spool"
    spool = AtomicMaildirSpool(spool_dir, fsync=False)
    r1 = spool.publish("analysis", {"kind": "reanalysis", "claim_id": "c1"}, priority=0)
    c1 = spool.claim_by_ref(r1, worker_id="crashed-worker-1")
    assert c1 is not None and c1.claimed_path.is_file()

    r2 = spool.publish("judging", {"kind": "judge_settle", "claim_id": "c2"}, priority=0)
    c2 = spool.claim_by_ref(r2, worker_id="crashed-worker-2")
    assert c2 is not None and c2.claimed_path.is_file()

    # Simulate an already-completed duplicate left behind in analysis_claimed
    r3 = spool.publish("analysis", {"kind": "discovery", "package_id": "p3"}, priority=1)
    c3 = spool.claim_by_ref(r3, worker_id="done-worker")
    assert c3 is not None
    dup_claimed = (spool_dir / "analysis_claimed" / f"{r3.ticket_name}.stale-worker")
    dup_claimed.write_text(c3.claimed_path.read_text(encoding="utf-8"), encoding="utf-8")
    spool.complete(c3)
    (spool_dir / "staging" / "partial.tmp").write_text("{broken", encoding="utf-8")

    reopened = _open_maildir_spool(spool_dir)
    assert list((spool_dir / "analysis_claimed").iterdir()) == []
    assert list((spool_dir / "judging_claimed").iterdir()) == []
    assert list((spool_dir / "staging").iterdir()) == []
    assert (spool_dir / "analysis_inbox" / r1.ticket_name).is_file()
    assert (spool_dir / "judging_inbox" / r2.ticket_name).is_file()
    assert not (spool_dir / "analysis_inbox" / r3.ticket_name).exists()
    assert requeue_orphaned_claimed_tickets(reopened) == 0

    # Verify _run_lane_scoped writes lane_<lane>_completed.json in finally even on degraded crash.
    raw_toml = toml_document(REPO_ROOT / "appsec-review.toml")
    settings = parse_inference_review_settings(raw_toml["jobs"]["job_inference_security_review"]["settings"])
    att_root = tmp_path / "attempt_0001"
    signal_dir = att_root / "lanes"
    signal_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(teams_mod, "_run_packages_streaming", lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("boom")))
    ctx = SimpleNamespace(
        settings=settings,
        attempt_root=att_root,
        semaphore=None,
        cross_lane_seeds=None,
    )
    with pytest.raises(RuntimeError, match="boom"):
        _run_lane_scoped(
            ctx,  # type: ignore[arg-type]
            Lane.HUNT,
            [],
            other_lane_count=0,
            ledger_path=att_root / "teams" / "hunt_review" / "ledger.jsonl",
            stream="hunt_review.teams",
            signal_dir=signal_dir,
        )
    marker = lane_completed_marker_path(att_root, Lane.HUNT)
    assert marker.is_file()
    assert json.loads(marker.read_text(encoding="utf-8"))["status"] == "FAILED"


def test_reduced_concurrency_hunt_locks_own_upper_partition_without_lead_collision(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_root = tmp_path / "run"
    att_root = run_root / "jobs" / "job_inference_security_review" / "default" / "attempt_0001"

    monkeypatch.delenv("APPSEC_REVIEW_REDUCED_CONCURRENCY", raising=False)
    lead_sem = CrossLaneTeamSemaphore.for_run(run_root, 7, attempt_root=att_root, poll_seconds=0.01)
    held_lead = []
    try:
        for _ in range(4):
            cm = lead_sem.acquire(Lane.LEAD, wait_seconds=0.1)
            slot_obj = cm.__enter__()
            held_lead.append(cm)
            assert slot_obj.slot in {0, 1, 2, 3}

        # Now start reduced-concurrency hunt_review in the same run_root while lead holds team-00..03!
        monkeypatch.setenv("APPSEC_REVIEW_REDUCED_CONCURRENCY", "1")
        hunt_sem = CrossLaneTeamSemaphore.for_run(run_root, 7, attempt_root=att_root, poll_seconds=0.01)
        assert hunt_sem.base_slots == 1 and hunt_sem.boosted_slots == 2
        assert hunt_sem.candidate_slots(Lane.HUNT) == (1,)
        assert hunt_sem.lock_slots(Lane.HUNT) == (7,)

        with hunt_sem.acquire(Lane.HUNT, wait_seconds=0.1) as hunt_slot:
            assert hunt_slot.slot == 7
            assert hunt_slot.path.name == "team-07.lock"
    finally:
        for cm in reversed(held_lead):
            cm.__exit__(None, None, None)


# ---------------------------------------------------------------------------
# 3A. Layer A: ISR lane-scoped salvage harvests settled_done/*.json & runs merge/publish
# ---------------------------------------------------------------------------


def test_isr_lane_retry_exhaustion_salvages_settled_spool_claims_and_runs_downstream_stages(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import re as _re

    cfg = _load_test_config(tmp_path)
    base_isr_cfg = cfg.job("job_inference_security_review")
    fast_isr_settings = replace(
        base_isr_cfg.typed_settings,
        hunting=replace(base_isr_cfg.typed_settings.hunting, enabled=False),
        triage=replace(base_isr_cfg.typed_settings.triage, enabled=False),
        teams=replace(base_isr_cfg.typed_settings.teams, review_teams=2),
    )
    cfg = replace(
        cfg,
        jobs={
            **dict(cfg.jobs),
            # The fixture has a C++ file but no CodeQL result.
            "job_inference_security_review": replace(
                base_isr_cfg, typed_settings=fast_isr_settings,
                vetting=replace(base_isr_cfg.vetting, allow_missing_reachability=True)),
        },
    )
    run_id = "2026-12-17-0101"
    run_root = cfg.runtime.runs_dir / run_id
    target_root = tmp_path / "target"
    idx_info = _build_minimal_index_scope(run_root, run_id, target_root)

    runner = JobRunner(cfg, oom_guard=False)
    _seed_upstream_gather_and_index(runner, run_id, target_root, idx_info)

    def _extract_first_entity_label(obj: Any) -> str:
        import re as _re

        raw = json.dumps(obj, sort_keys=True, default=str)
        matches = _re.findall(r'"([EFGS][1-9][0-9]{0,2})"', raw)
        return matches[0] if matches else "F1"

    def _fake_infer(req: Any, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        schema = str(getattr(req, "schema", ""))
        if schema == "appsec-review/lead-severity-triage-batch/1":
            return ModelResult({"schema": schema, "assessments": []}, input_tokens=10, output_tokens=10)
        if schema == "appsec-review/hunt-campaign-plan/1":
            return ModelResult({"schema": schema, "areas": []}, input_tokens=10, output_tokens=10)
        if schema == "appsec-review/pre-vetting-score-result/1":
            return ModelResult({"schema": schema, "items": [
                {"issue_id": item["issue_id"], "lines": [], "reason": "The fixture sends every claim to vetting.",
                 "severity": "high", "ceiling": None, "depends_on": None}
                for item in req.task_input["issues"]]}, input_tokens=10, output_tokens=10)

        role_val = str(getattr(req, "role", ""))
        t_in = getattr(req, "task_input", {}) or {}
        if role_val == Role.HYPOTHESIS_HUNTER.value:
            primary_lbl = _extract_first_entity_label(t_in)
            return ModelResult(
                {
                    "schema": TURN_SCHEMA,
                    "action": "final",
                    "result": {
                        "schema": "appsec-review/red-compact/1",
                        "claims": [
                            {
                                "id": local_id,
                                "leads": [],
                                "cwe": cwe,
                                "security_predicate": predicate,
                                "statement": statement,
                                "affected": [primary_lbl],
                                "support": {
                                    "affected_construct": [primary_lbl],
                                    "attacker_input_control": [primary_lbl],
                                    "source_to_sink_reachability": [primary_lbl],
                                    "missing_or_ineffective_guard": [primary_lbl],
                                    "security_impact": [primary_lbl],
                                },
                            }
                            for local_id, cwe, predicate, statement in (
                                ("cmdi-1", "CWE-78", "command_injection", "Salvaged spooled command injection claim"),
                                ("path-1", "CWE-22", "path_traversal", "Path traversal claim of the same hunter"),
                            )
                        ],
                    },
                },
                input_tokens=10,
                output_tokens=10,
            )
        if role_val == Role.RED_TEAM_ANALYST.value:
            pkg_doc = t_in.get("package") if isinstance(t_in, Mapping) else {}
            lead_menu = pkg_doc.get("lead_menu", ()) if isinstance(pkg_doc, Mapping) else ()
            lead_lbls = [
                str(entry.get("label") or entry.get("lead"))
                for entry in lead_menu
                if isinstance(entry, Mapping) and (entry.get("label") or entry.get("lead"))
            ]
            if not lead_lbls:
                lead_lbls = _re.findall(r'"(L[1-9][0-9]{0,2})"', json.dumps(t_in, default=str))
            return ModelResult(
                {
                    "schema": TURN_SCHEMA,
                    "action": "final",
                    "result": {
                        "schema": "appsec-review/red-compact/1",
                        "claims": [],
                        "no_claim": [
                            {"lead": lbl, "why": "not exploitable in fixture"}
                            for lbl in sorted(set(lead_lbls))
                        ],
                    },
                },
                input_tokens=10,
                output_tokens=10,
            )
        if role_val == Role.BLUE_TEAM_REFUTER.value:
            return ModelResult(
                {
                    "schema": TURN_SCHEMA,
                    "action": "final",
                    "result": {
                        "schema": "appsec-review/blue-compact/1",
                        "stance": "unresolved",
                        "why": "no guard found",
                    },
                },
                input_tokens=10,
                output_tokens=10,
            )
        if role_val == Role.INDEPENDENT_VERIFIER.value:
            primary_lbl = _extract_first_entity_label(t_in)
            return ModelResult(
                {
                    "schema": TURN_SCHEMA,
                    "action": "final",
                    "result": {
                        "schema": "appsec-review/verifier-compact/1",
                        "disposition": "confirmed",
                        "per_predicate": {
                            pred: {"stance": "supports", "cites": [primary_lbl]}
                            for pred in (
                                "affected_construct",
                                "attacker_input_control",
                                "source_to_sink_reachability",
                                "missing_or_ineffective_guard",
                                "security_impact",
                            )
                        },
                        "why": "confirmed on fixture",
                    },
                },
                input_tokens=10,
                output_tokens=10,
            )
        return ModelResult(
            {
                "schema": TURN_SCHEMA,
                "action": "final",
                "result": {
                    "schema": "appsec-review/judge-result-compact/1",
                    "verdict": "unresolved",
                    "reason": "n/a",
                },
            },
            input_tokens=10,
            output_tokens=10,
        )

    isr_job = job_inference_security_review.build_job(infer=_fake_infer)
    claim = runner.begin_attempt(isr_job, run_id=run_id)
    attempt_root = run_root / str(claim["attempt_path"])

    # Execute pre-lane units + lead_review + club_verification normally
    for uid in (
        "scope.accept_manifest",
        "scope.assemble_scope",
        "triage.lead_severity",
        "packages.plan_hunt_campaign",
        "packages.assemble_lead_packages",
        "packages.assemble_hunt_packages",
        "lead_review.teams",
        "club_verification.verify_propositions",
    ):
        runner.execute_unit(isr_job, claim, uid, oom_guard=False)

    # Simulate abrupt SIGKILL (bypasses Python `except Exception:` in handler, just like OOM SIGKILL in 0002!)
    # right after the streaming pipeline writes settled_done/*.json to hunt-handoff-spool!
    class _SimulatedSigkill(BaseException):
        pass

    def _crash_after_spool_settle(pkg_state: Any, transitions: Any) -> None:
        if pkg_state.work.lane is Lane.HUNT:
            raise _SimulatedSigkill("abrupt worker SIGKILL after settled_done written")
        teams_mod._canonicalize_team_result(pkg_state)
        del transitions

    monkeypatch.setattr(teams_mod, "_finalize_streaming_package", _crash_after_spool_settle)

    fault = FaultRecord(
        fault_type="oom_sigkill",
        exit_code=-9,
        signal_name="SIGKILL",
        error_summary="isolated worker terminated with SIGKILL",
        cgroup_oom_kill_delta=1,
        cgroup_memory_current=1024,
        cgroup_memory_max=2048,
    )

    lost: list[dict[str, Any]] = []

    def _fake_oom_guard(fn: Any, **_kw: Any) -> GuardedExecutionOutcome:
        for _attempt in range(2):
            try:
                val = fn()
                return GuardedExecutionOutcome(degraded=False, value=val, attempt_count=1)
            except _SimulatedSigkill:
                continue
        # One claim of a package was still waiting for its judge when the worker died.
        spool = attempt_root / "teams/hunt_review/hunt-handoff-spool/settled_done"
        settled = {path: json.loads(path.read_text(encoding="utf-8"))["payload"] for path in sorted(spool.glob("*.json"))}
        lost.append(next(iter(settled.values())))
        for path, payload in settled.items():
            if payload["claim_id"] == lost[0]["claim_id"]:
                path.unlink()
        return GuardedExecutionOutcome(
            degraded=True, value=None, attempt_count=2, first_fault=fault, second_fault=fault
        )

    monkeypatch.setattr(oom_guard, "execute_with_oom_guard", _fake_oom_guard)

    guarded_runner = JobRunner(cfg, oom_guard=True)
    hunt_out = guarded_runner.execute_unit(isr_job, claim, "hunt_review.teams", oom_guard=True)
    assert hunt_out["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert "degraded_after_retry_fault" not in hunt_out
    assert hunt_out["salvaged_claims"] >= 1
    lane = json.loads((run_root / hunt_out["artifact"]["path"]).read_text(encoding="utf-8"))
    [unsettled] = lost
    unsettled_id, package_id = unsettled["claim_id"], unsettled["package_id"]
    named = [row for row in lane["proposal_audit"]["items"] if unsettled_id in str(row["reason"])]
    assert named and {(row["claim_id"], row["decision"]) for row in named} == {(None, "set_aside")}
    assert any(row["package_id"] == package_id and row["claim_id"] for row in lane["proposal_audit"]["items"])
    assert unsettled_id not in lane["proposals"]
    granted = [with_entities(row, lane["entity_sets"]) for row in lane["capabilities"] if "schema" in row]
    assert granted and all(CellCapability.from_json(row).entities for row in granted)
    assert lane_completed_marker_path(attempt_root, Lane.HUNT).is_file()

    # Run all remaining fan-in & publication units WITHOUT oom_guard short-circuiting!
    for uid in (
        "merge.claims",
        "adjudicate.apply_policy",
        "scoring.score_claims",
        "attack_chains.compose_candidates",
        "attack_chains.refute_edges",
        "attack_chains.verify_weakest_links",
        "completeness.audit",
        "publication.publish_claim_ledger",
        "publication.compare_approved_questions",
        "publication.publish_handoff",
    ):
        u_out = runner.execute_unit(isr_job, claim, uid, oom_guard=False)
        assert not u_out.get("degraded_after_retry_fault"), uid

    final_outcome = runner.finalize_attempt(isr_job, claim, oom_guard=False)
    assert final_outcome["status"]["terminal_status"] == ProducerStatus.COMPLETED_WITH_GAPS.value
    assert not final_outcome["result"].get("degraded_after_retry_fault")

    verified = load_accepted_review(
        run_root,
        SchemaSet(REPO_ROOT / SCHEMA_DIRECTORY),
        max_packages=100,
        include_decision_audit=True,
    )
    assert verified.degraded_after_retry_fault is False
    assert verified.document["accounting"]["claims_total"] >= 1
    recorded_gaps = list(iter_instance_gaps(attempt_root))
    assert any("hunt_review.teams" in g.reason for g in recorded_gaps)
    ledger_gaps = project(merge_shards([run_root / lane["ledger_shard"]["path"]]).events).gaps
    assert any(gap.subject_id == package_id and unsettled_id in gap.reason for gap in ledger_gaps)


# ---------------------------------------------------------------------------
# 3B. Layer B: Cross-Job Degraded Handoff Contract & Fail-Closed Corruption Guard
# ---------------------------------------------------------------------------


def test_cross_job_degraded_review_handoff_completes_all_five_downstream_jobs_with_gaps(
    tmp_path: Path,
) -> None:
    cfg = _load_test_config(tmp_path)
    run_id = "2026-12-17-0102"
    run_root = cfg.runtime.runs_dir / run_id
    target_root = tmp_path / "target"
    idx_info = _build_minimal_index_scope(run_root, run_id, target_root)

    runner = JobRunner(cfg, oom_guard=False)
    _seed_upstream_gather_and_index(runner, run_id, target_root, idx_info)

    # Seal job_inference_security_review via _seal_degraded_attempt (simulating publish_handoff retry fault)
    isr_job = job_inference_security_review.build_job()
    isr_claim = runner.begin_attempt(isr_job, run_id=run_id)
    isr_ctx = runner._context(isr_job, isr_claim)
    fault = FaultRecord(
        fault_type="oom_sigkill",
        exit_code=-9,
        signal_name="SIGKILL",
        error_summary="publish_handoff OOM SIGKILL",
        cgroup_oom_kill_delta=1,
        cgroup_memory_current=100,
        cgroup_memory_max=100,
    )
    gap_rec = oom_guard.build_retry_fault_gap(
        job_id=isr_job.job_id,
        unit_id="publication.publish_handoff",
        first_fault=fault,
        second_fault=fault,
    )
    degraded_isr = runner._seal_degraded_attempt(
        isr_job,
        isr_ctx,
        isr_claim,
        {"schema": isr_job.schema_identity, "outputs": {}},
        degraded_units=("publication.publish_handoff",),
        extra_gaps=(gap_rec,),
    )
    assert degraded_isr["status"]["terminal_status"] == ProducerStatus.COMPLETED_WITH_GAPS.value
    pub_unit = degraded_isr["result"]["outputs"]["publication.publish_handoff"]
    assert pub_unit["schema"] == DEGRADED_REVIEW_HANDOFF_SCHEMA
    assert pub_unit["degraded_after_retry_fault"] is True

    # Run all 5 downstream jobs end-to-end and verify each finishes COMPLETED_WITH_GAPS with valid outputs!
    downstream_jobs = [
        job_poc_generation.build_job(repository_root=REPO_ROOT),
        job_remediation_planning.build_job(repository_root=REPO_ROOT),
        job_remediation_validation.build_job(repository_root=REPO_ROOT),
        job_dossier_publication.build_job(repository_root=REPO_ROOT),
        job_final_publication_gate.build_job(repository_root=REPO_ROOT),
    ]
    for djob in downstream_jobs:
        dclaim = runner.begin_attempt(djob, run_id=run_id)
        for u in djob.units:
            runner.execute_unit(djob, dclaim, u.unit_id, oom_guard=False)
        d_outcome = runner.finalize_attempt(djob, dclaim, oom_guard=False)
        assert d_outcome["status"]["terminal_status"] == ProducerStatus.COMPLETED_WITH_GAPS.value, djob.job_id
        assert d_outcome["status"]["gap_count"] >= 1, djob.job_id

    # Verify load_accepted_gate validates the final-publication-gate.json schema & snapshot bindings!
    gate_schemas = SchemaSet(REPO_ROOT / "docs" / "schemas" / "final-report")
    _accepted_gate, gate_doc = load_accepted_gate(run_root, gate_schemas)
    assert gate_doc["status"] == "PUBLISHABLE_WITH_LIMITATIONS"
    assert gate_doc["review"]["status"] == "DEGRADED"
    assert gate_doc["package_counts"]["total"] == 0
    lim_ids = {item["limitation_id"] for item in gate_doc["limitations"]}
    assert {"review_degraded", "decision_audit_unavailable"} <= lim_ids


def test_corrupted_non_degraded_review_handoff_still_raises_integrity_error(tmp_path: Path) -> None:
    cfg = _load_test_config(tmp_path)
    run_id = "2026-12-17-0103"
    run_root = cfg.runtime.runs_dir / run_id
    target_root = tmp_path / "target"
    idx_info = _build_minimal_index_scope(run_root, run_id, target_root)

    runner = JobRunner(cfg, oom_guard=False)
    _seed_upstream_gather_and_index(runner, run_id, target_root, idx_info)

    # Publish a non-degraded ISR result missing the artifact reference -> MUST raise IntegrityError!
    def _corrupt_unit(_u: Any) -> dict[str, Any]:
        return {
            "schema": "appsec-review/inference-security-review/1",
            "artifact": None,
            "gaps": [],
            "terminal_status": "SUCCEEDED",
        }

    fake_isr = Job(
        "job_inference_security_review",
        "inference_security_review",
        lambda _ctx: {},
        units=(Unit("publication.publish_handoff", _corrupt_unit),),
        produces=(),
        consumes=(),
        target_access=TargetAccess.ACCEPTED_EVIDENCE,
        schema_identity="appsec-review/inference-security-review/1",
    )
    c = runner.begin_attempt(fake_isr, run_id=run_id)
    runner.execute_unit(fake_isr, c, "publication.publish_handoff", oom_guard=False)
    runner.finalize_attempt(fake_isr, c, oom_guard=False)

    with pytest.raises(IntegrityError, match="accepted review handoff lacks a review handoff reference"):
        load_accepted_review(run_root, SchemaSet(REPO_ROOT / SCHEMA_DIRECTORY), max_packages=10)


# ---------------------------------------------------------------------------
# 4. ANOM-001, BN-14, ANOM-010: Ancestor cgroup min, 3-slot pool, models.fallback
# ---------------------------------------------------------------------------


def test_ancestor_cgroup_memory_ceiling_and_host_slice_warning(tmp_path: Path) -> None:
    cg_root = tmp_path / "cgroup"
    slice_dir = cg_root / "appsecreview.slice" / "appsecreview-services.slice"
    leaf_dir = slice_dir / "docker-container.scope"
    leaf_dir.mkdir(parents=True, exist_ok=True)

    # Leaf says 14 GiB, parent slice says 10 GiB -> min across ancestors must pick 10 GiB!
    (leaf_dir / "memory.current").write_text(str(6 * 1024**3) + "\n", encoding="utf-8")
    (leaf_dir / "memory.max").write_text(str(14 * 1024**3) + "\n", encoding="utf-8")
    (leaf_dir / "memory.events").write_text("oom 0\noom_kill 0\n", encoding="utf-8")
    (slice_dir / "memory.max").write_text(str(10 * 1024**3) + "\n", encoding="utf-8")
    (slice_dir / "memory.events").write_text("oom 1\noom_kill 2\n", encoding="utf-8")
    (cg_root / "memory.max").write_text("max\n", encoding="utf-8")

    proc_cg = tmp_path / "proc_cgroup"
    proc_cg.write_text(
        "0::/appsecreview.slice/appsecreview-services.slice/docker-container.scope\n",
        encoding="utf-8",
    )
    meminfo = tmp_path / "meminfo"
    meminfo.write_text("MemTotal:       33554432 kB\nMemAvailable:   16777216 kB\n", encoding="utf-8")

    snap = sample_memory_telemetry(
        cgroup_root=cg_root,
        meminfo_path=meminfo,
        proc_cgroup_path=proc_cg,
        env={},
    )
    assert snap.cgroup_memory_max == 10 * 1024**3
    assert snap.cgroup_oom_kill_count == 2

    # APPSEC_REVIEW_EFFECTIVE_MEMORY_MAX_BYTES caps further when lower (e.g. private container cgroupns)
    snap_env = sample_memory_telemetry(
        cgroup_root=cg_root,
        meminfo_path=meminfo,
        proc_cgroup_path=proc_cg,
        env={"APPSEC_REVIEW_EFFECTIVE_MEMORY_MAX_BYTES": str(8 * 1024**3)},
    )
    assert snap_env.cgroup_memory_max == 8 * 1024**3

    # Verify deploy/dagster/bin/host.py slice detection + warning when live slice < compose.yaml mem_limit (14g)
    host_ns = runpy.run_path(str(REPO_ROOT / "deploy" / "dagster" / "bin" / "host.py"))
    resolve_fn = host_ns["resolve_effective_memory_max_bytes"]
    eff_bytes, warning = resolve_fn(
        slice_paths=(slice_dir / "memory.max", cg_root / "appsecreview.slice" / "memory.max"),
        compose_path=REPO_ROOT / "deploy" / "dagster" / "compose.yaml",
        environ={},
    )
    assert eff_bytes == 10 * 1024**3
    assert warning is not None and "WARNING:" in warning and "14.00 GiB" in warning


def test_dagster_inference_teams_pool_raised_to_3_slots(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("APPSEC_REVIEW_REDUCED_CONCURRENCY", raising=False)
    from appsec_review.config.run_selection import configurations

    cfg = _load_test_config(tmp_path)
    assert cfg.dagster.pool_limits["inference_teams"] == 2
    orig_sha = cfg.resolved_sha256

    exec_cfgs = _ExecutorRunConfigurations(configurations(cfg))
    promoted = exec_cfgs.base
    assert promoted.dagster.pool_limits["inference_teams"] == MIN_PARALLEL_INFERENCE_TEAMS_POOL == 3
    assert cfg.resolved_sha256 == orig_sha

    settings = _executor_settings(promoted)
    pool_map = {row["value"]: row["limit"] for row in settings["tag_concurrency_limits"]}
    assert pool_map["inference_teams"] == 3

    # Explicit single-slot serialization (inference_teams = 1) stays 1
    single_cfg = replace(
        cfg,
        dagster=replace(cfg.dagster, pool_limits={**cfg.dagster.pool_limits, "inference_teams": 1}),
    )
    assert _ExecutorRunConfigurations(configurations(single_cfg)).base.dagster.pool_limits["inference_teams"] == 1

    # Persisted Dagster instance op-concurrency limit 2 is upgraded to 3
    updated_slots: list[tuple[str, int]] = []

    class _FakeELS:
        def get_pool_limits(self) -> list[Any]:
            return [SimpleNamespace(name="inference_teams", limit=2)]

        def set_concurrency_slots(self, name: str, limit: int) -> None:
            updated_slots.append((name, limit))

    _sync_instance_inference_teams_pool(SimpleNamespace(event_log_storage=_FakeELS()), cfg)
    assert updated_slots == [("inference_teams", 3)]


def test_independent_club_bridge_wires_models_fallback(tmp_path: Path) -> None:
    cfg = _load_test_config(tmp_path)
    run_id = "2026-12-17-0104"
    run_root = cfg.runtime.runs_dir / run_id
    target_root = tmp_path / "target"
    idx_info = _build_minimal_index_scope(run_root, run_id, target_root)

    runner = JobRunner(cfg, oom_guard=False)
    _seed_upstream_gather_and_index(runner, run_id, target_root, idx_info)

    # Seed accepted job_independent_review_club handoff with 1 proposition originated by gemini-4-neon
    prop_id = "prp_" + "a1b2c3d4e5f6" * 2
    prop_claim_id = make_id(
        "claim",
        3,
        {
            "affected_entities": [idx_info["sink_id"]],
            "weakness_cwe": "CWE-78",
            "security_predicate": "command_injection",
            "preconditions": [],
        },
    )

    def _club_handler(ctx: Any) -> dict[str, Any]:
        from appsec_review.jobs.artifacts import (
            AUTONOMOUS_FOLLOWUP_LEDGER,
            CLUB_ACCOUNTING_AND_METRICS,
            CLUB_BOARD_AND_COVERAGE,
            VERIFIER_HANDOFFS,
        )
        from appsec_review.review.independent_club import (
            CHALLENGE_SCHEMA,
            METRICS_SCHEMA,
            OBSERVATION_SCHEMA,
            PROPOSITION_HANDOFF_SCHEMA,
            TIMELINE_SCHEMA,
        )
        from appsec_review.review.scope import IndexSelection

        prod_pairs = (("job_code_graph_index", "graph"), ("job_target_catalog", "source"))
        sel = IndexSelection(producer_indexes=prod_pairs, custody_outputs=())
        read_view_sha = sel.view_identity(idx_info["manifest_sha256"])

        board_doc = {
            "schema": BOARD_SCHEMA,
            "run_id": run_id,
            "sast_blind": True,
            "read_view_sha256": read_view_sha,
            "index_selection": {
                "producer_indexes": [list(p) for p in prod_pairs],
                "custody_outputs": [],
            },
            "board_items": [
                {
                    "area_id": "area_svc",
                    "component_id": idx_info["comp_id"],
                    "source_paths": [idx_info["src_rel"]],
                    "entity_ids": [idx_info["src_id"], idx_info["entry_id"], idx_info["sink_id"]],
                }
            ],
        }
        b_path = ctx.output_file(CLUB_BOARD_AND_COVERAGE, "board.json")
        atomic_json(b_path, board_doc)

        obs_path = ctx.output_file(CLUB_BOARD_AND_COVERAGE, "sealed-observations.json")
        atomic_json(obs_path, {"schema": OBSERVATION_SCHEMA, "run_id": run_id, "observations": []})

        blue_path = ctx.output_file(CLUB_BOARD_AND_COVERAGE, "blue-challenges.json")
        atomic_json(blue_path, {"schema": CHALLENGE_SCHEMA, "run_id": run_id, "challenges": []})

        f_path = ctx.output_file(AUTONOMOUS_FOLLOWUP_LEDGER, "followup-ledger.json")
        atomic_json(f_path, {"schema": FOLLOWUP_LEDGER_SCHEMA, "run_id": run_id, "items": []})

        a_path = ctx.output_file(CLUB_ACCOUNTING_AND_METRICS, "accounting.json")
        atomic_json(
            a_path,
            {
                "schema": COHORT_ACCOUNTING_SCHEMA,
                "run_id": run_id,
                "sast_blind": True,
                "leaked_sast_fields": [],
                "verifier_handoffs_emitted": 1,
            },
        )

        m_path = ctx.output_file(CLUB_ACCOUNTING_AND_METRICS, "metrics.json")
        atomic_json(m_path, {"schema": METRICS_SCHEMA, "run_id": run_id})

        t_path = ctx.output_file(CLUB_ACCOUNTING_AND_METRICS, "timeline.json")
        atomic_json(t_path, {"schema": TIMELINE_SCHEMA, "run_id": run_id, "events": []})

        vh_doc = {
            "schema": PROPOSITION_HANDOFF_SCHEMA,
            "run_id": run_id,
            "sast_blind": True,
            "propositions": [
                {
                    "proposition_id": prop_id,
                    "claim_id": prop_claim_id,
                    "area_id": "area_svc",
                    "component_id": idx_info["comp_id"],
                    "cwe_id": "CWE-78",
                    "security_predicate": "command_injection",
                    "neutral_predicate": "handle_packet passes untrusted input directly to exec_raw",
                    "affected_entities": [idx_info["sink_id"]],
                    "admitted_evidence_ids": [idx_info["entry_id"], idx_info["sink_id"]],
                    "required_predicates": [
                        "affected_construct",
                        "attacker_input_control",
                        "source_to_sink_reachability",
                        "missing_or_ineffective_guard",
                        "security_impact",
                    ],
                    "graph_scopes": [],
                    "forbidden_markers": ["club_internal_secret_marker_123456"],
                    "origin_actor_records": [
                        {
                            "actor_id": "actor-" + "f" * 64,
                            "provider": "copilot-sdk",
                            "model": "gemini-4-neon",
                            "conversation_id": "conv-club-1",
                            "role": "club_inside_out_reviewer",
                        }
                    ],
                }
            ],
        }
        vh_path = ctx.output_file(VERIFIER_HANDOFFS, "verifier-handoffs.json")
        atomic_json(vh_path, vh_doc)

        def _ref(p: Path) -> dict[str, Any]:
            return {
                "path": p.relative_to(run_root).as_posix(),
                "sha256": file_sha256(p),
                "size_bytes": p.stat().st_size,
            }

        summary_doc = {
            "schema": CLUB_SUMMARY_SCHEMA,
            "run_id": run_id,
            "attempt_id": ctx.attempt_id,
            "target_snapshot": "a" * 64,
            "accepted_manifest_sha256": idx_info["manifest_sha256"],
            "read_view_sha256": read_view_sha,
            "semantic_settings_sha256": "b" * 64,
            "sast_blind": True,
            "board": _ref(b_path),
            "sealed_observations": _ref(obs_path),
            "blue_challenges": _ref(blue_path),
            "followup_ledger": _ref(f_path),
            "verifier_handoffs": _ref(vh_path),
            "accounting": _ref(a_path),
            "metrics": _ref(m_path),
            "timeline": _ref(t_path),
            "gap_ids": [],
        }
        s_path = ctx.output_file(CLUB_ACCOUNTING_AND_METRICS, "club-handoff.json")
        atomic_json(s_path, summary_doc)
        pub_out = {
            "schema": CLUB_JOB_SCHEMA,
            "artifact": _ref(s_path),
            "terminal_status": "SUCCEEDED",
            "gaps": [],
        }
        return {
            "schema": CLUB_JOB_SCHEMA,
            "outputs": {"publication.publish_handoff": pub_out},
            "terminal_status": "SUCCEEDED",
            "gaps": [],
        }

    from appsec_review.jobs.artifacts import (
        AUTONOMOUS_FOLLOWUP_LEDGER,
        CLUB_ACCOUNTING_AND_METRICS,
        CLUB_BOARD_AND_COVERAGE,
        VERIFIER_HANDOFFS,
    )

    club_job = Job(
        CLUB_JOB_ID,
        "independent_review_club",
        _club_handler,
        produces=(
            CLUB_BOARD_AND_COVERAGE,
            AUTONOMOUS_FOLLOWUP_LEDGER,
            VERIFIER_HANDOFFS,
            CLUB_ACCOUNTING_AND_METRICS,
        ),
        consumes=(),
        target_access=TargetAccess.ACCEPTED_EVIDENCE,
        schema_identity=CLUB_JOB_SCHEMA,
    )
    cc = runner.begin_attempt(club_job, run_id=run_id)
    runner.execute_handler_attempt(club_job, cc, oom_guard=False)

    # Load copilot-prod-neon-hydrogen ISR settings (verifier=gemini-4-neon, fallback=gemini-4-hydrogen)
    pins = HostPins(
        host_pins_path(REPO_ROOT),
        serialize_host_pins(fixture_bindings(), fixture_preinstalled()),
    )
    nh_cfg = load_config(REPO_ROOT / "appsec-review.toml", profile="copilot-prod-neon-hydrogen", host_pins=pins)
    nh_settings = nh_cfg.job("job_inference_security_review").typed_settings
    nh_settings = replace(nh_settings, rounds=replace(nh_settings.rounds, max_reanalysis_bounces=0))

    isr_job = job_inference_security_review.build_job()
    isr_claim = runner.begin_attempt(
        replace(cfg, jobs={**cfg.jobs, "job_inference_security_review": nh_cfg.job("job_inference_security_review")})
        and isr_job,
        run_id=run_id,
    )
    isr_ctx = runner._context(isr_job, isr_claim)
    unit_ctx = SimpleNamespace(
        job=isr_ctx,
        unit_id="club_verification.verify_propositions",
        step_id="club_verification",
        task_id="verify_propositions",
        unit_root=isr_ctx.attempt_root / "verify_propositions" / "club_verification",
    )
    unit_ctx.unit_root.mkdir(parents=True, exist_ok=True)
    scope = accept_manifest(
        run_root,
        manifest_path=idx_info["manifest_path"],
        manifest_sha256=idx_info["manifest_sha256"],
    )

    dispatched_models: list[str] = []

    def _verifier_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        import re as _re

        del timeout_seconds
        dispatched_models.append(req.model)
        raw_ti = json.dumps(req.task_input, sort_keys=True, default=str)
        labels_found = _re.findall(r'"([A-Z][0-9]{1,4})"', raw_ti)
        primary_lbl = labels_found[0] if labels_found else "E1"
        return ModelResult(
            {
                "schema": TURN_SCHEMA,
                "action": "final",
                "result": {
                    "schema": "appsec-review/verifier-compact/1",
                    "disposition": "confirmed",
                    "per_predicate": {
                        pred: {"stance": "supports", "cites": [primary_lbl]}
                        for pred in (
                            "affected_construct",
                            "attacker_input_control",
                            "source_to_sink_reachability",
                            "missing_or_ineffective_guard",
                            "security_impact",
                        )
                    },
                    "why": "verified via fallback model",
                },
            },
            input_tokens=50,
            output_tokens=25,
        )

    pre_out = icb.preverify_independent_club_propositions(
        unit=unit_ctx,  # type: ignore[arg-type]
        scope=scope,
        settings=nh_settings,
        repository_root=REPO_ROOT,
        infer=_verifier_infer,
        schemas=SchemaSet(REPO_ROOT / SCHEMA_DIRECTORY),
    )
    assert pre_out is not None and pre_out["enabled"] is True
    assert dispatched_models == ["gemini-4-hydrogen"]
    pv_doc = json.loads((run_root / pre_out["preverified"]["path"]).read_text(encoding="utf-8"))
    assert pv_doc["items"][0]["v_model_distinct"] is True

    # Also test runtime failover when primary verifier IS distinct (claude-sonnet-5-5) and fails -> fallback succeeds!
    distinct_settings = replace(
        nh_settings,
        models={
            **dict(nh_settings.models),
            "verifier": replace(nh_settings.models["verifier"], model="claude-sonnet-5-5"),
        },
        retry=replace(nh_settings.retry, max_attempts=1),
    )
    isr_claim_2 = runner.begin_attempt(isr_job, run_id=run_id)
    isr_ctx_2 = runner._context(isr_job, isr_claim_2)
    unit_ctx_2 = SimpleNamespace(
        job=isr_ctx_2,
        unit_id="club_verification.verify_propositions",
        step_id="club_verification",
        task_id="verify_propositions",
        unit_root=isr_ctx_2.attempt_root / "verify_propositions" / "club_verification",
    )
    unit_ctx_2.unit_root.mkdir(parents=True, exist_ok=True)
    failover_models: list[str] = []

    def _failover_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        failover_models.append(req.model)
        if req.model == "claude-sonnet-5-5":
            raise ProviderError("upstream sonnet capacity error", retryable=False, code="provider_failure")
        return _verifier_infer(req, timeout_seconds=timeout_seconds)

    pre_out_2 = icb.preverify_independent_club_propositions(
        unit=unit_ctx_2,  # type: ignore[arg-type]
        scope=scope,
        settings=distinct_settings,
        repository_root=REPO_ROOT,
        infer=_failover_infer,
        schemas=SchemaSet(REPO_ROOT / SCHEMA_DIRECTORY),
    )
    assert pre_out_2 is not None and pre_out_2["enabled"] is True
    assert failover_models == ["claude-sonnet-5-5", "gemini-4-hydrogen"]
    pv_doc_2 = json.loads((run_root / pre_out_2["preverified"]["path"]).read_text(encoding="utf-8"))
    assert pv_doc_2["items"][0]["verifier_status"] == "succeeded"
    assert pv_doc_2["items"][0]["v_model_distinct"] is True


def test_executor_run_configurations_is_run_configurations_and_creates_safety_executor():
    from dagster import DagsterInstance, InitExecutorContext, job, op
    from appsec_review.config.loader import load_config
    from appsec_review.config.run_selection import RunConfigurations, configurations
    from appsec_review.orchestration.dagster.adapter import _ExecutorRunConfigurations
    from appsec_review.orchestration.dagster.fail_fast import execution_definition

    cfg = load_config()
    wrapped = _ExecutorRunConfigurations(RunConfigurations(cfg))
    assert isinstance(wrapped, RunConfigurations)
    assert configurations(wrapped) is wrapped
    assert hasattr(configurations(wrapped).base, "dagster")

    exec_def = execution_definition(wrapped)

    @op
    def _noop():
        return 1

    @job(executor_def=exec_def)
    def _dummy_job():
        _noop()

    from dagster._core.definitions.job_base import InMemoryJob
    with DagsterInstance.ephemeral() as inst:
        ctx = InitExecutorContext(job=InMemoryJob(_dummy_job), executor_def=exec_def, executor_config={}, instance=inst)
        ex = exec_def.executor_creation_fn(ctx)
        assert ex is not None
