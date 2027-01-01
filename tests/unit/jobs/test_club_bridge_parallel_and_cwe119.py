"""Focused unit tests for parallel Independent Club verifier bridge and CWE-119/CWE-20 refinements."""
from __future__ import annotations

import contextlib

from dataclasses import replace
import hashlib
import json
from pathlib import Path
import re
import threading
import time
from types import SimpleNamespace
from typing import Any, Mapping

import pytest

from appsec_review.config.inference_review import parse_inference_review_settings
from appsec_review.inference import ModelResult, ReviewModelRequest
from appsec_review.jobs.artifacts import INDEPENDENT_CLUB_VERIFICATION
from appsec_review.jobs.bound_artifacts import read_bound_json
from appsec_review.jobs.job_inference_security_review.independent_club_bridge import (
    INDEPENDENT_CLUB_VERIFICATION_SCHEMA,
    verify_independent_club_propositions,
)
from appsec_review.jobs.job_inference_security_review.schemas import SCHEMA_DIRECTORY, SchemaSet
from appsec_review.jobs.job_security_tagging.taxonomy import load_vocabulary
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    SourceLocation,
    write_manifest,
)
from appsec_review.retrieval.index import IndexSelection
from appsec_review.review.claims import claim_identity
from appsec_review.review.identity import sha256_hex
from appsec_review.review.independent_club import (
    BOARD_SCHEMA,
    BROAD_UMBRELLA_CWE_IDS,
    COHORT_ACCOUNTING_SCHEMA,
    FOLLOWUP_LEDGER_SCHEMA,
    HANDOFF_SCHEMA as CLUB_HANDOFF_SCHEMA,
    JOB_ID as CLUB_JOB_ID,
    JOB_SCHEMA as CLUB_JOB_SCHEMA,
    PROPOSITION_HANDOFF_SCHEMA,
    NeutralVerifierProposition,
    deduplicate_verifier_propositions,
    refine_club_proposition_cwe,
)
from appsec_review.review.ledger import Projection
from appsec_review.review.models import (
    Predicate,
    Role,
    SecurityPredicate,
)
from appsec_review.review.scope import AcceptedScope, SourceFile
from appsec_review.runtime.artifacts import flip_current_symlink, write_instance_status
from appsec_review.storage import atomic_json, file_sha256
from tests.config_support import toml_document

REPO_ROOT = Path(__file__).resolve().parents[3]
SNAPSHOT = "a" * 64
FINGERPRINT = "b" * 64
LEDGER_HEAD = "d" * 64


def _loc(path: str, file_sha: str, start_line: int = 1, end_line: int = 8) -> SourceLocation:
    return SourceLocation(
        SNAPSHOT,
        path,
        file_sha,
        0,
        64,
        start_line,
        end_line,
        1,
        2,
        {"tool": "fixture"},
        "exact",
        1.0,
    )


def _write_bound_ref(run_root: Path, rel_path: str, doc: Mapping[str, Any]) -> dict[str, Any]:
    path = run_root / rel_path
    atomic_json(path, doc)
    return {
        "path": rel_path,
        "sha256": file_sha256(path),
        "size_bytes": path.stat().st_size,
    }


def _publish_completed_instance(
    run_root: Path,
    job_id: str,
    *,
    attempt_id: str = "attempt_0001",
    outputs: Mapping[str, Any] | None = None,
) -> Path:
    inst_dir = run_root / "jobs" / job_id / "default"
    attempt_dir = inst_dir / attempt_id
    attempt_dir.mkdir(parents=True, exist_ok=True)
    if outputs is not None:
        atomic_json(attempt_dir / "result.json", {"outputs": dict(outputs)})
    write_instance_status(
        attempt_dir,
        run_id=run_root.name,
        job_id=job_id,
        instance="default",
        attempt_id=attempt_id,
        terminal_status="SUCCEEDED",
        source_fingerprint=SNAPSHOT,
        started_at="2026-12-15T00:00:00Z",
        completed_at="2026-12-15T00:00:05Z",
        duration_ms=5000,
    )
    flip_current_symlink(inst_dir, attempt_id)
    return attempt_dir


def _build_fixture_in_dir(
    root_dir: Path,
    *,
    shared_target_root: Path,
    propositions: list[NeutralVerifierProposition],
    verifier_workers: int,
) -> dict[str, Any]:
    run_root = root_dir / "2026-12-15-0001"
    src_rel = "src/wire/stream_assembler.cpp"
    src_text = (
        "int assemble_stream(const char* raw_buf, unsigned len) {\n"
        "    return process_wire_frame(raw_buf, len);\n"
        "}\n"
        "int process_wire_frame(const char* frame, unsigned len) {\n"
        "    return write_frame_header(frame, len);\n"
        "}\n"
    )
    disk_src = shared_target_root / src_rel
    if not disk_src.is_file():
        disk_src.parent.mkdir(parents=True, exist_ok=True)
        disk_src.write_bytes(src_text.encode("utf-8"))
    src_sha = hashlib.sha256(src_text.encode("utf-8")).hexdigest()

    src_ident = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": src_rel})
    src_id = src_ident.value
    src_ent = EntityRecord(
        src_ident,
        src_rel,
        src_rel,
        src_text,
        {"path": src_rel, "sha256": src_sha},
        _loc(src_rel, src_sha, 1, 6),
    )

    source_shard_path = run_root / "data" / "indices" / "source" / "source-default.sqlite"
    source_shard_path.parent.mkdir(parents=True, exist_ok=True)
    src_builder = IndexBuilder(
        source_shard_path,
        name="source",
        fingerprint=FINGERPRINT,
        target_snapshot=SNAPSHOT,
        shard_id="source-default",
    )
    src_builder.add_entity(src_ent)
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

    graph_entities: list[EntityRecord] = []
    seen_eids: set[str] = set()
    for idx, prop in enumerate(propositions):
        for eid in (*prop.affected_entities, *prop.admitted_evidence_ids):
            if eid in seen_eids or eid == src_id:
                continue
            seen_eids.add(eid)
            kind_str = eid.split(":", 2)[1]
            ent_kind = EntityKind(kind_str)
            line_no = min(6, max(1, (idx % 4) + 1))
            name_map = {
                "entry_point": "assemble_stream",
                "call_site": "process_wire_frame",
                "symbol": "StreamAssembler",
                "sink_site": "write_frame_header",
            }
            ent_name = name_map.get(kind_str, f"construct_{idx}")
            graph_entities.append(
                EntityRecord(
                    LogicalIdentity.parse(eid),
                    f"{kind_str}:{eid[-8:]}",
                    ent_name,
                    f"{ent_name} at {src_rel}:{line_no}",
                    {
                        "admissibility": {"direct_eligible": True},
                        "result": {"function": "process_wire_frame"},
                    },
                    _loc(src_rel, src_sha, line_no, min(6, line_no + 2)),
                )
            )

    graph_shard_path = run_root / "data" / "indices" / "graph" / "graph-default.sqlite"
    graph_shard_path.parent.mkdir(parents=True, exist_ok=True)
    graph_builder = IndexBuilder(
        graph_shard_path,
        name="graph",
        fingerprint=FINGERPRINT,
        target_snapshot=SNAPSHOT,
        shard_id="graph-default",
    )
    for ent in sorted(graph_entities, key=lambda item: item.identity.value):
        graph_builder.add_entity(ent)
    graph_shard_sha = graph_builder.build()
    graph_index = IndexIdentity(
        "graph",
        "appsec-review/retrieval-index/2",
        graph_shard_sha,
        FINGERPRINT,
        graph_shard_path.relative_to(run_root).as_posix(),
        {"job": "job_code_graph_index"},
        (),
        "graph-default",
    )

    manifest_path = run_root / "data" / "indices" / "manifests" / "accepted.json"
    write_manifest(
        manifest_path,
        run_id=run_root.name,
        target_snapshot=SNAPSHOT,
        target_root=shared_target_root,
        indexes=(src_index, graph_index),
    )
    manifest_sha = file_sha256(manifest_path)

    prod_pairs = (("job_target_catalog", "source"), ("job_code_graph_index", "graph"))
    selection = IndexSelection(producer_indexes=prod_pairs, custody_outputs=())
    read_view_sha = selection.view_identity(manifest_sha)

    club_base = "jobs/job_independent_review_club/default/attempt_0001/out"
    all_entity_ids = sorted({src_id, *(e.identity.value for e in graph_entities)})
    board_ref = _write_bound_ref(
        run_root,
        f"{club_base}/club_board_and_coverage/board.json",
        {
            "schema": BOARD_SCHEMA,
            "run_id": run_root.name,
            "read_view_sha256": read_view_sha,
            "binary_evidence_present": False,
            "index_selection": {
                "producer_indexes": [list(p) for p in prod_pairs],
                "custody_outputs": [],
            },
            "board_items": [
                {
                    "area_id": "area:wire",
                    "component_id": "component:wire",
                    "source_paths": [src_rel],
                    "entity_ids": all_entity_ids,
                }
            ],
        },
    )
    obs_ref = _write_bound_ref(
        run_root,
        f"{club_base}/sealed_observations/observations.json",
        {"schema": "appsec-review/independent-club-observation/1", "items": []},
    )
    blue_ref = _write_bound_ref(
        run_root,
        f"{club_base}/embedded_blue_challenges/challenges.json",
        {"schema": "appsec-review/independent-club-challenge/1", "items": []},
    )
    followup_ref = _write_bound_ref(
        run_root,
        f"{club_base}/autonomous_followup_ledger/followup-ledger.json",
        {"schema": FOLLOWUP_LEDGER_SCHEMA, "items": []},
    )
    vh_ref = _write_bound_ref(
        run_root,
        f"{club_base}/verifier_handoffs/verifier-handoffs.json",
        {
            "schema": PROPOSITION_HANDOFF_SCHEMA,
            "propositions": [p.to_dict() for p in propositions],
            "verifier_views": [p.verifier_view() for p in propositions],
        },
    )
    acct_ref = _write_bound_ref(
        run_root,
        f"{club_base}/club_accounting_and_metrics/accounting.json",
        {
            "schema": COHORT_ACCOUNTING_SCHEMA,
            "sast_blind": True,
            "leaked_sast_fields": [],
            "verifier_handoffs_emitted": len(propositions),
        },
    )
    metrics_ref = _write_bound_ref(
        run_root,
        f"{club_base}/club_accounting_and_metrics/metrics.json",
        {"schema": "appsec-review/independent-club-metrics/1"},
    )
    timeline_ref = _write_bound_ref(
        run_root,
        f"{club_base}/club_operator_timeline/timeline.json",
        {"schema": "appsec-review/independent-club-timeline/1", "events": []},
    )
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
        run_root,
        CLUB_JOB_ID,
        outputs={
            "publication.publish_handoff": {
                "schema": CLUB_JOB_SCHEMA,
                "artifact": summary_ref,
            }
        },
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
    source_file = SourceFile(src_rel, src_id, "cpp")
    scope = AcceptedScope(
        run_id=run_root.name,
        run_root=run_root,
        manifest_path=manifest_path,
        manifest_sha256=manifest_sha,
        target_snapshot=SNAPSHOT,
        shards=(),
        components=(),
        build_units=(),
        source_files=(source_file,),
        producers=(),
        freshness={},
        gaps=(),
    )
    raw_toml = toml_document(REPO_ROOT / "appsec-review.toml")
    base_settings = parse_inference_review_settings(raw_toml["jobs"]["job_inference_security_review"]["settings"])
    verifier_role = replace(base_settings.roles[Role.INDEPENDENT_VERIFIER], workers=verifier_workers)
    settings = replace(
        base_settings,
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
    }


def _make_proposition(
    prop_id: str,
    entity_slug: str,
    *,
    cwe_id: str,
    security_predicate: SecurityPredicate,
    statement: str,
    disputed: bool = False,
) -> NeutralVerifierProposition:
    ent_entry = LogicalIdentity.derive(EntityKind.ENTRY_POINT, SNAPSHOT, {"slug": entity_slug, "k": "entry"}).value
    ent_call = LogicalIdentity.derive(EntityKind.CALL_SITE, SNAPSHOT, {"slug": entity_slug, "k": "call"}).value
    ent_sym = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"slug": entity_slug, "k": "sym"}).value
    ent_sink = LogicalIdentity.derive(EntityKind.SINK_SITE, SNAPSHOT, {"slug": entity_slug, "k": "sink"}).value
    affected = (ent_sym, ent_sink)
    cid = claim_identity(affected, cwe_id, security_predicate)
    return NeutralVerifierProposition(
        proposition_id=prop_id,
        claim_id=cid,
        area_id="area:wire",
        component_id="component:wire",
        neutral_predicate=statement,
        security_predicate=security_predicate,
        cwe_id=cwe_id,
        required_predicates=(
            Predicate.AFFECTED_CONSTRUCT,
            Predicate.ATTACKER_INPUT_CONTROL,
            Predicate.SOURCE_TO_SINK_REACHABILITY,
            Predicate.MISSING_OR_INEFFECTIVE_GUARD,
        ),
        affected_entities=affected,
        admitted_evidence_ids=(ent_entry, ent_call, ent_sym, ent_sink),
        graph_scopes=("call_graph", "dataflow"),
        disputed_by_embedded_blue=disputed,
        blue_disposition=None,
        forbidden_markers=(f"secret-club-marker-{prop_id}",),
        origin_actor_records=(
            {
                "actor_id": "actor-" + sha256_hex({"origin": prop_id}),
                "provider": "origin-provider",
                "model": "origin-club-model",
                "conversation_id": f"club-conv-{prop_id}",
            },
        ),
    )


def _labels_by_kind(req: ReviewModelRequest) -> dict[str, str]:
    inp = req.task_input["input"]
    admitted = set(inp["claim"]["hypothesis"]["admitted_evidence_labels"])
    by_kind: dict[str, str] = {}
    for row in inp["area_entities"]:
        if str(row["label"]) in admitted:
            by_kind.setdefault(str(row["kind"]), str(row["label"]))
    if not by_kind:
        for row in inp["area_entities"]:
            by_kind.setdefault(str(row["kind"]), str(row["label"]))
    return by_kind


@pytest.mark.usefixtures("lookups_in_process")
def test_parallel_club_bridge_verifiers_match_serial_bytes_and_preserve_canonical_r1_duplicate(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import sys
    import uuid
    import appsec_review.inference.execution as execution_mod

    def _deterministic_uuid4() -> uuid.UUID:
        caller_locals = sys._getframe(1).f_locals
        req_hash = caller_locals.get("request_hash")
        if isinstance(req_hash, str) and len(req_hash) >= 32:
            return uuid.UUID(req_hash[:32])
        ctx_obj = caller_locals.get("context")
        pkg = getattr(ctx_obj, "package_id", None)
        if pkg:
            return uuid.UUID(hashlib.sha256(str(pkg).encode("utf-8")).hexdigest()[:32])
        return uuid.uuid1()

    monkeypatch.setattr(execution_mod, "uuid4", _deterministic_uuid4)
    # prop-0 and prop-2 share the exact same claim_id (entity_slug="uaf-stream"), testing that
    # reverse thread completion order (prop-2 finishing before prop-0) still adjudicates prop-0 as
    # r5_confirmed and prop-2 as r1_duplicate identically to workers=1.
    prop_0 = _make_proposition(
        "prop-0",
        "uaf-stream",
        cwe_id="CWE-416",
        security_predicate=SecurityPredicate.USE_AFTER_FREE,
        statement="StreamAssembler retains an unrefreshed header pointer across buffer reallocation.",
    )
    prop_1 = _make_proposition(
        "prop-1",
        "crlf-wire",
        cwe_id="CWE-93",
        security_predicate=SecurityPredicate.INJECTION,
        statement="format_wire_headers serializes untrusted token segments into wire headers without neutralizing CRLF.",
        disputed=True,
    )
    prop_2_dup = _make_proposition(
        "prop-2",
        "uaf-stream",
        cwe_id="CWE-416",
        security_predicate=SecurityPredicate.USE_AFTER_FREE,
        statement="StreamAssembler retains an unrefreshed header pointer across buffer reallocation.",
    )
    prop_3_contra = _make_proposition(
        "prop-3",
        "frame-pad",
        cwe_id="CWE-191",
        security_predicate=SecurityPredicate.MEMORY_CORRUPTION,
        statement="strip_frame_padding subtracts untrusted trailer padding length without validating payload bounds.",
    )
    assert prop_0.claim_id == prop_2_dup.claim_id
    propositions = [prop_0, prop_1, prop_2_dup, prop_3_contra]
    idx_by_prop_id = {p.proposition_id: idx for idx, p in enumerate(propositions)}

    shared_target_root = tmp_path / "shared_target_src"
    fx_parallel = _build_fixture_in_dir(
        tmp_path / "parallel_w4",
        shared_target_root=shared_target_root,
        propositions=propositions,
        verifier_workers=4,
    )
    fx_serial = _build_fixture_in_dir(
        tmp_path / "serial_w1",
        shared_target_root=shared_target_root,
        propositions=propositions,
        verifier_workers=1,
    )

    # Pre-warm module imports/schema caches via the serial workers=1 run (no sleep needed)
    def _build_compact_answer(req: ReviewModelRequest) -> dict[str, Any]:
        prop_id = str(req.task_input["input"]["claim"]["proposition_id"])
        by_kind = _labels_by_kind(req)
        entry_lbl = by_kind.get("entry_point") or next(iter(by_kind.values()))
        call_lbl = by_kind.get("call_site") or entry_lbl
        sym_lbl = by_kind.get("symbol") or call_lbl
        sink_lbl = by_kind.get("sink_site") or sym_lbl

        if prop_id == "prop-3":
            return {
                "schema": "appsec-review/verifier-compact/1",
                "disposition": "contradicted",
                "why": "Explicit frame length check guards trailer subtraction.",
                "per_predicate": {
                    "affected_construct": {"stance": "supports", "cites": [sink_lbl], "why": "Sink located."},
                    "attacker_input_control": {"stance": "supports", "cites": [entry_lbl], "why": "Input reaches."},
                    "source_to_sink_reachability": {"stance": "supports", "cites": [call_lbl], "why": "Path reaches."},
                    "missing_or_ineffective_guard": {
                        "stance": "contradicts",
                        "cites": [sym_lbl],
                        "why": "Guard rejects pad_len > payload_len.",
                    },
                },
            }
        return {
            "schema": "appsec-review/verifier-compact/1",
            "disposition": "confirmed",
            "why": "All required predicates independently verified from non-SAST constructs.",
            "per_predicate": {
                "affected_construct": {"stance": "supports", "cites": [sink_lbl, sym_lbl], "why": "Sink verified."},
                "attacker_input_control": {"stance": "supports", "cites": [entry_lbl], "why": "Input verified."},
                "source_to_sink_reachability": {"stance": "supports", "cites": [call_lbl], "why": "Call verified."},
                "missing_or_ineffective_guard": {"stance": "supports", "cites": [sym_lbl], "why": "No guard."},
            },
        }

    def serial_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        assert timeout_seconds > 0
        return ModelResult(proposal={"action": "final", "result": _build_compact_answer(req)}, input_tokens=80, output_tokens=40)

    res_serial = verify_independent_club_propositions(
        unit=fx_serial["unit"],
        scope=fx_serial["scope"],
        settings=fx_serial["settings"],
        repository_root=REPO_ROOT,
        infer=serial_infer,
        schemas=fx_serial["schemas"],
        projection=fx_serial["projection"],
    )
    assert res_serial is not None

    state_lock = threading.Lock()
    in_flight = 0
    max_concurrent = 0
    first_infer_start: float | None = None
    last_infer_end: float = 0.0
    completion_order: list[str] = []
    prop_2_finished = threading.Event()
    both_entered = threading.Barrier(2, timeout=2.0)

    def parallel_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        nonlocal in_flight, max_concurrent, first_infer_start, last_infer_end
        assert timeout_seconds > 0
        prop_id = str(req.task_input["input"]["claim"]["proposition_id"])
        now = time.monotonic()
        with state_lock:
            if first_infer_start is None:
                first_infer_start = now
            in_flight += 1
            if in_flight > max_concurrent:
                max_concurrent = in_flight
        result_obj = ModelResult(
            proposal={"action": "final", "result": _build_compact_answer(req)},
            input_tokens=80,
            output_tokens=40,
        )
        if prop_id in {"prop-0", "prop-2"}:
            with contextlib.suppress(threading.BrokenBarrierError):
                both_entered.wait()
        if prop_id == "prop-0":
            prop_2_finished.wait(timeout=2.0)
        end_now = time.monotonic()
        with state_lock:
            in_flight -= 1
            last_infer_end = max(last_infer_end, end_now)
            completion_order.append(prop_id)
        if prop_id == "prop-2":
            prop_2_finished.set()
        return result_obj

    res_parallel = verify_independent_club_propositions(
        unit=fx_parallel["unit"],
        scope=fx_parallel["scope"],
        settings=fx_parallel["settings"],
        repository_root=REPO_ROOT,
        infer=parallel_infer,
        schemas=fx_parallel["schemas"],
        projection=fx_parallel["projection"],
    )
    assert first_infer_start is not None
    infer_elapsed = last_infer_end - first_infer_start

    assert res_parallel is not None
    assert max_concurrent >= 2, f"expected concurrent verifier cells, observed max_concurrent={max_concurrent}"
    assert infer_elapsed < 0.5, f"parallel verifier infer span took {infer_elapsed:.3f}s (expected < 0.5s; serial sum is 0.78s)"
    assert completion_order.index("prop-2") < completion_order.index("prop-0")

    report_parallel_path = fx_parallel["run_root"] / res_parallel.report_ref["path"]
    report_serial_path = fx_serial["run_root"] / res_serial.report_ref["path"]
    assert report_parallel_path.read_bytes() == report_serial_path.read_bytes()
    assert res_parallel.report_ref == res_serial.report_ref
    assert res_parallel.counts == res_serial.counts
    assert res_parallel.promoted_downstream_ref == res_serial.promoted_downstream_ref

    assert res_parallel.promoted_downstream_ref is not None
    manifest_parallel_path = fx_parallel["run_root"] / res_parallel.promoted_downstream_ref["path"]
    manifest_serial_path = fx_serial["run_root"] / res_serial.promoted_downstream_ref["path"]
    assert manifest_parallel_path.read_bytes() == manifest_serial_path.read_bytes()

    report_doc = read_bound_json(fx_parallel["run_root"], res_parallel.report_ref)
    assert report_doc["schema"] == INDEPENDENT_CLUB_VERIFICATION_SCHEMA
    records = report_doc["propositions"]
    assert [r["proposition_id"] for r in records] == ["prop-0", "prop-1", "prop-2", "prop-3"]
    assert (records[0]["state"], records[0]["deciding_row"]) == ("confirmed", "r5_confirmed")
    assert (records[1]["state"], records[1]["deciding_row"]) == ("confirmed", "r5_confirmed")
    assert (records[2]["state"], records[2]["deciding_row"]) == ("duplicate", "r1_duplicate")
    assert (records[3]["state"], records[3]["deciding_row"]) == ("contradicted", "r4_direct_contradiction")
    assert records[0]["promoted_finding_package_id"] is not None
    assert records[2]["promoted_finding_package_id"] is None
    assert res_parallel.counts["promoted_findings"] == 2
    assert res_parallel.counts["disputed_by_blue_verified"] == 1


@pytest.mark.usefixtures("lookups_in_process")
def test_password_in_a_sealed_club_claim_reaches_no_request_and_no_report(tmp_path: Path) -> None:
    statement = "assemble_stream sends the frame to ftp://winter:tea-at-noon@files.example/in without a length check."
    fx = _build_fixture_in_dir(
        tmp_path / "login",
        shared_target_root=tmp_path / "src",
        propositions=[_make_proposition("prop-0", "login", cwe_id="CWE-120",
                                        security_predicate=SecurityPredicate.MEMORY_CORRUPTION, statement=statement)],
        verifier_workers=1,
    )
    club = fx["run_root"] / "jobs" / CLUB_JOB_ID
    sealed = {path: path.read_bytes() for path in club.rglob("verifier-handoffs.json")}
    assert sealed and all(b"tea-at-noon" in text for text in sealed.values())
    asked: list[str] = []

    def infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        asked.append(json.dumps(req.task_input))
        return ModelResult(proposal={"action": "final", "result": {
            "schema": "appsec-review/verifier-compact/1", "disposition": "unresolved", "why": "Not shown.",
            "per_predicate": {},
        }}, input_tokens=80, output_tokens=40)

    result = verify_independent_club_propositions(
        unit=fx["unit"], scope=fx["scope"], settings=fx["settings"], repository_root=REPO_ROOT, infer=infer,
        schemas=fx["schemas"], projection=fx["projection"],
    )
    assert result is not None
    hidden = "ftp://winter:<redacted:11 chars>@files.example/in"
    report = (fx["run_root"] / result.report_ref["path"]).read_text(encoding="utf-8")
    assert asked and all(hidden in text for text in asked) and hidden in report
    written = [path for path in fx["run_root"].rglob("*") if path.is_file() and path not in sealed]
    assert not [path for path in written if b"tea-at-noon" in path.read_bytes()]
    assert {path: path.read_bytes() for path in sealed} == sealed


@pytest.mark.parametrize(
    ("raw_cwe", "raw_pred", "neutral_predicate", "expected_cwe", "expected_pred"),
    [
        (
            "CWE-119",
            "memory_corruption",
            "StreamAssembler retains an unrefreshed header pointer across buffer reallocation, causing final header write into freed storage.",
            "CWE-416",
            SecurityPredicate.USE_AFTER_FREE,
        ),
        (
            "CWE-119",
            "memory_corruption",
            "strip_frame_padding subtracts untrusted trailer padding length without validating payload bounds",
            "CWE-191",
            SecurityPredicate.MEMORY_CORRUPTION,
        ),
        (
            "CWE-20",
            "injection",
            "format_wire_headers serializes untrusted token segments into wire headers without neutralizing CRLF sequences.",
            "CWE-93",
            SecurityPredicate.INJECTION,
        ),
        (
            "CWE-119",
            "memory_corruption",
            "append_wire_chunk copies untrusted frame payload past fixed buffer capacity via memcpy.",
            "CWE-787",
            SecurityPredicate.MEMORY_CORRUPTION,
        ),
        (
            "CWE-119",
            "memory_corruption",
            "peek_wire_extension reads past packet end without checking remaining buffer length.",
            "CWE-125",
            SecurityPredicate.OUT_OF_BOUNDS_READ,
        ),
    ],
    ids=[
        "cwe119-stream-assembler-realloc-uaf",
        "cwe119-strip-frame-padding-underflow",
        "cwe20-format-wire-headers-crlf",
        "cwe119-general-oob-write",
        "cwe119-readonly-oob-read",
    ],
)
def test_refine_club_proposition_cwe_handles_wave10_cwe119_and_wire_header_crlf_propositions(
    raw_cwe: str,
    raw_pred: str,
    neutral_predicate: str,
    expected_cwe: str,
    expected_pred: SecurityPredicate,
) -> None:
    vocab_path = REPO_ROOT / "data" / "reference" / "taxonomy" / "vocabulary.json"
    vocab = load_vocabulary(vocab_path, file_sha256(vocab_path))
    vocab_raw = json.loads(vocab_path.read_text(encoding="utf-8"))
    cwe_tag_re = re.compile(vocab_raw["namespaces"]["cwe"]["pattern"])

    assert "CWE-119" in BROAD_UMBRELLA_CWE_IDS
    out_cwe, out_pred = refine_club_proposition_cwe(raw_cwe, raw_pred, neutral_predicate)
    assert out_cwe == expected_cwe
    assert out_pred is expected_pred
    assert out_cwe not in BROAD_UMBRELLA_CWE_IDS

    cwe_tag = f"cwe:{out_cwe.split('-', 1)[1]}"
    assert cwe_tag_re.fullmatch(cwe_tag)
    vocab.validate_tag(cwe_tag, basis="confirmed")


def test_refine_club_proposition_cwe_fallbacks_and_cross_team_dedup_for_wave10_propositions() -> None:
    vocab_path = REPO_ROOT / "data" / "reference" / "taxonomy" / "vocabulary.json"
    vocab = load_vocabulary(vocab_path, file_sha256(vocab_path))

    # When CWE-191 is absent from accepted_cwe_ids, subtraction underflow under CWE-119 falls back to CWE-787.
    cwe_sub_fb, pred_sub_fb = refine_club_proposition_cwe(
        "CWE-119",
        "memory_corruption",
        "strip_frame_padding subtracts untrusted trailer padding length without validating payload bounds",
        accepted_cwe_ids=frozenset({"CWE-787", "CWE-416", "CWE-125"}),
    )
    assert (cwe_sub_fb, pred_sub_fb) == ("CWE-787", SecurityPredicate.MEMORY_CORRUPTION)
    vocab.validate_tag("cwe:787", basis="confirmed")

    # When CWE-93 is absent from accepted_cwe_ids, wire/HTTP header CRLF injection falls back to CWE-113.
    cwe_crlf_fb, pred_crlf_fb = refine_club_proposition_cwe(
        "CWE-20",
        "injection",
        "format_wire_headers serializes untrusted token segments into wire headers without neutralizing CRLF...",
        accepted_cwe_ids=frozenset({"CWE-113", "CWE-78", "CWE-89"}),
    )
    assert (cwe_crlf_fb, pred_crlf_fb) == ("CWE-113", SecurityPredicate.INJECTION)
    vocab.validate_tag("cwe:113", basis="confirmed")

    # Cross-team deduplication: CWE-119 + memory_corruption (StreamAssembler realloc pointer) refines to
    # (CWE-416, use_after_free) and merges with a peer team's (CWE-416, use_after_free) proposition.
    sym_stream = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"symbol": "StreamAssembler::append"}).value
    reqs = (
        Predicate.AFFECTED_CONSTRUCT,
        Predicate.ATTACKER_INPUT_CONTROL,
        Predicate.MISSING_OR_INEFFECTIVE_GUARD,
        Predicate.SOURCE_TO_SINK_REACHABILITY,
    )
    team_a = NeutralVerifierProposition(
        proposition_id="prp_" + "a" * 24,
        claim_id=claim_identity((sym_stream,), "CWE-416", SecurityPredicate.USE_AFTER_FREE),
        area_id="area:wire_a",
        component_id="wire_a",
        neutral_predicate="StreamAssembler::append dereferences stale header pointer after buffer reallocation.",
        security_predicate=SecurityPredicate.USE_AFTER_FREE,
        cwe_id="CWE-416",
        required_predicates=reqs,
        affected_entities=(sym_stream,),
        admitted_evidence_ids=(sym_stream,),
        graph_scopes=("scope:wire_a",),
        disputed_by_embedded_blue=False,
        blue_disposition=None,
    )
    team_b = NeutralVerifierProposition(
        proposition_id="prp_" + "b" * 24,
        claim_id=claim_identity((sym_stream,), "CWE-119", SecurityPredicate.MEMORY_CORRUPTION),
        area_id="area:wire_b",
        component_id="wire_b",
        neutral_predicate=(
            "StreamAssembler retains an unrefreshed header pointer across buffer reallocation, causing final write into freed chunk."
        ),
        security_predicate=SecurityPredicate.MEMORY_CORRUPTION,
        cwe_id="CWE-119",
        required_predicates=reqs,
        affected_entities=(sym_stream,),
        admitted_evidence_ids=(sym_stream,),
        graph_scopes=("scope:wire_b",),
        disputed_by_embedded_blue=True,
        blue_disposition=None,
    )
    linked = deduplicate_verifier_propositions([team_b, team_a])
    assert {prop.proposition_id: (prop.cwe_id, prop.same_place_as) for prop in linked} == {
        team_a.proposition_id: ("CWE-416", (team_b.proposition_id,)),
        team_b.proposition_id: ("CWE-416", (team_a.proposition_id,)),
    }
    merged = deduplicate_verifier_propositions([replace(team_b, neutral_predicate=team_a.neutral_predicate), team_a])
    assert len(merged) == 1
    assert merged[0].cwe_id == "CWE-416"
    assert merged[0].security_predicate is SecurityPredicate.USE_AFTER_FREE
    assert merged[0].claim_id == team_a.claim_id
