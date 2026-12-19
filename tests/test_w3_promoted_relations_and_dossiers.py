"""Focused Wave-3 unit regressions for Stream W3-1 (fix/w3-dossiers-openvex):
1. Club promoted analyst_assessed_evidence + supported serialization and report.json resolved_relations backfill.
2. job_dossier_publication union-merge of projection relations & per-finding IntegrityError/ValueError gap isolation.
3. job_openvex_export relation resolution across direct_evidence + analyst_assessed_evidence and supported Club findings.
4. Last-resort v_model_distinct=False verifier fallback when upfront model_distinct promotion fails.
5. _hunt_blind_tracker and _critical_sast_tracker PoC outcome join across claim_id, finding_id, source_claim_ids, and (path, line).
"""
from __future__ import annotations

import copy
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import sqlite3
import tomllib
from types import SimpleNamespace
from typing import Any, Mapping

import pytest

from appsec_review.config.inference_review import parse_inference_review_settings
from appsec_review.inference import ModelOutputError, ModelResult, ReviewModelRequest
from appsec_review.inference.errors import ProviderError
from appsec_review.jobs.artifacts import INDEPENDENT_CLUB_VERIFICATION
from appsec_review.jobs.bound_artifacts import artifact_ref, read_bound_json
from appsec_review.jobs.completion_contracts import (
    DOSSIER_PUBLICATION_HANDOFF_SCHEMA,
    DossierKind,
    nonexecution_assurance,
)
from appsec_review.jobs.engineering_contracts import (
    POC_GENERATION_HANDOFF_SCHEMA,
    POC_GENERATION_SCHEMA,
)
from appsec_review.jobs.job_dossier_publication import JOB_ID as DOSSIER_JOB_ID, build_job as build_dossier_job
from appsec_review.jobs.job_dossier_publication import inputs as dossier_inputs
from appsec_review.jobs.job_dossier_publication.job import (
    CONSUMES as DOSSIER_CONSUMES,
    PRODUCES as DOSSIER_PRODUCES,
    TOPOLOGY as DOSSIER_TOPOLOGY,
    verify_publication,
)
from appsec_review.jobs.job_inference_security_review.independent_club_bridge import (
    PROMOTED_CLUB_RELATIONS_SCHEMA,
    load_promoted_club_findings,
    synthesize_promoted_club_finding,
    verify_independent_club_propositions,
)
from appsec_review.jobs.job_inference_security_review.schemas import SCHEMA_DIRECTORY, SchemaSet
from appsec_review.jobs.job_openvex_export import contracts as openvex_contracts, inputs as openvex_inputs
from appsec_review.observability import EventLog
from appsec_review.reporting._critical_sast_tracker import build_critical_sast_tracker
from appsec_review.reporting._hunt_blind_tracker import SOURCE_CLUB, SOURCE_ISR_HUNT, build_hunt_blind_tracker
from appsec_review.reporting._tracker_common import (
    STATUS_NOT_AN_ISSUE,
    STATUS_REAL_ISSUE,
    collect_downstream_decisions,
    load_asvs_crosswalk,
    read_run_metadata,
)
from appsec_review.reporting._verifier_leads_tracker import build_verifier_leads_tracker
from appsec_review.reporting.dossiers import build_dossier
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
from appsec_review.review.identity import make_id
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
from appsec_review.review.models import (
    Admissibility,
    Claim,
    ClaimState,
    EvidenceRelation,
    IntegrityError,
    Lane,
    Predicate,
    RelationKind,
    SecurityPredicate,
)
from appsec_review.review.scope import AcceptedScope, SourceFile
from appsec_review.runtime import JobContext
from appsec_review.runtime.artifacts import flip_current_symlink, write_instance_status
from appsec_review.storage import atomic_json, file_sha256
from tests.dossier_fixture import ROOT, seed as seed_dossier_fixture, settings as dossier_settings
from tests.openvex_input_support import AcceptedInputDisk

SNAPSHOT = "a" * 64
FINGERPRINT = "b" * 64
LEDGER_HEAD = "d" * 64


def _loc(path: str, file_sha: str, start_line: int = 1, end_line: int = 6) -> SourceLocation:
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
        started_at="2026-12-18T00:00:00Z",
        completed_at="2026-12-18T00:00:05Z",
        duration_ms=5000,
    )
    flip_current_symlink(inst_dir, attempt_id)
    return attempt_dir


def _make_proposition(
    slug: str,
    *,
    cwe_id: str = "CWE-78",
    security_predicate: SecurityPredicate = SecurityPredicate.COMMAND_INJECTION,
    origin_actor_records: tuple[Mapping[str, Any], ...] = (),
) -> tuple[NeutralVerifierProposition, dict[str, str]]:
    ent_entry = LogicalIdentity.derive(EntityKind.ENTRY_POINT, SNAPSHOT, {"slug": slug, "k": "entry"}).value
    ent_call = LogicalIdentity.derive(EntityKind.CALL_SITE, SNAPSHOT, {"slug": slug, "k": "call"}).value
    ent_sym = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"slug": slug, "k": "sym"}).value
    ent_sink = LogicalIdentity.derive(EntityKind.SINK_SITE, SNAPSHOT, {"slug": slug, "k": "sink"}).value
    ent_span = LogicalIdentity.derive(EntityKind.EVIDENCE_ARTIFACT, SNAPSHOT, {"slug": slug, "k": "art"}).value
    affected = (ent_sym, ent_sink)
    cid = claim_identity(affected, cwe_id, security_predicate)
    prop = NeutralVerifierProposition(
        proposition_id=f"prp_{hashlib.sha256(slug.encode('utf-8')).hexdigest()[:24]}",
        claim_id=cid,
        area_id="area:gateway",
        component_id="component:gateway",
        neutral_predicate="Untrusted request parameter reaches raw_exec_sink without command sanitization.",
        security_predicate=security_predicate,
        cwe_id=cwe_id,
        required_predicates=(
            Predicate.AFFECTED_CONSTRUCT,
            Predicate.ATTACKER_INPUT_CONTROL,
            Predicate.SOURCE_TO_SINK_REACHABILITY,
            Predicate.MISSING_OR_INEFFECTIVE_GUARD,
        ),
        affected_entities=affected,
        admitted_evidence_ids=(ent_entry, ent_call, ent_sym, ent_sink, ent_span),
        graph_scopes=(),
        disputed_by_embedded_blue=False,
        blue_disposition=None,
        origin_actor_records=origin_actor_records,
        forbidden_markers=("club-marker-" + slug,),
    )
    return prop, {
        "entry": ent_entry,
        "call": ent_call,
        "sym": ent_sym,
        "sink": ent_sink,
        "span": ent_span,
    }


def _build_club_bridge_fixture(
    tmp_path: Path,
    *,
    propositions: list[NeutralVerifierProposition],
    settings_override: Any | None = None,
) -> dict[str, Any]:
    run_root = tmp_path / "2026-12-18-0001"
    target_root = tmp_path / "target_src"
    src_rel = "src/gateway/auth.cpp"
    src_text = (
        "int handle_request(const char* raw_cmd) {\n"
        "    return execute_admin_op(raw_cmd);\n"
        "}\n"
        "int execute_admin_op(const char* cmd) {\n"
        "    return raw_exec_sink(cmd);\n"
        "}\n"
    )
    disk_src = target_root / src_rel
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
            line_no = 2 if kind_str in {"entry_point", "call_site"} else 5
            direct_ok = kind_str != "evidence_artifact"
            graph_entities.append(
                EntityRecord(
                    LogicalIdentity.parse(eid),
                    f"{kind_str}:{idx}:{eid[-8:]}",
                    f"{kind_str}_{idx}",
                    f"{kind_str} at {src_rel}:{line_no}",
                    {
                        "admissibility": {"direct_eligible": direct_ok},
                        "result": {"function": "execute_admin_op"},
                    },
                    _loc(src_rel, src_sha, line_no, min(6, line_no + 1)),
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
    for ent in graph_entities:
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
        target_root=target_root,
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
                    "area_id": "area:gateway",
                    "component_id": "component:gateway",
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
    raw_toml = tomllib.loads((ROOT / "appsec-review.toml").read_text(encoding="utf-8"))
    settings = settings_override or parse_inference_review_settings(
        raw_toml["jobs"]["job_inference_security_review"]["settings"]
    )
    schemas = SchemaSet(ROOT / SCHEMA_DIRECTORY)
    projection = Projection(head=LEDGER_HEAD, claims={}, relations={}, gaps=(), cells={})
    return {
        "run_root": run_root,
        "manifest_sha": manifest_sha,
        "unit": unit,
        "scope": scope,
        "settings": settings,
        "schemas": schemas,
        "projection": projection,
        "isr_out_dir": isr_attempt / "out" / INDEPENDENT_CLUB_VERIFICATION.name,
    }


def _labels_by_kind(req: ReviewModelRequest) -> dict[str, str]:
    inp = req.task_input["input"]
    admitted = set(inp["claim"]["hypothesis"]["admitted_evidence_labels"])
    out: dict[str, str] = {}
    for entry in inp["area_entities"]:
        if str(entry["label"]) in admitted:
            out.setdefault(str(entry["kind"]), str(entry["label"]))
    if not out:
        for entry in inp["area_entities"]:
            out.setdefault(str(entry["kind"]), str(entry["label"]))
    return out


# ---------------------------------------------------------------------------
# 1. Club promoted analyst_assessed_evidence + supported serialization & backfill
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("claim_state", [ClaimState.CONFIRMED, ClaimState.SUPPORTED])
def test_synthesize_promoted_club_finding_serializes_direct_and_analyst_relations_for_confirmed_and_supported(
    tmp_path: Path,
    claim_state: ClaimState,
) -> None:
    prop, ents = _make_proposition(f"synth-{claim_state.value}")
    claim = Claim(
        claim_id=prop.claim_id,
        lane=Lane.HUNT,
        package_id=f"independent_club:{prop.proposition_id}",
        affected_entities=prop.affected_entities,
        weakness_cwe=prop.cwe_id,
        security_predicate=prop.security_predicate,
        preconditions=(),
        statement=prop.neutral_predicate,
    )
    cell_id = "cell-" + "2" * 64
    adj_id = "adjudication-" + "3" * 64
    rel_direct = EvidenceRelation(
        relation_id=make_id("evidence_relation", 1, {"claim": claim.claim_id, "ent": ents["sink"]}),
        claim_id=claim.claim_id,
        predicate=Predicate.AFFECTED_CONSTRUCT,
        kind=RelationKind.SUPPORTS,
        entity_id=ents["sink"],
        entity_kind="sink_site",
        admissibility=Admissibility.DIRECT,
        shard_id="graph-default",
        content_sha256="4" * 64,
        locator="src/gateway/auth.cpp:5",
        complete=True,
        producing_cell_id=cell_id,
        retrieval_receipt_sha256="5" * 64,
    )
    rel_analyst = EvidenceRelation(
        relation_id=make_id("evidence_relation", 1, {"claim": claim.claim_id, "ent": ents["span"]}),
        claim_id=claim.claim_id,
        predicate=Predicate.SECURITY_IMPACT,
        kind=RelationKind.SUPPORTS,
        entity_id=ents["span"],
        entity_kind="evidence_artifact",
        admissibility=Admissibility.ANALYST_ASSESSED,
        shard_id="graph-default",
        content_sha256="6" * 64,
        locator="src/gateway/auth.cpp:2",
        complete=True,
        producing_cell_id=cell_id,
        retrieval_receipt_sha256="5" * 64,
    )
    schemas = SchemaSet(ROOT / SCHEMA_DIRECTORY)

    synthesized = synthesize_promoted_club_finding(
        run_root=tmp_path,
        out_dir=tmp_path / "out",
        run_id="run-w3",
        manifest_sha256="7" * 64,
        ledger_head_sha256="8" * 64,
        proposition=prop,
        claim=claim,
        adjudication_id=adj_id,
        state=claim_state,
        deciding_row="confirmed_independent" if claim_state is ClaimState.CONFIRMED else "supported_partial",
        counted_relation_ids=(rel_direct.relation_id,),
        relations=(rel_direct, rel_analyst),
        verifier_cell_id=cell_id,
        verifier_independent=claim_state is ClaimState.CONFIRMED,
        schemas=schemas,
    )
    assert synthesized is not None
    assert synthesized.finding_package_doc["direct_evidence"] == [rel_direct.relation_id]
    assert synthesized.finding_package_doc["analyst_assessed_evidence"] == [rel_analyst.relation_id]
    assert synthesized.relations_ref is not None

    bundle = read_bound_json(tmp_path, synthesized.relations_ref)
    assert bundle["schema"] == PROMOTED_CLUB_RELATIONS_SCHEMA
    serialized_ids = {r["relation_id"] for r in bundle["relations"]}
    assert serialized_ids == {rel_direct.relation_id, rel_analyst.relation_id}


def test_load_promoted_club_findings_backfills_missing_analyst_and_supported_relations_from_report_json(
    tmp_path: Path,
) -> None:
    prop_conf, _ = _make_proposition("legacy-confirmed")
    prop_supp, _ = _make_proposition("legacy-supported")
    fx = _build_club_bridge_fixture(tmp_path, propositions=[prop_conf, prop_supp])
    run_root: Path = fx["run_root"]

    def fake_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        prop_id = ((req.task_input.get("input") or {}).get("claim") or {}).get("proposition_id")
        by_kind = _labels_by_kind(req)
        inp_ents = {str(e["kind"]): str(e["label"]) for e in req.task_input["input"]["area_entities"]}
        sink_lbl = by_kind["sink_site"]
        entry_lbl = by_kind["entry_point"]
        call_lbl = by_kind["call_site"]
        file_lbl = by_kind["evidence_artifact"]
        if prop_id == prop_conf.proposition_id:
            compact = {
                "schema": "appsec-review/verifier-compact/1",
                "disposition": "confirmed",
                "why": "All required predicates verified plus analyst source_file context.",
                "per_predicate": {
                    "affected_construct": {"stance": "supports", "cites": [sink_lbl], "why": "Sink verified."},
                    "attacker_input_control": {"stance": "supports", "cites": [entry_lbl], "why": "Input verified."},
                    "source_to_sink_reachability": {"stance": "supports", "cites": [call_lbl], "why": "Path verified."},
                    "missing_or_ineffective_guard": {"stance": "supports", "cites": [call_lbl], "why": "No guard."},
                    "configuration_enables": {"stance": "supports", "cites": [file_lbl], "why": "Artifact context."},
                },
            }
        else:
            compact = {
                "schema": "appsec-review/verifier-compact/1",
                "disposition": "supported",
                "why": "Supported with unresolved guard.",
                "per_predicate": {
                    "affected_construct": {"stance": "supports", "cites": [sink_lbl], "why": "Sink verified."},
                    "attacker_input_control": {"stance": "supports", "cites": [entry_lbl], "why": "Input verified."},
                    "source_to_sink_reachability": {"stance": "supports", "cites": [call_lbl], "why": "Path verified."},
                    "missing_or_ineffective_guard": {"stance": "unresolved", "cites": [], "why": "Unresolved."},
                    "configuration_enables": {"stance": "supports", "cites": [file_lbl], "why": "Artifact context."},
                },
            }
        return ModelResult(proposal={"action": "final", "result": compact})

    res = verify_independent_club_propositions(
        unit=fx["unit"],
        scope=fx["scope"],
        settings=fx["settings"],
        repository_root=ROOT,
        infer=fake_infer,
        schemas=fx["schemas"],
        projection=fx["projection"],
    )
    assert res is not None
    assert res.counts["confirmed"] == 1
    assert res.counts["supported"] == 1
    _publish_completed_instance(run_root, "job_inference_security_review")

    # Simulate legacy 2026-12-18-0001 layout:
    # 1) Strip analyst_assessed relations from confirmed promoted/relations/<claim_id>.json
    # 2) Drop relations ref (None) on supported item in promoted_downstream/manifest.json
    report_path = fx["isr_out_dir"] / "report.json"
    report_doc = json.loads(report_path.read_text(encoding="utf-8"))
    manifest_rel = report_doc["promoted_downstream"]["path"]
    manifest_path = run_root / manifest_rel
    manifest_doc = json.loads(manifest_path.read_text(encoding="utf-8"))

    for item in manifest_doc["items"]:
        if item["state"] == "confirmed":
            rel_file = run_root / item["relations"]["path"]
            rel_bundle = json.loads(rel_file.read_text(encoding="utf-8"))
            rel_bundle["relations"] = [
                r for r in rel_bundle["relations"] if r["admissibility"] != "analyst_assessed"
            ]
            atomic_json(rel_file, rel_bundle)
            item["relations"] = {"path": item["relations"]["path"], "sha256": file_sha256(rel_file)}
        elif item["state"] == "supported":
            item["relations"] = None

    atomic_json(manifest_path, manifest_doc)
    report_doc["promoted_downstream"] = {"path": manifest_rel, "sha256": file_sha256(manifest_path)}
    atomic_json(report_path, report_doc)

    loaded = load_promoted_club_findings(run_root)
    assert set(loaded.relations_by_claim) == {prop_conf.claim_id, prop_supp.claim_id}
    for fdoc in loaded.findings.values():
        cid = fdoc["claim_id"]
        cited = set(fdoc["direct_evidence"]) | set(fdoc["analyst_assessed_evidence"])
        assert fdoc["analyst_assessed_evidence"], "expected analyst_assessed_evidence in fixture"
        hydrated_ids = {r["relation_id"] for r in loaded.relations_by_claim[cid]}
        assert cited <= hydrated_ids

    # Verify a bogus unresolvable relation ID still fails closed with IntegrityError
    bad_item = next(it for it in manifest_doc["items"] if it["state"] == "confirmed")
    f_path = run_root / bad_item["finding_package"]["path"]
    f_json = json.loads(f_path.read_text(encoding="utf-8"))
    f_json["analyst_assessed_evidence"].append("evrel-" + "f" * 64)
    atomic_json(f_path, f_json)
    bad_item["finding_package"]["sha256"] = file_sha256(f_path)
    for cand in manifest_doc["poc_candidates"]:
        if cand["claim_id"] == bad_item["claim_id"]:
            cand["finding_package"]["sha256"] = bad_item["finding_package"]["sha256"]
    atomic_json(manifest_path, manifest_doc)
    report_doc["promoted_downstream"]["sha256"] = file_sha256(manifest_path)
    atomic_json(report_path, report_doc)

    with pytest.raises(IntegrityError, match="omit cited evidence"):
        load_promoted_club_findings(run_root)


# ---------------------------------------------------------------------------
# 2. job_dossier_publication union-merge & per-finding IntegrityError isolation
# ---------------------------------------------------------------------------


def _seed_dossier_run(root: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    def _write(name: str, value: Any) -> dict[str, str]:
        path = root / "data" / "seed" / name
        atomic_json(path, value)
        return artifact_ref(root, path)

    def _acceptance(document: Mapping[str, Any], name: str) -> SimpleNamespace:
        ref = _write(name, document)
        return SimpleNamespace(path=ref["path"], sha256=ref["sha256"], handoff=dict(document))

    source = seed_dossier_fixture(root)
    finding_1 = copy.deepcopy(source["finding"])
    ref_1 = _write("finding-1.json", finding_1)
    finding_1.update(ref_1)

    finding_2 = copy.deepcopy(source["finding"])
    finding_2["finding_package_id"] = "finding-" + "2" * 64
    finding_2["claim_id"] = "claim-" + "2" * 64
    finding_2["direct_evidence"] = ["evrel-" + "2" * 64]
    finding_2["analyst_assessed_evidence"] = ["evrel-" + "3" * 64]
    ref_2 = _write("finding-2.json", finding_2)
    finding_2.update(ref_2)

    claim_1 = copy.deepcopy(source["claim"])
    claim_2 = {
        **copy.deepcopy(source["claim"]),
        "claim_id": finding_2["claim_id"],
        "cohort": "independent_review_club",
    }
    rel_2_direct = {
        **copy.deepcopy(source["relations"][0]),
        "relation_id": finding_2["direct_evidence"][0],
        "claim_id": finding_2["claim_id"],
    }
    rel_2_analyst = {
        **copy.deepcopy(source["relations"][0]),
        "relation_id": finding_2["analyst_assessed_evidence"][0],
        "claim_id": finding_2["claim_id"],
        "admissibility": "analyst_assessed",
    }

    # Seed projection with ONLY rel_2_direct already under claim_2; promoted Club supplies rel_2_analyst!
    projection_ref = _write(
        "projection.json",
        {
            "claims": [claim_1, claim_2],
            "relations": {
                finding_1["claim_id"]: source["relations"],
                finding_2["claim_id"]: [rel_2_direct],
            },
        },
    )
    manifest = _write("manifest.json", {"run_id": root.name, "indexes": []})
    scope = _write("scope.json", {"manifest_path": manifest["path"], "manifest_sha256": manifest["sha256"]})
    review_ref = _write("review.json", {"run_id": root.name})
    review_job = _acceptance(
        {"job_id": dossier_inputs.REVIEW_JOB, "outputs": {"scope.accept_manifest": {"artifact": scope}}},
        "review-job.json",
    )
    accepted = {dossier_inputs.REVIEW_JOB: review_job}

    poc = copy.deepcopy(source["poc"])
    poc["finding"] = {k: finding_1[k] for k in ("claim_id", "finding_package_id", "sha256")}
    poc_doc = {
        "schema": POC_GENERATION_SCHEMA,
        "run_id": root.name,
        "upstream": {"review_handoff": review_ref},
        "candidates": [poc],
        "gaps": [],
    }
    poc_ref = _write("poc.json", poc_doc)
    accepted["job_poc_generation"] = _acceptance(
        {
            "job_id": "job_poc_generation",
            "outputs": {
                "publish.publish_handoff": {
                    "schema": POC_GENERATION_HANDOFF_SCHEMA,
                    "artifact": poc_ref,
                    "item_count": 1,
                    "gaps": [],
                }
            },
        },
        "poc-handoff.json",
    )

    verified = {
        "run_id": root.name,
        "packages": [finding_1, finding_2],
        "partition": {
            "confirmed": [finding_1["finding_package_id"], finding_2["finding_package_id"]],
            "supported": [],
        },
        "inputs": {
            "projection": projection_ref,
            "review_handoff": review_ref,
            "job_handoff": {"path": review_job.path, "sha256": review_job.sha256},
        },
        "review": {"ledger_head_sha256": "a" * 64, "configuration_sha256": "b" * 64},
    }
    monkeypatch.setattr(dossier_inputs, "accepted_handoff", lambda _root, job: accepted.get(job))

    class _Core:
        def read_excerpt(self, *, identity: str, context_lines: int) -> dict[str, Any]:
            del context_lines
            return {
                "results": [{**source["excerpts"][0], "identity": identity}],
                "coverage_gaps": [],
                "truncated": False,
            }

    return SimpleNamespace(
        root=root,
        source=source,
        finding_1=finding_1,
        finding_2=finding_2,
        rel_2_direct=rel_2_direct,
        rel_2_analyst=rel_2_analyst,
        verified=verified,
        core=_Core(),
        write=_write,
    )


def test_dossier_inputs_union_merges_existing_projection_and_promoted_club_relations(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from appsec_review.jobs.job_inference_security_review import independent_club_bridge as bridge_mod

    fx = _seed_dossier_run(tmp_path / "run-union", monkeypatch)
    fake_promoted = bridge_mod.PromotedClubFindings(
        findings={fx.finding_2["finding_package_id"]: fx.finding_2},
        relations_by_claim={
            fx.finding_2["claim_id"]: [fx.rel_2_direct, fx.rel_2_analyst],
        },
    )
    monkeypatch.setattr(bridge_mod, "load_promoted_club_findings", lambda _root: fake_promoted)

    loaded = dossier_inputs.load_inputs(fx.root, fx.verified, dossier_settings(render_pdf=False))
    merged_rels = loaded["projection"]["relations"][fx.finding_2["claim_id"]]
    assert [r["relation_id"] for r in merged_rels] == [
        fx.rel_2_direct["relation_id"],
        fx.rel_2_analyst["relation_id"],
    ]

    # Also verify supported Club PoC dossier builds cleanly with hydrated analyst_assessed_evidence
    supp_claim = {
        **fx.source["claim"],
        "claim_id": fx.finding_2["claim_id"],
        "state": "supported",
        "cohort": "independent_review_club",
    }
    supp_finding = {**fx.finding_2, "state": "supported"}
    supp_poc = {
        **fx.source["poc"],
        "claim_id": supp_finding["claim_id"],
        "finding": {k: supp_finding[k] for k in ("claim_id", "finding_package_id", "sha256")},
    }
    dossier_model = build_dossier(
        run_id=fx.root.name,
        kind=DossierKind.POC,
        finding=supp_finding,
        claim=supp_claim,
        relations=merged_rels,
        excerpts=fx.source["excerpts"],
        poc=supp_poc,
        poc_source=fx.source["poc_source"],
        provenance=fx.source["provenance"],
    )
    strengths = {row["relation_id"]: row["strength"] for row in dossier_model["evidence"]}
    assert strengths[fx.rel_2_direct["relation_id"]] == "counted_direct"
    assert strengths[fx.rel_2_analyst["relation_id"]] == "analyst_assessed_not_counted"


def test_dossier_publication_isolates_single_finding_integrity_error_and_completes_remaining_dossiers(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fx = _seed_dossier_run(tmp_path / "run-isolate", monkeypatch)
    # finding_2 cites rel_2_analyst which is NOT in projection.json (no promoted club override) -> triggers IntegrityError on finding_2 only!
    config = SimpleNamespace(
        job_id=DOSSIER_JOB_ID,
        settings=dossier_settings(render_pdf=False).identity(),
        steps=DOSSIER_TOPOLOGY,
        step=lambda key: SimpleNamespace(tasks=DOSSIER_TOPOLOGY[key]),
    )
    attempt = fx.root / "jobs" / DOSSIER_JOB_ID / "default" / "attempt_0001"
    attempt.mkdir(parents=True, exist_ok=True)
    ctx = JobContext(
        run_id=fx.root.name,
        attempt_id="attempt_0001",
        trigger="test",
        repository_root=ROOT,
        run_root=fx.root,
        attempt_root=attempt,
        metadata_root=attempt,
        orchestration={},
        config=config,
        events=EventLog(attempt / "events.jsonl"),
        produces=DOSSIER_PRODUCES,
        consumes=DOSSIER_CONSUMES,
    )
    job = build_dossier_job(
        repository_root=ROOT,
        review_loader=lambda *args, **kw: SimpleNamespace(document=fx.verified),
        core_factory=lambda *args: fx.core,
    )
    result = job.execute(ctx)
    assert not result["failed_units"], result
    assert result["status"] == "COMPLETED_WITH_GAPS"

    pub = result["outputs"]["acceptance.publish_handoff"]
    assert pub["schema"] == DOSSIER_PUBLICATION_HANDOFF_SCHEMA
    assert pub["terminal_status"] == "COMPLETED_WITH_GAPS"
    # 3 admitted total (finding_1 confirmed + finding_1 poc + finding_2 confirmed); finding_2 isolated -> 2 rendered, 1 omitted
    assert pub["item_count"] == 2

    summary = read_bound_json(fx.root, pub["artifact"])
    verify_publication(fx.root, summary)
    assert summary["counts"]["admitted"] == 3
    assert summary["counts"]["items"] == 2
    assert summary["counts"]["omitted"] == 1
    assert summary["omitted"][0]["finding"]["finding_package_id"] == fx.finding_2["finding_package_id"]
    assert summary["omitted"][0]["reason"] == "build_failed"
    assert any("dossier_build_isolated:" in g for g in summary["gaps"])

    gaps_jsonl = attempt / "gaps.jsonl"
    assert gaps_jsonl.is_file()
    recorded_gaps = [json.loads(line) for line in gaps_jsonl.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert any(
        g.get("schema") == "appsec-review/producer-gap/1"
        and g.get("scope_id") == fx.finding_2["finding_package_id"]
        and g.get("retryable") is False
        for g in recorded_gaps
    )


# ---------------------------------------------------------------------------
# 3. job_openvex_export relation lookup on analyst_assessed_evidence + supported
# ---------------------------------------------------------------------------


def test_openvex_inputs_union_merges_promoted_club_analyst_assessed_and_supported_relations(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from appsec_review.jobs.job_inference_security_review import independent_club_bridge as bridge_mod
    import shutil
    from appsec_review.runtime.artifacts import unseal_tree
    import tests.openvex_input_support as ois

    orig_wfh = ois.write_fixture_handoff

    def _wrapped_wfh(run_root: Path, path: Path, value: Any, **kwargs: Any) -> Path:
        rel_parts = path.relative_to(run_root).parts if path.is_relative_to(run_root) else ()
        if (
            len(rel_parts) == 6
            and rel_parts[:2] == ("data", "jobs")
            and rel_parts[3] == "attempts"
            and rel_parts[5] == "handoff.json"
            and isinstance(value, dict)
            and "attempt_id" not in value
        ):
            value = {"attempt_id": rel_parts[4], **value}
        out = orig_wfh(run_root, path, value, **kwargs)
        rel = path.relative_to(run_root).as_posix() if path.is_relative_to(run_root) else ""
        if rel.startswith("data/jobs/") and rel.endswith("/handoff.json"):
            job_id = str(value.get("job_id") or rel.split("/")[2])
            imm_job_dir = Path(run_root) / "jobs" / job_id
            if imm_job_dir.exists():
                unseal_tree(imm_job_dir)
                shutil.rmtree(imm_job_dir)
            if value.get("status", "ACCEPTED") in {"ACCEPTED", "SUCCEEDED", "COMPLETED_WITH_GAPS"}:
                atomic_json(
                    Path(run_root) / "data" / "jobs" / job_id / "latest.json",
                    {"handoff_path": rel, "handoff_sha256": file_sha256(out)},
                )
        return out

    monkeypatch.setattr(ois, "write_fixture_handoff", _wrapped_wfh)

    disk = AcceptedInputDisk(tmp_path, monkeypatch, buckets=("publishable", "verification_backlog"))
    assert len(disk.authority["packages"]) == 2
    conf_pkg = next(p for p in disk.authority["packages"] if p["state"] == "confirmed")
    supp_pkg = next(p for p in disk.authority["packages"] if p["state"] == "supported")

    extra_aa_id = "evrel-" + "9" * 64
    conf_pkg["analyst_assessed_evidence"] = [*conf_pkg["analyst_assessed_evidence"], extra_aa_id]
    supp_aa_id = "evrel-" + "8" * 64
    supp_pkg["analyst_assessed_evidence"] = [*supp_pkg["analyst_assessed_evidence"], supp_aa_id]

    # Projection has ONLY direct_evidence for conf_pkg and nothing for supp_pkg; promoted_club supplies analyst_assessed + supported!
    disk.projection["relations"][conf_pkg["claim_id"]] = [
        {"relation_id": rid, "claim_id": conf_pkg["claim_id"]}
        for rid in conf_pkg["direct_evidence"]
    ]
    disk.projection["relations"].pop(supp_pkg["claim_id"], None)
    proj_ref = disk.put("data/review/ledger/projection.json", disk.projection)
    disk.receipt_ref = disk.put(
        "data/review/ledger/head.json",
        {
            "schema": "appsec-review/claim-ledger-head/1",
            "ledger_head_sha256": disk.projection["ledger_head_sha256"],
            "ledger_sha256": disk.ledger_ref["sha256"],
            "projection_sha256": proj_ref["sha256"],
            "projection_file_sha256": proj_ref["sha256"],
        },
    )
    disk.review_handoff["outputs"]["publication.publish_claim_ledger"] = {"artifact": disk.receipt_ref}
    disk.review_job_ref = disk.publish(openvex_inputs.REVIEW_JOB, disk.review_handoff)
    disk.authority["inputs"]["job_handoff"] = disk.review_job_ref
    disk.authority["inputs"]["projection"] = proj_ref
    disk.authority["review"]["projection_sha256"] = openvex_contracts.json_sha256(disk.projection)
    disk.authority["bindings"] = sorted(
        [
            b
            for b in disk.authority["bindings"]
            if b["path"] not in {"data/review/ledger/projection.json", "data/review/ledger/head.json", disk.review_job_ref["path"]}
        ]
        + [proj_ref, disk.receipt_ref, disk.review_job_ref],
        key=lambda ref: ref["path"],
    )
    disk.publish_gate()

    fake_promoted = bridge_mod.PromotedClubFindings(
        findings={
            conf_pkg["finding_package_id"]: conf_pkg,
            supp_pkg["finding_package_id"]: supp_pkg,
        },
        relations_by_claim={
            conf_pkg["claim_id"]: [
                {"relation_id": rid, "claim_id": conf_pkg["claim_id"]}
                for rid in (*conf_pkg["direct_evidence"], *conf_pkg["analyst_assessed_evidence"])
            ],
            supp_pkg["claim_id"]: [
                {"relation_id": rid, "claim_id": supp_pkg["claim_id"]}
                for rid in (*supp_pkg["direct_evidence"], *supp_pkg["analyst_assessed_evidence"])
            ],
        },
    )
    monkeypatch.setattr(bridge_mod, "load_promoted_club_findings", lambda _root: fake_promoted)

    verified_inputs = openvex_inputs.verify_inputs(disk.root, disk.settings, ROOT)
    assert {f.claim_id for f in verified_inputs.findings} == {conf_pkg["claim_id"], supp_pkg["claim_id"]}


# ---------------------------------------------------------------------------
# 4. Last-resort v_model_distinct=False verifier fallback
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("failure_kind", ["provider_error", "model_output_error"])
def test_club_verifier_last_resort_fallback_to_primary_records_v_model_distinct_false(
    tmp_path: Path,
    failure_kind: str,
) -> None:
    raw_toml = tomllib.loads((ROOT / "appsec-review.toml").read_text(encoding="utf-8"))
    raw_settings = copy.deepcopy(raw_toml["jobs"]["job_inference_security_review"]["settings"])
    # Configure verifier primary = gemini-4-neon, fallback = gemini-4-hydrogen, max_attempts = 2, backoff = 0
    raw_settings["retry"]["max_attempts"] = 2
    raw_settings["retry"]["backoff_seconds"] = [0, 0]
    raw_settings["models"]["verifier"]["provider"] = "copilot-sdk"
    raw_settings["models"]["verifier"]["model"] = "gemini-4-neon"
    raw_settings["models"]["fallback"] = {
        **copy.deepcopy(raw_settings["models"]["verifier"]),
        "enabled": True,
        "provider": "copilot-sdk",
        "model": "gemini-4-hydrogen",
    }
    settings = parse_inference_review_settings(raw_settings)

    origin_actors = (
        {
            "actor_id": "actor-red-" + "1" * 54,
            "provider": "copilot-sdk",
            "model": "gemini-4-neon",
            "conversation_id": "conv-red-1",
            "prior_response_sha256": None,
            "cache_key": None,
        },
    )
    prop, _ = _make_proposition(f"fallback-{failure_kind}", origin_actor_records=origin_actors)
    fx = _build_club_bridge_fixture(tmp_path / failure_kind, propositions=[prop], settings_override=settings)

    observed_models: list[str] = []

    def fake_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        observed_models.append(req.model)
        if req.model == "gemini-4-hydrogen":
            if failure_kind == "provider_error":
                raise ProviderError("No response was returned", retryable=True, code="session_error")
            raise ModelOutputError("truncated non-JSON output")
        by_kind = _labels_by_kind(req)
        compact = {
            "schema": "appsec-review/verifier-compact/1",
            "disposition": "confirmed",
            "why": "Verified by last-resort primary profile.",
            "per_predicate": {
                "affected_construct": {"stance": "supports", "cites": [by_kind["sink_site"]], "why": "Sink."},
                "attacker_input_control": {"stance": "supports", "cites": [by_kind["entry_point"]], "why": "Entry."},
                "source_to_sink_reachability": {"stance": "supports", "cites": [by_kind["call_site"]], "why": "Path."},
                "missing_or_ineffective_guard": {"stance": "supports", "cites": [by_kind["call_site"]], "why": "No guard."},
            },
        }
        return ModelResult(proposal={"action": "final", "result": compact})

    res = verify_independent_club_propositions(
        unit=fx["unit"],
        scope=fx["scope"],
        settings=settings,
        repository_root=ROOT,
        infer=fake_infer,
        schemas=fx["schemas"],
        projection=fx["projection"],
    )
    assert res is not None
    # Primary promoted to gemini-4-hydrogen (2 attempts for provider_error; 1 initial + 3 response-remediation
    # attempts for model_output_error), then 1 last-resort fallback to gemini-4-neon!
    expected_hydrogen = 2 if failure_kind == "provider_error" else 4
    assert observed_models == ["gemini-4-hydrogen"] * expected_hydrogen + ["gemini-4-neon"]
    assert res.counts["confirmed"] == 1

    report_doc = json.loads((fx["isr_out_dir"] / "report.json").read_text(encoding="utf-8"))
    prop_rec = report_doc["propositions"][0]
    assert prop_rec["verifier_status"] == "succeeded"
    assert prop_rec["verifier_model_distinct"] is False

    _publish_completed_instance(fx["run_root"], "job_inference_security_review")
    promoted = load_promoted_club_findings(fx["run_root"])
    fdoc = read_bound_json(fx["run_root"], next(iter(promoted.findings.values())))
    assert fdoc["independence"]["verifier_model_distinct"] is False


# ---------------------------------------------------------------------------
# 5. Tracker PoC join across claim_id, finding_id, source_claim_ids, & (path, line)
# ---------------------------------------------------------------------------


def _create_obs_sqlite(db_path: Path, rows: list[tuple[str, str, str, dict[str, Any]]]) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            "CREATE TABLE entities (identity TEXT PRIMARY KEY, kind TEXT, native_id TEXT, name TEXT, text TEXT, payload_json TEXT)"
        )
        for ident, name, text, payload in rows:
            conn.execute(
                "INSERT INTO entities VALUES (?, 'tool_observation', ?, ?, ?, ?)",
                (ident, ident, name, text, json.dumps(payload, sort_keys=True)),
            )
        conn.commit()
    finally:
        conn.close()


def _sast_obs_payload(*, scanner: str, rule_id: str, path: str, line: int, cwe: str, msg: str) -> dict[str, Any]:
    return {
        "category": "source_sast",
        "common": {
            "observation_class": "source_sast",
            "record_kind": "finding",
            "reported_severity": {"basis": "native-label", "value": "high"},
            "rule_id": rule_id,
            "scanner": scanner,
            "schema": "appsec-review/observation/1",
        },
        "cwe": cwe,
        "location": {"path": path, "start_line": line, "end_line": line},
        "message": msg,
        "native_rule_id": rule_id,
        "rule_id": rule_id,
        "severity": "HIGH",
        "tool_id": scanner,
    }


def test_trackers_join_poc_status_across_claim_id_finding_id_source_claim_ids_and_path_line(
    tmp_path: Path,
) -> None:
    run_root = tmp_path / "runs" / "2026-12-18-poc-join"
    atomic_json(
        run_root / "run.json",
        {
            "created_at": "2026-12-18T10:00:00+00:00",
            "dagster_run_id": "22222222-066c-4351-8204-1a5902b6cb26",
            "profile": "test-profile",
            "run_id": "2026-12-18-poc-join",
            "schema": "appsec-review/run-metadata/1",
            "target_sha": "a" * 64,
        },
    )

    obs_merged = "asr:tool_observation:" + "1" * 64
    obs_loc_fb = "asr:tool_observation:" + "2" * 64
    obs_unrelated = "asr:tool_observation:" + "3" * 64

    ec_att = _publish_completed_instance(run_root, "job_evidence_collection")
    _create_obs_sqlite(
        ec_att / "out" / "sast_evidence" / "observations.sqlite",
        [
            (
                obs_merged,
                "cpp/tainted-format-string",
                "Format string taint",
                _sast_obs_payload(
                    scanner="codeql",
                    rule_id="cpp/tainted-format-string",
                    path="src/request.cpp",
                    line=40,
                    cwe="CWE-134",
                    msg="Tainted format string in log_request",
                ),
            ),
            (
                obs_loc_fb,
                "cpp/unbounded-write",
                "Unbounded buffer copy",
                _sast_obs_payload(
                    scanner="codeql",
                    rule_id="cpp/unbounded-write",
                    path="src/protocol.cpp",
                    line=77,
                    cwe="CWE-120",
                    msg="Unbounded memcpy into fixed packet buffer",
                ),
            ),
            (
                obs_unrelated,
                "cpp/use-after-free",
                "Dangling session pointer",
                _sast_obs_payload(
                    scanner="codeql",
                    rule_id="cpp/use-after-free",
                    path="src/protocol.cpp",
                    line=82,
                    cwe="CWE-416",
                    msg="Use-after-free on unrelated object lifetime defect",
                ),
            ),
        ],
    )

    # Raw claims vs collapsed canonical claim
    raw_sast_claim = "claim-" + "1" * 64
    canonical_merged_claim = "claim-" + "2" * 64
    finding_for_merged = "finding-" + "2" * 64

    raw_hunt_claim = "claim-" + "3" * 64
    canonical_hunt_claim = "claim-" + "4" * 64
    finding_for_hunt = "finding-" + "4" * 64

    club_loc_claim = "claim-" + "5" * 64
    finding_for_club = "finding-" + "5" * 64

    hunt_loc_peer_claim = "claim-" + "6" * 64
    sast_uaf_claim = "claim-" + "7" * 64

    isr_att = _publish_completed_instance(run_root, "job_inference_security_review")

    # SAST alert accounting holds raw_sast_claim (pre-collapse) while PoC outcome references finding_for_merged / canonical_merged_claim!
    atomic_json(
        isr_att / "out" / "scores_and_findings" / "sast-alert-accounting.json",
        {
            "alerts": [
                {
                    "admitted": True,
                    "claim_ids": [raw_sast_claim],
                    "disposition": "complete:confirmed",
                    "effective_severity": "critical",
                    "final_claim_states": ["confirmed"],
                    "observation_id": obs_merged,
                    "package_id": "finding_lead-111",
                    "path": "src/request.cpp",
                    "reported_severity": "high",
                    "rule_id": "cpp/tainted-format-string",
                    "scanner": "codeql",
                    "start_line": 40,
                },
                {
                    "admitted": True,
                    "claim_ids": [],
                    "disposition": "complete:confirmed",
                    "effective_severity": "high",
                    "final_claim_states": ["confirmed"],
                    "observation_id": obs_loc_fb,
                    "package_id": "finding_lead-222",
                    "path": "src/protocol.cpp",
                    "reported_severity": "high",
                    "rule_id": "cpp/unbounded-write",
                    "scanner": "codeql",
                    "start_line": 77,
                },
                {
                    "admitted": True,
                    "claim_ids": [sast_uaf_claim],
                    "disposition": "complete:confirmed",
                    "effective_severity": "high",
                    "final_claim_states": ["confirmed"],
                    "observation_id": obs_unrelated,
                    "package_id": "finding_lead-333",
                    "path": "src/protocol.cpp",
                    "reported_severity": "high",
                    "rule_id": "cpp/use-after-free",
                    "scanner": "codeql",
                    "start_line": 82,
                },
            ]
        },
    )

    # Finding packages record source_claim_ids linking raw_sast_claim -> canonical_merged_claim and raw_hunt_claim -> canonical_hunt_claim
    atomic_json(
        isr_att / "out" / "scores_and_findings" / "findings" / f"{finding_for_merged}.json",
        {
            "claim_id": canonical_merged_claim,
            "finding_package_id": finding_for_merged,
            "source_claim_ids": [raw_sast_claim],
            "state": "confirmed",
            "title": "format_string (CWE-134)",
            "weakness_cwe": "CWE-134",
        },
    )
    atomic_json(
        isr_att / "out" / "scores_and_findings" / "findings" / f"{finding_for_hunt}.json",
        {
            "claim_id": canonical_hunt_claim,
            "finding_package_id": finding_for_hunt,
            "source_claim_ids": [raw_hunt_claim],
            "state": "confirmed",
            "title": "authz_bypass (CWE-862)",
            "weakness_cwe": "CWE-862",
        },
    )
    atomic_json(
        isr_att / "out" / "claim_ledger" / "merge.json",
        {
            "claims": [
                {"claim_id": canonical_merged_claim, "source_claim_ids": [raw_sast_claim]},
                {"claim_id": canonical_hunt_claim, "source_claim_ids": [raw_hunt_claim]},
            ],
            "possible_duplicates": [],
            "proposal_packages": {},
            "schema": "appsec-review/inference-review-merge/1",
        },
    )
    atomic_json(
        isr_att / "out" / "review_decisions" / "adjudications.json",
        {
            "adjudications": [
                {"claim_id": raw_hunt_claim, "state": "confirmed", "deciding_row": "r5_confirmed"},
                {"claim_id": hunt_loc_peer_claim, "state": "confirmed", "deciding_row": "r5_confirmed"},
                {"claim_id": sast_uaf_claim, "state": "confirmed", "deciding_row": "r5_confirmed"},
            ]
        },
    )

    # ISR Blind Hunt ledger with raw_hunt_claim (joined via source_claim_ids/finding_id) and hunt_loc_peer_claim (joined via normalized path:line)
    hunt_ledger = isr_att / "teams" / "hunt_review" / "ledger.jsonl"
    hunt_ledger.parent.mkdir(parents=True, exist_ok=True)
    sym_a = "asr:symbol:" + "a" * 64
    sym_b = "asr:symbol:" + "b" * 64
    ledger_events = [
        {
            "kind": "claim_proposed",
            "body": {
                "claim": {
                    "claim_id": raw_hunt_claim,
                    "lane": "hunt",
                    "package_id": "hunt-pkg-1",
                    "affected_entities": [sym_a],
                    "weakness_cwe": "CWE-862",
                    "security_predicate": "authz_bypass",
                    "statement": "Missing owner check in storage/catalog.py:88",
                }
            },
        },
        {
            "kind": "claim_proposed",
            "body": {
                "claim": {
                    "claim_id": hunt_loc_peer_claim,
                    "lane": "hunt",
                    "package_id": "hunt-pkg-2",
                    "affected_entities": [sym_b],
                    "weakness_cwe": "CWE-787",
                    "security_predicate": "memory_bounds_violation",
                    "statement": "Stack buffer overflow in src/protocol.cpp:78",
                }
            },
        },
    ]
    hunt_ledger.write_text("\n".join(json.dumps(ev) for ev in ledger_events) + "\n", encoding="utf-8")

    # Club report provides CWE-787 PoC anchor at ./src/protocol.cpp:77 ( plus a whole-file src/protocol.cpp:1 context relation )
    atomic_json(
        isr_att / "out" / "independent_club_verification" / "report.json",
        {
            "propositions": [
                {
                    "claim_id": club_loc_claim,
                    "cwe_id": "CWE-787",
                    "promoted_finding_package_id": finding_for_club,
                    "proposition_id": "prp_club_proto77",
                    "resolved_relations": [
                        {
                            "claim_id": club_loc_claim,
                            "entity_id": sym_b,
                            "entity_kind": "sink_site",
                            "kind": "supports",
                            "locator": "/target/source/src/protocol.cpp:77-79",
                            "predicate": "affected_construct",
                            "relation_id": "evrel-" + "c" * 64,
                        }
                    ],
                    "security_predicate": "memory_bounds_violation",
                    "state": "confirmed",
                }
            ]
        },
    )

    # PoC generation summary
    poc_att = _publish_completed_instance(run_root, "job_poc_generation")
    brief_rel = "jobs/job_poc_generation/default/attempt_0001/out/poc_writer_cells/briefs/club.json"
    atomic_json(
        run_root / brief_rel,
        {
            "claim": {"title": "memory_bounds_violation (CWE-787)"},
            "sink": {"line": 77, "name": "parse_packet", "path": "src/protocol.cpp"},
        },
    )
    atomic_json(
        poc_att / "out" / "poc_generation_summary" / "poc-generation.json",
        {
            "candidates": [
                {
                    "claim_id": canonical_merged_claim,
                    "finding_package": {"finding_package_id": finding_for_merged, "sha256": "2" * 64},
                    "package_id": "finding_lead-111",
                    "status": "compile_verified",
                    **nonexecution_assurance(),
                },
                {
                    "claim_id": canonical_hunt_claim,
                    "finding_package": {"finding_package_id": finding_for_hunt, "sha256": "4" * 64},
                    "package_id": "hunt-pkg-1",
                    "status": "artifact_generated",
                    **nonexecution_assurance(),
                },
                {
                    "brief": {"path": brief_rel, "sha256": "5" * 64},
                    "claim_id": club_loc_claim,
                    "finding_package": {"finding_package_id": finding_for_club, "sha256": "5" * 64},
                    "package_id": "club_package-" + "5" * 64,
                    "status": "compile_verified",
                    **nonexecution_assurance(),
                },
            ],
            "omitted_claims": [],
            "run_id": run_root.name,
            "schema": POC_GENERATION_SCHEMA,
        },
    )

    cw = load_asvs_crosswalk(ROOT)
    meta = read_run_metadata(run_root)
    down = collect_downstream_decisions(run_root, include_inflight=True)
    v_res = build_verifier_leads_tracker(run_root, downstream=down, crosswalk=cw, run_meta=meta, observed_at="2026-12-18T12:00:00Z")
    v_doc = v_res[0] if v_res else None

    sast_res = build_critical_sast_tracker(
        run_root,
        downstream=down,
        crosswalk=cw,
        run_meta=meta,
        observed_at="2026-12-18T12:00:00Z",
        repository_root=ROOT,
    )
    assert sast_res is not None
    sast_doc, sast_html = sast_res
    sast_by_loc = {(r["path"], r["line"]): r for r in sast_doc["findings"]}

    # 1) Joined via raw_sast_claim -> source_claim_ids -> canonical_merged_claim / finding_for_merged
    assert sast_by_loc[("src/request.cpp", 40)]["status"] == STATUS_REAL_ISSUE
    assert sast_by_loc[("src/request.cpp", 40)]["poc_status"] == "compile_verified"

    # 2) Joined via normalized (/target/source/src/protocol.cpp:77 -> src/protocol.cpp:77) + compatible memory_bounds CWE-120 <-> CWE-787
    assert sast_by_loc[("src/protocol.cpp", 77)]["poc_status"] == "compile_verified"

    # 3) Unrelated CWE-416 (object_lifetime) 5 lines away at src/protocol.cpp:82 must NOT false-match CWE-787 PoC!
    assert sast_by_loc[("src/protocol.cpp", 82)]["poc_status"] is None
    assert "PoC: <code>compile_verified</code>" in sast_html

    hunt_res = build_hunt_blind_tracker(
        run_root,
        downstream=down,
        crosswalk=cw,
        run_meta=meta,
        observed_at="2026-12-18T12:00:00Z",
        verifier_doc=v_doc,
        sast_doc=sast_doc,
        repository_root=ROOT,
    )
    assert hunt_res is not None
    hunt_doc, hunt_html = hunt_res
    isr_by_claim = {
        r["claim_id"]: r
        for r in hunt_doc["vulnerabilities"]
        if r["discovery_source"] == SOURCE_ISR_HUNT
    }
    assert isr_by_claim[raw_hunt_claim]["poc_status"] == "artifact_generated"
    assert isr_by_claim[hunt_loc_peer_claim]["poc_status"] == "compile_verified"
    assert "PoC: <code>artifact_generated</code>" in hunt_html
    assert "PoC: <code>compile_verified</code>" in hunt_html
