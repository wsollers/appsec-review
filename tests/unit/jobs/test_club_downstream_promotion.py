"""Focused unit tests for Independent Review Club downstream promotion (Wave-3 Chunk 7)."""
from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Mapping

import pytest

from appsec_review.config.inference_review import parse_inference_review_settings
from appsec_review.inference import ModelResult, ReviewModelRequest
from appsec_review.jobs.artifacts import INDEPENDENT_CLUB_VERIFICATION
from appsec_review.jobs.bound_artifacts import read_bound_json
from appsec_review.jobs.job_final_publication_gate import attachments as gate_attachments
from appsec_review.jobs.job_inference_security_review.independent_club_bridge import (
    FINDING_PACKAGE_SCHEMA,
    INDEPENDENT_CLUB_VERIFICATION_SCHEMA,
    PROMOTED_CLUB_DOWNSTREAM_SCHEMA,
    PROMOTED_CLUB_RELATIONS_SCHEMA,
    PromotedClubFindings,
    load_promoted_club_findings,
    synthesize_promoted_club_finding,
    verify_independent_club_propositions,
)
from appsec_review.jobs.job_inference_security_review.schemas import SCHEMA_DIRECTORY, SchemaSet
from appsec_review.jobs.job_poc_generation.candidates import (
    CLAIM_ID,
    EVIDENCE_REF,
    FINDING_ID,
    PACKAGE_ID,
    check_against_review,
    parse_candidates,
)
from appsec_review.jobs.job_remediation_planning.inputs import SourceReader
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
    COHORT_ACCOUNTING_SCHEMA,
    COHORT_ID,
    FOLLOWUP_LEDGER_SCHEMA,
    HANDOFF_SCHEMA as CLUB_HANDOFF_SCHEMA,
    JOB_ID as CLUB_JOB_ID,
    JOB_SCHEMA as CLUB_JOB_SCHEMA,
    PROPOSITION_HANDOFF_SCHEMA,
    NeutralVerifierProposition,
    deduplicate_verifier_propositions,
)
from appsec_review.review.ledger import ClaimView, Projection
from appsec_review.review.models import (
    Claim,
    ClaimState,
    IntegrityError,
    Lane,
    Predicate,
    SecurityPredicate,
)
from appsec_review.review.package_view import build_view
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


def _build_club_bridge_fixture(
    tmp_path: Path,
    *,
    propositions: list[NeutralVerifierProposition],
    lane_b_claims: tuple[Claim, ...] = (),
) -> dict[str, Any]:
    run_root = tmp_path / "2026-12-15-0001"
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
            ent_kind = EntityKind(kind_str)
            line_no = min(6, max(1, (idx % 4) + 1))
            name_map = {
                "entry_point": "handle_request",
                "call_site": "dispatch_call",
                "symbol": "execute_admin_op",
                "sink_site": "raw_exec_sink",
                "dataflow_path": "handle_request->raw_exec_sink",
                "guard_fact": "tenant_guard",
            }
            ent_name = name_map.get(kind_str, f"construct_{idx}")
            graph_entities.append(
                EntityRecord(
                    LogicalIdentity.parse(eid),
                    f"{kind_str}:{idx}:{eid[-8:]}",
                    ent_name,
                    f"{ent_name} at {src_rel}:{line_no}",
                    {
                        "admissibility": {"direct_eligible": True},
                        "result": {"function": "execute_admin_op"},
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
        {"schema": "appsec-review/independent-club-challenge/1", "items": [{
            "proposition_id": prop.proposition_id, "disposition": "unresolved",
            "scope_critique": "The caller's length check isn't in the sources.",
            "alternative_explanation": "The caller could check the length."} for prop in propositions]},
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
    isr_out_dir = isr_attempt / "out" / INDEPENDENT_CLUB_VERIFICATION.name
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
    settings = parse_inference_review_settings(raw_toml["jobs"]["job_inference_security_review"]["settings"])
    schemas = SchemaSet(REPO_ROOT / SCHEMA_DIRECTORY)

    claims_map = {
        c.claim_id: ClaimView(
            claim=c,
            history=(),
            proposal_sha256s=(),
            proposal_lanes=(c.lane,),
            origin_lanes=(c.lane,),
            proposal_packages=(c.package_id,),
            statement_disagreement=False,
        )
        for c in lane_b_claims
    }
    projection = Projection(
        head=LEDGER_HEAD,
        claims=claims_map,
        relations={},
        gaps=(),
        cells={},
    )
    return {
        "run_root": run_root,
        "target_root": target_root,
        "src_rel": src_rel,
        "src_sha": src_sha,
        "src_text": src_text,
        "src_id": src_id,
        "manifest_path": manifest_path,
        "manifest_sha": manifest_sha,
        "unit": unit,
        "scope": scope,
        "settings": settings,
        "schemas": schemas,
        "projection": projection,
        "isr_out_dir": isr_out_dir,
    }

def _make_proposition(
    slug: str,
    *,
    cwe_id: str = "CWE-78",
    security_predicate: SecurityPredicate = SecurityPredicate.COMMAND_INJECTION,
    statement: str = "Untrusted request parameter reaches raw_exec_sink without command sanitization.",
) -> tuple[NeutralVerifierProposition, dict[str, str]]:
    ent_entry = LogicalIdentity.derive(EntityKind.ENTRY_POINT, SNAPSHOT, {"slug": slug, "k": "entry"}).value
    ent_call = LogicalIdentity.derive(EntityKind.CALL_SITE, SNAPSHOT, {"slug": slug, "k": "call"}).value
    ent_sym = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"slug": slug, "k": "sym"}).value
    ent_sink = LogicalIdentity.derive(EntityKind.SINK_SITE, SNAPSHOT, {"slug": slug, "k": "sink"}).value
    affected = (ent_sym, ent_sink)
    cid = claim_identity(affected, cwe_id, security_predicate)
    prop = NeutralVerifierProposition(
        proposition_id=f"prop-{slug}",
        claim_id=cid,
        area_id="area:gateway",
        component_id="component:gateway",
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
        disputed_by_embedded_blue=False,
        blue_disposition=None,
        forbidden_markers=(f"secret-club-marker-{slug}",),
        origin_actor_records=(
            {
                "actor_id": "actor-" + sha256_hex({"origin": slug}),
                "provider": "origin-provider",
                "model": "origin-club-model",
                "conversation_id": f"club-conv-{slug}",
            },
        ),
    )
    return prop, {"entry": ent_entry, "call": ent_call, "sym": ent_sym, "sink": ent_sink}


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


def test_bridge_promotes_only_novel_club_findings_and_passes_gate_and_remediation(tmp_path: Path) -> None:
    prop_novel, novel_ents = _make_proposition(
        "novel",
        cwe_id="CWE-78",
        security_predicate=SecurityPredicate.COMMAND_INJECTION,
        statement="Gateway handle_request passes raw_cmd into execute_admin_op and raw_exec_sink unguarded.",
    )
    prop_overlap, _ = _make_proposition(
        "overlap",
        cwe_id="CWE-89",
        security_predicate=SecurityPredicate.SQL_INJECTION,
        statement="Overlapping SQL sink already discovered by Hunt lane.",
    )
    prop_contra, _ = _make_proposition(
        "contra",
        cwe_id="CWE-22",
        security_predicate=SecurityPredicate.PATH_TRAVERSAL,
        statement="Path parameter normalized before file open.",
    )

    lane_b_claim = Claim(
        claim_id=prop_overlap.claim_id,
        lane=Lane.HUNT,
        package_id="hunt_pkg-" + "1" * 64,
        affected_entities=prop_overlap.affected_entities,
        weakness_cwe=prop_overlap.cwe_id,
        security_predicate=prop_overlap.security_predicate,
        preconditions=(),
        statement=prop_overlap.neutral_predicate,
    )

    fx = _build_club_bridge_fixture(
        tmp_path,
        propositions=[prop_novel, prop_overlap, prop_contra],
        lane_b_claims=(lane_b_claim,),
    )
    run_root: Path = fx["run_root"]

    def fake_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        assert timeout_seconds > 0
        prop_id = req.task_input["input"]["claim"]["proposition_id"]
        by_kind = _labels_by_kind(req)
        entry_lbl = by_kind.get("entry_point") or next(iter(by_kind.values()))
        call_lbl = by_kind.get("call_site") or entry_lbl
        sym_lbl = by_kind.get("symbol") or call_lbl
        sink_lbl = by_kind.get("sink_site") or sym_lbl

        if prop_id in {"prop-novel", "prop-overlap"}:
            compact = {
                "schema": "appsec-review/verifier-compact/1",
                "disposition": "confirmed",
                "why": "Independent source and graph verification confirmed all required predicates.",
                "per_predicate": {
                    "affected_construct": {"stance": "supports", "cites": [sink_lbl, sym_lbl], "why": "Sink verified."},
                    "attacker_input_control": {"stance": "supports", "cites": [entry_lbl], "why": "Entry verified."},
                    "source_to_sink_reachability": {"stance": "supports", "cites": [call_lbl], "why": "Call verified."},
                    "missing_or_ineffective_guard": {"stance": "supports", "cites": [sym_lbl], "why": "No guard."},
                },
            }
        else:
            compact = {
                "schema": "appsec-review/verifier-compact/1",
                "disposition": "contradicted",
                "why": "Explicit guard blocks traversal before sink.",
                "per_predicate": {
                    "affected_construct": {"stance": "supports", "cites": [sink_lbl], "why": "Sink located."},
                    "attacker_input_control": {"stance": "supports", "cites": [entry_lbl], "why": "Input reaches handler."},
                    "source_to_sink_reachability": {"stance": "supports", "cites": [call_lbl], "why": "Handler calls check."},
                    "missing_or_ineffective_guard": {"stance": "contradicts", "cites": [sym_lbl], "why": "Guard rejects .."},
                },
            }
        return ModelResult(proposal={"action": "final", "result": compact}, input_tokens=100, output_tokens=50)

    res = verify_independent_club_propositions(
        unit=fx["unit"],
        scope=fx["scope"],
        settings=fx["settings"],
        repository_root=REPO_ROOT,
        infer=fake_infer,
        schemas=fx["schemas"],
        projection=fx["projection"],
    )
    assert res is not None
    assert res.counts["propositions_total"] == 3
    assert res.counts["confirmed"] == 2
    assert res.counts["contradicted"] == 1
    assert res.counts["unique_to_independent_club"] == 1
    assert res.counts["overlapping_with_lanes"] == 1
    assert res.counts["promoted_findings"] == 1
    assert res.counts["promoted_poc_candidates"] == 1
    assert res.promoted_downstream_ref is not None

    # Publish job_inference_security_review instance so resolve_artifact_inputs discovers INDEPENDENT_CLUB_VERIFICATION
    handoff_doc = {
        "schema": "appsec-review/inference-review-handoff/3",
        "run_id": run_root.name,
        "independent_club_verification": {
            "path": res.report_ref["path"],
            "sha256": res.report_ref["sha256"],
        },
    }
    handoff_ref = _write_bound_ref(
        run_root,
        "jobs/job_inference_security_review/default/attempt_0001/out/scores_and_findings/inference-review-handoff.json",
        handoff_doc,
    )
    _publish_completed_instance(
        run_root,
        "job_inference_security_review",
        outputs={
            "publication.publish_handoff": {
                "schema": "appsec-review/inference-security-review-result/1",
                "artifact": handoff_ref,
                "independent_club_verification": res.report_ref,
            }
        },
    )

    # 1. Verify load_promoted_club_findings loads novel Proposition 1 ONLY (not Proposition 2 or 3)
    promoted = load_promoted_club_findings(run_root)
    assert promoted.manifest_ref == {
        "path": res.promoted_downstream_ref["path"],
        "sha256": res.promoted_downstream_ref["sha256"],
    }
    assert len(promoted.poc_candidates) == 1
    cand = promoted.poc_candidates[0]
    assert cand.claim_id == prop_novel.claim_id
    assert CLAIM_ID.fullmatch(cand.claim_id)
    assert PACKAGE_ID.fullmatch(cand.package_id)
    assert FINDING_ID.fullmatch(cand.finding_package_id)
    assert cand.state == "confirmed"
    assert cand.judge_verdict == "not_convened"
    assert cand.poc_basis.usable is True
    assert novel_ents["entry"] in cand.poc_basis.entry
    assert set(cand.poc_basis.path) >= {novel_ents["call"], novel_ents["sym"], novel_ents["sink"]}
    assert all(EVIDENCE_REF.fullmatch(ev) for ev in cand.evidence_refs)

    # Verify raw poc_candidates pass parse_candidates & check_against_review with 0 errors
    verif_doc = read_bound_json(run_root, res.report_ref)
    assert verif_doc["schema"] == INDEPENDENT_CLUB_VERIFICATION_SCHEMA
    re_parsed = parse_candidates(verif_doc["promoted_poc_candidates"])
    assert re_parsed == promoted.poc_candidates
    assert check_against_review(promoted.poc_candidates, promoted.findings) == []

    # Confirm Proposition 2 (overlapping hunt lane) and Proposition 3 (contradicted) were excluded
    promoted_claim_set = {c.claim_id for c in promoted.poc_candidates}
    assert prop_overlap.claim_id not in promoted_claim_set
    assert prop_contra.claim_id not in promoted_claim_set
    assert set(promoted.findings) == {cand.finding_package_id}

    # Verify finding-package/2 projection & on-disk schema validity
    f_proj = promoted.findings[cand.finding_package_id]
    assert f_proj["schema"] == FINDING_PACKAGE_SCHEMA
    assert f_proj["claim_id"] == prop_novel.claim_id
    assert f_proj["package_id"] == cand.package_id
    assert f_proj["lane"] == "hunt"
    assert f_proj["cohort"] == COHORT_ID
    assert f_proj["state"] == "confirmed"
    assert f_proj["weakness_cwe"] == "CWE-78"
    assert f_proj["security_predicate"] == "command_injection"
    assert f_proj["statement"] == prop_novel.neutral_predicate
    assert f_proj["affected_entities"] == list(prop_novel.affected_entities)
    assert f_proj["direct_evidence"] == list(cand.evidence_refs)
    assert f_proj["verifier_independent"] is True
    assert f_proj["sha256"] == cand.finding_package_sha256
    on_disk_finding = read_bound_json(run_root, {"path": f_proj["path"], "sha256": f_proj["sha256"]})
    assert fx["schemas"].errors("finding-package", on_disk_finding) == []

    # Verify package sidecar & build_view compatibility for job_poc_generation
    pkg_rec = promoted.package_records[cand.package_id]
    assert pkg_rec["lane"] == "hunt"
    pkg_doc = read_bound_json(run_root, pkg_rec)
    from appsec_review.jobs.accepted_review import open_source_context_core

    core = open_source_context_core(run_root, {"path": fx["manifest_path"].relative_to(run_root).as_posix(), "sha256": fx["manifest_sha"]})
    pkg_view = build_view(pkg_doc, core)
    assert pkg_view.document["schema"] == "appsec-review/review-package-view/1"

    # Verify confirmed relations & SourceReader compatibility for job_remediation_planning
    assert set(promoted.relations_by_claim) == {prop_novel.claim_id}
    rel_rows = promoted.relations_by_claim[prop_novel.claim_id]
    assert len(rel_rows) >= 4
    required_rel_keys = {
        "relation_id",
        "claim_id",
        "predicate",
        "kind",
        "entity_id",
        "entity_kind",
        "shard_id",
        "content_sha256",
        "admissibility",
        "complete",
        "locator",
    }
    for r_row in rel_rows:
        assert required_rel_keys <= set(r_row)
        assert fx["schemas"].errors("evidence-relation", r_row) == []

    ws_dir = tmp_path / "build_ws"
    ws_src = ws_dir / fx["src_rel"]
    ws_src.parent.mkdir(parents=True, exist_ok=True)
    ws_src.write_bytes(fx["src_text"].encode("utf-8"))
    fake_ws_unit = SimpleNamespace(
        workspace=ws_dir,
        workspace_manifest={fx["src_rel"]: fx["src_sha"]},
        identity=lambda: {"unit_id": "unit:gateway"},
    )
    fake_builds = SimpleNamespace(
        locate=lambda path: SimpleNamespace(unit=fake_ws_unit if path == fx["src_rel"] else None, code="not_found"),
    )
    reader = SourceReader(fake_builds, core, rel_rows)
    reader.resolve()
    assert reader.gaps == []
    assert fx["src_rel"] in reader.files
    assert reader.files[fx["src_rel"]]["sha256"] == fx["src_sha"]

    # 2. Verify job_final_publication_gate.attachments (bind_tree + club verification check) passes 100% cleanly
    gate_bindings: list[dict[str, str]] = []
    gate_attachments.bind_tree(run_root, verif_doc, gate_bindings)
    bound_paths = {b["path"] for b in gate_bindings}
    assert res.promoted_downstream_ref["path"] in bound_paths
    assert pkg_rec["path"] in bound_paths
    assert f_proj["path"] in bound_paths

    review_view = {
        "run_id": run_root.name,
        "review": {
            "accepted_manifest_sha256": fx["manifest_sha"],
            "ledger_head_sha256": LEDGER_HEAD,
        },
        "inputs": {"review_handoff": handoff_ref},
        "packages": [],
        "bindings": [],
    }
    irc_cap = gate_attachments._verify_independent_review_club(
        run_root,
        review_view,
        handoff_doc,
        repository_root=REPO_ROOT,
        enabled={"independent_review_club": True},
        bindings=gate_bindings,
    )
    assert irc_cap["enabled"] is True
    assert irc_cap["disposition"] == "SUCCEEDED"
    assert irc_cap["item_count"] == 3
    assert irc_cap["gap_count"] == 0


def _confirm(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
    label = _labels_by_kind(req)
    return ModelResult(proposal={"action": "final", "result": {
        "schema": "appsec-review/verifier-compact/1", "disposition": "confirmed", "why": "All of it holds.",
        "per_predicate": {name: {"stance": "supports", "cites": [label[kind]], "why": "Seen."} for name, kind in (
            ("affected_construct", "sink_site"), ("attacker_input_control", "entry_point"),
            ("source_to_sink_reachability", "call_site"), ("missing_or_ineffective_guard", "symbol"))},
    }}, input_tokens=100, output_tokens=50)


def test_a_club_statement_that_the_only_verifier_rejects_stays_open_and_is_not_promoted(tmp_path: Path) -> None:
    held, _ = _make_proposition("held", statement="The user name reaches the shell.")
    rejected, _ = _make_proposition("rejected", statement="The row count passes the array.", cwe_id="CWE-787",
                                   security_predicate=SecurityPredicate.MEMORY_CORRUPTION)
    fx = _build_club_bridge_fixture(tmp_path, propositions=[held, rejected])

    def infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        answer = _confirm(req, timeout_seconds=timeout_seconds)
        if req.task_input["input"]["claim"]["proposition_id"] == rejected.proposition_id:
            result = answer.proposal["result"]
            result.update(disposition="contradicted", why="The loader rejects the count.")
            result["per_predicate"]["security_impact"] = {      # no obligation of the claim, so it decides nothing by itself
                "stance": "contradicts", "cites": [_labels_by_kind(req)["symbol"]], "why": "Such a count never arrives."}
        return answer

    res = verify_independent_club_propositions(
        unit=fx["unit"], scope=fx["scope"], settings=fx["settings"], repository_root=REPO_ROOT, infer=infer,
        schemas=fx["schemas"], projection=fx["projection"])

    assert res is not None
    rows = {row["proposition_id"]: row for row in read_bound_json(fx["run_root"], res.report_ref)["propositions"]}
    kept, row = rows[held.proposition_id], rows[rejected.proposition_id]
    assert "verifier_objection" not in kept and kept["state"] in {"supported", "confirmed"}
    assert row["state"] == "insufficient_evidence"
    assert "The loader rejects the count." in row["verifier_objection"]["reason"]
    assert [cited["predicate"] for cited in row["verifier_objection"]["cited"]] == ["security_impact"]

    handoff = _write_bound_ref(
        fx["run_root"], "jobs/job_inference_security_review/default/attempt_0001/out/scores_and_findings/inference-review-handoff.json",
        {"schema": "appsec-review/inference-review-handoff/3", "run_id": fx["run_root"].name,
         "independent_club_verification": {key: res.report_ref[key] for key in ("path", "sha256")}})
    _publish_completed_instance(fx["run_root"], "job_inference_security_review", outputs={"publication.publish_handoff": {
        "schema": "appsec-review/inference-security-review-result/1", "artifact": handoff,
        "independent_club_verification": res.report_ref}})
    assert {item["claim_id"] for item in load_promoted_club_findings(fx["run_root"]).findings.values()} == {kept["claim_id"]}


@pytest.mark.parametrize("lane_says", ["something else", "the same", None])
def test_a_club_finding_names_the_claim_that_a_lane_has_about_the_same_place(tmp_path: Path, lane_says: str | None) -> None:
    """Here the lane's claim was contradicted. That says something about a club statement only if it is the same one."""
    raw, _ = _make_proposition("place", statement="The user name reaches the shell.")
    elsewhere, _ = _make_proposition("elsewhere", statement="The archive name reaches the shell.")
    props = deduplicate_verifier_propositions(
        [raw, replace(raw, proposition_id="prop-second", neutral_predicate="The host name reaches the shell."), elsewhere])
    known, = (prop for prop in props if prop.same_place_as and prop.claim_id == raw.claim_id)
    second, = (prop for prop in props if prop.same_place_as and prop.claim_id != raw.claim_id)
    lane_claim = Claim(
        claim_id=raw.claim_id, lane=Lane.LEAD, package_id="lead_pkg-" + "1" * 64, affected_entities=raw.affected_entities,
        weakness_cwe=raw.cwe_id, security_predicate=raw.security_predicate, preconditions=(), state=ClaimState.CONTRADICTED,
        statement=known.neutral_predicate if lane_says == "the same" else "A shell is started.")
    fx = _build_club_bridge_fixture(tmp_path, propositions=list(props), lane_b_claims=(lane_claim,) if lane_says else ())

    res = verify_independent_club_propositions(
        unit=fx["unit"], scope=fx["scope"], settings=fx["settings"], repository_root=REPO_ROOT, infer=_confirm,
        schemas=fx["schemas"], projection=fx["projection"])

    assert res is not None
    report = read_bound_json(fx["run_root"], res.report_ref)
    named = [{"claim_id": raw.claim_id, "lanes": ["lead"]}]
    records = {row["proposition_id"]: row for row in report["propositions"]}
    links = {known.proposition_id: named if lane_says == "something else" else None,
             second.proposition_id: named if lane_says else None, elsewhere.proposition_id: None}
    assert {name: row.get("same_place_lane_claims") for name, row in records.items()} == links
    kept = {prop.proposition_id: records[prop.proposition_id]["claim_id"] == prop.claim_id for prop in props}
    assert kept == {**dict.fromkeys(kept, True), known.proposition_id: lane_says != "something else"}
    assert len({row["claim_id"] for row in records.values()}) == 3
    assert {name: report["counts"][name] for name in ("places_total", "places_shared_with_lanes")} == {
        "places_total": 2, "places_shared_with_lanes": int(lane_says is not None)}

    handoff = _write_bound_ref(
        fx["run_root"], "jobs/job_inference_security_review/default/attempt_0001/out/scores_and_findings/inference-review-handoff.json",
        {"schema": "appsec-review/inference-review-handoff/3", "run_id": fx["run_root"].name,
         "independent_club_verification": {key: res.report_ref[key] for key in ("path", "sha256")}})
    _publish_completed_instance(fx["run_root"], "job_inference_security_review", outputs={"publication.publish_handoff": {
        "schema": "appsec-review/inference-security-review-result/1", "artifact": handoff,
        "independent_club_verification": res.report_ref}})
    findings = {row["claim_id"]: row for row in load_promoted_club_findings(fx["run_root"]).findings.values()}
    assert {claim: row.get("same_place_lane_claims") for claim, row in findings.items()} == {
        records[name]["claim_id"]: link for name, link in links.items()
        if name != known.proposition_id or lane_says != "the same"}


def test_supported_novel_finding_promotes_candidate_without_remediation_relations_and_skips_insufficient(
    tmp_path: Path,
) -> None:
    prop_supported, _ = _make_proposition(
        "supported",
        cwe_id="CWE-862",
        security_predicate=SecurityPredicate.AUTHZ_BYPASS,
        statement="Handler reaches admin store; upstream gateway auth check remains unverified.",
    )
    prop_insuff, _ = _make_proposition(
        "insuff",
        cwe_id="CWE-200",
        security_predicate=SecurityPredicate.INFO_DISCLOSURE,
        statement="Diagnostic endpoint exposure unresolved.",
    )
    fx = _build_club_bridge_fixture(tmp_path, propositions=[prop_supported, prop_insuff])
    run_root: Path = fx["run_root"]

    def fake_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        prop_id = req.task_input["input"]["claim"]["proposition_id"]
        by_kind = _labels_by_kind(req)
        entry_lbl = by_kind.get("entry_point") or next(iter(by_kind.values()))
        call_lbl = by_kind.get("call_site") or entry_lbl
        sink_lbl = by_kind.get("sink_site") or call_lbl

        if prop_id == "prop-supported":
            compact = {
                "schema": "appsec-review/verifier-compact/1",
                "disposition": "supported",
                "why": "Entry, reachability, and sink confirmed; guard status remains unresolved.",
                "per_predicate": {
                    "affected_construct": {"stance": "supports", "cites": [sink_lbl], "why": "Sink verified."},
                    "attacker_input_control": {"stance": "supports", "cites": [entry_lbl], "why": "Input verified."},
                    "source_to_sink_reachability": {"stance": "supports", "cites": [call_lbl], "why": "Path verified."},
                    "missing_or_ineffective_guard": {"stance": "unresolved", "cites": [], "why": "Middleware outside slice."},
                },
            }
        else:
            compact = {
                "schema": "appsec-review/verifier-compact/1",
                "disposition": "insufficient_evidence",
                "why": "No supporting construct resolved.",
                "per_predicate": {
                    "affected_construct": {"stance": "unresolved", "cites": [], "why": "Unresolved."},
                    "attacker_input_control": {"stance": "unresolved", "cites": [], "why": "Unresolved."},
                    "source_to_sink_reachability": {"stance": "unresolved", "cites": [], "why": "Unresolved."},
                    "missing_or_ineffective_guard": {"stance": "unresolved", "cites": [], "why": "Unresolved."},
                },
            }
        return ModelResult(proposal={"action": "final", "result": compact})

    res = verify_independent_club_propositions(
        unit=fx["unit"],
        scope=fx["scope"],
        settings=fx["settings"],
        repository_root=REPO_ROOT,
        infer=fake_infer,
        schemas=fx["schemas"],
        projection=fx["projection"],
    )
    assert res is not None
    assert res.counts["supported"] == 1
    assert res.counts["insufficient_evidence"] == 1
    assert res.counts["promoted_findings"] == 1

    _publish_completed_instance(run_root, "job_inference_security_review")
    promoted = load_promoted_club_findings(run_root)
    assert len(promoted.poc_candidates) == 1
    cand = promoted.poc_candidates[0]
    assert cand.claim_id == prop_supported.claim_id
    assert cand.state == "supported"
    assert cand.poc_basis.usable is True
    assert any("missing_or_ineffective_guard" in u for u in cand.poc_basis.unknowns)
    # Supported findings hydrate accepted relations so downstream dossier/OpenVEX verification resolves citations
    assert prop_supported.claim_id in promoted.relations_by_claim
    assert len(promoted.relations_by_claim[prop_supported.claim_id]) >= 1


def test_load_promoted_club_findings_empty_and_tamper_detection(tmp_path: Path) -> None:
    empty_run = tmp_path / "empty-run"
    empty_run.mkdir(parents=True)
    empty_res = load_promoted_club_findings(empty_run)
    assert empty_res == PromotedClubFindings()
    assert empty_res.manifest_ref is None

    prop_novel, _ = _make_proposition("tamper")
    fx = _build_club_bridge_fixture(tmp_path / "case2", propositions=[prop_novel])
    run_root: Path = fx["run_root"]

    def fake_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        by_kind = _labels_by_kind(req)
        lbls = list(by_kind.values())
        compact = {
            "schema": "appsec-review/verifier-compact/1",
            "disposition": "confirmed",
            "why": "Confirmed.",
            "per_predicate": {
                "affected_construct": {"stance": "supports", "cites": [lbls[0]], "why": "Verified."},
                "attacker_input_control": {"stance": "supports", "cites": [lbls[0]], "why": "Verified."},
                "source_to_sink_reachability": {"stance": "supports", "cites": [lbls[0]], "why": "Verified."},
                "missing_or_ineffective_guard": {"stance": "supports", "cites": [lbls[0]], "why": "Verified."},
            },
        }
        return ModelResult(proposal={"action": "final", "result": compact})

    res = verify_independent_club_propositions(
        unit=fx["unit"],
        scope=fx["scope"],
        settings=fx["settings"],
        repository_root=REPO_ROOT,
        infer=fake_infer,
        schemas=fx["schemas"],
        projection=fx["projection"],
    )
    assert res is not None
    _publish_completed_instance(run_root, "job_inference_security_review")
    loaded = load_promoted_club_findings(run_root)
    assert len(loaded.poc_candidates) == 1

    # Tamper with the bound finding-package/2 file and verify load_promoted_club_findings rejects it
    finding_info = next(iter(loaded.findings.values()))
    finding_disk_path = run_root / finding_info["path"]
    tampered = json.loads(finding_disk_path.read_text(encoding="utf-8"))
    tampered["title"] = "tampered title"
    finding_disk_path.write_text(json.dumps(tampered), encoding="utf-8")

    with pytest.raises(IntegrityError):
        load_promoted_club_findings(run_root)



def test_synthesize_promoted_club_finding_determinism_and_guardrails(tmp_path: Path) -> None:
    from appsec_review.review.identity import make_id
    from appsec_review.review.models import Admissibility, EvidenceRelation, RelationKind

    prop, ents = _make_proposition("direct-synth")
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
    rel = EvidenceRelation(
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
    schemas = SchemaSet(REPO_ROOT / SCHEMA_DIRECTORY)

    # Contradicted returns None
    assert (
        synthesize_promoted_club_finding(
            run_root=tmp_path,
            out_dir=tmp_path / "out1",
            run_id="run-det",
            manifest_sha256="6" * 64,
            ledger_head_sha256="7" * 64,
            proposition=prop,
            claim=claim,
            adjudication_id=adj_id,
            state=ClaimState.CONTRADICTED,
            deciding_row="contradicted",
            counted_relation_ids=(rel.relation_id,),
            relations=(rel,),
            schemas=schemas,
        )
        is None
    )

    # Identical inputs produce byte-identical deterministic IDs and digests
    s1 = synthesize_promoted_club_finding(
        run_root=tmp_path,
        out_dir=tmp_path / "out_a",
        run_id="run-det",
        manifest_sha256="6" * 64,
        ledger_head_sha256="7" * 64,
        proposition=prop,
        claim=claim,
        adjudication_id=adj_id,
        state=ClaimState.CONFIRMED,
        deciding_row="confirmed_independent",
        counted_relation_ids=(rel.relation_id,),
        relations=(rel,),
        verifier_cell_id=cell_id,
        verifier_independent=True,
        schemas=schemas,
    )
    s2 = synthesize_promoted_club_finding(
        run_root=tmp_path,
        out_dir=tmp_path / "out_b",
        run_id="run-det",
        manifest_sha256="6" * 64,
        ledger_head_sha256="7" * 64,
        proposition=prop,
        claim=claim,
        adjudication_id=adj_id,
        state=ClaimState.CONFIRMED,
        deciding_row="confirmed_independent",
        counted_relation_ids=(rel.relation_id,),
        relations=(rel,),
        verifier_cell_id=cell_id,
        verifier_independent=True,
        schemas=schemas,
    )
    assert s1 is not None and s2 is not None
    assert s1.package_id == s2.package_id
    assert s1.finding_package_id == s2.finding_package_id
    assert s1.poc_candidate == s2.poc_candidate
    assert s1.finding_ref["sha256"] == s2.finding_ref["sha256"]
    assert s1.package_ref["sha256"] == s2.package_ref["sha256"]

    # Rejects SAST tool_observation entity injection
    with pytest.raises(IntegrityError, match="tool_observation"):
        synthesize_promoted_club_finding(
            run_root=tmp_path,
            out_dir=tmp_path / "out_bad",
            run_id="run-det",
            manifest_sha256="6" * 64,
            ledger_head_sha256="7" * 64,
            proposition=prop,
            claim=claim,
            adjudication_id=adj_id,
            state=ClaimState.CONFIRMED,
            deciding_row="confirmed_independent",
            counted_relation_ids=(rel.relation_id,),
            relations=(rel,),
            granted_entities=("asr:tool_observation:" + "8" * 64,),
            schemas=schemas,
        )



def test_promoted_club_findings_produce_score_packages_and_export_cleanly_to_sarif_and_archive(tmp_path: Path) -> None:
    from dataclasses import replace
    import importlib.util
    from appsec_review.jobs.accepted_review import merge_promoted_club_into_verified_review
    from appsec_review.reporting.detailed_finding_report import _extract_severity
    from appsec_review.reporting.sarif_export import export_sarif_bundle
    from appsec_review.review.identity import make_id
    from appsec_review.review.models import Admissibility, EvidenceRelation, RelationKind

    run_root = tmp_path / "2026-12-24-0001"
    out_dir = run_root / "jobs" / "job_inference_security_review" / "default" / "attempt_0001" / "out" / "independent_club_verification"
    out_dir.mkdir(parents=True, exist_ok=True)
    schemas = SchemaSet(REPO_ROOT / SCHEMA_DIRECTORY)

    prop_uaf, ents_uaf = _make_proposition("uaf-crit")
    prop_uaf = replace(prop_uaf, cwe_id="CWE-416", security_predicate=SecurityPredicate.USE_AFTER_FREE)
    claim_uaf = Claim(
        claim_id=prop_uaf.claim_id,
        lane=Lane.HUNT,
        package_id=f"independent_club:{prop_uaf.proposition_id}",
        affected_entities=prop_uaf.affected_entities,
        weakness_cwe="CWE-416",
        security_predicate=SecurityPredicate.USE_AFTER_FREE,
        preconditions=(),
        statement=prop_uaf.neutral_predicate,
    )
    cell_id = "cell-" + "2" * 64
    rel_uaf = EvidenceRelation(
        relation_id=make_id("evidence_relation", 1, {"claim": claim_uaf.claim_id, "ent": ents_uaf["sink"]}),
        claim_id=claim_uaf.claim_id,
        predicate=Predicate.AFFECTED_CONSTRUCT,
        kind=RelationKind.SUPPORTS,
        entity_id=ents_uaf["sink"],
        entity_kind="sink_site",
        admissibility=Admissibility.DIRECT,
        shard_id="graph-default",
        content_sha256="4" * 64,
        locator="src/engine/client/client.cpp:2404-2408",
        complete=True,
        producing_cell_id=cell_id,
        retrieval_receipt_sha256="5" * 64,
    )
    syn = synthesize_promoted_club_finding(
        run_root=run_root,
        out_dir=out_dir,
        run_id=run_root.name,
        manifest_sha256="6" * 64,
        ledger_head_sha256="7" * 64,
        proposition=prop_uaf,
        claim=claim_uaf,
        adjudication_id="adjudication-" + "3" * 64,
        state=ClaimState.CONFIRMED,
        deciding_row="confirmed_independent",
        counted_relation_ids=(rel_uaf.relation_id,),
        relations=(rel_uaf,),
        verifier_cell_id=cell_id,
        verifier_independent=True,
        verifier_model_distinct=True,
        schemas=schemas,
    )
    assert syn is not None
    assert len(syn.score_refs) == 1
    assert len(syn.finding_package_doc["scores"]) == 1
    assert syn.finding_package_doc["ship_block"]["inputs"]["technical_severity"]["rating"] == "critical"
    assert syn.finding_package_doc["ship_block"]["status"] == "ship_blocking"
    assert "unscored_independent_club_finding" not in syn.finding_package_doc["ship_block"]["inputs"]["technical_severity"]["missing_factors"]
    assert syn.finding_projection["ship_block"]["technical_severity"] == "critical"
    assert len(syn.finding_projection["scores"]) == 1

    # Detailed finding report extracts CRITICAL directly from raw or projected package
    assert _extract_severity(syn.finding_package_doc, {})[0] == "CRITICAL"
    assert _extract_severity(syn.finding_projection, {})[0] == "CRITICAL"

    # SARIF export keeps the finding with zero sarif_record_omitted gaps
    sarif_bundle = export_sarif_bundle(
        [{
            "finding_package_id": syn.finding_package_id,
            "claim_id": syn.claim_id,
            "title": syn.finding_package_doc["title"],
            "severity": syn.finding_projection["ship_block"]["technical_severity"],
            "cwe": "CWE-416",
            "security_predicate": "use_after_free",
            "path": "src/engine/client/client.cpp",
            "start_line": 2404,
            "end_line": 2408,
        }],
        run_id=run_root.name,
    )
    assert sarif_bundle.gaps == ()

    # Archive script reads ship_block.inputs.technical_severity.rating instead of marking unrated
    spec = importlib.util.spec_from_file_location("arc_mod", REPO_ROOT / "scripts" / "archive-run-comparison.py")
    assert spec is not None and spec.loader is not None
    arc_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(arc_mod)
    isr_cur = run_root / "jobs" / "job_inference_security_review" / "default" / "current"
    isr_cur.parent.mkdir(parents=True, exist_ok=True)
    if not isr_cur.exists():
        isr_cur.symlink_to("attempt_0001")
    rows, by_state = arc_mod._collect_findings_rows(run_root)
    assert len(rows) == 1 and rows[0]["severity"] == "critical" and by_state["confirmed"] == 1
