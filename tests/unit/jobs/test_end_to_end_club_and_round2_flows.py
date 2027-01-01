"""End-to-end Wave-4 Chunk 12 unit tests: Club downstream promotion, peelf writer_task facts, and selective Round 2."""
from __future__ import annotations

import copy
from dataclasses import replace
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Mapping
import pytest
from unittest.mock import patch

from appsec_review.config import (
    InferenceSecurityReviewSettings,
    load_config,
    parse_inference_review_settings,
    profile_override_keys,
)
from appsec_review.config.inference_review import semantic_settings_sha256, semantic_settings_view
from appsec_review.config.remediation import RemediationBounds
from appsec_review.guidance import load_persona_covers, load_registry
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
from appsec_review.inference import ModelResult, ReviewModelRequest
from appsec_review.jobs import completion_contracts as contracts
from appsec_review.jobs.bound_artifacts import artifact_ref
from appsec_review.jobs.engineering_contracts import POC_GENERATION_SCHEMA
from appsec_review.jobs.job_final_publication_gate import attachments as gate_attachments
from appsec_review.jobs.job_inference_security_review.independent_club_bridge import (
    load_promoted_club_findings,
    verify_independent_club_propositions,
)
from appsec_review.jobs.job_inference_security_review.job import _taxonomy
from appsec_review.jobs.job_inference_security_review.schemas import SCHEMA_DIRECTORY, SchemaSet
from appsec_review.jobs.job_inference_security_review.teams import (
    PackageWork,
    ReviewContext,
    run_team,
)
from appsec_review.jobs.job_poc_generation import inputs as poc_inputs
from appsec_review.jobs.job_poc_generation.brief import PEELF_DISSECTION_PRODUCER
from appsec_review.jobs.job_poc_generation.candidates import FIELD as POC_FIELD
from appsec_review.jobs.job_poc_generation.statuses import STATUSES as POC_STATUSES
from appsec_review.jobs.job_remediation_planning import inputs as rp_inputs
from appsec_review.jobs.job_remediation_validation import inputs as rv_inputs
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
from appsec_review.retrieval.index import IndexSelection
from appsec_review.review.budget import JobBudget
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
from appsec_review.review.ledger import ClaimView, Projection
from appsec_review.review.models import (
    Claim,
    IntegrityError,
    Lane,
    Predicate,
    SecurityPredicate,
)
from appsec_review.review.scope import AcceptedScope, SourceFile
from appsec_review.review.teams import ReviewTeamSemaphore
from appsec_review.runtime.artifacts import flip_current_symlink, write_instance_status
from appsec_review.storage import atomic_json, canonical_json, file_sha256
from tests.config_support import toml_document

REPO_ROOT = Path(__file__).resolve().parents[3]
EXPECTED_DEFAULT_SEMANTIC_SHA256 = "12afea772e200ff6d43e037b999873f3affcca8fff256fbc24da4614321d8cd1"
SNAPSHOT = "a" * 64
FINGERPRINT = "b" * 64
LEDGER_HEAD = "d" * 64


def _loc(path: str, file_sha: str, start_line: int = 1, end_line: int = 8) -> SourceLocation:
    return SourceLocation(
        SNAPSHOT, path, file_sha, 0, 128, start_line, end_line, 1, 2, {"tool": "fixture"}, "exact", 1.0,
    )


def _write_bound_ref(run_root: Path, rel_path: str, doc: Mapping[str, Any]) -> dict[str, Any]:
    path = run_root / rel_path
    atomic_json(path, doc)
    return {"path": rel_path, "sha256": file_sha256(path)}


def _write_club_ref(run_root: Path, rel_path: str, doc: Mapping[str, Any]) -> dict[str, Any]:
    path = run_root / rel_path
    atomic_json(path, doc)
    return {"path": rel_path, "sha256": file_sha256(path), "size_bytes": path.stat().st_size}


def _publish_completed_instance(
    run_root: Path,
    job_id: str,
    *,
    attempt_id: str = "attempt_0001",
    outputs: Mapping[str, Any] | None = None,
) -> dict[str, str]:
    from appsec_review.jobs.accepted_review import accepted_handoff_binding

    inst_dir = run_root / "jobs" / job_id / "default"
    attempt_dir = inst_dir / attempt_id
    attempt_dir.mkdir(parents=True, exist_ok=True)
    if outputs is not None:
        atomic_json(attempt_dir / "result.json", {"job_id": job_id, "run_id": run_root.name, "outputs": dict(outputs)})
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
    bound = accepted_handoff_binding(run_root, job_id)
    assert bound is not None
    return bound[1]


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


def test_selective_followup_config_hybrid_profile_and_default_semantic_sha_unchanged() -> None:
    raw_toml = toml_document(REPO_ROOT / "appsec-review.toml")
    raw_settings = copy.deepcopy(raw_toml["jobs"]["job_inference_security_review"]["settings"])

    default_settings = parse_inference_review_settings(raw_settings)
    assert default_settings.rounds.selective_followup_enabled is False
    default_view = semantic_settings_view(default_settings)
    assert "selective_followup_enabled" not in default_view["settings"]["rounds"]
    assert semantic_settings_sha256(default_settings) == EXPECTED_DEFAULT_SEMANTIC_SHA256

    enabled_raw = copy.deepcopy(raw_settings)
    enabled_raw["rounds"]["selective_followup_enabled"] = True
    enabled_settings = parse_inference_review_settings(enabled_raw)
    assert enabled_settings.rounds.selective_followup_enabled is True
    enabled_view = semantic_settings_view(enabled_settings)
    assert enabled_view["settings"]["rounds"]["selective_followup_enabled"] is True
    assert semantic_settings_sha256(enabled_settings) != EXPECTED_DEFAULT_SEMANTIC_SHA256

    hybrid_doc = toml_document(REPO_ROOT / "profiles" / "copilot-prod-hybrid.toml")
    override_keys = profile_override_keys(hybrid_doc)
    assert "jobs.job_inference_security_review.settings.rounds.selective_followup_enabled" in override_keys

    hybrid_cfg = load_config(REPO_ROOT / "appsec-review.toml", profile="copilot-prod-hybrid", overlay="")
    hybrid_typed = hybrid_cfg.job("job_inference_security_review").typed_settings
    assert isinstance(hybrid_typed, InferenceSecurityReviewSettings)
    assert hybrid_typed.rounds.max_rounds == 1
    assert hybrid_typed.rounds.selective_followup_enabled is True


def test_end_to_end_novel_club_promotion_through_poc_remediation_validation_and_gate(tmp_path: Path) -> None:
    run_id = "2026-12-15-0001"
    run_root = tmp_path / run_id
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
    ent_entry = LogicalIdentity.derive(EntityKind.ENTRY_POINT, SNAPSHOT, {"slug": "novel", "k": "entry"}).value
    ent_call = LogicalIdentity.derive(EntityKind.CALL_SITE, SNAPSHOT, {"slug": "novel", "k": "call"}).value
    ent_sym = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"slug": "novel", "k": "sym"}).value
    ent_sink = LogicalIdentity.derive(EntityKind.SINK_SITE, SNAPSHOT, {"slug": "novel", "k": "sink"}).value
    lane_ent_sym = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"slug": "lane", "k": "sym"}).value

    affected_club = (ent_sym, ent_sink)
    club_claim_id = claim_identity(affected_club, "CWE-78", SecurityPredicate.COMMAND_INJECTION)
    prop_novel = NeutralVerifierProposition(
        proposition_id="prop-novel",
        claim_id=club_claim_id,
        area_id="area:gateway",
        component_id="component:gateway",
        neutral_predicate="Gateway handle_request passes raw_cmd into execute_admin_op and raw_exec_sink unguarded.",
        security_predicate=SecurityPredicate.COMMAND_INJECTION,
        cwe_id="CWE-78",
        required_predicates=(
            Predicate.AFFECTED_CONSTRUCT,
            Predicate.ATTACKER_INPUT_CONTROL,
            Predicate.SOURCE_TO_SINK_REACHABILITY,
            Predicate.MISSING_OR_INEFFECTIVE_GUARD,
        ),
        affected_entities=affected_club,
        admitted_evidence_ids=(ent_entry, ent_call, ent_sym, ent_sink),
        graph_scopes=("call_graph", "dataflow"),
        disputed_by_embedded_blue=False,
        blue_disposition=None,
        forbidden_markers=("secret-club-marker-novel",),
        origin_actor_records=(
            {
                "actor_id": "actor-" + sha256_hex({"origin": "novel"}),
                "provider": "origin-provider",
                "model": "origin-club-model",
                "conversation_id": "club-conv-novel",
            },
        ),
    )

    source_shard_path = run_root / "data" / "indices" / "source" / "source-default.sqlite"
    src_builder = IndexBuilder(
        source_shard_path, name="source", fingerprint=FINGERPRINT, target_snapshot=SNAPSHOT, shard_id="source-default",
    )
    src_builder.add_entity(
        EntityRecord(src_ident, src_rel, src_rel, src_text, {"path": src_rel, "sha256": src_sha}, _loc(src_rel, src_sha, 1, 6))
    )
    src_shard_sha = src_builder.build()
    src_index = IndexIdentity(
        "source", "appsec-review/retrieval-index/2", src_shard_sha, FINGERPRINT,
        source_shard_path.relative_to(run_root).as_posix(), {"job": "job_target_catalog"}, (), "source-default",
    )

    graph_shard_path = run_root / "data" / "indices" / "graph" / "graph-default.sqlite"
    graph_builder = IndexBuilder(
        graph_shard_path, name="graph", fingerprint=FINGERPRINT, target_snapshot=SNAPSHOT, shard_id="graph-default",
    )
    for eid, name, line_no in (
        (ent_entry, "handle_request", 1),
        (ent_call, "dispatch_call", 2),
        (ent_sym, "execute_admin_op", 4),
        (ent_sink, "raw_exec_sink", 5),
        (lane_ent_sym, "handle_request", 1),
    ):
        graph_builder.add_entity(
            EntityRecord(
                LogicalIdentity.parse(eid),
                f"id:{name}",
                name,
                f"{name} at {src_rel}:{line_no}",
                {"admissibility": {"direct_eligible": True}, "result": {"function": name}},
                _loc(src_rel, src_sha, line_no, min(6, line_no + 1)),
            )
        )
    graph_shard_sha = graph_builder.build()
    graph_index = IndexIdentity(
        "graph", "appsec-review/retrieval-index/2", graph_shard_sha, FINGERPRINT,
        graph_shard_path.relative_to(run_root).as_posix(), {"job": "job_code_graph_index"}, (), "graph-default",
    )

    manifest_path = run_root / "data" / "indices" / "manifests" / "accepted.json"
    write_manifest(manifest_path, run_id=run_id, target_snapshot=SNAPSHOT, target_root=target_root, indexes=(src_index, graph_index))
    manifest_sha = file_sha256(manifest_path)
    manifest_rel = manifest_path.relative_to(run_root).as_posix()

    prod_pairs = (("job_target_catalog", "source"), ("job_code_graph_index", "graph"))
    selection = IndexSelection(producer_indexes=prod_pairs, custody_outputs=())
    read_view_sha = selection.view_identity(manifest_sha)

    club_base = "jobs/job_independent_review_club/default/attempt_0001/out"
    all_eids = sorted({src_id, ent_entry, ent_call, ent_sym, ent_sink, lane_ent_sym})
    board_ref = _write_club_ref(
        run_root,
        f"{club_base}/club_board_and_coverage/board.json",
        {
            "schema": BOARD_SCHEMA,
            "run_id": run_id,
            "read_view_sha256": read_view_sha,
            "binary_evidence_present": False,
            "index_selection": {"producer_indexes": [list(p) for p in prod_pairs], "custody_outputs": []},
            "board_items": [
                {"area_id": "area:gateway", "component_id": "component:gateway", "source_paths": [src_rel], "entity_ids": all_eids}
            ],
        },
    )
    obs_ref = _write_club_ref(run_root, f"{club_base}/sealed_observations/observations.json", {"schema": "appsec-review/independent-club-observation/1", "items": []})
    blue_ref = _write_club_ref(run_root, f"{club_base}/embedded_blue_challenges/challenges.json", {"schema": "appsec-review/independent-club-challenge/1", "items": []})
    followup_ref = _write_club_ref(run_root, f"{club_base}/autonomous_followup_ledger/followup-ledger.json", {"schema": FOLLOWUP_LEDGER_SCHEMA, "items": []})
    vh_ref = _write_club_ref(
        run_root,
        f"{club_base}/verifier_handoffs/verifier-handoffs.json",
        {"schema": PROPOSITION_HANDOFF_SCHEMA, "propositions": [prop_novel.to_dict()], "verifier_views": [prop_novel.verifier_view()]},
    )
    acct_ref = _write_club_ref(
        run_root,
        f"{club_base}/club_accounting_and_metrics/accounting.json",
        {"schema": COHORT_ACCOUNTING_SCHEMA, "sast_blind": True, "leaked_sast_fields": [], "verifier_handoffs_emitted": 1},
    )
    metrics_ref = _write_club_ref(run_root, f"{club_base}/club_accounting_and_metrics/metrics.json", {"schema": "appsec-review/independent-club-metrics/1"})
    timeline_ref = _write_club_ref(run_root, f"{club_base}/club_operator_timeline/timeline.json", {"schema": "appsec-review/independent-club-timeline/1", "events": []})
    club_summary_ref = _write_club_ref(
        run_root,
        f"{club_base}/club_accounting_and_metrics/handoff.json",
        {
            "schema": CLUB_HANDOFF_SCHEMA,
            "run_id": run_id,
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
        outputs={"publication.publish_handoff": {"schema": CLUB_JOB_SCHEMA, "artifact": club_summary_ref}},
    )

    isr_attempt = run_root / "jobs" / "job_inference_security_review" / "default" / "attempt_0001"
    unit = SimpleNamespace(
        job=SimpleNamespace(
            run_root=run_root,
            run_id=run_id,
            attempt_id="attempt_0001",
            attempt_root=isr_attempt,
            output_dir=lambda art: isr_attempt / "out" / art.name,
        )
    )
    scope = AcceptedScope(
        run_id=run_id, run_root=run_root, manifest_path=manifest_path, manifest_sha256=manifest_sha,
        target_snapshot=SNAPSHOT, shards=(), components=(), build_units=(),
        source_files=(SourceFile(src_rel, src_id, "cpp"),), producers=(), freshness={}, gaps=(),
    )
    raw_toml = toml_document(REPO_ROOT / "appsec-review.toml")
    settings = parse_inference_review_settings(raw_toml["jobs"]["job_inference_security_review"]["settings"])
    review_schemas = SchemaSet(REPO_ROOT / SCHEMA_DIRECTORY)

    lane_hex = "1" * 64
    lane_claim_id = f"claim-{lane_hex}"
    lane_pkg_id = f"finding_lead-{lane_hex}"
    lane_finding_id = f"finding-{lane_hex}"
    lane_evrel_id = f"evrel-{lane_hex}"
    lane_adj_id = "adjudication-" + "6" * 64
    lane_claim = Claim(
        claim_id=lane_claim_id, lane=Lane.LEAD, package_id=lane_pkg_id,
        affected_entities=(lane_ent_sym,), weakness_cwe="CWE-120",
        security_predicate=SecurityPredicate.MEMORY_CORRUPTION, preconditions=(), statement="Lane A finding.",
    )
    projection = Projection(
        head=LEDGER_HEAD,
        claims={
            lane_claim_id: ClaimView(
                claim=lane_claim, history=(), proposal_sha256s=(),
                proposal_lanes=(Lane.LEAD,), origin_lanes=(Lane.LEAD,),
                proposal_packages=(lane_pkg_id,), statement_disagreement=False,
            )
        },
        relations={},
        gaps=(),
        cells={},
    )

    def fake_verifier_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        assert timeout_seconds > 0
        by_kind = _labels_by_kind(req)
        entry_lbl = by_kind.get("entry_point") or next(iter(by_kind.values()))
        call_lbl = by_kind.get("call_site") or entry_lbl
        sym_lbl = by_kind.get("symbol") or call_lbl
        sink_lbl = by_kind.get("sink_site") or sym_lbl
        compact = {
            "schema": "appsec-review/verifier-compact/1",
            "disposition": "confirmed",
            "why": "Independent verification confirmed all required predicates.",
            "per_predicate": {
                "affected_construct": {"stance": "supports", "cites": [sink_lbl, sym_lbl], "why": "Sink verified."},
                "attacker_input_control": {"stance": "supports", "cites": [entry_lbl], "why": "Entry verified."},
                "source_to_sink_reachability": {"stance": "supports", "cites": [call_lbl], "why": "Call verified."},
                "missing_or_ineffective_guard": {"stance": "supports", "cites": [sym_lbl], "why": "No guard."},
            },
        }
        return ModelResult(proposal={"action": "final", "result": compact}, input_tokens=80, output_tokens=40)

    club_res = verify_independent_club_propositions(
        unit=unit, scope=scope, settings=settings, repository_root=REPO_ROOT,
        infer=fake_verifier_infer, schemas=review_schemas, projection=projection,
    )
    assert club_res is not None
    assert club_res.counts["promoted_findings"] == 1
    assert club_res.counts["promoted_poc_candidates"] == 1

    scope_ref = _write_bound_ref(
        run_root,
        "jobs/job_inference_security_review/default/attempt_0001/out/review_accepted_scope/evidence-map.json",
        {"manifest_sha256": manifest_sha, "manifest_path": manifest_rel},
    )
    lane_pkg_doc = {
        "package_id": lane_pkg_id,
        "lane": "lead",
        "neighborhood": {"function": {"name": "handle_request", "path": src_rel, "start_line": 1, "end_line": 3}},
    }
    lane_pkg_ref = _write_bound_ref(run_root, "jobs/job_inference_security_review/default/attempt_0001/pkg_lead.json", lane_pkg_doc)
    lead_set_ref = _write_bound_ref(
        run_root,
        "jobs/job_inference_security_review/default/attempt_0001/lead_set.json",
        {"packages": [{"package_id": lane_pkg_id, "path": lane_pkg_ref["path"], "sha256": lane_pkg_ref["sha256"]}]},
    )
    hunt_set_ref = _write_bound_ref(
        run_root,
        "jobs/job_inference_security_review/default/attempt_0001/hunt_set.json",
        {"packages": []},
    )
    lane_basis = {
        "entry": [ent_entry],
        "path": [ent_call],
        "trigger": [{"field": "raw_cmd", "where": "arg 1", "constraint": "len > 0", "why": "reaches sink"}],
        "input_format": "C string",
        "preconditions": [],
        "expected_observation": "compile-only check",
        "unknowns": [],
    }
    lane_finding_ref = _write_bound_ref(
        run_root,
        f"jobs/job_inference_security_review/default/attempt_0001/findings/{lane_finding_id}.json",
        {"finding_package_id": lane_finding_id, "claim_id": lane_claim_id, "state": "confirmed"},
    )
    lane_cand_entry = {
        "claim_id": lane_claim_id,
        "package_id": lane_pkg_id,
        "state": "confirmed",
        "judge_verdict": "red_correct",
        "poc_basis": {"sha256": hashlib.sha256(canonical_json(lane_basis)).hexdigest(), "brief": lane_basis},
        "finding_package": {"finding_package_id": lane_finding_id, "sha256": lane_finding_ref["sha256"]},
        "evidence_refs": [lane_evrel_id],
    }
    lane_rel_row = {
        "relation_id": lane_evrel_id,
        "claim_id": lane_claim_id,
        "predicate": "affected_construct",
        "kind": "supports",
        "entity_id": lane_ent_sym,
        "entity_kind": "symbol",
        "shard_id": "graph-default",
        "content_sha256": "4" * 64,
        "admissibility": "direct",
        "complete": True,
        "locator": f"{src_rel}:1",
    }
    proj_ref = _write_bound_ref(
        run_root,
        "jobs/job_inference_security_review/default/attempt_0001/projection.json",
        {"relations": {lane_claim_id: [lane_rel_row]}},
    )
    review_handoff_doc = {
        "schema": "appsec-review/inference-review-handoff/3",
        "run_id": run_id,
        POC_FIELD: [lane_cand_entry],
        "independent_club_verification": {
            "path": club_res.report_ref["path"],
            "sha256": club_res.report_ref["sha256"],
        },
    }
    review_handoff_ref = _write_bound_ref(
        run_root,
        "jobs/job_inference_security_review/default/attempt_0001/out/scores_and_findings/inference-review-handoff.json",
        review_handoff_doc,
    )
    job_handoff_ref = _publish_completed_instance(
        run_root,
        "job_inference_security_review",
        outputs={
            "scope.accept_manifest": {"artifact": scope_ref},
            "packages.assemble_lead_packages": {"artifact": lead_set_ref},
            "packages.assemble_hunt_packages": {"artifact": hunt_set_ref},
            "publication.publish_handoff": {
                "schema": "appsec-review/inference-security-review-result/1",
                "artifact": review_handoff_ref,
                "independent_club_verification": club_res.report_ref,
            },
        },
    )

    # The filtered issue stream takes the lane's claims from the ledger.
    _write_bound_ref(run_root, "jobs/job_inference_security_review/default/attempt_0001/out/claim_ledger/projection.json",
                     {"claims": [{"claim_id": lane_claim_id, "state": "confirmed"}]})

    lane_finding_proj = {
        "finding_package_id": lane_finding_id,
        "path": lane_finding_ref["path"],
        "sha256": lane_finding_ref["sha256"],
        "claim_id": lane_claim_id,
        "adjudication_id": lane_adj_id,
        "lane": "lead",
        "state": "confirmed",
        "label": "confirmed",
        "title": "Lane A overflow",
        "judge_verdict": {"verdict": "red_correct", "disagrees_with_state": False, "verdict_ids": ["v1"]},
        "direct_evidence": [lane_evrel_id],
        "attack_chains": [],
        "scores": [],
        "ship_block": {"technical_severity": "high", "status": "ship_blocking", "reasons": []},
    }
    verified_review_doc = {
        "run_id": run_id,
        "inputs": {
            "review_handoff": review_handoff_ref,
            "job_handoff": job_handoff_ref,
            "projection": proj_ref,
        },
        "review": {
            "accepted_manifest_sha256": manifest_sha,
            "ledger_head_sha256": LEDGER_HEAD,
            "status": "SUCCEEDED",
        },
        "partition": {"confirmed": [lane_finding_id], "supported": []},
        "packages": [lane_finding_proj],
        "bindings": [review_handoff_ref, job_handoff_ref, proj_ref],
    }

    promoted = load_promoted_club_findings(run_root)
    assert len(promoted.poc_candidates) == 1
    club_cand = promoted.poc_candidates[0]
    club_finding_proj = promoted.findings[club_cand.finding_package_id]

    with patch(
        "appsec_review.jobs.job_poc_generation.inputs.load_accepted_review",
        return_value=SimpleNamespace(document=copy.deepcopy(verified_review_doc),
                                     degraded_after_retry_fault=False),
    ):
        poc_ver = poc_inputs.verify_inputs(run_root, review_schemas=review_schemas)

    assert {c.claim_id for c in poc_ver.candidates} == {lane_claim_id, club_cand.claim_id}
    assert set(poc_ver.findings) == {lane_finding_id, club_cand.finding_package_id}
    assert set(poc_ver.package_records) == {lane_pkg_id, club_cand.package_id}
    loaded_club_pkg = poc_inputs.load_package(run_root, poc_ver, club_cand.package_id)
    assert loaded_club_pkg is not None
    assert loaded_club_pkg["package_id"] == club_cand.package_id
    assert poc_inputs.sink_of(loaded_club_pkg)["name"] == "execute_admin_op"
    assert promoted.manifest_ref in poc_ver.bindings

    with patch(
        "appsec_review.jobs.accepted_review.load_accepted_review",
        return_value=SimpleNamespace(document=copy.deepcopy(verified_review_doc),
                                     degraded_after_retry_fault=False),
    ):
        rem_review = rp_inputs.load_review(run_root, REPO_ROOT, RemediationBounds())

    confirmed = rp_inputs.confirmed_findings(run_root, rem_review)
    assert {f["finding_package_id"] for f in confirmed} == {lane_finding_id, club_cand.finding_package_id}
    lane_rels = rp_inputs.evidence_relations(run_root, rem_review, lane_finding_proj)
    assert [r["relation_id"] for r in lane_rels] == [lane_evrel_id]
    club_rels = rp_inputs.evidence_relations(run_root, rem_review, club_finding_proj)
    assert {r["relation_id"] for r in club_rels} == set(club_finding_proj["direct_evidence"])

    core = RetrievalCore(tmp_path, run_id, manifest_path=manifest_path, manifest_sha256=manifest_sha)
    ws_unit = SimpleNamespace(
        workspace=target_root,
        workspace_manifest={src_rel: src_sha},
        identity=lambda: {"unit_id": "unit:gateway"},
    )
    fake_builds = SimpleNamespace(
        locate=lambda path: SimpleNamespace(unit=ws_unit if path == src_rel else None, code="not_found"),
    )
    club_reader = rp_inputs.SourceReader(fake_builds, core, club_rels)
    club_reader.resolve()
    assert club_reader.gaps == []
    assert src_rel in club_reader.files

    poc_rows = [
        {
            "claim_id": cand.claim_id,
            "package_id": cand.package_id,
            "state": cand.state,
            "judge_verdict": cand.judge_verdict,
            "finding_package": {
                "finding_package_id": cand.finding_package_id,
                "sha256": cand.finding_package_sha256,
            },
            "poc_basis_sha256": cand.poc_basis.sha256,
            "status": "not_applicable",
            "reason": "bounded compile-only check",
            "description": "Compile-only non-execution check.",
            "functions": None,
            "files": None,
            "brief": None,
            "writer_receipt": None,
            "gaps": [],
            **contracts.nonexecution_assurance(),
        }
        for cand in poc_ver.candidates
    ]
    poc_summary = {
        "schema": POC_GENERATION_SCHEMA,
        "run_id": run_id,
        "upstream": {
            "review_handoff": review_handoff_ref,
            "review_job_handoff": job_handoff_ref,
            "manifest": {"path": manifest_rel, "sha256": manifest_sha},
            "language_build_handoff_sha256": None,
        },
        "execution_policy": "nothing is linked into an executable and nothing is run",
        "settings_sha256": "7" * 64,
        "counts": {
            "candidates": len(poc_rows),
            "omitted": 0,
            "by_status": {st: (len(poc_rows) if st == "not_applicable" else 0) for st in POC_STATUSES},
        },
        "candidates": poc_rows,
        "omitted_claims": [],
        "gaps": [],
        **contracts.nonexecution_assurance(),
    }
    poc_summary_ref = _write_bound_ref(run_root, "jobs/job_poc_generation/default/attempt_0001/poc.json", poc_summary)
    poc_handoff_ref = _publish_completed_instance(
        run_root,
        "job_poc_generation",
        outputs={
            "publish.publish_handoff": {
                "schema": gate_attachments.PRODUCERS["poc_generation"][1],
                "artifact": poc_summary_ref,
                "item_count": len(poc_rows),
                "gaps": [],
                "terminal_status": "SUCCEEDED",
            }
        },
    )

    from tests.remediation_support import answer as rem_answer

    rem_upstream = {"review_handoff": review_handoff_ref, "poc_handoff": None}
    plan_items = []
    for idx, f_item in enumerate(confirmed):
        f_bind = rp_inputs.binding(f_item)
        ev_id = f_item["direct_evidence"][0]
        patch_doc = {
            "schema": "appsec-review/remediation-exact-patch/1",
            "files": [{"path": src_rel, "before_sha256": src_sha, "absence_proof": False, "edits": [{"start": 0, "end": 3, "old": "int", "new": "int"}]}],
        }
        patch_ref = _write_bound_ref(run_root, f"jobs/job_remediation_planning/default/attempt_0001/{idx}/patch.json", patch_doc)
        ans_body = rem_answer([ev_id], patch_doc, "proposal_generated")
        ans_for_hash = {k: v for k, v in ans_body.items() if k != "patch"}
        ans_for_hash["patch"] = patch_doc
        ctx_ref = _write_bound_ref(
            run_root,
            f"jobs/job_remediation_planning/default/attempt_0001/{idx}/context.json",
            {"finding": f_bind, "adjudication_id": f_item["adjudication_id"], "relations": [], "files": [], "gaps": []},
        )
        rcpt_ref = _write_bound_ref(
            run_root,
            f"jobs/job_remediation_planning/default/attempt_0001/{idx}/writer.json",
            {
                "role": "remediation_writer",
                "status": "answered",
                "cell_id": f"remediation-writer:{f_item['claim_id']}",
                "guidance_bundle_sha256": "8" * 64,
                "result_sha256": hashlib.sha256(canonical_json(ans_for_hash)).hexdigest(),
            },
        )
        plan_doc = {
            **{k: v for k, v in ans_body.items() if k != "patch"},
            "schema": contracts.REMEDIATION_PLAN_SCHEMA,
            "run_id": run_id,
            "finding": f_bind,
            "adjudication_id": f_item["adjudication_id"],
            "upstream": rem_upstream,
            "patch": patch_ref,
            "provenance": {
                "settings_sha256": "7" * 64,
                "source_context": ctx_ref,
                "writer_receipt": rcpt_ref,
                "guidance_bundle_sha256": "8" * 64,
            },
            "gaps": [],
            "assurance": contracts.nonexecution_assurance(),
        }
        plan_ref = _write_bound_ref(run_root, f"jobs/job_remediation_planning/default/attempt_0001/{idx}/plan.json", plan_doc)
        plan_items.append({
            "finding": f_bind,
            "status": "proposal_generated",
            "plan": plan_ref,
            "reason": plan_doc["reason"],
            "gap_ids": [],
        })

    planning_summary = {
        "schema": contracts.REMEDIATION_PLANNING_SCHEMA,
        "run_id": run_id,
        "upstream": rem_upstream,
        "items": plan_items,
        "gaps": [],
    }
    planning_summary_ref = _write_bound_ref(
        run_root, "jobs/job_remediation_planning/default/attempt_0001/planning.json", planning_summary,
    )
    planning_handoff_ref = _publish_completed_instance(
        run_root,
        contracts.REMEDIATION_PLANNING_JOB,
        outputs={
            "acceptance.publish_handoff": {
                "schema": contracts.REMEDIATION_PLANNING_HANDOFF_SCHEMA,
                "artifact": planning_summary_ref,
                "item_count": len(plan_items),
                "gaps": [],
                "terminal_status": "SUCCEEDED",
            }
        },
    )

    rem_schemas = SchemaSet(REPO_ROOT / "docs" / "schemas" / "remediation")
    loaded_plan_ref, loaded_plan_doc = rv_inputs.load_planning(run_root, verified_review_doc, rem_schemas)
    assert loaded_plan_ref == planning_handoff_ref
    assert len(loaded_plan_doc["items"]) == 2

    val_upstream = {
        "review_handoff": review_handoff_ref,
        "planning_handoff": planning_handoff_ref,
        "poc_handoff": None,
    }
    val_items = []
    for idx, p_item in enumerate(plan_items):
        f_item = confirmed[idx]
        plan_doc_loaded = json.loads((run_root / p_item["plan"]["path"]).read_text(encoding="utf-8"))
        checks = {
            name: {"status": "not_performed", "reason": "not configured", "artifact": None}
            for name in ("patch_applicability", "policy", "semantic_review", "static_checks", "build", "regression_compile")
        }
        checks["runtime_regression"] = {"status": "not_performed_by_policy", "reason": "policy", "artifact": None}
        val_doc = {
            "schema": contracts.REMEDIATION_VALIDATION_SCHEMA,
            "run_id": run_id,
            "upstream": val_upstream,
            "finding": p_item["finding"],
            "adjudication_id": f_item["adjudication_id"],
            "plan": p_item["plan"],
            "patch": plan_doc_loaded["patch"],
            "status": "static_checked",
            "reason": "static checks passed",
            "checks": checks,
            "assurance": contracts.nonexecution_assurance(),
            "settings_sha256": "7" * 64,
            "cleanup": None,
            "gaps": [],
        }
        val_ref = _write_bound_ref(
            run_root, f"jobs/job_remediation_validation/default/attempt_0001/{idx}/validation.json", val_doc,
        )
        val_items.append({
            "finding": p_item["finding"],
            "status": "static_checked",
            "validation": val_ref,
            "reason": "static checks passed",
            "gap_ids": [],
        })
    val_summary = {
        "schema": contracts.REMEDIATION_VALIDATION_SUMMARY_SCHEMA,
        "run_id": run_id,
        "upstream": val_upstream,
        "items": val_items,
        "gaps": [],
    }
    val_summary_ref = _write_bound_ref(
        run_root, "jobs/job_remediation_validation/default/attempt_0001/validations.json", val_summary,
    )
    _publish_completed_instance(
        run_root,
        contracts.REMEDIATION_VALIDATION_JOB,
        outputs={
            "acceptance.publish_handoff": {
                "schema": contracts.REMEDIATION_VALIDATION_HANDOFF_SCHEMA,
                "artifact": val_summary_ref,
                "item_count": len(val_items),
                "gaps": [],
                "terminal_status": "SUCCEEDED",
            }
        },
    )

    gate_out = gate_attachments.verify_attachments(
        run_root,
        verified_review_doc,
        repository_root=REPO_ROOT,
        enabled={
            "poc_generation": True,
            "remediation_planning": True,
            "remediation_validation": True,
            "independent_review_club": True,
        },
    )
    assert gate_out["capabilities"]["poc_generation"]["disposition"] == "SUCCEEDED"
    assert gate_out["capabilities"]["poc_generation"]["item_count"] == 2
    assert gate_out["capabilities"]["remediation_planning"]["disposition"] == "SUCCEEDED"
    assert gate_out["capabilities"]["remediation_planning"]["item_count"] == 2
    assert gate_out["capabilities"]["remediation_validation"]["disposition"] == "SUCCEEDED"
    assert gate_out["capabilities"]["remediation_validation"]["item_count"] == 2
    assert {r["claim_id"] for r in gate_out["attachments"]["poc_generation"]} == {lane_claim_id, club_cand.claim_id}
    assert {r["finding"]["finding_package_id"] for r in gate_out["attachments"]["remediation_planning"]} == {
        lane_finding_id,
        club_cand.finding_package_id,
    }
    assert {r["finding"]["finding_package_id"] for r in gate_out["attachments"]["remediation_validation"]} == {
        lane_finding_id,
        club_cand.finding_package_id,
    }
    assert promoted.manifest_ref in gate_out["bindings"]

    merged_findings = gate_attachments._merge_promoted_findings(
        run_root, {lane_finding_id: lane_finding_proj}, [], promoted=promoted,
    )
    assert gate_attachments._finding(
        rp_inputs.binding(club_finding_proj), merged_findings, confirmed=True,
    ) == rp_inputs.binding(club_finding_proj)
    assert poc_handoff_ref in gate_out["bindings"]

    # Negative check: dropping the promoted Club candidate from PoC summary fails gate _poc accounting!
    incomplete_poc = copy.deepcopy(poc_summary)
    incomplete_poc["candidates"] = [r for r in poc_rows if r["claim_id"] == lane_claim_id]
    incomplete_poc["counts"]["candidates"] = 1
    incomplete_poc["counts"]["by_status"]["not_applicable"] = 1
    with pytest.raises(IntegrityError, match="do not exactly account"):
        gate_attachments._poc(
            run_root,
            incomplete_poc,
            verified_review_doc,
            SchemaSet(REPO_ROOT / "docs" / "schemas" / "poc-generation"),
            [],
            promoted=promoted,
        )


def test_remediation_writer_task_attaches_peelf_compiled_binary_facts_and_omits_when_absent(tmp_path: Path) -> None:
    run_id = "2026-12-15-0002"
    runs_dir = tmp_path / "runs"
    run_root = runs_dir / run_id
    target = tmp_path / "target"
    cpp_rel = "src/packet.cpp"
    cpp_text = (
        "#include <cstring>\n"
        "void parse_packet(const char *data, unsigned len) {\n"
        "    char buf[640];\n"
        "    if (len < 1024) { std::memcpy(buf, data, len); }\n"
        "}\n"
    )
    (target / "src").mkdir(parents=True, exist_ok=True)
    (target / cpp_rel).write_text(cpp_text, encoding="utf-8")
    cpp_sha = hashlib.sha256(cpp_text.encode("utf-8")).hexdigest()

    sym_id = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"name": "parse_packet"})
    peelf_id = LogicalIdentity.derive(EntityKind.BINARY_FUNCTION, SNAPSHOT, {"peelf": "parse_packet"})
    ghidra_id = LogicalIdentity.derive(EntityKind.BINARY_FUNCTION, SNAPSHOT, {"ghidra": "parse_packet"})
    fn_loc = _loc(cpp_rel, cpp_sha, 2, 5)

    def _shard(name: str, shard_id: str, entities: list[EntityRecord]) -> IndexIdentity:
        fp = index_fingerprint(
            name=name, target_snapshot=SNAPSHOT, producer_artifacts=[{"s": shard_id}],
            tool_identity={"job": name}, parser_identity="p/1", normalizer_identity="n/1", mapping_identity="m/1",
        )
        db = run_root / "data" / "indices" / name / f"{shard_id}.sqlite"
        b = IndexBuilder(db, name=name, fingerprint=fp, target_snapshot=SNAPSHOT, shard_id=shard_id)
        for ent in entities:
            b.add_entity(ent)
        b.add_coverage(f"{name}:{shard_id}", "complete", None)
        sha = b.build()
        return IndexIdentity(name, "appsec-review/retrieval-index/2", sha, fp, db.relative_to(run_root).as_posix(), {"job": name}, (), shard_id)

    graph_shard = _shard(
        "graph",
        "graph-main",
        [EntityRecord(sym_id, "parse_packet", "parse_packet", "fn parse_packet", {"kind": "function"}, fn_loc)],
    )
    bs_noise_shard = _shard(
        "build_security",
        "bs-noise",
        [
            EntityRecord(
                ghidra_id, "parse_packet", "parse_packet", "ghidra parse_packet",
                {"producer": "ghidra-decompile/1", "function": "parse_packet"}, fn_loc,
            )
        ],
    )
    bs_peelf_shard = _shard(
        "build_security",
        "bs-peelf",
        [
            EntityRecord(
                ghidra_id, "parse_packet", "parse_packet", "ghidra parse_packet",
                {"producer": "ghidra-decompile/1", "function": "parse_packet"}, fn_loc,
            ),
            EntityRecord(
                peelf_id, "parse_packet", "relay::parse_packet", "parse_packet frame=672B",
                {
                    "producer": PEELF_DISSECTION_PRODUCER,
                    "function": "parse_packet",
                    "demangled_name": "relay::parse_packet",
                    "stack_frame_bytes": 672,
                    "has_stack_canary": False,
                    "local_buffers": [{"name": "buf", "type": "char[640]", "size_bytes": 640, "frame_offset": -648}],
                    "dominating_guards": ["cmp rdx, 0x280; jae bounds_fail"],
                },
                fn_loc,
            ),
        ],
    )

    m_no_bs = run_root / "manifests" / "no_bs.json"
    m_noise_bs = run_root / "manifests" / "noise_bs.json"
    m_peelf_bs = run_root / "manifests" / "peelf_bs.json"
    write_manifest(m_no_bs, run_id=run_id, target_snapshot=SNAPSHOT, target_root=target, indexes=[graph_shard])
    write_manifest(m_noise_bs, run_id=run_id, target_snapshot=SNAPSHOT, target_root=target, indexes=[graph_shard, bs_noise_shard])
    write_manifest(m_peelf_bs, run_id=run_id, target_snapshot=SNAPSHOT, target_root=target, indexes=[graph_shard, bs_peelf_shard])

    core_no_bs = RetrievalCore(runs_dir, run_id, manifest_path=m_no_bs)
    core_noise_bs = RetrievalCore(runs_dir, run_id, manifest_path=m_noise_bs)
    core_peelf = RetrievalCore(runs_dir, run_id, manifest_path=m_peelf_bs)

    ws_unit = SimpleNamespace(
        workspace=target,
        workspace_manifest={cpp_rel: cpp_sha},
        identity=lambda: {"unit_id": "bu-packet"},
    )
    builds = SimpleNamespace(
        locate=lambda path: SimpleNamespace(unit=ws_unit if path == cpp_rel else None, code="not_found"),
    )
    relations = [{"relation_id": "evrel-" + "1" * 64, "entity_id": sym_id.value}]
    finding = {
        "claim_id": "claim-" + "2" * 64,
        "finding_package_id": "finding-" + "3" * 64,
        "sha256": "4" * 64,
        "title": "Stack overflow in parse_packet",
    }

    reader_no_bs = rp_inputs.SourceReader(builds, core_no_bs, relations)
    reader_no_bs.resolve()
    task_no_bs = rp_inputs.writer_task(finding, relations, reader_no_bs)
    assert "compiled_binary_facts" not in task_no_bs

    reader_noise = rp_inputs.SourceReader(builds, core_noise_bs, relations)
    reader_noise.resolve()
    task_noise = rp_inputs.writer_task(finding, relations, reader_noise)
    assert "compiled_binary_facts" not in task_noise
    assert canonical_json(task_noise) == canonical_json(task_no_bs)

    reader_peelf = rp_inputs.SourceReader(builds, core_peelf, relations)
    reader_peelf.resolve()
    task_peelf = rp_inputs.writer_task(finding, relations, reader_peelf)
    assert "compiled_binary_facts" in task_peelf
    facts = task_peelf["compiled_binary_facts"]
    assert len(facts) == 1
    assert facts[0]["function"] == "relay::parse_packet"
    assert facts[0]["path"] == cpp_rel
    assert facts[0]["stack_frame_bytes"] == 672
    assert facts[0]["has_stack_canary"] is False
    assert facts[0]["local_buffers"] == [
        {"name": "buf", "type": "char[640]", "size_bytes": 640, "frame_offset": -648}
    ]
    assert facts[0]["dominating_guards"] == ["cmp rdx, 0x280; jae bounds_fail"]


def test_teams_run_rounds_selective_followup_skips_clean_and_runs_round2_with_one_hop_entities(
    tmp_path: Path,
) -> None:
    run_id = "2026-12-15-0008"
    runs_dir = tmp_path / "runs"
    run_root = runs_dir / run_id
    target_root = tmp_path / "target"

    handler_rel = "src/handler.cpp"
    hmac_rel = "crypto/hmac_guard.cpp"
    handler_text = (
        "bool handle_rpc(const char* body, const char* mac) {\n"
        "    if (!verify_hmac(body, mac)) { return false; }\n"
        "    return true;\n"
        "}\n"
    )
    hmac_text = "\n".join(
        [f"// preamble {i}" for i in range(1, 25)]
        + [
            "bool verify_hmac(const char* body, const char* mac) {",
            "    // line 28 guard",
            "    return constant_time_eq(body, mac);",
            "}",
        ]
    ) + "\n"
    for rel, txt in ((handler_rel, handler_text), (hmac_rel, hmac_text)):
        fp = target_root / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(txt, encoding="utf-8")

    handler_sha = file_sha256(target_root / handler_rel)
    hmac_sha = file_sha256(target_root / hmac_rel)

    src_handler_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": handler_rel})
    src_hmac_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": hmac_rel})
    entry_ident = LogicalIdentity.derive(EntityKind.ENTRY_POINT, SNAPSHOT, {"path": handler_rel, "entry": "handle_rpc"})
    handler_ident = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"path": handler_rel, "name": "handle_rpc"})
    verify_ident = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"path": hmac_rel, "name": "verify_hmac"})

    scope_id = "codeql:c/c++:rpc:" + "2" * 16
    guard_payload: dict[str, Any] = {
        "schema": GRAPH_FACT_SCHEMA,
        "family": Family.GUARD_FACT.value,
        "producer": {
            "name": "codeql-export",
            "tool_version": "2.27.0",
            "export_pack_sha256": "a" * 64,
            "catalog_version": CATALOG_SCHEMA,
            "rule_version": NORMALIZE_RULE,
        },
        "scope": {"scope_id": scope_id, "language": "c/c++", "build_unit_id": "rpc", "component_id": "component:rpc"},
        "exact": True,
        "coverage_status": "complete",
        "gaps": [],
        "cross_check": {"rule": CROSS_CHECK_RULE, "state": "not_covered", "producers": []},
        "result": {
            "guard_state": "dominating",
            "polarity": "auth_or_role_check",
            "condition": {"display": "constant_time_eq(body, mac)"},
            "comparison": None,
            "destination": {"object_bytes": 32},
        },
        "upstream": [],
        "authority": AUTHORITY,
    }
    guard_payload["admissibility"] = graph_admissibility(guard_payload)
    guard_ident = fact_identity(
        Family.GUARD_FACT,
        SNAPSHOT,
        {
            "scope_id": scope_id,
            "sink_identity": verify_ident.value,
            "condition_path": hmac_rel,
            "condition_start_byte": 40,
            "condition_end_byte": 80,
        },
    )
    guard_entity = GraphFact(
        guard_ident,
        f"guard_fact:{guard_ident.value[-8:]}",
        guard_payload,
        _loc(hmac_rel, hmac_sha, 27, 27),
    ).to_entity()

    src_fp = index_fingerprint(
        name="source", target_snapshot=SNAPSHOT, producer_artifacts=[{"s": "1"}],
        tool_identity={"tool": "cat"}, parser_identity="p/1", normalizer_identity="n/1", mapping_identity="m/1",
    )
    src_db = run_root / "data" / "indices" / "source" / "source-main.sqlite"
    src_b = IndexBuilder(src_db, name="source", fingerprint=src_fp, target_snapshot=SNAPSHOT, shard_id="source-main")
    src_b.add_entity(EntityRecord(src_handler_id, handler_rel, handler_rel, handler_rel, {"sha256": handler_sha}, _loc(handler_rel, handler_sha, 1, 4)))
    src_b.add_entity(EntityRecord(src_hmac_id, hmac_rel, hmac_rel, hmac_rel, {"sha256": hmac_sha}, _loc(hmac_rel, hmac_sha, 1, 28)))
    src_b.add_coverage("source:source-main", "complete")
    src_sha = src_b.build()
    src_shard = IndexIdentity("source", "appsec-review/retrieval-index/2", src_sha, src_fp, src_db.relative_to(run_root).as_posix(), {"producer": "cat"}, (), "source-main")

    graph_fp = index_fingerprint(
        name="graph", target_snapshot=SNAPSHOT, producer_artifacts=[{"g": "1"}],
        tool_identity={"tool": "codeql"}, parser_identity="p/1", normalizer_identity="n/1", mapping_identity="m/1",
    )
    graph_db = run_root / "data" / "indices" / "graph" / "cpp-main.sqlite"
    graph_b = IndexBuilder(graph_db, name="graph", fingerprint=graph_fp, target_snapshot=SNAPSHOT, shard_id="cpp-main")
    graph_b.add_entity(EntityRecord(entry_ident, "handle_rpc", "handle_rpc", "entry handle_rpc", {"admissibility": {"direct_eligible": True}}, _loc(handler_rel, handler_sha, 1, 4)))
    graph_b.add_entity(EntityRecord(handler_ident, "handle_rpc", "handle_rpc", "handle_rpc", {"admissibility": {"direct_eligible": True}}, _loc(handler_rel, handler_sha, 1, 4)))
    graph_b.add_entity(EntityRecord(verify_ident, "verify_hmac", "verify_hmac", "verify_hmac", {"guard_polarity": "auth_or_role_check"}, _loc(hmac_rel, hmac_sha, 25, 28)))
    graph_b.add_entity(guard_entity)
    graph_b.add_relation(RelationRecord(IndexRelation.CALLS, handler_ident.value, verify_ident.value, True, 1.0))
    graph_b.add_relation(RelationRecord(IndexRelation.GUARDS, guard_ident.value, verify_ident.value, True, 1.0))
    graph_b.add_coverage("graph:cpp-main", "complete")
    graph_sha = graph_b.build()
    graph_shard = IndexIdentity("graph", "appsec-review/retrieval-index/2", graph_sha, graph_fp, graph_db.relative_to(run_root).as_posix(), {"producer": "codeql"}, (), "cpp-main")

    manifest_path = run_root / "data" / "manifest.json"
    write_manifest(manifest_path, run_id=run_id, target_snapshot=SNAPSHOT, target_root=target_root, indexes=[src_shard, graph_shard])
    core = RetrievalCore(runs_dir, run_id, manifest_path=manifest_path, manifest_sha256=file_sha256(manifest_path))

    raw_toml = toml_document(REPO_ROOT / "appsec-review.toml")
    base_settings = parse_inference_review_settings(raw_toml["jobs"]["job_inference_security_review"]["settings"])
    from types import MappingProxyType
    from appsec_review.review.models import Role

    judge_cfg = base_settings.roles.get(Role.ADJUDICATION_JUDGE)
    roles_map = (
        MappingProxyType({**base_settings.roles, Role.ADJUDICATION_JUDGE: replace(judge_cfg, when="conflict")})
        if judge_cfg is not None
        else base_settings.roles
    )
    selective_settings = replace(
        base_settings,
        rounds=replace(base_settings.rounds, max_rounds=1, stable_rounds_required=1, selective_followup_enabled=True),
        teams=replace(base_settings.teams, red_per_team=1, blue_per_team=0, verifier_per_team=1),
        roles=roles_map,
    )

    registry = load_registry(REPO_ROOT)
    vocabulary, crosswalk = _taxonomy(REPO_ROOT)
    schemas = SchemaSet(REPO_ROOT / SCHEMA_DIRECTORY)

    def _make_work(pkg_id: str) -> PackageWork:
        pkg_doc = {
            "schema": "appsec-review/review-package/7",
            "kind": "hunt",
            "lane": "hunt",
            "lead_family": None,
            "package_id": pkg_id,
            "scope": {
                "component_id": "component:rpc",
                "build_unit_id": "rpc",
                "partition_key": f"rpc#{pkg_id}",
                "source_ids": [src_handler_id.value],
                "operation": {
                    "source_id": src_handler_id.value,
                    "path": handler_rel,
                    "file_sha256": handler_sha,
                    "start_line": 1,
                    "end_line": 4,
                    "questions": ["check clean package" if "clean" in pkg_id else "check hmac guard"],
                    "limitations": [],
                    "model_context": [],
                },
            },
            "lead_menu": [],
            "context": [],
            "coverage_gaps": [],
            "proof_obligations": [],
            "retrieval": {
                "entity_ids": [src_handler_id.value, entry_ident.value, handler_ident.value],
                "graph_families": ["entry_point"],
            },
            "neighborhood": {
                "rule": "appsec-review/package-neighborhood/3",
                "function": {"symbol": handler_ident.value, "name": "handle_rpc", "path": handler_rel, "start_line": 1, "file_sha256": handler_sha, "basis": "exact"},
                "entries": [{"ref": entry_ident.value, "role": "entry_point", "summary": "entry handle_rpc"}],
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
            sha256=sha256_hex(pkg_doc),
            document=pkg_doc,
            rank=(0, pkg_id),
            basis=sha256_hex({"pkg": pkg_id}),
            entities=(src_handler_id.value, entry_ident.value, handler_ident.value),
            unit_key=f"unit:{pkg_id}",
        )

    def _find_label(pkg_view_doc: Mapping[str, Any], target_name: str) -> str:
        found: list[str] = []

        def _walk(node: Any) -> None:
            if isinstance(node, Mapping):
                lbl = node.get("label")
                if isinstance(lbl, str) and (
                    node.get("name") == target_name or target_name in str(node.get("summary") or "")
                ):
                    found.append(lbl)
                for v in node.values():
                    _walk(v)
            elif isinstance(node, list):
                for item in node:
                    _walk(item)

        _walk(pkg_view_doc)
        return found[0] if found else "F1"

    round1_fulfilled_seen: list[Any] = []

    def scripted_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        assert timeout_seconds > 0
        inp = req.task_input["input"]
        if req.role == "hypothesis_hunter":
            pkg_doc = inp["package"]
            part_key = str((pkg_doc.get("scope") or {}).get("partition_key") or pkg_doc.get("partition_key") or "")
            if "clean" in part_key or "clean" in json.dumps(pkg_doc):
                return ModelResult(proposal={"action": "final", "result": {"schema": "appsec-review/red-compact/1", "claims": []}}, input_tokens=40, output_tokens=20)
            fn_lbl = _find_label(pkg_doc, "handle_rpc")
            entry_lbl = _find_label(pkg_doc, "entry handle_rpc")
            if inp["round"] == 0:
                compact_r0 = {
                    "schema": "appsec-review/red-compact/1",
                    "claims": [
                        {
                            "id": "c1",
                            "leads": [],
                            "cwe": "CWE-345",
                            "security_predicate": "authn_bypass",
                            "statement": "RPC handler dispatches message before verifying HMAC.",
                            "affected": [fn_lbl],
                            "support": {
                                "affected_construct": [fn_lbl],
                                "attacker_input_control": [entry_lbl],
                                "source_to_sink_reachability": [fn_lbl],
                            },
                            "evidence_requests": [
                                {
                                    "predicate": "missing_or_ineffective_guard",
                                    "requested_kind": "guard_fact",
                                    "anchors": [fn_lbl],
                                    "question": f"check verify_hmac at {hmac_rel}:27",
                                }
                            ],
                        }
                    ],
                }
                return ModelResult(proposal={"action": "final", "result": compact_r0}, input_tokens=60, output_tokens=30)
            round1_fulfilled_seen.extend(inp.get("fulfilled_evidence", ()))
            guard_lbl = fn_lbl
            for fe in inp.get("fulfilled_evidence", ()):
                for cit in fe.get("resolved_citations", ()):
                    if cit.get("kind") == "guard_fact" and cit.get("label"):
                        guard_lbl = str(cit["label"])
            compact_r1 = {
                "schema": "appsec-review/red-compact/1",
                "claims": [
                    {
                        "id": "c1",
                        "leads": [],
                        "cwe": "CWE-345",
                        "security_predicate": "authn_bypass",
                        "statement": "RPC handler dispatches message before verifying HMAC.",
                        "affected": [fn_lbl],
                        "support": {
                            "affected_construct": [fn_lbl],
                            "attacker_input_control": [entry_lbl],
                            "source_to_sink_reachability": [fn_lbl],
                        },
                        "counter": {
                            "missing_or_ineffective_guard": [guard_lbl],
                        },
                    }
                ],
            }
            return ModelResult(proposal={"action": "final", "result": compact_r1}, input_tokens=60, output_tokens=30)

        aff_lbl = inp["claim"]["hypothesis"]["affected_labels"][0]
        compact_ver = {
            "schema": "appsec-review/verifier-compact/1",
            "disposition": "supported",
            "why": "Handler construct and reachability verified; cross-file HMAC guard unresolved in slice.",
            "per_predicate": {
                "affected_construct": {"stance": "supports", "cites": [aff_lbl], "why": "Handler verified."},
                "attacker_input_control": {"stance": "supports", "cites": [aff_lbl], "why": "Input reaches handler."},
                "source_to_sink_reachability": {"stance": "supports", "cites": [aff_lbl], "why": "Handler dispatches."},
                "missing_or_ineffective_guard": {"stance": "unresolved", "cites": [], "why": "Guard in callee."},
            },
        }
        return ModelResult(proposal={"action": "final", "result": compact_ver}, input_tokens=50, output_tokens=25)

    def _make_ctx(sub: str, cfg: InferenceSecurityReviewSettings) -> ReviewContext:
        att_root = run_root / "attempts" / sub
        att_root.mkdir(parents=True, exist_ok=True)
        return ReviewContext(
            run_root=run_root,
            run_id=run_id,
            repository_root=REPO_ROOT,
            settings=cfg,
            core=core,
            infer=scripted_infer,
            receipts_root=att_root / "cells",
            budget=JobBudget(att_root / "budget", cfg.budgets),
            semaphore=ReviewTeamSemaphore.for_run(att_root, cfg.teams.review_teams),
            vocabulary=vocabulary,
            crosswalk=crosswalk,
            covers=load_persona_covers(REPO_ROOT, registry),
            role_tools={name: tuple(val.get("tools", ())) for name, val in registry["roles"].items()},
            schemas=schemas,
            accepted_cwe_ids=frozenset({"CWE-345"}),
            rule_predicates={},
            source_languages={src_handler_id.value: "cpp", src_hmac_id.value: "cpp"},
            build_unit_languages={"rpc": ("cpp",)},
            index_names=("source", "graph"),
            available_sources=(),
        )

    # 1. Clean package (0 pending requests) stops after Round 0 with selective_followup_enabled=True
    clean_ctx = _make_ctx("clean", selective_settings)
    clean_res = run_team(clean_ctx, _make_work("hunt_pkg-" + "a" * 64 + "-clean"), launch=True)
    assert len(clean_res.rounds) == 1
    assert len(clean_res.claims) == 0
    assert len(clean_res.cells) == 1
    assert clean_res.counts["evidence_requests_fulfilled"] == 0
    assert all(cap["round"] == 0 for cap in clean_res.capabilities)

    # 2. Same cross-file request with selective_followup_enabled=False stops after Round 0 when max_rounds=1
    off_settings = replace(selective_settings, rounds=replace(selective_settings.rounds, selective_followup_enabled=False))
    off_ctx = _make_ctx("off", off_settings)
    off_res = run_team(off_ctx, _make_work("hunt_pkg-" + "b" * 64), launch=True)
    assert len(off_res.rounds) == 1

    # 3. Qualifying package with 1-hop cross-file evidence runs Round 1 and widens work.entities!
    on_ctx = _make_ctx("on", selective_settings)
    on_res = run_team(on_ctx, _make_work("hunt_pkg-" + "c" * 64), launch=True)
    assert len(on_res.rounds) == 2
    assert on_res.counts["evidence_requests_fulfilled"] == 1
    assert round1_fulfilled_seen
    resolved_ids = {
        cit["entity_id"]
        for item in round1_fulfilled_seen
        for cit in item.get("resolved_citations", ())
    }
    assert verify_ident.value in resolved_ids
    assert guard_ident.value in resolved_ids

    round1_caps = [cap for cap in on_res.capabilities if cap["round"] == 1]
    assert round1_caps
    for cap in round1_caps:
        assert verify_ident.value in cap["entities"]
        assert guard_ident.value in cap["entities"]
    assert on_res.package_entities is not None
    assert verify_ident.value in on_res.package_entities
    assert guard_ident.value in on_res.package_entities
