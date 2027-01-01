"""Focused <10s unit and read-only archived-run replay regressions for input verification,
handoff PoC candidate isolation, dossier missing-relation remediation, and response remediation envelopes.
"""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.config.inference_review import PocCandidateSettings
from appsec_review.inference.input_verification import (
    verify_and_remediate_handoff_collections,
    verify_and_remediate_poc_candidates,
    verify_and_remediate_request_input,
)
from appsec_review.inference.request import ModelRequest, ReviewModelRequest
from appsec_review.inference.response_remediation import build_remediation_envelope
from appsec_review.jobs.bound_artifacts import artifact_ref, read_bound_json
from appsec_review.jobs.completion_contracts import DOSSIER_PUBLICATION_HANDOFF_SCHEMA, DossierKind
from appsec_review.jobs.engineering_contracts import POC_GENERATION_HANDOFF_SCHEMA, POC_GENERATION_SCHEMA
from appsec_review.jobs.job_dossier_publication import (
    JOB_ID as DOSSIER_JOB_ID,
    build_job as build_dossier_job,
    inputs as dossier_inputs,
)
from appsec_review.jobs.job_dossier_publication.job import (
    CONSUMES as DOSSIER_CONSUMES,
    PRODUCES as DOSSIER_PRODUCES,
    TOPOLOGY as DOSSIER_TOPOLOGY,
    verify_publication,
)
from appsec_review.jobs.job_inference_security_review import stages
from appsec_review.jobs.job_inference_security_review.schemas import SCHEMA_DIRECTORY, SchemaSet
from appsec_review.jobs.job_poc_generation.candidates import parse_candidates
from appsec_review.observability import EventLog
from appsec_review.reporting.dossiers import build_dossier
from appsec_review.review import ship_block
from appsec_review.review.accounting import exact_accounting
from appsec_review.review.adjudication import adjudicate
from appsec_review.review.claims import normalize_claim
from appsec_review.review.identity import make_id
from appsec_review.review.ledger import LedgerWriter, merge_shards, project
from appsec_review.review.models import (
    Admissibility,
    CellRecord,
    CellStatus,
    EvidenceRelation,
    IntegrityError,
    Lane,
    Predicate,
    RelationKind,
    Role,
)
from appsec_review.runtime import JobContext
from appsec_review.storage import atomic_json, canonical_json, file_sha256
from tests.dossier_fixture import seed as seed_dossier_fixture, settings as dossier_settings

ROOT = Path(__file__).resolve().parents[3]
SCHEMAS = SchemaSet(ROOT / SCHEMA_DIRECTORY)
ARCHIVED_RUN_0002 = Path("/home/wsollers/projects/appsec-review/runs/2026-12-18-0002")


def _hex64(index: int) -> str:
    return hashlib.sha256(f"c4-seed-{index}".encode("utf-8")).hexdigest()


def _make_valid_poc_candidate(
    index: int,
    *,
    judge_verdict: Any = "red_correct",
    state: str = "confirmed",
    overlong: bool = False,
    duplicate_refs: bool = False,
    bad_sha256: bool = False,
) -> dict[str, Any]:
    h = _hex64(index)
    ent_entry = f"asr:entry_point:{_hex64(10_000 + index)}"
    ent_path = f"asr:call_site:{_hex64(20_000 + index)}"
    ev_1 = f"evrel-{_hex64(30_000 + index)}"
    ev_2 = f"evrel-{_hex64(40_000 + index)}"
    long_suffix = (" " + "X" * 300) if overlong else ""
    brief = {
        "entry": [ent_entry, ent_entry] if duplicate_refs else [ent_entry],
        "path": [ent_path, ent_path] if duplicate_refs else [ent_path],
        "trigger": [
            {
                "constraint": f"len(payload) > 64{long_suffix}",
                "field": "payload",
                "where": "src/handler.cpp:42",
                "why": f"Unchecked memcpy bounds{long_suffix}",
            }
        ],
        "input_format": f"raw HTTP request body{long_suffix}",
        "preconditions": [f"unauthenticated caller{long_suffix}", f"unauthenticated caller{long_suffix}"]
        if duplicate_refs
        else [f"unauthenticated caller{long_suffix}"],
        "expected_observation": f"AddressSanitizer heap-buffer-overflow{long_suffix}",
        "unknowns": [f"reverse proxy header normalization{long_suffix}"],
    }
    digest = "0" * 64 if bad_sha256 else hashlib.sha256(canonical_json(brief)).hexdigest()
    refs = [ev_1, ev_1, ev_2] if duplicate_refs else [ev_1]
    return {
        "claim_id": f"claim-{h}",
        "package_id": f"finding_lead-{_hex64(50_000 + index)}",
        "state": state,
        "judge_verdict": judge_verdict,
        "poc_basis": {"sha256": digest, "brief": brief},
        "finding_package": {
            "finding_package_id": f"finding-{_hex64(60_000 + index)}",
            "sha256": _hex64(70_000 + index),
        },
        "evidence_refs": refs,
    }


def _pipeline_events(run_root: Path) -> list[dict[str, Any]]:
    log_path = run_root / "data" / "logs" / "pipeline.jsonl"
    if not log_path.is_file():
        return []
    return [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_verify_and_remediate_request_input_preserves_clean_identity_and_remediates_defects(tmp_path: Path) -> None:
    clean_model_req = ModelRequest(
        schema="appsec-review/lead-triage-result/1",
        persona="lead_triager",
        role="lead_triager",
        guidance="Assess unknown lead severities.",
        summary={"leads": [{"lead_id": "asr:tool_observation:" + "a" * 64}]},
        allowed_scanners=("semgrep", "codeql"),
        allowed_build_systems=("cmake",),
        allowed_components=("comp-1",),
        allowed_paths=("src/app.cpp",),
        allowed_build_units=("unit-1",),
        provider="copilot-sdk",
        model="gpt-6.3-astra",
        reasoning="medium",
        max_input_tokens=32_000,
        max_output_tokens=4_000,
    )
    clean_run = tmp_path / "run-clean"
    out_clean_model, rem_clean_model = verify_and_remediate_request_input(clean_model_req, run_root=clean_run)
    assert out_clean_model is clean_model_req
    assert rem_clean_model == ()
    assert _pipeline_events(clean_run) == []

    clean_review_req = ReviewModelRequest(
        schema="appsec-review/worker-turn/1",
        role="red_team_analyst",
        persona="injection_interpreters",
        stack_profile="python_service",
        guidance_bundle_sha256="b" * 64,
        guidance_text="Follow evidence-only protocol.",
        task_input={"output_schema": "appsec-review/red-compact/1", "input": {"package_id": "pkg-1"}},
        transcript=({"turn": 1, "status": "ok"},),
        provider="copilot-sdk",
        model="gpt-6.3-astra",
        reasoning="high",
        max_input_tokens=64_000,
        max_output_tokens=8_000,
    )
    out_clean_review, rem_clean_review = verify_and_remediate_request_input(clean_review_req, run_root=clean_run)
    assert out_clean_review is clean_review_req
    assert rem_clean_review == ()
    assert _pipeline_events(clean_run) == []

    dirty_run = tmp_path / "run-dirty"
    dirty_model_req = ModelRequest(
        schema="appsec-review/lead-triage-result/1",
        persona="lead_triager",
        role="lead_triager",
        guidance="Assess unknown lead severities.",
        summary={
            "epss": float("nan"),
            "tags": {"z_tag", "a_tag"},
            "target_file": Path("src") / "sub" / "main.c",
        },
        allowed_scanners=(" semgrep ", "semgrep", "", "codeql"),
        allowed_build_systems=("cmake", "cmake"),
        allowed_components=("comp-1",),
        allowed_paths=("src/a.c", "src/a.c "),
        allowed_build_units=("unit-1",),
        allowed_image_profiles=(" native ", "native"),
        provider="copilot-sdk",
        model="gpt-6.3-astra",
        reasoning="HIGH ",
        max_input_tokens=32_000,
        max_output_tokens=4_000,
    )
    fixed_model, rem_model = verify_and_remediate_request_input(
        dirty_model_req,
        run_root=dirty_run,
        job_id="job_inference_security_review",
        attempt_id="attempt_0001",
    )
    assert fixed_model is not dirty_model_req
    assert fixed_model.reasoning == "high"
    assert fixed_model.summary["epss"] is None
    assert fixed_model.summary["tags"] == ["a_tag", "z_tag"]
    assert fixed_model.summary["target_file"] == "src/sub/main.c"
    assert fixed_model.allowed_scanners == ("semgrep", "codeql")
    assert fixed_model.allowed_build_systems == ("cmake",)
    assert fixed_model.allowed_paths == ("src/a.c",)
    assert fixed_model.allowed_image_profiles == ("native",)
    assert len(rem_model) >= 5

    dirty_review_req = ReviewModelRequest(
        schema="appsec-review/worker-turn/1",
        role="hypothesis_hunter",
        persona="memory_safety",
        stack_profile="cpp",
        guidance_bundle_sha256="c" * 64,
        guidance_text="Follow evidence-only protocol.",
        task_input={
            "output_schema": "appsec-review/red-compact/1",
            "payload": {
                "weight": float("inf"),
                "labels": {"K2", "K1"},
                "source_path": Path("app") / "router.cpp",
            },
        },
        transcript=({"turn": 1, "latency": float("-inf"), "files": {Path("a") / "b.cpp"}},),
        provider="copilot-sdk",
        model="gemini-4-neon",
        reasoning=" HIGH ",
        max_input_tokens=64_000,
        max_output_tokens=8_000,
    )
    fixed_review, rem_review = verify_and_remediate_request_input(
        dirty_review_req,
        run_root=dirty_run,
        job_id="job_inference_security_review",
        attempt_id="attempt_0001",
    )
    assert fixed_review is not dirty_review_req
    assert fixed_review.reasoning == "high"
    assert fixed_review.task_input["payload"]["weight"] is None
    assert fixed_review.task_input["payload"]["labels"] == ["K1", "K2"]
    assert fixed_review.task_input["payload"]["source_path"] == "app/router.cpp"
    assert fixed_review.transcript[0]["latency"] is None
    assert fixed_review.transcript[0]["files"] == ["a/b.cpp"]
    assert len(rem_review) >= 4

    events = _pipeline_events(dirty_run)
    rem_events = [ev for ev in events if ev.get("event_type") == "LLM_INPUT_SHAPE_REMEDIATED"]
    assert len(rem_events) == 2
    assert rem_events[0]["details"]["remediation_count"] == len(rem_model)
    assert rem_events[1]["details"]["remediation_count"] == len(rem_review)


def test_poc_candidates_finding_packages_and_build_handoff_remediate_and_isolate_index_139(tmp_path: Path) -> None:
    sym = f"asr:symbol:{'1' * 64}"
    claim = normalize_claim(
        lane=Lane.LEAD,
        package_id="finding_lead-" + "2" * 64,
        affected_entities=[sym],
        weakness_cwe="CWE-787",
        security_predicate="memory_corruption",
        preconditions=["attacker_controls_request_field"],
        statement="Heap overflow in frame parser.",
        accepted_cwe_ids={"CWE-787"},
    ).claim
    cell_id = "cell-" + "3" * 64
    shard_path = tmp_path / "lead.jsonl"
    writer = LedgerWriter(shard_path, "lead_review.teams")
    writer.propose_claim(claim)
    direct_rels = []
    for idx, pred in enumerate(
        (
            Predicate.AFFECTED_CONSTRUCT,
            Predicate.ATTACKER_INPUT_CONTROL,
            Predicate.SOURCE_TO_SINK_REACHABILITY,
            Predicate.MISSING_OR_INEFFECTIVE_GUARD,
        )
    ):
        rel = EvidenceRelation(
            relation_id=make_id("evidence_relation", 1, {"c": claim.claim_id, "p": pred.value, "i": idx}),
            claim_id=claim.claim_id,
            predicate=pred,
            kind=RelationKind.SUPPORTS,
            entity_id=sym,
            entity_kind="symbol",
            admissibility=Admissibility.DIRECT,
            shard_id="analysis/default",
            content_sha256="4" * 64,
            locator=f"src/parser.cpp:{10 + idx}",
            complete=True,
            producing_cell_id=cell_id,
            retrieval_receipt_sha256="5" * 64,
        )
        direct_rels.append(rel)
        writer.add_relation(rel)
    analyst_rel = EvidenceRelation(
        relation_id=make_id("evidence_relation", 1, {"c": claim.claim_id, "analyst": 1}),
        claim_id=claim.claim_id,
        predicate=Predicate.SECURITY_IMPACT,
        kind=RelationKind.SUPPORTS,
        entity_id=sym,
        entity_kind="symbol",
        admissibility=Admissibility.ANALYST_ASSESSED,
        shard_id="analysis/default",
        content_sha256="4" * 64,
        locator="src/parser.cpp:30",
        complete=True,
        producing_cell_id=cell_id,
        retrieval_receipt_sha256="5" * 64,
    )
    writer.add_relation(analyst_rel)
    receipt_file = tmp_path / "cells" / cell_id / "attempt-1.json"
    receipt_file.parent.mkdir(parents=True, exist_ok=True)
    receipt_file.write_bytes(b'{"ok":true}')
    writer.cell_terminal(
        CellRecord(
            cell_id=cell_id,
            lane=Lane.LEAD,
            package_id=claim.package_id,
            role=Role.RED_TEAM_ANALYST,
            persona="memory_safety",
            stack_profile="cpp",
            task="lead_red_stack",
            claim_id=None,
            status=CellStatus.SUCCEEDED,
            attempts=1,
            receipt_sha256=file_sha256(receipt_file),
        )
    )
    writer.seal()

    lane_projection = project(merge_shards([shard_path]).events)
    merged_doc = stages.merge_claims(
        [
            {
                "proposals": {claim.claim_id: [claim.package_id]},
                "independence": {
                    claim.claim_id: [
                        {
                            "verifier_cell_id": "cell-" + "f" * 64,
                            "independent": True,
                            "provider_distinct": True,
                            "verifier_model_distinct": True,
                            "review_id": "review-" + "7" * 64,
                            "gap_ids": [],
                        }
                    ]
                },
                "verifier_gaps": {},
            }
        ],
        [shard_path],
        {claim.package_id: [sym]},
        [],
    )
    adj_shard = tmp_path / "adj.jsonl"
    adj_doc = stages.apply_policy(merged_doc, lane_projection, adj_shard, "adjudicate.apply_policy")
    projection = project(merge_shards([shard_path, adj_shard]).events)
    # Inject duplicate analyst_assessed relation row to verify finding_packages deduplicates before schema check
    dup_projection = copy.copy(projection)
    object.__setattr__(
        dup_projection,
        "relations",
        {claim.claim_id: (*projection.relations[claim.claim_id], analyst_rel)},
    )
    adj_rec = dict(adj_doc["adjudications"][0])
    dup_gap = "gap-" + "6" * 64
    adj_rec["gap_ids"] = [dup_gap, dup_gap]
    findings_dir = tmp_path / "findings"
    findings_dir.mkdir()
    findings = stages.finding_packages(
        dup_projection,
        [adj_rec],
        merged_doc,
        [],
        manifest_sha256="8" * 64,
        out_dir=findings_dir,
        schemas=SCHEMAS,
    )
    assert len(findings) == 1
    pkg_doc = json.loads((findings_dir / findings[0]["file"]).read_text(encoding="utf-8"))
    assert SCHEMAS.errors("finding-package", pkg_doc) == []
    assert pkg_doc["analyst_assessed_evidence"] == [analyst_rel.relation_id]
    assert pkg_doc["gaps"] == [dup_gap]
    assert 1 <= len(pkg_doc["title"]) <= 200

    # Assemble 141 poc_candidates including remediable defects and invalid judge_verdict='blue_correct' at index 139
    raw_candidates: list[dict[str, Any]] = []
    for idx in range(141):
        if idx == 0:
            raw_candidates.append(
                _make_valid_poc_candidate(
                    idx,
                    judge_verdict="UNRESOLVED",
                    overlong=True,
                    duplicate_refs=True,
                    bad_sha256=True,
                )
            )
        elif idx == 1:
            raw_candidates.append(
                _make_valid_poc_candidate(
                    idx,
                    judge_verdict=None,
                    state="SUPPORTED",
                    duplicate_refs=True,
                    bad_sha256=True,
                )
            )
        elif idx == 139:
            raw_candidates.append(_make_valid_poc_candidate(idx, judge_verdict="blue_correct"))
        else:
            raw_candidates.append(_make_valid_poc_candidate(idx, judge_verdict="partly"))

    valid_cands, poc_rems, poc_isolated = verify_and_remediate_poc_candidates(raw_candidates)
    assert len(valid_cands) == 140
    assert len(poc_isolated) == 1
    assert poc_isolated[0]["claim_id"] == raw_candidates[139]["claim_id"]
    assert "blue_correct" in poc_isolated[0]["reason"]
    assert valid_cands[0]["judge_verdict"] == "unresolved"
    assert len(valid_cands[0]["poc_basis"]["brief"]["input_format"]) == 240
    assert len(valid_cands[0]["evidence_refs"]) == 2
    assert valid_cands[0]["poc_basis"]["sha256"] == hashlib.sha256(
        canonical_json(valid_cands[0]["poc_basis"]["brief"])
    ).hexdigest()
    assert valid_cands[1]["judge_verdict"] == "not_convened"
    assert valid_cands[1]["state"] == "supported"
    assert poc_rems

    accounting = exact_accounting(
        projection,
        expected_cells={cell_id: Lane.LEAD},
        expected_packages={claim.package_id: Lane.LEAD},
        incomplete_gap_ratio=0.5,
    )
    recorded_gaps: list[str] = []
    run_root = tmp_path / "run-handoff"
    run_root.mkdir()
    shard_in_run = run_root / "lead.jsonl"
    shard_in_run.write_bytes(shard_path.read_bytes())
    adj_in_run = run_root / "adj.jsonl"
    adj_in_run.write_bytes(adj_shard.read_bytes())

    dup_pair = [f"claim-{_hex64(900)}", f"claim-{_hex64(901)}"]
    handoff = stages.build_handoff(
        run_id="2026-12-18-0002-replay",
        manifest_sha256="8" * 64,
        configuration_sha256="9" * 64,
        projection=projection,
        accounting=accounting,
        shards=stages.shard_records(run_root, [shard_in_run, adj_in_run]),
        findings=findings,
        scores=[],
        package_manifest_sha256="a" * 64,
        lead_package_manifest_sha256="b" * 64,
        coverage={"path": "coverage.json", "sha256": "c" * 64, "rows": 1},
        possible=[dup_pair, dup_pair],
        schemas=SCHEMAS,
        ship_block_policy_sha256=ship_block.policy_sha256(ship_block.ShipBlockSettings(), True),
        verification={
            "require_distinct_model_for_ship_blocking": True,
            "verifier": {"provider": "copilot-sdk", "model": "claude-opus-5.5"},
            "red": {
                "hypothesis_hunter": {"provider": "copilot-sdk", "model": "gpt-6.3-astra"},
                "red_team_analyst": {"provider": "copilot-sdk", "model": "gpt-6.3-astra"},
            },
            "distinct": True,
            "warning": None,
        },
        poc_candidate_list=raw_candidates,
        attack_chain_manifest={"path": "chains.json", "sha256": "d" * 64},
        on_input_gap=recorded_gaps.append,
        run_root=run_root,
        attempt_id="attempt_0001",
    )
    assert SCHEMAS.errors("handoff", handoff) == []
    assert len(handoff["poc_candidates"]) == 140
    assert all(item["claim_id"] != raw_candidates[139]["claim_id"] for item in handoff["poc_candidates"])
    assert handoff["possible_duplicates"] == [dup_pair]
    assert any("handoff_poc_candidate_isolated" in g and "blue_correct" in g for g in recorded_gaps)
    rem_events = [ev for ev in _pipeline_events(run_root) if ev.get("event_type") == "LLM_INPUT_SHAPE_REMEDIATED"]
    assert len(rem_events) == 1
    assert rem_events[0]["details"]["scope"] == "build_handoff"

    # Also verify collection deduplication helper directly
    deduped_handoff, col_rems = verify_and_remediate_handoff_collections(
        {
            **handoff,
            "gap_ids": [dup_gap, dup_gap],
            "finding_packages": [*handoff["finding_packages"], *handoff["finding_packages"]],
        }
    )
    assert deduped_handoff["gap_ids"] == [dup_gap]
    assert len(deduped_handoff["finding_packages"]) == 1
    assert len(col_rems) == 2

    many = {**handoff, "gap_ids": [f"gap-{number:064x}" for number in range(100_001)],
            "possible_duplicates": [[f"claim-{number:064x}", "claim-" + "f" * 64] for number in range(10_001)]}
    kept, col_rems = verify_and_remediate_handoff_collections(many)
    assert (len(kept["gap_ids"]), len(kept["possible_duplicates"]), col_rems) == (100_001, 10_001, [])
    assert not SCHEMAS.errors("handoff", kept)


def test_build_dossier_and_job_dossier_publication_remediate_missing_projection_relations(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "run-dossier-remediate"
    source = seed_dossier_fixture(root)
    extra_missing_rel = "evrel-" + "9" * 64

    # 1. Default build_dossier on non-club finding still raises IntegrityError
    non_club_finding = {
        **copy.deepcopy(source["finding"]),
        "analyst_assessed_evidence": [extra_missing_rel],
    }
    non_club_claim = {
        **copy.deepcopy(source["claim"]),
        "package_id": "finding_lead-" + "1" * 64,
        "preconditions": ["authenticated_session"],
    }
    with pytest.raises(IntegrityError, match="relations absent"):
        build_dossier(
            kind=DossierKind.CONFIRMED_FINDING,
            **{**source, "finding": non_club_finding, "claim": non_club_claim},
        )

    # 2. Explicit remediate_missing_relations=True on non-club confirmed finding builds cleanly with gap
    remediated_model = build_dossier(
        kind=DossierKind.CONFIRMED_FINDING,
        remediate_missing_relations=True,
        **{**source, "finding": non_club_finding, "claim": non_club_claim},
    )
    assert len(remediated_model["evidence"]) == 1
    assert "dossier_missing_projection_relations:1" in remediated_model["gaps"]

    # 3. Confirmed Independent Review Club finding builds cleanly even with default remediate_missing_relations=False
    club_claim = {
        **non_club_claim,
        "cohort": "independent_review_club",
        "package_id": "club_package-" + "2" * 64,
    }
    club_model = build_dossier(
        kind=DossierKind.CONFIRMED_FINDING,
        **{**source, "finding": non_club_finding, "claim": club_claim},
    )
    assert len(club_model["evidence"]) == 1
    assert "dossier_missing_projection_relations:1" in club_model["gaps"]

    # 4. Full job_dossier_publication execution publishes confirmed + poc dossiers with recorded gap instead of failing/dropping
    def _write_seed(name: str, value: Any) -> dict[str, str]:
        p = root / "data" / "seed" / name
        atomic_json(p, value)
        return artifact_ref(root, p)

    finding_ref = _write_seed("finding-remediated.json", non_club_finding)
    non_club_finding.update(finding_ref)
    binding = {k: non_club_finding[k] for k in ("claim_id", "finding_package_id", "sha256")}
    poc_entry = {**copy.deepcopy(source["poc"]), "finding": binding}

    projection_ref = _write_seed(
        "projection-remediated.json",
        {"claims": [club_claim], "relations": {non_club_finding["claim_id"]: source["relations"]}},
    )
    manifest_ref = _write_seed("manifest.json", {"run_id": root.name, "indexes": []})
    scope_ref = _write_seed(
        "scope.json",
        {"manifest_path": manifest_ref["path"], "manifest_sha256": manifest_ref["sha256"]},
    )
    review_ref = _write_seed("review-handoff.json", {"run_id": root.name})
    review_job_doc = {
        "job_id": dossier_inputs.REVIEW_JOB,
        "outputs": {"scope.accept_manifest": {"artifact": scope_ref}},
    }
    review_job_ref = _write_seed("review-job.json", review_job_doc)
    poc_doc = {
        "schema": POC_GENERATION_SCHEMA,
        "run_id": root.name,
        "upstream": {"review_handoff": review_ref},
        "candidates": [poc_entry],
        "gaps": [],
    }
    poc_ref = _write_seed("poc-summary.json", poc_doc)
    poc_handoff_doc = {
        "job_id": "job_poc_generation",
        "outputs": {
            "publish.publish_handoff": {
                "schema": POC_GENERATION_HANDOFF_SCHEMA,
                "artifact": poc_ref,
                "item_count": 1,
                "gaps": [],
            }
        },
    }
    poc_handoff_ref = _write_seed("poc-handoff.json", poc_handoff_doc)

    accepted = {
        dossier_inputs.REVIEW_JOB: SimpleNamespace(
            path=review_job_ref["path"], sha256=review_job_ref["sha256"], handoff=review_job_doc
        ),
        "job_poc_generation": SimpleNamespace(
            path=poc_handoff_ref["path"], sha256=poc_handoff_ref["sha256"], handoff=poc_handoff_doc
        ),
    }
    monkeypatch.setattr(dossier_inputs, "accepted_handoff", lambda _r, j: accepted.get(j))

    verified_doc = {
        "run_id": root.name,
        "packages": [non_club_finding],
        "inputs": {
            "projection": projection_ref,
            "review_handoff": review_ref,
            "job_handoff": review_job_ref,
        },
        "review": {"ledger_head_sha256": "a" * 64, "configuration_sha256": "b" * 64},
    }

    class _Core:
        def read_excerpt(self, *, identity: str, context_lines: int) -> dict[str, Any]:
            del context_lines
            return {
                "results": [{**source["excerpts"][0], "identity": identity}],
                "coverage_gaps": [],
                "truncated": False,
            }

    attempt = root / "jobs" / DOSSIER_JOB_ID / "default" / "attempt_0001"
    attempt.mkdir(parents=True, exist_ok=True)
    cfg = SimpleNamespace(
        job_id=DOSSIER_JOB_ID,
        settings=dossier_settings(render_pdf=False).identity(),
        steps=DOSSIER_TOPOLOGY,
        step=lambda key: SimpleNamespace(tasks=DOSSIER_TOPOLOGY[key]),
    )
    ctx = JobContext(
        run_id=root.name,
        attempt_id="attempt_0001",
        trigger="test",
        repository_root=ROOT,
        run_root=root,
        attempt_root=attempt,
        metadata_root=attempt,
        orchestration={},
        config=cfg,
        events=EventLog(attempt / "events.jsonl"),
        produces=DOSSIER_PRODUCES,
        consumes=DOSSIER_CONSUMES,
    )
    job = build_dossier_job(
        repository_root=ROOT,
        review_loader=lambda *args, **kw: SimpleNamespace(document=verified_doc),
        core_factory=lambda *args: _Core(),
    )
    result = job.execute(ctx)
    assert not result["failed_units"], result
    pub = result["outputs"]["acceptance.publish_handoff"]
    assert pub["schema"] == DOSSIER_PUBLICATION_HANDOFF_SCHEMA
    assert pub["item_count"] == 2

    summary = read_bound_json(root, pub["artifact"])
    verify_publication(root, summary)
    assert summary["counts"]["admitted"] == 2
    assert summary["counts"]["items"] == 2
    assert summary["counts"]["omitted"] == 0
    assert "dossier_missing_projection_relations:1" in summary["gaps"]

    gaps_jsonl = attempt / "gaps.jsonl"
    assert gaps_jsonl.is_file()
    recorded = [json.loads(line) for line in gaps_jsonl.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert any(
        row.get("schema") == "appsec-review/producer-gap/1"
        and "dossier_missing_projection_relations:1" in str(row.get("reason", ""))
        for row in recorded
    )


def test_archived_run_2026_12_18_0002_unresolved_finding_and_rejected_cell_replay() -> None:
    if not ARCHIVED_RUN_0002.is_dir():
        pytest.skip("archived run fixture not present on this host")

    attempt_dir = ARCHIVED_RUN_0002 / "jobs" / "job_inference_security_review" / "default" / "attempt_0001"
    findings_dir = attempt_dir / "out" / "scores_and_findings" / "findings"
    unresolved_path = findings_dir / "finding-47f02560f1ab54e11fc668089ce56833605f3a138aa1c2b0c1cf7b8b2e7dfa0f.json"
    briefs_path = attempt_dir / "teams" / "lead_review" / "poc-basis.json"
    rejected_cell_path = (
        attempt_dir
        / "cells"
        / "cell-0e8c48b6a0d1bca944de92be2750a44dd789f72efc57007b575e2fe16cb90a56"
        / "attempt-1.json"
    )

    # 1. Replay archived unresolved finding + lead poc_basis -> 100% schema-valid poc_candidate
    finding_doc = json.loads(unresolved_path.read_text(encoding="utf-8"))
    assert finding_doc["judge_verdict"]["verdict"] == "unresolved"
    finding_input = {
        **finding_doc,
        "sha256": file_sha256(unresolved_path),
    }
    lead_briefs = json.loads(briefs_path.read_text(encoding="utf-8"))["briefs"]
    matching_briefs = [b for b in lead_briefs if b.get("claim_id") == finding_doc["claim_id"]]
    assert matching_briefs

    candidates = stages.poc_candidates(
        [finding_input],
        matching_briefs,
        PocCandidateSettings(accept_partly=True, risk_ratings=("medium", "high", "critical")),
    )
    assert len(candidates) == 1
    remediated_candidates, _, isolated = verify_and_remediate_poc_candidates(candidates)
    assert isolated == []
    assert len(remediated_candidates) == 1
    cand = remediated_candidates[0]
    assert cand["judge_verdict"] == "unresolved"

    # Validate against common.schema.json#/$defs/poc_candidate, parse_candidates, and handoff.schema.json
    cand_errors: list[str] = []
    SCHEMAS._check(
        cand,
        {"$ref": "common.schema.json#/$defs/poc_candidate"},
        SCHEMAS.documents["handoff.schema.json"],
        "$.poc_candidates[0]",
        cand_errors,
        20,
    )
    assert cand_errors == []
    parsed = parse_candidates([cand])
    assert len(parsed) == 1 and parsed[0].judge_verdict == "unresolved"

    handoff_poc_prop = SCHEMAS.documents["handoff.schema.json"]["properties"]["poc_candidates"]
    handoff_poc_errors: list[str] = []
    SCHEMAS._check(
        remediated_candidates,
        handoff_poc_prop,
        SCHEMAS.documents["handoff.schema.json"],
        "$.poc_candidates",
        handoff_poc_errors,
        20,
    )
    assert handoff_poc_errors == []

    # 2. Replay real rejected cell compact_result -> build_remediation_envelope
    cell_receipt = json.loads(rejected_cell_path.read_text(encoding="utf-8"))
    compact_result = cell_receipt["compact_result"]
    repair_errors = cell_receipt["repair_errors"]
    assert "evidence_refs holds 213 items; the limit is 192" in repair_errors

    req = ReviewModelRequest(
        schema="appsec-review/worker-turn/1",
        role="hypothesis_hunter",
        persona="generalist",
        stack_profile="python_service",
        guidance_bundle_sha256=str(cell_receipt["guidance_bundle_sha256"]),
        guidance_text="Follow evidence-only protocol.",
        task_input={"output_schema": "appsec-review/red-compact/1"},
        transcript=(),
        provider=str(cell_receipt["provider"]),
        model=str(cell_receipt["model"]),
        reasoning="high",
        max_input_tokens=200_000,
        max_output_tokens=32_000,
        repair_errors=tuple(repair_errors),
        cell_id=str(cell_receipt["cell_id"]),
        rejected_output=json.dumps(compact_result, sort_keys=True),
        remediation_attempt=1,
    )
    envelope = build_remediation_envelope(
        req,
        validation_errors=repair_errors,
        previous_response=req.rejected_output,
        attempt=1,
    )
    assert envelope["state"] == "response_remediation"
    assert envelope["previous_response"] is not None
    assert '"claims"' in envelope["previous_response"]
    assert "evidence_refs holds 213 items; the limit is 192" in envelope["validation_errors"]
    assert "evidence_refs holds 213 items; the limit is 192" in envelope["fault_reasons"]

    contract = envelope["expected_response_contract"]
    assert contract["response_schema"] == "appsec-review/worker-turn/1"
    assert contract["final_result_schema"] == "appsec-review/red-compact/1"
    enum_fields = contract["enumerated_fields"]
    assert "action" in enum_fields and enum_fields["action"]["meanings"]
    assert "result.claims[].security_predicate" in enum_fields
    assert enum_fields["result.claims[].security_predicate"]["meanings"]["race_condition"]
    invariants = contract["relational_invariants"]
    assert invariants
    # red-compact/1 has no evidence_refs field, so its contract names the ceilings of its own lists.
    assert any("`claims <= 32`" in inv and "`labels <= 32`" in inv for inv in invariants)
    assert not any("evidence_refs <=" in inv for inv in invariants)
