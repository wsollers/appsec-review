"""Focused unit tests for graceful downstream joining of Lean 4 formalization & finding verification."""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
from pathlib import Path
import shutil
from types import SimpleNamespace
from typing import Any

from jsonschema import Draft202012Validator
import pytest
from referencing import Registry, Resource

from appsec_review.jobs.artifacts import (
    LEAN_FINDING_RESULTS,
    LEAN_FINDING_VERIFICATION_SUMMARY,
    LEAN_FINDING_WITNESSES,
    LEAN_FORMALIZATION_SUMMARY,
)
from appsec_review.jobs.bound_artifacts import artifact_ref, read_bound_json
from appsec_review.jobs.engineering_contracts import FINAL_PUBLICATION_GATE_SCHEMA
from appsec_review.jobs.job_detailed_finding_report import job as detailed_report_job
from appsec_review.jobs.job_dossier_publication import job as dossier_job
from appsec_review.jobs.job_final_publication_gate import job as gate_job
from appsec_review.jobs.job_final_publication_gate.verify import verify_gate_snapshot
from appsec_review.jobs.job_final_report_publication import job as final_report_job
from appsec_review.jobs.job_final_report_publication.render import render_markdown
from appsec_review.jobs.job_final_report_publication.report import build_report, report_schema_name
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.jobs.job_poc_generation import brief as poc_brief, buildctx, job as poc_job
from appsec_review.jobs.job_poc_generation.candidates import parse_candidates
from appsec_review.lean.consumer import load_lean_verification_context
from appsec_review.lean.contracts import (
    LEAN_COUNTEREXAMPLE_WITNESS_SCHEMA,
    LEAN_FINDING_RESULT_SCHEMA,
    LEAN_FINDING_VERIFICATION_JOB,
    LEAN_FINDING_VERIFICATION_SUMMARY_SCHEMA,
    LEAN_FORMALIZATION_JOB,
    LEAN_FORMALIZATION_SUMMARY_SCHEMA,
    validate_lean_document,
)
from appsec_review.reporting.dossier_render import render_dossier_html, render_dossier_markdown
from appsec_review.reporting.dossiers import build_dossier, dossier_document
from appsec_review.config import JobConfig
from appsec_review.runtime import JobContext, UnitContext
from appsec_review.runtime.artifacts import (
    GapStreamWriter,
    artifact_output_dir,
    flip_current_symlink,
    instance_root,
    next_attempt_dir,
    seal_tree,
    unit_step_dir,
    unseal_tree,
    write_instance_status,
)
from appsec_review.storage import atomic_json, canonical_json
from tests.dossier_fixture import seed as seed_dossier
from tests.fixtures.poc_generation import relay
from tests.poc_support import FIXTURES, manifest_of, relay_unit, settings as poc_settings, settings_table
from tests.unit.review_decision_audit_wiring.helpers import AUDIT_DIR, ReadReceipt, audit_fixture, events, put, verified_document

ROOT = Path(__file__).resolve().parents[3]
DOSSIER_SCHEMA_PATH = ROOT / "docs" / "schemas" / "dossier" / "finding-dossier.schema.json"
FINAL_REPORT_SCHEMAS = ROOT / "docs" / "schemas" / "final-report"


@pytest.fixture(autouse=True)
def _unseal_tmp_path_on_teardown(tmp_path: Path):
    yield
    unseal_tree(tmp_path)


def _final_report_validator(name: str) -> Draft202012Validator:
    docs = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(FINAL_REPORT_SCHEMAS.glob("*.schema.json"))]
    reg = Registry().with_resources((doc["$id"], Resource.from_contents(doc)) for doc in docs)
    return Draft202012Validator(
        json.loads((FINAL_REPORT_SCHEMAS / f"{name}.schema.json").read_text(encoding="utf-8")),
        registry=reg,
    )


def _dossier_validator() -> Draft202012Validator:
    return Draft202012Validator(json.loads(DOSSIER_SCHEMA_PATH.read_text(encoding="utf-8")))


def _publish_lean_instance(
    run_root: Path,
    job_id: str,
    *,
    terminal_status: str,
    files: dict[tuple[Any, str], dict[str, Any]],
    gaps: tuple[str, ...] = (),
    error: str | None = None,
) -> tuple[Path, dict[tuple[Any, str], dict[str, str]]]:
    inst_dir = instance_root(run_root, job_id, "default")
    attempt_id, attempt_dir = next_attempt_dir(inst_dir)
    written_refs: dict[tuple[Any, str], dict[str, str]] = {}
    for (artifact, filename), doc in files.items():
        out_dir = artifact_output_dir(attempt_dir, artifact)
        target = out_dir / filename
        target.parent.mkdir(parents=True, exist_ok=True)
        atomic_json(target, doc)
        written_refs[(artifact, filename)] = artifact_ref(run_root, target)
    gap_writer = GapStreamWriter(attempt_dir / "gaps.jsonl", job_id=job_id)
    for g in gaps:
        gap_writer.write(g, unit_id="check.verify")
    gap_writer.close()
    write_instance_status(
        attempt_dir,
        run_id=run_root.name,
        job_id=job_id,
        instance="default",
        attempt_id=attempt_id,
        terminal_status=terminal_status,
        started_at="2026-12-21T00:00:00+00:00",
        completed_at="2026-12-21T00:00:05+00:00",
        duration_ms=5000,
        gap_count=len(gaps),
        error=error,
    )
    seal_tree(attempt_dir)
    flip_current_symlink(inst_dir, attempt_id)
    return attempt_dir, written_refs


def _formalization_summary_doc(
    run_id: str,
    *,
    status: str = "verified",
    present: bool = True,
    gaps: list[str] | None = None,
) -> dict[str, Any]:
    doc = {
        "schema": LEAN_FORMALIZATION_SUMMARY_SCHEMA,
        "run_id": run_id,
        "status": status,
        "formalization_present": present,
        "formalization_root": "formalization" if present else None,
        "lake_package_dir": "formalization/LEAN" if present else None,
        "toolchain": "leanprover/lean4:v4.37.1" if present else None,
        "package_name": "TargetFormal" if present else None,
        "roots": ["TargetFormal"] if present else [],
        "excerpt_checks": {
            "script_present": present,
            "total": 4 if present else 0,
            "matched": 4 if (present and status == "verified") else 0,
            "mismatched": 0,
            "missing_files": 0,
        },
        "build_verified": status == "verified",
        "leanchecker_verified": status == "verified",
        "axiom_audit": {
            "checked": status == "verified",
            "passed": status == "verified",
            "forbidden_axioms_found": [],
            "declarations_audited": 12 if status == "verified" else 0,
        },
        "negative_controls": [],
        "cache_published": status == "verified",
        "counts": {
            "modeled_files_count": 4 if present else 0,
            "excluded_files_count": 2 if present else 0,
            "unsupported_files_count": 1 if present else 0,
            "laws_count": 7 if present else 0,
            "gaps_count": len(gaps or []),
        },
        "gaps": list(gaps or []),
    }
    assert validate_lean_document("lean-formalization-summary.schema.json", doc, ROOT) == []
    return doc


def _seed_succeeded_lean_run(run_root: Path, *, pkg_shas: tuple[str, str, str] | None = None) -> dict[str, Any]:
    run_root.mkdir(parents=True, exist_ok=True)
    run_id = run_root.name
    sha1, sha2, sha3 = pkg_shas or ("a" * 64, "b" * 64, "c" * 64)
    c1, p1 = "claim-" + "1" * 64, "finding-" + "1" * 64
    c2, p2 = "claim-" + "2" * 64, "finding-" + "2" * 64
    c3, p3 = "claim-" + "3" * 64, "finding-" + "3" * 64

    form_doc = _formalization_summary_doc(run_id, status="verified", present=True)
    _, form_refs = _publish_lean_instance(
        run_root,
        LEAN_FORMALIZATION_JOB,
        terminal_status="SUCCEEDED",
        files={(LEAN_FORMALIZATION_SUMMARY, "summary.json"): form_doc},
    )
    form_summary_ref = form_refs[(LEAN_FORMALIZATION_SUMMARY, "summary.json")]

    # Allocate verification attempt so result/witness refs match exact run-owned paths.
    verif_inst = instance_root(run_root, LEAN_FINDING_VERIFICATION_JOB, "default")
    attempt_id, attempt_dir = next_attempt_dir(verif_inst)

    witness_1 = {
        "schema": LEAN_COUNTEREXAMPLE_WITNESS_SCHEMA,
        "run_id": run_id,
        "claim_id": c1,
        "finding_package_id": p1,
        "finding_package_sha256": sha1,
        "declaration_name": "Obligation.parseHeader_counterexample",
        "lean_modules": ["TargetFormal.Packet"],
        "lean_source": "theorem Obligation.parseHeader_counterexample : ∃ n, n > 16 ∧ ¬SafeLen n := ⟨17, by decide⟩\n",
        "axioms_used": [],
        "witness_bindings": [
            {
                "parameter": "header_len",
                "lean_value": "17",
                "concrete_summary": "17-byte header exceeds 16-byte stack buffer bound",
            }
        ],
        "expected_violation": "Admitted header_len = 17 violates SafeLen (17 <= 16) at relay::parse_header",
    }
    assert validate_lean_document("lean-counterexample-witness.schema.json", witness_1, ROOT) == []
    w1_path = artifact_output_dir(attempt_dir, LEAN_FINDING_WITNESSES) / f"{c1}.json"
    atomic_json(w1_path, witness_1)
    w1_ref = artifact_ref(run_root, w1_path)

    res_1 = {
        "schema": LEAN_FINDING_RESULT_SCHEMA,
        "run_id": run_id,
        "claim_id": c1,
        "finding_package_id": p1,
        "finding_package_sha256": sha1,
        "verdict": "corroborated_by_counterexample",
        "proof_strength": "COUNTEREXAMPLE_CHECKED",
        "correspondence_status": "EXCERPT_SHA256_VERIFIED",
        "obligation_kind": "counterexample_witness",
        "declaration_name": "Obligation.parseHeader_counterexample",
        "lean_modules": ["TargetFormal.Packet"],
        "affected_files": ["src/packet.cpp"],
        "kernel_checked": True,
        "leanchecker_verified": True,
        "axioms_used": [],
        "forbidden_axioms": [],
        "witness_ref": w1_ref,
        "summary": "Kernel-checked counterexample header_len=17 violates SafeLen on SHA-256 verified excerpt.",
        "gaps": [],
    }
    res_2 = {
        "schema": LEAN_FINDING_RESULT_SCHEMA,
        "run_id": run_id,
        "claim_id": c2,
        "finding_package_id": p2,
        "finding_package_sha256": sha2,
        "verdict": "refuted_by_proof",
        "proof_strength": "SOURCE_PROPERTY_PROVEN",
        "correspondence_status": "EXCERPT_SHA256_VERIFIED",
        "obligation_kind": "safety_theorem",
        "declaration_name": "Obligation.clampIndex_safe",
        "lean_modules": ["TargetFormal.Bounds"],
        "affected_files": ["src/bounds.cpp"],
        "kernel_checked": True,
        "leanchecker_verified": True,
        "axioms_used": ["propext"],
        "forbidden_axioms": [],
        "witness_ref": None,
        "summary": "Kernel and leanchecker verified safety theorem over whole-value SHA-256-matched excerpt.",
        "gaps": [],
    }
    res_3 = {
        "schema": LEAN_FINDING_RESULT_SCHEMA,
        "run_id": run_id,
        "claim_id": c3,
        "finding_package_id": p3,
        "finding_package_sha256": sha3,
        "verdict": "model_proven_correspondence_assumed",
        "proof_strength": "MODEL_PROVEN",
        "correspondence_status": "SOURCE_CORRESPONDENCE_ASSUMED",
        "obligation_kind": "safety_theorem",
        "declaration_name": "Obligation.sessionProjection_safe",
        "lean_modules": ["TargetFormal.Session"],
        "affected_files": ["src/session.cpp"],
        "kernel_checked": True,
        "leanchecker_verified": True,
        "axioms_used": ["propext", "Classical.choice"],
        "forbidden_axioms": [],
        "witness_ref": None,
        "summary": "Model theorem holds on abstract session projection; native C++ correspondence is assumed.",
        "gaps": [],
    }
    result_refs: dict[str, dict[str, str]] = {}
    for cid, rdoc in ((c1, res_1), (c2, res_2), (c3, res_3)):
        assert validate_lean_document("lean-finding-result.schema.json", rdoc, ROOT) == []
        rpath = artifact_output_dir(attempt_dir, LEAN_FINDING_RESULTS) / f"{cid}.json"
        atomic_json(rpath, rdoc)
        result_refs[cid] = artifact_ref(run_root, rpath)

    verif_summary = {
        "schema": LEAN_FINDING_VERIFICATION_SUMMARY_SCHEMA,
        "run_id": run_id,
        "status": "completed",
        "formalization_status": "verified",
        "upstream_review_handoff": {"path": "data/review.json", "sha256": "d" * 64},
        "upstream_formalization_summary": form_summary_ref,
        "counts": {
            "total_candidates": 3,
            "modeled_candidates": 3,
            "corroborated_count": 1,
            "refuted_source_proven_count": 1,
            "model_proven_assumed_count": 1,
            "unmodeled_count": 0,
            "inconclusive_count": 0,
            "witnesses_count": 1,
            "gaps_count": 0,
        },
        "items": [
            {
                "claim_id": c1,
                "finding_package_id": p1,
                "finding_package_sha256": sha1,
                "verdict": "corroborated_by_counterexample",
                "proof_strength": "COUNTEREXAMPLE_CHECKED",
                "correspondence_status": "EXCERPT_SHA256_VERIFIED",
                "result_ref": result_refs[c1],
                "witness_ref": w1_ref,
            },
            {
                "claim_id": c2,
                "finding_package_id": p2,
                "finding_package_sha256": sha2,
                "verdict": "refuted_by_proof",
                "proof_strength": "SOURCE_PROPERTY_PROVEN",
                "correspondence_status": "EXCERPT_SHA256_VERIFIED",
                "result_ref": result_refs[c2],
                "witness_ref": None,
            },
            {
                "claim_id": c3,
                "finding_package_id": p3,
                "finding_package_sha256": sha3,
                "verdict": "model_proven_correspondence_assumed",
                "proof_strength": "MODEL_PROVEN",
                "correspondence_status": "SOURCE_CORRESPONDENCE_ASSUMED",
                "result_ref": result_refs[c3],
                "witness_ref": None,
            },
        ],
        "gaps": [],
    }
    assert validate_lean_document("lean-finding-verification-summary.schema.json", verif_summary, ROOT) == []
    vsum_path = artifact_output_dir(attempt_dir, LEAN_FINDING_VERIFICATION_SUMMARY) / "summary.json"
    atomic_json(vsum_path, verif_summary)
    GapStreamWriter(attempt_dir / "gaps.jsonl", job_id=LEAN_FINDING_VERIFICATION_JOB).close()
    write_instance_status(
        attempt_dir,
        run_id=run_id,
        job_id=LEAN_FINDING_VERIFICATION_JOB,
        instance="default",
        attempt_id=attempt_id,
        terminal_status="SUCCEEDED",
        started_at="2026-12-21T00:00:10+00:00",
        completed_at="2026-12-21T00:00:20+00:00",
        duration_ms=10000,
    )
    seal_tree(attempt_dir)
    flip_current_symlink(verif_inst, attempt_id)
    return {
        "claims": (c1, c2, c3),
        "packages": (p1, p2, p3),
        "shas": (sha1, sha2, sha3),
        "witness_1": witness_1,
        "results": (res_1, res_2, res_3),
        "result_refs": result_refs,
        "witness_ref": w1_ref,
        "attempt_dir": attempt_dir,
    }


def test_load_lean_verification_context_absent_and_not_applicable(tmp_path: Path) -> None:
    # (a) Absent / not run / missing directory
    missing_view = load_lean_verification_context(tmp_path / "does-not-exist")
    assert missing_view.available is False
    assert missing_view.formalization_status == "unavailable"
    assert missing_view.verification_status == "unavailable"
    assert missing_view.items == ()
    assert missing_view.bindings == ()
    assert missing_view.gaps == ()

    empty_run = tmp_path / "run-empty"
    empty_run.mkdir()
    empty_view = load_lean_verification_context(empty_run)
    assert empty_view.available is False
    assert empty_view.items == ()
    assert empty_view.bindings == ()
    assert empty_view.gaps == ()

    # (b) NOT_APPLICABLE (target has no formalization/ Lake package)
    na_run = tmp_path / "run-na"
    na_run.mkdir()
    form_na = _formalization_summary_doc(na_run.name, status="not_applicable", present=False)
    verif_na = {
        "schema": LEAN_FINDING_VERIFICATION_SUMMARY_SCHEMA,
        "run_id": na_run.name,
        "status": "not_applicable",
        "formalization_status": "not_applicable",
        "upstream_review_handoff": None,
        "upstream_formalization_summary": None,
        "counts": {
            "total_candidates": 0,
            "modeled_candidates": 0,
            "corroborated_count": 0,
            "refuted_source_proven_count": 0,
            "model_proven_assumed_count": 0,
            "unmodeled_count": 0,
            "inconclusive_count": 0,
            "witnesses_count": 0,
            "gaps_count": 0,
        },
        "items": [],
        "gaps": [],
    }
    assert validate_lean_document("lean-finding-verification-summary.schema.json", verif_na, ROOT) == []
    _publish_lean_instance(
        na_run,
        LEAN_FORMALIZATION_JOB,
        terminal_status="NOT_APPLICABLE",
        files={(LEAN_FORMALIZATION_SUMMARY, "summary.json"): form_na},
    )
    _publish_lean_instance(
        na_run,
        LEAN_FINDING_VERIFICATION_JOB,
        terminal_status="NOT_APPLICABLE",
        files={(LEAN_FINDING_VERIFICATION_SUMMARY, "summary.json"): verif_na},
    )

    na_view = load_lean_verification_context(na_run)
    assert na_view.available is False
    assert na_view.formalization_terminal_status == "NOT_APPLICABLE"
    assert na_view.verification_terminal_status == "NOT_APPLICABLE"
    assert na_view.formalization_status == "not_applicable"
    assert na_view.verification_status == "not_applicable"
    assert na_view.items == ()
    assert na_view.gaps == ()
    assert len(na_view.bindings) == 2
    for b in na_view.bindings:
        read_bound_json(na_run, b)


def test_load_lean_verification_context_completed_with_gaps_after_fault(tmp_path: Path) -> None:
    # (c1) Degraded with zero items (e.g. tool-lean image unavailable)
    deg_empty = tmp_path / "run-deg-empty"
    deg_empty.mkdir()
    form_deg = _formalization_summary_doc(
        deg_empty.name,
        status="degraded",
        present=True,
        gaps=["tool-lean container image unavailable on host"],
    )
    _publish_lean_instance(
        deg_empty,
        LEAN_FORMALIZATION_JOB,
        terminal_status="COMPLETED_WITH_GAPS",
        files={(LEAN_FORMALIZATION_SUMMARY, "summary.json"): form_deg},
        gaps=("tool-lean container image unavailable on host",),
    )
    view_deg_empty = load_lean_verification_context(deg_empty)
    assert view_deg_empty.available is False
    assert view_deg_empty.formalization_status == "degraded"
    assert view_deg_empty.verification_status == "unavailable"
    assert view_deg_empty.items == ()
    assert any("tool-lean container image unavailable" in g for g in view_deg_empty.gaps)

    # (c2) Degraded with partial items + corrupted result file never raises
    deg_partial = tmp_path / "run-deg-partial"
    seeded = _seed_succeeded_lean_run(deg_partial)
    attempt_dir: Path = seeded["attempt_dir"]
    unseal_tree(attempt_dir)
    try:
        # Tamper with claim-2 result file and mark instance COMPLETED_WITH_GAPS
        c2 = seeded["claims"][1]
        bad_file = deg_partial / seeded["result_refs"][c2]["path"]
        bad_file.write_text('{"corrupted": true}', encoding="utf-8")
        GapStreamWriter(attempt_dir / "gaps.jsonl", job_id=LEAN_FINDING_VERIFICATION_JOB).write(
            "lean obligation timeout on claim-4", unit_id="check.verify"
        )
        write_instance_status(
            attempt_dir,
            run_id=deg_partial.name,
            job_id=LEAN_FINDING_VERIFICATION_JOB,
            instance="default",
            attempt_id=attempt_dir.name,
            terminal_status="COMPLETED_WITH_GAPS",
            started_at="2026-12-21T00:00:10+00:00",
            completed_at="2026-12-21T00:00:25+00:00",
            duration_ms=15000,
            gap_count=1,
        )
    finally:
        seal_tree(attempt_dir)

    view_partial = load_lean_verification_context(deg_partial)
    assert view_partial.available is True
    assert view_partial.verification_terminal_status == "COMPLETED_WITH_GAPS"
    # Valid items 1 and 3 survive; tampered item 2 is rejected without raising!
    assert [it.claim_id for it in view_partial.items] == [seeded["claims"][0], seeded["claims"][2]]
    assert seeded["claims"][1] not in view_partial.by_claim_id
    assert any("verification failed" in g or "changed after acceptance" in g for g in view_partial.gaps)


def test_load_lean_verification_context_succeeded_verdicts_indexing_and_sha_guard(tmp_path: Path) -> None:
    # (d) SUCCEEDED with corroborated counterexample, SOURCE_PROPERTY_PROVEN refutation, and MODEL_PROVEN
    run_root = tmp_path / "run-succeeded"
    seeded = _seed_succeeded_lean_run(run_root)
    c1, c2, c3 = seeded["claims"]
    p1, p2, p3 = seeded["packages"]
    sha1, sha2, sha3 = seeded["shas"]

    view = load_lean_verification_context(run_root)
    assert view.available is True
    assert view.formalization_status == "verified"
    assert view.verification_status == "completed"
    assert len(view.items) == 3
    assert set(view.by_claim_id) == {c1, c2, c3}
    assert set(view.by_finding_package_id) == {p1, p2, p3}
    assert set(view.witnesses_by_claim_id) == {c1}
    assert set(view.witnesses_by_finding_package_id) == {p1}

    # Verify all 3 epistemic classifications
    m1 = view.match_finding(finding_package_id=p1, finding_package_sha256=sha1, claim_id=c1)
    assert m1 is not None and m1.verdict == "corroborated_by_counterexample"
    assert m1.proof_strength == "COUNTEREXAMPLE_CHECKED"
    assert m1.witness is not None and m1.witness["declaration_name"] == "Obligation.parseHeader_counterexample"

    m2 = view.match_finding(finding_package_id=p2, finding_package_sha256=sha2)
    assert m2 is not None and m2.verdict == "refuted_by_proof"
    assert m2.proof_strength == "SOURCE_PROPERTY_PROVEN"
    assert m2.correspondence_status == "EXCERPT_SHA256_VERIFIED"
    assert m2.witness is None

    m3 = view.match_finding(claim_id=c3, finding_package_sha256=sha3)
    assert m3 is not None and m3.verdict == "model_proven_correspondence_assumed"
    assert m3.proof_strength == "MODEL_PROVEN"
    assert m3.correspondence_status == "SOURCE_CORRESPONDENCE_ASSUMED"

    # Mismatched finding_package_sha256 or mismatched claim/package ID MUST be refused!
    assert view.match_finding(finding_package_id=p1, finding_package_sha256="f" * 64) is None
    assert view.match_finding(claim_id=c1, finding_package_sha256="f" * 64) is None
    assert view.match_finding(finding_package_id=p1, claim_id=c2) is None
    assert view.witness_for(finding_package_id=p1, finding_package_sha256="f" * 64) is None
    assert view.witness_for(finding_package_id=p1, finding_package_sha256=sha1) is not None

    # Gate bound_set enforcement: dropping witness_ref from bound_set refuses corroborated item 1!
    full_bound_set = {(b["path"], b["sha256"]) for b in view.bindings}
    bound_view = load_lean_verification_context(run_root, bound_set=full_bound_set)
    assert len(bound_view.items) == 3

    without_witness = full_bound_set - {(seeded["witness_ref"]["path"], seeded["witness_ref"]["sha256"])}
    partial_bound_view = load_lean_verification_context(run_root, bound_set=without_witness)
    assert c1 not in partial_bound_view.by_claim_id
    assert set(partial_bound_view.by_claim_id) == {c2, c3}
    assert any("not in certified gate bindings" in g for g in partial_bound_view.gaps)


def test_poc_build_brief_enrichment_with_lean_counterexample_and_unchanged_when_none(tmp_path: Path) -> None:
    ws_dir = tmp_path / "ws"
    shutil.copytree(FIXTURES / "relay_source", ws_dir)
    for rel in ("build/CMakeFiles/relay.dir/src/packet.cpp.o", "build/CMakeFiles/relay.dir/src/main.cpp.o"):
        obj = ws_dir / rel
        obj.parent.mkdir(parents=True, exist_ok=True)
        obj.write_bytes(b"\x7fELF placeholder")
    unit = relay_unit(ws_dir, manifest_of(ws_dir))
    headers = buildctx.Headers(unit)

    basis = {
        "entry": ["asr:entry_point:" + "1" * 64],
        "path": ["asr:call_site:" + "2" * 64],
        "trigger": [relay.TRIGGER],
        "input_format": "4-byte header",
        "preconditions": ["local"],
        "expected_observation": "stack-buffer-overflow",
        "unknowns": [],
    }
    c_id = "claim-" + "1" * 64
    f_id = "finding-" + "1" * 64
    f_sha = "a" * 64
    candidate = parse_candidates([{
        "claim_id": c_id,
        "package_id": "finding_lead-" + "1" * 64,
        "state": "confirmed",
        "judge_verdict": "red_correct",
        "poc_basis": {"sha256": hashlib.sha256(canonical_json(basis)).hexdigest(), "brief": basis},
        "finding_package": {"finding_package_id": f_id, "sha256": f_sha},
        "evidence_refs": ["evrel-" + "1" * 64],
    }])[0]
    view = SimpleNamespace(
        document={
            "labels": [
                {"label": "L1", "ref": "asr:entry_point:" + "1" * 64, "summary": "entry"},
                {"label": "C1", "ref": "asr:call_site:" + "2" * 64, "summary": "main -> relay::parse_header (L16)"},
            ]
        }
    )
    sink = {"name": "relay::parse_header", "path": "src/packet.cpp", "start_line": 8, "end_line": 20}
    finding_row = {"label": "F1", "title": "Overflow", "lane": "lead", "missing_predicates": []}
    cfg = poc_settings()

    baseline = poc_brief.build_brief(
        candidate,
        finding=finding_row,
        package={},
        view=view,
        sink=sink,
        unit=unit,
        headers=headers,
        settings=cfg,
    )
    assert "lean_counterexample" not in baseline.document

    run_root = tmp_path / "run-poc"
    seeded = _seed_succeeded_lean_run(run_root, pkg_shas=(f_sha, "b" * 64, "c" * 64))
    lean_view = load_lean_verification_context(run_root)
    matched = lean_view.match_finding(finding_package_id=f_id, finding_package_sha256=f_sha, claim_id=c_id)
    assert matched is not None

    enriched = poc_brief.build_brief(
        candidate,
        finding=finding_row,
        package={},
        view=view,
        sink=sink,
        unit=unit,
        headers=headers,
        settings=cfg,
        lean_witness=matched.witness,
        lean_result=matched.result,
    )
    assert {k: v for k, v in enriched.document.items() if k != "lean_counterexample"} == baseline.document
    ce = enriched.document["lean_counterexample"]
    assert ce["verdict"] == "corroborated_by_counterexample"
    assert ce["proof_strength"] == "COUNTEREXAMPLE_CHECKED"
    assert ce["declaration_name"] == "Obligation.parseHeader_counterexample"
    assert ce["witness_bindings"][0]["parameter"] == "header_len"
    assert ce["witness_bindings"][0]["lean_value"] == "17"
    assert "SafeLen" in ce["expected_violation"]

    # Non-counterexample Lean result never injects lean_counterexample
    refuted_item = lean_view.by_claim_id[seeded["claims"][1]]
    not_enriched = poc_brief.build_brief(
        candidate,
        finding=finding_row,
        package={},
        view=view,
        sink=sink,
        unit=unit,
        headers=headers,
        settings=cfg,
        lean_witness=matched.witness,
        lean_result=refuted_item.result,
    )
    assert not_enriched.document == baseline.document

    # Zero-headroom budget omits optional lean_counterexample rather than raising BriefTooLarge
    exact_limit = len(canonical_json(baseline.document))
    raw_tbl = deepcopy(settings_table())
    raw_tbl["brief"]["max_brief_bytes"] = exact_limit
    tight_cfg = poc_job.PocGenerationSettings.from_mapping(raw_tbl)
    tight_brief = poc_brief.build_brief(
        candidate,
        finding=finding_row,
        package={},
        view=view,
        sink=sink,
        unit=unit,
        headers=headers,
        settings=tight_cfg,
        lean_witness=matched.witness,
        lean_result=matched.result,
    )
    assert "lean_counterexample" not in tight_brief.document


def test_build_dossier_validates_against_schema_and_renders_lean_section(tmp_path: Path) -> None:
    run_root = tmp_path / "run-dossier"
    source = seed_dossier(run_root)
    finding = source["finding"]
    seeded = _seed_succeeded_lean_run(run_root, pkg_shas=(finding["sha256"], "b" * 64, "c" * 64))
    lean_view = load_lean_verification_context(run_root)
    c1_item = lean_view.items[0]
    c3_item = lean_view.items[2]

    validator = _dossier_validator()

    # Without Lean verification: unchanged
    plain_dossier = build_dossier(kind="confirmed_finding", **source)
    validator.validate(plain_dossier)
    assert all(ev.get("kind") != "lean_formal_verification" for ev in plain_dossier["evidence"])

    # With corroborated counterexample Lean verification
    corroborated_dossier = build_dossier(
        kind="confirmed_finding",
        **source,
        lean_verification=c1_item.as_dict(),
    )
    validator.validate(corroborated_dossier)
    assert set(corroborated_dossier) == set(plain_dossier)
    lean_ev = [ev for ev in corroborated_dossier["evidence"] if ev.get("kind") == "lean_formal_verification"]
    assert len(lean_ev) == 1
    assert lean_ev[0]["verdict"] == "corroborated_by_counterexample"
    assert lean_ev[0]["proof_strength"] == "COUNTEREXAMPLE_CHECKED"
    assert lean_ev[0]["correspondence_status"] == "EXCERPT_SHA256_VERIFIED"
    assert lean_ev[0]["declaration_name"] == "Obligation.parseHeader_counterexample"
    assert "header_len=17" in lean_ev[0]["witness_summary"]

    doc = dossier_document(corroborated_dossier)
    assert any(getattr(b, "text", "").endswith("Lean 4 Formal Verification") for b in doc.blocks)
    md = render_dossier_markdown(corroborated_dossier)
    html = render_dossier_html(corroborated_dossier)
    assert "Lean 4 Formal Verification" in md
    assert "Obligation.parseHeader\\_counterexample" in md or "Obligation.parseHeader_counterexample" in md
    assert "Lean 4 Formal Verification" in html
    assert "COUNTEREXAMPLE_CHECKED" in html

    # With model_proven_correspondence_assumed Lean verification
    assumed_dossier = build_dossier(
        kind="confirmed_finding",
        **source,
        lean_verification=c3_item.as_dict(),
    )
    validator.validate(assumed_dossier)
    assert any("assumed source-to-model correspondence" in n for n in assumed_dossier["notices"])
    assert seeded["claims"][2] == "claim-" + "3" * 64


def _local_gate_fixture(tmp_path: Path) -> SimpleNamespace:
    root = tmp_path / "run-lean-gate"
    doc = verified_document()
    doc["run_id"] = root.name
    for name in doc["inputs"]:
        doc["inputs"][name] = put(root, f"data/{name}.json", {})
    doc["bindings"] = list(doc["inputs"].values())
    audit_refs = [
        put(root, AUDIT_DIR + "/" + name, {"private": "do not publish raw rows"})
        for name in ("publication.json", "manifest.json", "decision/shard-0001.jsonl", "continuations/refs.jsonl", "source.json")
    ]
    doc["bindings"].extend(audit_refs)
    source_ref = put(root, "data/configuration/appsec-review.toml", b"# synthetic\n")
    config_ref = put(root, "data/configuration/resolved.json", {"jobs": {}})
    put(
        root,
        "data/configuration/manifest.json",
        {
            "schema": "appsec-review/run-configuration/2",
            "source_sha256": source_ref["sha256"],
            "resolved_sha256": config_ref["sha256"],
        },
    )
    doc["bindings"].append(config_ref)
    audit_reads = [*audit_refs, config_ref]
    audit = audit_fixture(
        reason=None,
        handoff_sha256=doc["inputs"]["job_handoff"]["sha256"],
        reads=tuple(ReadReceipt(ref["path"], ref["sha256"], (root / ref["path"]).stat().st_size) for ref in audit_reads),
    )
    config = JobConfig("job_final_publication_gate", "final_publication_gate", 1, None, {"enabled": True, "max_packages": 10}, {})
    attempt = root / "jobs" / "job_final_publication_gate" / "default" / "attempt_0001"
    attempt.mkdir(parents=True, exist_ok=True)
    atomic_json(
        attempt / "claim.json",
        {"upstream_handoffs": {"job_inference_security_review": audit.accepted_handoff_sha256}},
    )
    job = JobContext(
        root.name,
        "attempt_0001",
        "unit-fixture",
        ROOT,
        root,
        attempt,
        root / "metadata",
        {},
        config,
        events(),
        produces=gate_job.PRODUCES,
        consumes=gate_job.CONSUMES,
    )

    def unit(name: str, outputs: dict[str, Any] | None = None) -> UnitContext:
        step, task = name.split(".")
        step_p = unit_step_dir(attempt, name)
        step_p.mkdir(parents=True, exist_ok=True)
        return UnitContext(job, name, step, task, step_p, outputs or {})

    return SimpleNamespace(root=root, document=doc, audit=audit, job=job, unit=unit)


def test_gate_binds_lean_artifacts_and_final_report_renders_gate_bound_lean_section(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fx = _local_gate_fixture(tmp_path)
    seeded = _seed_succeeded_lean_run(fx.root)
    monkeypatch.setattr(
        gate_job,
        "load_accepted_review",
        lambda *_a, **_kw: SimpleNamespace(
            document=deepcopy(fx.document),
            decision_audit=fx.audit,
            degraded_after_retry_fault=False,
            degraded_reason=None,
        ),
    )
    monkeypatch.setattr(gate_job, "reverify_snapshot", lambda r, v: [read_bound_json(r, ref) for ref in v["bindings"]])
    monkeypatch.setattr(gate_job, "review_scope", lambda root, **_: {"run_id": root.name})

    built_gate = gate_job.build_job(repository_root=ROOT)
    v_out = built_gate.units[0].handler(fx.unit("load.verify_review"))
    c_out = built_gate.units[1].handler(fx.unit("gate.classify", {"load.verify_review": v_out}))
    p_out = built_gate.units[2].handler(
        fx.unit("acceptance.publish_handoff", {"load.verify_review": v_out, "gate.classify": c_out})
    )
    gate_doc = read_bound_json(fx.root, p_out["artifact"])
    _final_report_validator("final-publication-gate").validate(gate_doc)
    assert SchemaSet(FINAL_REPORT_SCHEMAS).errors("final-publication-gate", gate_doc) == []
    verify_gate_snapshot(fx.root, gate_doc)

    bound_pairs = {(row["path"], row["sha256"]) for row in gate_doc["bindings"]}
    expected_lean_view = load_lean_verification_context(fx.root)
    assert len(expected_lean_view.bindings) == 6
    assert {(b["path"], b["sha256"]) for b in expected_lean_view.bindings} <= bound_pairs

    # Build final-report.json (100% schema-valid and untouched)
    report_doc = build_report(
        gate_doc,
        gate_handoff={"path": "data/gate-handoff.json", "sha256": "e" * 64},
        gate_document=p_out["artifact"],
    )
    _final_report_validator(report_schema_name(report_doc)).validate(report_doc)
    assert SchemaSet(FINAL_REPORT_SCHEMAS).errors(report_schema_name(report_doc), report_doc) == []

    # Render Markdown WITHOUT lean_context (omits subsection cleanly)
    md_absent = render_markdown(report_doc, evidence_ids=8, gap_ids=16)
    assert "Lean 4 Formalization & Forked Finding Verification" not in md_absent

    # Render Markdown WITH gate-bound lean_context
    gate_lean_ctx = final_report_job._gate_bound_lean_context(fx.root, gate_doc)
    assert gate_lean_ctx.available is True
    assert len(gate_lean_ctx.items) == 3
    md_with_lean = render_markdown(report_doc, evidence_ids=8, gap_ids=16, lean_context=gate_lean_ctx)
    assert "### Lean 4 Formalization & Forked Finding Verification" in md_with_lean
    assert "`corroborated_by_counterexample`" in md_with_lean
    assert "`COUNTEREXAMPLE_CHECKED`" in md_with_lean
    assert "`refuted_by_proof`" in md_with_lean
    assert "`SOURCE_PROPERTY_PROVEN`" in md_with_lean
    assert "`model_proven_correspondence_assumed`" in md_with_lean
    assert "`MODEL_PROVEN`" in md_with_lean
    assert "`SOURCE_CORRESPONDENCE_ASSUMED`" in md_with_lean
    assert "Obligation.parseHeader_counterexample" in md_with_lean
    assert seeded["claims"][0] in md_with_lean

    # Unbound gate bindings produce no Lean subsection even when Lean files exist on disk!
    gate_without_lean = {
        **gate_doc,
        "bindings": [b for b in gate_doc["bindings"] if "lean" not in b["path"].lower()],
    }
    unbound_ctx = final_report_job._gate_bound_lean_context(fx.root, gate_without_lean)
    assert unbound_ctx.available is False
    assert unbound_ctx.items == ()
    assert render_markdown(report_doc, evidence_ids=8, gap_ids=16, lean_context=unbound_ctx) == md_absent


def test_downstream_jobs_declare_optional_lean_consumes() -> None:
    for art in (
        LEAN_FORMALIZATION_SUMMARY,
        LEAN_FINDING_VERIFICATION_SUMMARY,
        LEAN_FINDING_RESULTS,
        LEAN_FINDING_WITNESSES,
    ):
        assert art.optional is True

    assert {LEAN_FINDING_VERIFICATION_SUMMARY, LEAN_FINDING_WITNESSES} <= set(poc_job.CONSUMES)
    assert {
        LEAN_FINDING_VERIFICATION_SUMMARY,
        LEAN_FINDING_RESULTS,
        LEAN_FINDING_WITNESSES,
    } <= set(dossier_job.CONSUMES)
    assert {
        LEAN_FORMALIZATION_SUMMARY,
        LEAN_FINDING_VERIFICATION_SUMMARY,
        LEAN_FINDING_RESULTS,
        LEAN_FINDING_WITNESSES,
    } <= set(gate_job.CONSUMES)
    # Final report and detailed finding report read these four gate-bound Lean artifacts strictly through PUBLICATION_GATE_DECISIONS
    from appsec_review.jobs.artifacts import PUBLICATION_GATE_DECISIONS
    for report in (final_report_job, detailed_report_job):
        assert PUBLICATION_GATE_DECISIONS in report.CONSUMES
        assert not {
            LEAN_FORMALIZATION_SUMMARY,
            LEAN_FINDING_VERIFICATION_SUMMARY,
            LEAN_FINDING_RESULTS,
            LEAN_FINDING_WITNESSES,
        } & set(report.CONSUMES)
