from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from appsec_review.config.inference_review import DecisionAuditSettings
from appsec_review.indexing.inventory import compile_glob
from appsec_review.jobs.job_openvex_export.contracts import (
    ExportError,
    ExportPhase,
    SizedArtifactRef,
)
from appsec_review.jobs.job_openvex_export.inputs import BoundedInputReader
from appsec_review.jobs.job_openvex_export.settings import OpenVexExportSettings
from appsec_review.jobs.job_poc_generation.candidates import parse_candidates
from appsec_review.jobs.job_poc_generation.package import write_candidate
from appsec_review.jobs.job_poc_generation.source import WriterAnswer
from appsec_review.jobs.job_poc_generation.statuses import COMPILE_VERIFIED
from appsec_review.reporting.benchmark_evidence import Attempt, Evidence
from appsec_review.review.decision_audit.publication import BoundReader
from appsec_review.review.decision_audit.reader import (
    REVIEW_JOB,
    _load_review_declarations,
)
from appsec_review.review.models import IntegrityError
from appsec_review.storage import canonical_json
from tests.fixtures.poc_generation import relay


def test_decision_audit_bound_reader_follows_current_attempt_symlink(tmp_path: Path) -> None:
    attempt_dir = tmp_path / "jobs" / REVIEW_JOB / "default" / "attempt_0001" / "out" / "review_handoff"
    attempt_dir.mkdir(parents=True)
    payload = b'{"ok": true}\n'
    (attempt_dir / "handoff.json").write_bytes(payload)
    cur_link = tmp_path / "jobs" / REVIEW_JOB / "default" / "current"
    cur_link.symlink_to("attempt_0001")

    reader = BoundReader(tmp_path, DecisionAuditSettings())
    digest = hashlib.sha256(payload).hexdigest()
    rel = f"jobs/{REVIEW_JOB}/default/current/out/review_handoff/handoff.json"
    assert reader.read({"path": rel, "sha256": digest}) == payload


def test_decision_audit_declarations_cover_t5275_outputs_disjointly(tmp_path: Path) -> None:
    decls = _load_review_declarations(tmp_path, {"job_id": REVIEW_JOB})
    sample_paths = (
        f"jobs/{REVIEW_JOB}/default/attempt_0001/out/review_audit_metadata/publication.json",
        f"jobs/{REVIEW_JOB}/default/attempt_0001/out/review_decisions/decisions.jsonl",
        f"jobs/{REVIEW_JOB}/default/attempt_0001/out/review_decisions/summary.json",
        f"jobs/{REVIEW_JOB}/default/attempt_0001/out/review_verification_coverage/coverage.jsonl",
        f"jobs/{REVIEW_JOB}/default/attempt_0001/out/review_decision_bases/bases.jsonl",
        f"jobs/{REVIEW_JOB}/default/attempt_0001/out/review_audit_continuations/cont.jsonl",
        f"jobs/{REVIEW_JOB}/default/attempt_0001/lanes/hunt_review/cell-1/attempt-1.json",
        f"jobs/{REVIEW_JOB}/default/attempt_0001/out/accepted_scope/scope.json",
        f"jobs/{REVIEW_JOB}/default/attempt_0001/out/claim_ledger/claims.json",
        f"jobs/{REVIEW_JOB}/default/attempt_0001/apply_policy/adjudicate/adjudication.json", f"jobs/{REVIEW_JOB}/default/attempt_0001/teams/hunt_review/ledger.jsonl",
    )
    for sample in sample_paths:
        matches = [
            d.output_kind
            for d in decls
            if any(compile_glob(pattern).fullmatch(sample) is not None for pattern in d.artifacts)
        ]
        assert len(matches) == 1, f"expected 1 declaration match for {sample}, got {matches}"


def test_poc_generation_write_candidate_accepts_t5275_attempt_dir(tmp_path: Path) -> None:
    brief = {
        "entry": ["asr:entry_point:" + "1" * 64],
        "path": ["asr:call_site:" + "2" * 64, "asr:call_site:" + "3" * 64],
        "trigger": [relay.TRIGGER],
        "input_format": "4-byte header",
        "preconditions": ["local"],
        "expected_observation": "stack-buffer-overflow",
        "unknowns": [],
    }
    hex_id = "1" * 64
    cand = parse_candidates([{
        "claim_id": f"claim-{hex_id}",
        "package_id": f"finding_lead-{hex_id}",
        "state": "confirmed",
        "judge_verdict": "red_correct",
        "poc_basis": {"sha256": hashlib.sha256(canonical_json(brief)).hexdigest(), "brief": brief},
        "finding_package": {"finding_package_id": f"finding-{hex_id}", "sha256": "4" * 64},
        "evidence_refs": [f"evrel-{hex_id}"],
    }])[0]
    parsed = WriterAnswer.from_result(relay.answer()["result"])

    out_root = tmp_path / "jobs" / "job_poc_generation" / "default" / "attempt_0001" / "out" / "poc_packages"
    refs = write_candidate(
        tmp_path,
        output_root=out_root,
        candidate=cand,
        finding={"title": "Overflow"},
        answer=parsed,
        status=COMPILE_VERIFIED,
        reason="ok",
        source_text="void f(){}",
        language="cxx",
        compile_record={},
        violations=(),
        policy_verdict="passed",
        provenance={},
        facts=None,
    )
    assert refs["source"]["path"].startswith("jobs/job_poc_generation/default/attempt_0001/out/poc_packages/")

    bad_root = tmp_path / "jobs" / "job_poc_generation" / "default" / "current" / "out" / "poc_packages"
    with pytest.raises(IntegrityError, match="owned by a producer attempt"):
        write_candidate(
            tmp_path,
            output_root=bad_root,
            candidate=cand,
            finding={"title": "Overflow"},
            answer=parsed,
            status=COMPILE_VERIFIED,
            reason="ok",
            source_text="void f(){}",
            language="cxx",
            compile_record={},
            violations=(),
            policy_verdict="passed",
            provenance={},
            facts=None,
        )


def test_openvex_bounded_reader_accepts_instance_current_link(tmp_path: Path) -> None:
    out_dir = tmp_path / "jobs" / "job_sbom_generation" / "default" / "attempt_0001" / "out" / "sbom"
    out_dir.mkdir(parents=True)
    payload = b'{"bomFormat": "CycloneDX"}\n'
    (out_dir / "bom.json").write_bytes(payload)
    (tmp_path / "jobs" / "job_sbom_generation" / "default" / "current").symlink_to("attempt_0001")

    rel = "jobs/job_sbom_generation/default/current/out/sbom/bom.json"
    ref = SizedArtifactRef(rel, hashlib.sha256(payload).hexdigest(), len(payload))
    reader = BoundedInputReader(tmp_path, OpenVexExportSettings(), phase=ExportPhase.LOAD)
    assert reader.read(ref) == payload

    escape_target = tmp_path.parent / "outside_dir"
    escape_target.mkdir(exist_ok=True)
    bad_link = tmp_path / "jobs" / "job_sbom_generation" / "evil" / "current"
    bad_link.parent.mkdir(parents=True, exist_ok=True)
    bad_link.symlink_to(escape_target)
    with pytest.raises(ExportError):
        reader.path("jobs/job_sbom_generation/evil/current/bom.json")


def test_benchmark_attempt_resolves_task_first_t5275_unit_paths(tmp_path: Path) -> None:
    run_dir = tmp_path / "2026-12-06-0001"
    attempt_dir = run_dir / "jobs" / REVIEW_JOB / "default" / "attempt_0001"
    attempt_dir.mkdir(parents=True)
    (attempt_dir / "status.json").write_text(
        json.dumps({
            "schema": "appsec-review/instance-status/1",
            "run_id": "2026-12-06-0001",
            "job_id": REVIEW_JOB,
            "instance": "default",
            "attempt_id": "attempt_0001",
            "state": "completed",
            "terminal_status": "SUCCEEDED",
            "source_fingerprint": "a" * 64,
        }),
        encoding="utf-8",
    )
    for lane in ("hunt_review", "lead_review", "chain_review"):
        p = attempt_dir / "teams" / lane / "ledger.jsonl"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps({"lane": lane}) + "\n", encoding="utf-8")
    (run_dir / "jobs" / REVIEW_JOB / "default" / "current").symlink_to("attempt_0001")

    ev = Evidence(run_dir)
    att = Attempt(ev, REVIEW_JOB)
    assert json.loads(att.read("steps/hunt_review/tasks/teams/ledger.jsonl")) == {"lane": "hunt_review"}
    assert json.loads(att.read("steps/lead_review/tasks/teams/ledger.jsonl")) == {"lane": "lead_review"}
