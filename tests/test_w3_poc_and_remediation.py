"""Focused Wave 3 unit tests for PoC generation and remediation planning/validation (W3-6)."""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
import copy
import hashlib
import json
from pathlib import Path
import threading
import time
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest

from appsec_review.config import load_config
from appsec_review.config.loader import JobConfig, PROFILES, StepConfig, TaskConfig
from appsec_review.config.remediation import RemediationPlanningSettings, RemediationValidationSettings
from appsec_review.indexing.store import AcceptedHandoff
from appsec_review.inference import ModelOutputError, ModelResult, ReviewModelRequest
from appsec_review.jobs import accepted_review
from appsec_review.jobs.accepted_review import project_finding, project_score
from appsec_review.jobs.bound_artifacts import artifact_ref, read_bound_json
from appsec_review.jobs.completion_contracts import (
    REMEDIATION_PLANNING_JOB,
    REMEDIATION_VALIDATION_JOB,
    RemediationValidationStatus as Status,
)
from appsec_review.jobs.job_inference_security_review import independent_club_bridge
from appsec_review.jobs.job_inference_security_review.independent_club_bridge import (
    INDEPENDENT_CLUB_VERIFICATION_SCHEMA,
    PromotedClubFindings,
)
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.jobs.job_poc_generation import job as poc_job, writer as poc_writer
from appsec_review.jobs.job_poc_generation.brief import Brief as PocBrief
from appsec_review.jobs.job_poc_generation.buildctx import AcceptedBuilds, Located, WorkspaceSourceFile
from appsec_review.jobs.job_poc_generation.candidates import parse_candidates
from appsec_review.jobs.job_poc_generation.inputs import VerifiedInputs
from appsec_review.jobs.job_poc_generation.settings import ModelProfile, PocGenerationSettings
from appsec_review.jobs.job_remediation_planning import build_job as build_planning_job, job as planning_job
from appsec_review.jobs.job_remediation_planning.inputs import confirmed_findings, merge_promoted_club_review
from appsec_review.jobs.job_remediation_validation import (
    build_job as build_validation_job,
    inputs as validation_inputs,
    job as validation_job,
)
from appsec_review.observability import EventLog
from appsec_review.review.models import ClaimState, IntegrityError
from appsec_review.review.ship_block import ShipBlockInputs, decide
from appsec_review.runtime import JobContext
from appsec_review.storage import atomic_json, canonical_json
from tests import poc_support, remediation_support as support
from tests.fixtures.poc_generation import relay
from tests.issue_stream_support import publish_vetted, write_vetted

REPO_ROOT = Path(__file__).resolve().parents[1]
POC_SCHEMAS = SchemaSet(REPO_ROOT / "docs" / "schemas" / "poc-generation")


def _write_seed(root: Path, rel: str, doc: object) -> dict[str, str]:
    path = root / "data" / "seed" / rel
    atomic_json(path, doc)
    return artifact_ref(root, path)


def _job_ctx(
    root: Path,
    job_id: str,
    name: str,
    topology: dict[str, tuple[str, ...]],
    settings: dict[str, Any],
    attempt_name: str = "att-1",
    *,
    assess_workers: int = 1,
    upstream_handoffs: dict[str, str] | None = None,
) -> JobContext:
    step_map = {
        step: StepConfig(
            step,
            assess_workers if step == "assess" else 1,
            {},
            {t: TaskConfig(t, 1, {}) for t in tasks},
        )
        for step, tasks in topology.items()
    }
    cfg = JobConfig(job_id, name, 1, None, settings, step_map)
    attempt = root / "data" / "jobs" / job_id / "attempts" / attempt_name
    attempt.mkdir(parents=True, exist_ok=True)
    atomic_json(attempt / "claim.json", {"upstream_handoffs": upstream_handoffs or {}})
    return JobContext(
        run_id=root.name,
        attempt_id=attempt_name,
        trigger="test",
        repository_root=REPO_ROOT,
        run_root=root,
        attempt_root=attempt,
        metadata_root=attempt,
        orchestration={},
        config=cfg,
        events=EventLog(attempt / "events.jsonl"),
    )


def _poc_candidate_entry(hex_char: str, *, state: str = "confirmed") -> dict[str, Any]:
    cid_hex = (hex_char * 64)[:64]
    brief = {
        "entry": ["asr:entry_point:" + "1" * 64],
        "path": ["asr:call_site:" + "2" * 64],
        "trigger": [{"field": "len", "where": "parse", "constraint": "len > 16", "why": "overflow"}],
        "input_format": "bytes",
        "preconditions": [],
        "expected_observation": "bounds fault",
        "unknowns": [],
    }
    return {
        "claim_id": f"claim-{cid_hex}",
        "package_id": f"finding_lead-{cid_hex}",
        "state": state,
        "judge_verdict": "red_correct",
        "poc_basis": {"sha256": hashlib.sha256(canonical_json(brief)).hexdigest(), "brief": brief},
        "finding_package": {"finding_package_id": f"finding-{cid_hex}", "sha256": "4" * 64},
        "evidence_refs": ["evrel-" + "5" * 64],
    }


def _projected_finding(
    finding_id: str,
    claim_id: str,
    *,
    state: str = "confirmed",
    severity: str | None = None,
    severity_floor: str | None = None,
    priority_value: float | None = None,
    unscored_club: bool = False,
    direct_evidence: list[str] | None = None,
) -> dict[str, Any]:
    claim_state = ClaimState.CONFIRMED if state == "confirmed" else ClaimState.SUPPORTED
    missing = (
        ("unscored_independent_club_finding",)
        if unscored_club
        else (("impact_class",) if severity is None and severity_floor is None else ())
    )
    inputs = ShipBlockInputs(
        claim_state=claim_state,
        technical_severity=severity,
        severity_score_id=None if unscored_club else "score-1",
        lead_families=(),
        kev_listed=None,
        verifier_model_distinct=(state == "confirmed"),
        severity_missing_factors=missing,
        severity_floor=severity_floor if severity_floor is not None else severity,
        severity_ceiling="critical" if (severity is None and severity_floor is not None) else severity,
    )
    adj_id = f"adj-{finding_id}"
    block = decide(inputs).record(
        inputs,
        adjudication_id=adj_id,
        verification_review_id="verif-1" if state == "confirmed" else None,
        displayed_context={},
    )
    scores: list[dict[str, Any]] = []
    if not unscored_club and (severity is not None or severity_floor is not None or priority_value is not None):
        scores.append(
            project_score(
                {"sha256": "9" * 64},
                {
                    "score_id": f"score-{finding_id}",
                    "provider": {
                        "id": "application_risk_matrix",
                        "interface": "appsec-review/scoring-provider/1",
                        "implementation": "application_risk_matrix/3",
                    },
                    "technical_severity": {"scale": "application_risk_matrix/3", "rating": severity, "value": None},
                    "exploitability_confidence": {"scale": "exploitability_evidence/1", "rating": "high", "value": 80},
                    "environmental_business_impact": None,
                    "remediation_priority": (
                        None
                        if priority_value is None
                        else {"scale": "remediation_priority/1", "rating": "high", "value": priority_value}
                    ),
                    "severity_assessment": {
                        "assessment": "complete" if severity is not None else "unrated",
                        "severity_floor": severity_floor if severity_floor is not None else severity,
                        "severity_ceiling": "critical" if (severity is None and severity_floor is not None) else severity,
                        "unresolved_factors": [] if severity is not None else ["guard_absent"],
                    },
                },
            )
        )
    pkg = {
        "finding_package_id": finding_id,
        "claim_id": claim_id,
        "adjudication_id": adj_id,
        "lane": "hunt",
        "state": state,
        "label": "confirmed" if state == "confirmed" else "not_independently_confirmed",
        "title": finding_id,
        "ship_block": block,
        "independence": {"independent": state == "confirmed"},
        "judge_verdict": None,
        "verification_review_id": "verif-1" if state == "confirmed" else None,
        "direct_evidence": list(direct_evidence or ["evrel-" + "5" * 64]),
        "analyst_assessed_evidence": [],
        "missing_predicates": [],
        "gaps": [],
        "poc": None,
        "attack_chains": [],
    }
    return project_finding({"path": f"data/{finding_id}.json", "sha256": "4" * 64}, pkg, scores)


# ---------------------------------------------------------------------------
# 1. DU-15: Severity-first poc_candidates ordering, every candidate planned
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("max_candidates,planned", [(3, 3), ("all", 8)], ids=["integer", "all"])
def test_poc_candidates_sort_severity_first_before_max_candidates_cap(
    tmp_path: Path, max_candidates: int | str, planned: int
) -> None:
    configured = load_config(REPO_ROOT / "appsec-review.toml", profile="dev", overlay="")
    assert configured.job("job_poc_generation").settings["max_candidates"] == "all"
    raw_entries = [
        _poc_candidate_entry("0", state="confirmed"),  # low -> after critical/high/medium
        _poc_candidate_entry("1", state="confirmed"),  # info/unknown -> last among confirmed
        _poc_candidate_entry("2", state="confirmed"),  # medium
        _poc_candidate_entry("a", state="supported"),  # supported critical -> after ALL confirmed
        _poc_candidate_entry("b", state="supported"),  # supported high -> after supported critical
        _poc_candidate_entry("c", state="confirmed"),  # high, priority=40
        _poc_candidate_entry("d", state="confirmed"),  # high, priority=90 -> ahead of "c"
        _poc_candidate_entry("f", state="confirmed"),  # critical -> #1 despite highest hex claim_id!
    ]
    candidates = parse_candidates(raw_entries)
    findings = {
        f"finding-{'0' * 64}": _projected_finding(f"finding-{'0' * 64}", f"claim-{'0' * 64}", severity="low"),
        f"finding-{'1' * 64}": _projected_finding(f"finding-{'1' * 64}", f"claim-{'1' * 64}", severity=None),
        f"finding-{'2' * 64}": _projected_finding(f"finding-{'2' * 64}", f"claim-{'2' * 64}", severity="medium"),
        f"finding-{'a' * 64}": _projected_finding(
            f"finding-{'a' * 64}", f"claim-{'a' * 64}", state="supported", severity="critical"
        ),
        f"finding-{'b' * 64}": _projected_finding(
            f"finding-{'b' * 64}", f"claim-{'b' * 64}", state="supported", severity="high"
        ),
        f"finding-{'c' * 64}": _projected_finding(
            f"finding-{'c' * 64}", f"claim-{'c' * 64}", severity="high", priority_value=40.0
        ),
        f"finding-{'d' * 64}": _projected_finding(
            f"finding-{'d' * 64}", f"claim-{'d' * 64}", severity="high", priority_value=90.0
        ),
        f"finding-{'f' * 64}": _projected_finding(f"finding-{'f' * 64}", f"claim-{'f' * 64}", severity="critical"),
    }

    ordered = poc_job._order(candidates, findings)
    assert [c.claim_id[6] for c in ordered] == ["f", "d", "c", "2", "0", "1", "a", "b"]

    run_root = tmp_path / "run-poc-cap"
    run_root.mkdir()
    verified = VerifiedInputs(
        run_id=run_root.name,
        review_job_handoff={"path": "jobs/rev/status.json", "sha256": "a" * 64},
        review_handoff={"path": "jobs/rev/review.json", "sha256": "b" * 64},
        review_status="SUCCEEDED",
        manifest_sha256="c" * 64,
        manifest_path="data/manifest.json",
        candidates=candidates,
        findings=findings,
        package_records={},
    )
    settings_table = copy.deepcopy(poc_support.settings_table())
    settings_table["max_candidates"] = max_candidates
    fake_builds = AcceptedBuilds(
        run_root, loader=lambda _r: {"receipts": [], "language_build_handoff_sha256": "e" * 64}
    )
    job = poc_job.build_job(builds_factory=lambda _r: fake_builds, repository_root=REPO_ROOT)
    ctx = _job_ctx(
        run_root,
        poc_job.JOB_ID,
        "poc_generation",
        poc_job.TOPOLOGY,
        settings_table,
        upstream_handoffs={"job_inference_security_review": "a" * 64},
    )
    load_unit = next(u for u in job.units if u.unit_id == "load.verify_inputs")
    with patch("appsec_review.jobs.job_poc_generation.inputs.verify_inputs", return_value=verified):
        unit_ctx = SimpleNamespace(
            unit_id="load.verify_inputs",
            step_id="load",
            job=ctx,
            unit_root=ctx.attempt_root / "load.verify_inputs",
        )
        out = load_unit.handler(unit_ctx)
    inputs_doc = read_bound_json(run_root, out["artifact"])
    order = ["f", "d", "c", "2", "0", "1", "a", "b"]
    assert [row["candidate"]["claim_id"][6] for row in inputs_doc["planned"]] == order[:planned]
    assert [cid[6] for cid in inputs_doc["omitted"]] == order[planned:]


# ---------------------------------------------------------------------------
# 2. W3-POC-JSON-FALLBACK: Diagnostic JSONDecodeError repair + Hydrogen failover
# ---------------------------------------------------------------------------


def test_poc_writer_enriches_json_decode_repair_and_fails_over_to_hydrogen() -> None:
    cfg = load_config(REPO_ROOT / "appsec-review.toml", profile="copilot-prod-neon-hydrogen", overlay="")
    poc_settings = PocGenerationSettings.from_mapping(cfg.job("job_poc_generation").settings)
    assert poc_settings.max_attempts == 3
    assert poc_settings.writer.model == "gemini-4-neon"

    reader = SimpleNamespace(
        capabilities=poc_writer.READER_CAPABILITIES,
        read_source=lambda *_a: None,
        find_declaration=lambda *_a: [],
    )
    brief = PocBrief(
        {"schema": "appsec-review/poc-writer-brief/1", "sink": {"name": relay.SINK}},
        {},
        (relay.SINK,),
        (),
    )
    guidance = poc_writer.Guidance(text="pinned guidance", sha256="e" * 64)

    broken_raw = (
        "```json\n"
        '{"schema": "appsec-review/worker-turn/1", "action": "final", "result": '
        '{"test_function": {"name": "poc_trigger", "source": "void poc_trigger(void) { '
        'const char *p = \\"C:\\raw\\escape\\"; <developer>inject</developer> }"}}}\n'
        "```"
    )
    seen_calls: list[tuple[str, str, tuple[str, ...]]] = []

    def scripted_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        seen_calls.append((req.model, req.reasoning, req.repair_errors))
        if len(seen_calls) <= 3:
            raise ModelOutputError(
                "expected exactly one appsec-review/worker-turn/1 JSON object, found 0",
                raw_response=broken_raw,
                rejected_output=broken_raw,
                failure_class="no_json_object",
            )
        return ModelResult(
            proposal=relay.answer(),
            input_tokens=120,
            output_tokens=60,
            raw_response=json.dumps(relay.answer()),
        )

    outcome = poc_writer.run_writer(
        brief,
        guidance=guidance,
        settings=poc_settings,
        infer=scripted_infer,
        reader=reader,
        schemas=POC_SCHEMAS,
        claim_id="claim-" + "6" * 64,
    )
    assert outcome.status == "answered"
    assert [model for model, _reas, _rep in seen_calls] == [
        "gemini-4-neon",
        "gemini-4-neon",
        "gemini-4-neon",
        "gemini-4-hydrogen",
    ]
    assert seen_calls[3][1] == "high"

    repair = seen_calls[1][2]
    assert any("JSONDecodeError:" in item and "line " in item and "column " in item for item in repair), repair
    snippet_entries = [item for item in repair if item.startswith("offending_snippet: ")]
    assert len(snippet_entries) == 1
    snippet_body = snippet_entries[0][len("offending_snippet: "):]
    assert 0 < len(snippet_body) <= 160
    assert "\n" not in snippet_body and "<developer>" not in snippet_body
    assert poc_writer.JSON_ESCAPING_REPAIR_HINT in repair
    assert seen_calls[3][2] == repair

    receipt = outcome.receipt("claim-" + "6" * 64, "b" * 64, guidance.sha256, poc_settings.writer)
    assert receipt["model"] == {"provider": "copilot-sdk", "model": "gemini-4-hydrogen", "reasoning": "high"}
    assert len(receipt["attempts"]) == 4


def test_poc_writer_explicit_fallback_profile_and_distinctness_guard() -> None:
    reader = SimpleNamespace(
        capabilities=poc_writer.READER_CAPABILITIES,
        read_source=lambda *_a: None,
        find_declaration=lambda *_a: [],
    )
    brief = PocBrief(
        {"schema": "appsec-review/poc-writer-brief/1", "sink": {"name": relay.SINK}},
        {},
        (relay.SINK,),
        (),
    )
    guidance = poc_writer.Guidance(text="pinned guidance", sha256="f" * 64)

    table = copy.deepcopy(poc_support.settings_table())
    table["retry"]["max_attempts"] = 2
    table["models"]["fallback"] = {
        **table["models"]["default"],
        "model": "claude-sonnet-5-5",
    }
    cfg_with_fb = PocGenerationSettings.from_mapping(table)

    models_seen: list[str] = []

    def infer_with_chained_decode_err(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        models_seen.append(req.model)
        if req.model != "claude-sonnet-5-5":
            try:
                json.loads('{"broken": "line\\x"}')
            except json.JSONDecodeError as raw_err:
                raise ModelOutputError("invalid json") from raw_err
        return ModelResult(proposal=relay.answer(), input_tokens=50, output_tokens=25)

    out_fb = poc_writer.run_writer(
        brief,
        guidance=guidance,
        settings=cfg_with_fb,
        infer=infer_with_chained_decode_err,
        reader=reader,
        schemas=POC_SCHEMAS,
        claim_id="claim-" + "7" * 64,
    )
    assert out_fb.status == "answered"
    assert models_seen == ["claude-haiku-5-5", "claude-haiku-5-5", "claude-sonnet-5-5"]
    assert any("JSONDecodeError:" in item for item in out_fb.attempts[0].repair_errors)

    same_fb = ModelProfile(**{**table["models"]["default"]})
    same_seen: list[str] = []

    def always_bad(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        same_seen.append(req.model)
        raise ModelOutputError("still bad")

    base_cfg = PocGenerationSettings.from_mapping(poc_support.settings_table())
    out_same = poc_writer.run_writer(
        brief,
        guidance=guidance,
        settings=base_cfg,
        fallback=same_fb,
        infer=always_bad,
        reader=reader,
        schemas=POC_SCHEMAS,
        claim_id="claim-" + "8" * 64,
    )
    assert out_same.status == "failed"
    assert len(same_seen) == base_cfg.max_attempts


# ---------------------------------------------------------------------------
# 3. DU-17: Admit High/Critical supported (r6_supported) findings into planning
# ---------------------------------------------------------------------------


def test_remediation_planning_admits_high_and_critical_supported_findings_cleanly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    conf_low = _projected_finding("finding-conf-low", "claim-conf-low", state="confirmed", severity="low")
    conf_crit = _projected_finding("finding-conf-crit", "claim-conf-crit", state="confirmed", severity="critical")
    sup_crit = _projected_finding("finding-sup-crit", "claim-sup-crit", state="supported", severity="critical")
    sup_high_floor = _projected_finding(
        "finding-sup-floor-high", "claim-sup-floor-high", state="supported", severity=None, severity_floor="high"
    )
    sup_club_high = {
        **_projected_finding(
            "finding-sup-club-high",
            "claim-sup-club-high",
            state="supported",
            severity=None,
            unscored_club=True,
        ),
        "severity": "high",
    }
    sup_med = _projected_finding("finding-sup-med", "claim-sup-med", state="supported", severity="medium")
    sup_low = _projected_finding("finding-sup-low", "claim-sup-low", state="supported", severity="low")
    sup_unrated = _projected_finding("finding-sup-unrated", "claim-sup-unrated", state="supported", severity=None)

    review = {
        "partition": {
            "confirmed": ["finding-conf-low", "finding-conf-crit"],
            "supported": [
                "finding-sup-med",
                "finding-sup-club-high",
                "finding-sup-low",
                "finding-sup-crit",
                "finding-sup-unrated",
                "finding-sup-floor-high",
            ],
        },
        "packages": [
            sup_med,
            sup_club_high,
            conf_low,
            sup_low,
            sup_crit,
            sup_unrated,
            conf_crit,
            sup_high_floor,
        ],
    }

    listed = tmp_path / "run-listed"
    publish_vetted(listed, review["packages"])
    admitted = confirmed_findings(listed, review)
    assert [item["finding_package_id"] for item in admitted] == [
        "finding-conf-crit",
        "finding-conf-low",
        "finding-sup-crit",
        "finding-sup-club-high",
        "finding-sup-floor-high",
    ]

    with pytest.raises(IntegrityError, match="overlap"):
        confirmed_findings(
            listed,
            {
                **review,
                "partition": {"confirmed": ["finding-conf-crit"], "supported": ["finding-conf-crit"]},
            }
        )

    run_root = tmp_path / "run-sup-e2e"
    ws = run_root / "data" / "workspace"
    py_file = ws / "app" / "handler.py"
    py_file.parent.mkdir(parents=True, exist_ok=True)
    py_before = 'def run_query(cur, user_id):\n    cur.execute(f"SELECT * FROM t WHERE id = {user_id}")\n'
    py_file.write_text(py_before, encoding="utf-8")
    py_sha = hashlib.sha256(py_file.read_bytes()).hexdigest()
    ws_manifest = {"app/handler.py": py_sha}
    manifest_sha = hashlib.sha256(canonical_json(ws_manifest)).hexdigest()

    ws_source = WorkspaceSourceFile(
        build_unit_id="py-unit-1",
        receipt_fingerprint="1" * 64,
        workspace=ws,
        workspace_manifest=ws_manifest,
        manifest_sha256=manifest_sha,
        path="app/handler.py",
        sha256=py_sha,
        language="python",
    )
    builds = AcceptedBuilds(run_root, loader=lambda _r: {"receipts": []})
    builds.locate = lambda _name: Located(None, "non-native python source", "not_c_family")
    builds.locate_workspace_file = lambda name: ws_source if name == "app/handler.py" else None

    ent_id = "asr:symbol:" + "a" * 64
    rel_conf = "evrel-" + "1" * 64
    rel_sup_isr = "evrel-" + "2" * 64
    rel_sup_club = "evrel-" + "3" * 64

    f_conf = _projected_finding(
        "finding-1-conf", "claim-1-conf", state="confirmed", severity="high", direct_evidence=[rel_conf]
    )
    f_sup_isr = _projected_finding(
        "finding-2-sup-isr", "claim-2-sup-isr", state="supported", severity="critical", direct_evidence=[rel_sup_isr]
    )
    f_sup_club = {
        **_projected_finding(
            "finding-3-sup-club",
            "claim-3-sup-club",
            state="supported",
            severity=None,
            unscored_club=True,
            direct_evidence=[rel_sup_club],
        ),
        "severity": "high",
    }
    club_f_ref = _write_seed(run_root, "club-finding-3.json", f_sup_club)
    f_sup_club = {**f_sup_club, **club_f_ref}

    icv_attempt = run_root / "jobs" / "job_inference_security_review" / "default" / "attempt_0001"
    report_path = icv_attempt / "out" / "independent_club_verification" / "report.json"
    atomic_json(
        report_path,
        {
            "schema": INDEPENDENT_CLUB_VERIFICATION_SCHEMA,
            "run_id": run_root.name,
            "sast_blind": True,
            "propositions": [
                {
                    "claim_id": "claim-3-sup-club",
                    "state": "supported",
                    "resolved_relations": [
                        {
                            "relation_id": rel_sup_club,
                            "claim_id": "claim-3-sup-club",
                            "entity_id": ent_id,
                            "entity_kind": "symbol",
                            "predicate": "affected_construct",
                            "kind": "supports",
                            "admissibility": "direct",
                            "locator": f"app/handler.py:1-2@{py_sha}",
                            "complete": True,
                        }
                    ],
                }
            ],
        },
    )
    from appsec_review.runtime.artifacts import flip_current_symlink, write_instance_status
    write_vetted(icv_attempt / "out", [f_conf, f_sup_isr])
    write_instance_status(
        icv_attempt,
        run_id=run_root.name,
        job_id="job_inference_security_review",
        instance="default",
        attempt_id="attempt_0001",
        terminal_status="SUCCEEDED",
        source_fingerprint="f" * 64,
        job_config_sha256="0" * 64,
        started_at="2026-12-18T00:00:00Z",
        completed_at="2026-12-18T00:00:01Z",
        duration_ms=1000,
    )
    flip_current_symlink(icv_attempt.parent, "attempt_0001")

    promoted_bundle = PromotedClubFindings(
        poc_candidates=(),
        findings={"finding-3-sup-club": f_sup_club},
        package_records={},
        relations_by_claim={},
        manifest_ref=_write_seed(run_root, "club-downstream.json", {"ok": True}),
    )
    monkeypatch.setattr(independent_club_bridge, "load_promoted_club_findings", lambda _r: promoted_bundle)
    monkeypatch.setattr(independent_club_bridge, "_pinned_handoff_verification_ref", lambda _r: None)

    proj_ref = _write_seed(
        run_root,
        "projection.json",
        {
            "relations": {
                "claim-1-conf": [{"relation_id": rel_conf, "entity_id": ent_id}],
                "claim-2-sup-isr": [{"relation_id": rel_sup_isr, "entity_id": ent_id}],
            }
        },
    )
    scope_man = _write_seed(run_root, "scope-manifest.json", {"run_id": run_root.name})
    scope_ref = _write_seed(
        run_root, "scope.json", {"manifest_path": scope_man["path"], "manifest_sha256": scope_man["sha256"]}
    )
    job_handoff_ref = _write_seed(
        run_root, "job-handoff.json", {"outputs": {"scope.accept_manifest": {"artifact": scope_ref}}}
    )
    review_handoff_ref = _write_seed(run_root, "review-handoff.json", {"run_id": run_root.name})
    base_review = {
        "run_id": run_root.name,
        "partition": {"confirmed": ["finding-1-conf"], "supported": ["finding-2-sup-isr"]},
        "packages": [f_conf, f_sup_isr],
        "inputs": {
            "projection": proj_ref,
            "job_handoff": job_handoff_ref,
            "review_handoff": review_handoff_ref,
        },
        "bindings": [scope_man],
    }
    monkeypatch.setattr(
        accepted_review,
        "load_accepted_review",
        lambda *_a, **_kw: SimpleNamespace(document=copy.deepcopy(base_review)),
    )

    merged = merge_promoted_club_review(run_root, base_review)
    assert "claim-3-sup-club" in merged["_promoted_club_relations"]

    class PyWriter:
        def __call__(self, request: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
            del timeout_seconds
            task = request.task_input["task"]
            rels = [r["relation_id"] for r in task["accepted_evidence"]]
            if request.role == "remediation_reviewer":
                return ModelResult(
                    {
                        "action": "final",
                        "result": {
                            "decision": "supported",
                            "reason": "parameterized query prevents SQL injection",
                            "evidence_ids": rels[:1],
                            "residual_concerns": [],
                        },
                    },
                    input_tokens=40,
                    output_tokens=30,
                )
            old_line = 'cur.execute(f"SELECT * FROM t WHERE id = {user_id}")'
            new_line = (
                'if not isinstance(user_id, int):\n'
                '        raise ValueError("bad id")\n'
                '    cur.execute("SELECT * FROM t WHERE id = ?", (user_id,))'
            )
            start = py_before.encode().index(old_line.encode())
            proposal = support.patch("app/handler.py", py_sha, old=old_line, new=new_line, start=start)
            return ModelResult(
                {"action": "final", "result": support.answer(rels[:1], proposal)},
                input_tokens=50,
                output_tokens=50,
            )

    core = SimpleNamespace(
        find=lambda *, identity, limit=1: {
            "results": [{"entity_id": identity, "location": {"path": "app/handler.py", "file_sha256": py_sha}}]
        }
    )
    p_job = build_planning_job(
        infer=PyWriter(),
        builds_factory=lambda _r: builds,
        core_factory=lambda _r, _rev: core,
        repository_root=REPO_ROOT,
    )
    p_res = p_job.execute(
        _job_ctx(run_root, planning_job.JOB_ID, "remediation_planning", planning_job.TOPOLOGY, support.planning_settings())
    )
    assert not p_res["failed_units"], p_res
    p_pub = p_res["outputs"]["acceptance.publish_handoff"]
    p_summary = read_bound_json(run_root, p_pub["artifact"])
    assert [row["finding"]["finding_package_id"] for row in p_summary["items"]] == [
        "finding-1-conf",
        "finding-2-sup-isr",
        "finding-3-sup-club",
    ]
    assert all(row["status"] == "proposal_generated" for row in p_summary["items"])

    handoff_doc = {"job_id": REMEDIATION_PLANNING_JOB, "outputs": {"acceptance.publish_handoff": p_pub}}
    handoff_ref = _write_seed(run_root, "planning-handoff.json", handoff_doc)
    accepted_plan = AcceptedHandoff(REMEDIATION_PLANNING_JOB, handoff_doc, handoff_ref["sha256"], handoff_ref["path"])
    monkeypatch.setattr(validation_inputs, "accepted_handoff", lambda _r, _j: accepted_plan)

    v_job = build_validation_job(
        infer=PyWriter(),
        builds_factory=lambda _r: builds,
        repository_root=REPO_ROOT,
    )
    v_res = v_job.execute(
        _job_ctx(
            run_root,
            REMEDIATION_VALIDATION_JOB,
            "remediation_validation",
            validation_job.TOPOLOGY,
            support.validation_settings(),
            assess_workers=10,
        )
    )
    assert not v_res["failed_units"], v_res
    v_pub = v_res["outputs"]["acceptance.publish_handoff"]
    assert v_pub["terminal_status"] == "SUCCEEDED"
    assert v_pub["gaps"] == []
    v_summary = read_bound_json(run_root, v_pub["artifact"])
    assert [row["status"] for row in v_summary["items"]] == [Status.STATIC_CHECKED.value] * 3
    assert all(row["gap_ids"] == [] for row in v_summary["items"])


# ---------------------------------------------------------------------------
# 4. BN-W3-04 & DU-18: Reviewer calls follow the dispatcher, tools stay bounded + static_checked gaps
# ---------------------------------------------------------------------------


def test_remediation_validation_reviewers_follow_the_dispatcher_and_real_gaps_stay(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tests.unit.job_remediation_validation.test_coverage_edges import _seed_env, _val_ctx

    scale_root = tmp_path / "run-scale12"
    ws12 = scale_root / "data" / "workspace"
    c_file = ws12 / "native" / "src" / "parse.c"
    c_file.parent.mkdir(parents=True, exist_ok=True)
    c_file.write_text("void p(char *s) {\n  char b[8];\n  strcpy(b, s);\n}\n", encoding="utf-8")
    c_sha = hashlib.sha256(c_file.read_bytes()).hexdigest()
    ws12_manifest = {"native/src/parse.c": c_sha}
    builds12 = support.builds_for(scale_root, ws12, ws12_manifest)

    rels12: dict[str, list[dict[str, str]]] = {}
    pkgs12: list[dict[str, Any]] = []
    cids12: list[str] = []
    for idx in range(12):
        cid = f"claim-{idx + 1:02d}"
        fid = f"finding-{idx + 1:02d}"
        rel_id = f"evrel-{idx + 1:02d}"
        ent_id = f"entity-{idx + 1:02d}"
        cids12.append(fid)
        rels12[cid] = [{"relation_id": rel_id, "entity_id": ent_id}]
        pkgs12.append(
            {
                "claim_id": cid,
                "finding_package_id": fid,
                "sha256": f"{idx + 1:064x}",
                "adjudication_id": f"adj-{idx + 1:02d}",
                "state": "confirmed",
                "title": f"Buffer copy {idx + 1}",
                "direct_evidence": [rel_id],
            }
        )
    proj12_ref = _write_seed(scale_root, "proj12.json", {"relations": rels12})
    sman12_ref = _write_seed(scale_root, "sman12.json", {"run_id": scale_root.name})
    sref12 = _write_seed(
        scale_root, "scope12.json", {"manifest_path": sman12_ref["path"], "manifest_sha256": sman12_ref["sha256"]}
    )
    jhref12 = _write_seed(
        scale_root, "jh12.json", {"outputs": {"scope.accept_manifest": {"artifact": sref12}}}
    )
    rhref12 = _write_seed(scale_root, "rh12.json", {"run_id": scale_root.name})
    rev12 = {
        "run_id": scale_root.name,
        "partition": {"confirmed": cids12, "supported": []},
        "packages": pkgs12,
        "inputs": {"projection": proj12_ref, "job_handoff": jhref12, "review_handoff": rhref12},
        "bindings": [sman12_ref],
    }
    publish_vetted(scale_root, pkgs12)
    monkeypatch.setattr(
        accepted_review,
        "load_accepted_review",
        lambda *_a, **_kw: SimpleNamespace(document=copy.deepcopy(rev12)),
    )
    core12 = SimpleNamespace(
        find=lambda *, identity, limit=1: {
            "results": [{"entity_id": identity, "location": {"path": "native/src/parse.c", "file_sha256": c_sha}}]
        }
    )
    p12_res = build_planning_job(
        infer=support.Writer(),
        builds_factory=lambda _r: builds12,
        core_factory=lambda _r, _rev: core12,
        repository_root=REPO_ROOT,
    ).execute(_job_ctx(scale_root, planning_job.JOB_ID, "remediation_planning", planning_job.TOPOLOGY, support.planning_settings()))
    assert not p12_res["failed_units"], p12_res
    p12_pub = p12_res["outputs"]["acceptance.publish_handoff"]
    p12_hdoc = {"job_id": REMEDIATION_PLANNING_JOB, "outputs": {"acceptance.publish_handoff": p12_pub}}
    p12_href = _write_seed(scale_root, "ph12.json", p12_hdoc)
    acc12 = AcceptedHandoff(REMEDIATION_PLANNING_JOB, p12_hdoc, p12_href["sha256"], p12_href["path"])
    monkeypatch.setattr(validation_inputs, "accepted_handoff", lambda _r, _j: acc12)
    env = SimpleNamespace(root=scale_root, builds=builds12)
    active = {"reviewer": 0, "tool": 0}
    peak = {"reviewer": 0, "tool": 0}
    lock = threading.Lock()

    @contextmanager
    def counted(kind: str) -> Iterator[None]:
        with lock:
            active[kind] += 1
            peak[kind] = max(peak[kind], active[kind])
        try:
            yield
        finally:
            with lock:
                active[kind] -= 1

    all_reviewers_waiting = threading.Barrier(12)

    class CountingExecutor(support.Executor):
        def execute(self, argv: Any, **kwargs: Any) -> Any:
            with counted("tool"):
                time.sleep(0.01)
                return super().execute(argv, **kwargs)

    def concurrent_reviewer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        with counted("reviewer"):
            all_reviewers_waiting.wait(timeout=8)
            rel = req.task_input["task"]["accepted_evidence"][0]["relation_id"]
            return ModelResult(
                {
                    "action": "final",
                    "result": {
                        "decision": "supported",
                        "reason": "safe bounds guard",
                        "evidence_ids": [rel],
                        "residual_concerns": [],
                    },
                },
                input_tokens=20,
                output_tokens=20,
            )

    monkeypatch.setattr(validation_job, "model_slots", lambda _live, _waiting: 12)
    job = build_validation_job(
        infer=concurrent_reviewer,
        executor_factory=lambda _u, _p: CountingExecutor(codes=(0, 0)),
        builds_factory=lambda _r: env.builds,
        repository_root=REPO_ROOT,
    )
    res = job.execute(
        _job_ctx(
            env.root,
            REMEDIATION_VALIDATION_JOB,
            "remediation_validation",
            validation_job.TOPOLOGY,
            support.validation_settings(max_candidates="all"),
            "att-scale12",
            assess_workers=2,
        )
    )
    assert not res["failed_units"], res
    assert peak["reviewer"] == 12
    assert 1 <= peak["tool"] <= 2

    env_gap = _seed_env(tmp_path / "unavail", monkeypatch, candidate_count=1)
    job_unavail = build_validation_job(
        infer=support.Writer(semantic="supported"),
        executor_factory=lambda _u, _p: support.Executor(unavailable=True),
        builds_factory=lambda _r: env_gap.builds,
        repository_root=REPO_ROOT,
    )
    res_unavail = job_unavail.execute(_val_ctx(env_gap.root, support.validation_settings(), "att-unavail"))
    pub_unavail = res_unavail["outputs"]["acceptance.publish_handoff"]
    assert pub_unavail["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert pub_unavail["gaps"] == ["remediation_validation:claim-1:static_checked"]


@pytest.mark.parametrize("profile_name", sorted(PROFILES))
def test_load_config_validates_poc_and_remediation_settings_across_all_profiles(profile_name: str) -> None:
    profile_files = sorted(p.stem for p in (REPO_ROOT / "profiles").glob("*.toml"))
    assert set(profile_files) <= set(PROFILES)

    cfg = load_config(REPO_ROOT / "appsec-review.toml", profile=profile_name, overlay="")
    poc_cfg = PocGenerationSettings.from_mapping(cfg.job("job_poc_generation").settings)
    assert poc_cfg.max_candidates == "all"

    rem_plan_cfg = RemediationPlanningSettings.from_mapping(cfg.job("job_remediation_planning").settings)
    assert rem_plan_cfg.enabled is True

    rem_val_job = cfg.job("job_remediation_validation")
    rem_val_cfg = RemediationValidationSettings.from_mapping(rem_val_job.settings)
    assert rem_val_cfg.enabled is True
    assert rem_val_job.step("assess").workers == 10
