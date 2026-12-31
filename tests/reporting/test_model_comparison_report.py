"""Focused unit tests for Model-vs-Model Comparison Report telemetry, speed, throttling, and efficacy."""

from __future__ import annotations

from dataclasses import dataclass, replace
import hashlib
import json
from pathlib import Path
import sqlite3
from typing import Any

import pytest

from appsec_review.config import EfficacyReportSettings
from appsec_review.reporting.__main__ import main as reporting_main
from appsec_review.reporting.efficacy_finalize import run_efficacy_finalization
from appsec_review.reporting.html import render_html
from appsec_review.reporting.latex import render_latex
from appsec_review.reporting.model_comparison_report import (
    JSON_NAME as MC_JSON_NAME,
    LATEST_JSON_NAME as MC_LATEST_JSON_NAME,
    LATEST_MD_NAME as MC_LATEST_MD_NAME,
    MD_NAME as MC_MD_NAME,
    TELEMETRY_SUBDIR,
    PDF_NAME as MC_PDF_NAME,
    RECEIPT_NAME as MC_RECEIPT_NAME,
    RECEIPT_SCHEMA as MC_RECEIPT_SCHEMA,
    SCHEMA as MC_SCHEMA,
    TELEMETRY_RECORD_SCHEMA,
    TEX_NAME as MC_TEX_NAME,
    build_model_comparison_document,
    build_model_comparison_report,
    extract_run_model_telemetry,
    render_model_comparison_markdown,
    _unchecked_claims,
    _verifier_rows,
)
from appsec_review.reporting.run_over_run_report import MD_NAME as ROR_MD_NAME
from appsec_review.reporting.smoke_score import DOSSIER_JOB, GATE_JOB, GRAPH_JOB, REPORT_JOB, REVIEW_JOB
from appsec_review.review.risk_exceptions import TrackerExceptions

ROOT = Path(__file__).resolve().parents[2]
TEMPLATE = ROOT / "containers" / "report" / "latex" / "template"
ATTEMPT = "attempt_0001"
FAKE_PDF = b"%PDF-1.5\nfixture-model-comparison\n%%EOF\n"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_json(path: Path, value: Any) -> dict[str, Any]:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(value, sort_keys=True).encode("utf-8")
    path.write_bytes(raw)
    return {"path": None, "sha256": _sha(raw), "size_bytes": len(raw)}


@dataclass
class _FakeExecResult:
    exit_code: int = 0
    timed_out: bool = False
    oom_killed: bool = False
    file_size_limit_reached: bool = False
    terminal_status: str = "SUCCEEDED"
    image_id: str = "sha256:" + "9" * 64


def _fake_executor_factory(seen: list[Any], *, pdf_bytes: bytes = FAKE_PDF):
    class FakeExecutor:
        def __init__(self, catalog: Any, root: Path) -> None:
            self.catalog = catalog
            self.root = root

        def execute(self, request: Any) -> _FakeExecResult:
            seen.append(request)
            (request.scratch_root / "report.pdf").write_bytes(pdf_bytes)
            (request.scratch_root / "report.log").write_bytes(b"This is LuaHBTeX\n")
            (request.scratch_root / "report.pdfinfo.txt").write_bytes(b"Pages:          4\n")
            return _FakeExecResult()

    return FakeExecutor


def _handoff(
    run: Path,
    job: str,
    outputs: dict[str, str],
    *,
    steps: tuple[str, ...] = ("publish",),
    started_at: str = "2026-11-29T10:00:00+00:00",
    completed_at: str = "2026-11-29T10:10:00+00:00",
    extra: dict[str, Any] | None = None,
) -> Path:
    attempt = run / "data" / "jobs" / job / "attempts" / ATTEMPT
    outcomes_ref = _write_json(
        attempt / "outcomes.json",
        {"schema": "appsec-review/job-outcomes/1", "job_id": job, "attempt_id": ATTEMPT, "gaps": []},
    )
    outcomes_ref["path"] = f"data/jobs/{job}/attempts/{ATTEMPT}/outcomes.json"
    body = {
        "schema": "appsec-review/job-handoff/2",
        "job_id": job,
        "attempt_id": ATTEMPT,
        "status": "ACCEPTED",
        "completion_status": "SUCCEEDED",
        "execution_status": "SUCCEEDED",
        "terminal_status": "succeeded",
        "started_at": started_at,
        "completed_at": completed_at,
        "coverage": {"disposition": "complete", "gap_count": 0},
        "outcomes": outcomes_ref,
        "outputs": {u: {"terminal_status": st} for u, st in outputs.items()},
        **(extra or {}),
    }
    ref = _write_json(attempt / "handoff.json", body)
    _write_json(
        run / "data" / "jobs" / job / "latest.json",
        {
            "schema": "appsec-review/latest-handoff/1",
            "attempt_id": ATTEMPT,
            "handoff_path": f"data/jobs/{job}/attempts/{ATTEMPT}/handoff.json",
            "handoff_sha256": ref["sha256"],
        },
    )
    for step in steps:
        _write_json(
            attempt / "steps" / step / "lifecycle.json",
            {
                "step_id": step,
                "status": "SUCCEEDED",
                "duration_ms": 50,
                "started_at": started_at,
                "completed_at": completed_at,
            },
        )
    return attempt


def _write_source_shard(path: Path, snapshot: str, files: dict[str, str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    con.executescript(
        """
        PRAGMA journal_mode = OFF; PRAGMA synchronous = OFF;
        CREATE TABLE metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
        CREATE TABLE entities(identity TEXT PRIMARY KEY, kind TEXT NOT NULL, native_id TEXT NOT NULL,
            name TEXT NOT NULL, text TEXT NOT NULL, payload_json TEXT NOT NULL) WITHOUT ROWID;
        CREATE TABLE locations(location_id TEXT NOT NULL, entity_id TEXT PRIMARY KEY, target_snapshot TEXT NOT NULL,
            path TEXT NOT NULL, file_sha256 TEXT NOT NULL, start_byte INTEGER NOT NULL, end_byte INTEGER NOT NULL,
            start_line INTEGER NOT NULL, end_line INTEGER NOT NULL, start_column INTEGER NOT NULL,
            end_column INTEGER NOT NULL, producer_location_json TEXT NOT NULL, mapping_method TEXT NOT NULL,
            confidence REAL NOT NULL, ambiguous INTEGER NOT NULL) WITHOUT ROWID;
        CREATE TABLE relations(relation_id TEXT PRIMARY KEY, kind TEXT NOT NULL, source_id TEXT NOT NULL,
            target_id TEXT NOT NULL, exact INTEGER NOT NULL, confidence REAL NOT NULL, ambiguity TEXT,
            payload_json TEXT NOT NULL) WITHOUT ROWID;
        CREATE TABLE coverage(area TEXT NOT NULL, status TEXT NOT NULL, gap TEXT, PRIMARY KEY(area, status, gap));
        """
    )
    for idx, (f_path, file_sha) in enumerate(sorted(files.items()), start=1):
        eid = f"asr:source_file:{idx:02d}" + "b2" * 31
        con.execute(
            "INSERT INTO entities VALUES (?,?,?,?,?,?)",
            (eid, "source_file", f_path, f_path, "", json.dumps({"language": "C++", "sha256": file_sha})),
        )
        con.execute(
            "INSERT INTO locations VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (f"loc:{idx}", eid, snapshot, f_path, file_sha, 0, 1, 1, 100, 1, 1, "{}", "fixture-exact", 1.0, 0),
        )
    con.execute("INSERT INTO coverage VALUES ('fixture', 'complete', NULL)")
    con.execute("INSERT INTO metadata VALUES ('target_snapshot', ?)", (snapshot,))
    con.commit()
    con.close()


def _append_pipeline_events(
    run: Path,
    calls: list[tuple[str, str, str, str, str, int, int, int]],
    *,
    cyber_rejections: int = 0,
) -> None:
    """Write realistic MODEL_CALL_STARTED/COMPLETED and MODEL_CYBER_FILTER_REJECTED lines."""
    log_path = run / "data" / "logs" / "pipeline.jsonl"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    lines: list[str] = []
    for idx, (job_id, role, provider, model, status, dur_ms, in_tok, out_tok) in enumerate(calls, start=1):
        inv_id = f"inv-{run.name}-{idx:04d}"
        lines.append(
            json.dumps(
                {
                    "timestamp": f"2026-11-29T10:{idx % 60:02d}:00Z",
                    "event_type": "MODEL_CALL_STARTED",
                    "job_id": job_id,
                    "details": {
                        "model_invocation_id": inv_id,
                        "role": role,
                        "provider": provider,
                        "model": model,
                        "attempt_index": 0,
                    },
                }
            )
        )
        lines.append(
            json.dumps(
                {
                    "timestamp": f"2026-11-29T10:{idx % 60:02d}:30Z",
                    "event_type": "MODEL_CALL_COMPLETED",
                    "job_id": job_id,
                    "details": {
                        "model_invocation_id": inv_id,
                        "role": role,
                        "provider": provider,
                        "model": model,
                        "terminal_status": status,
                        "call_latency_ms": dur_ms,
                        "input_tokens": in_tok,
                        "output_tokens": out_tok,
                    },
                }
            )
        )
    for cidx in range(cyber_rejections):
        lines.append(
            json.dumps(
                {
                    "timestamp": "2026-11-29T10:59:00Z",
                    "event_type": "MODEL_CYBER_FILTER_REJECTED",
                    "job_id": REVIEW_JOB,
                    "details": {"rejection_id": f"rej-{cidx}"},
                }
            )
        )
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _build_model_run(
    runs_dir: Path,
    run_id: str,
    *,
    profile_name: str,
    provider: str,
    model: str,
    reasoning: str = "high",
    review_teams: int = 3,
    max_input_tokens: int = 128000,
    timeout_seconds: float = 600.0,
    findings_spec: list[tuple[str, str, int, str, str, str]],
    calls: list[tuple[str, str, str, str, str, int, int, int]],
    cyber_rejections: int = 0,
    inf_minutes: int = 90,
    owasp_minutes: int = 60,
    write_summary_json: bool = True,
    publish_final_report: bool = True,
) -> Path:
    run = runs_dir / run_id
    repo = "wsollers/appsec-review-smoke-cpp"
    commit = "c59efefeaca82c968a181deb69b0404a3e3ec8"
    snapshot = _sha(f"{repo}:{commit}".encode())
    files = {"src/http_server.cpp": "a" * 64, "src/auth.cpp": "b" * 64}

    _write_json(
        run / "data" / "configuration" / "resolved.json",
        {
            "configuration_profile": {
                "name": profile_name,
                "sha256": _sha(profile_name.encode()),
            },
            "host_capacity": {
                "worker_pools": {
                    "review_teams": review_teams,
                    "hunting_agents": 4,
                    "poc_writers": 2,
                    "remediation_planners": 2,
                }
            },
            "reporting": {"efficacy_report": {"enabled": True, "render_pdf": False}},
            "jobs": {
                REVIEW_JOB: {
                    "name": REVIEW_JOB,
                    "settings": {
                        "source_dispositions": {"vendored": ["**/third_party/**"], "test": ["**/tests/**"]},
                        "budgets": {"max_output_tokens": 500000, "max_model_turns": 500},
                        "teams": {"review_teams": review_teams, "red_per_team": 1, "blue_per_team": 1, "verifier_per_team": 1},
                        "hunting": {"agents": 4},
                        "exploration": {"enabled": True},
                        "models": {
                            "default": {
                                "provider": provider,
                                "model": model,
                                "reasoning": reasoning,
                                "max_input_tokens": max_input_tokens,
                                "max_output_tokens": 32000,
                                "timeout_seconds": timeout_seconds,
                            },
                            "red_team_analyst": {
                                "provider": provider,
                                "model": model,
                                "reasoning": reasoning,
                                "max_input_tokens": max_input_tokens,
                                "max_output_tokens": 32000,
                                "timeout_seconds": timeout_seconds,
                            },
                        },
                    },
                },
                "job_owasp_control_assessment": {
                    "name": "job_owasp_control_assessment",
                    "settings": {
                        "model": {
                            "provider": provider,
                            "model": model,
                            "reasoning": reasoning,
                            "max_input_tokens": max_input_tokens,
                            "max_output_tokens": 32000,
                            "timeout_seconds": timeout_seconds,
                        }
                    },
                },
            },
        },
    )

    _append_pipeline_events(run, calls, cyber_rejections=cyber_rejections)

    if write_summary_json:
        succ = sum(1 for c in calls if c[4] == "SUCCEEDED")
        to = sum(1 for c in calls if c[4] == "TIMED_OUT")
        fail = sum(1 for c in calls if c[4] not in ("SUCCEEDED", "TIMED_OUT"))
        in_sum = sum(c[6] for c in calls)
        out_sum = sum(c[7] for c in calls)
        _write_json(
            run / "data" / "telemetry" / "summary.json",
            {
                "schema": "appsec-review/run-metrics/7",
                "run_id": run_id,
                "wall_time_ms": (inf_minutes + owasp_minutes + 120) * 60_000,
                # Deliberately larger span to verify accepted handoff timestamps win!
                "job_family_wall_span_ms": {
                    REVIEW_JOB: (inf_minutes + 300) * 60_000,
                    "job_owasp_control_assessment": (owasp_minutes + 300) * 60_000,
                },
                "models": {
                    "total_calls": len(calls),
                    "succeeded_calls": succ,
                    "timed_out_calls": to,
                    "failed_calls": fail,
                    "running_calls": 0,
                    "retry_calls": 0,
                    "tokens": {
                        "input_tokens": in_sum,
                        "output_tokens": out_sum,
                        "reasoning_tokens": 0,
                        "cache_tokens": 0,
                        "cache_write_tokens": 0,
                    },
                    "known_cost_usd": 12.5,
                },
            },
        )

    binding_rel = f"data/jobs/job_source_history_analysis/attempts/{ATTEMPT}/binding.json"
    binding_ref = _write_json(
        run / binding_rel,
        {
            "schema": "appsec-review/source-history-binding/1",
            "snapshot_commit": commit,
            "source": {"github_repository": repo},
        },
    )
    binding_ref["path"] = binding_rel
    _handoff(run, "job_source_history_analysis", {"bind.publish": "SUCCEEDED"}, extra={"artifacts": [binding_ref]})

    src_rel = "data/indices/source/src.sqlite"
    _write_source_shard(run / src_rel, snapshot, files)
    manifest_ref = _write_json(
        run / "data" / "indices" / "manifests" / "tags.json",
        {
            "schema": "appsec-review/retrieval-index/2",
            "run_id": run_id,
            "target_snapshot": snapshot,
            "indexes": [
                {
                    "name": "source",
                    "shard_id": "default",
                    "relative_path": src_rel,
                    "sha256": _sha((run / src_rel).read_bytes()),
                    "fingerprint": "f" * 64,
                    "producer": {"job": "job_target_catalog"},
                    "gaps": [],
                    "schema": "appsec-review/retrieval-index/2",
                }
            ],
        },
    )
    _write_json(
        run / "data" / "indices" / "accepted.json",
        {
            "schema": "appsec-review/accepted-index-set/1",
            "run_id": run_id,
            "manifest_path": "data/indices/manifests/tags.json",
            "manifest_sha256": manifest_ref["sha256"],
            "handoff_path": f"data/jobs/job_security_tagging/attempts/{ATTEMPT}/handoff.json",
            "handoff_sha256": "0" * 64,
        },
    )
    _handoff(run, "job_security_tagging", {"publication.publish_handoff": "SUCCEEDED"})
    _handoff(run, "job_review_prioritization", {"prioritize.score": "SUCCEEDED"})
    _handoff(run, GRAPH_JOB, {"acceptance.publish_handoff": "SUCCEEDED"}, steps=("acceptance",))
    _handoff(
        run,
        "job_owasp_control_assessment",
        {"publication.publish_handoff": "SUCCEEDED"},
        started_at="2026-11-29T08:00:00+00:00",
        completed_at=f"2026-11-29T{8 + owasp_minutes // 60:02d}:{owasp_minutes % 60:02d}:00+00:00",
    )

    if not publish_final_report:
        return run

    rev_attempt = _handoff(
        run,
        REVIEW_JOB,
        {"packages.assemble_lead_packages": "SUCCEEDED", "publication.publish_handoff": "SUCCEEDED"},
        steps=("packages", "publication"),
        started_at="2026-11-29T12:00:00+00:00",
        completed_at=f"2026-11-29T{12 + inf_minutes // 60:02d}:{inf_minutes % 60:02d}:00+00:00",
    )
    assembly = rev_attempt / "steps" / "packages" / "tasks" / "assemble_lead_packages" / "assembly"
    source_ids = [f"asr:source_file:{idx:02d}" + "b2" * 31 for idx in range(1, len(files) + 1)]
    unit_doc = {
        "schema": "appsec-review/package-unit-context/2",
        "unit_key": "unit-1",
        "scope": {"component_id": "comp:1", "source_ids": source_ids},
    }
    unit_raw = json.dumps(unit_doc, sort_keys=True).encode("utf-8")
    unit_sha = _sha(unit_raw)
    (assembly / "unit-context").mkdir(parents=True, exist_ok=True)
    (assembly / "unit-context" / f"{unit_sha}.json").write_bytes(unit_raw)
    _write_json(
        assembly / "packages" / "finding_lead-1.json",
        {
            "package_id": "finding_lead-1",
            "kind": "finding_lead",
            "lane": "lead",
            "lead_menu": [],
            "scope": {"source_ids": source_ids},
            "unit_context": None,
        },
    )
    _write_json(
        assembly / "packages" / "hunt-1.json",
        {
            "package_id": "hunt-1",
            "kind": "hunt",
            "lane": "hunt",
            "lead_menu": [],
            "scope": {},
            "unit_context": {"schema": unit_doc["schema"], "path": f"unit-context/{unit_sha}.json", "sha256": unit_sha},
        },
    )
    _write_json(
        assembly / "package-manifest.json",
        {
            "schema": "appsec-review/review-package-manifest/1",
            "run_id": run_id,
            "admission": [],
            "packages": [
                {"package_id": "finding_lead-1", "kind": "finding_lead", "lane": "lead", "unit_key": None},
                {"package_id": "hunt-1", "kind": "hunt", "lane": "hunt", "unit_key": "unit-1"},
            ],
            "units": [{"unit_key": "unit-1", "source_ids": source_ids, "hunted": True, "package_ids": ["hunt-1"]}],
            "counts": {"dispositions": {"files": {"first_party": len(files)}}},
        },
    )

    claims = []
    relations = []
    proposal_packages: dict[str, list[str]] = {}
    gate_packages = []
    report_findings = []
    for idx, (fid, f_path, line, cwe, sev, lane) in enumerate(findings_spec, start=1):
        cid = f"claim-{fid}"
        pkg_id = "hunt-1" if lane == "hunt" else "finding_lead-1"
        claims.append(
            {
                "claim_id": cid,
                "lane": lane,
                "package_id": pkg_id,
                "state": "confirmed",
                "weakness_cwe": cwe,
                "affected_entities": [],
                "state_history": [],
            }
        )
        relations.append(
            {
                "relation_id": f"rel-{idx}",
                "claim_id": cid,
                "entity_id": "asr:call_site:" + f"{idx:02d}" * 32,
                "entity_kind": "call_site",
                "kind": "supports",
                "predicate": "affected_construct",
                "locator": f"{f_path}:{line}-{line}#b0-1@{snapshot}",
            }
        )
        proposal_packages[cid] = [pkg_id]
        _write_json(
            rev_attempt / "steps" / "publication" / "tasks" / "publish_handoff" / "findings" / f"{fid}.json",
            {
                "schema": "appsec-review/finding-package/2",
                "finding_package_id": fid,
                "claim_id": cid,
                "state": "confirmed",
                "technical_severity": sev,
                "title": f"Issue {fid}",
            },
        )
        gate_packages.append(
            {
                "finding_package_id": fid,
                "claim_id": cid,
                "state": "confirmed",
                "bucket": "publishable",
                "severity": sev,
            }
        )
        report_findings.append({"finding_package_id": fid, "claim_id": cid})

    _write_json(
        rev_attempt / "steps" / "publication" / "tasks" / "publish_claim_ledger" / "projection.json",
        {
            "schema": "appsec-review/claim-projection/1",
            "ledger_head_sha256": "2" * 64,
            "claims": claims,
            "relations": relations,
            "cells": {
                "c-hunt": [
                    {
                        "cell_id": "c-hunt",
                        "lane": "hunt",
                        "package_id": "hunt-1",
                        "role": "hypothesis_hunter",
                        "status": "succeeded",
                    }
                ]
            },
            "gaps": [],
            "evidence_requests": [],
            "judge_verdicts": {},
        },
    )
    _write_json(rev_attempt / "steps" / "merge" / "tasks" / "claims" / "merge.json", {"proposal_packages": proposal_packages})
    _handoff(run, DOSSIER_JOB, {"dossiers.create": "SUCCEEDED"}, steps=("dossiers",))
    gate_attempt = _handoff(run, GATE_JOB, {"acceptance.publish_handoff": "SUCCEEDED"}, steps=("acceptance",))
    _write_json(
        gate_attempt / "steps" / "acceptance" / "tasks" / "publish_handoff" / "final-publication-gate.json",
        {"schema": "appsec-review/final-publication-gate/2", "run_id": run_id, "packages": gate_packages},
    )
    rep_attempt = _handoff(run, REPORT_JOB, {"acceptance.publish_handoff": "SUCCEEDED"}, steps=("report",))
    _write_json(
        rep_attempt / "steps" / "report" / "tasks" / "build" / "final-report.json",
        {"schema": "appsec-review/final-report/2", "run_id": run_id, "findings": report_findings},
    )
    return run


def test_multi_model_rotation_captures_turn_speed_ratios_review_teams_and_timeouts(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    history_root = tmp_path / "history"
    seen_pdf_requests: list[Any] = []
    fake_exec = _fake_executor_factory(seen_pdf_requests)

    # Run 1: Astra 6.2 high (fast baseline ~8.5s-21.7s/turn, review_teams=3)
    astra_r1 = _build_model_run(
        runs_dir,
        "2026-11-28-0001",
        profile_name="copilot-dev-astra-6.2",
        provider="copilot-sdk",
        model="gpt-6.2-astra",
        review_teams=3,
        max_input_tokens=128000,
        timeout_seconds=600.0,
        findings_spec=[("F1", "src/http_server.cpp", 42, "CWE-78", "critical", "lead")],
        calls=[
            (REVIEW_JOB, "red_team_analyst", "copilot-sdk", "gpt-6.2-astra", "SUCCEEDED", 8_500, 18_000, 1_200),
            (REVIEW_JOB, "blue_team_refuter", "copilot-sdk", "gpt-6.2-astra", "SUCCEEDED", 10_200, 20_000, 1_100),
            (REVIEW_JOB, "hypothesis_hunter", "copilot-sdk", "gpt-6.2-astra", "SUCCEEDED", 21_700, 25_000, 2_000),
        ],
        cyber_rejections=1,
        inf_minutes=98,
        owasp_minutes=57,
    )
    # Run 2: Gemini 4 Carbon high (~109s-335s/turn + 900.1s hunt_planner timeout, review_teams=3)
    gemini_r2 = _build_model_run(
        runs_dir,
        "2026-11-29-0001",
        profile_name="copilot-dev-gemini",
        provider="copilot-sdk",
        model="gemini-4-carbon",
        review_teams=3,
        max_input_tokens=128000,
        timeout_seconds=600.0,
        findings_spec=[
            ("F1", "src/http_server.cpp", 42, "CWE-78", "critical", "lead"),
            ("F2", "src/auth.cpp", 19, "CWE-287", "high", "hunt"),
        ],
        calls=[
            (REVIEW_JOB, "hunt_planner", "copilot-sdk", "gemini-4-carbon", "TIMED_OUT", 900_055, 0, 0),
            (REVIEW_JOB, "hypothesis_hunter", "copilot-sdk", "gemini-4-carbon", "SUCCEEDED", 109_000, 32_000, 4_500),
            (REVIEW_JOB, "red_team_analyst", "copilot-sdk", "gemini-4-carbon", "SUCCEEDED", 137_800, 40_000, 5_100),
            (REVIEW_JOB, "adjudication_judge", "copilot-sdk", "gemini-4-carbon", "SUCCEEDED", 335_000, 48_000, 3_900),
            ("job_owasp_control_assessment", "control_assessor", "copilot-sdk", "gemini-4-carbon", "TIMED_OUT", 120_050, 0, 0),
        ],
        cyber_rejections=0,
        inf_minutes=153,
        owasp_minutes=215,
    )
    # Run 3: Astra 6.2 high upgraded to prod-like review_teams=7, max_input_tokens=800000
    astra_r3 = _build_model_run(
        runs_dir,
        "2026-11-30-0001",
        profile_name="copilot-dev-astra-6.2",
        provider="copilot-sdk",
        model="gpt-6.2-astra",
        review_teams=7,
        max_input_tokens=800000,
        timeout_seconds=1200.0,
        findings_spec=[("F1", "src/http_server.cpp", 42, "CWE-78", "critical", "lead")],
        calls=[
            (REVIEW_JOB, "red_team_analyst", "copilot-sdk", "gpt-6.2-astra", "SUCCEEDED", 9_500, 22_000, 1_400),
            (REVIEW_JOB, "independent_verifier", "copilot-sdk", "gpt-6.2-astra", "SUCCEEDED", 12_000, 24_000, 1_300),
        ],
        cyber_rejections=0,
        inf_minutes=52,
        owasp_minutes=41,
    )

    settings = EfficacyReportSettings(
        enabled=True,
        render_pdf=True,
        auto_smoke_score=False,
        history_dir=str(history_root),
        smoke_guide_dir=str(tmp_path / "no-guide"),
    )
    for run_root in (astra_r1, gemini_r2, astra_r3):
        out = run_efficacy_finalization(
            run_root,
            settings,
            runs_dir=runs_dir,
            repository_root=ROOT,
            executor_factory=fake_exec,
        )
        assert out["status"] == "rendered"
        assert out["model_comparison_receipt"]["status"] == "rendered"

    ver_dir = astra_r3 / "data" / "efficacy"
    assert (ver_dir / MC_JSON_NAME).is_file()
    assert (ver_dir / MC_MD_NAME).is_file()
    assert (ver_dir / MC_TEX_NAME).is_file()
    assert (ver_dir / MC_PDF_NAME).read_bytes() == FAKE_PDF
    receipt = json.loads((ver_dir / MC_RECEIPT_NAME).read_text(encoding="utf-8"))
    assert receipt["schema"] == MC_RECEIPT_SCHEMA and receipt["status"] == "rendered"

    # Archived per-run telemetry and rolling latest files exist under history/<target_id>/
    target_hist = history_root / "appsec-review-smoke-cpp"
    for rid in ("2026-11-28-0001", "2026-11-29-0001", "2026-11-30-0001"):
        tpath = target_hist / TELEMETRY_SUBDIR / f"{rid}.json"
        assert tpath.is_file()
        assert json.loads(tpath.read_text(encoding="utf-8"))["schema"] == TELEMETRY_RECORD_SCHEMA
    assert (target_hist / MC_LATEST_JSON_NAME).is_file()
    assert (target_hist / MC_LATEST_MD_NAME).is_file()

    mc = json.loads((ver_dir / MC_JSON_NAME).read_text(encoding="utf-8"))
    assert mc["schema"] == MC_SCHEMA
    assert mc["distinct_model_count"] == 2
    assert mc["fastest_model_group"] == "gpt-6.2-astra (high)"
    assert mc["fastest_turn_p50_ms"] == 10_200

    by_group = {g["group_id"]: g for g in mc["model_groups"]}
    astra_g = by_group["copilot-sdk/gpt-6.2-astra@high"]
    gemini_g = by_group["copilot-sdk/gemini-4-carbon@high"]

    # Astra: fastest baseline (1.0x), review_teams [3, 7] captured, cyber_filter_rejections = 1
    assert astra_g["call_speed"]["relative_turn_speed_vs_fastest"] == 1.0
    assert astra_g["concurrency"]["review_teams_observed"] == [3, 7]
    assert astra_g["concurrency"]["inference_max_input_tokens_observed"] == [128000, 800000]
    assert astra_g["call_outcomes"]["cyber_filter_rejections"] == 1
    assert astra_g["call_speed"]["inference_role_p50_range_ms"]["min_ms"] == 8_500
    assert astra_g["call_speed"]["inference_role_p50_range_ms"]["max_ms"] == 21_700

    # Gemini: succeeded core role p50 range is 109.0s..335.0s (NOT polluted by 900.1s hunt_planner timeout!)
    assert gemini_g["call_speed"]["inference_role_p50_range_ms"] == {
        "min_ms": 109_000,
        "max_ms": 335_000,
        "min_role": "hypothesis_hunter",
        "max_role": "adjudication_judge",
        "roles_sampled": 3,
    }
    assert gemini_g["call_speed"]["relative_turn_speed_vs_fastest"] == pytest.approx(137_800 / 10_200, rel=1e-2)
    assert gemini_g["call_outcomes"]["timed_out_calls"] == 2
    assert gemini_g["call_outcomes"]["timeout_rate"] == pytest.approx(0.4, abs=1e-4)

    # Accepted handoff duration (153m / 215m) wins over inflated summary job_family_wall_span_ms
    assert gemini_g["wall_time"]["mean_inference_wall_ms"] == 153 * 60_000
    assert gemini_g["wall_time"]["mean_owasp_wall_ms"] == 215 * 60_000

    # Markdown, HTML, and LaTeX render cleanly and surface key speed & throttling callouts
    md = (ver_dir / MC_MD_NAME).read_text(encoding="utf-8")
    assert "109.0s-335.0s" in md
    assert "review_teams" in md
    doc = build_model_comparison_document(mc)
    html = render_html(doc)
    tex = render_latex(doc)
    assert 'Model-vs-Model Comparison' in html and "109.0s-335.0s" in html and "8.5s-21.7s" in md
    from appsec_review.reporting.text import tex as tex_escape
    assert tex_escape("gemini-4-carbon") in tex and tex_escape("gpt-6.2-astra") in tex

    # Run-over-Run report also carries per-run model & turn-speed columns
    ror_md = (ver_dir / ROR_MD_NAME).read_text(encoding="utf-8")
    assert "`gemini-4-carbon` (`high`)" in ror_md and "109.0s-335.0s" in ror_md


def test_live_in_progress_preview_reads_pipeline_jsonl_without_mutating_history(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    runs_dir = tmp_path / "runs"
    history_root = tmp_path / "history"

    # Archive one completed Claude Opus 5.5 run
    opus_run = _build_model_run(
        runs_dir,
        "2026-11-28-0010",
        profile_name="copilot-dev-opus-5.5",
        provider="copilot-sdk",
        model="claude-opus-5.5",
        review_teams=7,
        max_input_tokens=800000,
        timeout_seconds=1200.0,
        findings_spec=[("F1", "src/http_server.cpp", 42, "CWE-78", "critical", "lead")],
        calls=[
            (REVIEW_JOB, "red_team_analyst", "copilot-sdk", "claude-opus-5.5", "SUCCEEDED", 24_000, 30_000, 2_200),
            (REVIEW_JOB, "blue_team_refuter", "copilot-sdk", "claude-opus-5.5", "SUCCEEDED", 28_000, 31_000, 2_000),
        ],
    )
    run_efficacy_finalization(
        opus_run,
        EfficacyReportSettings(enabled=True, render_pdf=False, auto_smoke_score=False, history_dir=str(history_root)),
        runs_dir=runs_dir,
        repository_root=ROOT,
    )

    # Create an active in-progress Gemini run with NO summary.json and NO final-report.json
    live_gemini = _build_model_run(
        runs_dir,
        "2026-11-29-0099",
        profile_name="copilot-dev-gemini",
        provider="copilot-sdk",
        model="gemini-4-carbon",
        review_teams=3,
        findings_spec=[],
        calls=[
            (REVIEW_JOB, "red_team_analyst", "copilot-sdk", "gemini-4-carbon", "SUCCEEDED", 125_000, 45_000, 6_000),
            (REVIEW_JOB, "blue_team_refuter", "copilot-sdk", "gemini-4-carbon", "SUCCEEDED", 220_000, 52_000, 4_800),
        ],
        write_summary_json=False,
        publish_final_report=False,
    )
    trec = extract_run_model_telemetry(live_gemini)
    assert trec["telemetry_source"] == "pipeline_log_fallback"
    assert trec["call_speed"]["inference_role_p50_range_ms"]["min_ms"] == 125_000
    assert trec["call_speed"]["inference_role_p50_range_ms"]["max_ms"] == 220_000

    before_files = sorted(p.relative_to(history_root).as_posix() for p in history_root.rglob("*") if p.is_file())
    out_dir = tmp_path / "preview-out"
    rc = reporting_main(
        [
            "model-comparison",
            "--target",
            "appsec-review-smoke-cpp",
            "--runs-dir",
            str(runs_dir),
            "--history-dir",
            str(history_root),
            "--include-live-run",
            "2026-11-29-0099",
            "--format",
            "md",
            "--out",
            str(out_dir),
        ]
    )
    assert rc == 0
    cli_res = json.loads(capsys.readouterr().out)
    assert cli_res["distinct_model_count"] == 2
    assert cli_res["cohort_size"] == 2
    preview_doc = json.loads((out_dir / MC_JSON_NAME).read_text(encoding="utf-8"))
    assert preview_doc["published_cohort_size"] == 1
    assert {g["group_id"]: g["in_progress_run_count"] for g in preview_doc["model_groups"]}["copilot-sdk/gemini-4-carbon@high"] == 1
    after_files = sorted(p.relative_to(history_root).as_posix() for p in history_root.rglob("*") if p.is_file())
    # Read-only preview MUST NOT mutate finding-history!
    assert before_files == after_files
    assert not (live_gemini / "data" / "efficacy").exists()

    preview_md = (out_dir / MC_MD_NAME).read_text(encoding="utf-8")
    assert "claude-opus-5.5 (high)" in preview_md
    assert "gemini-4-carbon (high)" in preview_md
    assert "0+1*" in preview_md


def test_the_report_names_the_verifiers_and_their_split_count_only_when_there_are_several(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run = _build_model_run(tmp_path / "runs", "2026-11-28-0001", profile_name="p", provider="copilot-sdk", model="model-a",
                           findings_spec=[("F1", "src/http_server.cpp", 42, "CWE-78", "high", "lead")],
                           calls=[(REVIEW_JOB, "independent_verifier", "copilot-sdk", "model-a", "SUCCEEDED", 8, 18, 12)])
    assert "independent_verifiers" not in extract_run_model_telemetry(run)

    path = run / "data" / "configuration" / "resolved.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    settings = document["jobs"][REVIEW_JOB]["settings"]
    settings["verification"] = {"independent_verifiers": ["verifier", "verifier_second"]}
    settings["models"] |= {"verifier": {"model": "model-b"}, "verifier_second": {"model": "model-a"}}
    _write_json(path, document)
    attempt = run / "jobs" / REVIEW_JOB / "default" / "attempt_0009"
    _write_json(attempt / "status.json", {"schema": "appsec-review/instance-status/1", "attempt_id": "attempt_0009",
                                          "terminal_status": "SUCCEEDED"})
    _write_json(attempt / "out" / "claims" / "verifier-results.json", {
        "schema": "appsec-review/verifier-results/1", "run_id": run.name, "claims": [],
        "counts": {"review": {"confirmed": 2, "confirmed_without_machine_check": 1, "verifiers_disagree": 1}, "independent_club": {"verifiers_disagree": 3}}})
    (attempt.parent / "current").unlink(missing_ok=True)
    (attempt.parent / "current").symlink_to("attempt_0009")
    telemetry = extract_run_model_telemetry(run)
    assert telemetry["independent_verifiers"] == {
        "models": ["model-b", "model-a"], "decisions": {"confirmed": 2, "confirmed_without_machine_check": 1, "verifiers_disagree": 4}}
    assert _verifier_rows([{"run_id": run.name, "telemetry": telemetry}, {"run_id": "old", "telemetry": {}}]) == [
        (run.name, "model-b, model-a", "2", "1", "0", "4", "0")]
    # The run of an earlier version has only the count.
    (_name, words), = _unchecked_claims([{"run_id": run.name, "telemetry": telemetry}])
    assert words.startswith("1 claim(s); this run did not record the list")

    said = {"stand_in": False, "result": "confirm", "reason": None, "rationale": "The index is | not limited.",
            "supports": [], "contradicts": [], "machine_check": "machine_check:inconclusive"}
    results_path = attempt / "out" / "claims" / "verifier-results.json"
    results = json.loads(results_path.read_text(encoding="utf-8"))
    results["counts"]["review"]["confirmed_without_machine_check"] = 2
    results["confirmed_unchecked"] = [
        {"source": "review", "claim_id": f"claim-{name}", "title": f"Index of the {name}", "places": ["src/a.c:7-7"],
         "severity": {"rating": None, "floor": None, "ceiling": None,
                      "before_vetting": {"range": "high", "basis": "model"}}, "reason": "machine check missing: not settled",
         "verifiers": [{"configured": {"provider": "p", "model": model}, **said} for model in ("model-b", "model-a")]}
        for name in ("accepted", "shown")]
    _write_json(results_path, results)
    decided = TrackerExceptions(None, hidden=frozenset({"claim-accepted"}), findings_decided=True)
    monkeypatch.setattr(TrackerExceptions, "for_run", lambda _run: decided)
    verifiers = extract_run_model_telemetry(run)["independent_verifiers"]
    assert [row["claim_id"] for row in verifiers["confirmed_unchecked"]] == ["claim-shown"]
    assert verifiers["decisions"]["confirmed_without_machine_check"] == 1
    # Until the final report has decided which findings are accepted risks, no claim is named.
    monkeypatch.setattr(TrackerExceptions, "for_run", lambda _run: replace(decided, findings_decided=False))
    assert extract_run_model_telemetry(run)["independent_verifiers"]["confirmed_unchecked"] is None

    monkeypatch.setattr(TrackerExceptions, "for_run", lambda _run: decided)
    payload = build_model_comparison_report(target_id="target", history_root=tmp_path / "history", live_run_roots=[run])
    markdown, document = render_model_comparison_markdown(payload), build_model_comparison_document(payload)
    assert "### Confirmed by all verifiers, automatic check incomplete" in markdown
    assert "1. Index of the shown" in markdown and "The index is \\| not limited." in markdown
    assert "Index of the accepted" not in markdown
    before = "high, rated by a model; not a final rating"
    assert f"Severity before vetting: {before}" in markdown and before in render_html(document)
    assert "Index of the shown" in render_html(document) and "Index of the shown" in render_latex(document)
