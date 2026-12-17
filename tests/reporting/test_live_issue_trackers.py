"""Focused unit tests for progressive Verifier Leads and Critical SAST/SCA issue trackers."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sqlite3
from typing import Any

import pytest

from appsec_review.reporting.live_issue_trackers import (
    CRITICAL_SAST_HTML_NAME,
    CRITICAL_SAST_JSON_NAME,
    STATUS_NOT_AN_ISSUE,
    STATUS_REAL_ISSUE,
    STATUS_UNDETERMINED,
    TRACKER_SUMMARY_NAME,
    VERIFIER_LEADS_HTML_NAME,
    VERIFIER_LEADS_JSON_NAME,
    main as cli_main,
    refresh_run_issue_trackers,
    render_issue_tracker_artifacts,
)


def _write_json(path: Path, payload: Any) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(payload, indent=2, sort_keys=True).encode("utf-8") + b"\n"
    path.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


def _seal_job(run_root: Path, job_id: str, attempt_name: str = "attempt_0001") -> Path:
    job_default = run_root / "jobs" / job_id / "default"
    att_dir = job_default / attempt_name
    (att_dir / "out").mkdir(parents=True, exist_ok=True)
    _write_json(
        att_dir / "status.json",
        {
            "attempt_id": attempt_name,
            "completed_at": "2026-12-17T12:00:00+00:00",
            "schema": "appsec-review/instance-status/1",
            "terminal_status": "SUCCEEDED",
        },
    )
    cur = job_default / "current"
    if cur.is_symlink() or cur.exists():
        cur.unlink()
    cur.symlink_to(att_dir, target_is_directory=True)
    return att_dir


def _create_observations_sqlite(db_path: Path, rows: list[tuple[str, str, str, dict[str, Any]]]) -> None:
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


def _obs_payload(
    *,
    scanner: str,
    rule_id: str,
    path: str,
    line: int,
    severity: str,
    message: str,
    category: str = "source_sast",
    cwe: str | None = None,
    procedure: str | None = None,
) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "category": category,
        "common": {
            "observation_class": category,
            "record_kind": "finding",
            "reported_severity": {"basis": "native-label", "value": severity.lower()},
            "rule_id": rule_id,
            "scanner": scanner,
            "schema": "appsec-review/observation/1",
        },
        "location": {"path": path, "start_line": line, "end_line": line},
        "message": message,
        "native_rule_id": rule_id,
        "rule_id": rule_id,
        "severity": severity.upper(),
        "tool_id": scanner,
    }
    if cwe:
        doc["cwe"] = cwe
    if procedure:
        doc["procedure"] = procedure
    return doc


def _build_club_fixture(run_root: Path) -> tuple[str, str, str]:
    _write_json(
        run_root / "run.json",
        {
            "created_at": "2026-12-17T10:00:00+00:00",
            "dagster_run_id": "141111f8-066c-4351-8204-1a5902b6cb26",
            "profile": "test-profile",
            "run_id": "2026-12-17-test",
            "schema": "appsec-review/run-metadata/1",
            "target_sha": "a" * 64,
        },
    )
    club_att = _seal_job(run_root, "job_independent_review_club")
    sym_1 = "asr:symbol:" + "1" * 64
    sym_2 = "asr:symbol:" + "2" * 64
    sym_3 = "asr:symbol:" + "3" * 64
    claim_1 = "claim-" + "1" * 64
    claim_2 = "claim-" + "2" * 64
    claim_3 = "claim-" + "3" * 64

    _write_json(
        club_att / "out" / "club_accounting_and_metrics" / "accounting.json",
        {
            "areas_available": 2,
            "areas_closed": 2,
            "propositions_emitted": 4,
            "verifier_handoffs_emitted": 3,
        },
    )
    _write_json(
        club_att / "out" / "club_board_and_coverage" / "board.json",
        {
            "areas_available": 2,
            "areas_closed": 2,
            "board_items": [
                {"area_id": "area:auth", "name": "src/auth"},
                {"area_id": "area:api", "name": "app/api"},
            ],
        },
    )
    propositions = [
        {
            "admitted_evidence_ids": [sym_1],
            "affected_entities": [sym_1],
            "area_id": "area:auth",
            "blue_disposition": "unresolved",
            "claim_id": claim_1,
            "component_id": "comp:1",
            "cwe_id": "CWE-287",
            "disputed_by_embedded_blue": False,
            "forbidden_markers": [],
            "forbidden_markers_sha256": [],
            "graph_scopes": [],
            "neutral_predicate": "verify_admin_digest accepts truncated digest prefixes via strlen(supplied_hex).",
            "origin_actor_records": [],
            "proposition_id": "prp_111111111111111111111111",
            "required_predicates": ["affected_construct", "missing_or_ineffective_guard"],
            "security_predicate": "authn_bypass",
        },
        {
            "admitted_evidence_ids": [sym_2],
            "affected_entities": [sym_2],
            "area_id": "area:api",
            "blue_disposition": "narrows",
            "claim_id": claim_2,
            "component_id": "comp:1",
            "cwe_id": "CWE-78",
            "disputed_by_embedded_blue": True,
            "forbidden_markers": [],
            "forbidden_markers_sha256": [],
            "graph_scopes": [],
            "neutral_predicate": "run_report executes a static constant command with no caller input.",
            "origin_actor_records": [],
            "proposition_id": "prp_222222222222222222222222",
            "required_predicates": ["affected_construct", "attacker_input_control"],
            "security_predicate": "command_injection",
        },
        {
            "admitted_evidence_ids": [sym_3],
            "affected_entities": [sym_3],
            "area_id": "area:api",
            "blue_disposition": "unresolved",
            "claim_id": claim_3,
            "component_id": "comp:1",
            "cwe_id": "CWE-862",
            "disputed_by_embedded_blue": False,
            "forbidden_markers": [],
            "forbidden_markers_sha256": [],
            "graph_scopes": [],
            "neutral_predicate": "update_motd forwards X-Subject to storage without checking admin role locally.",
            "origin_actor_records": [],
            "proposition_id": "prp_333333333333333333333333",
            "required_predicates": ["affected_construct", "missing_or_ineffective_guard"],
            "security_predicate": "authz_bypass",
        },
    ]
    _write_json(
        club_att / "out" / "verifier_handoffs" / "verifier-handoffs.json",
        {"count": 3, "propositions": propositions, "run_id": "2026-12-17-test"},
    )
    _write_json(
        club_att / "out" / "sealed_observations" / "reconciliations.json",
        {
            "reconciliations": [
                {
                    "area_id": "area:auth",
                    "reconciliation_id": "rec_aaaa1111",
                    "team_id": "tm_alpha",
                    "propositions": [
                        {
                            "affected_entities": [sym_1],
                            "citations": [sym_1],
                            "cwe_id": "CWE-287",
                            "neutral_predicate": propositions[0]["neutral_predicate"],
                            "security_predicate": "authn_bypass",
                        }
                    ],
                },
                {
                    "area_id": "area:api",
                    "reconciliation_id": "rec_bbbb2222",
                    "team_id": "tm_beta",
                    "propositions": [
                        {
                            "affected_entities": [sym_2],
                            "citations": [sym_2],
                            "cwe_id": "CWE-78",
                            "neutral_predicate": propositions[1]["neutral_predicate"],
                            "security_predicate": "command_injection",
                        },
                        {
                            "affected_entities": [sym_3],
                            "citations": [sym_3],
                            "cwe_id": "CWE-862",
                            "neutral_predicate": propositions[2]["neutral_predicate"],
                            "security_predicate": "authz_bypass",
                        },
                    ],
                },
            ]
        },
    )
    return claim_1, claim_2, claim_3


def _rel_json(claim_id: str, entity_id: str, predicate: str, kind: str, idx: int) -> dict[str, Any]:
    return {
        "admissibility": "direct_for_mapped_predicate",
        "claim_id": claim_id,
        "complete": True,
        "content_sha256": f"{idx:064x}",
        "entity_id": entity_id,
        "entity_kind": "symbol",
        "kind": kind,
        "locator": "src/auth.cpp:42-50",
        "predicate": predicate,
        "producing_cell_id": "cell-" + "c" * 64,
        "reason": None,
        "relation_id": f"evrel-{idx:064x}",
        "retrieval_receipt_sha256": "d" * 64,
        "schema": "appsec-review/evidence-relation/1",
        "shard_id": "analysis/alternate-cpg",
    }


def test_verifier_leads_three_state_progression_and_html_controls(tmp_path: Path) -> None:
    run_root = tmp_path / "runs" / "2026-12-17-test"
    out_dir = tmp_path / "audit-out"
    claim_1, claim_2, claim_3 = _build_club_fixture(run_root)

    # Stage 1: Immediately after Club handoff -> all 3 leads are undetermined (❓)
    summary_1 = refresh_run_issue_trackers(run_root, out_dir=out_dir)
    v1 = summary_1["trackers"]["verifier_leads"]
    assert v1["available"] is True
    assert v1["total"] == 3
    assert v1["counts"] == {
        STATUS_REAL_ISSUE: 0,
        STATUS_NOT_AN_ISSUE: 0,
        STATUS_UNDETERMINED: 3,
    }

    # Stage 2: In-flight ISR preverified-propositions.json -> 1 real_issue (✅), 1 not_an_issue (❌), 1 undetermined (❓)
    isr_att = run_root / "jobs" / "job_inference_security_review" / "default" / "attempt_0001"
    club_vh = json.loads(
        (run_root / "jobs/job_independent_review_club/default/current/out/verifier_handoffs/verifier-handoffs.json").read_text("utf-8")
    )
    props = club_vh["propositions"]
    sym_1, sym_2, sym_3 = props[0]["affected_entities"][0], props[1]["affected_entities"][0], props[2]["affected_entities"][0]

    rec_1_rel = "jobs/job_inference_security_review/default/attempt_0001/out/independent_club_verification/cells/c1/attempt-1.json"
    rec_2_rel = "jobs/job_inference_security_review/default/attempt_0001/out/independent_club_verification/cells/c2/attempt-1.json"
    rec_3_rel = "jobs/job_inference_security_review/default/attempt_0001/out/independent_club_verification/cells/c3/attempt-1.json"
    _write_json(
        run_root / rec_1_rel,
        {
            "compact_result": {
                "claim": claim_1,
                "disposition": "confirmed",
                "per_predicate": {"missing_or_ineffective_guard": {"stance": "supports", "why": "Prefix memcmp confirmed."}},
            },
            "status": "succeeded",
        },
    )
    _write_json(
        run_root / rec_2_rel,
        {
            "compact_result": {
                "claim": claim_2,
                "disposition": "contradicted",
                "per_predicate": {"attacker_input_control": {"stance": "contradicts", "why": "Static literal command."}},
            },
            "status": "succeeded",
        },
    )
    _write_json(
        run_root / rec_3_rel,
        {
            "compact_result": {
                "claim": claim_3,
                "disposition": "insufficient_evidence",
                "evidence_requests": [{"question": "Inspect storage role check"}],
            },
            "status": "succeeded",
        },
    )

    pv_items = [
        {
            "idx": 0,
            "proposition": props[0],
            "claim": {
                "affected_entities": [sym_1],
                "claim_id": claim_1,
                "duplicate_of": None,
                "lane": "hunt",
                "origin_cell_ids": [],
                "package_id": f"independent_club:{props[0]['proposition_id']}",
                "preconditions": [],
                "schema": "appsec-review/claim/1",
                "security_predicate": "authn_bypass",
                "state": "proposed",
                "statement": props[0]["neutral_predicate"],
                "weakness_cwe": "CWE-287",
            },
            "granted_entities": [sym_1],
            "relations": [
                _rel_json(claim_1, sym_1, "affected_construct", "supports", 1),
                _rel_json(claim_1, sym_1, "attacker_input_control", "supports", 2),
                _rel_json(claim_1, sym_1, "source_to_sink_reachability", "supports", 3),
                _rel_json(claim_1, sym_1, "missing_or_ineffective_guard", "supports", 4),
                _rel_json(claim_1, sym_1, "security_impact", "supports", 5),
            ],
            "ind_gaps": [],
            "outcome_gaps": [],
            "rel_gaps": [],
            "verifier_cell_id": "cell-1",
            "verifier_independent": True,
            "verifier_receipt_ref": {"path": rec_1_rel},
            "verifier_status": "succeeded",
            "verifier_worker_gap": None,
            "bounces_executed": 0,
        },
        {
            "idx": 1,
            "proposition": props[1],
            "claim": {
                "affected_entities": [sym_2],
                "claim_id": claim_2,
                "duplicate_of": None,
                "lane": "hunt",
                "origin_cell_ids": [],
                "package_id": f"independent_club:{props[1]['proposition_id']}",
                "preconditions": [],
                "schema": "appsec-review/claim/1",
                "security_predicate": "command_injection",
                "state": "proposed",
                "statement": props[1]["neutral_predicate"],
                "weakness_cwe": "CWE-78",
            },
            "granted_entities": [sym_2],
            "relations": [
                _rel_json(claim_2, sym_2, "attacker_input_control", "contradicts", 6),
            ],
            "ind_gaps": [],
            "outcome_gaps": [],
            "rel_gaps": [],
            "verifier_cell_id": "cell-2",
            "verifier_independent": True,
            "verifier_receipt_ref": {"path": rec_2_rel},
            "verifier_status": "succeeded",
            "verifier_worker_gap": None,
            "bounces_executed": 0,
        },
        {
            "idx": 2,
            "proposition": props[2],
            "claim": {
                "affected_entities": [sym_3],
                "claim_id": claim_3,
                "duplicate_of": None,
                "lane": "hunt",
                "origin_cell_ids": [],
                "package_id": f"independent_club:{props[2]['proposition_id']}",
                "preconditions": [],
                "schema": "appsec-review/claim/1",
                "security_predicate": "authz_bypass",
                "state": "proposed",
                "statement": props[2]["neutral_predicate"],
                "weakness_cwe": "CWE-862",
            },
            "granted_entities": [sym_3],
            "relations": [
                _rel_json(claim_3, sym_3, "affected_construct", "supports", 7),
            ],
            "ind_gaps": [{"reason": "verifier_lacks_independent_support"}],
            "outcome_gaps": [{"reason": "transcript_budget_reached"}],
            "rel_gaps": [],
            "verifier_cell_id": "cell-3",
            "verifier_independent": False,
            "verifier_receipt_ref": {"path": rec_3_rel},
            "verifier_status": "succeeded",
            "verifier_worker_gap": None,
            "bounces_executed": 1,
        },
    ]
    _write_json(
        isr_att / "out" / "independent_club_verification" / "preverified-propositions.json",
        {
            "all_board_entities": [sym_1, sym_2, sym_3],
            "items": pv_items,
            "run_id": "2026-12-17-test",
            "sast_blind": True,
            "schema": "appsec-review/independent-club-preverified-propositions/1",
            "warrants_enabled": False,
        },
    )

    summary_2 = refresh_run_issue_trackers(run_root, out_dir=out_dir, include_inflight=True)
    assert summary_2["trackers"]["verifier_leads"]["counts"] == {
        STATUS_REAL_ISSUE: 1,
        STATUS_NOT_AN_ISSUE: 1,
        STATUS_UNDETERMINED: 1,
    }

    # Sealed-only mode ignores unsealed ISR attempt_0001
    sealed_only = render_issue_tracker_artifacts(run_root, include_inflight=False)
    assert sealed_only["summary"]["trackers"]["verifier_leads"]["counts"] == {
        STATUS_REAL_ISSUE: 0,
        STATUS_NOT_AN_ISSUE: 0,
        STATUS_UNDETERMINED: 3,
    }

    # Stage 3: Final report seals claim_3 as supported in verification_backlog -> 2 real_issue, 1 not_an_issue, 0 undetermined
    _seal_job(run_root, "job_inference_security_review")
    fin_att = _seal_job(run_root, "job_final_report_publication")
    _write_json(
        fin_att / "out" / "final_report_publications" / "final-report.json",
        {
            "findings": [
                {
                    "claim_id": claim_1,
                    "finding_package_id": "finding-111",
                    "ship_block": {"technical_severity": {"rating": "high"}},
                    "state": "confirmed",
                }
            ],
            "verification_backlog": [
                {
                    "claim_id": claim_3,
                    "finding_package_id": "finding-333",
                    "ship_block": {"technical_severity": {"rating": "medium"}},
                    "state": "supported",
                }
            ],
            "withheld": [],
        },
    )

    rc = cli_main(["--run-id", str(run_root), "--out-dir", str(out_dir), "--sealed-only"])
    assert rc == 0

    summary_3 = json.loads((out_dir / TRACKER_SUMMARY_NAME).read_text("utf-8"))
    assert summary_3["trackers"]["verifier_leads"]["counts"] == {
        STATUS_REAL_ISSUE: 2,
        STATUS_NOT_AN_ISSUE: 1,
        STATUS_UNDETERMINED: 0,
    }

    html_text = (out_dir / VERIFIER_LEADS_HTML_NAME).read_text("utf-8")
    v_json = json.loads((out_dir / VERIFIER_LEADS_JSON_NAME).read_text("utf-8"))
    assert hashlib.sha256(html_text.encode("utf-8")).hexdigest() == summary_3["trackers"]["verifier_leads"]["html"]["sha256"]
    assert len(v_json["leads"]) == 3
    # Verify filter controls, ASVS 5.0.0 crosswalk, status badges, and SHA-256 digests in HTML
    for control_id in ('id="search"', 'id="status"', 'id="area"', 'id="topic"', 'id="challenge"', 'id="evidence"', 'id="asvs"', 'id="reset"'):
        assert control_id in html_text
    assert "✅ Real issue" in html_text
    assert "❌ Not an issue" in html_text
    assert "V4.4 WebSocket" in html_text
    assert "V1.2 Injection Prevention" in html_text
    assert "Published source files and SHA-256 digests" in html_text
    assert "finding-111" in html_text

    # Safety guard: refusing to write into immutable jobs/ directory
    with pytest.raises(ValueError, match="refusing to write telemetry trackers inside immutable jobs directory"):
        refresh_run_issue_trackers(run_root, out_dir=run_root / "jobs" / "bad")


def test_critical_sast_strict_noise_exclusion_deduplication_and_status_transitions(tmp_path: Path) -> None:
    run_root = tmp_path / "runs" / "2026-12-17-sast"
    out_dir = tmp_path / "sast-out"
    _write_json(
        run_root / "run.json",
        {"profile": "prod", "run_id": "2026-12-17-sast", "schema": "appsec-review/run-metadata/1"},
    )

    obs_semgrep_ok = "asr:tool_observation:" + "a" * 64
    obs_opengrep_ok = "asr:tool_observation:" + "b" * 64
    obs_codeql_cmd = "asr:tool_observation:" + "c" * 64
    obs_noise_vendor = "asr:tool_observation:" + "d" * 64
    obs_noise_test = "asr:tool_observation:" + "e" * 64
    obs_noise_infer = "asr:tool_observation:" + "f" * 64
    obs_noise_tidy = "asr:tool_observation:" + "0" * 64
    obs_noise_cert = "asr:tool_observation:" + "1" * 64
    obs_noise_low = "asr:tool_observation:" + "2" * 64
    obs_sca_crit = "asr:tool_observation:" + "3" * 64
    obs_sca_med = "asr:tool_observation:" + "4" * 64

    ec_att = _seal_job(run_root, "job_evidence_collection")
    _create_observations_sqlite(
        ec_att / "out" / "static_tool_observations" / "sast.sqlite",
        [
            # Duplicate Semgrep + OpenGrep on exact same file:line & CWE -> must collapse into 1 row!
            (
                obs_semgrep_ok,
                "rules.appsec-review.review-signal.sink.cpp-copy-length-not-bounded",
                "Unbounded memcpy",
                _obs_payload(
                    scanner="tool-semgrep",
                    rule_id="rules.appsec-review.review-signal.sink.cpp-copy-length-not-bounded",
                    path="src/request.cpp",
                    line=91,
                    severity="high",
                    cwe="CWE-120",
                    message="Unbounded memcpy length in decode_image.",
                ),
            ),
            (
                obs_opengrep_ok,
                "rules.appsec-review.review-signal.sink.cpp-copy-length-not-bounded",
                "Unbounded memcpy",
                _obs_payload(
                    scanner="tool-opengrep",
                    rule_id="rules.appsec-review.review-signal.sink.cpp-copy-length-not-bounded",
                    path="src/request.cpp",
                    line=91,
                    severity="high",
                    cwe="CWE-120",
                    message="Unbounded memcpy length in decode_image.",
                ),
            ),
            # Noise 1: third_party/ path -> must be excluded
            (
                obs_noise_vendor,
                "cpp/unbounded-write",
                "Vendored strcpy",
                _obs_payload(
                    scanner="tool-semgrep",
                    rule_id="rules.appsec-review.review-signal.sink.cpp-banned-function-high",
                    path="third_party/bzip2/bzlib.c",
                    line=1418,
                    severity="critical",
                    cwe="CWE-120",
                    message="Vendored strcpy.",
                ),
            ),
            # Noise 2: *_test.cpp path -> must be excluded
            (
                obs_noise_test,
                "cpp/unbounded-write",
                "Test strcpy",
                _obs_payload(
                    scanner="tool-semgrep",
                    rule_id="rules.appsec-review.review-signal.sink.cpp-banned-function-high",
                    path="src/request_test.cpp",
                    line=20,
                    severity="high",
                    cwe="CWE-120",
                    message="Test strcpy.",
                ),
            ),
            # Noise 3: Low/Medium alert not triaged as high/critical -> must be excluded
            (
                obs_noise_low,
                "semgrep.low-info",
                "Low info",
                _obs_payload(
                    scanner="tool-semgrep",
                    rule_id="semgrep.low-info",
                    path="src/auth.cpp",
                    line=12,
                    severity="low",
                    cwe="CWE-200",
                    message="Low informational note.",
                ),
            ),
        ],
    )

    cq_att = _seal_job(run_root, "job_codeql_analysis")
    _create_observations_sqlite(
        cq_att / "out" / "codeql_observations" / "codeql.sqlite",
        [
            # Genuine Critical CodeQL OS Command Injection
            (
                obs_codeql_cmd,
                "cpp/command-line-injection",
                "Command injection",
                _obs_payload(
                    scanner="codeql",
                    rule_id="cpp/command-line-injection",
                    path="src/request.cpp",
                    line=149,
                    severity="critical",
                    cwe="CWE-78",
                    message="User input concatenated into popen command.",
                ),
            ),
            # Noise 4: CodeQL CERT stylistic ordering predicate -> must be excluded
            (
                obs_noise_cert,
                "cpp/cert/provide-a-valid-ordering-predicate",
                "Comparator lint",
                _obs_payload(
                    scanner="codeql",
                    rule_id="cpp/cert/provide-a-valid-ordering-predicate",
                    path="src/request.cpp",
                    line=55,
                    severity="high",
                    message="Comparator ordering predicate.",
                ),
            ),
        ],
    )

    inf_att = _seal_job(run_root, "job_cpp_compiled_analysis")
    _create_observations_sqlite(
        inf_att / "out" / "infer_observations" / "infer.sqlite",
        [
            # Noise 5: Infer PULSE_CONST_REFABLE -> must be excluded
            (
                obs_noise_infer,
                "PULSE_CONST_REFABLE",
                "Const refable",
                _obs_payload(
                    scanner="infer",
                    rule_id="PULSE_CONST_REFABLE",
                    path="src/request.cpp",
                    line=70,
                    severity="high",
                    category="Perf regression",
                    message="Parameter passed by value.",
                ),
            ),
            # Noise 6: clang-tidy readability-* -> must be excluded
            (
                obs_noise_tidy,
                "readability-identifier-naming",
                "Naming",
                _obs_payload(
                    scanner="clang-tidy",
                    rule_id="readability-identifier-naming",
                    path="src/request.cpp",
                    line=75,
                    severity="high",
                    message="Identifier naming style.",
                ),
            ),
        ],
    )

    di_att = _seal_job(run_root, "job_dependency_intelligence")
    _create_observations_sqlite(
        di_att / "out" / "native_advisory_observations" / "advisory.sqlite",
        [
            (
                obs_sca_crit,
                "CVE-2022-37434",
                "CVE-2022-37434",
                {
                    "advisory_id": "CVE-2022-37434",
                    "capability": "native_advisory_lookup",
                    "category": "vulnerability_matching",
                    "description": "zlib through 1.2.12 has a heap-based buffer overflow in inflate.",
                    "message": "CVE-2022-37434 affects zlib@1.2.11",
                    "rule_id": "CVE-2022-37434",
                    "severity": "CRITICAL",
                    "tool_id": "native-advisory-lookup",
                },
            ),
            (
                obs_sca_med,
                "CVE-2016-3189",
                "CVE-2016-3189",
                {
                    "advisory_id": "CVE-2016-3189",
                    "capability": "native_advisory_lookup",
                    "category": "vulnerability_matching",
                    "description": "Medium bzip2 issue.",
                    "message": "CVE-2016-3189 affects bzip2@1.0.6",
                    "rule_id": "CVE-2016-3189",
                    "severity": "MEDIUM",
                    "tool_id": "native-advisory-lookup",
                },
            ),
        ],
    )
    _write_json(
        di_att / "out" / "sca_reachability" / "sca-reachability.json",
        {
            "advisories": [
                {
                    "advisory_id": "CVE-2022-37434",
                    "call_sites": [{"ffi_mechanism": "direct_include", "line": 13, "path": "src/request.cpp", "symbol": "zlib.h"}],
                    "direct": True,
                    "package_name": "zlib",
                    "package_version": "1.2.11",
                    "reachability": "package_imported",
                    "severity": "CRITICAL",
                },
                {
                    "advisory_id": "CVE-2016-3189",
                    "call_sites": [{"ffi_mechanism": "direct_include", "line": 10, "path": "src/request.cpp", "symbol": "bzlib.h"}],
                    "direct": True,
                    "package_name": "bzip2",
                    "package_version": "1.0.6",
                    "reachability": "package_imported",
                    "severity": "MEDIUM",
                },
            ]
        },
    )

    prio_att = _seal_job(run_root, "job_review_prioritization")
    _write_json(
        prio_att / "out" / "prioritization_documents" / "priority.json",
        {
            "functions": [
                {"anonymous": False, "end_line": 105, "name": "decode_image", "path": "src/request.cpp", "start_line": 79},
                {"anonymous": False, "end_line": 180, "name": "handle_request", "path": "src/request.cpp", "start_line": 110},
            ]
        },
    )

    # Phase 1: Pre-ISR -> exactly 3 clean High/Critical signal rows, all undetermined (❓)
    sum_early = refresh_run_issue_trackers(run_root, out_dir=out_dir)
    sast_early = sum_early["trackers"]["critical_sast"]
    assert sast_early["available"] is True
    assert sast_early["total"] == 3
    assert sast_early["counts"] == {
        STATUS_REAL_ISSUE: 0,
        STATUS_NOT_AN_ISSUE: 0,
        STATUS_UNDETERMINED: 3,
    }

    s_json_early = json.loads((out_dir / CRITICAL_SAST_JSON_NAME).read_text("utf-8"))
    by_loc = {r["location"]: r for r in s_json_early["findings"]}
    assert set(by_loc) == {"src/request.cpp:149", "src/request.cpp:91", "src/request.cpp:13"}
    # Semgrep + OpenGrep deduplicated into one row with both corroborating tools!
    assert by_loc["src/request.cpp:91"]["tools"] == ["Semgrep", "OpenGrep"]
    assert by_loc["src/request.cpp:91"]["raw_alert_count"] == 2
    assert by_loc["src/request.cpp:91"]["symbol"] == "decode_image"
    assert by_loc["src/request.cpp:149"]["symbol"] == "handle_request"
    assert by_loc["src/request.cpp:13"]["tools"] == ["DepIntel"]
    assert by_loc["src/request.cpp:13"]["source_label"] == "Dependency Intelligence / SCA"

    # Phase 2: In-flight ISR cells confirm CodeQL cmd injection (✅) and refute Semgrep/OpenGrep memcpy (❌), leaving SCA undetermined (❓)
    isr_att = run_root / "jobs" / "job_inference_security_review" / "default" / "attempt_0001"
    pkg_cmd = "finding_lead-cmd149"
    pkg_mem = "finding_lead-mem91"
    claim_cmd = "claim-" + "9" * 64
    _write_json(
        isr_att / "out" / "review_packages" / "lead-packages.json",
        {
            "accepted_cwe_ids": ["CWE-78", "CWE-120"],
            "packages": [
                {"basis": "basis-cmd", "package_id": pkg_cmd},
                {"basis": "basis-mem", "package_id": pkg_mem},
            ],
        },
    )
    _write_json(
        isr_att / "out" / "review_packages" / "sast-alert-accounting-initial.json",
        {
            "alerts": [
                {
                    "admitted": True,
                    "canonical_observation_id": None,
                    "effective_severity": "critical",
                    "observation_id": obs_codeql_cmd,
                    "package_id": pkg_cmd,
                    "path": "src/request.cpp",
                    "reported_severity": "critical",
                    "rule_id": "cpp/command-line-injection",
                    "scanner": "codeql",
                    "start_line": 149,
                },
                {
                    "admitted": True,
                    "canonical_observation_id": None,
                    "effective_severity": "high",
                    "observation_id": obs_semgrep_ok,
                    "package_id": pkg_mem,
                    "path": "src/request.cpp",
                    "reported_severity": "high",
                    "rule_id": "rules.appsec-review.review-signal.sink.cpp-copy-length-not-bounded",
                    "scanner": "tool-semgrep",
                    "start_line": 91,
                },
                {
                    "admitted": True,
                    "canonical_observation_id": obs_semgrep_ok,
                    "effective_severity": "high",
                    "observation_id": obs_opengrep_ok,
                    "package_id": pkg_mem,
                    "path": "src/request.cpp",
                    "reported_severity": "high",
                    "rule_id": "rules.appsec-review.review-signal.sink.cpp-copy-length-not-bounded",
                    "scanner": "tool-opengrep",
                    "start_line": 91,
                },
                {
                    "admitted": True,
                    "canonical_observation_id": None,
                    "effective_severity": "critical",
                    "observation_id": obs_sca_crit,
                    "package_id": "finding_lead-sca",
                    "path": None,
                    "reported_severity": "critical",
                    "rule_id": "CVE-2022-37434",
                    "scanner": "native-advisory-lookup",
                    "start_line": None,
                },
            ],
            "excluded_out_of_scope": [],
        },
    )
    _write_json(
        isr_att / "teams" / "lead_review" / "lead-handoff-spool" / "judging_done" / "01.json",
        {"payload": {"claim_id": claim_cmd, "kind": "judge_settle", "package_id": pkg_cmd}},
    )
    _write_json(
        isr_att / "cells" / "cell-red-cmd" / "attempt-1.json",
        {
            "status": "succeeded",
            "result": {
                "lead_accounting": [{"observation_id": obs_codeql_cmd, "outcome": "proposal", "proposal_ids": ["h1"], "reason": "Confirmed sink"}],
                "package": {"basis_sha256": "basis-cmd"},
                "proposals": [{"local_id": "h1", "statement": "Command injection via popen."}],
                "schema": "appsec-review/red-discovery-result/1",
            },
        },
    )
    _write_json(
        isr_att / "cells" / "cell-ver-cmd" / "attempt-1.json",
        {
            "compact_result": {"claim": claim_cmd, "disposition": "confirmed"},
            "status": "succeeded",
            "result": {
                "claim_id": claim_cmd,
                "proposed_disposition": "confirmed",
                "rationale": "Untrusted recv buffer reaches popen without shell escaping.",
                "schema": "appsec-review/verifier-result/1",
            },
        },
    )
    _write_json(
        isr_att / "cells" / "cell-red-mem" / "attempt-1.json",
        {
            "status": "succeeded",
            "result": {
                "lead_accounting": [
                    {
                        "observation_id": obs_semgrep_ok,
                        "outcome": "no_proposal",
                        "proposal_ids": [],
                        "reason": "Destination scratch buffer is 64 bytes and length n is clamped to <= 63 at line 88.",
                    }
                ],
                "package": {"basis_sha256": "basis-mem"},
                "proposals": [],
                "schema": "appsec-review/red-discovery-result/1",
            },
        },
    )

    sum_mid = refresh_run_issue_trackers(run_root, out_dir=out_dir)
    assert sum_mid["trackers"]["critical_sast"]["counts"] == {
        STATUS_REAL_ISSUE: 1,
        STATUS_NOT_AN_ISSUE: 1,
        STATUS_UNDETERMINED: 1,
    }

    sast_html = (out_dir / CRITICAL_SAST_HTML_NAME).read_text("utf-8")
    for cid in ('id="search"', 'id="status"', 'id="severity"', 'id="tool"', 'id="component"', 'id="category"', 'id="asvs"', 'id="reset"'):
        assert cid in sast_html
    assert "V1.2 Injection Prevention" in sast_html
    assert "PULSE_CONST_REFABLE" not in sast_html.split("<footer", 1)[0]
    assert "third_party/bzip2" not in sast_html
    assert "request_test.cpp" not in sast_html

    # Deterministic rendering check with pinned observed_at
    det_a = render_issue_tracker_artifacts(run_root, observed_at="2026-12-17T12:00:00+00:00")
    det_b = render_issue_tracker_artifacts(run_root, observed_at="2026-12-17T12:00:00+00:00")
    assert det_a["files"] == det_b["files"]
