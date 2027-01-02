"""Focused unit tests for progressive Verifier Leads and Critical SAST/SCA issue trackers."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sqlite3
from typing import Any

import pytest

from appsec_review.config import VettingSettings
from appsec_review.reporting import _tracker_common
from appsec_review.reporting._critical_sast_tracker import is_noise_scanner_rule
from appsec_review.reporting.live_issue_trackers import (
    CRITICAL_SAST_HTML_NAME,
    CRITICAL_SAST_JSON_NAME,
    HUNT_BLIND_HTML_NAME,
    HUNT_BLIND_JSON_NAME,
    STATUS_NOT_AN_ISSUE,
    STATUS_REAL_ISSUE,
    STATUS_UNDETERMINED,
    TRACKER_HTML_FILENAMES,
    TRACKER_SUMMARY_NAME,
    VERIFIER_LEADS_HTML_NAME,
    VERIFIER_LEADS_JSON_NAME,
    main as cli_main,
    refresh_run_issue_trackers,
    render_issue_tracker_artifacts,
)
from appsec_review.review.issue_stream import (
    LEAD_SCOPE,
    IssueGateWriter,
    IssueRecord,
    Rating,
    Reachability,
    decide,
    lead_rows_file,
)
from appsec_review.storage import canonical_json
from tests.issue_stream_support import (
    FILE_NOT_BUILT,
    FILE_NOT_PARSED,
    HIGH_AND_ABOVE,
    MISSING_FACT,
    NO_PATH_BY_MODEL,
    NO_ROUTE_FOUND,
    NOT_REACHABLE,
    REACHABLE,
    lead_id,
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
            "areas_over_limit": 7,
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
    assert "reviewed 2 of 2 areas without seeing SAST alerts. 7 more areas were not checked" in html_text

    # Safety guard: refusing to write into immutable jobs/ directory
    with pytest.raises(ValueError, match="refusing to write telemetry trackers inside immutable jobs directory"):
        refresh_run_issue_trackers(run_root, out_dir=run_root / "jobs" / "bad")


@pytest.mark.parametrize(("second", "apart", "status", "stance"), [
    ("confirmed", 0, STATUS_REAL_ISSUE, "confirmed"), ("supported", 0, STATUS_REAL_ISSUE, "confirmed"),
    ("confirmed", 500, STATUS_UNDETERMINED, "verifiers confirm different faults"),
    ("contradicted", 0, STATUS_UNDETERMINED, "verifiers: confirmed / contradicted"),
    (None, 0, STATUS_UNDETERMINED, "verifiers: confirmed / no answer")])
def test_a_lead_is_real_only_when_both_verifiers_say_so(
    tmp_path: Path, second: str | None, apart: int, status: str, stance: str) -> None:
    claim_id, entity = "claim-" + "1" * 64, "asr:symbol:one"
    predicates = ("affected_construct", "attacker_input_control", "source_to_sink_reachability",
                  "missing_or_ineffective_guard", "security_impact")
    relations, rows = [], []
    for index, (name, disposition) in enumerate((("verifier", "confirmed"), ("verifier_second", second))):
        cell = f"cell-{index}" + "c" * 63
        kind = "contradicts" if disposition == "contradicted" else "supports"
        rows.append({"claim_id": claim_id, "verifier_cell_id": cell, "finder_models": ["p/finder"], "verifier": {
            "name": name, "provider": "p", "model": f"model-{index}", "answered": disposition is not None,
            "blind": disposition is not None, "position": index, "rationale": f"reason {index}",
            "reason": None if disposition else "refused", "disposition": disposition}})
        if disposition is not None:
            for number, predicate in enumerate(predicates):
                line = 40 + 10 * number + apart * index
                relations.append({**_rel_json(claim_id, f"asr:source_span:{line}", predicate, kind, 10 * index + number + 1),
                                  "entity_kind": "source_span", "producing_cell_id": cell,
                                  "locator": f"src/auth.cpp:{line}-{line + 1}#b1-2@{'f' * 64}"})
    item = {"proposition": {"proposition_id": "prop-1"}, "granted_entities": [entity], "relations": relations,
            "claim": {"affected_entities": [entity], "claim_id": claim_id, "duplicate_of": None, "lane": "hunt",
                      "origin_cell_ids": [], "package_id": "independent_club:prop-1", "preconditions": [],
                      "schema": "appsec-review/claim/1", "security_predicate": "command_injection",
                      "state": "proposed", "statement": "s", "weakness_cwe": "CWE-78"},
            "verifier_independent": second is not None, "verifiers": rows}
    info = _tracker_common._preverified_item_to_info(
        tmp_path, item, seen_claim_ids=set(), all_board_entities={entity}, warrants_enabled=False,
        stage_label="preverified")
    assert (info.status, info.verifier_disposition) == (status, stance)
    assert info.rationale == ("model-0: reason 0; model-1: reason 1")


@pytest.mark.parametrize(("limits", "status", "stance"), [
    ({"disposition": "contradicted"}, STATUS_UNDETERMINED, "not confirmed: the verifier disagrees"),
    ({"unread": ["src/load.cpp:7 in LoadImage"]}, STATUS_UNDETERMINED,
     "confirmed, but code where the value comes in was not read"),
    ({}, STATUS_REAL_ISSUE, "confirmed")])
def test_a_lead_that_a_single_verifier_leaves_open_is_undetermined(
    tmp_path: Path, limits: dict[str, Any], status: str, stance: str) -> None:
    claim_id, entity, cell = "claim-" + "1" * 64, "asr:symbol:one", "cell-" + "c" * 64
    relations = [{**_rel_json(claim_id, entity, predicate, "supports", number), "producing_cell_id": "cell-" + "d" * 64}
                 for number, predicate in enumerate(("affected_construct", "attacker_input_control",
                                                     "source_to_sink_reachability", "missing_or_ineffective_guard",
                                                     "security_impact"), 1)]
    answer = {"name": "independent_verifier", "provider": "p", "model": "model-0", "answered": True, "blind": True,
              "position": 0, "rationale": "the loader rejects it", "reason": None,
              "disposition": limits.get("disposition", "confirmed")}
    row = {"verifier_cell_id": cell, "verifier_status": "succeeded", "sole_verifier": answer,
           **({"checks_elsewhere": {"unread": limits["unread"], "places": [], "not_covered": []}} if "unread" in limits else {})}
    receipt = tmp_path / "receipt.json"
    _write_json(receipt, {"result": {"proposed_disposition": answer["disposition"], "rationale": answer["rationale"]}})
    item = {"proposition": {"proposition_id": "prop-1"}, "granted_entities": [entity], "relations": relations,
            "claim": {"affected_entities": [entity], "claim_id": claim_id, "duplicate_of": None, "lane": "hunt",
                      "origin_cell_ids": [], "package_id": "independent_club:prop-1", "preconditions": [],
                      "schema": "appsec-review/claim/1", "security_predicate": "command_injection",
                      "state": "proposed", "statement": "s", "weakness_cwe": "CWE-78"},
            "verifier_independent": True, "sole_verifier_rows": [row], "verifier_receipt_ref": {"path": receipt.name}}
    info = _tracker_common._preverified_item_to_info(
        tmp_path, item, seen_claim_ids=set(), all_board_entities={entity}, warrants_enabled=False,
        stage_label="preverified")
    assert (info.status, info.verifier_disposition) == (status, stance)
    assert "the loader rejects it" in info.rationale
    assert ("src/load.cpp:7 in LoadImage" in " ".join(info.gaps)) is ("unread" in limits)


@pytest.mark.parametrize("scanner", ["cppcheck", "tool-cppcheck"])
def test_a_scanner_that_could_not_parse_a_file_reports_no_issue(scanner: str) -> None:
    assert is_noise_scanner_rule(scanner, "unknownMacro", category="error")
    assert is_noise_scanner_rule(scanner, "internalAstError", category="error")
    assert not is_noise_scanner_rule(scanner, "arrayIndexOutOfBounds", category="error")
    assert not is_noise_scanner_rule("semgrep", "unknownMacro", category="error")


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


def _create_symbol_index_sqlite(
    db_path: Path,
    symbols: list[tuple[str, str, str, int]],
) -> str:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            "CREATE TABLE entities (identity TEXT PRIMARY KEY, kind TEXT, native_id TEXT, name TEXT, text TEXT, payload_json TEXT)"
        )
        conn.execute(
            "CREATE TABLE locations (location_id TEXT PRIMARY KEY, entity_id TEXT, path TEXT, start_line INTEGER, end_line INTEGER)"
        )
        for idx, (ident, sym_name, path, line) in enumerate(symbols, start=1):
            payload = {"location": {"path": path, "start_line": line, "end_line": line + 12}, "qualified_name": sym_name}
            conn.execute(
                "INSERT INTO entities VALUES (?, 'symbol', ?, ?, ?, ?)",
                (ident, ident, sym_name, sym_name, json.dumps(payload, sort_keys=True)),
            )
            conn.execute(
                "INSERT INTO locations VALUES (?, ?, ?, ?, ?)",
                (f"loc-{idx}", ident, path, line, line + 12),
            )
        conn.commit()
    finally:
        conn.close()
    return hashlib.sha256(db_path.read_bytes()).hexdigest()


def test_hunt_and_blind_vulns_tracker_scorecard_sast_lift_and_degraded_packages(tmp_path: Path) -> None:
    assert TRACKER_HTML_FILENAMES == (
        VERIFIER_LEADS_HTML_NAME,
        CRITICAL_SAST_HTML_NAME,
        HUNT_BLIND_HTML_NAME,
    )

    run_root = tmp_path / "runs" / "2026-12-17-blind"
    out_dir = tmp_path / "blind-out"
    claim_1, claim_2, claim_3 = _build_club_fixture(run_root)

    # Record 4 Club LLM turns across 2 Club cells
    club_cells = run_root / "jobs" / "job_independent_review_club" / "default" / "attempt_0001" / "cells"
    _write_json(club_cells / "cell-c1" / "attempt-1.json", {"cell_id": "cell-c1", "status": "succeeded", "turns": [{}, {}]})
    _write_json(club_cells / "cell-c2" / "attempt-1.json", {"cell_id": "cell-c2", "status": "succeeded", "turns": [{}, {}]})

    # Create index manifest + symbol SQLite so sym_1..sym_3 resolve exact file:line & symbol names
    sym_1 = "asr:symbol:" + "1" * 64
    sym_2 = "asr:symbol:" + "2" * 64
    sym_3 = "asr:symbol:" + "3" * 64
    sym_4 = "asr:symbol:" + "4" * 64
    idx_att = _seal_job(run_root, "job_review_data_indexing")
    idx_rel = "jobs/job_review_data_indexing/default/attempt_0001/out/shards/symbols.sqlite"
    idx_sha = _create_symbol_index_sqlite(
        run_root / idx_rel,
        [
            (sym_1, "verify_admin_digest", "src/auth.cpp", 67),
            (sym_2, "run_report", "app/api.cpp", 45),
            (sym_3, "update_motd", "storage/service.py", 110),
            (sym_4, "open_bundle_entry", "src/archive.cpp", 96),
        ],
    )
    _write_json(
        idx_att / "out" / "index_manifest" / "index-manifest.json",
        {
            "indexes": [
                {
                    "name": "analysis",
                    "producer": {"job": "job_cpp_symbol_index", "kind": "clangd"},
                    "relative_path": idx_rel,
                    "sha256": idx_sha,
                    "shard_id": "clangd-symbols",
                }
            ]
        },
    )

    # Add SAST & SCA observations:
    # 1) CodeQL CWE-22 on src/archive.cpp:96 (open_bundle_entry) -> corroborates ISR Blind Hunt sym_4!
    # 2) Unrelated SCA CVE on src/auth.cpp:9 (zlib.h, CWE-787) -> MUST NOT falsely corroborate verify_admin_digest (CWE-287)!
    obs_archive = "asr:tool_observation:" + "a" * 64
    obs_sca = "asr:tool_observation:" + "b" * 64
    cq_att = _seal_job(run_root, "job_codeql_analysis")
    _create_observations_sqlite(
        cq_att / "out" / "codeql_observations" / "codeql.sqlite",
        [
            (
                obs_archive,
                "cpp/path-injection",
                "Path traversal in open_bundle_entry",
                _obs_payload(
                    scanner="codeql",
                    rule_id="cpp/path-injection",
                    path="src/archive.cpp",
                    line=96,
                    severity="critical",
                    cwe="CWE-22",
                    procedure="open_bundle_entry",
                    message="Untrusted archive entry path reaches fopen after percent-decoding.",
                ),
            )
        ],
    )
    di_att = _seal_job(run_root, "job_dependency_intelligence")
    _create_observations_sqlite(
        di_att / "out" / "native_advisory_observations" / "advisory.sqlite",
        [
            (
                obs_sca,
                "CVE-2022-37434",
                "CVE-2022-37434",
                {
                    "advisory_id": "CVE-2022-37434",
                    "capability": "native_advisory_lookup",
                    "category": "vulnerability_matching",
                    "description": "zlib heap buffer overflow.",
                    "message": "CVE-2022-37434 affects zlib@1.2.11",
                    "rule_id": "CVE-2022-37434",
                    "severity": "CRITICAL",
                    "tool_id": "native-advisory-lookup",
                },
            )
        ],
    )
    _write_json(
        di_att / "out" / "sca_reachability" / "sca-reachability.json",
        {
            "advisories": [
                {
                    "advisory_id": "CVE-2022-37434",
                    "call_sites": [{"ffi_mechanism": "direct_include", "line": 9, "path": "src/auth.cpp", "symbol": "zlib.h"}],
                    "direct": True,
                    "package_name": "zlib",
                    "package_version": "1.2.11",
                    "reachability": "symbol_reachable",
                    "severity": "CRITICAL",
                }
            ]
        },
    )

    # Populate ISR:
    # - Club verification: claim_1 confirmed (? blind-only!), claim_2 contradicted (?), claim_3 confirmed (? blind-only!)
    # - ISR Blind Hunt: 2 hunt packages in hunt-packages.json:
    #   * hunt-pkg-1 reviewed with 2 settled claims:
    #     - hunt_claim_auth: verify_admin_digest CWE-287 confirmed (? blind-only AND matches Club claim_1 -> club_and_hunt_both!)
    #     - hunt_claim_arch: open_bundle_entry CWE-22 confirmed (? SAST-corroborated by CodeQL!)
    #   * hunt-pkg-2 unreviewed degraded package -> tracked as ? undetermined (degraded_unreviewed_package)
    isr_att = run_root / "jobs" / "job_inference_security_review" / "default" / "attempt_0001"
    _write_json(
        isr_att / "out" / "accepted_scope" / "accepted-scope.json",
        {"shards": [{"name": "analysis", "sha256": idx_sha, "shard_id": "clangd-symbols"}]},
    )

    club_vh = json.loads(
        (run_root / "jobs/job_independent_review_club/default/current/out/verifier_handoffs/verifier-handoffs.json").read_text("utf-8")
    )
    props = club_vh["propositions"]
    for idx_c, (cid_c, disp_c, rel_kind) in enumerate(
        [(claim_1, "confirmed", "supports"), (claim_2, "contradicted", "contradicts"), (claim_3, "confirmed", "supports")],
        start=1,
    ):
        _write_json(
            isr_att / "out" / "independent_club_verification" / "cells" / f"cell-icv-{idx_c}" / "attempt-1.json",
            {
                "cell_id": f"cell-icv-{idx_c}",
                "compact_result": {"claim": cid_c, "disposition": disp_c},
                "result": {" proposed_disposition": disp_c, "rationale": f"Club verifier {disp_c}."},
                "status": "succeeded",
                "turns": [{}, {}, {}],
            },
        )

    pv_items = [
        {
            "bounces_executed": 0,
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
            "idx": 0,
            "ind_gaps": [],
            "outcome_gaps": [],
            "proposition": props[0],
            "rel_gaps": [],
            "relations": [
                _rel_json(claim_1, sym_1, p_name, "supports", i_r)
                for i_r, p_name in enumerate(
                    ("affected_construct", "attacker_input_control", "source_to_sink_reachability", "missing_or_ineffective_guard", "security_impact"),
                    start=1,
                )
            ],
            "verifier_cell_id": "cell-icv-1",
            "verifier_independent": True,
            "verifier_receipt_ref": {"path": "jobs/job_inference_security_review/default/attempt_0001/out/independent_club_verification/cells/cell-icv-1/attempt-1.json"},
            "verifier_status": "succeeded",
            "verifier_worker_gap": None,
        },
        {
            "bounces_executed": 0,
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
            "idx": 1,
            "ind_gaps": [],
            "outcome_gaps": [],
            "proposition": props[1],
            "rel_gaps": [],
            "relations": [_rel_json(claim_2, sym_2, "attacker_input_control", "contradicts", 10)],
            "verifier_cell_id": "cell-icv-2",
            "verifier_independent": True,
            "verifier_receipt_ref": {"path": "jobs/job_inference_security_review/default/attempt_0001/out/independent_club_verification/cells/cell-icv-2/attempt-1.json"},
            "verifier_status": "succeeded",
            "verifier_worker_gap": None,
        },
        {
            "bounces_executed": 0,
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
            "idx": 2,
            "ind_gaps": [],
            "outcome_gaps": [],
            "proposition": props[2],
            "rel_gaps": [],
            "relations": [
                _rel_json(claim_3, sym_3, p_name, "supports", i_r)
                for i_r, p_name in enumerate(
                    ("affected_construct", "attacker_input_control", "source_to_sink_reachability", "missing_or_ineffective_guard", "security_impact"),
                    start=20,
                )
            ],
            "verifier_cell_id": "cell-icv-3",
            "verifier_independent": True,
            "verifier_receipt_ref": {"path": "jobs/job_inference_security_review/default/attempt_0001/out/independent_club_verification/cells/cell-icv-3/attempt-1.json"},
            "verifier_status": "succeeded",
            "verifier_worker_gap": None,
        },
    ]
    _write_json(
        isr_att / "out" / "independent_club_verification" / "preverified-propositions.json",
        {"all_board_entities": [sym_1, sym_2, sym_3], "items": pv_items, "warrants_enabled": False},
    )

    # Lead lane (1 package, 2 LLM turns) + Hunt lane (2 packages: 1 reviewed, 1 degraded unreviewed; 6 LLM turns)
    _write_json(
        isr_att / "out" / "review_packages" / "lead-packages.json",
        {"accepted_cwe_ids": ["CWE-22"], "packages": [{"basis": "lead-b1", "package_id": "finding_lead-1"}]},
    )
    _write_json(
        isr_att / "out" / "review_cells" / "lead-lane.json",
        {"capabilities": [{"cell_id": "cell-lead-red-1"}], "expected_cells": {"cell-lead-red-1": {}}, "lane": "lead", "proposals": {}},
    )
    _write_json(
        isr_att / "cells" / "cell-lead-red-1" / "attempt-1.json",
        {
            "cell_id": "cell-lead-red-1",
            "result": {
                "lead_accounting": [{"observation_id": obs_archive, "outcome": "no_proposal", "proposal_ids": [], "reason": "Guard blocks dotdot."}],
                "package": {"basis_sha256": "lead-b1"},
                "proposals": [],
                "schema": "appsec-review/red-discovery-result/1",
            },
            "status": "succeeded",
            "turns": [{}, {}],
        },
    )

    pkg1_rel = "jobs/job_inference_security_review/default/attempt_0001/out/review_packages/assembly/packages/hunt-pkg-1.json"
    pkg2_rel = "jobs/job_inference_security_review/default/attempt_0001/out/review_packages/assembly/packages/hunt-pkg-2.json"
    _write_json(
        run_root / pkg1_rel,
        {
            "campaign_area": {"area_id": "core-auth-archive", "functions": [{"line": 67, "name": "verify_admin_digest", "path": "src/auth.cpp"}]},
            "input_fingerprint": "hunt-fp-1",
            "package_id": "hunt-pkg-1",
        },
    )
    _write_json(
        run_root / pkg2_rel,
        {
            "campaign_area": {
                "area_id": "gameserver-udp",
                "functions": [{"line": 570, "name": "on_diag_console", "path": "gameserver/src/udp_server.cpp"}],
                "mission": "Inspect UDP diagnostic opcodes for missing authentication.",
            },
            "input_fingerprint": "hunt-fp-2",
            "package_id": "hunt-pkg-2",
        },
    )
    _write_json(
        isr_att / "out" / "review_packages" / "hunt-packages.json",
        {
            "accepted_cwe_ids": ["CWE-22", "CWE-287", "CWE-862"],
            "packages": [
                {"basis": "hunt-b1", "package_id": "hunt-pkg-1", "path": pkg1_rel},
                {"basis": "hunt-b2", "package_id": "hunt-pkg-2", "path": pkg2_rel},
            ],
        },
    )
    _write_json(
        isr_att / "teams" / "hunt_review" / "result.json",
        {
            "degraded_after_retry_fault": True,
            "gaps": [{"reason": "hunt_review.teams degraded to COMPLETED_WITH_GAPS after OOM"}],
            "terminal_status": "COMPLETED_WITH_GAPS",
        },
    )

    from appsec_review.review.claims import normalize_claim
    from appsec_review.review.models import Lane

    norm_auth = normalize_claim(
        lane=Lane.HUNT,
        package_id="hunt-pkg-1",
        affected_entities=[sym_1],
        weakness_cwe="CWE-287",
        security_predicate="authn_bypass",
        preconditions=[],
        statement="verify_admin_digest compares only strlen(supplied_hex) prefix bytes in src/auth.cpp:67.",
        accepted_cwe_ids={"CWE-22", "CWE-287"},
    )
    norm_arch = normalize_claim(
        lane=Lane.HUNT,
        package_id="hunt-pkg-1",
        affected_entities=[sym_4],
        weakness_cwe="CWE-22",
        security_predicate="path_traversal",
        preconditions=[],
        statement="open_bundle_entry decodes %2e%2e after lexical prefix check in src/archive.cpp:96.",
        accepted_cwe_ids={"CWE-22", "CWE-287"},
    )
    cid_hunt_auth = norm_auth.claim.claim_id
    cid_hunt_arch = norm_arch.claim.claim_id

    _write_json(
        isr_att / "cells" / "cell-hunt-red-1" / "attempt-1.json",
        {
            "cell_id": "cell-hunt-red-1",
            "result": {
                "package": {"basis_sha256": "hunt-b1", "package_id": "hunt-pkg-1"},
                "proposals": [
                    {
                        "affected_entities": [sym_1],
                        "attacker_entry": {"preconditions": []},
                        "evidence_ids": [sym_1],
                        "local_id": "h1",
                        "security_predicate": "authn_bypass",
                        "statement": norm_auth.claim.statement,
                        "weakness": {"id": "CWE-287"},
                    },
                    {
                        "affected_entities": [sym_4],
                        "attacker_entry": {"preconditions": []},
                        "evidence_ids": [sym_4],
                        "local_id": "h2",
                        "security_predicate": "path_traversal",
                        "statement": norm_arch.claim.statement,
                        "weakness": {"id": "CWE-22"},
                    },
                ],
                "round_id": "0",
                "schema": "appsec-review/red-discovery-result/1",
            },
            "status": "succeeded",
            "turns": [{}, {}],
        },
    )
    for idx_h, cid_h in enumerate((cid_hunt_auth, cid_hunt_arch), start=1):
        _write_json(
            isr_att / "teams" / "hunt_review" / "hunt-handoff-spool" / "settled_done" / f"0{idx_h}.json",
            {"payload": {"bounce_index": 0, "claim_id": cid_h, "kind": "settled", "package_id": "hunt-pkg-1", "stop_reason": "terminal_adjudication_row"}},
        )
        _write_json(
            isr_att / "cells" / f"cell-hunt-ver-{idx_h}" / "attempt-1.json",
            {
                "cell_id": f"cell-hunt-ver-{idx_h}",
                "compact_result": {"claim": cid_h, "disposition": "confirmed"},
                "result": {
                    "citations": {"affected_construct": [sym_1 if idx_h == 1 else sym_4]},
                    "claim_id": cid_h,
                    "proposed_disposition": "confirmed",
                    "rationale": "Confirmed by independent code trace.",
                    "schema": "appsec-review/verifier-result/1",
                },
                "status": "succeeded",
                "turns": [{}, {}],
            },
        )

    summary = refresh_run_issue_trackers(run_root, out_dir=out_dir)
    hb_sum = summary["trackers"]["hunt_and_blind"]
    assert hb_sum["available"] is True
    assert hb_sum["total"] == 6  # 3 Club + 2 ISR Hunt claims + 1 degraded unreviewed hunt package
    assert hb_sum["counts"] == {
        STATUS_REAL_ISSUE: 4,     # 2 Club + 2 ISR Hunt
        STATUS_NOT_AN_ISSUE: 1,   # 1 Club
        STATUS_UNDETERMINED: 1,   # 1 degraded unreviewed hunt package
    }
    # verify_admin_digest (Club + ISR) + update_motd (Club) = 3 blind-only real issues!
    # open_bundle_entry (ISR) = 1 SAST-corroborated real issue (CodeQL)!
    assert hb_sum["blind_only_real_issues"] == 3
    assert hb_sum["sast_corroborated_real_issues"] == 1
    assert hb_sum["club_and_hunt_both_real_issues"] == 1

    lanes = hb_sum["lanes"]
    assert lanes["sast_lead_review"]["total"] == 2
    assert lanes["sast_lead_review"]["llm_calls"] == 2
    assert lanes["independent_hunt_club"]["club_llm_calls"] == 4
    assert lanes["independent_hunt_club"]["verifier_llm_calls"] == 9
    assert lanes["independent_hunt_club"]["llm_calls"] == 13
    assert lanes["independent_hunt_club"]["precision_pct"] == 66.7
    assert lanes["isr_blind_hunt"]["claims_proposed"] == 2
    assert lanes["isr_blind_hunt"]["hunt_packages_total"] == 2
    assert lanes["isr_blind_hunt"]["hunt_packages_unreviewed"] == 1
    assert lanes["isr_blind_hunt"]["llm_calls"] == 6
    assert lanes["isr_blind_hunt"]["precision_pct"] == 100.0
    assert lanes["isr_blind_hunt"]["calls_per_real_issue"] == 3.0

    hb_html = (out_dir / HUNT_BLIND_HTML_NAME).read_text("utf-8")
    hb_json = json.loads((out_dir / HUNT_BLIND_JSON_NAME).read_text("utf-8"))
    assert hashlib.sha256(hb_html.encode("utf-8")).hexdigest() == hb_sum["html"]["sha256"]

    # Check concrete statement rendering, filter controls, SAST overlap, and cross-lane badge
    for ctrl in ('id="search"', 'id="status"', 'id="source"', 'id="lift"', 'id="area"', 'id="topic"', 'id="asvs"', 'id="reset"'):
        assert ctrl in hb_html
    assert "3-Lane Discovery &amp; Efficiency Scorecard" in hb_html
    assert "?? Blind-Only (0 SAST hits)" in hb_html
    assert "?? Also hit by SAST" in hb_html
    assert "?? Club + ISR Both" in hb_html
    assert "verify_admin_digest accepts truncated digest prefixes" in hb_html
    assert "Unreviewed degraded blind hunt package" in hb_html

    # Verify verify_admin_digest was NOT falsely marked SAST-corroborated despite SCA zlib.h in src/auth.cpp:9
    auth_rows = [r for r in hb_json["vulnerabilities"] if "verify_admin_digest" in (r.get("affected_symbols") or ())]
    assert len(auth_rows) == 2
    assert all(r["sast_overlap"] == "blind_only" for r in auth_rows)
    assert all(r["club_and_hunt_both"] is True for r in auth_rows)

    arch_rows = [r for r in hb_json["vulnerabilities"] if "open_bundle_entry" in (r.get("affected_symbols") or ())]
    assert len(arch_rows) == 1
    assert arch_rows[0]["sast_overlap"] == "sast_corroborated"
    assert arch_rows[0]["sast_tools"] == ["CodeQL"]

    # Determinism check
    det_1 = render_issue_tracker_artifacts(run_root, observed_at="2026-12-17T12:00:00+00:00")
    det_2 = render_issue_tracker_artifacts(run_root, observed_at="2026-12-17T12:00:00+00:00")
    assert det_1["files"][HUNT_BLIND_HTML_NAME] == det_2["files"][HUNT_BLIND_HTML_NAME]
    assert det_1["files"][HUNT_BLIND_JSON_NAME] == det_2["files"][HUNT_BLIND_JSON_NAME]


def test_poc_and_remediation_attachments_and_omitted_isolation_across_all_three_trackers(
    tmp_path: Path,
) -> None:
    run_root = tmp_path / "runs" / "2026-12-19-enrich"
    out_dir = tmp_path / "enrich-out"
    claim_1, _claim_2, claim_3 = _build_club_fixture(run_root)

    obs_sast_ver = "asr:tool_observation:" + "7" * 64
    obs_sast_omit = "asr:tool_observation:" + "8" * 64
    cid_sast_omit = "claim-" + "8" * 64
    cid_hunt_ver = "claim-" + "9" * 64

    ec_att = _seal_job(run_root, "job_evidence_collection")
    _create_observations_sqlite(
        ec_att / "out" / "static_tool_observations" / "sast.sqlite",
        [
            (
                obs_sast_ver,
                "cpp/auth-digest-prefix",
                "Auth digest prefix check",
                _obs_payload(
                    scanner="tool-semgrep",
                    rule_id="rules.appsec-review.review-signal.sink.cpp-auth-digest",
                    path="src/auth.cpp",
                    line=44,
                    severity="critical",
                    cwe="CWE-287",
                    message="Digest check uses truncated prefix.",
                ),
            ),
            (
                obs_sast_omit,
                "cpp/auth-role-bypass",
                "Auth role check",
                _obs_payload(
                    scanner="tool-semgrep",
                    rule_id="rules.appsec-review.review-signal.sink.cpp-auth-role",
                    path="src/auth.cpp",
                    line=120,
                    severity="high",
                    cwe="CWE-287",
                    message="Role header trusted without check.",
                ),
            ),
        ],
    )

    isr_att = _seal_job(run_root, "job_inference_security_review")
    _write_json(
        isr_att / "out" / "independent_club_verification" / "preverified-propositions.json",
        {
            "items": [
                {
                    "proposition_id": "prp_111111111111111111111111",
                    "claim_id": claim_1,
                    "state": "confirmed",
                    "deciding_row": "R1",
                    "finding_package_id": "finding-club-1",
                    "verifier_independent": True,
                    "resolved_relations": [_rel_json(claim_1, "asr:symbol:" + "1" * 64, "affected_construct", "direct", 1)],
                },
                {
                    "proposition_id": "prp_333333333333333333333333",
                    "claim_id": claim_3,
                    "state": "confirmed",
                    "deciding_row": "R1",
                    "finding_package_id": "finding-club-3",
                    "verifier_independent": True,
                    "resolved_relations": [_rel_json(claim_3, "asr:symbol:" + "3" * 64, "affected_construct", "direct", 3)],
                },
            ]
        },
    )
    _write_json(
        isr_att / "out" / "review_decisions" / "adjudications.json",
        {
            "adjudications": [
                {"claim_id": claim_1, "state": "confirmed", "deciding_row": "R1"},
                {"claim_id": claim_3, "state": "confirmed", "deciding_row": "R1"},
                {"claim_id": cid_sast_omit, "state": "confirmed", "deciding_row": "R1"},
                {"claim_id": cid_hunt_ver, "state": "confirmed", "deciding_row": "R1"},
            ]
        },
    )
    _write_json(
        isr_att / "out" / "scores_and_findings" / "sast-alert-accounting.json",
        {
            "eligible_total": 2,
            "complete_total": 2,
            "incomplete_total": 0,
            "alerts": [
                {"observation_id": obs_sast_ver, "disposition": "claim", "claim_ids": [claim_1], "finding_ids": ["finding-club-1"]},
                {"observation_id": obs_sast_omit, "disposition": "claim", "claim_ids": [cid_sast_omit], "finding_ids": ["finding-omit-8"]},
            ],
        },
    )
    _write_json(
        isr_att / "out" / "review_packages" / "hunt-packages.json",
        {"packages": [{"package_id": "hunt-pkg-9", "focus": "session_handler", "files": ["src/session.cpp"]}]},
    )
    _write_json(
        isr_att / "out" / "claim_ledger" / "projection.json",
        {
            "claims": [
                {
                    "claim_id": cid_hunt_ver,
                    "lane": "hunt",
                    "package_id": "hunt-pkg-9",
                    "cwe_id": "CWE-384",
                    "security_predicate": "session_fixation",
                    "statement": "Session ID reused across privilege boundary in src/session.cpp:30.",
                    "affected_entities": ["asr:symbol:" + "9" * 64],
                }
            ]
        },
    )
    _write_json(
        isr_att / "teams" / "hunt_review" / "hunt-handoff-spool" / "settled_done" / "01.json",
        {"payload": {"bounce_index": 0, "claim_id": cid_hunt_ver, "kind": "settled", "package_id": "hunt-pkg-9", "stop_reason": "terminal_adjudication_row"}},
    )
    _write_json(
        isr_att / "cells" / "cell-hunt-ver-9" / "attempt-1.json",
        {
            "cell_id": "cell-hunt-ver-9",
            "status": "succeeded",
            "turns": [{}],
            "compact_result": {"claim": cid_hunt_ver, "disposition": "confirmed"},
            "result": {
                "schema": "appsec-review/verifier-result/1",
                "claim_id": cid_hunt_ver,
                "proposed_disposition": "confirmed",
                "rationale": "Confirmed session fixation in src/session.cpp:30.",
            },
        },
    )

    # PoC generation: claim_1 & cid_hunt_ver compile_verified; claim_3 & cid_sast_omit in omitted_claims!
    poc_att = _seal_job(run_root, "job_poc_generation")
    for cid_ok, fn_name in ((claim_1, "poc_auth_digest.cpp"), (cid_hunt_ver, "poc_session.cpp")):
        cdir = poc_att / "out" / "poc_reproducers" / "candidates" / cid_ok
        cdir.mkdir(parents=True, exist_ok=True)
        (cdir / fn_name).write_text("int main() { /* poc harness */ return 0; }\n", encoding="utf-8")
        _write_json(
            cdir / "slim_reproducer.json",
            {
                "claim_id": cid_ok,
                "status": "compile_verified",
                "one_line_command": f"clang++ -fsyntax-only {fn_name}",
                "entrypoint": "main",
            },
        )
    _write_json(
        poc_att / "out" / "poc_generation_summary" / "poc-generation.json",
        {
            "schema": "appsec-review/poc-generation/2",
            "execution": "not_performed_by_policy",
            "execution_policy": "compile_only_no_exec",
            "runtime_verified": False,
            "candidates": [
                {"claim_id": claim_1, "status": "compile_verified"},
                {"claim_id": cid_hunt_ver, "status": "compile_verified"},
            ],
            "omitted_claims": [claim_3, cid_sast_omit],
        },
    )

    # Remediation planning & validation for claim_1 & cid_hunt_ver
    rp_att = _seal_job(run_root, "job_remediation_planning")
    rv_att = _seal_job(run_root, "job_remediation_validation")
    rp_items = []
    rv_items = []
    for idx, (cid_ok, fpkg_id, fpath) in enumerate(
        ((claim_1, "finding-club-1", "src/auth.cpp"), (cid_hunt_ver, "finding-hunt-9", "src/session.cpp"))
    ):
        f_ref = {"claim_id": cid_ok, "finding_package_id": fpkg_id, "sha256": f"{idx + 1:064x}"}
        pdir = rp_att / "out" / "remediation_proposals" / str(idx)
        src_txt = "bool check_digest(int len) {\n    return len > 0;\n}\n"
        old_s = "return len > 0;"
        new_s = "return len == 32;"
        b0 = src_txt.encode("utf-8").index(old_s.encode("utf-8"))
        b1 = b0 + len(old_s)
        _write_json(pdir / "patch.json", {"files": [{"path": fpath, "edits": [{"start": b0, "end": b1, "old": old_s, "new": new_s}]}]})
        _write_json(pdir / "source-context.json", {"files": [{"path": fpath, "text": src_txt}]})
        _write_json(
            pdir / "plan.json",
            {
                "finding": f_ref,
                "status": "proposal_generated",
                "violated_invariant": "Digest length must equal 32 bytes",
                "corrected_invariant": "Enforce exact 32-byte digest length",
                "patch": {"path": f"jobs/job_remediation_planning/default/attempt_0001/out/remediation_proposals/{idx}/patch.json", "sha256": "a" * 64},
                "provenance": {"source_context": {"path": f"jobs/job_remediation_planning/default/attempt_0001/out/remediation_proposals/{idx}/source-context.json", "sha256": "b" * 64}},
            },
        )
        rp_items.append({"finding": f_ref, "status": "proposal_generated"})

        vdir = rv_att / "out" / "remediation_validation_receipts" / str(idx)
        _write_json(vdir / "validation.json", {"finding": f_ref, "status": "build_checked", "reason": "Syntax build passed"})
        _write_json(vdir / "build-comparison.json", {"status": "passed", "reason": "baseline and patched syntax checks passed"})
        _write_json(
            vdir / "static-checks.json",
            {
                "patched": "passed",
                "static_patch_validation": {
                    "validation_tier": "static_checked",
                    "guard_pattern_detected": True,
                    "function_names_preserved": True,
                    "lexical_checks_passed": True,
                },
            },
        )
        _write_json(
            vdir / "semantic-review.json",
            {"assessment": {"decision": "supported", "reason": "Guard enforces exact digest length"}},
        )
        rv_items.append({"finding": f_ref, "status": "build_checked", "reason": "Syntax build passed"})

    _write_json(rp_att / "out" / "remediation_planning_summary" / "remediation-planning.json", {"items": rp_items})
    _write_json(rv_att / "out" / "remediation_validation_summary" / "remediation-validations.json", {"items": rv_items})

    refresh_run_issue_trackers(run_root, out_dir=out_dir, include_inflight=False)

    for html_name in (VERIFIER_LEADS_HTML_NAME, CRITICAL_SAST_HTML_NAME, HUNT_BLIND_HTML_NAME):
        html_txt = (out_dir / html_name).read_text("utf-8")
        assert "<details><summary>PoC reproducer" in html_txt, f"missing PoC details in {html_name}"
        assert "<details><summary>Remediation patch" in html_txt, f"missing remediation details in {html_name}"
        assert "clang++ -fsyntax-only" in html_txt
        assert "/* poc harness */" in html_txt
        assert "@@ -1,3 +1,3 @@" in html_txt
        assert "baseline and patched syntax checks passed" in html_txt
        assert "Semantic review:" in html_txt

    # Verify omitted_claims isolation across all 3 tracker JSONs (never inherits peer compile_verified!)
    ver_json = json.loads((out_dir / VERIFIER_LEADS_JSON_NAME).read_text("utf-8"))
    ver_by_cid = {r["claim_id"]: r for r in ver_json["leads"] if r.get("claim_id")}
    assert ver_by_cid[claim_1]["poc_status"] == "compile_verified"
    assert ver_by_cid[claim_3]["poc_omitted_by_budget"] is True
    assert ver_by_cid[claim_3]["poc_status"] is None

    sast_json = json.loads((out_dir / CRITICAL_SAST_JSON_NAME).read_text("utf-8"))
    sast_by_line = {r["line"]: r for r in sast_json["findings"]}
    assert sast_by_line[44]["poc_status"] == "compile_verified"
    assert sast_by_line[120]["poc_omitted_by_budget"] is True
    assert sast_by_line[120]["poc_status"] is None

    hb_json = json.loads((out_dir / HUNT_BLIND_JSON_NAME).read_text("utf-8"))
    hb_by_cid = {r["claim_id"]: r for r in hb_json["vulnerabilities"] if r.get("claim_id")}
    assert hb_by_cid[cid_hunt_ver]["poc_status"] == "compile_verified"
    assert hb_by_cid[claim_3]["poc_omitted_by_budget"] is True
    assert hb_by_cid[claim_3]["poc_status"] is None


def test_sast_reviewed_no_claim_r5_insufficient_evidence_sarif_link_strip_and_epoch_timestamp(
    tmp_path: Path,
) -> None:
    run_root = tmp_path / "runs" / "2026-12-19-sast-r5"
    out_dir = tmp_path / "sast-r5-out"
    _write_json(
        run_root / "run.json",
        {"profile": "prod", "run_id": "2026-12-19-sast-r5", "schema": "appsec-review/run-metadata/1"},
    )

    obs_refuted = "asr:tool_observation:" + "a" * 64
    obs_r5_insuff = "asr:tool_observation:" + "b" * 64
    cid_r5 = "claim-" + "b" * 64

    ec_att = _seal_job(run_root, "job_evidence_collection")
    _create_observations_sqlite(
        ec_att / "out" / "static_tool_observations" / "sast.sqlite",
        [
            (
                obs_refuted,
                "cpp/format-string",
                "Format string alert",
                _obs_payload(
                    scanner="codeql",
                    rule_id="cpp/tainted-format-string",
                    path="src/log.cpp",
                    line=33,
                    severity="critical",
                    cwe="CWE-134",
                    message="Tainted input from [argv](2) reaches format parameter of [printf](1).",
                ),
            ),
            (
                obs_r5_insuff,
                "cpp/cmd-exec",
                "Command exec alert",
                _obs_payload(
                    scanner="tool-semgrep",
                    rule_id="rules.appsec-review.review-signal.sink.cpp-command-exec",
                    path="src/exec.cpp",
                    line=77,
                    severity="high",
                    cwe="CWE-78",
                    message="Unverified command sink in [popen](1).",
                ),
            ),
        ],
    )

    isr_att = _seal_job(run_root, "job_inference_security_review")
    # Pre-R5 cell verifier confirmed cid_r5 as real_issue, but R5 adjudication overrides to insufficient_evidence!
    _write_json(
        isr_att / "cells" / "cell-ver-r5" / "attempt-1.json",
        {
            "cell_id": "cell-ver-r5",
            "status": "succeeded",
            "turns": [{}],
            "compact_result": {"claim": cid_r5, "disposition": "confirmed"},
            "result": {
                "schema": "appsec-review/verifier-result/1",
                "claim_id": cid_r5,
                "proposed_disposition": "confirmed",
                "rationale": "Pre-R5 verifier thought sink was reachable.",
            },
        },
    )
    _write_json(
        isr_att / "out" / "review_decisions" / "adjudications.json",
        {
            "adjudications": [
                {
                    "claim_id": cid_r5,
                    "state": "insufficient_evidence",
                    "deciding_row": "R5",
                }
            ]
        },
    )
    _write_json(
        isr_att / "out" / "scores_and_findings" / "sast-alert-accounting.json",
        {
            "eligible_total": 2,
            "complete_total": 1,
            "incomplete_total": 1,
            "alerts": [
                {
                    "observation_id": obs_refuted,
                    "disposition": "reviewed_no_claim",
                    "suppression_or_rationale": "reviewed_by_red_cells_no_claim",
                },
                {
                    "observation_id": obs_r5_insuff,
                    "disposition": "incomplete:claim_unresolved",
                    "claim_ids": [cid_r5],
                },
            ],
        },
    )

    summary = refresh_run_issue_trackers(
        run_root,
        out_dir=out_dir,
        include_inflight=False,
        observed_at="1970-01-01T00:00:00+00:00",
    )
    assert summary["observed_at"] == "2026-12-17T12:00:00+00:00"
    assert not summary["observed_at"].startswith("1970-01-01")

    sast_counts = summary["trackers"]["critical_sast"]["counts"]
    assert sast_counts == {
        STATUS_REAL_ISSUE: 0,
        STATUS_NOT_AN_ISSUE: 1,
        STATUS_UNDETERMINED: 1,
    }

    sast_html = (out_dir / CRITICAL_SAST_HTML_NAME).read_text("utf-8")
    assert "1970-01-01" not in sast_html
    assert "[printf](1)" not in sast_html
    assert "[argv](2)" not in sast_html
    assert "[popen](1)" not in sast_html
    assert "Tainted input from argv reaches format parameter of printf." in sast_html


def test_a_lead_that_the_filter_set_aside_is_undetermined_and_named_as_such(tmp_path: Path) -> None:
    from appsec_review.reporting.suite import extract_findings_bundle

    run_root = tmp_path / "runs" / "2026-12-19-set-aside"
    _write_json(run_root / "run.json", {
        "profile": "prod", "run_id": run_root.name, "schema": "appsec-review/run-metadata/1"})
    leads = {"asr:tool_observation:" + digit * 64: (outcome, line) for digit, outcome, line in (
        ("a", "below_severity", 33), ("b", "not_reachable", 44), ("c", "set_aside_by_model", 55))}
    _create_observations_sqlite(
        _seal_job(run_root, "job_evidence_collection") / "out" / "static_tool_observations" / "sast.sqlite",
        [(lead, "cpp/format-string", "Format string alert", _obs_payload(
            scanner="codeql", rule_id="cpp/tainted-format-string", path=f"src/log{line}.cpp", line=line,
            severity="critical", cwe="CWE-134", message="Tainted format string.",
        )) for lead, (_outcome, line) in leads.items()])
    _write_json(
        _seal_job(run_root, "job_inference_security_review") / "out/scores_and_findings/sast-alert-accounting.json",
        {"eligible_total": 3, "complete_total": 0, "incomplete_total": 0, "set_aside_total": 3, "alerts": [
            {"observation_id": lead, "disposition": f"set_aside:{outcome}", "suppression_or_rationale": "set aside"}
            for lead, (outcome, _line) in leads.items()]})

    summary = refresh_run_issue_trackers(run_root, out_dir=tmp_path / "out", include_inflight=False)
    assert summary["trackers"]["critical_sast"]["counts"] == {
        STATUS_REAL_ISSUE: 0, STATUS_NOT_AN_ISSUE: 0, STATUS_UNDETERMINED: 3}
    rows = json.loads((tmp_path / "out" / CRITICAL_SAST_JSON_NAME).read_text("utf-8"))
    bundle = extract_findings_bundle(run_root, trackers={"critical_sast": rows})
    assert {row["line"]: (row["triage_status"], row["triage_label"]) for row in bundle["findings"]} == {
        33: ("unclear", "Unclear: not vetted"), 44: ("unclear", "Unclear: not reachable"),
        55: ("unclear", "Unclear: no input path found (model-judged)")}


def _gate_run(run_root: Path, leads: dict[str, dict[str, Any]]) -> Path:
    """A running review with one scanner lead per name, each in its own file. Returns its attempt, which isn't sealed."""
    _write_json(run_root / "run.json", {"profile": "prod", "run_id": run_root.name, "schema": "appsec-review/run-metadata/1"})
    _create_observations_sqlite(
        _seal_job(run_root, "job_evidence_collection") / "out" / "static_tool_observations" / "sast.sqlite",
        [(lead_id(name), "alert", "An alert", _obs_payload(**{
            "scanner": "codeql", "rule_id": "cpp/some-rule", "path": f"src/{name}.c", "line": 3, "severity": "high",
            "message": f"{name} alert", **lead})) for name, lead in leads.items()])
    attempt = run_root / "jobs" / "job_inference_security_review" / "default" / "attempt_0001"
    attempt.mkdir(parents=True)
    return attempt


def _write_gate(attempt: Path, records: list[IssueRecord]) -> None:
    writer = IssueGateWriter(attempt, "lead")
    for record in records:
        writer.add(record, LEAD_SCOPE)


def _gated(name: str, rating: Rating, reachability: Reachability | None = REACHABLE,
           vetting: VettingSettings = HIGH_AND_ABOVE) -> IssueRecord:
    return decide(
        issue_id=lead_id(name), lane="lead", package_id="", weaknesses=(), statement=f"{name} alert",
        locations=({"path": f"src/{name}.c", "start_line": 3},), rating=rating, reachability=reachability,
        tools=("codeql",), vetting=vetting)


def _write_triage(attempt: Path, leads: list[dict[str, Any]], rule_table: dict[str, str] | None = None) -> None:
    _write_json(attempt / "out" / "lead_triage" / "lead-triage.json", {
        "deterministic": [{"lead_id": lead_id(name), "value": value} for name, value in (rule_table or {}).items()],
        "leads": [], "first_check": {"leads": leads}})


def _first_checked(name: str, state: str, reason: str, severity: str | None = None) -> dict[str, Any]:
    return {"lead_id": lead_id(name), "state": state, "reason": reason, "gap": None, "score": {
        "status": "scored" if severity else "invalid", "severity_floor": severity, "severity_ceiling": severity,
        "model": "cheap-model", "reason": reason, "lines": [], "basis": "model", "cause": None}}


def _sast_rows(run_root: Path, out_dir: Path, **options: Any) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    """The rows by the name of their first file, and the summary."""
    refresh_run_issue_trackers(run_root, out_dir=out_dir, **options)
    tracker = json.loads((out_dir / CRITICAL_SAST_JSON_NAME).read_text("utf-8"))
    return {Path(row["path"]).stem: row for row in tracker["findings"]}, tracker["summary"]


def test_the_lead_gate_decides_severity_and_standing_while_the_review_runs(tmp_path: Path) -> None:
    run_root = tmp_path / "runs" / "2026-12-20-gate"
    high = Rating("high", "high", "cheap-model", "An attacker sets the length.")
    attempt = _gate_run(run_root, {
        "passed": {"severity": "low"}, "style": {"scanner": "clang-tidy", "rule_id": "bugprone-x", "severity": "low"},
        "range": {"severity": "medium"}, "lower": {}, "unscored": {}, "unreachable": {}, "routeless": {},
        "unbuilt": {}, "factless": {}, "unparsed": {}})
    _write_gate(attempt, [
        _gated("passed", high), _gated("style", high), _gated("range", Rating("medium", "critical", reason="Depends.")),
        _gated("lower", Rating("low", "medium", reason="Only a log line.")), _gated("unscored", Rating(), None),
        _gated("unreachable", high, NOT_REACHABLE), _gated("routeless", high, NO_ROUTE_FOUND),
        _gated("unbuilt", high, FILE_NOT_BUILT), _gated("factless", high, MISSING_FACT),
        _gated("unparsed", high, FILE_NOT_PARSED)])
    _write_triage(attempt, [], {name: "low" for name in ("passed", "style", "range", "unbuilt")})

    rows, summary = _sast_rows(run_root, tmp_path / "out")

    assert {row["status"] for row in rows.values()} == {STATUS_UNDETERMINED}
    assert {name: (row["severity"], row["live_stage"]) for name, row in rows.items()} == {
        "passed": ("high", "in_review_queue"), "style": ("high", "in_review_queue"),
        "range": ("critical", "in_review_queue"), "unscored": ("high", "set_aside:not_scored"),
        "unreachable": ("high", "set_aside:not_reachable"), "routeless": ("high", "set_aside:no_route_found"),
        "unbuilt": ("high", "set_aside:file_not_built"), "factless": ("high", "set_aside:missing_fact"),
        "unparsed": ("high", "set_aside:file_not_parsed")}
    assert summary["not_listed_rated_lower"] == 1
    assert rows["passed"]["rationale"] == "Under review: passed the lead gate. Rated high. An attacker sets the length."
    assert rows["unreachable"]["rationale"].startswith("Set aside by the lead gate: not reachable.")
    for name in ("unscored", "routeless", "unbuilt", "factless", "unparsed"):
        assert rows[name]["rationale"].startswith("Not vetted, held by the lead gate: "), name


def test_a_lead_that_the_first_check_left_out_is_named_as_set_aside_with_its_reason(tmp_path: Path) -> None:
    run_root = tmp_path / "runs" / "2026-12-20-first-check"
    attempt = _gate_run(run_root, dict.fromkeys(("unreal", "harmless", "undecided", "below", "unnoticed"), {}))
    _write_triage(attempt, [
        _first_checked("unreal", "does_not_look_real", "The length is checked first."),
        _first_checked("harmless", "true_but_harmless_not_admitted", "It only affects a log line.", "high"),
        _first_checked("undecided", "undecided_not_admitted", "The caller is not shown."),
        _first_checked("below", "rated_below_vetting", "Needs an administrator.", "high")])

    rows, _summary = _sast_rows(run_root, tmp_path / "out")

    assert {name: (row["status"], row["live_stage"], row["rationale"]) for name, row in rows.items()} == {
        "unreal": (STATUS_UNDETERMINED, "incomplete:first_check_does_not_look_real",
                   "Set aside: to the first check it does not look real. Not rated. The length is checked first."),
        "harmless": (STATUS_UNDETERMINED, "incomplete:first_check_true_but_harmless",
                     "Set aside: to the first check it is true but harmless. Rated high. It only affects a log line."),
        "undecided": (STATUS_UNDETERMINED, "incomplete:first_check_undecided",
                      "Not vetted: to the first check it stayed undecided. Not rated. The caller is not shown."),
        "below": (STATUS_UNDETERMINED, "set_aside:below_severity",
                  "Set aside, not vetted: rated below the severities that are vetted. Rated high. Needs an administrator."),
        "unnoticed": (STATUS_UNDETERMINED, "in_review_queue", None)}


def test_gate_rows_of_an_unsealed_attempt_count_without_their_torn_last_line(tmp_path: Path) -> None:
    run_root = tmp_path / "runs" / "2026-12-20-torn"
    attempt = _gate_run(run_root, {"seen": {"severity": "low"}, "torn": {"severity": "low"}, "broken": {}})
    _write_gate(attempt, [_gated("seen", Rating("high", "high")), _gated("unlisted", Rating("critical", "critical"))])
    with lead_rows_file(attempt).open("ab") as stream:
        stream.write(json.dumps({"issue_id": lead_id("broken"), "outcome": "passed"}).encode() + b"\n")
        stream.write(canonical_json(_gated("torn", Rating("high", "high")).view())[:-20])

    rows, _summary = _sast_rows(run_root, tmp_path / "out")
    assert {name: (row["severity"], row["live_stage"]) for name, row in rows.items()} == {
        "seen": ("high", "in_review_queue"), "unlisted": ("critical", "in_review_queue"),
        "broken": ("high", "in_review_queue")}
    assert rows["broken"]["rationale"] == "Not vetted: the lead gate's row can't be read."
    assert rows["unlisted"]["tools"] == ["CodeQL"]

    sealed, _summary = _sast_rows(run_root, tmp_path / "sealed", include_inflight=False)
    assert {name: (row["live_stage"], row["rationale"]) for name, row in sealed.items()} == {
        "broken": ("queued_for_isr", None)}


def test_only_the_account_of_the_finished_review_replaces_what_the_gate_said(tmp_path: Path) -> None:
    run_root = tmp_path / "runs" / "2026-12-20-account"
    attempt = _gate_run(run_root, {"first": {}, "second": {}})
    _write_gate(attempt, [_gated("first", Rating("critical", "critical")), _gated("second", Rating("low", "low"))])
    account = {"alerts": [{"observation_id": lead_id(name), "effective_severity": severity, "disposition": disposition,
                           "admitted": True, "path": f"src/{name}.c", "start_line": 3}
                          for name, severity, disposition in (("first", "low", "incomplete:cell_blocked"),
                                                              ("second", "high", "reviewed_no_claim"))]}
    _write_json(attempt / "out/review_packages/sast-alert-accounting-initial.json", account)
    rows, _summary = _sast_rows(run_root, tmp_path / "before")
    assert {name: (row["severity"], row["status"]) for name, row in rows.items()} == {"first": ("critical", STATUS_UNDETERMINED)}

    _write_json(attempt / "out/scores_and_findings/sast-alert-accounting.json", account)
    rows, summary = _sast_rows(run_root, tmp_path / "after")
    assert {name: (row["severity"], row["status"]) for name, row in rows.items()} == {"second": ("high", STATUS_NOT_AN_ISSUE)}
    assert summary["not_listed_rated_lower"] == 0


@pytest.mark.parametrize(("other", "stage"), [
    ("passed", "in_review_queue"), ("held", "set_aside:no_route_found"), ("unknown", "in_review_queue")])
def test_a_row_of_several_leads_stays_as_open_as_its_most_open_lead(tmp_path: Path, other: str, stage: str) -> None:
    run_root = tmp_path / "runs" / "2026-12-20-merged"
    place = {"path": "src/one.c", "cwe": "CWE-787"}
    attempt = _gate_run(run_root, {"aside": place, other: {**place, "scanner": "semgrep"}})
    high = Rating("high", "high")
    _write_gate(attempt, [_gated("aside", high, NO_PATH_BY_MODEL)] + (
        [] if other == "unknown" else [_gated(other, high, REACHABLE if other == "passed" else NO_ROUTE_FOUND)]))

    rows, _summary = _sast_rows(run_root, tmp_path / "out")
    assert len(rows["one"]["observation_ids"]) == 2
    assert (rows["one"]["status"], rows["one"]["live_stage"]) == (STATUS_UNDETERMINED, stage)


def test_an_advisory_says_that_the_gate_set_its_lead_aside(tmp_path: Path) -> None:
    run_root = tmp_path / "runs" / "2026-12-20-advisory"
    attempt = _gate_run(run_root, {"library": {
        "scanner": "grype", "rule_id": "CVE-2026-0001", "category": "dependency_advisory", "severity": "high"}})
    _write_json(_seal_job(run_root, "job_dependency_intelligence") / "out/sca_reachability/sca-reachability.json", {
        "advisories": [{"advisory_id": "CVE-2026-0001", "severity": "high", "reachability": "direct_include",
                        "direct": True, "package_name": "somelib", "package_version": "1.0"}]})
    _write_gate(attempt, [_gated("library", Rating("low", "low", reason="The function is never called."))])

    refresh_run_issue_trackers(run_root, out_dir=tmp_path / "out")
    row, = json.loads((tmp_path / "out" / CRITICAL_SAST_JSON_NAME).read_text("utf-8"))["findings"]
    assert (row["severity"], row["live_stage"]) == ("high", "set_aside:below_severity")
    assert row["rationale"].endswith("Rated low. The function is never called.")


def _club_answers(run_root: Path, dispositions: list[str | None], decisions: dict[str, Any] | None) -> None:
    """Give the fixture's propositions these answers of Blue; ``decisions`` is what the club's issue gate published."""
    path = run_root / "jobs/job_independent_review_club/default/current/out/verifier_handoffs/verifier-handoffs.json"
    handoffs = json.loads(path.read_text("utf-8"))
    for proposition, disposition in zip(handoffs["propositions"], dispositions, strict=True):
        proposition["blue_disposition"] = disposition
    if decisions is not None:
        handoffs["issue_decisions"] = decisions
    _write_json(path, handoffs)


def _club_trackers(run_root: Path, out_dir: Path) -> tuple[dict[str, Any], dict[str, Any], str]:
    refresh_run_issue_trackers(run_root, out_dir=out_dir)
    leads, hunt = (json.loads((out_dir / name).read_text("utf-8")) for name in (VERIFIER_LEADS_JSON_NAME, HUNT_BLIND_JSON_NAME))
    return leads, hunt, (out_dir / VERIFIER_LEADS_HTML_NAME).read_text("utf-8")


def test_a_club_lead_without_a_challenge_never_looks_as_if_blue_had_checked_it(tmp_path: Path) -> None:
    run_root = tmp_path / "runs" / "2026-12-17-test"
    claims = _build_club_fixture(run_root)
    not_vetted = {"outcome": "below_severity", "label": "not vetted", "rating": None, "reachability": None}
    _club_answers(run_root, [None, "unresolved", None], {"prp_111111111111111111111111": not_vetted})

    leads, hunt, html = _club_trackers(run_root, tmp_path / "out")

    expected = {claims[0]: "Not challenged (not vetted)", claims[1]: "Unresolved",
                claims[2]: "Not challenged (no challenge recorded)"}
    assert {row["claim_id"]: row["club_challenge"] for row in leads["leads"]} == expected
    assert {key: leads["summary"][key] for key in (
        "narrowed_by_challenger", "unresolved_by_challenger", "not_challenged", "set_aside_before_verification")} == {
        "narrowed_by_challenger": 0, "unresolved_by_challenger": 1, "not_challenged": 2, "set_aside_before_verification": 0}
    assert {row["claim_id"]: (row["blue_challenge"], row["blue_stance"]) for row in hunt["vulnerabilities"]} == {
        claims[0]: (expected[claims[0]], None), claims[1]: ("Unresolved", "unresolved"), claims[2]: (expected[claims[2]], None)}
    assert "<strong>0 / 1 / 2</strong>narrowed / unresolved / no challenge" in html
    assert "<h1>3 leads sent to verification</h1>" in html


def test_a_club_lead_that_the_review_job_set_aside_is_not_shown_as_sent_to_the_verifier(tmp_path: Path) -> None:
    from appsec_review.reporting.suite import extract_findings_bundle

    run_root = tmp_path / "runs" / "2026-12-17-test"
    claims = _build_club_fixture(run_root)
    missing_fact = {"outcome": "missing_fact", "label": "no route found, not ruled out (missing fact)", "rating": None, "reachability": None}
    _club_answers(run_root, [None, "narrows", "unresolved"], {"prp_111111111111111111111111": missing_fact})
    _write_json(
        _seal_job(run_root, "job_inference_security_review") / "out/independent_club_verification/preverified-propositions.json",
        {"items": [], "all_board_entities": [], "warrants_enabled": False, "set_aside": [
            {"idx": 0, "proposition_id": "prp_111111111111111111111111", "claim_id": claims[0], "area_id": "area:auth",
             "cwe_id": "CWE-287", "security_predicate": "authn_bypass", **missing_fact}]})

    leads, hunt, html = _club_trackers(run_root, tmp_path / "out")

    assert {row["claim_id"]: row["live_stage"] for row in leads["leads"]} == {
        claims[0]: "set_aside:missing_fact", claims[1]: "queued_for_verification", claims[2]: "queued_for_verification"}
    assert leads["summary"]["set_aside_before_verification"] == 1
    assert "<h1>3 club leads, 2 sent to verification</h1>" in html
    assert "The issue gate set 1 of them aside, the independent verifier got 2." in html
    assert {row["claim_id"]: row["settled_tickets"] for row in hunt["vulnerabilities"]} == dict.fromkeys(claims, 0)

    bundle = extract_findings_bundle(run_root, trackers={"verifier_leads": leads, "hunt_and_blind": hunt})
    assert {row["claim_id"]: row["triage_label"] for row in bundle["findings"]} == {
        claims[0]: "Unclear: no route found, not ruled out (missing fact)", claims[1]: "Unclear", claims[2]: "Unclear"}


def test_a_club_lead_that_says_the_same_as_another_names_the_one_that_is_checked(tmp_path: Path) -> None:
    from appsec_review.reporting.suite import extract_findings_bundle

    run_root = tmp_path / "runs" / "2026-12-17-test"
    claims = _build_club_fixture(run_root)
    path = run_root / "jobs/job_independent_review_club/default/current/out/verifier_handoffs/verifier-handoffs.json"
    ids = [row["proposition_id"] for row in json.loads(path.read_text("utf-8"))["propositions"]]
    _write_json(
        _seal_job(run_root, "job_inference_security_review") / "out/independent_club_verification/preverified-propositions.json",
        {"items": [], "all_board_entities": [], "warrants_enabled": False, "set_aside": [
            {"idx": 0, "proposition_id": ids[0], "claim_id": claims[0], "outcome": "same_claim_as_another",
             "label": "says the same", "represented_by": ids[1]}]})

    leads, hunt, html = _club_trackers(run_root, tmp_path / "out")

    rows = {row["claim_id"]: row for row in leads["leads"]}
    assert rows[claims[0]]["represented_by"]["proposition_id"] == ids[1] and rows[claims[0]]["stands_for"] == []
    assert [row["proposition_id"] for row in rows[claims[1]]["stands_for"]] == [ids[0]]
    assert leads["summary"]["same_claim_as_another"] == 1
    assert ("The issue gate set 0 of them aside, 1 more say the same as another one, the independent verifier got 2." in html)
    assert html.count('class="same-claim"') == 2

    bundle = extract_findings_bundle(run_root, trackers={"verifier_leads": leads, "hunt_and_blind": hunt})
    assert {row["claim_id"]: row["triage_label"] for row in bundle["findings"]}[claims[0]] == (
        "Unclear: not verified by itself, it says the same as another claim")


def test_a_club_lead_left_out_by_the_settings_is_shown_as_not_verified(tmp_path: Path) -> None:
    from appsec_review.reporting.suite import extract_findings_bundle

    run_root = tmp_path / "runs" / "2026-12-17-test"
    claims = _build_club_fixture(run_root)
    path = run_root / "jobs/job_independent_review_club/default/current/out/verifier_handoffs/verifier-handoffs.json"
    ids = [row["proposition_id"] for row in json.loads(path.read_text("utf-8"))["propositions"]]
    _write_json(
        _seal_job(run_root, "job_inference_security_review") / "out/independent_club_verification/preverified-propositions.json",
        {"items": [], "all_board_entities": [], "warrants_enabled": False, "set_aside": [
            {"idx": 0, "proposition_id": ids[0], "claim_id": claims[0], "outcome": "not_verified_by_choice"}]})

    leads, hunt, html = _club_trackers(run_root, tmp_path / "out")

    assert leads["summary"]["not_verified_by_choice"] == 1
    assert ("The issue gate set 0 of them aside, 1 more are not verified because the settings of the review left them out, "
            "the independent verifier got 2." in html)
    bundle = extract_findings_bundle(run_root, trackers={"verifier_leads": leads, "hunt_and_blind": hunt})
    assert {row["claim_id"]: row["triage_label"] for row in bundle["findings"]}[claims[0]] == (
        "Unclear: not verified, left out by the settings of this review")


def _link_first_two(run_root: Path) -> list[dict[str, Any]]:
    """Make the fixture's first two propositions statements about one place."""
    path = run_root / "jobs/job_independent_review_club/default/current/out/verifier_handoffs/verifier-handoffs.json"
    handoffs = json.loads(path.read_text("utf-8"))
    one, other, _third = handoffs["propositions"]
    one["same_place_as"], other["same_place_as"] = [other["proposition_id"]], [one["proposition_id"]]
    _write_json(path, handoffs)
    return handoffs["propositions"]


def _checked(idx: int, prop: dict[str, Any], real: bool) -> dict[str, Any]:
    """The review job's record of a proposition that its verifier confirmed or refuted."""
    entity, = prop["affected_entities"]
    predicates = ("affected_construct", "attacker_input_control", "source_to_sink_reachability", "missing_or_ineffective_guard",
                  "security_impact")
    return {
        "idx": idx, "proposition": prop, "granted_entities": [entity], "ind_gaps": [], "outcome_gaps": [], "rel_gaps": [],
        "claim": {
            "affected_entities": [entity], "claim_id": prop["claim_id"], "duplicate_of": None, "lane": "hunt",
            "origin_cell_ids": [], "package_id": f"independent_club:{prop['proposition_id']}", "preconditions": [],
            "schema": "appsec-review/claim/1", "security_predicate": prop["security_predicate"], "state": "proposed",
            "statement": prop["neutral_predicate"], "weakness_cwe": prop["cwe_id"]},
        "relations": [_rel_json(prop["claim_id"], entity, predicate, "supports" if real else "contradicts", 10 * idx + number)
                      for number, predicate in enumerate(predicates if real else predicates[1:2], start=1)],
        "verifier_cell_id": f"cell-{idx}", "verifier_independent": True, "verifier_status": "succeeded",
        "verifier_worker_gap": None, "bounces_executed": 0}


@pytest.mark.parametrize("real", [0, 1], ids=["first_is_real", "second_is_real"])
def test_statements_about_one_place_are_shown_together_and_each_with_its_own_verdict(tmp_path: Path, real: int) -> None:
    run_root = tmp_path / "runs" / "2026-12-17-test"
    claims = _build_club_fixture(run_root)
    props = _link_first_two(run_root)
    _write_json(
        _seal_job(run_root, "job_inference_security_review") / "out/independent_club_verification/preverified-propositions.json",
        {"items": [_checked(idx, prop, idx == real) for idx, prop in enumerate(props[:2])],
         "all_board_entities": [prop["affected_entities"][0] for prop in props], "warrants_enabled": False})

    leads, _hunt, html = _club_trackers(run_root, tmp_path / "out")

    rows = {row["claim_id"]: row for row in leads["leads"]}
    verdicts = {claims[real]: STATUS_REAL_ISSUE, claims[1 - real]: STATUS_NOT_AN_ISSUE, claims[2]: STATUS_UNDETERMINED}
    assert {claim: row["status"] for claim, row in rows.items()} == verdicts
    assert {claim: [(other["proposition_id"], other["status"]) for other in row["same_place_as"]] for claim, row in rows.items()} == {
        claims[0]: [(props[1]["proposition_id"], verdicts[claims[1]])],
        claims[1]: [(props[0]["proposition_id"], verdicts[claims[0]])], claims[2]: []}
    for number, other in ((1, 2), (2, 1)):
        row_html = html.split(f'<tr id="lead-{number}"')[1].split("</tr>")[0]
        verdict = rows[claims[other - 1]]["status_label"]
        assert f'Same place and weakness type as <a href="#lead-{other}">lead {other}</a> ({verdict}).' in row_html
    assert {name: leads["summary"][name] for name in ("total_leads", "places", "real_issue", "places_real_issue")} == {
        "total_leads": 3, "places": 2, "real_issue": 1, "places_real_issue": 1}
    assert "The 3 are statements about 2 places." in html


def test_a_club_lead_names_the_claim_that_a_lane_has_about_its_place(tmp_path: Path) -> None:
    run_root = tmp_path / "runs" / "2026-12-17-test"
    claims = _build_club_fixture(run_root)
    props = _link_first_two(run_root)
    named = [{"claim_id": claims[0], "lanes": ["lead"]}]
    out = _seal_job(run_root, "job_inference_security_review") / "out/independent_club_verification"
    _write_json(out / "report.json", {
        "propositions": [
            {"proposition_id": props[0]["proposition_id"], "claim_id": claims[0], "state": "confirmed", "overlapping_lanes": ["lead"]},
            {"proposition_id": props[1]["proposition_id"], "claim_id": claims[1], "state": "contradicted",
             "same_place_lane_claims": named}],
        "not_vetted": [{"proposition_id": props[2]["proposition_id"], "claim_id": claims[2], "outcome": "below_severity"}]})

    leads, _hunt, html = _club_trackers(run_root, tmp_path / "out")

    rows = {row["claim_id"]: row for row in leads["leads"]}
    assert {claim: row["same_place_lane_claims"] for claim, row in rows.items()} == {claims[0]: [], claims[1]: named, claims[2]: []}
    row_html = html.split('<tr id="lead-2"')[1].split("</tr>")[0]
    assert (f'Same place and weakness type as <a href="#lead-1">lead 1</a> ({rows[claims[0]]["status_label"]}), '
            f"claim <code>{claims[0]}</code> of the review lanes (lead). Each was checked by itself.") in row_html
    assert html.count("of the review lanes") == 1
    assert (leads["summary"]["total_leads"], leads["summary"]["places"]) == (3, 2)


def test_a_club_lead_has_the_claim_id_that_the_review_gave_it(tmp_path: Path) -> None:
    run_root = tmp_path / "runs" / "2026-12-17-test"
    claims = _build_club_fixture(run_root)
    props = _link_first_two(run_root)
    given = ["claim-" + "9" * 64, claims[1], "claim-" + "8" * 64]              # the club's own ids belong to claims of a lane
    _write_json(_seal_job(run_root, "job_inference_security_review") / "out/independent_club_verification/report.json", {
        "propositions": [{"proposition_id": prop["proposition_id"], "claim_id": claim_id, "state": "confirmed"}
                         for prop, claim_id in zip(props, given, strict=True)][:2],
        "not_vetted": [{"proposition_id": props[2]["proposition_id"], "claim_id": given[2], "outcome": "below_severity"}]})

    leads, _hunt, _html = _club_trackers(run_root, tmp_path / "out")

    assert {row["claim_id"]: row["status"] for row in leads["leads"]} == {
        given[0]: STATUS_REAL_ISSUE, given[1]: STATUS_REAL_ISSUE, given[2]: STATUS_UNDETERMINED}


def test_two_confirmed_statements_about_one_place_count_as_one_place(tmp_path: Path) -> None:
    run_root = tmp_path / "runs" / "2026-12-17-test"
    _build_club_fixture(run_root)
    props = _link_first_two(run_root)
    _write_json(
        _seal_job(run_root, "job_inference_security_review") / "out/independent_club_verification/preverified-propositions.json",
        {"items": [_checked(idx, prop, True) for idx, prop in enumerate(props)],
         "all_board_entities": [prop["affected_entities"][0] for prop in props], "warrants_enabled": False})

    leads, _hunt, html = _club_trackers(run_root, tmp_path / "out")

    assert (leads["summary"]["real_issue"], leads["summary"]["places_real_issue"]) == (3, 2)
    assert "Of the 3 real issues, 2 are at different places." in html


def test_what_the_club_withdrew_is_shown_by_area_and_is_no_lead(tmp_path: Path) -> None:
    run_root = tmp_path / "runs" / "2026-12-17-test"
    _build_club_fixture(run_root)
    leads, _hunt, html = _club_trackers(run_root, tmp_path / "out")
    assert (leads["summary"]["withdrawn_by_club"], leads["withdrawn"]) == (0, []) and "withdrawn" not in html

    def withdrawn(digit: str, statement: str, blue: str | None) -> dict[str, Any]:
        return {"proposition_id": "prp_" + digit * 24, "claim_id": "claim-" + digit * 64, "neutral_predicate": statement,
                "security_predicate": "path_traversal", "cwe_id": "CWE-22", "affected_entities": ["asr:symbol:" + digit * 64],
                "citations": [], "blue_disposition": blue, "blue_critique": blue and "<b>open_report</b> gets a fixed name.",
                "bounce_index": 1, "answer_outcome": "no_claim", "reason": "The only caller passes a constant."}

    path = run_root / "jobs/job_independent_review_club/default/current/out/sealed_observations/reconciliations.json"
    document = json.loads(path.read_text("utf-8"))
    document["reconciliations"][1]["withdrawn_propositions"] = [withdrawn("4", "save_motd follows a link in the data folder.", None)]
    document["reconciliations"].append({
        "area_id": "area:files", "reconciliation_id": "rec_cccc3333", "team_id": "tm_beta", "outcome": "no_claim", "propositions": [],
        "withdrawn_propositions": [withdrawn(digit, f"open_report opens any path, number {digit}.", "contradicts") for digit in "56"]})
    _write_json(path, document)

    leads, _hunt, html = _club_trackers(run_root, tmp_path / "out")

    assert (leads["summary"]["total_leads"], leads["summary"]["withdrawn_by_club"]) == (3, 3)
    assert [(area["review_area"], area["claims_left"], [(claim["statement"], claim["club_challenge"]) for claim in area["withdrawn"]])
            for area in leads["withdrawn"]] == [
        ("app/api", 2, [("save_motd follows a link in the data folder.", "Not challenged (no challenge recorded)")]),
        ("files", 0, [(f"open_report opens any path, number {digit}.", "Contradicted") for digit in "56"])]
    table, section = html.split('<h2 id="withdrawn">')
    assert "open_report" not in table and table.count('<tr id="lead-') == 3 and "<tr" not in section
    assert "<summary>app/api: 1 withdrawn, 2 left</summary>" in section and "<summary>files: 2 withdrawn, 0 left</summary>" in section
    assert "open_report opens any path, number 5." in section and "&lt;b&gt;open_report&lt;/b&gt; gets a fixed name." in section
    assert section.count("The only caller passes a constant.") == 3
    assert '<a href="#withdrawn">3 more</a> were withdrawn after the club' in table


def test_tracker_text_hides_a_password_in_an_address() -> None:
    from appsec_review.reporting._tracker_common import clean_tracker_str

    assert "tea-at-noon" not in clean_tracker_str("fetches ftp://winter:tea-at-noon@files.example/in")
    assert clean_tracker_str("see http://host.example:8080/a@b") == "see http://host.example:8080/a@b"
