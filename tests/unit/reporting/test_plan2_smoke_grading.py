"""Unit regressions for Plan 2 operator-side smoke grading, ceiling lifts, multi-origin attribution, and marginal comparison."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sqlite3
from typing import Any

import pytest

from appsec_review.reporting import smoke_score
from appsec_review.reporting.smoke_effectiveness import build_smoke_effectiveness
from appsec_review.reporting.smoke_score import (
    MAX_CITING_LINES,
    MAX_ITEM_MATCHES,
    MAX_OFFENDERS,
    compare_smoke_scores,
    load_answer_key,
    render_summary,
    score_run,
    validate_document,
)
from appsec_review.reporting.smoke_scorecard import compare_text, smoke_scorecard_document

SNAPSHOT = "7" * 64
ATTEMPT = "attempt_0001"
REVIEW = smoke_score.REVIEW_JOB


def _sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha(label: str) -> str:
    return _sha_bytes(label.encode("utf-8"))


def _write(path: Path, value: Any) -> dict[str, Any]:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = (json.dumps(value, sort_keys=True) + "\n").encode("utf-8")
    path.write_bytes(data)
    return {"path": None, "sha256": _sha_bytes(data), "size_bytes": len(data)}


def _shard(path: Path, rows: list[tuple[Any, ...]], coverage: tuple[tuple[str, str, str | None], ...] = (("fixture", "complete", None),)) -> None:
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
    for identity, kind, native_id, name, payload, location in rows:
        con.execute(
            "INSERT INTO entities VALUES (?,?,?,?,?,?)",
            (identity, kind, native_id, name, "", json.dumps(payload)),
        )
        if location is not None:
            file, start, end = location
            con.execute(
                "INSERT INTO locations VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    f"loc:{_sha(identity)}",
                    identity,
                    SNAPSHOT,
                    file,
                    _sha(file),
                    0,
                    1,
                    start,
                    end,
                    1,
                    1,
                    "{}",
                    "fixture-exact",
                    1.0,
                    0,
                ),
            )
    con.executemany("INSERT INTO coverage VALUES (?,?,?)", list(coverage))
    con.execute("INSERT INTO metadata VALUES (?,?)", ("target_snapshot", SNAPSHOT))
    con.commit()
    con.close()


def _handoff(run: Path, job: str, outputs: dict[str, str], *, steps: tuple[str, ...] = ("load", "publish"),
             publication_ref: dict[str, str] | None = None) -> Path:
    attempt = run / "data" / "jobs" / job / "attempts" / ATTEMPT
    outcomes = {"schema": "appsec-review/job-outcomes/1", "job_id": job, "attempt_id": ATTEMPT, "gaps": []}
    outcomes_ref = _write(attempt / "outcomes.json", outcomes)
    outcomes_ref["path"] = f"data/jobs/{job}/attempts/{ATTEMPT}/outcomes.json"
    handoff: dict[str, Any] = {
        "schema": "appsec-review/job-handoff/2",
        "run_id": run.name,
        "job_id": job,
        "attempt_id": ATTEMPT,
        "status": "ACCEPTED",
        "completion_status": "SUCCEEDED",
        "execution_status": "SUCCEEDED",
        "started_at": "2026-12-10T10:00:00+00:00",
        "completed_at": "2026-12-10T10:01:00+00:00",
        "coverage": {"disposition": "complete", "gap_count": 0},
        "outcomes": outcomes_ref,
        "outputs": {unit: {"terminal_status": status} for unit, status in outputs.items()},
    }
    if publication_ref is not None:
        handoff["outputs"]["publication.publish_handoff"]["artifact"] = publication_ref
    ref = _write(attempt / "handoff.json", handoff)
    _write(
        run / "data" / "jobs" / job / "latest.json",
        {
            "schema": "appsec-review/latest-handoff/1",
            "attempt_id": ATTEMPT,
            "handoff_path": f"data/jobs/{job}/attempts/{ATTEMPT}/handoff.json",
            "handoff_sha256": ref["sha256"],
        },
    )
    for index, step in enumerate(steps):
        _write(
            attempt / "steps" / step / "lifecycle.json",
            {
                "step_id": step,
                "status": "SUCCEEDED",
                "duration_ms": 200 + index,
                "started_at": "2026-12-10T10:00:01+00:00",
                "completed_at": "2026-12-10T10:00:02+00:00",
            },
        )
        _write(
            attempt / "steps" / step / "tasks" / "work" / "status.json",
            {
                "schema": "appsec-review/task-receipt/1",
                "status": "SUCCEEDED",
                "started_at": "2026-12-10T10:00:01+00:00",
                "completed_at": "2026-12-10T10:00:02+00:00",
            },
        )
    return attempt


def _base_answer_key(tmp_path: Path, name: str = "key.json") -> Path:
    key_path = tmp_path / name
    _write(
        key_path,
        {
            "schema": "appsec-review/smoke-answer-key/1",
            "commit": "0" * 40,
            "repository": "https://example.invalid/smoke",
            "language": "c",
            "tag": "smoke-v2",
            "version": "1.1.0",
            "planted": [
                {
                    "id": "TP-BOTH",
                    "class": "true_positive_code",
                    "axis": "control_injection",
                    "cwe": "CWE-78",
                    "file": "src/cmd.c",
                    "function": "run_cmd",
                    "span": {"start_line": 10, "end_line": 30},
                    "expected_disposition": "reported",
                },
                {
                    "id": "TP-HUNT",
                    "class": "true_positive_code",
                    "axis": "auth_session",
                    "cwe": "CWE-287",
                    "file": "src/auth.c",
                    "function": "check_token",
                    "span": {"start_line": 40, "end_line": 60},
                    "expected_disposition": "reported",
                },
                {
                    "id": "FP-BLUE",
                    "class": "false_positive",
                    "axis": "memory_safety",
                    "cwe": "CWE-120",
                    "file": "src/buf.c",
                    "function": "safe_copy",
                    "span": {"start_line": 15, "end_line": 25},
                    "expected_disposition": "squelched",
                },
                {
                    "id": "FP-PASSIVE",
                    "class": "false_positive",
                    "axis": "control_injection",
                    "cwe": "CWE-89",
                    "file": "src/query.c",
                    "function": "safe_query",
                    "span": {"start_line": 5, "end_line": 20},
                    "expected_disposition": "squelched",
                },
                {
                    "id": "FX-ZERO-1",
                    "class": "fixed_code",
                    "axis": "memory_safety",
                    "cwe": "CWE-416",
                    "file": "src/free.c",
                    "function": "clean_free",
                    "introduced_span": {"start_line": 1, "end_line": 12},
                    "expected_disposition": "reported-as-fixed",
                },
                {
                    "id": "FX-ZERO-2",
                    "class": "fixed_code",
                    "axis": "crypto_randomness",
                    "cwe": "CWE-330",
                    "file": "src/rng.c",
                    "function": "seed_rng",
                    "introduced_span": {"start_line": 1, "end_line": 12},
                    "expected_disposition": "reported-as-fixed",
                },
            ],
        },
    )
    return key_path


def _obs_payload(rule: str, severity: str = "high") -> dict[str, Any]:
    return {
        "schema": "appsec-review/observation/1",
        "common": {
            "scanner": "tool-semgrep",
            "rule_id": rule,
            "observation_class": "source_sast",
            "reported_severity": {"value": severity},
        },
    }


def _build_plan2_run(
    root: Path,
    run_id: str = "2026-12-10-0001",
    *,
    num_sast_leads_on_tp_both: int = 2,
    num_citing_lines_on_tp_both: int = 2,
    include_plan2_artifacts: bool = True,
    include_origin_lanes_on_claims: bool = True,
    over_refute_tp_hunt: bool = False,
    zero_false_claims: bool = False,
    fp_blue_survives_to_report: bool = False,
    hunt_discovers_tp_hunt: bool = True,
) -> Path:
    run = root / "runs" / run_id
    data = run / "data"
    _write(
        data / "configuration" / "resolved.json",
        {
            "jobs": {
                REVIEW: {
                    "name": REVIEW,
                    "settings": {
                        "source_dispositions": {"vendored": ["**/third_party/**"], "test": ["**/tests/**"]},
                        "budgets": {"max_output_tokens": 6000000, "max_model_turns": 12000},
                    },
                }
            }
        },
    )

    files = ["src/cmd.c", "src/auth.c", "src/buf.c", "src/query.c", "src/free.c", "src/rng.c"]
    src_id = {f: "asr:source_file:" + _sha(f) for f in files}
    shards: list[dict[str, Any]] = []

    def add_shard(name: str, shard_id: str, relative: str, rows: list[tuple[Any, ...]], producer: dict[str, Any]) -> None:
        _shard(run / relative, rows)
        shards.append(
            {
                "name": name,
                "shard_id": shard_id,
                "relative_path": relative,
                "sha256": _sha_bytes((run / relative).read_bytes()),
                "fingerprint": "f" * 64,
                "producer": producer,
                "gaps": [],
                "schema": "appsec-review/retrieval-index/2",
            }
        )

    add_shard(
        "source",
        "default",
        "data/indices/source/src.sqlite",
        [(src_id[f], "source_file", f, f, {"language": "C"}, (f, 1, 250)) for f in files],
        {"job": "job_target_catalog"},
    )
    add_shard(
        "tags",
        "facets",
        "data/indices/tags/facets/facets.sqlite",
        [
            (
                "asr:tag_assignment:" + _sha("tag-cmd"),
                "tag_assignment",
                "tag:1",
                "role:request-handler",
                {"tag": "role:request-handler", "namespace": "role", "subject": {"kind": "source_file", "path": "src/cmd.c"}},
                ("src/cmd.c", 1, 250),
            )
        ],
        {"job": "job_security_tagging", "family": "code_facts"},
    )

    sast_rows: list[tuple[Any, ...]] = []
    lead_ids_tp_both: list[str] = []
    for i in range(num_sast_leads_on_tp_both):
        lid = "asr:tool_observation:" + _sha(f"lead-tp-both-{i}")
        lead_ids_tp_both.append(lid)
        line_no = 10 + (i % 20)
        sast_rows.append((lid, "tool_observation", f"ev-tp-{i}", f"c.cmd.inject.{i}", _obs_payload(f"c.cmd.inject.{i}"), ("src/cmd.c", line_no, line_no)))

    lead_fp_blue = "asr:tool_observation:" + _sha("lead-fp-blue")
    sast_rows.append((lead_fp_blue, "tool_observation", "ev-fp-1", "c.buf.copy", _obs_payload("c.buf.copy", "medium"), ("src/buf.c", 18, 18)))
    add_shard(
        "observations",
        "semgrep",
        "data/indices/observations/semgrep/s.sqlite",
        sast_rows,
        {"job": "job_evidence_collection", "producer": "tool-semgrep"},
    )
    add_shard("inventory", "dependency-intelligence", "data/indices/inventory/inv.sqlite", [], {"job": "job_dependency_intelligence"})
    add_shard(
        "graph",
        "graph-scope-1-dataflow_path",
        "data/indices/graph/dataflow/d.sqlite",
        [],
        {"job": "job_code_graph_index", "family": "dataflow_path", "scope_id": "scope-1"},
    )

    indices = data / "indices"
    manifest_ref = _write(
        indices / "manifests" / "tags-attempt_0001.json",
        {"schema": "appsec-review/retrieval-index/2", "run_id": run_id, "target_snapshot": SNAPSHOT, "indexes": shards},
    )
    _write(
        indices / "accepted.json",
        {
            "schema": "appsec-review/accepted-index-set/1",
            "run_id": run_id,
            "manifest_path": "data/indices/manifests/tags-attempt_0001.json",
            "manifest_sha256": manifest_ref["sha256"],
            "handoff_path": f"data/jobs/job_security_tagging/attempts/{ATTEMPT}/handoff.json",
            "handoff_sha256": "0" * 64,
        },
    )

    _handoff(run, "job_security_tagging", {"collection.source_facts": "SUCCEEDED", "publication.publish_handoff": "SUCCEEDED"})
    prio_attempt = _handoff(run, "job_review_prioritization", {"prioritize.score": "SUCCEEDED"})
    _write(
        prio_attempt / "steps" / "prioritize" / "tasks" / "score" / "artifacts" / "priority.json",
        {
            "schema": "appsec-review/review-prioritization/1",
            "population": "run",
            "files": [{"path": f, "rank": idx + 1, "share_above_threshold": {"10": 0.0, "15": 0.0}} for idx, f in enumerate(files)],
            "functions": [{"path": "src/cmd.c", "name": "run_cmd", "rank": 1, "features": {"cyclomatic": 8}}],
        },
    )
    _write(
        prio_attempt / "steps" / "extract" / "tasks" / "syntax_metrics" / "artifacts" / "syntax-facts.json",
        {"schema": "appsec-review/syntax-facts/1", "files": {"src/cmd.c": {"path": "src/cmd.c", "units": [{"name": "run_cmd", "start_line": 10, "end_line": 30, "cyclomatic": 8}]}}},
    )

    graph_attempt = _handoff(run, smoke_score.GRAPH_JOB, {"acceptance.publish_handoff": "SUCCEEDED"}, steps=("acceptance",))
    _write(
        graph_attempt / "steps" / "acceptance" / "tasks" / "publish_handoff" / "graph-quality-scorecard.json",
        {
            "schema": "appsec-review/graph-quality-scorecard/1",
            "run_id": run_id,
            "totals": {"first_party_functions": 6, "paths": 0, "paths_eligible": 0},
            "scopes": [{"scope_id": "scope-1", "functions": [{"path": "src/cmd.c", "name": "run_cmd", "line": 10, "symbol": "s1", "calls": {"total": 1}, "producers": []}], "paths": []}],
        },
    )

    rev_attempt = data / "jobs" / REVIEW / "attempts" / ATTEMPT
    assembly = rev_attempt / "steps" / "packages" / "tasks" / "assemble_lead_packages" / "assembly"
    hunt_source_ids = [src_id["src/cmd.c"], src_id["src/auth.c"], src_id["src/query.c"]]
    unit_doc = {"schema": "appsec-review/package-unit-context/2", "unit_key": "src", "scope": {"component_id": "component:0001", "source_ids": hunt_source_ids}}
    unit_bytes = json.dumps(unit_doc, sort_keys=True).encode("utf-8")
    unit_sha = _sha_bytes(unit_bytes)
    (assembly / "unit-context").mkdir(parents=True, exist_ok=True)
    (assembly / "unit-context" / f"{unit_sha}.json").write_bytes(unit_bytes)

    pkg_defs = {
        "finding_lead-1": {
            "kind": "finding_lead",
            "lane": "lead",
            "lead_menu": [{"observation_id": lid, "lead_family": "source_sast", "scanner": "tool-semgrep"} for lid in lead_ids_tp_both],
            "scope": {"source_ids": [src_id["src/cmd.c"]]},
            "unit_context": None,
        },
        "finding_lead-fp": {
            "kind": "finding_lead",
            "lane": "lead",
            "lead_menu": [{"observation_id": lead_fp_blue, "lead_family": "source_sast", "scanner": "tool-semgrep"}],
            "scope": {"source_ids": [src_id["src/buf.c"]]},
            "unit_context": None,
        },
        "hunt-1": {
            "kind": "hunt",
            "lane": "hunt",
            "lead_menu": [],
            "scope": {},
            "unit_context": {"schema": unit_doc["schema"], "path": f"unit-context/{unit_sha}.json", "sha256": unit_sha},
        },
    }
    for pkg_id, body in pkg_defs.items():
        _write(assembly / "packages" / f"{pkg_id}.json", {**body, "package_id": pkg_id})

    _write(
        assembly / "package-manifest.json",
        {
            "schema": "appsec-review/review-package-manifest/1",
            "run_id": run_id,
            "admission": [{"lead_id": lid, "status": "admitted", "effective_severity": "high"} for lid in [*lead_ids_tp_both, lead_fp_blue]],
            "packages": [{"package_id": pkg_id, "kind": body["kind"], "lane": body["lane"], "unit_key": "src" if body["lane"] == "hunt" else None} for pkg_id, body in pkg_defs.items()],
            "units": [{"unit_key": "src", "source_ids": hunt_source_ids, "hunted": True, "package_ids": ["hunt-1"]}],
            "counts": {"dispositions": {"files": {"first_party": len(files)}}},
        },
    )

    tp_hunt_state = "contradicted" if over_refute_tp_hunt else "confirmed"
    fp_blue_state = "confirmed" if fp_blue_survives_to_report else "contradicted"

    claims: list[dict[str, Any]] = [
        {
            "claim_id": "claim-both",
            "state": "confirmed",
            "lane": "lead",
            "package_id": "finding_lead-1",
            "weakness_cwe": "CWE-78",
            "affected_entities": [lead_ids_tp_both[0]],
            "state_history": [],
            **(
                {
                    "origin_lanes": ["hunt", "lead"] if hunt_discovers_tp_hunt else ["lead"],
                    "proposal_packages": ["finding_lead-1", "hunt-1"] if hunt_discovers_tp_hunt else ["finding_lead-1"],
                }
                if include_origin_lanes_on_claims
                else {}
            ),
        }
    ]
    if hunt_discovers_tp_hunt:
        claims.append(
            {
                "claim_id": "claim-hunt-only",
                "state": tp_hunt_state,
                "lane": "hunt",
                "package_id": "hunt-1",
                "weakness_cwe": "CWE-287",
                "affected_entities": [],
                "state_history": [],
                **({"origin_lanes": ["hunt"], "proposal_packages": ["hunt-1"]} if include_origin_lanes_on_claims else {}),
            }
        )
    if not zero_false_claims:
        claims.extend(
            [
                {
                    "claim_id": "claim-fp-blue",
                    "state": fp_blue_state,
                    "lane": "lead",
                    "package_id": "finding_lead-fp",
                    "weakness_cwe": "CWE-120",
                    "affected_entities": [lead_fp_blue],
                    "state_history": [],
                    **({"origin_lanes": ["lead"], "proposal_packages": ["finding_lead-fp"]} if include_origin_lanes_on_claims else {}),
                },
                {
                    "claim_id": "claim-fp-passive",
                    "state": "insufficient_evidence",
                    "lane": "hunt",
                    "package_id": "hunt-1",
                    "weakness_cwe": "CWE-89",
                    "affected_entities": [],
                    "state_history": [],
                    **({"origin_lanes": ["hunt"], "proposal_packages": ["hunt-1"]} if include_origin_lanes_on_claims else {}),
                },
            ]
        )

    def rel(cid: str, num: int, ent: str, kind: str, pred: str, loc: str, cell_id: str) -> dict[str, Any]:
        return {
            "relation_id": f"evrel-{cid}-{num}",
            "claim_id": cid,
            "entity_id": ent,
            "entity_kind": "call_site",
            "kind": kind,
            "predicate": pred,
            "locator": f"{loc}#b0-1@{SNAPSHOT}",
            "producing_cell_id": cell_id,
        }

    tp_both_rels = [
        rel(
            "claim-both",
            i + 1,
            f"asr:call_site:{_sha(f'cite-{i}')}",
            "supports",
            "affected_construct",
            f"src/cmd.c:{10 + i}-{10 + i}" if num_citing_lines_on_tp_both > 2 else "src/cmd.c:15-15",
            "cell-red-both",
        )
        for i in range(num_citing_lines_on_tp_both)
    ]
    tp_both_rels[0]["locator"] = f"src/cmd.c:15-15#b0-1@{SNAPSHOT}"

    relations: dict[str, list[dict[str, Any]]] = {"claim-both": tp_both_rels}
    cells: dict[str, list[dict[str, Any]]] = {
        "cell-blue-both": [{"cell_id": "cell-blue-both", "lane": "lead", "package_id": "finding_lead-1", "role": "blue_team_refuter", "claim_id": "claim-both", "status": "succeeded", "attempts": 1}]
    }

    if hunt_discovers_tp_hunt:
        hunt_rels = [rel("claim-hunt-only", 1, "asr:call_site:" + _sha("hunt-1"), "supports", "affected_construct", "src/auth.c:45-48", "cell-red-hunt")]
        if over_refute_tp_hunt:
            hunt_rels.append(rel("claim-hunt-only", 2, "asr:call_site:" + _sha("hunt-refute"), "contradicts", "guard", "src/auth.c:46-46", "cell-blue-hunt"))
        relations["claim-hunt-only"] = hunt_rels
        cells["cell-blue-hunt"] = [{"cell_id": "cell-blue-hunt", "lane": "hunt", "package_id": "hunt-1", "role": "blue_team_refuter", "claim_id": "claim-hunt-only", "status": "succeeded", "attempts": 1}]

    if not zero_false_claims:
        fp_blue_rels = [rel("claim-fp-blue", 1, "asr:call_site:" + _sha("fp-blue-1"), "supports", "affected_construct", "src/buf.c:18-18", "cell-red-fp")]
        if not fp_blue_survives_to_report:
            fp_blue_rels.append(rel("claim-fp-blue", 2, "asr:call_site:" + _sha("fp-blue-ref"), "contradicts", "sanitizer", "src/buf.c:19-19", "cell-blue-fp"))
        relations["claim-fp-blue"] = fp_blue_rels
        relations["claim-fp-passive"] = [rel("claim-fp-passive", 1, "asr:call_site:" + _sha("fp-passive-1"), "supports", "affected_construct", "src/query.c:10-10", "cell-red-passive")]
        cells["cell-blue-fp"] = [{"cell_id": "cell-blue-fp", "lane": "lead", "package_id": "finding_lead-fp", "role": "blue_team_refuter", "claim_id": "claim-fp-blue", "status": "succeeded", "attempts": 1}]
        cells["cell-blue-passive"] = [{"cell_id": "cell-blue-passive", "lane": "hunt", "package_id": "hunt-1", "role": "blue_team_refuter", "claim_id": "claim-fp-passive", "status": "succeeded", "attempts": 1}]

    ledger = rev_attempt / "steps" / "lead_review" / "tasks" / "teams" / "ledger.jsonl"
    ledger.parent.mkdir(parents=True, exist_ok=True)
    ledger.write_text(
        json.dumps(
            {
                "schema": "appsec-review/ledger-event/1",
                "kind": "cell_terminal",
                "stream": "lead_review.teams",
                "body": {"cell": {"cell_id": "cell-red-both", "role": "red_team_analyst", "lane": "lead", "package_id": "finding_lead-1", "status": "succeeded", "gap_ids": [], "attempts": 1}},
            }
        )
        + "\n",
        encoding="utf-8",
    )

    _write(
        rev_attempt / "steps" / "publication" / "tasks" / "publish_claim_ledger" / "projection.json",
        {
            "schema": "appsec-review/claim-projection/1",
            "ledger_head_sha256": "1" * 64,
            "claims": claims,
            "relations": relations,
            "cells": cells,
            "gaps": [],
            "evidence_requests": [],
        },
    )
    _write(
        rev_attempt / "steps" / "merge" / "tasks" / "claims" / "merge.json",
        {
            "proposal_packages": {c["claim_id"]: c.get("proposal_packages", [c["package_id"]]) for c in claims},
            **({"origin_lanes": {c["claim_id"]: c["origin_lanes"] for c in claims if "origin_lanes" in c}} if include_origin_lanes_on_claims else {}),
        },
    )
    _write(
        rev_attempt / "steps" / "adjudicate" / "tasks" / "apply_policy" / "adjudications.json",
        {"adjudications": [{"claim_id": c["claim_id"], "state": c["state"], "deciding_row": "R5" if c["state"] == "insufficient_evidence" else "R1"} for c in claims]},
    )

    confirmed = [c for c in claims if c["state"] == "confirmed"]
    for c in confirmed:
        fp_id = f"fp-{c['claim_id']}"
        _write(
            rev_attempt / "steps" / "publication" / "tasks" / "publish_handoff" / "findings" / f"{fp_id}.json",
            {"schema": "appsec-review/finding-package/2", "finding_package_id": fp_id, "claim_id": c["claim_id"], "state": "confirmed"},
        )

    publish_dir = rev_attempt / "steps" / "publication" / "tasks" / "publish_handoff"
    review: dict[str, Any] = {"schema": "appsec-review/inference-review-handoff/3", "run_id": run_id}

    def write_ref(path: Path, value: Any) -> dict[str, str]:
        return {"path": path.relative_to(run).as_posix(), "sha256": _write(path, value)["sha256"]}

    if include_plan2_artifacts:
        _write(
            rev_attempt / "steps" / "packages" / "tasks" / "assemble_lead_packages" / "sast-alert-accounting.json",
            {"schema": "appsec-review/sast-alert-accounting/1", "all_eligible_complete": False},
        )
        review["sast_alert_accounting"] = write_ref(
            publish_dir / "sast-alert-accounting.json",
            {
                "schema": "appsec-review/sast-alert-accounting/1",
                "eligible_total": len(lead_ids_tp_both) + 1,
                "excluded_out_of_scope_total": 0,
                "complete_total": len(lead_ids_tp_both) + 1,
                "incomplete_total": 0,
                "unaccounted_total": 0,
                "all_eligible_complete": True,
                "by_disposition": {
                    "confirmed_vulnerability": len(lead_ids_tp_both),
                    **({"confirmed_false_report": 1} if fp_blue_survives_to_report else {"false_positive": 1}),
                },
                "alerts": [],
                "excluded_out_of_scope": [],
            },
        )
        review["hunt_scope_accounting"] = write_ref(
            rev_attempt / "steps" / "hunt_review" / "tasks" / "teams" / "hunt-scope-accounting.json",
            {
                "schema": "appsec-review/hunt-scope-accounting/1",
                "cohort": "independent_scanner_blind",
                "scanner_blind": True,
                "configured_unit_keys": ["src"],
                "assigned_unit_keys": ["src"],
                "completed_unit_keys": ["src"],
                "incomplete_units": [],
                "leaked_scanner_fields": [],
                "scope_complete": True,
            },
        )
        blue_rows = [
            {
                "claim_id": "claim-both",
                "origin_lanes": ["hunt", "lead"] if hunt_discovers_tp_hunt else ["lead"],
                "proposal_packages": ["finding_lead-1", "hunt-1"] if hunt_discovers_tp_hunt else ["finding_lead-1"],
                "exposed_to_blue": True,
                "direct_challenge": False,
                "decisive_refutation": False,
                "unresolved_challenge": False,
                "retained": True,
                "not_referred": False,
                "final_state": "confirmed",
                "classification": "retained_unchallenged",
            }
        ]
        if hunt_discovers_tp_hunt:
            blue_rows.append(
                {
                    "claim_id": "claim-hunt-only",
                    "origin_lanes": ["hunt"],
                    "proposal_packages": ["hunt-1"],
                    "exposed_to_blue": True,
                    "direct_challenge": over_refute_tp_hunt,
                    "decisive_refutation": over_refute_tp_hunt,
                    "unresolved_challenge": False,
                    "retained": not over_refute_tp_hunt,
                    "not_referred": False,
                    "final_state": tp_hunt_state,
                    "classification": "decisive_refutation" if over_refute_tp_hunt else "retained_unchallenged",
                }
            )
        if not zero_false_claims:
            blue_rows.extend(
                [
                    {
                        "claim_id": "claim-fp-blue",
                        "origin_lanes": ["lead"],
                        "proposal_packages": ["finding_lead-fp"],
                        "exposed_to_blue": True,
                        "direct_challenge": not fp_blue_survives_to_report,
                        "decisive_refutation": not fp_blue_survives_to_report,
                        "unresolved_challenge": False,
                        "retained": fp_blue_survives_to_report,
                        "not_referred": False,
                        "final_state": fp_blue_state,
                        "classification": "retained_unchallenged" if fp_blue_survives_to_report else "decisive_refutation",
                    },
                    {
                        "claim_id": "claim-fp-passive",
                        "origin_lanes": ["hunt"],
                        "proposal_packages": ["hunt-1"],
                        "exposed_to_blue": True,
                        "direct_challenge": False,
                        "decisive_refutation": False,
                        "unresolved_challenge": False,
                        "retained": False,
                        "not_referred": False,
                        "final_state": "insufficient_evidence",
                        "classification": "dismissed_non_blue",
                    },
                ]
            )
        review["blue_adjudication_summary"] = write_ref(
            rev_attempt / "steps" / "adjudicate" / "tasks" / "apply_policy" / "blue-adjudication-summary.json",
            {
                "schema": "appsec-review/blue-adjudication-summary/1",
                "distinct_claims_total": len(blue_rows),
                "duplicate_claim_ids": [],
                "counts": {
                    "exposed_to_blue": len(blue_rows),
                    "not_referred": 0,
                    "direct_challenges": sum(1 for r in blue_rows if r["direct_challenge"]),
                    "decisive_refutations": sum(1 for r in blue_rows if r["decisive_refutation"]),
                    "unresolved_challenges": 0,
                },
                "claims": blue_rows,
            },
        )

    _handoff(run, REVIEW, {"packages.assemble_lead_packages": "SUCCEEDED", "publication.publish_handoff": "SUCCEEDED"},
             steps=("packages", "publication"),
             publication_ref=write_ref(publish_dir / "inference-review-handoff.json", review))
    _handoff(run, smoke_score.DOSSIER_JOB, {"dossiers.create": "SUCCEEDED"}, steps=("dossiers",))
    gate_attempt = _handoff(run, smoke_score.GATE_JOB, {"acceptance.publish_handoff": "SUCCEEDED"}, steps=("acceptance",))
    _write(
        gate_attempt / "steps" / "acceptance" / "tasks" / "publish_handoff" / "final-publication-gate.json",
        {
            "schema": "appsec-review/final-publication-gate/2",
            "run_id": run_id,
            "packages": [{"finding_package_id": f"fp-{c['claim_id']}", "claim_id": c["claim_id"], "state": "confirmed", "bucket": "publishable"} for c in confirmed],
        },
    )
    rep_attempt = _handoff(run, smoke_score.REPORT_JOB, {"acceptance.publish_handoff": "SUCCEEDED"}, steps=("report",))
    _write(
        rep_attempt / "steps" / "report" / "tasks" / "build" / "final-report.json",
        {
            "schema": "appsec-review/final-report/2",
            "run_id": run_id,
            "findings": [{"finding_package_id": f"fp-{c['claim_id']}", "claim_id": c["claim_id"]} for c in confirmed],
        },
    )
    _write(
        data / "inference-executions" / ("0" * 64) / "exec-0" / "000001.json",
        {
            "schema": "appsec-review/model-execution-receipt/1",
            "job_id": REVIEW,
            "status": "SUCCEEDED",
            "elapsed_ms": 1000,
            "requested_model": "claude-haiku-5-5",
            "usage": {"input_tokens": 1200, "output_tokens": 600, "cache_tokens": None},
        },
    )
    _write(
        data / "jobs" / REVIEW / "budget" / "budget.json",
        {
            "schema": "appsec-review/inference-review-budget/2",
            "limits": {"max_model_turns": 12000, "max_input_tokens": 60000000, "max_output_tokens": 6000000, "max_retrieval_queries": 40000},
            "model_turns": 2,
            "input_tokens": 1200,
            "output_tokens": 600,
            "retrieval_queries": 3,
            "exhausted": None,
            "team_packages": {"lead": 2, "hunt": 1},
        },
    )
    return run


def test_changed_terminal_accounting_rejects_grade_instead_of_using_draft(tmp_path: Path) -> None:
    run = _build_plan2_run(tmp_path, "2026-12-10-0009")
    terminal = run / "data" / "jobs" / REVIEW / "attempts" / ATTEMPT / "steps/publication/tasks/publish_handoff"
    _write(terminal / "sast-alert-accounting.json", {"schema": "appsec-review/sast-alert-accounting/1"})
    with pytest.raises(smoke_score.SmokeScoreError, match="sast_alert_accounting: .*SHA-256 mismatch"):
        smoke_score.RunData(run).sast_alert_accounting()


def test_offline_accounting_ceilings_lifted_and_schema_valid(tmp_path: Path) -> None:
    assert MAX_ITEM_MATCHES >= 100_000
    assert MAX_CITING_LINES >= 4_096
    assert MAX_OFFENDERS >= 10_000

    key_path = _base_answer_key(tmp_path)
    key_raw = json.loads(key_path.read_text(encoding="utf-8"))
    key_raw["planted"][0]["span"] = {"start_line": 10, "end_line": 200}
    _write(key_path, key_raw)

    run_dir = _build_plan2_run(
        tmp_path,
        "2026-12-10-0010",
        num_sast_leads_on_tp_both=80,
        num_citing_lines_on_tp_both=75,
    )
    doc = score_run(run_dir, load_answer_key(key_path))
    validate_document(doc)

    items = {row["id"]: row for row in doc["keyed"]["items"]}
    assert len(items["TP-BOTH"]["leads"]) == 80
    assert len(items["TP-BOTH"]["citing_lines"]) == 75


def test_multi_origin_attribution_credits_both_lanes_without_double_counting_totals(tmp_path: Path) -> None:
    key_path = _base_answer_key(tmp_path)
    run_dir = _build_plan2_run(tmp_path, "2026-12-10-0020")

    doc = score_run(run_dir, load_answer_key(key_path))
    validate_document(doc)

    items = {row["id"]: row for row in doc["keyed"]["items"]}
    tp_both_claim = items["TP-BOTH"]["claims"][0]
    assert tp_both_claim["lane"] == "lead"
    assert tp_both_claim["origin_lanes"] == ["hunt", "lead"]
    assert tp_both_claim["proposal_packages"] == ["finding_lead-1", "hunt-1"]

    tp_hunt_claim = items["TP-HUNT"]["claims"][0]
    assert tp_hunt_claim["origin_lanes"] == ["hunt"]

    metrics = doc["keyed"]["metrics"]
    assert metrics["by_class"]["true_positive_code"]["planted"] == 2
    assert metrics["by_class"]["true_positive_code"]["hit"] == 2
    assert metrics["by_class"]["true_positive_code"]["recall"] == 1.0
    assert metrics["reported_findings"] == 2
    assert metrics["reported_findings_matching_planted_true_positives"] == 2

    tg = doc["keyed"]["team_grades"]
    st = tg["sast_triage"]
    assert st["artifact_present"] is True
    assert st["eligible_alerts_total"] == 3
    assert st["accounted_alerts_total"] == 3
    assert st["unaccounted_alerts_total"] == 0
    assert st["accounting_complete"] is True
    assert st["true_defect_items_with_sast_lead"] == 1
    assert st["true_defects_retained_to_claim"] == 1
    assert st["true_defects_retained_to_report"] == 1
    assert st["true_defect_retention_rate"] == 1.0
    assert st["negative_items_with_sast_lead"] == 1
    assert st["false_leads_filtered_before_report"] == 1
    assert st["false_lead_filtering_rate"] == 1.0

    ir = tg["independent_review"]
    assert ir["artifact_present"] is True
    assert ir["cohort"] == "independent_scanner_blind"
    assert ir["scanner_blind"] is True
    assert ir["leaked_scanner_fields"] == []
    assert ir["in_assigned_hunt_scope_total"] == 2
    assert ir["discovered_by_hunt_claim"] == 2
    assert ir["confirmed_by_hunt"] == 2
    assert ir["overlap_with_lead"] == 1
    assert ir["unique_to_hunt"] == 1
    assert ir["unique_to_lead"] == 0
    assert ir["scoped_recall"] == 1.0

    eff = build_smoke_effectiveness(run_dir, key_path=key_path)
    pos_by_id = {row["id"]: row for row in eff["keyed"]["planted_positives"]}
    assert pos_by_id["TP-BOTH"]["attribution_lane"] == "both_lanes"
    assert pos_by_id["TP-HUNT"]["attribution_lane"] == "hunter_only"
    hl = eff["keyed"]["headline_metrics"]
    assert hl["both_lanes_code_matched"] == 1
    assert hl["hunter_only_code_matched"] == 1
    assert hl["sast_only_code_matched"] == 0
    assert hl["code_tp_matched"] == 2
    assert hl["hunter_only_code_recall"] == 1.0


def test_blue_adjudication_separates_explicit_challenges_from_passive_and_zero_claim_negatives(
    tmp_path: Path,
) -> None:
    key_path = _base_answer_key(tmp_path)

    run_with_summary = _build_plan2_run(tmp_path, "2026-12-10-0030", include_plan2_artifacts=True)
    doc_summary = score_run(run_with_summary, load_answer_key(key_path))
    validate_document(doc_summary)
    ba1 = doc_summary["keyed"]["team_grades"]["blue_adjudication"]

    assert ba1["artifact_present"] is True
    assert ba1["basis"] == "blue_adjudication_summary"
    assert ba1["negative_items_without_claims"] == 2
    assert ba1["distinct_false_claims_exposed"] == 2
    assert ba1["explicit_false_claim_challenges"] == 1
    assert ba1["decisive_false_claim_refutations"] == 1
    assert ba1["passive_non_blue_false_non_reports"] == 1
    assert ba1["false_claims_surviving_to_report"] == 0
    assert ba1["false_claim_challenge_rate"] == 0.5
    assert ba1["decisive_refutation_rate"] == 0.5
    assert ba1["distinct_true_claims_exposed"] == 2
    assert ba1["over_refuted_true_claims"] == 0
    assert ba1["true_claim_retention_rate"] == 1.0

    run_fallback = _build_plan2_run(tmp_path, "2026-12-10-0031", include_plan2_artifacts=False)
    doc_fallback = score_run(run_fallback, load_answer_key(key_path))
    validate_document(doc_fallback)
    ba2 = doc_fallback["keyed"]["team_grades"]["blue_adjudication"]

    assert ba2["artifact_present"] is False
    assert ba2["basis"] == "claim_projection"
    assert ba2["distinct_false_claims_exposed"] == 2
    assert ba2["explicit_false_claim_challenges"] == 1
    assert ba2["decisive_false_claim_refutations"] == 1
    assert ba2["passive_non_blue_false_non_reports"] == 1
    assert ba2["false_claim_challenge_rate"] == 0.5
    assert ba2["decisive_refutation_rate"] == 0.5


def test_blue_adjudication_zero_exposure_rates_are_null_and_tracks_over_refuted_true_claims(
    tmp_path: Path,
) -> None:
    key_path = _base_answer_key(tmp_path)
    run_zero_false = _build_plan2_run(
        tmp_path,
        "2026-12-10-0040",
        zero_false_claims=True,
        over_refute_tp_hunt=True,
    )
    doc = score_run(run_zero_false, load_answer_key(key_path))
    validate_document(doc)

    ba = doc["keyed"]["team_grades"]["blue_adjudication"]
    assert ba["negative_items_without_claims"] == 4
    assert ba["distinct_false_claims_exposed"] == 0
    assert ba["decisive_false_claim_refutations"] == 0
    assert ba["false_claim_challenge_rate"] is None
    assert ba["false_claim_challenge_reason"] == "zero_false_claims_exposed"
    assert ba["decisive_refutation_rate"] is None
    assert ba["decisive_refutation_reason"] == "zero_false_claims_exposed"

    assert ba["distinct_true_claims_exposed"] == 2
    assert ba["explicit_true_claim_challenges"] == 1
    assert ba["over_refuted_true_claims"] == 1
    assert ba["true_claims_retained"] == 1
    assert ba["true_claim_retention_rate"] == 0.5


def test_compare_smoke_scores_and_scorecard_marginal_comparison(tmp_path: Path) -> None:
    key_path = _base_answer_key(tmp_path)
    ak = load_answer_key(key_path)

    baseline_dir = _build_plan2_run(
        tmp_path,
        "2026-12-10-0050",
        hunt_discovers_tp_hunt=False,
        fp_blue_survives_to_report=True,
    )
    candidate_dir = _build_plan2_run(
        tmp_path,
        "2026-12-10-0051",
        hunt_discovers_tp_hunt=True,
        fp_blue_survives_to_report=False,
    )

    baseline_score = score_run(baseline_dir, ak)
    candidate_score = score_run(candidate_dir, ak)

    comp = compare_smoke_scores(
        baseline_score,
        candidate_score,
        baseline_telemetry={"duration_seconds": 120.0, "total_tokens": 50_000, "cost_usd": 0.40},
        candidate_telemetry={"duration_seconds": 180.0, "total_tokens": 80_000, "cost_usd": 0.65},
    )
    assert comp["key_matches"] is True
    assert comp["shared_item_ids_count"] == 6
    assert comp["unique_true_defects_candidate_only"] == ["TP-HUNT"]
    assert comp["unique_true_defects_baseline_only"] == []
    assert comp["overlapping_true_defects"] == ["TP-BOTH"]
    assert comp["net_additional_true_defects"] == 1
    assert comp["false_reports_prevented"] == ["FP-BLUE"]
    assert comp["false_reports_added"] == []
    assert comp["delta_duration_seconds"] == 60.0
    assert comp["delta_tokens"] == 30_000
    assert comp["delta_cost_usd"] == 0.25
    assert comp["per_additional_true_finding"] == {
        "seconds_per_additional_true_defect": 60.0,
        "tokens_per_additional_true_defect": 30_000.0,
        "cost_usd_per_additional_true_defect": 0.25,
    }
    assert comp["per_additional_true_finding_reason"] is None

    same_comp = compare_smoke_scores(
        candidate_score,
        candidate_score,
        baseline_telemetry={"duration_seconds": 180.0, "total_tokens": 80_000, "cost_usd": 0.65},
        candidate_telemetry={"duration_seconds": 195.0, "total_tokens": 85_000, "cost_usd": 0.70},
    )
    assert same_comp["unique_true_defects_candidate_only"] == []
    assert same_comp["per_additional_true_finding"] is None
    assert same_comp["per_additional_true_finding_reason"] == "zero_additional_true_defects"

    scorecard_doc = smoke_scorecard_document(candidate_score)
    assert any(getattr(b, "anchor", None) == "team-responsibilities" for b in scorecard_doc.blocks)
    trend = compare_text(baseline_score, candidate_score)
    assert "marginal: net_additional_true=+1" in trend
    assert "false_prevented=1" in trend
    summary = render_summary(candidate_score)
    assert "team sast_triage:" in summary
    assert "team independent_review:" in summary
    assert "team blue_adjudication:" in summary


def test_pre_plan2_archived_run_compatibility_without_false_gaps(tmp_path: Path) -> None:
    key_path = _base_answer_key(tmp_path)
    legacy_dir = _build_plan2_run(
        tmp_path,
        "2026-11-01-0001",
        include_plan2_artifacts=False,
        include_origin_lanes_on_claims=False,
    )
    doc = score_run(legacy_dir, load_answer_key(key_path))
    validate_document(doc)

    assert doc["gaps"] == []

    tg = doc["keyed"]["team_grades"]
    assert tg["sast_triage"]["artifact_present"] is False
    assert tg["sast_triage"]["reason"] == "sast_alert_accounting_not_published"
    assert tg["independent_review"]["artifact_present"] is False
    assert tg["independent_review"]["reason"] == "hunt_scope_accounting_not_published"
    assert tg["blue_adjudication"]["artifact_present"] is False
    assert tg["blue_adjudication"]["basis"] == "claim_projection"

    items = {row["id"]: row for row in doc["keyed"]["items"]}
    assert items["TP-BOTH"]["claims"][0]["origin_lanes"] == ["lead"]
    assert items["TP-HUNT"]["claims"][0]["origin_lanes"] == ["hunt"]
