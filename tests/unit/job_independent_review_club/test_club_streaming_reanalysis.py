"""Focused unit regressions for cooperating streaming Club discovery, Embedded Blue challenge, and bounded re-analysis."""
from __future__ import annotations

from collections import Counter
from dataclasses import asdict, replace
import hashlib
import json
from pathlib import Path
import random
import secrets
import sqlite3
import threading
import time
from typing import Any

import pytest

from appsec_review.config.independent_club import (
    IndependentClubSettings,
    parse_independent_club_settings,
)
from appsec_review.inference import ModelResult, ReviewModelRequest, recording
from appsec_review.inference.request import review_user_text
from appsec_review.jobs.job_independent_review_club.dissection_scope import (
    DissectionBoardScope,
    assemble_dissection_board,
)
from appsec_review.jobs.job_independent_review_club.job import open_club_retrieval_core
from appsec_review.jobs.job_independent_review_club.manager import (
    CLUB_SCHEMA_DIRECTORY,
    ClubManager,
    ClubSchemaSet,
    _caller_answer_reasons,
    budgets_for_board,
    merge_partial_caller_lists,
)
from appsec_review.jobs.job_independent_review_club.publication import (
    audit_published_sast_blindness,
    build_and_validate_handoff,
    publish_club_artifacts,
    serialize_club_run_result,
)
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RelationKind as GraphRelationKind,
    RelationRecord,
    RetrievalCore,
    SourceLocation,
    index_fingerprint,
    write_manifest,
)
from appsec_review.review.independence import ActorRecord, verify_independence
from appsec_review.review.independent_club import (
    FactOrigin,
    FollowupResolution,
    ReadingDirection,
)
from appsec_review.review.models import (
    Admissibility,
    EvidenceRelation,
    RelationKind,
)
from appsec_review.storage import canonical_json, file_sha256
from tests.config_support import toml_document

REPO_ROOT = Path(__file__).resolve().parents[3]
SNAPSHOT = "e" * 64


def _base_settings(
    *,
    teams: int,
    max_reanalysis_bounces: int,
    max_inflight: int = 4,
    max_areas: int = 16,
) -> IndependentClubSettings:
    raw_club = toml_document(REPO_ROOT / "appsec-review.toml")[
        "jobs"
    ]["job_independent_review_club"]["settings"]
    parsed = parse_independent_club_settings(raw_club)
    return replace(
        parsed,
        teams=teams,
        max_concurrent_inflight_calls=max_inflight,
        max_areas_per_run=max_areas,
        max_autonomous_followups_per_team=2,
        max_followup_depth=1,
        max_reanalysis_bounces=max_reanalysis_bounces,
    )


def _write_run_config(run_root: Path) -> None:
    cfg_dir = run_root / "data" / "configuration"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    resolved_bytes = canonical_json(
        {"jobs": {"job_inference_security_review": {"settings": {"source_dispositions": {}}}}}
    )
    (cfg_dir / "resolved.json").write_bytes(resolved_bytes)
    rsha = hashlib.sha256(resolved_bytes).hexdigest()
    (cfg_dir / "manifest.json").write_bytes(
        canonical_json(
            {
                "schema": "appsec-review/run-configuration/2",
                "resolved": {"path": "resolved.json", "sha256": rsha},
                "resolved_sha256": rsha,
            }
        )
    )


def _build_multi_area_fixture(
    run_root: Path,
    area_specs: tuple[tuple[str, str, str, str], ...],
) -> tuple[RetrievalCore, DissectionBoardScope, dict[str, dict[str, str]]]:
    _write_run_config(run_root)
    target_root = run_root.parent / f"target_{run_root.name}"
    src_entities: list[EntityRecord] = []
    graph_entities: list[EntityRecord] = []
    comp_entities: list[EntityRecord] = []
    sast_entities: list[EntityRecord] = []
    ids_by_comp: dict[str, dict[str, str]] = {}

    for comp_id, rel_path, fn_name, code_body in area_specs:
        full_src = target_root / rel_path
        full_src.parent.mkdir(parents=True, exist_ok=True)
        full_src.write_text(code_body, encoding="utf-8")
        manifest_rel = f"{comp_id}/pyproject.toml"
        (target_root / manifest_rel).write_text(f"[project]\nname = '{comp_id}'\n", encoding="utf-8")

        raw = code_body.encode("utf-8")
        fsha = hashlib.sha256(raw).hexdigest()
        loc = SourceLocation(
            SNAPSHOT, rel_path, fsha, 0, len(raw) - 1, 1, 3, 1, 1, {"tool": "fixture"}, "exact", 1.0
        )
        src_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": rel_path})
        sym_id = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"path": rel_path, "symbol": fn_name})
        sink_id = LogicalIdentity.derive(EntityKind.SINK_SITE, SNAPSHOT, {"path": rel_path, "sink": fn_name})
        sast_id = LogicalIdentity.derive(
            EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"path": rel_path, "alert": fn_name}
        )
        ids_by_comp[comp_id] = {
            "source_file": src_id.value,
            "symbol": sym_id.value,
            "sink_site": sink_id.value,
            "tool_observation": sast_id.value,
        }
        src_entities.append(
            EntityRecord(src_id, rel_path, rel_path, code_body, {"path": rel_path, "sha256": fsha}, loc)
        )
        graph_entities.extend((
            EntityRecord(
                sym_id,
                fn_name,
                fn_name,
                fn_name,
                {"kind": "function", "scope": {"scope_id": f"py:{comp_id}"}},
                loc,
            ),
            EntityRecord(
                sink_id,
                f"{fn_name}:sink",
                fn_name,
                code_body.splitlines()[1],
                {
                    "scope": {"scope_id": f"py:{comp_id}"},
                    "admissibility": {"direct_eligible": True},
                    "result": {
                        "sink_class": "security_sensitive",
                        "enclosing_function": {"symbol": sym_id.value},
                    },
                },
                loc,
            ),
        ))
        comp_entities.append(
            EntityRecord(
                LogicalIdentity.derive(EntityKind.COMPONENT, SNAPSHOT, {"component_id": comp_id}),
                comp_id,
                comp_id,
                f"component {comp_id}",
                {
                    "component_id": comp_id,
                    "name": comp_id,
                    "root": comp_id,
                    "manifest": manifest_rel,
                    "ecosystem": "python",
                },
                loc,
            )
        )
        sast_entities.append(
            EntityRecord(
                sast_id,
                f"SAST-{comp_id}",
                fn_name,
                "withheld scanner alert",
                {"rule_id": "scanner/sql-injection"},
                loc,
            )
        )

    shards: list[IndexIdentity] = []
    for name, sid, job_name, ents in (
        ("source", "src", "job_source_indexing", src_entities),
        ("graph", "gr", "job_code_graph_index", graph_entities),
        ("components", "comp", "job_component_inventory", comp_entities),
        ("observations", "obs", "job_evidence_collection", sast_entities),
    ):
        fp = index_fingerprint(
            name=name,
            target_snapshot=SNAPSHOT,
            producer_artifacts=[{"shard": sid}],
            tool_identity={"job": job_name},
            parser_identity="test/1",
            normalizer_identity="test/1",
            mapping_identity="test/1",
        )
        db_path = run_root / "data" / "indices" / name / sid / f"{fp}.sqlite"
        builder = IndexBuilder(db_path, name=name, fingerprint=fp, target_snapshot=SNAPSHOT, shard_id=sid)
        for ent in ents:
            builder.add_entity(ent)
        builder.add_coverage(f"{name}:{sid}", "complete", None)
        sha = builder.build()
        shards.append(
            IndexIdentity(
                name,
                "appsec-review/retrieval-index/2",
                sha,
                fp,
                db_path.relative_to(run_root).as_posix(),
                {"job": job_name},
                (),
                sid,
            )
        )

    manifest_path = run_root / "data" / "indices" / "manifests" / "accepted.json"
    write_manifest(
        manifest_path,
        run_id=run_root.name,
        target_snapshot=SNAPSHOT,
        target_root=target_root,
        indexes=tuple(shards),
    )
    msha = file_sha256(manifest_path)
    scope = assemble_dissection_board(run_root=run_root, manifest_path=manifest_path, manifest_sha256=msha)
    core = open_club_retrieval_core(
        run_root,
        manifest_path=manifest_path,
        manifest_sha256=msha,
        selection=scope.index_selection,
        read_view_sha256=scope.read_view_sha256,
    )
    return core, scope, ids_by_comp


def test_club_streaming_overlap_area1_challenges_while_team_claims_next_area_and_slow_area_reads(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import appsec_review.review.cells as cells_mod

    monkeypatch.setattr(cells_mod.time, "sleep", lambda _s: None)
    settings = _base_settings(teams=2, max_reanalysis_bounces=0, max_inflight=6)

    run_root = tmp_path / "runs" / "2026-12-15-9101"
    attempt_root = run_root / "jobs" / "job_independent_review_club" / "default" / "attempt_0001"
    attempt_root.mkdir(parents=True, exist_ok=True)

    core, scope, _ = _build_multi_area_fixture(
        run_root,
        (
            (
                "alpha",
                "alpha/query.py",
                "exec_alpha_sql",
                "def exec_alpha_sql(conn, raw: str):\n    return conn.execute(f\"SELECT * FROM t WHERE k='{raw}'\")\n# alpha\n",
            ),
            (
                "beta",
                "beta/slow_worker.py",
                "run_beta_job",
                "def run_beta_job(arg: str) -> int:\n    return len(arg)\n# beta\n",
            ),
            (
                "gamma",
                "gamma/export.py",
                "export_gamma_tar",
                "def export_gamma_tar(member: str):\n    return open('/srv/out/' + member, 'rb').read()\n# gamma\n",
            ),
        ),
    )

    alpha_claimed = threading.Event()
    gamma_claimed = threading.Event()
    alpha_blue_done = threading.Event()
    release_beta_reader = threading.Event()

    def _check_unblock_beta() -> None:
        if gamma_claimed.is_set() and alpha_blue_done.is_set():
            release_beta_reader.set()

    def _infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        task_name = str(req.task_input.get("task"))
        inner = dict(req.task_input.get("input") or {})
        area_ents = inner.get("area_entities") or []
        sym_lbl = next((e["label"] for e in area_ents if e.get("kind") == "symbol"), "A1")
        sink_lbl = next((e["label"] for e in area_ents if e.get("kind") == "sink_site"), sym_lbl)

        if req.role == "club_team_lead" and task_name == "select_and_frame_area":
            (offered,) = inner["available_areas"]
            chosen = str(offered["area_id"])
            payload: dict[str, Any] = {
                "schema": "appsec-review/club-lead-selection/1",
                "area_id": chosen,
                "selection_reason": f"Claim {chosen}.",
                "outside_in_question": "Boundary promise?",
                "inside_out_question": "Implementation guard?",
                "shared_boundaries_noted": [],
            }
        elif req.role in {"club_outside_in_reviewer", "club_inside_out_reviewer"}:
            direction = "outside_in" if req.role == "club_outside_in_reviewer" else "inside_out"
            area_id = str((inner.get("area") or {}).get("area_id") or "")
            if area_id == "area:beta" and direction == "inside_out":
                # Slow Area 2 reader blocks until BOTH Area 1 finished Blue challenge AND Team 1 claimed Area 3!
                assert release_beta_reader.wait(timeout=5.0), (
                    "Area 1 Blue challenge and Area 3 claim did not complete concurrently while Area 2 read"
                )
            payload = {
                "schema": "appsec-review/club-reviewer-observation/1",
                "direction": direction,
                "prediction": "Validated input.",
                "observation_summary": f"Inspected {sym_lbl} and {sink_lbl}.",
                "citations": [sym_lbl, sink_lbl],
                "strongest_counterevidence": "None.",
                "counterevidence_citations": [],
                "uncertainty_and_limits": "Bounded.",
                "missing_fact": None,
                "missing_supplier": None,
            }
        elif req.role == "club_team_lead" and task_name == "reconcile_readings":
            area_id = str((inner.get("area") or {}).get("area_id") or "")
            if area_id == "area:alpha":
                payload = {
                    "schema": "appsec-review/club-lead-reconciliation/1",
                    "outcome": "propositions_emitted",
                    "reconciliation_summary": "Alpha interpolates raw SQL parameter.",
                    "propositions": [
                        {
                            "neutral_predicate": "exec_alpha_sql interpolates raw directly into SELECT query.",
                            "security_predicate": "sql_injection",
                            "cwe_id": "CWE-89",
                            "affected_entities": [sink_lbl],
                            "citations": [sym_lbl, sink_lbl],
                            "lead_position": "disagrees_proceed",
                        }
                    ],
                    "cross_team_questions": [],
                    "followup_requests": [],
                }
            elif area_id == "area:gamma":
                payload = {
                    "schema": "appsec-review/club-lead-reconciliation/1",
                    "outcome": "propositions_emitted",
                    "reconciliation_summary": "Gamma joins untrusted member path.",
                    "propositions": [
                        {
                            "neutral_predicate": "export_gamma_tar joins member directly onto /srv/out/ before open.",
                            "security_predicate": "path_traversal",
                            "cwe_id": "CWE-22",
                            "affected_entities": [sink_lbl],
                            "citations": [sym_lbl, sink_lbl],
                            "lead_position": "disagrees_proceed",
                        }
                    ],
                    "cross_team_questions": [],
                    "followup_requests": [],
                }
            else:
                payload = {
                    "schema": "appsec-review/club-lead-reconciliation/1",
                    "outcome": "no_claim",
                    "reconciliation_summary": "Beta computes string length only.",
                    "propositions": [],
                    "cross_team_questions": [],
                    "followup_requests": [],
                }
        else:
            area_id = str((inner.get("area") or {}).get("area_id") or "")
            if area_id == "area:alpha":
                # Prove Team 1 claims Area 3 WITHOUT waiting for Area 1's Embedded Blue challenge to finish!
                assert gamma_claimed.wait(timeout=5.0), (
                    "Team 1 waited for Area 1 Embedded Blue instead of immediately claiming Area 3"
                )
            props_in = inner.get("propositions") or []
            payload = {
                "schema": "appsec-review/club-blue-challenge/1",
                "challenges": [
                    {
                        "proposition_index": int(p["proposition_index"]),
                        "disposition": "narrows",
                        "scope_critique": f"Applies when caller does not pre-filter on {area_id}.",
                        "alternative_explanation": "Internal admin callers validate.",
                        "citations": list(p["citations"])[:2] or [sym_lbl],
                    }
                    for p in props_in
                ],
            }
            if area_id == "area:alpha":
                alpha_blue_done.set()
                _check_unblock_beta()

        raw = json.dumps({"schema": req.schema, "action": "final", "result": payload})
        return ModelResult(proposal=json.loads(raw), input_tokens=40, output_tokens=20, raw_response=raw)

    mgr = ClubManager(
        run_root=run_root,
        attempt_root=attempt_root,
        repository_root=REPO_ROOT,
        run_id=run_root.name,
        attempt_id="attempt_0001",
        settings=settings,
        scope=scope,
        core=core,
        infer=_infer,
        retry_backoff_seconds=(),
    )

    orig_claim = mgr.store.claim_primary_area

    def _tracked_claim(lead_token, area_id: str, reason: str):
        res = orig_claim(lead_token, area_id, reason)
        if res[0] and area_id == "area:alpha":
            alpha_claimed.set()
        elif res[0] and area_id == "area:gamma":
            gamma_claimed.set()
            _check_unblock_beta()
        return res

    monkeypatch.setattr(mgr.store, "claim_primary_area", _tracked_claim)

    orig_select = mgr._select_and_claim_area

    def _second_team_selects_after_the_first_claim(team, iteration: int):
        if team.team_id != mgr._teams[0].team_id:
            assert alpha_claimed.wait(timeout=5.0)
        return orig_select(team, iteration)

    monkeypatch.setattr(mgr, "_select_and_claim_area", _second_team_selects_after_the_first_claim)

    result = mgr.run()
    assert result.accounting.areas_closed == 3
    assert len(result.verifier_propositions) == 2
    assert result.stage_transitions == mgr.stage_transitions

    ev_by_stage_subject = {(ev.stage, ev.subject_id): ev for ev in result.stage_transitions}
    assert ("discovery_started", "area:alpha") in ev_by_stage_subject
    assert ("discovery_emitted", "area:alpha") in ev_by_stage_subject
    assert ("verify_completed", "area:alpha") in ev_by_stage_subject
    assert ("claim_settled", "area:alpha") in ev_by_stage_subject
    assert ("discovery_started", "area:gamma") in ev_by_stage_subject
    assert ("claim_settled", "area:beta") in ev_by_stage_subject

    # Team 1 claimed Area 3 before Area 1 settled, and Area 1 settled through Blue before Area 2 finished!
    assert (
        ev_by_stage_subject[("discovery_started", "area:gamma")].timestamp_ns
        <= ev_by_stage_subject[("claim_settled", "area:alpha")].timestamp_ns
    )
    assert (
        ev_by_stage_subject[("verify_completed", "area:alpha")].timestamp_ns
        <= ev_by_stage_subject[("claim_settled", "area:alpha")].timestamp_ns
        <= ev_by_stage_subject[("claim_settled", "area:beta")].timestamp_ns
    )

    spool = mgr.handoff_spool
    assert spool is not None
    spool_root = attempt_root / "handoff_spool"
    for empty_sub in (
        "staging",
        "analysis_inbox",
        "analysis_claimed",
        "judging_inbox",
        "judging_claimed",
        "settled_inbox",
        "settled_claimed",
    ):
        assert list((spool_root / empty_sub).iterdir()) == []
    assert len(spool.read_done("analysis")) >= 3
    assert len(spool.read_done("judging")) == 2
    assert len(spool.read_done("settled")) == 3


def test_club_one_and_two_bounce_reanalysis_on_blue_narrows_and_unresolved_preserves_blindness(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import appsec_review.review.cells as cells_mod

    monkeypatch.setattr(cells_mod.time, "sleep", lambda _s: None)
    settings = _base_settings(teams=1, max_reanalysis_bounces=2, max_inflight=2, max_areas=1)

    run_root = tmp_path / "runs" / "2026-12-15-9102"
    attempt_root = run_root / "jobs" / "job_independent_review_club" / "default" / "attempt_0001"
    attempt_root.mkdir(parents=True, exist_ok=True)
    _write_run_config(run_root)

    target_root = run_root.parent / "target_9102"
    sink_rel = "ledger/writer.py"
    caller_rel = "batch/ingest.py"
    sink_code = (
        "def write_tenant_row(conn, tenant_id: str, payload: str):\n"
        "    return conn.execute(f\"INSERT INTO rows VALUES ('{tenant_id}', '{payload}')\")\n"
    )
    caller_code = (
        "def run_batch_import(conn, raw_batch: list[tuple[str, str]]):\n"
        "    for tid, body in raw_batch:\n"
        "        write_tenant_row(conn, tid, body)\n"
    )
    for comp, rel, body in (("ledger", sink_rel, sink_code), ("batch", caller_rel, caller_code)):
        p = target_root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
        (target_root / comp / "pyproject.toml").write_text(f"[project]\nname = '{comp}'\n", encoding="utf-8")

    sink_loc = SourceLocation(
        SNAPSHOT,
        sink_rel,
        hashlib.sha256(sink_code.encode("utf-8")).hexdigest(),
        0,
        len(sink_code) - 1,
        1,
        2,
        1,
        1,
        {"tool": "fixture"},
        "exact",
        1.0,
    )
    caller_loc = SourceLocation(
        SNAPSHOT,
        caller_rel,
        hashlib.sha256(caller_code.encode("utf-8")).hexdigest(),
        0,
        len(caller_code) - 1,
        1,
        3,
        1,
        1,
        {"tool": "fixture"},
        "exact",
        1.0,
    )

    sink_src_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": sink_rel})
    caller_src_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": caller_rel})
    callee_sym_id = LogicalIdentity.derive(
        EntityKind.SYMBOL, SNAPSHOT, {"path": sink_rel, "symbol": "write_tenant_row"}
    )
    caller_sym_id = LogicalIdentity.derive(
        EntityKind.SYMBOL, SNAPSHOT, {"path": caller_rel, "symbol": "run_batch_import"}
    )
    sink_site_id = LogicalIdentity.derive(
        EntityKind.SINK_SITE, SNAPSHOT, {"path": sink_rel, "sink": "write_tenant_row"}
    )
    call_site_id = LogicalIdentity.derive(
        EntityKind.CALL_SITE, SNAPSHOT, {"path": caller_rel, "call": "write_tenant_row@3"}
    )
    guard2_id = LogicalIdentity.derive(
        EntityKind.GUARD_FACT, SNAPSHOT, {"path": caller_rel, "guard": "tenant_allowlist_partial"}
    )
    sast_obs_id = LogicalIdentity.derive(
        EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"path": sink_rel, "alert": "sqli-001"}
    )

    src_ents = [
        EntityRecord(sink_src_id, sink_rel, sink_rel, sink_code, {"path": sink_rel}, sink_loc),
        EntityRecord(caller_src_id, caller_rel, caller_rel, caller_code, {"path": caller_rel}, caller_loc),
    ]
    call_graph_ents = [
        EntityRecord(
            callee_sym_id,
            "write_tenant_row",
            "write_tenant_row",
            "write_tenant_row",
            {"kind": "function", "scope": {"scope_id": "py:ledger"}},
            sink_loc,
        ),
        EntityRecord(
            caller_sym_id,
            "run_batch_import",
            "run_batch_import",
            "run_batch_import",
            {"kind": "function", "scope": {"scope_id": "py:batch"}},
            caller_loc,
        ),
        EntityRecord(
            sink_site_id,
            "write_tenant_row:sink",
            "write_tenant_row",
            sink_code.splitlines()[1],
            {
                "scope": {"scope_id": "py:ledger"},
                "admissibility": {"direct_eligible": True},
                "result": {
                    "sink_class": "sql_execution",
                    "enclosing_function": {"symbol": callee_sym_id.value},
                },
            },
            sink_loc,
        ),
        EntityRecord(
            call_site_id,
            "run_batch_import->write_tenant_row",
            "write_tenant_row",
            caller_code.splitlines()[2],
            {
                "scope": {"scope_id": "py:ledger"},
                "result": {
                    "caller": {"symbol": caller_sym_id.value},
                    "callee": {"symbol": callee_sym_id.value, "dispatch": "direct"},
                },
            },
            caller_loc,
        ),
        EntityRecord(
            guard2_id,
            "guard:tenant_allowlist_partial",
            "tenant_allowlist_partial",
            "partial allowlist check on interactive endpoint only",
            {
                "scope": {"scope_id": "py:batch"},
                "admissibility": {"direct_eligible": True},
                "result": {"guard_state": "partial", "sink": {"sink_site": sink_site_id.value}},
            },
            caller_loc,
        ),
    ]
    call_graph_rels = [
        RelationRecord(
            kind=GraphRelationKind.CALLS,
            source_id=call_site_id.value,
            target_id=callee_sym_id.value,
            exact=True,
            confidence=1.0,
        ),
        RelationRecord(
            kind=GraphRelationKind.CONTAINS,
            source_id=caller_sym_id.value,
            target_id=call_site_id.value,
            exact=True,
            confidence=1.0,
        ),
    ]
    comp_ents = [
        EntityRecord(
            LogicalIdentity.derive(EntityKind.COMPONENT, SNAPSHOT, {"component_id": "ledger"}),
            "ledger",
            "ledger",
            "component ledger",
            {
                "component_id": "ledger",
                "name": "ledger",
                "root": "ledger",
                "manifest": "ledger/pyproject.toml",
                "ecosystem": "python",
            },
            sink_loc,
        ),
        EntityRecord(
            LogicalIdentity.derive(EntityKind.COMPONENT, SNAPSHOT, {"component_id": "batch"}),
            "batch",
            "batch",
            "component batch",
            {
                "component_id": "batch",
                "name": "batch",
                "root": "batch",
                "manifest": "batch/pyproject.toml",
                "ecosystem": "python",
            },
            caller_loc,
        ),
    ]
    sast_ents = [
        EntityRecord(
            sast_obs_id,
            "SAST-SQLI",
            "write_tenant_row",
            "scanner SQLi observation must stay blind",
            {"rule_id": "scanner/sqli"},
            sink_loc,
        )
    ]

    shards: list[IndexIdentity] = []
    for name, sid, producer_meta, ents, rels in (
        ("source", "src", {"job": "job_source_indexing"}, src_ents, ()),
        (
            "graph",
            "call_site",
            {"job": "job_code_graph_index", "family": "call_site", "scope_id": "py:ledger"},
            call_graph_ents,
            call_graph_rels,
        ),
        ("components", "comp", {"job": "job_component_inventory"}, comp_ents, ()),
        ("observations", "obs", {"job": "job_evidence_collection"}, sast_ents, ()),
    ):
        fp = index_fingerprint(
            name=name,
            target_snapshot=SNAPSHOT,
            producer_artifacts=[{"shard": sid}],
            tool_identity=producer_meta,
            parser_identity="test/1",
            normalizer_identity="test/1",
            mapping_identity="test/1",
        )
        db_path = run_root / "data" / "indices" / name / sid / f"{fp}.sqlite"
        builder = IndexBuilder(db_path, name=name, fingerprint=fp, target_snapshot=SNAPSHOT, shard_id=sid)
        for ent in ents:
            builder.add_entity(ent)
        for rel in rels:
            builder.add_relation(rel)
        builder.add_coverage(f"{name}:{sid}", "complete", None)
        sha = builder.build()
        shards.append(
            IndexIdentity(
                name,
                "appsec-review/retrieval-index/2",
                sha,
                fp,
                db_path.relative_to(run_root).as_posix(),
                producer_meta,
                (),
                sid,
            )
        )

    manifest_path = run_root / "data" / "indices" / "manifests" / "accepted.json"
    write_manifest(
        manifest_path,
        run_id=run_root.name,
        target_snapshot=SNAPSHOT,
        target_root=target_root,
        indexes=tuple(shards),
    )
    msha = file_sha256(manifest_path)
    scope = assemble_dissection_board(run_root=run_root, manifest_path=manifest_path, manifest_sha256=msha)
    core = open_club_retrieval_core(
        run_root,
        manifest_path=manifest_path,
        manifest_sha256=msha,
        selection=scope.index_selection,
        read_view_sha256=scope.read_view_sha256,
    )

    reanalysis_seen: list[dict[str, Any]] = []
    blue_round = [0]

    r0_summary = "Round-0 Lead private narrative: broad SQL interpolation in write_tenant_row."
    b0_critique = "Bounce-0 Blue scope critique: interactive route validates tenant_id; check 1-hop batch caller."
    b0_alt = f"Bounce-0 Blue alt explanation mentioning club_blue_challenger and cell-{'f' * 64}."
    b1_summary = "Bounce-1 Lead private narrative: narrowed to 1-hop run_batch_import caller path."
    b1_critique = "Bounce-1 Blue unresolved critique: verify partial guard_fact on batch allowlist."
    b1_alt = "Bounce-1 Blue alt explanation: partial allowlist guard does not parameterize payload."
    b2_summary = "Bounce-2 Lead private narrative: confirmed unparameterized payload past partial guard."

    def _infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        task_name = str(req.task_input.get("task"))
        inner = dict(req.task_input.get("input") or {})
        area_ents = inner.get("area_entities") or []
        callee_lbl = next(
            (e["label"] for e in area_ents if e.get("kind") == "symbol" and e.get("name") == "write_tenant_row"),
            next((e["label"] for e in area_ents if e.get("kind") == "symbol"), "A1"),
        )
        sink_lbl = next((e["label"] for e in area_ents if e.get("kind") == "sink_site"), callee_lbl)
        caller_lbl = next(
            (e["label"] for e in area_ents if e.get("kind") == "symbol" and e.get("name") == "run_batch_import"),
            None,
        )
        guard_lbl = next((e["label"] for e in area_ents if e.get("kind") == "guard_fact"), None)

        if req.role == "club_team_lead" and task_name == "select_and_frame_area":
            payload: dict[str, Any] = {
                "schema": "appsec-review/club-lead-selection/1",
                "area_id": "area:ledger",
                "selection_reason": "Inspect ledger SQL writer.",
                "outside_in_question": "Which callers invoke write_tenant_row?",
                "inside_out_question": "Are SQL parameters bound?",
                "shared_boundaries_noted": ["area:batch"],
            }
        elif req.role in {"club_outside_in_reviewer", "club_inside_out_reviewer"}:
            direction = "outside_in" if req.role == "club_outside_in_reviewer" else "inside_out"
            # Initial slice for area:ledger must NOT yet contain caller_sym_id!
            assert caller_lbl is None
            payload = {
                "schema": "appsec-review/club-reviewer-observation/1",
                "direction": direction,
                "prediction": f"Initial {direction} reading of ledger.",
                "observation_summary": f"Sealed {direction} summary citing {callee_lbl} and {sink_lbl}.",
                "citations": [callee_lbl, sink_lbl],
                "strongest_counterevidence": "No parameter binding in write_tenant_row.",
                "counterevidence_citations": [],
                "uncertainty_and_limits": "Caller module outside initial ledger slice.",
                "missing_fact": None,
                "missing_supplier": None,
            }
        elif req.role == "club_team_lead" and task_name == "reconcile_readings":
            phase = str(inner.get("phase_name") or "reconcile_readings")
            if phase == "reconcile_readings":
                payload = {
                    "schema": "appsec-review/club-lead-reconciliation/1",
                    "outcome": "propositions_emitted",
                    "reconciliation_summary": r0_summary,
                    "propositions": [
                        {
                            "neutral_predicate": (
                                "write_tenant_row interpolates tenant_id and payload into INSERT SQL."
                            ),
                            "security_predicate": "sql_injection",
                            "cwe_id": "CWE-89",
                            "affected_entities": [callee_lbl, sink_lbl],
                            "citations": [callee_lbl, sink_lbl],
                            "lead_position": "disagrees_proceed",
                        }
                    ],
                    "cross_team_questions": [],
                    "followup_requests": [],
                }
            elif phase == "reconcile_reanalysis_b1":
                reanalysis_seen.append(inner)
                # 1-hop SAST-blind caller lookup must have injected run_batch_import!
                assert caller_lbl is not None
                assert caller_lbl in (inner.get("caller_reachability") or {}).get("caller_entities", ())
                payload = {
                    "schema": "appsec-review/club-lead-reconciliation/1",
                    "outcome": "propositions_emitted",
                    "reconciliation_summary": b1_summary,
                    "propositions": [
                        {
                            "neutral_predicate": (
                                "When invoked from run_batch_import, write_tenant_row interpolates "
                                "untrusted batch payload into INSERT SQL without parameter binding."
                            ),
                            "security_predicate": "sql_injection",
                            "cwe_id": "CWE-89",
                            "affected_entities": [callee_lbl, sink_lbl],
                            "citations": [callee_lbl, sink_lbl, caller_lbl],
                            "lead_position": "agrees_narrowed",
                        }
                    ],
                    "cross_team_questions": [],
                    "followup_requests": [
                        {
                            "subject_anchor": "batch/ingest.py",
                            "deciding_question": "Does batch/ingest.py apply any guard before write_tenant_row?",
                            "evidence_already_examined": [callee_lbl, caller_lbl],
                            "missing_evidence_description": "Check batch guard facts.",
                            "appropriate_supplier": "job_code_graph_index",
                        }
                    ],
                }
            else:
                assert phase == "reconcile_reanalysis_b2"
                reanalysis_seen.append(inner)
                assert caller_lbl is not None
                assert guard_lbl is not None
                payload = {
                    "schema": "appsec-review/club-lead-reconciliation/1",
                    "outcome": "propositions_emitted",
                    "reconciliation_summary": b2_summary,
                    "propositions": [
                        {
                            "neutral_predicate": (
                                "run_batch_import passes raw batch payload past partial tenant allowlist "
                                "directly into write_tenant_row SQL string interpolation."
                            ),
                            "security_predicate": "sql_injection",
                            "cwe_id": "CWE-89",
                            "affected_entities": [callee_lbl, sink_lbl],
                            "citations": [callee_lbl, sink_lbl, caller_lbl, guard_lbl],
                            "lead_position": "agrees_narrowed",
                        }
                    ],
                    "cross_team_questions": [],
                    "followup_requests": [],
                }
        else:
            b_idx = blue_round[0]
            blue_round[0] += 1
            props_in = inner.get("propositions") or []
            if b_idx == 0:
                payload = {
                    "schema": "appsec-review/club-blue-challenge/1",
                    "challenges": [
                        {
                            "proposition_index": 0,
                            "disposition": "narrows",
                            "scope_critique": b0_critique,
                            "alternative_explanation": b0_alt,
                            "citations": list(props_in[0]["citations"])[:2],
                        }
                    ],
                }
            else:
                # Bounce 1 Blue cites the partial guard_fact resolved from batch!
                cite_for_b1 = guard_lbl if guard_lbl is not None else (caller_lbl or callee_lbl)
                payload = {
                    "schema": "appsec-review/club-blue-challenge/1",
                    "challenges": [
                        {
                            "proposition_index": 0,
                            "disposition": "unresolved",
                            "scope_critique": b1_critique,
                            "alternative_explanation": b1_alt,
                            "citations": [cite_for_b1],
                        }
                    ],
                }

        raw = json.dumps({"schema": req.schema, "action": "final", "result": payload})
        return ModelResult(proposal=json.loads(raw), input_tokens=50, output_tokens=25, raw_response=raw)

    mgr = ClubManager(
        run_root=run_root,
        attempt_root=attempt_root,
        repository_root=REPO_ROOT,
        run_id=run_root.name,
        attempt_id="attempt_0001",
        settings=settings,
        scope=scope,
        core=core,
        infer=_infer,
        retry_backoff_seconds=(),
    )
    result = mgr.run()

    # Verify both bounce 1 and bounce 2 ran with sanitized SAST-blind ReanalysisTickets!
    assert len(reanalysis_seen) == 2
    t1_doc = reanalysis_seen[0]["reanalysis_ticket"]
    t2_doc = reanalysis_seen[1]["reanalysis_ticket"]
    assert t1_doc["bounce_index"] == 1
    assert t2_doc["bounce_index"] == 2
    for t_doc in (t1_doc, t2_doc):
        q_joined = " ".join(t_doc["sanitized_questions"])
        assert "club_blue_challenger" not in q_joined
        assert "asr:tool_observation:" not in q_joined
        assert all(not str(e).startswith("asr:tool_observation:") for e in t_doc["target_entities"])

    # SealedObservation records remain 100% untouched with FactOrigin.INDEPENDENT!
    assert len(result.sealed_observations) == 2
    for obs in result.sealed_observations:
        assert obs.area_id == "area:ledger"
        assert obs.fact_origin is FactOrigin.INDEPENDENT
        assert caller_sym_id.value not in obs.citations
        assert guard2_id.value not in obs.citations
        assert obs.to_dict()["seal_sha256"] == obs.seal_sha256
    assert [o.direction for o in result.sealed_observations] == [
        ReadingDirection.INSIDE_OUT,
        ReadingDirection.OUTSIDE_IN,
    ]

    # Followup during bounce 1 resolved within quota!
    assert any(r.resolution is FollowupResolution.DISPATCHED_DEPTH1 for r in result.followup_records)

    # Single narrowed proposition with enriched SAST-blind 1-hop caller + guard citations!
    assert len(result.verifier_propositions) == 1
    assert result.accounting.propositions_emitted == 1
    prop = result.verifier_propositions[0]
    assert "run_batch_import" in prop.neutral_predicate
    assert "partial tenant allowlist" in prop.neutral_predicate
    assert caller_sym_id.value in prop.admitted_evidence_ids
    assert guard2_id.value in prop.admitted_evidence_ids
    assert all(not eid.startswith("asr:tool_observation:") for eid in prop.admitted_evidence_ids)

    # Verifier view is 100% free of Blue/reanalysis prose, while forbidden_markers & actors capture all bounces!
    v_view_str = json.dumps(prop.verifier_view(), sort_keys=True)
    for forbidden_prose in (r0_summary, b0_critique, b1_summary, b1_critique, b1_alt, b2_summary):
        assert forbidden_prose not in v_view_str
        assert forbidden_prose[:240] in prop.forbidden_markers

    # Selection + 2 directional readers + Round-0 Lead + Bounce-0 Blue + Bounce-1 Lead + Bounce-1 Blue + Bounce-2 Lead = 8 actors!
    origin_actors = [ActorRecord(**rec) for rec in prop.origin_actor_records]
    assert len(origin_actors) == 8
    for act in origin_actors:
        assert act.actor_id in prop.forbidden_markers

    blind_verifier = ActorRecord(
        actor_id="actor-" + "9" * 64,
        provider="anthropic",
        model="claude-sonnet-5",
        conversation_id="fresh-blind-verifier-conv",
    )
    supporting_rels = [
        EvidenceRelation(
            relation_id=f"rel_{idx}",
            claim_id=prop.claim_id,
            predicate=pred,
            kind=RelationKind.SUPPORTS,
            entity_id=prop.affected_entities[0],
            entity_kind="symbol",
            admissibility=Admissibility.DIRECT,
            shard_id="graph:call_site",
            content_sha256="a" * 64,
            locator="ledger/writer.py:1-2",
            complete=True,
            producing_cell_id="cell-blind-verifier",
            retrieval_receipt_sha256="b" * 64,
        )
        for idx, pred in enumerate(prop.required_predicates)
    ]
    clean_bytes = canonical_json(prop.verifier_view())
    ok_clean, gaps_clean = verify_independence(
        blind_verifier,
        origin_actors,
        clean_bytes,
        prop.forbidden_markers,
        supporting_rels,
        prop.required_predicates,
        {"b" * 64},
        claim_id=prop.claim_id,
    )
    assert ok_clean is True and gaps_clean == []

    # Reusing bounce-2 Lead actor or leaking bounce-1 Blue critique must fail verify_independence!
    ok_reused, gaps_reused = verify_independence(
        origin_actors[-1],
        origin_actors,
        clean_bytes,
        prop.forbidden_markers,
        supporting_rels,
        prop.required_predicates,
        {"b" * 64},
        claim_id=prop.claim_id,
    )
    assert ok_reused is False
    assert any(g.reason == "verifier_actor_not_distinct" for g in gaps_reused)

    ok_leaked, gaps_leaked = verify_independence(
        blind_verifier,
        origin_actors,
        clean_bytes + b1_critique.encode("utf-8"),
        prop.forbidden_markers,
        supporting_rels,
        prop.required_predicates,
        {"b" * 64},
        claim_id=prop.claim_id,
    )
    assert ok_leaked is False
    assert any(g.reason == "verifier_request_contains_forbidden_marker" for g in gaps_leaked)

    state_doc = serialize_club_run_result(result)
    audit_published_sast_blindness(state_doc, label="two_bounce_state")
    published_refs = publish_club_artifacts(run_root=run_root, attempt_root=attempt_root, state_doc=state_doc)
    handoff_doc = build_and_validate_handoff(
        repository_root=REPO_ROOT,
        settings=settings,
        published_refs_doc=published_refs,
    )
    schemas = ClubSchemaSet(REPO_ROOT / CLUB_SCHEMA_DIRECTORY)
    assert schemas.errors("handoff", handoff_doc) == []


def test_club_reanalysis_short_circuits_on_unchanged_digest_and_withdraws_falsified_claim(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import appsec_review.review.cells as cells_mod

    monkeypatch.setattr(cells_mod.time, "sleep", lambda _s: None)
    settings = _base_settings(teams=2, max_reanalysis_bounces=2, max_inflight=4)

    run_root = tmp_path / "runs" / "2026-12-15-9103"
    attempt_root = run_root / "jobs" / "job_independent_review_club" / "default" / "attempt_0001"
    attempt_root.mkdir(parents=True, exist_ok=True)

    core, scope, _ = _build_multi_area_fixture(
        run_root,
        (
            (
                "unchanged",
                "unchanged/handler.py",
                "run_unchanged_cmd",
                "def run_unchanged_cmd(flag: str):\n    return os.system('tool ' + flag)\n# unchanged\n",
            ),
            (
                "falsified",
                "falsified/safe_sql.py",
                "query_bound_account",
                "def query_bound_account(conn, uid: str):\n    return conn.execute('SELECT 1 WHERE id = ?', (uid,))\n# safe\n",
            ),
        ),
    )

    sel_idx = [0]
    sel_lock = threading.Lock()
    dispatched_phases: list[tuple[str, str]] = []

    def _infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        task_name = str(req.task_input.get("task"))
        inner = dict(req.task_input.get("input") or {})
        area_ents = inner.get("area_entities") or []
        sym_lbl = next((e["label"] for e in area_ents if e.get("kind") == "symbol"), "A1")
        sink_lbl = next((e["label"] for e in area_ents if e.get("kind") == "sink_site"), sym_lbl)

        if req.role == "club_team_lead" and task_name == "select_and_frame_area":
            avail = [str(b["area_id"]) for b in inner["available_areas"]]
            with sel_lock:
                chosen = avail[sel_idx[0] % len(avail)]
                sel_idx[0] += 1
            payload: dict[str, Any] = {
                "schema": "appsec-review/club-lead-selection/1",
                "area_id": chosen,
                "selection_reason": f"Inspect {chosen}.",
                "outside_in_question": "Contract?",
                "inside_out_question": "Guards?",
                "shared_boundaries_noted": [],
            }
        elif req.role in {"club_outside_in_reviewer", "club_inside_out_reviewer"}:
            direction = "outside_in" if req.role == "club_outside_in_reviewer" else "inside_out"
            payload = {
                "schema": "appsec-review/club-reviewer-observation/1",
                "direction": direction,
                "prediction": "Safe execution.",
                "observation_summary": f"Observed {sym_lbl} and {sink_lbl}.",
                "citations": [sym_lbl, sink_lbl],
                "strongest_counterevidence": "None.",
                "counterevidence_citations": [],
                "uncertainty_and_limits": "None.",
                "missing_fact": None,
                "missing_supplier": None,
            }
        elif req.role == "club_team_lead" and task_name == "reconcile_readings":
            area_id = str((inner.get("area") or {}).get("area_id") or "")
            phase = str(inner.get("phase_name") or "reconcile_readings")
            with sel_lock:
                dispatched_phases.append((area_id, phase))
            if area_id == "area:unchanged":
                # Both Round-0 and Bounce-1 return identical predicate, entities, citations, and position!
                payload = {
                    "schema": "appsec-review/club-lead-reconciliation/1",
                    "outcome": "propositions_emitted",
                    "reconciliation_summary": f"Phase {phase} unchanged summary.",
                    "propositions": [
                        {
                            "neutral_predicate": "run_unchanged_cmd concatenates flag into os.system shell string.",
                            "security_predicate": "command_injection",
                            "cwe_id": "CWE-78",
                            "affected_entities": [callee := sym_lbl, sink_lbl],
                            "citations": [callee, sink_lbl],
                            "lead_position": "disagrees_proceed",
                        }
                    ],
                    "cross_team_questions": [],
                    "followup_requests": [],
                }
            else:
                if phase == "reconcile_readings":
                    payload = {
                        "schema": "appsec-review/club-lead-reconciliation/1",
                        "outcome": "propositions_emitted",
                        "reconciliation_summary": "Initial mistaken SQLi hypothesis on query_bound_account.",
                        "propositions": [
                            {
                                "neutral_predicate": "query_bound_account executes SQL with uid.",
                                "security_predicate": "sql_injection",
                                "cwe_id": "CWE-89",
                                "affected_entities": [sym_lbl, sink_lbl],
                                "citations": [sym_lbl, sink_lbl],
                                "lead_position": "disagrees_proceed",
                            }
                        ],
                        "cross_team_questions": [],
                        "followup_requests": [],
                    }
                else:
                    # Bounce 1 withdraws the falsified proposition cleanly!
                    payload = {
                        "schema": "appsec-review/club-lead-reconciliation/1",
                        "outcome": "no_claim",
                        "reconciliation_summary": "Withdrawn: query_bound_account binds uid via parameterized tuple.",
                        "propositions": [],
                        "cross_team_questions": [],
                        "followup_requests": [],
                    }
        else:
            area_id = str((inner.get("area") or {}).get("area_id") or "")
            with sel_lock:
                dispatched_phases.append((area_id, "blue"))
            disp = "narrows" if area_id == "area:unchanged" else "contradicts"
            payload = {
                "schema": "appsec-review/club-blue-challenge/1",
                "challenges": [
                    {
                        "proposition_index": 0,
                        "disposition": disp,
                        "scope_critique": f"Challenge ({disp}) on {area_id}.",
                        "alternative_explanation": "Parameterized query / restricted caller.",
                        "citations": [sym_lbl],
                    }
                ],
            }

        raw = json.dumps({"schema": req.schema, "action": "final", "result": payload})
        return ModelResult(proposal=json.loads(raw), input_tokens=40, output_tokens=20, raw_response=raw)

    mgr = ClubManager(
        run_root=run_root,
        attempt_root=attempt_root,
        repository_root=REPO_ROOT,
        run_id=run_root.name,
        attempt_id="attempt_0001",
        settings=settings,
        scope=scope,
        core=core,
        infer=_infer,
        retry_backoff_seconds=(),
    )
    result = mgr.run()

    # Neither area may dispatch bounce 2 or a second Blue challenge!
    assert ("area:unchanged", "reconcile_reanalysis_b1") in dispatched_phases
    assert ("area:unchanged", "reconcile_reanalysis_b2") not in dispatched_phases
    assert dispatched_phases.count(("area:unchanged", "blue")) == 1

    assert ("area:falsified", "reconcile_reanalysis_b1") in dispatched_phases
    assert ("area:falsified", "reconcile_reanalysis_b2") not in dispatched_phases
    assert dispatched_phases.count(("area:falsified", "blue")) == 1

    settled_by_area = {
        ev.subject_id: ev for ev in result.stage_transitions if ev.stage == "claim_settled"
    }
    assert settled_by_area["area:unchanged"].bounce_index == 1
    assert settled_by_area["area:unchanged"].detail == "unchanged_proposition_digest"
    assert settled_by_area["area:falsified"].bounce_index == 1
    assert settled_by_area["area:falsified"].detail == "withdrawn_on_reanalysis"

    # Falsified area emits 0 propositions; unchanged area emits 1 proposition!
    assert [p.area_id for p in result.verifier_propositions] == ["area:unchanged"]
    assert result.accounting.propositions_emitted == 1
    rec_by_area = {r["area_id"]: r for r in result.reconciliations}
    assert rec_by_area["area:falsified"]["outcome"] == "no_claim"
    assert rec_by_area["area:falsified"]["propositions"] == []


def test_club_deterministic_canonical_outputs_under_worker_jitter(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import appsec_review.review.cells as cells_mod

    real_sleep = time.sleep
    monkeypatch.setattr(cells_mod.time, "sleep", lambda _s: None)
    settings = _base_settings(teams=2, max_reanalysis_bounces=1, max_inflight=6)

    run_root = tmp_path / "runs" / "2026-12-15-9104"
    core, scope, _ = _build_multi_area_fixture(
        run_root,
        (
            (
                "alpha",
                "alpha/cmd.py",
                "exec_alpha",
                "def exec_alpha(arg: str):\n    return os.system('alpha ' + arg)\n# alpha\n",
            ),
            (
                "beta",
                "beta/sql.py",
                "query_beta",
                "def query_beta(conn, key: str):\n    return conn.execute(f\"SELECT * FROM b WHERE k='{key}'\")\n# beta\n",
            ),
            (
                "gamma",
                "gamma/files.py",
                "read_gamma",
                "def read_gamma(rel: str):\n    return open('/var/data/' + rel, 'rb').read()\n# gamma\n",
            ),
        ),
    )

    def _run_with_jitter(tag: str, delays_ms: dict[str, float]) -> Any:
        # Deterministic HMAC seed per run so team/participant/record IDs are reproducible across jitter!
        token_seq = [0]

        def _det_token_hex(nbytes: int = 32) -> str:
            token_seq[0] += 1
            return hashlib.sha256(f"seed-{token_seq[0]}".encode("utf-8")).hexdigest()[: nbytes * 2]

        monkeypatch.setattr(secrets, "token_hex", _det_token_hex)

        attempt_root = run_root / "jobs" / "job_independent_review_club" / tag / "attempt_0001"
        attempt_root.mkdir(parents=True, exist_ok=True)

        def _infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
            del timeout_seconds
            task_name = str(req.task_input.get("task"))
            inner = dict(req.task_input.get("input") or {})
            area_ents = inner.get("area_entities") or []
            sym_lbl = next((e["label"] for e in area_ents if e.get("kind") == "symbol"), "A1")
            sink_lbl = next((e["label"] for e in area_ents if e.get("kind") == "sink_site"), sym_lbl)

            if req.role == "club_team_lead" and task_name == "select_and_frame_area":
                (offered,) = inner["available_areas"]
                chosen = str(offered["area_id"])
                payload: dict[str, Any] = {
                    "schema": "appsec-review/club-lead-selection/1",
                    "area_id": chosen,
                    "selection_reason": f"Select {chosen}.",
                    "outside_in_question": "Contract?",
                    "inside_out_question": "Implementation?",
                    "shared_boundaries_noted": [],
                }
            elif req.role in {"club_outside_in_reviewer", "club_inside_out_reviewer"}:
                direction = "outside_in" if req.role == "club_outside_in_reviewer" else "inside_out"
                area_id = str((inner.get("area") or {}).get("area_id") or "")
                d_ms = delays_ms.get(f"{area_id}:{direction}", 0.0)
                if d_ms > 0:
                    real_sleep(d_ms / 1000.0)
                payload = {
                    "schema": "appsec-review/club-reviewer-observation/1",
                    "direction": direction,
                    "prediction": f"Prediction {area_id} {direction}.",
                    "observation_summary": f"Summary {area_id} {direction} citing {sym_lbl}.",
                    "citations": [sym_lbl, sink_lbl],
                    "strongest_counterevidence": "None.",
                    "counterevidence_citations": [],
                    "uncertainty_and_limits": "Bounded.",
                    "missing_fact": None,
                    "missing_supplier": None,
                }
            elif req.role == "club_team_lead" and task_name == "reconcile_readings":
                area_id = str((inner.get("area") or {}).get("area_id") or "")
                phase = str(inner.get("phase_name") or "reconcile_readings")
                d_ms = delays_ms.get(f"{area_id}:reconcile", 0.0)
                if d_ms > 0:
                    real_sleep(d_ms / 1000.0)
                spec_map = {
                    "area:alpha": ("command_injection", "CWE-78", "exec_alpha passes arg to os.system"),
                    "area:beta": ("sql_injection", "CWE-89", "query_beta interpolates key into SELECT"),
                    "area:gamma": ("path_traversal", "CWE-22", "read_gamma joins rel onto /var/data/"),
                }
                sec_pred, cwe, base_pred = spec_map[area_id]
                suffix = " on unguarded caller path." if "reanalysis" in phase else "."
                payload = {
                    "schema": "appsec-review/club-lead-reconciliation/1",
                    "outcome": "propositions_emitted",
                    "reconciliation_summary": f"Summary {area_id} ({phase}).",
                    "propositions": [
                        {
                            "neutral_predicate": f"{base_pred}{suffix}",
                            "security_predicate": sec_pred,
                            "cwe_id": cwe,
                            "affected_entities": [sym_lbl, sink_lbl],
                            "citations": [sym_lbl, sink_lbl],
                            "lead_position": "agrees_narrowed" if "reanalysis" in phase else "disagrees_proceed",
                        }
                    ],
                    "cross_team_questions": [],
                    "followup_requests": [],
                }
            else:
                area_id = str((inner.get("area") or {}).get("area_id") or "")
                d_ms = delays_ms.get(f"{area_id}:blue", 0.0)
                if d_ms > 0:
                    real_sleep(d_ms / 1000.0)
                payload = {
                    "schema": "appsec-review/club-blue-challenge/1",
                    "challenges": [
                        {
                            "proposition_index": 0,
                            "disposition": "narrows",
                            "scope_critique": f"Blue narrows critique for {area_id}.",
                            "alternative_explanation": f"Blue alt for {area_id}.",
                            "citations": [sym_lbl],
                        }
                    ],
                }
            raw = json.dumps({"schema": req.schema, "action": "final", "result": payload})
            return ModelResult(proposal=json.loads(raw), input_tokens=30, output_tokens=20, raw_response=raw)

        mgr = ClubManager(
            run_root=run_root,
            attempt_root=attempt_root,
            repository_root=REPO_ROOT,
            run_id=run_root.name,
            attempt_id="attempt_0001",
            settings=settings,
            scope=scope,
            core=core,
            infer=_infer,
            retry_backoff_seconds=(),
        )
        return mgr.run()

    res_a = _run_with_jitter(
        "jitter_a",
        {
            "area:alpha:outside_in": 25.0,
            "area:alpha:blue": 25.0,
            "area:beta:inside_out": 5.0,
            "area:gamma:outside_in": 0.0,
        },
    )
    res_b = _run_with_jitter(
        "jitter_b",
        {
            "area:alpha:inside_out": 0.0,
            "area:beta:blue": 25.0,
            "area:gamma:inside_out": 25.0,
            "area:gamma:reconcile": 20.0,
        },
    )

    # Which team reviews an area depends on timing; nothing else may.
    assert [(o.area_id, o.direction.value, o.observation_summary) for o in res_a.sealed_observations] == [
        (o.area_id, o.direction.value, o.observation_summary) for o in res_b.sealed_observations
    ]
    assert [o.area_id for o in res_a.sealed_observations] == [
        "area:alpha",
        "area:alpha",
        "area:beta",
        "area:beta",
        "area:gamma",
        "area:gamma",
    ]

    def _strip_owner(recs: tuple[Any, ...]) -> list[dict[str, Any]]:
        owner = {"attempt_id", "assignment_id", "team_id", "lead_participant_id"}
        return [{k: v for k, v in dict(r).items() if k not in owner} for r in recs]

    assert [r["area_id"] for r in res_a.reconciliations] == ["area:alpha", "area:beta", "area:gamma"]
    assert _strip_owner(res_a.reconciliations) == _strip_owner(res_b.reconciliations)

    assert [
        (c.area_id, c.proposition_id, c.challenge_id, c.disposition, c.scope_critique, c.citations)
        for c in res_a.blue_challenges
    ] == [
        (c.area_id, c.proposition_id, c.challenge_id, c.disposition, c.scope_critique, c.citations)
        for c in res_b.blue_challenges
    ]
    assert [c.area_id for c in res_a.blue_challenges] == sorted(c.area_id for c in res_a.blue_challenges)

    assert [p.verifier_view() for p in res_a.verifier_propositions] == [
        p.verifier_view() for p in res_b.verifier_propositions
    ]
    assert len(res_a.verifier_propositions) == 3


def _no_claim_infer(req: ReviewModelRequest, *, selected_area: str) -> ModelResult:
    """Every reading succeeds and claims nothing; the lead always selects ``selected_area``."""
    inner = dict(req.task_input.get("input") or {})
    label = str((inner.get("area_entities") or [{"label": "A1"}])[0]["label"])
    if req.task_input.get("task") == "select_and_frame_area":
        payload: dict[str, Any] = {
            "schema": "appsec-review/club-lead-selection/1",
            "area_id": selected_area,
            "selection_reason": "Next area.",
            "outside_in_question": "Boundary promise?",
            "inside_out_question": "Implementation guard?",
            "shared_boundaries_noted": [],
        }
    elif req.role in {"club_outside_in_reviewer", "club_inside_out_reviewer"}:
        payload = {
            "schema": "appsec-review/club-reviewer-observation/1",
            "direction": "outside_in" if req.role == "club_outside_in_reviewer" else "inside_out",
            "prediction": "Validated input.",
            "observation_summary": f"Inspected {label}.",
            "citations": [label],
            "strongest_counterevidence": "None.",
            "counterevidence_citations": [],
            "uncertainty_and_limits": "Bounded.",
            "missing_fact": None,
            "missing_supplier": None,
        }
    else:
        payload = {
            "schema": "appsec-review/club-lead-reconciliation/1",
            "outcome": "no_claim",
            "reconciliation_summary": "Computes a length only.",
            "propositions": [],
            "cross_team_questions": [],
            "followup_requests": [],
        }
    raw = json.dumps({"schema": req.schema, "action": "final", "result": payload})
    return ModelResult(proposal=json.loads(raw), input_tokens=40, output_tokens=20, raw_response=raw)


def _run_board(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, areas: int, max_model_turns: int | None = None,
               teams: int | str = 1, call_seconds: float = 0.0):
    import appsec_review.review.cells as cells_mod

    monkeypatch.setattr(cells_mod.time, "sleep", lambda _s: None)
    settings = replace(_base_settings(teams=1, max_reanalysis_bounces=0), max_areas_per_run="all", teams=teams)
    if teams == "auto":
        settings = replace(settings, max_concurrent_inflight_calls="auto")

    def infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        threading.Event().wait(call_seconds)
        return _no_claim_infer(req, selected_area="area:not-on-the-board")

    if max_model_turns is not None:
        settings = replace(settings, budgets=replace(settings.budgets, max_model_turns=max_model_turns))
    run_root = tmp_path / "runs" / "2026-12-26-9101"
    attempt_root = run_root / "jobs" / "job_independent_review_club" / "default" / "attempt_0001"
    attempt_root.mkdir(parents=True)
    core, scope, _ = _build_multi_area_fixture(run_root, tuple(
        (f"part{n}", f"part{n}/work.py", f"work_{n}", f"def work_{n}(arg: str) -> int:\n    return len(arg)\n# {n}\n")
        for n in range(areas)
    ))
    return ClubManager(
        run_root=run_root,
        attempt_root=attempt_root,
        repository_root=REPO_ROOT,
        run_id=run_root.name,
        attempt_id="attempt_0001",
        settings=settings,
        scope=scope,
        core=core,
        infer=infer,
        retry_backoff_seconds=(),
    ).run()


@pytest.mark.parametrize(("areas", "first", "later", "teams"), [(6, 2, 4, (3, 4)), (2, 9, 9, (2,))],
                         ids=["grows", "never-more-than-areas"])
def test_club_teams_follow_the_dispatcher(tmp_path, monkeypatch, areas, first, later, teams) -> None:
    from appsec_review.jobs.job_independent_review_club import manager

    asked: list[int] = []

    def slots(live: int, waiting: int) -> int:
        asked.append(live)
        return first if len(asked) == 1 else later

    monkeypatch.setattr(manager, "model_slots", slots)
    result = _run_board(tmp_path, monkeypatch, areas=areas, teams="auto", call_seconds=0.02)

    work = result.board_document["work_accounting"]
    assert (work["total"], work["done"], work["failed"], work["waiting"]) == (areas, areas, 0, 0)
    assert result.accounting.teams_configured in teams
    configured = result.accounting.teams_configured
    assert result.accounting.logical_participants_total == _base_settings(
        teams=1, max_reanalysis_bounces=0).participants_for(configured)
    assert result.metrics_document["teams_configured"] == result.accounting.teams_configured
    assert result.accounting.max_concurrent_inflight_observed >= 2


def test_club_reviews_every_area_when_the_lead_never_selects_a_free_one(tmp_path, monkeypatch) -> None:
    result = _run_board(tmp_path, monkeypatch, areas=5)

    assert result.accounting.areas_closed == 5
    assert (result.accounting.areas_unfinished, result.accounting.work_complete) == (0, True)
    work = result.board_document["work_accounting"]
    assert (work["total"], work["done"], work["failed"], work["waiting"]) == (5, 5, 0, 0)
    assert not [gap for gap in result.producer_gaps if "unfinished" in json.dumps(gap)]


def test_club_reports_areas_left_by_a_used_up_budget_as_unfinished(tmp_path, monkeypatch) -> None:
    result = _run_board(tmp_path, monkeypatch, areas=4, max_model_turns=8)

    work = result.board_document["work_accounting"]
    assert work["done"] + work["failed"] + work["waiting"] == work["total"] == 4
    assert work["waiting"] >= 1 and not work["complete"]
    assert result.accounting.areas_unfinished == work["failed"] + work["waiting"]
    assert result.accounting.work_complete is False
    assert any("max_model_turns" in row["reason"] for row in work["unfinished"])
    assert [gap for gap in result.producer_gaps if "independent_review_club_unfinished:" in json.dumps(gap)]


def test_club_budgets_follow_the_board_and_never_shrink() -> None:
    budgets = _base_settings(teams=1, max_reanalysis_bounces=0).budgets
    assert budgets_for_board(budgets, 16) == budgets
    grown = budgets_for_board(budgets, 224)
    for name in ("max_model_turns", "max_input_tokens", "max_output_tokens", "max_retrieval_queries"):
        assert getattr(grown, name) * 2 == getattr(budgets, name) * 7


@pytest.mark.parametrize(("answer", "said"), [
    ({"status": "ok", "results": [{"identity": "x"}], "truncated": False}, None),
    ({"status": "ok", "results": [{"identity": "x"}], "truncated": True}, "more callers than are listed"),
    ({"status": "ok", "results": [{"closure_role": "unresolved_indirect_candidate"}]}, "could not resolve"),
    ({"status": "ok", "results": [], "coverage_gaps": ["subject is not in the graph"]}, "not in the graph"),
    ({"status": "ok", "results": [{"identity": "x"}], "coverage_gaps": [
        "analysis/alternate-cpg: coverage alternate_cpg: partial: alternate_cpg_path_limit: 180 unexamined traversal branches",
        "analysis/alternate-cpg: coverage alternate_cpg: partial: alternate_cpg_flow_direction_unknown: 3 of 9 steps",
    ]}, None),
    ({"status": "timeout", "results": []}, "did not finish (timeout)"),
    (None, "failed"),
], ids=["complete", "cut", "indirect", "gap", "stored-path-gap", "timeout", "failed"])
def test_a_caller_answer_says_when_callers_may_be_missing(answer, said) -> None:
    reasons = _caller_answer_reasons(answer, "parse_packet")
    assert reasons == [] if said is None else said in reasons[0]


def test_partial_caller_markers_of_several_lookups_become_one_last_entry() -> None:
    first, second = {"caller": "a"}, {"caller": "b"}
    merged = merge_partial_caller_lists([
        first, {"caller_list": "partial", "reasons": ["r1"]}, second, {"caller_list": "partial", "reasons": ["r1", "r2"]},
    ])
    assert merged[:2] == [first, second]
    assert [entry.get("caller_list") for entry in merged[2:]] == ["partial"]
    assert merged[2]["reasons"] == ["r1", "r2"]
    assert merge_partial_caller_lists([first, second]) == [first, second]


def _phase(req: ReviewModelRequest) -> str:
    task, inner = str(req.task_input["task"]), req.task_input["input"]
    if task != "reconcile_readings":
        return task
    return str(inner.get("phase_name") or ("depth1" if inner.get("followup_depth") else task))


def _claiming_infer(req: ReviewModelRequest, *, key: str, question: bool) -> ModelResult:
    """Answers from the request alone: every area makes a claim, Blue narrows it, part1 asks for a follow-up."""
    phase, inner = _phase(req), req.task_input["input"]
    offered = inner.get("available_areas") or [{"area_id": ""}]
    answer = _no_claim_infer(req, selected_area=offered[int(key, 16) % len(offered)]["area_id"])
    result = answer.proposal["result"]
    area_id = str((inner.get("area") or {}).get("area_id"))
    labels = {row["kind"]: row["label"] for row in inner.get("area_entities") or ()}
    cites = [labels[kind] for kind in ("symbol", "sink_site") if kind in labels]
    if phase == "embedded_blue_challenge":
        result = {"schema": "appsec-review/club-blue-challenge/1", "challenges": [
            {"proposition_index": row["proposition_index"], "scope_critique": f"Narrower {key[:6]}.",
             "disposition": "narrows", "alternative_explanation": "The caller may check it.", "citations": cites[:1]}
            for row in inner["propositions"]]}
    elif phase in {"reconcile_readings", "depth1"} or phase.startswith("reconcile_reanalysis"):
        result |= {"outcome": "propositions_emitted", "propositions": [{
            "neutral_predicate": f"{area_id} runs its argument {key[:6]}", "security_predicate": "command_injection",
            "cwe_id": "CWE-78", "affected_entities": cites, "citations": cites,
            "lead_position": "agrees_narrowed" if "reanalysis" in phase else "disagrees_proceed"}]}
        if phase == "reconcile_readings" and area_id == "area:part1":
            result["followup_requests"] = [{
                "subject_anchor": "part2/work.py", "deciding_question": "Who calls it?",
                "evidence_already_examined": cites, "missing_evidence_description": "Callers.",
                "appropriate_supplier": "code_graph"}]
        if phase == "reconcile_readings" and area_id == "area:part0" and question:
            result["cross_team_questions"] = [
                {"target_area_id": "area:part2", "boundary_question": "Does it check?", "citations": cites[:1]}]
    raw = json.dumps({"schema": req.schema, "action": "final", "result": result})
    return ModelResult(proposal=json.loads(raw), input_tokens=40, output_tokens=20, raw_response=raw)


def _run_recorded_board(
    run_root: Path, monkeypatch: pytest.MonkeyPatch, *, attempt: int, teams: int, question: bool = False, stop=None,
):
    """One attempt on three areas offered together: requests by key, paid keys, result, folder.

    ``stop`` ends it early; part2 is then still waiting for its reconcile answer.
    """
    import appsec_review.review.cells as cells_mod
    from appsec_review.jobs.job_independent_review_club import manager

    monkeypatch.setattr(cells_mod.time, "sleep", lambda _s: None)
    monkeypatch.setattr(manager, "_SELECTION_BLOCKS", 1)
    monkeypatch.setenv(recording.MODE_ENVIRONMENT, "reuse")
    core, scope, _ = _build_multi_area_fixture(run_root, tuple(
        (f"part{n}", f"part{n}/work.py", f"work_{n}", f"def work_{n}(arg: str):\n    return os.system(arg)\n# {n}\n")
        for n in range(3)
    ))
    asked: dict[str, ReviewModelRequest] = {}
    keys: dict[int, str] = {}
    paid: list[str] = []
    stopped = threading.Event()
    monkeypatch.setattr(manager.ClubCoordinationStore, "is_expired", lambda _self: stopped.is_set())

    def provider(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        key = keys[id(req)]
        paid.append(key)
        if stop is not None and _phase(req) == "reconcile_readings" \
                and req.task_input["input"]["area"]["area_id"] == "area:part2":
            stopped.wait(8)
        threading.Event().wait(random.Random(f"{attempt}{key}").random() * 0.04)
        return _claiming_infer(req, key=key, question=question)

    answered = recording.recorded(provider)

    def infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        key = keys[id(req)] = recording.request_key(req)[0]
        asked[key] = req
        result = answered(req, timeout_seconds=timeout_seconds)
        if stop is not None and stop(req):
            stopped.set()
        return result

    attempt_root = run_root / "jobs" / "job_independent_review_club" / "default" / f"attempt_{attempt:04d}"
    attempt_root.mkdir(parents=True)
    with recording.unit_scope(
        run_root=run_root, job_id="job_independent_review_club", repository_root=REPO_ROOT, target_root=None,
        attempt_id=attempt_root.name, unit_id="club",
    ):
        result = ClubManager(
            run_root=run_root, attempt_root=attempt_root, repository_root=REPO_ROOT, run_id=run_root.name,
            attempt_id=attempt_root.name, scope=scope, core=core, infer=infer, retry_backoff_seconds=(),
            settings=replace(_base_settings(teams=teams, max_reanalysis_bounces=1, max_inflight=2 * teams),
                             max_areas_per_run="all"),
        ).run()
    return asked, paid, result, attempt_root


def test_a_restarted_club_asks_the_recorded_requests_again(tmp_path, monkeypatch) -> None:
    run_root = tmp_path / "runs" / "2026-12-26-9101"
    recordings = run_root / recording.RECORDINGS / "job_independent_review_club"
    at_kill: set[Path] = set()

    def kill(req: ReviewModelRequest) -> bool:
        if not at_kill and _phase(req) == "reconcile_reanalysis_b1" \
                and req.task_input["input"]["area"]["area_id"] == "area:part1":
            at_kill.update(recordings.rglob("*"))
        return bool(at_kill)

    first, _, _, _ = _run_recorded_board(run_root, monkeypatch, attempt=1, teams=2, stop=kill)
    for path in recordings.rglob("*"):
        if path.is_file() and path not in at_kill:
            path.unlink()
    recorded = {path.name[:64] for path in at_kill if path.suffix == ".json" and len(path.name) > 64}
    assert Counter(_phase(first[key]) for key in recorded).keys() == {
        "select_and_frame_area", "inside_out_reading", "outside_in_reading", "reconcile_readings", "depth1",
        "embedded_blue_challenge", "reconcile_reanalysis_b1"}

    second, paid, result, _ = _run_recorded_board(run_root, monkeypatch, attempt=2, teams=3)

    assert not [_phase(first[key]) for key in recorded - second.keys()]
    assert paid and not recorded & set(paid)
    assert sorted(row["area_id"] for row in result.reconciliations) == [f"area:part{n}" for n in range(3)]


def test_no_club_request_names_an_attempt_or_a_team(tmp_path, monkeypatch) -> None:
    asked, _, _, attempt_root = _run_recorded_board(
        tmp_path / "runs" / "2026-12-26-9101", monkeypatch, attempt=1, teams=3, question=True)

    assert {"depth1", "embedded_blue_challenge", "reconcile_reanalysis_b1", "answer_cross_team_inbox"} <= {
        _phase(req) for req in asked.values()}
    with sqlite3.connect(attempt_root / "coordination" / "club_board.sqlite3") as board:
        names = {attempt_root.name} | {str(value) for table, column in (
            ("teams", "team_id"), ("participants", "participant_id"), ("assignments", "assignment_id"),
            ("assignment_attempts", "execution_attempt_id"), ("sealed_observations", "observation_id"),
            ("inbox_messages", "message_id"),
        ) for (value,) in board.execute(f"SELECT {column} FROM {table}")}
    assert len(names) > 30
    for req in asked.values():
        text = review_user_text(req) + json.dumps(asdict(req), default=str)
        assert not [name for name in names if name in text], _phase(req)
