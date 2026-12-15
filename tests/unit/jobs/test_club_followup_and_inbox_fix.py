"""Focused unit regressions for Wave-12 Chunk 34: Club follow-up quota/settling and cross-team inbox answering."""
from __future__ import annotations

from dataclasses import replace
import hashlib
import json
from pathlib import Path
import sqlite3
import threading
import tomllib
from typing import Any

import pytest

from appsec_review.config.independent_club import (
    IndependentClubSettings,
    parse_independent_club_settings,
)
from appsec_review.inference import ModelResult, ReviewModelRequest
from appsec_review.jobs.job_independent_review_club.coordination import ClubCoordinationStore
from appsec_review.jobs.job_independent_review_club.dissection_scope import assemble_dissection_board
from appsec_review.jobs.job_independent_review_club.job import open_club_retrieval_core
from appsec_review.jobs.job_independent_review_club.manager import (
    CLUB_SCHEMA_DIRECTORY,
    ClubManager,
    ClubSchemaSet,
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
    RetrievalCore,
    SourceLocation,
    index_fingerprint,
    write_manifest,
)
from appsec_review.review.independent_club import (
    COHORT_ACCOUNTING_SCHEMA,
    FOLLOWUP_LEDGER_SCHEMA,
    FollowupResolution,
    InboxDeliveryState,
    InboxKind,
)
from appsec_review.review.models import IntegrityError
from appsec_review.storage import canonical_json, file_sha256

REPO_ROOT = Path(__file__).resolve().parents[3]
SNAPSHOT = "d" * 64


def _load_club_settings(*, with_astra: bool, teams: int) -> IndependentClubSettings:
    base_raw = tomllib.loads((REPO_ROOT / "appsec-review.toml").read_text(encoding="utf-8"))["jobs"][
        "job_independent_review_club"
    ]["settings"]
    if with_astra:
        hybrid_raw = tomllib.loads(
            (REPO_ROOT / "profiles" / "copilot-prod-hybrid.toml").read_text(encoding="utf-8")
        )["jobs"]["job_independent_review_club"]["settings"]
        merged_raw = {
            **base_raw,
            **hybrid_raw,
            "coordination": {**base_raw.get("coordination", {}), **hybrid_raw.get("coordination", {})},
            "concurrency": {**base_raw.get("concurrency", {}), **hybrid_raw.get("concurrency", {})},
            "models": {**base_raw.get("models", {}), **hybrid_raw.get("models", {})},
            "roles": {**base_raw.get("roles", {}), **hybrid_raw.get("roles", {})},
            "budgets": {**base_raw.get("budgets", {}), **hybrid_raw.get("budgets", {})},
            "deadlines": {**base_raw.get("deadlines", {}), **hybrid_raw.get("deadlines", {})},
        }
    else:
        merged_raw = dict(base_raw)
    parsed = parse_independent_club_settings(merged_raw)
    return replace(
        parsed,
        teams=teams,
        max_concurrent_inflight_calls=max(2, teams),
        max_autonomous_followups_per_team=1,
        max_followup_depth=1,
        max_cross_team_questions_per_team=4,
    )


def _build_club_fixture(
    run_root: Path,
    area_specs: tuple[tuple[str, str, str, str], ...],
) -> tuple[RetrievalCore, Any, dict[str, dict[str, str]]]:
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
        ep_id = LogicalIdentity.derive(EntityKind.ENTRY_POINT, SNAPSHOT, {"path": rel_path, "entry": fn_name})
        sast_id = LogicalIdentity.derive(
            EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"path": rel_path, "alert": fn_name}
        )
        ids_by_comp[comp_id] = {
            "source_file": src_id.value,
            "symbol": sym_id.value,
            "sink_site": sink_id.value,
            "entry_point": ep_id.value,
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
                    "result": {"sink_class": "security_sensitive"},
                },
                loc,
            ),
            EntityRecord(
                ep_id,
                f"POST /{comp_id}",
                fn_name,
                code_body.splitlines()[0],
                {"scope": {"scope_id": f"py:{comp_id}"}, "route": f"/{comp_id}"},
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
                "scanner finding must stay withheld",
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


def test_in_area_settled_followups_do_not_consume_quota_and_multi_area_depth1_dispatches(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import appsec_review.review.cells as cells_mod

    monkeypatch.setattr(cells_mod.time, "sleep", lambda _s: None)
    settings = replace(_load_club_settings(with_astra=True, teams=1), max_areas_per_run=2)

    run_root = tmp_path / "runs" / "2026-12-15-3401"
    attempt_root = run_root / "jobs" / "job_independent_review_club" / "default" / "attempt_0001"
    attempt_root.mkdir(parents=True, exist_ok=True)

    core, scope, ids_by_comp = _build_club_fixture(
        run_root,
        (
            (
                "gateway",
                "gateway/routes.py",
                "post_photo_route",
                "def post_photo_route(req):\n"
                "    return save_blob(req.headers.get('X-Subject'), req.body)\n"
                "# gateway end\n",
            ),
            (
                "storage",
                "storage/store.py",
                "save_blob",
                "def save_blob(subject: str, body: bytes):\n"
                "    return open('/srv/blobs/' + subject, 'wb').write(body)\n"
                "# storage end\n",
            ),
            (
                "audit",
                "audit/writer.py",
                "write_audit_row",
                "def write_audit_row(conn, actor: str):\n"
                "    return conn.execute(f\"INSERT INTO audit VALUES ('{actor}')\")\n"
                "# audit end\n",
            ),
        ),
    )

    depth1_inputs_by_area: dict[str, dict[str, Any]] = {}

    def _infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        task_name = str(req.task_input.get("task"))
        inner = dict(req.task_input.get("input") or {})
        area_ents = inner.get("area_entities") or []
        sym_lbl = next(
            (e["label"] for e in area_ents if e.get("kind") == "symbol"),
            area_ents[0]["label"] if area_ents else "A1",
        )
        sink_lbl = next(
            (e["label"] for e in area_ents if e.get("kind") == "sink_site"),
            sym_lbl,
        )
        src_lbl = next(
            (e["label"] for e in area_ents if e.get("kind") == "source_file"),
            sym_lbl,
        )

        if req.role == "club_team_lead" and task_name == "select_and_frame_area":
            avail = inner["available_areas"]
            order = {"area:gateway": 0, "area:storage": 1, "area:audit": 2}
            chosen = sorted(avail, key=lambda item: order.get(str(item["area_id"]), 99))[0]
            payload: dict[str, Any] = {
                "schema": "appsec-review/club-lead-selection/1",
                "area_id": str(chosen["area_id"]),
                "selection_reason": f"Dissect {chosen['area_id']}.",
                "outside_in_question": "What boundary contract applies?",
                "inside_out_question": "What guards execute in implementation?",
                "shared_boundaries_noted": [],
            }
        elif req.role in {"club_outside_in_reviewer", "club_inside_out_reviewer"}:
            direction = "outside_in" if req.role == "club_outside_in_reviewer" else "inside_out"
            payload = {
                "schema": "appsec-review/club-reviewer-observation/1",
                "direction": direction,
                "prediction": "Caller identity is validated before sink.",
                "observation_summary": f"Observed {sym_lbl} and {sink_lbl}.",
                "citations": [sym_lbl, sink_lbl],
                "strongest_counterevidence": "None in slice.",
                "counterevidence_citations": [],
                "uncertainty_and_limits": "Cross-module callee outside initial slice.",
                "missing_fact": None,
                "missing_supplier": None,
            }
        elif req.role == "club_team_lead" and task_name == "reconcile_readings":
            area_id = str((inner.get("area") or {}).get("area_id") or "")
            fup_depth = int(inner.get("followup_depth") or 0)
            if fup_depth == 0 and area_id == "area:gateway":
                payload = {
                    "schema": "appsec-review/club-lead-reconciliation/1",
                    "outcome": "unresolved_missing_evidence",
                    "reconciliation_summary": "Need storage callee save_blob implementation before emitting.",
                    "propositions": [],
                    "cross_team_questions": [],
                    "followup_requests": [
                        {
                            "subject_anchor": src_lbl,
                            "deciding_question": "Does gateway/routes.py tail have extra route middleware?",
                            "evidence_already_examined": [sym_lbl, src_lbl],
                            "missing_evidence_description": "In-area source check.",
                            "appropriate_supplier": "job_source_indexing",
                        },
                        {
                            "subject_anchor": "storage/store.py",
                            "deciding_question": "Does save_blob sanitize X-Subject before path join?",
                            "evidence_already_examined": [sym_lbl, sink_lbl],
                            "missing_evidence_description": "Cross-area storage/store.py implementation.",
                            "appropriate_supplier": "job_code_graph_index",
                        },
                        {
                            "subject_anchor": "audit/writer.py",
                            "deciding_question": "Does write_audit_row parameterize SQL?",
                            "evidence_already_examined": [sym_lbl],
                            "missing_evidence_description": "Second cross-area request on gateway.",
                            "appropriate_supplier": "job_code_graph_index",
                        },
                    ],
                }
            elif fup_depth == 0 and area_id == "area:storage":
                payload = {
                    "schema": "appsec-review/club-lead-reconciliation/1",
                    "outcome": "unresolved_missing_evidence",
                    "reconciliation_summary": "Need audit writer implementation on second claimed area.",
                    "propositions": [],
                    "cross_team_questions": [],
                    "followup_requests": [
                        {
                            "subject_anchor": "storage/store.py",
                            "deciding_question": "Check storage/store.py local helper.",
                            "evidence_already_examined": [sym_lbl],
                            "missing_evidence_description": "In-area path check.",
                            "appropriate_supplier": "job_source_indexing",
                        },
                        {
                            "subject_anchor": "write_audit_row",
                            "deciding_question": "Does write_audit_row bind actor parameter?",
                            "evidence_already_examined": [sym_lbl, sink_lbl],
                            "missing_evidence_description": "Cross-area audit writer symbol.",
                            "appropriate_supplier": "job_code_graph_index",
                        },
                    ],
                }
            else:
                depth1_inputs_by_area[area_id] = inner
                fup_results = inner.get("followup_results") or []
                resolved_lbls = [
                    lbl
                    for item in fup_results
                    for lbl in (item.get("resolved_citations") or ())
                    if isinstance(lbl, str) and lbl.startswith("A")
                ]
                cwe = "CWE-22" if area_id == "area:gateway" else "CWE-89"
                sec_pred = "path_traversal" if area_id == "area:gateway" else "sql_injection"
                payload = {
                    "schema": "appsec-review/club-lead-reconciliation/1",
                    "outcome": "propositions_emitted",
                    "reconciliation_summary": f"Post-followup synthesis on {area_id} confirmed sink divergence.",
                    "propositions": [
                        {
                            "neutral_predicate": (
                                f"{area_id} forwards untrusted caller input into cross-module sink without guard."
                            ),
                            "security_predicate": sec_pred,
                            "cwe_id": cwe,
                            "affected_entities": [sink_lbl],
                            "citations": [sym_lbl, sink_lbl, *resolved_lbls[:2]],
                            "lead_position": "disagrees_proceed",
                        }
                    ],
                    "cross_team_questions": [],
                    "followup_requests": (
                        [
                            {
                                "subject_anchor": "audit/writer.py",
                                "deciding_question": "Recursive depth-2 follow-up must be refused.",
                                "evidence_already_examined": [sym_lbl],
                                "missing_evidence_description": "Depth-2 test request.",
                                "appropriate_supplier": "job_code_graph_index",
                            }
                        ]
                        if area_id == "area:gateway"
                        else []
                    ),
                }
        else:
            props_in = inner.get("propositions") or []
            payload = {
                "schema": "appsec-review/club-blue-challenge/1",
                "challenges": [
                    {
                        "proposition_index": int(p["proposition_index"]),
                        "disposition": "unresolved",
                        "scope_critique": "No upstream guard proven in slice.",
                        "alternative_explanation": "Ingress proxy could restrict header.",
                        "citations": list(p["citations"])[:2] or [sym_lbl],
                    }
                    for p in props_in
                ],
            }

        raw = json.dumps({"schema": req.schema, "action": "final", "result": payload})
        return ModelResult(proposal=json.loads(raw), input_tokens=60, output_tokens=30, raw_response=raw)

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

    assert set(depth1_inputs_by_area) == {"area:gateway", "area:storage"}
    gw_excerpts = [e["path"] for e in depth1_inputs_by_area["area:gateway"].get("module_source_excerpts", ())]
    assert "storage/store.py" in gw_excerpts
    st_excerpts = [e["path"] for e in depth1_inputs_by_area["area:storage"].get("module_source_excerpts", ())]
    assert "audit/writer.py" in st_excerpts

    fup_counts = result.accounting.autonomous_followups_by_resolution
    assert fup_counts[FollowupResolution.SETTLED.value] == 2
    assert fup_counts[FollowupResolution.DISPATCHED_DEPTH1.value] == 2
    assert fup_counts[FollowupResolution.DENIED_OUT_OF_SCOPE.value] == 1
    assert fup_counts[FollowupResolution.DENIED_DEPTH_LIMIT.value] == 1

    denied_quota_recs = [
        r for r in result.followup_records if r.resolution is FollowupResolution.DENIED_OUT_OF_SCOPE
    ]
    assert len(denied_quota_recs) == 1
    assert "[quota_exhausted: max_autonomous_followups_per_team=1 on area:gateway]" in (
        denied_quota_recs[0].missing_evidence_description
    )

    assert len(result.verifier_propositions) == 2
    state_doc = serialize_club_run_result(result)
    audit_published_sast_blindness(state_doc, label="test_followup_state")
    published_refs = publish_club_artifacts(run_root=run_root, attempt_root=attempt_root, state_doc=state_doc)
    handoff_doc = build_and_validate_handoff(
        repository_root=REPO_ROOT,
        settings=settings,
        published_refs_doc=published_refs,
    )
    schemas = ClubSchemaSet(REPO_ROOT / CLUB_SCHEMA_DIRECTORY)
    assert schemas.errors("handoff", handoff_doc) == []

    ledger_disk = json.loads((run_root / handoff_doc["followup_ledger"]["path"]).read_text(encoding="utf-8"))
    assert ledger_disk["schema"] == FOLLOWUP_LEDGER_SCHEMA
    assert ledger_disk["by_resolution"]["dispatched_depth1"] == 2
    assert ledger_disk["by_resolution"]["settled"] == 2


def test_multi_area_cross_team_inbox_targets_earlier_claimed_area_and_answers_cleanly(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import appsec_review.review.cells as cells_mod

    monkeypatch.setattr(cells_mod.time, "sleep", lambda _s: None)
    settings = _load_club_settings(with_astra=True, teams=2)

    run_root = tmp_path / "runs" / "2026-12-15-3402"
    attempt_root = run_root / "jobs" / "job_independent_review_club" / "default" / "attempt_0001"
    attempt_root.mkdir(parents=True, exist_ok=True)

    core, scope, ids_by_comp = _build_club_fixture(
        run_root,
        (
            (
                "alpha",
                "alpha/auth_listener.py",
                "verify_subject_header",
                "def verify_subject_header(headers: dict) -> str:\n"
                "    return headers.get('X-Subject', 'anonymous')\n"
                "# alpha boundary listener\n",
            ),
            (
                "beta",
                "beta/metrics_worker.py",
                "flush_metrics",
                "def flush_metrics(batch: list) -> int:\n"
                "    return len(batch)\n"
                "# beta worker\n",
            ),
            (
                "gamma",
                "gamma/api_client.py",
                "forward_photo_delete",
                "def forward_photo_delete(client, user_hdr: str, photo_id: str):\n"
                "    return client.delete(f'/alpha/{photo_id}', headers={'X-Subject': user_hdr})\n"
                "# gamma caller\n",
            ),
        ),
    )

    assign_lock = threading.Lock()
    primary_thread_ident: list[int] = []
    team_a_entered_beta = threading.Event()
    team_b_question_queued = threading.Event()
    inbox_answer_requests: list[ReviewModelRequest] = []
    beta_reconcile_delivered: list[list[dict[str, Any]]] = []
    mgr_holder: list[ClubManager] = []

    def _infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        mgr = mgr_holder[0]
        task_name = str(req.task_input.get("task"))
        inner = dict(req.task_input.get("input") or {})
        area_ents = inner.get("area_entities") or []
        sym_lbl = next(
            (e["label"] for e in area_ents if e.get("kind") == "symbol"),
            area_ents[0]["label"] if area_ents else "A1",
        )
        ep_lbl = next(
            (e["label"] for e in area_ents if e.get("kind") == "entry_point"),
            sym_lbl,
        )

        if req.role == "club_team_lead" and task_name == "select_and_frame_area":
            tid_ident = threading.get_ident()
            with assign_lock:
                if not primary_thread_ident:
                    primary_thread_ident.append(tid_ident)
                is_primary = tid_ident == primary_thread_ident[0]

            if is_primary:
                board_states = {str(b["area_id"]): str(b["state"]) for b in mgr.store.list_board()}
                chosen_id = "area:alpha" if board_states["area:alpha"] == "available" else "area:beta"
            else:
                assert team_a_entered_beta.wait(timeout=5.0)
                chosen_id = "area:gamma"
            payload: dict[str, Any] = {
                "schema": "appsec-review/club-lead-selection/1",
                "area_id": chosen_id,
                "selection_reason": f"Claim {chosen_id} in deterministic multi-area sequence.",
                "outside_in_question": "What boundary contract is promised?",
                "inside_out_question": "What checks execute in code?",
                "shared_boundaries_noted": ["area:alpha"] if chosen_id == "area:gamma" else [],
            }
        elif req.role in {"club_outside_in_reviewer", "club_inside_out_reviewer"}:
            direction = "outside_in" if req.role == "club_outside_in_reviewer" else "inside_out"
            payload = {
                "schema": "appsec-review/club-reviewer-observation/1",
                "direction": direction,
                "prediction": "Checks caller ownership.",
                "observation_summary": f"Inspected {sym_lbl} and {ep_lbl}.",
                "citations": [sym_lbl, ep_lbl],
                "strongest_counterevidence": "None.",
                "counterevidence_citations": [],
                "uncertainty_and_limits": "Bounded to area.",
                "missing_fact": None,
                "missing_supplier": None,
            }
        elif req.role == "club_team_lead" and inner.get("phase_name") == "answer_cross_team_inbox":
            inbox_answer_requests.append(req)
            payload = {
                "schema": "appsec-review/club-lead-reconciliation/1",
                "outcome": "no_claim",
                "reconciliation_summary": (
                    f"Alpha listener {sym_lbl} ({ep_lbl}) trusts forwarded X-Subject without mTLS."
                ),
                "propositions": [],
                "cross_team_questions": [],
                "followup_requests": [],
            }
        elif req.role == "club_team_lead" and task_name == "reconcile_readings":
            area_id = str((inner.get("area") or {}).get("area_id") or "")
            if area_id == "area:beta":
                beta_reconcile_delivered.append(list(inner.get("delivered_inbox_messages") or ()))
            if area_id == "area:gamma":
                payload = {
                    "schema": "appsec-review/club-lead-reconciliation/1",
                    "outcome": "no_claim",
                    "reconciliation_summary": f"Gamma {sym_lbl} forwards X-Subject to alpha.",
                    "propositions": [],
                    "cross_team_questions": [
                        {
                            "target_area_id": "area:alpha",
                            "boundary_question": (
                                "Does alpha verify_subject_header authenticate callers before trusting X-Subject?"
                            ),
                            "citations": [],
                        }
                    ],
                    "followup_requests": [],
                }
            else:
                payload = {
                    "schema": "appsec-review/club-lead-reconciliation/1",
                    "outcome": "no_claim",
                    "reconciliation_summary": f"Completed reading on {area_id} ({sym_lbl}).",
                    "propositions": [],
                    "cross_team_questions": [],
                    "followup_requests": [],
                }
        else:
            payload = {"schema": "appsec-review/club-blue-challenge/1", "challenges": []}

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
    mgr_holder.append(mgr)

    orig_claim = mgr.store.claim_primary_area
    orig_deliver = mgr.store.deliver_turn_boundary_messages
    orig_enqueue = mgr.store.enqueue_cross_team_question

    def _tracked_claim(lead_token, area_id: str, reason: str):
        res = orig_claim(lead_token, area_id, reason)
        if res[0] and area_id == "area:beta":
            team_a_entered_beta.set()
        return res

    def _tracked_deliver(recipient_token, recipient_capability, **kwargs):
        if kwargs.get("target_area_id") == "area:beta":
            assert team_b_question_queued.wait(timeout=5.0)
        return orig_deliver(recipient_token, recipient_capability, **kwargs)

    def _tracked_enqueue(lead_token, **kwargs):
        res = orig_enqueue(lead_token, **kwargs)
        team_b_question_queued.set()
        return res

    monkeypatch.setattr(mgr.store, "claim_primary_area", _tracked_claim)
    monkeypatch.setattr(mgr.store, "deliver_turn_boundary_messages", _tracked_deliver)
    monkeypatch.setattr(mgr.store, "enqueue_cross_team_question", _tracked_enqueue)

    def _wrapped_settle(*, message_ids=None) -> None:
        if message_ids is None:
            gamma_item = mgr.store.get_board_item("area:gamma")
            assert gamma_item is not None and gamma_item.claimed_by_team is not None
            asking_team = next(t for t in mgr._teams if t.team_id == gamma_item.claimed_by_team)
            orig_enqueue(
                asking_team.lead,
                target_area_id="area:alpha",
                logical_key="xteam|direct_alpha_citation_check",
                boundary_question="Confirm alpha entry_point and source_file scope gating on claimed_list[0].",
                citations=(
                    ids_by_comp["alpha"]["entry_point"],
                    ids_by_comp["alpha"]["source_file"],
                ),
            )
        ClubManager._settle_pending_cross_team_inbox(mgr, message_ids=message_ids)

    monkeypatch.setattr(mgr, "_settle_pending_cross_team_inbox", _wrapped_settle)

    result = mgr.run()

    alpha_board_doc = next(
        item for item in result.board_document["board_items"] if item["area_id"] == "area:alpha"
    )
    assert alpha_board_doc["claimed_by_team"] is not None
    owner_claimed = [it.area_id for it in mgr._team_claimed_areas[str(alpha_board_doc["claimed_by_team"])]]
    assert owner_claimed == ["area:alpha", "area:beta"]
    # Beta's turn MUST NOT steal or deny-gate alpha's queued cross-team question!
    assert beta_reconcile_delivered == [[]]

    assert len(inbox_answer_requests) == 1
    ans_req = inbox_answer_requests[0]
    assert ans_req.model == "gpt-6.3-astra"
    assert ans_req.reasoning == "medium"
    assert ans_req.task_input["capability"]["max_turns"] == 1
    assert ans_req.task_input["capability"]["max_queries"] == 0
    assert ans_req.task_input["capability"]["tools"] == []

    ans_inner = ans_req.task_input["input"]
    assert ans_inner["area"]["area_id"] == "area:alpha"
    ans_excerpt_paths = [e["path"] for e in ans_inner.get("module_source_excerpts", ())]
    assert ans_excerpt_paths == ["alpha/auth_listener.py"]
    delivered_in_prompt = ans_inner["delivered_inbox_messages"]
    assert len(delivered_in_prompt) == 2
    assert all(m["withheld_ungranted_citations"] == 0 for m in delivered_in_prompt)

    acct = result.accounting
    assert acct.recipient_access_denials == 0
    assert acct.deadline_expired is False
    assert acct.cross_team_inbox_counts[InboxDeliveryState.ANSWERED.value] == 2
    assert acct.cross_team_inbox_counts[InboxDeliveryState.UNANSWERED_AT_CUTOFF.value] == 0

    state_doc = serialize_club_run_result(result)
    audit_published_sast_blindness(state_doc, label="test_inbox_state")
    published_refs = publish_club_artifacts(run_root=run_root, attempt_root=attempt_root, state_doc=state_doc)
    handoff_doc = build_and_validate_handoff(
        repository_root=REPO_ROOT,
        settings=settings,
        published_refs_doc=published_refs,
    )
    schemas = ClubSchemaSet(REPO_ROOT / CLUB_SCHEMA_DIRECTORY)
    assert schemas.errors("handoff", handoff_doc) == []

    acct_disk = json.loads((run_root / handoff_doc["accounting"]["path"]).read_text(encoding="utf-8"))
    assert acct_disk["schema"] == COHORT_ACCOUNTING_SCHEMA
    assert acct_disk["cross_team_inbox_counts"]["answered"] == 2
    assert acct_disk["cross_team_inbox_counts"]["unanswered_at_cutoff"] == 0

    sqlite_copy = attempt_root / "out" / "club_coordination_store" / "club_board.sqlite"
    with sqlite3.connect(f"file:{sqlite_copy}?mode=ro", uri=True) as conn:
        conn.row_factory = sqlite3.Row
        rows = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM inbox_messages WHERE inbox_kind = ? ORDER BY sequence ASC",
                (InboxKind.CROSS_TEAM.value,),
            ).fetchall()
        ]
    assert len(rows) == 2
    assert all(r["delivery_state"] == InboxDeliveryState.ANSWERED.value for r in rows)
    assert all("Alpha listener" in (r["answer_body"] or "") for r in rows)
    assert all(r["answer_citations_json"] is not None for r in rows)


def test_open_team_post_followup_consumes_cross_team_answer_and_rejects_sast_leak(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import appsec_review.review.cells as cells_mod

    monkeypatch.setattr(cells_mod.time, "sleep", lambda _s: None)
    # Base settings WITHOUT 'astra' to verify fallback to 'default' at 'medium' reasoning!
    settings = _load_club_settings(with_astra=False, teams=2)
    assert "astra" not in settings.models

    run_root = tmp_path / "runs" / "2026-12-15-3403"
    attempt_root = run_root / "jobs" / "job_independent_review_club" / "default" / "attempt_0001"
    attempt_root.mkdir(parents=True, exist_ok=True)

    core, scope, ids_by_comp = _build_club_fixture(
        run_root,
        (
            (
                "alpha",
                "alpha/service.py",
                "handle_alpha",
                "def handle_alpha(x: str):\n    return eval(x)\n# alpha\n",
            ),
            (
                "beta",
                "beta/caller.py",
                "call_alpha",
                "def call_alpha(user_in: str):\n    return handle_alpha(user_in)\n# beta\n",
            ),
        ),
    )

    alpha_closed = threading.Event()
    beta_claimed = threading.Event()
    assign_lock = threading.Lock()
    first_thread: list[int] = []
    seen_answer_models: list[tuple[str, str]] = []
    seen_beta_d1_inbox: list[list[dict[str, Any]]] = []

    db_path = attempt_root / "coordination" / "club_board.sqlite3"
    with ClubCoordinationStore(
        db_path,
        run_id=run_root.name,
        attempt_id="attempt_0001",
        club_deadline_seconds=settings.club_deadline_seconds,
        worker_assignment_timeout_seconds=settings.worker_assignment_timeout_seconds,
    ) as store:
        mgr_holder: list[ClubManager] = []

        def _infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
            del timeout_seconds
            task_name = str(req.task_input.get("task"))
            inner = dict(req.task_input.get("input") or {})
            area_ents = inner.get("area_entities") or []
            sym_lbl = next(
                (e["label"] for e in area_ents if e.get("kind") == "symbol"),
                area_ents[0]["label"] if area_ents else "A1",
            )
            sink_lbl = next(
                (e["label"] for e in area_ents if e.get("kind") == "sink_site"),
                sym_lbl,
            )

            if req.role == "club_team_lead" and task_name == "select_and_frame_area":
                tid = threading.get_ident()
                with assign_lock:
                    if not first_thread:
                        first_thread.append(tid)
                    is_first = tid == first_thread[0]
                if is_first:
                    board_states = {str(b["area_id"]): str(b["state"]) for b in store.list_board()}
                    if board_states["area:alpha"] == "available":
                        chosen_id = "area:alpha"
                    else:
                        assert beta_claimed.wait(timeout=5.0)
                        chosen_id = "area:beta"
                else:
                    assert alpha_closed.wait(timeout=5.0)
                    chosen_id = "area:beta"
                payload: dict[str, Any] = {
                    "schema": "appsec-review/club-lead-selection/1",
                    "area_id": chosen_id,
                    "selection_reason": "Claim area.",
                    "outside_in_question": "Contract?",
                    "inside_out_question": "Implementation?",
                    "shared_boundaries_noted": [],
                }
            elif req.role in {"club_outside_in_reviewer", "club_inside_out_reviewer"}:
                direction = "outside_in" if req.role == "club_outside_in_reviewer" else "inside_out"
                payload = {
                    "schema": "appsec-review/club-reviewer-observation/1",
                    "direction": direction,
                    "prediction": "Input validated.",
                    "observation_summary": f"Read {sym_lbl}.",
                    "citations": [sym_lbl],
                    "strongest_counterevidence": "None.",
                    "counterevidence_citations": [],
                    "uncertainty_and_limits": "None.",
                    "missing_fact": None,
                    "missing_supplier": None,
                }
            elif req.role == "club_team_lead" and inner.get("phase_name") == "answer_cross_team_inbox":
                seen_answer_models.append((req.model, req.reasoning))
                payload = {
                    "schema": "appsec-review/club-lead-reconciliation/1",
                    "outcome": "no_claim",
                    "reconciliation_summary": f"Alpha {sym_lbl} passes raw string directly to eval.",
                    "propositions": [],
                    "cross_team_questions": [],
                    "followup_requests": [],
                }
            elif req.role == "club_team_lead" and task_name == "reconcile_readings":
                area_id = str((inner.get("area") or {}).get("area_id") or "")
                fup_depth = int(inner.get("followup_depth") or 0)
                if area_id == "area:alpha":
                    payload = {
                        "schema": "appsec-review/club-lead-reconciliation/1",
                        "outcome": "no_claim",
                        "reconciliation_summary": f"Checked {sym_lbl}.",
                        "propositions": [],
                        "cross_team_questions": [],
                        "followup_requests": [],
                    }
                elif area_id == "area:beta" and fup_depth == 0:
                    # Ask already-claimed alpha via dfd: shorthand AND request depth-1 follow-up so
                    # beta stays open and consumes alpha's verified answer in reconcile_readings_depth1!
                    payload = {
                        "schema": "appsec-review/club-lead-reconciliation/1",
                        "outcome": "unresolved_missing_evidence",
                        "reconciliation_summary": f"Need alpha boundary answer for {sink_lbl}.",
                        "propositions": [],
                        "cross_team_questions": [
                            {
                                "target_area_id": "dfd:alpha",
                                "boundary_question": "Does handle_alpha evaluate x unsanitized?",
                                "citations": [],
                            }
                        ],
                        "followup_requests": [
                            {
                                "subject_anchor": "alpha/service.py",
                                "deciding_question": "Inspect handle_alpha sink.",
                                "evidence_already_examined": [sym_lbl],
                                "missing_evidence_description": "Cross-area alpha sink.",
                                "appropriate_supplier": "job_code_graph_index",
                            }
                        ],
                    }
                else:
                    seen_beta_d1_inbox.append(list(inner.get("delivered_inbox_messages") or ()))
                    payload = {
                        "schema": "appsec-review/club-lead-reconciliation/1",
                        "outcome": "propositions_emitted",
                        "reconciliation_summary": f"Consumed alpha answer and depth-1 follow-up on {sym_lbl}.",
                        "propositions": [
                            {
                                "neutral_predicate": "call_alpha forwards user_in directly into handle_alpha eval sink.",
                                "security_predicate": "code_injection",
                                "cwe_id": "CWE-94",
                                "affected_entities": [sink_lbl],
                                "citations": [sym_lbl, sink_lbl],
                                "lead_position": "disagrees_proceed",
                            }
                        ],
                        "cross_team_questions": [],
                        "followup_requests": [],
                    }
            else:
                props_in = inner.get("propositions") or []
                payload = {
                    "schema": "appsec-review/club-blue-challenge/1",
                    "challenges": [
                        {
                            "proposition_index": int(p["proposition_index"]),
                            "disposition": "unresolved",
                            "scope_critique": "No guard in slice.",
                            "alternative_explanation": "Caller might validate.",
                            "citations": list(p["citations"])[:1] or [sym_lbl],
                        }
                        for p in props_in
                    ],
                }

            raw = json.dumps({"schema": req.schema, "action": "final", "result": payload})
            return ModelResult(proposal=json.loads(raw), input_tokens=40, output_tokens=20, raw_response=raw)

        orig_close_area = store.close_area

        orig_claim = store.claim_primary_area

        def _notify_claim(lead_token, area_id: str, reason: str):
            res = orig_claim(lead_token, area_id, reason)
            if res[0] and area_id == "area:beta":
                beta_claimed.set()
            return res

        def _notify_close(lead_token, area_id: str) -> None:
            orig_close_area(lead_token, area_id)
            if area_id == "area:alpha":
                alpha_closed.set()

        monkeypatch.setattr(store, "claim_primary_area", _notify_claim)
        monkeypatch.setattr(store, "close_area", _notify_close)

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
            store=store,
            retry_backoff_seconds=(),
        )
        mgr_holder.append(mgr)
        result = mgr.run()

        # Fallback model used 'default' at 'medium' reasoning!
        assert seen_answer_models == [(settings.models["default"].model, "medium")]
        # Asking team consumed the verified answer in its open post-followup reconciliation turn!
        assert len(seen_beta_d1_inbox) == 1 and len(seen_beta_d1_inbox[0]) == 1
        assert seen_beta_d1_inbox[0][0]["delivery_state"] == "answered"
        assert "passes raw string directly to eval" in (seen_beta_d1_inbox[0][0]["answer_body"] or "")

        assert result.accounting.cross_team_inbox_counts[InboxDeliveryState.ANSWERED.value] == 1
        assert result.accounting.cross_team_inbox_counts[InboxDeliveryState.UNANSWERED_AT_CUTOFF.value] == 0
        assert result.accounting.autonomous_followups_by_resolution[FollowupResolution.DISPATCHED_DEPTH1.value] == 1
        assert len(result.verifier_propositions) == 1

        # Verify SAST tool_observation token is deterministically rejected by store.record_message_answered
        alpha_board = store.get_board_item("area:alpha")
        assert alpha_board is not None and alpha_board.claimed_by_team is not None
        alpha_team = next(t for t in mgr._teams if t.team_id == alpha_board.claimed_by_team)
        other_team = next(t for t in mgr._teams if t.team_id != alpha_team.team_id)

        sast_tok = ids_by_comp["alpha"]["tool_observation"]
        q_sast_id, _ = store.enqueue_cross_team_question(
            other_team.lead,
            target_area_id="area:alpha",
            logical_key="xteam|sast_guard_check",
            boundary_question="Guard check?",
            citations=(),
        )
        cap_alpha = mgr._issue_capability(
            alpha_board,
            role=alpha_team.lead.role,
            round_num=0,
            model_cfg=settings.models["default"],
        )
        store.deliver_turn_boundary_messages(alpha_team.lead, cap_alpha, target_area_id="area:alpha")
        with pytest.raises(IntegrityError, match="SAST tool_observation"):
            store.record_message_answered(
                alpha_team.lead,
                q_sast_id,
                answer_body=f"Leaked {sast_tok}",
            )
        with pytest.raises(IntegrityError, match="SAST tool_observation"):
            store.record_message_answered(
                alpha_team.lead,
                q_sast_id,
                answer_body="Clean summary",
                answer_citations=(sast_tok,),
            )
