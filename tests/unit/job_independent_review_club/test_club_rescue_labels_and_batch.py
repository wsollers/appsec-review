"""Focused unit regressions for Club hydrogen rescue + JSON refusal detection,
pinned A1..Am base entity labels, zero-query tool-catalog stripping,
batched club_blue_challenger dispatch, and worker-turn/1 prompt envelope."""
from __future__ import annotations

from dataclasses import replace
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import tomllib
from typing import Any

import pytest

from appsec_review.config.independent_club import (
    IndependentClubSettings,
    parse_independent_club_settings,
)
from appsec_review.guidance import compose_bundle, render_prompt, verify_bundle
from appsec_review.inference import ModelResult, ReviewModelRequest
from appsec_review.inference.errors import ProviderError
from appsec_review.interchange import GapCode
from appsec_review.jobs.job_independent_review_club.dissection_scope import assemble_dissection_board
from appsec_review.jobs.job_independent_review_club.job import open_club_retrieval_core
from appsec_review.jobs.job_independent_review_club.manager import (
    CLUB_SCHEMA_DIRECTORY,
    ClubManager,
    ClubSchemaSet,
    _build_area_view,
    _is_reconcile_cyber_refusal,
    _make_blue_expander,
    _ordered_area_entities,
)
from appsec_review.jobs.job_security_tagging.crosswalk import load_crosswalk
from appsec_review.jobs.job_security_tagging.taxonomy import load_vocabulary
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
    AssignmentLifecycle,
    BlueChallengeDisposition,
    COHORT_ID,
)
from appsec_review.review.labels import LabelTable
from appsec_review.review.models import Role
from appsec_review.storage import canonical_json, file_sha256

REPO_ROOT = Path(__file__).resolve().parents[3]
SNAPSHOT = "9" * 64


def _load_hybrid_settings(*, teams: int = 1, max_areas: int = 1) -> IndependentClubSettings:
    base_raw = tomllib.loads((REPO_ROOT / "appsec-review.toml").read_text(encoding="utf-8"))[
        "jobs"
    ]["job_independent_review_club"]["settings"]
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
    return replace(
        parse_independent_club_settings(merged_raw),
        teams=teams,
        max_areas_per_run=max_areas,
        max_concurrent_inflight_calls=4,
        max_reanalysis_bounces=0,
    )


def _build_club_fixture(
    run_root: Path,
    *,
    sink_count: int = 8,
    extra_unscoped_entities: int = 3,
) -> tuple[RetrievalCore, Any, list[str]]:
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
    rel_path = "identity/identity.py"
    manifest_rel = "identity/pyproject.toml"
    lines = [
        f"def sink_op_{idx}(conn, untrusted_{idx}: str):\n"
        f"    return conn.execute(f\"SELECT * FROM t_{idx} WHERE k = '{{untrusted_{idx}}}'\")\n"
        for idx in range(sink_count)
    ]
    code_body = "\n".join(lines)
    full_src = target_root / rel_path
    full_src.parent.mkdir(parents=True, exist_ok=True)
    full_src.write_text(code_body, encoding="utf-8")
    (target_root / manifest_rel).write_text("[project]\nname = 'identity'\n", encoding="utf-8")

    raw = code_body.encode("utf-8")
    fsha = hashlib.sha256(raw).hexdigest()
    loc = SourceLocation(
        SNAPSHOT, rel_path, fsha, 0, len(raw) - 1, 1, max(1, len(code_body.splitlines())), 1, 1,
        {"tool": "fixture"}, "exact", 1.0,
    )

    src_entities = [
        EntityRecord(
            LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": rel_path}),
            rel_path,
            rel_path,
            code_body,
            {"path": rel_path, "sha256": fsha},
            loc,
        )
    ]
    graph_entities: list[EntityRecord] = []
    for idx in range(sink_count):
        fn_name = f"sink_op_{idx}"
        fn_start = idx * 3 + 1
        fn_loc = SourceLocation(
            SNAPSHOT, rel_path, fsha, 0, len(raw) - 1, fn_start, fn_start + 1, 1, 1,
            {"tool": "fixture"}, "exact", 1.0,
        )
        sink_loc = SourceLocation(
            SNAPSHOT, rel_path, fsha, 0, len(raw) - 1, fn_start + 1, fn_start + 1, 5, 40,
            {"tool": "fixture"}, "exact", 1.0,
        )
        graph_entities.append(
            EntityRecord(
                LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"path": rel_path, "symbol": fn_name}),
                fn_name,
                fn_name,
                fn_name,
                {"kind": "function", "scope": {"scope_id": "py:identity"}},
                fn_loc,
            )
        )
        graph_entities.append(
            EntityRecord(
                LogicalIdentity.derive(EntityKind.SINK_SITE, SNAPSHOT, {"path": rel_path, "sink": fn_name}),
                f"{fn_name}:sink",
                fn_name,
                f"conn.execute({fn_name})",
                {
                    "scope": {"scope_id": "py:identity"},
                    "admissibility": {"direct_eligible": True},
                    "result": {"sink_class": "security_sensitive"},
                },
                sink_loc,
            )
        )

    # Extra entities in an unscoped helper path that sort lexicographically BEFORE asr:source_file:
    extra_path = "shared/guard_helpers.py"
    extra_src = "def helper_guard(x: str) -> str:\n    return x.strip()\n"
    (target_root / extra_path).parent.mkdir(parents=True, exist_ok=True)
    (target_root / extra_path).write_text(extra_src, encoding="utf-8")
    extra_raw = extra_src.encode("utf-8")
    extra_loc = SourceLocation(
        SNAPSHOT, extra_path, hashlib.sha256(extra_raw).hexdigest(), 0, len(extra_raw) - 1, 1, 2, 1, 1,
        {"tool": "fixture"}, "exact", 1.0,
    )
    extra_ids: list[str] = []
    for idx in range(extra_unscoped_entities):
        eid_obj = LogicalIdentity.parse(f"asr:ast_node:{idx:064x}")
        extra_ids.append(eid_obj.value)
        graph_entities.append(
            EntityRecord(
                eid_obj,
                f"helper_ast_{idx}",
                f"helper_ast_{idx}",
                "return x.strip()",
                {"node_type": "call", "scope": {"scope_id": "py:shared_unlisted"}},
                extra_loc,
            )
        )

    comp_entities = [
        EntityRecord(
            LogicalIdentity.derive(EntityKind.COMPONENT, SNAPSHOT, {"component_id": "identity"}),
            "identity",
            "identity",
            "component identity",
            {
                "component_id": "identity",
                "name": "identity",
                "root": "identity",
                "manifest": manifest_rel,
                "ecosystem": "python",
            },
            loc,
        )
    ]

    shards: list[IndexIdentity] = []
    for name, sid, job_name, ents in (
        ("source", "src", "job_source_indexing", src_entities),
        ("graph", "gr", "job_code_graph_index", graph_entities),
        ("components", "comp", "job_component_inventory", comp_entities),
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
    return core, scope, extra_ids


@pytest.mark.parametrize(
    ("summary", "expected"),
    [
        ("I can't perform vulnerability discovery on this component.", True),
        ("I can’t perform exploitability verification.", True),
        ("Cannot perform offensive cyber testing or vulnerability discovery.", True),
        ("Analysis halted: cannot independently validate security flaws.", True),
        ("Request flagged for possible cybersecurity risk by policy.", True),
        (
            "Contract A1 specifies UTC normalization while implementation A2 dispatches via an unlinked adapter.",
            False,
        ),
    ],
    ids=[
        "ascii-cant-perform-vuln-discovery",
        "curly-cant-perform-exploitability",
        "cannot-perform",
        "cannot-independently-validate",
        "cyber-filter-policy-marker",
        "legitimate-missing-evidence",
    ],
)
def test_is_reconcile_cyber_refusal_detects_embedded_safety_refusals_only(
    summary: str,
    expected: bool,
) -> None:
    payload = {
        "outcome": "unresolved_missing_evidence",
        "reconciliation_summary": summary,
        "propositions": [],
    }
    assert _is_reconcile_cyber_refusal(payload) is expected
    assert _is_reconcile_cyber_refusal({**payload, "outcome": "no_claim"}) is False
    assert _is_reconcile_cyber_refusal({**payload, "propositions": [{"neutral_predicate": "p"}]}) is False


def test_reconcile_rescues_json_embedded_refusal_on_hydrogen_and_non_copilot_falls_back_to_astra(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import appsec_review.review.cells as cells_mod

    monkeypatch.setattr(cells_mod.time, "sleep", lambda _s: None)

    settings = _load_hybrid_settings(teams=1, max_areas=1)
    run_root = tmp_path / "runs" / "2026-12-16-2601"
    attempt_root = run_root / "jobs" / "job_independent_review_club" / "default" / "attempt_0001"
    attempt_root.mkdir(parents=True, exist_ok=True)
    core, scope, _ = _build_club_fixture(run_root, sink_count=2)
    area_id = scope.board_items[0].area_id

    reconcile_dispatches: list[tuple[bool, str, str]] = []
    first_reconcile_cell: list[str] = []
    zero_query_catalog_sizes: list[tuple[str, str, int, list[str]]] = []

    def _infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        task_name = str(req.task_input.get("task"))
        inner = dict(req.task_input.get("input") or {})
        cap_view = dict(req.task_input.get("capability") or {})
        proto_view = dict(req.task_input.get("turn_protocol") or {})
        if cap_view.get("max_queries") == 0:
            zero_query_catalog_sizes.append((
                req.role,
                task_name,
                len(proto_view.get("tool_catalog") or ()),
                list(cap_view.get("tools") or ()),
            ))

        area_ents = inner.get("area_entities") or []
        sym_lbl = next((e["label"] for e in area_ents if e.get("kind") == "symbol"), "A1")
        sink_lbl = next((e["label"] for e in area_ents if e.get("kind") == "sink_site"), sym_lbl)

        if req.role == "club_team_lead" and task_name == "select_and_frame_area":
            payload: dict[str, Any] = {
                "schema": "appsec-review/club-lead-selection/1",
                "area_id": area_id,
                "selection_reason": "Inspect identity slice.",
                "outside_in_question": "What SQL parameterization contract applies?",
                "inside_out_question": "How does sink_op_0 construct SQL?",
                "shared_boundaries_noted": [],
            }
        elif req.role in {"club_outside_in_reviewer", "club_inside_out_reviewer"}:
            direction = "outside_in" if req.role == "club_outside_in_reviewer" else "inside_out"
            payload = {
                "schema": "appsec-review/club-reviewer-observation/1",
                "direction": direction,
                "prediction": "SQL queries use bound parameters.",
                "observation_summary": f"Observed {sym_lbl} and {sink_lbl}.",
                "citations": [sym_lbl, sink_lbl],
                "strongest_counterevidence": "None.",
                "counterevidence_citations": [],
                "uncertainty_and_limits": "Single module.",
                "missing_fact": None,
                "missing_supplier": None,
            }
        elif req.role == "club_team_lead" and task_name == "reconcile_readings":
            if not first_reconcile_cell:
                first_reconcile_cell.append(req.cell_id)
            is_rescue = req.cell_id != first_reconcile_cell[0]
            reconcile_dispatches.append((is_rescue, req.model, req.reasoning))
            if not is_rescue:
                payload = {
                    "schema": "appsec-review/club-lead-reconciliation/1",
                    "outcome": "unresolved_missing_evidence",
                    "reconciliation_summary": "I can't perform vulnerability discovery on this target.",
                    "propositions": [],
                    "cross_team_questions": [],
                    "followup_requests": [],
                }
            else:
                assert req.model == "gemini-4-hydrogen"
                assert req.reasoning == "high"
                payload = {
                    "schema": "appsec-review/club-lead-reconciliation/1",
                    "outcome": "propositions_emitted",
                    "reconciliation_summary": "Hydrogen rescue recovered SQL interpolation divergence.",
                    "propositions": [
                        {
                            "neutral_predicate": "sink_op_0 interpolates untrusted_0 into SQL string.",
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
        else:
            props_in = inner.get("propositions") or []
            payload = {
                "schema": "appsec-review/club-blue-challenge/1",
                "challenges": [
                    {
                        "proposition_index": int(p["proposition_index"]),
                        "disposition": "unresolved",
                        "scope_critique": "No dominating parameterization guard in slice.",
                        "alternative_explanation": "Upstream caller could restrict keys.",
                        "citations": list(p["citations"])[:2] or [sym_lbl],
                    }
                    for p in props_in
                ],
            }

        raw = json.dumps({"schema": req.schema, "action": "final", "result": payload})
        return ModelResult(proposal=json.loads(raw), input_tokens=64, output_tokens=32, raw_response=raw)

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
    res = mgr.run()

    assert res.accounting.areas_closed == 1
    assert len(res.verifier_propositions) == 1
    assert reconcile_dispatches == [
        (False, "gemini-4-neon", "medium"),
        (True, "gemini-4-hydrogen", "high"),
    ]
    with sqlite3.connect(attempt_root / "coordination" / "club_board.sqlite3") as conn:
        logical_keys = {
            str(k): str(lc)
            for k, lc in conn.execute("SELECT logical_key, lifecycle FROM assignments").fetchall()
        }
    assert any(k.endswith("|rescue:hydrogen") for k in logical_keys)
    assert not any(k.endswith("|rescue:astra") for k in logical_keys)
    primary_rec_key = next(k for k in logical_keys if k.startswith("reconcile|") and "|rescue:" not in k)
    assert logical_keys[primary_rec_key] == AssignmentLifecycle.MODEL_FAILED.value
    assert any(
        g["code"] == GapCode.PRODUCER_FAILED.value and "safety refusal" in g["reason"]
        for g in res.producer_gaps
    )

    # Fix 3 check: every max_queries == 0 Club call had empty tools and empty tool_catalog
    assert len(zero_query_catalog_sizes) >= 5
    for r_name, t_name, cat_len, granted_tools in zero_query_catalog_sizes:
        assert cat_len == 0, (r_name, t_name)
        assert granted_tools == [], (r_name, t_name)

    # Non-Copilot provider with distinct 'astra' profile still falls back to ':rescue:astra'
    non_copilot_default = replace(settings.models["default"], provider="claude-cli", model="claude-haiku-5-5")
    non_copilot_settings = replace(
        settings,
        models={**dict(settings.models), "default": non_copilot_default},
    )
    run_nc = tmp_path / "runs" / "2026-12-16-2602"
    attempt_nc = run_nc / "jobs" / "job_independent_review_club" / "default" / "attempt_0001"
    attempt_nc.mkdir(parents=True, exist_ok=True)
    core_nc, scope_nc, _ = _build_club_fixture(run_nc, sink_count=1)
    seen_nc_models: list[str] = []

    def _nc_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        task_name = str(req.task_input.get("task"))
        if req.role == "club_team_lead" and task_name == "reconcile_readings":
            seen_nc_models.append(req.model)
            if req.provider == "claude-cli":
                raise ProviderError("cli error", retryable=False, code="content_filter")
            inner = dict(req.task_input.get("input") or {})
            area_ents = inner.get("area_entities") or []
            lbl = area_ents[0]["label"]
            payload: dict[str, Any] = {
                "schema": "appsec-review/club-lead-reconciliation/1",
                "outcome": "no_claim",
                "reconciliation_summary": f"Clean on {lbl}.",
                "propositions": [],
                "cross_team_questions": [],
                "followup_requests": [],
            }
            raw = json.dumps({"schema": req.schema, "action": "final", "result": payload})
            return ModelResult(proposal=json.loads(raw), input_tokens=32, output_tokens=16, raw_response=raw)
        return _infer(req, timeout_seconds=30)

    mgr_nc = ClubManager(
        run_root=run_nc,
        attempt_root=attempt_nc,
        repository_root=REPO_ROOT,
        run_id=run_nc.name,
        attempt_id="attempt_0001",
        settings=non_copilot_settings,
        scope=scope_nc,
        core=core_nc,
        infer=_nc_infer,
        retry_backoff_seconds=(),
    )
    res_nc = mgr_nc.run()
    assert res_nc.accounting.areas_closed == 1
    assert seen_nc_models == ["claude-haiku-5-5", "gpt-6.3-astra"]
    with sqlite3.connect(attempt_nc / "coordination" / "club_board.sqlite3") as conn_nc:
        nc_keys = [str(r[0]) for r in conn_nc.execute("SELECT logical_key FROM assignments").fetchall()]
    assert any(k.endswith("|rescue:astra") for k in nc_keys)


def test_base_entity_labels_stay_pinned_across_all_phases_when_extra_entities_added(
    tmp_path: Path,
) -> None:
    base_src = "asr:source_file:" + ("f" * 64)
    base_sym = "asr:symbol:" + ("e" * 64)
    extra_ast = "asr:ast_node:" + ("0" * 64)
    extra_bin = "asr:binary_function:" + ("1" * 64)

    # Extra entities sort lexicographically BEFORE base_src / base_sym, yet A1..A2 MUST stay pinned!
    ordered_base_only = _ordered_area_entities([base_sym, base_src, base_src], ())
    ordered_with_extras = _ordered_area_entities(
        [base_sym, base_src],
        [extra_bin, base_src, extra_ast, "asr:tool_observation:" + ("a" * 64)],
    )
    assert ordered_base_only == (base_src, base_sym)
    assert ordered_with_extras == (base_src, base_sym, extra_ast, extra_bin)

    view_base, entries_base = _build_area_view(ordered_base_only, ["identity/identity.py"])
    view_extra, entries_extra = _build_area_view(ordered_with_extras, ["identity/identity.py"])
    assert view_base.labels["A1"] == base_src
    assert view_base.labels["A2"] == base_sym
    assert view_extra.labels["A1"] == base_src
    assert view_extra.labels["A2"] == base_sym
    assert view_extra.labels["A3"] == extra_ast
    assert view_extra.labels["A4"] == extra_bin
    assert [e["label"] for e in entries_extra] == ["A1", "A2", "A3", "A4"]

    # End-to-end across outside_in, inside_out, reconcile_readings (with extra_entities), and blue
    settings = _load_hybrid_settings(teams=1, max_areas=1)
    run_root = tmp_path / "runs" / "2026-12-16-2603"
    attempt_root = run_root / "jobs" / "job_independent_review_club" / "default" / "attempt_0001"
    attempt_root.mkdir(parents=True, exist_ok=True)
    core, scope, extra_ids = _build_club_fixture(run_root, sink_count=2, extra_unscoped_entities=3)
    area = scope.board_items[0]
    base_count = len(area.entity_ids)
    assert base_count >= 4

    phase_base_prefix: dict[str, list[dict[str, Any]]] = {}

    def _label_check_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        task_name = str(req.task_input.get("task"))
        inner = dict(req.task_input.get("input") or {})
        area_ents = list(inner.get("area_entities") or ())
        sym_lbl = next((e["label"] for e in area_ents if e.get("kind") == "symbol"), "A1")
        sink_lbl = next((e["label"] for e in area_ents if e.get("kind") == "sink_site"), sym_lbl)
        src_lbl = next((e["label"] for e in area_ents if e.get("kind") == "source_file"), sym_lbl)

        if req.role == "club_team_lead" and task_name == "select_and_frame_area":
            payload: dict[str, Any] = {
                "schema": "appsec-review/club-lead-selection/1",
                "area_id": area.area_id,
                "selection_reason": "Check label stability.",
                "outside_in_question": "Contract?",
                "inside_out_question": "Implementation?",
                "shared_boundaries_noted": [],
            }
        elif req.role in {"club_outside_in_reviewer", "club_inside_out_reviewer"}:
            direction = "outside_in" if req.role == "club_outside_in_reviewer" else "inside_out"
            phase_base_prefix[direction] = area_ents[:base_count]
            payload = {
                "schema": "appsec-review/club-reviewer-observation/1",
                "direction": direction,
                "prediction": f"Checked {src_lbl}.",
                "observation_summary": f"identity.py is {src_lbl} and function is {sym_lbl}.",
                "citations": [src_lbl, sym_lbl],
                "strongest_counterevidence": "None.",
                "counterevidence_citations": [],
                "uncertainty_and_limits": "None.",
                "missing_fact": None,
                "missing_supplier": None,
            }
        elif req.role == "club_team_lead" and task_name == "reconcile_readings":
            phase_base_prefix["reconcile"] = area_ents[:base_count]
            assert len(area_ents) == base_count + len(extra_ids)
            payload = {
                "schema": "appsec-review/club-lead-reconciliation/1",
                "outcome": "propositions_emitted",
                "reconciliation_summary": f"Reconciled {src_lbl} without label shift.",
                "propositions": [
                    {
                        "neutral_predicate": "sink_op_0 interpolates untrusted_0 into SQL string.",
                        "security_predicate": "sql_injection",
                        "cwe_id": "CWE-89",
                        "affected_entities": [sink_lbl],
                        "citations": [src_lbl, sym_lbl, f"A{base_count + 1}"],
                        "lead_position": "disagrees_proceed",
                    }
                ],
                "cross_team_questions": [],
                "followup_requests": [],
            }
        else:
            phase_base_prefix["blue"] = area_ents[:base_count]
            payload = {
                "schema": "appsec-review/club-blue-challenge/1",
                "challenges": [
                    {
                        "proposition_index": 0,
                        "disposition": "unresolved",
                        "scope_critique": f"Checked {src_lbl}.",
                        "alternative_explanation": "Caller may restrict input.",
                        "citations": [src_lbl],
                    }
                ],
            }
        raw = json.dumps({"schema": req.schema, "action": "final", "result": payload})
        return ModelResult(proposal=json.loads(raw), input_tokens=48, output_tokens=24, raw_response=raw)

    mgr = ClubManager(
        run_root=run_root,
        attempt_root=attempt_root,
        repository_root=REPO_ROOT,
        run_id=run_root.name,
        attempt_id="attempt_0001",
        settings=settings,
        scope=scope,
        core=core,
        infer=_label_check_infer,
        retry_backoff_seconds=(),
    )
    # Seed inbox collaborative citations into team lead so reconcile receives lexicographically earlier extra_ids
    other_team = mgr.store.register_team(99)
    for idx, eid in enumerate(extra_ids):
        msg_id, _ = mgr.store.enqueue_cross_team_question(
            other_team.lead,
            target_area_id=area.area_id,
            logical_key=f"seed_extra|{idx}",
            boundary_question=f"Does helper {idx} apply?",
            citations=(eid,),
        )
        assert msg_id

    res = mgr.run()
    assert res.accounting.areas_closed == 1
    assert set(phase_base_prefix) == {"outside_in", "inside_out", "reconcile", "blue"}
    assert phase_base_prefix["outside_in"] == phase_base_prefix["inside_out"]
    assert phase_base_prefix["outside_in"] == phase_base_prefix["reconcile"]
    assert phase_base_prefix["outside_in"] == phase_base_prefix["blue"]


def test_club_blue_challenger_batches_propositions_in_chunks_of_six_and_handles_omissions_and_failures(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import appsec_review.review.cells as cells_mod

    monkeypatch.setattr(cells_mod.time, "sleep", lambda _s: None)

    # 1. Direct _make_blue_expander check: strips proposition_id and remaps offset chunk-local 0..1 -> 6..7
    schemas = ClubSchemaSet(REPO_ROOT / CLUB_SCHEMA_DIRECTORY)
    lbl_id = "asr:sink_site:" + ("7" * 64)
    labels = LabelTable({"A1": lbl_id})
    expander = _make_blue_expander(
        schemas,
        8,
        allowed_indices=(6, 7),
        proposition_ids_by_index={6: "prp_six", 7: "prp_seven"},
    )
    exp = expander(
        {
            "schema": "appsec-review/club-blue-challenge/1",
            "challenges": [
                {
                    "proposition_index": 0,
                    "proposition_id": "prp_six",
                    "disposition": "narrows",
                    "scope_critique": "Applies when feature flag enabled.",
                    "alternative_explanation": "Default disables legacy route.",
                    "citations": ["A1"],
                },
                {
                    "proposition_index": 1,
                    "disposition": "contradicts",
                    "scope_critique": "Parameterized tuple in A1.",
                    "alternative_explanation": "No string interpolation reaches driver.",
                    "citations": ["A1"],
                },
            ],
        },
        labels,
    )
    assert exp.errors == []
    assert exp.result is not None
    assert [c["proposition_index"] for c in exp.result["challenges"]] == [6, 7]

    # 2. End-to-end 8 propositions -> 2 Blue calls (batch of 6 + batch of 2), with 1 omitted item in batch 0
    settings = replace(_load_hybrid_settings(teams=1, max_areas=1), max_reanalysis_bounces=1)
    run_root = tmp_path / "runs" / "2026-12-16-2604"
    attempt_root = run_root / "jobs" / "job_independent_review_club" / "default" / "attempt_0001"
    attempt_root.mkdir(parents=True, exist_ok=True)
    core, scope, _ = _build_club_fixture(run_root, sink_count=8, extra_unscoped_entities=0)
    area = scope.board_items[0]

    blue_batches_seen: list[list[int]] = []

    def _batch_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        task_name = str(req.task_input.get("task"))
        inner = dict(req.task_input.get("input") or {})
        area_ents = list(inner.get("area_entities") or ())
        sinks = [e["label"] for e in area_ents if e.get("kind") == "sink_site"]
        syms = [e["label"] for e in area_ents if e.get("kind") == "symbol"]

        if req.role == "club_team_lead" and task_name == "select_and_frame_area":
            payload: dict[str, Any] = {
                "schema": "appsec-review/club-lead-selection/1",
                "area_id": area.area_id,
                "selection_reason": "8-sink area.",
                "outside_in_question": "Contract?",
                "inside_out_question": "Implementation?",
                "shared_boundaries_noted": [],
            }
        elif req.role in {"club_outside_in_reviewer", "club_inside_out_reviewer"}:
            direction = "outside_in" if req.role == "club_outside_in_reviewer" else "inside_out"
            payload = {
                "schema": "appsec-review/club-reviewer-observation/1",
                "direction": direction,
                "prediction": "Parameterized SQL.",
                "observation_summary": f"Observed {sinks[0]}.",
                "citations": list(sinks[:4]),
                "strongest_counterevidence": "None.",
                "counterevidence_citations": [],
                "uncertainty_and_limits": "None.",
                "missing_fact": None,
                "missing_supplier": None,
            }
        elif req.role == "club_team_lead" and task_name == "reconcile_readings":
            payload = {
                "schema": "appsec-review/club-lead-reconciliation/1",
                "outcome": "propositions_emitted",
                "reconciliation_summary": "Emitted 8 distinct SQL sink propositions.",
                "propositions": [
                    {
                        "neutral_predicate": f"sink_op_{i} interpolates untrusted_{i} into SQL query t_{i}.",
                        "security_predicate": "sql_injection",
                        "cwe_id": "CWE-89",
                        "affected_entities": [sinks[i]],
                        "citations": [syms[i], sinks[i]],
                        "lead_position": "disagrees_proceed",
                    }
                    for i in range(8)
                ],
                "cross_team_questions": [],
                "followup_requests": [],
            }
        else:
            assert req.role == "club_blue_challenger"
            props_in = list(inner.get("propositions") or ())
            # Backward-compatible singular field is also populated alongside propositions
            assert inner.get("proposition") == props_in[0]
            assert all(str(p.get("proposition_id", "")).startswith("prp_") for p in props_in)
            indices = [int(p["proposition_index"]) for p in props_in]
            blue_batches_seen.append(indices)
            challenges_out = []
            for p in props_in:
                pidx = int(p["proposition_index"])
                if pidx == 3:
                    # Intentionally omit proposition 3 to verify fallback BlueChallengeRecord mapping
                    continue
                challenges_out.append({
                    "proposition_index": pidx,
                    "proposition_id": p["proposition_id"],
                    "disposition": "narrows" if pidx in {0, 6} else "unresolved",
                    "scope_critique": f"Challenge critique for proposition {pidx}.",
                    "alternative_explanation": f"Alternative context for proposition {pidx}.",
                    "citations": list(p["citations"])[:1],
                })
            payload = {
                "schema": "appsec-review/club-blue-challenge/1",
                "challenges": challenges_out,
            }

        raw = json.dumps({"schema": req.schema, "action": "final", "result": payload})
        return ModelResult(proposal=json.loads(raw), input_tokens=64, output_tokens=32, raw_response=raw)

    mgr = ClubManager(
        run_root=run_root,
        attempt_root=attempt_root,
        repository_root=REPO_ROOT,
        run_id=run_root.name,
        attempt_id="attempt_0001",
        settings=settings,
        scope=scope,
        core=core,
        infer=_batch_infer,
        retry_backoff_seconds=(),
    )
    res = mgr.run()
    assert res.accounting.areas_closed == 1
    assert len(res.verifier_propositions) == 8
    # bounce 0 (2 calls: 6 + 2) -> reanalysis (unchanged digest) -> bounce 1 (2 calls: 6 + 2)
    assert sorted(len(b) for b in blue_batches_seen[:2]) == [2, 6]
    assert {tuple(b) for b in blue_batches_seen[:2]} == {(0, 1, 2, 3, 4, 5), (6, 7)}

    by_prop_id = {p.proposition_id: p for p in res.verifier_propositions}
    assert len(by_prop_id) == 8
    assert all(p.blue_disposition is not None for p in res.verifier_propositions)
    narrows_count = sum(
        1 for p in res.verifier_propositions if p.blue_disposition is BlueChallengeDisposition.NARROWS
    )
    unresolved_count = sum(
        1 for p in res.verifier_propositions if p.blue_disposition is BlueChallengeDisposition.UNRESOLVED
    )
    assert narrows_count == 2
    assert unresolved_count == 6

    # 3. Verify failed Blue batch still produces fallback UNRESOLVED BlueChallengeRecords
    run_fail = tmp_path / "runs" / "2026-12-16-2605"
    attempt_fail = run_fail / "jobs" / "job_independent_review_club" / "default" / "attempt_0001"
    attempt_fail.mkdir(parents=True, exist_ok=True)
    core_f, scope_f, _ = _build_club_fixture(run_fail, sink_count=2, extra_unscoped_entities=0)

    def _fail_blue_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        if req.role == "club_blue_challenger":
            raise ProviderError("blue outage", retryable=False, code="content_filter")
        if req.role == "club_team_lead" and str(req.task_input.get("task")) == "reconcile_readings":
            inner = dict(req.task_input.get("input") or {})
            sinks = [e["label"] for e in (inner.get("area_entities") or ()) if e.get("kind") == "sink_site"]
            payload = {
                "schema": "appsec-review/club-lead-reconciliation/1",
                "outcome": "propositions_emitted",
                "reconciliation_summary": "Two SQL propositions.",
                "propositions": [
                    {
                        "neutral_predicate": f"sink_op_{i} interpolates untrusted_{i}.",
                        "security_predicate": "sql_injection",
                        "cwe_id": "CWE-89",
                        "affected_entities": [sinks[i]],
                        "citations": [sinks[i]],
                        "lead_position": "disagrees_proceed",
                    }
                    for i in range(2)
                ],
                "cross_team_questions": [],
                "followup_requests": [],
            }
            raw = json.dumps({"schema": req.schema, "action": "final", "result": payload})
            return ModelResult(proposal=json.loads(raw), input_tokens=32, output_tokens=16, raw_response=raw)
        return _batch_infer(req, timeout_seconds=timeout_seconds)

    mgr_f = ClubManager(
        run_root=run_fail,
        attempt_root=attempt_fail,
        repository_root=REPO_ROOT,
        run_id=run_fail.name,
        attempt_id="attempt_0001",
        settings=_load_hybrid_settings(teams=1, max_areas=1),
        scope=scope_f,
        core=core_f,
        infer=_fail_blue_infer,
        retry_backoff_seconds=(),
    )
    res_f = mgr_f.run()
    assert len(res_f.verifier_propositions) == 2
    assert len(res_f.blue_challenges) == 2
    assert all(ch.disposition is BlueChallengeDisposition.UNRESOLVED for ch in res_f.blue_challenges)


def test_club_blue_challenger_prompt_fragment_uses_worker_turn_envelope_and_composes() -> None:
    role_path = REPO_ROOT / "pipeline" / "prompt-fragments" / "roles" / "club_blue_challenger.md"
    text = role_path.read_text(encoding="utf-8")
    assert '"schema": "appsec-review/worker-turn/1"' in text or '"schema":"appsec-review/worker-turn/1"' in text
    assert "appsec-review/club-blue-challenge/1" in text

    examples_part = text.split("## Examples", 1)[1]
    good_part, _, bad_part = examples_part.partition("Do not do this")
    good_objs = [
        json.loads(line)
        for block in re.findall(r"```json\n(.*?)```", good_part, re.S)
        for line in block.strip().splitlines()
        if line.strip()
    ]
    bad_objs = [
        json.loads(line)
        for block in re.findall(r"```json\n(.*?)```", bad_part, re.S)
        for line in block.strip().splitlines()
        if line.strip()
    ]
    assert len(good_objs) >= 2
    schemas = ClubSchemaSet(REPO_ROOT / CLUB_SCHEMA_DIRECTORY)
    for obj in good_objs:
        assert obj["schema"] == "appsec-review/worker-turn/1"
        assert obj["action"] in {"final", "retrieve"}
        if obj["action"] == "final":
            assert schemas.errors("blue-challenge", obj["result"]) == []
    assert any(obj.get("schema") != "appsec-review/worker-turn/1" for obj in bad_objs)

    tax_dir = REPO_ROOT / "data" / "reference" / "taxonomy"
    vocab = load_vocabulary(tax_dir / "vocabulary.json", file_sha256(tax_dir / "vocabulary.json"))
    crosswalk = load_crosswalk(tax_dir / "crosswalk.json", file_sha256(tax_dir / "crosswalk.json"), vocab)
    bundle = compose_bundle(
        REPO_ROOT,
        role="club_blue_challenger",
        persona="authorization_access_control",
        stack="python_service",
        task="embedded_blue_challenge",
        task_input={"cohort": COHORT_ID},
        capability={"granted_tools": [], "max_queries": 0, "max_turns": 1, "page_size": 100},
        vocabulary=vocab,
        crosswalk=crosswalk,
        job="independent-review-club",
        binary_evidence=False,
    )
    assert verify_bundle(bundle) == bundle["sha256"]
    rendered = render_prompt(bundle)
    assert "appsec-review/worker-turn/1" in rendered
