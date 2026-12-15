"""Unit tests for Wave-17 Chunk 50: Club per-model inflight semaphores and parallel multi-proposition Blue."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import threading
import time
from typing import Any

import pytest

from appsec_review.config import load_config
from appsec_review.config.independent_club import (
    IndependentClubSettings,
    semantic_club_settings_sha256,
)
from appsec_review.inference import ModelResult, ReviewModelRequest
from appsec_review.jobs.job_independent_review_club.dissection_scope import assemble_dissection_board
from appsec_review.jobs.job_independent_review_club.job import open_club_retrieval_core
from appsec_review.jobs.job_independent_review_club.manager import (
    REVIEWER_OBSERVATION_OUTPUT_SCHEMA,
    TASK_INSIDE_OUT,
    TASK_OUTSIDE_IN,
    ClubManager,
    _make_observation_expander,
)
from appsec_review.jobs.job_independent_review_club.publication import serialize_club_run_result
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
    ReadingDirection,
    derive_club_model_inflight_caps,
)
from appsec_review.review.models import Role
from appsec_review.storage import canonical_json, file_sha256

REPO_ROOT = Path(__file__).resolve().parents[3]
SNAPSHOT = "e" * 64


def _load_hybrid_club_settings() -> IndependentClubSettings:
    cfg = load_config(REPO_ROOT / "appsec-review.toml", profile="copilot-prod-hybrid", overlay="")
    settings = cfg.job("job_independent_review_club").typed_settings
    assert isinstance(settings, IndependentClubSettings)
    return settings


def _build_club_fixture(
    run_root: Path,
    *,
    area_count: int = 1,
    sinks_per_area: int = 1,
) -> tuple[RetrievalCore, Any]:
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

    for a_idx in range(area_count):
        comp_id = f"svc_{a_idx:02d}"
        rel_path = f"{comp_id}/handler.py"
        manifest_rel = f"{comp_id}/pyproject.toml"
        lines: list[str] = []
        for s_idx in range(sinks_per_area):
            fn_name = f"op_{a_idx:02d}_{s_idx}"
            lines.append(f"def {fn_name}(ctx, untrusted_{s_idx}: str):")
            lines.append(f"    return ctx.dispatch_{s_idx}(untrusted_{s_idx})")
        code_body = "\n".join(lines) + "\n"

        full_src = target_root / rel_path
        full_src.parent.mkdir(parents=True, exist_ok=True)
        full_src.write_text(code_body, encoding="utf-8")
        (target_root / manifest_rel).write_text(f"[project]\nname = '{comp_id}'\n", encoding="utf-8")

        raw = code_body.encode("utf-8")
        fsha = hashlib.sha256(raw).hexdigest()
        file_loc = SourceLocation(
            SNAPSHOT, rel_path, fsha, 0, len(raw) - 1, 1, max(2, len(lines)), 1, 1, {"tool": "fixture"}, "exact", 1.0
        )
        src_entities.append(
            EntityRecord(
                LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": rel_path}),
                rel_path,
                rel_path,
                code_body,
                {"path": rel_path, "sha256": fsha},
                file_loc,
            )
        )
        for s_idx in range(sinks_per_area):
            fn_name = f"op_{a_idx:02d}_{s_idx}"
            start_ln = s_idx * 2 + 1
            end_ln = start_ln + 1
            fn_loc = SourceLocation(
                SNAPSHOT, rel_path, fsha, 0, len(raw) - 1, start_ln, end_ln, 1, 1, {"tool": "fixture"}, "exact", 1.0
            )
            graph_entities.append(
                EntityRecord(
                    LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"path": rel_path, "symbol": fn_name}),
                    fn_name,
                    fn_name,
                    fn_name,
                    {"kind": "function", "scope": {"scope_id": f"py:{comp_id}"}},
                    fn_loc,
                )
            )
            graph_entities.append(
                EntityRecord(
                    LogicalIdentity.derive(EntityKind.SINK_SITE, SNAPSHOT, {"path": rel_path, "sink": fn_name}),
                    f"{fn_name}:sink",
                    fn_name,
                    lines[s_idx * 2 + 1],
                    {
                        "scope": {"scope_id": f"py:{comp_id}"},
                        "admissibility": {"direct_eligible": True},
                        "result": {"sink_class": "security_sensitive"},
                    },
                    fn_loc,
                )
            )
        sast_entities.append(
            EntityRecord(
                LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"comp": comp_id}),
                f"sast:{comp_id}",
                f"sast:{comp_id}",
                "scanner finding withheld from club",
                {"rule_id": "SAST-001"},
                file_loc,
            )
        )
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
                file_loc,
            )
        )

    shards: list[IndexIdentity] = []
    for name, sid, job_name, ents in (
        ("source", "src", "job_source_indexing", src_entities),
        ("graph", "gr", "job_code_graph_index", graph_entities),
        ("components", "comp", "job_component_inventory", comp_entities),
        ("observations", "obs", "job_semgrep_scan", sast_entities),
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
    return core, scope


def test_hybrid_profile_sets_raised_club_inflight_cap_and_per_model_isolation() -> None:
    settings = _load_hybrid_club_settings()
    assert settings.teams == 6
    assert settings.max_concurrent_inflight_calls == 14
    assert settings.max_concurrent_inflight_calls >= 12
    assert settings.models["default"].model == "gemini-4-carbon"
    assert settings.models["astra"].model == "gpt-6.3-astra"

    # Capacity changes do not perturb semantic settings sha256.
    baseline_lower = replace(settings, max_concurrent_inflight_calls=4)
    assert semantic_club_settings_sha256(settings) == semantic_club_settings_sha256(baseline_lower)

    caps = derive_club_model_inflight_caps(
        max_concurrent_inflight_calls=settings.max_concurrent_inflight_calls,
        models=settings.models,
    )
    assert caps == {
        "gemini-4-carbon": 8,
        "gpt-6.3-astra": 6,
    }
    assert caps["gemini-4-carbon"] < settings.max_concurrent_inflight_calls
    assert settings.max_concurrent_inflight_calls - caps["gemini-4-carbon"] >= 6

    overridden = derive_club_model_inflight_caps(
        max_concurrent_inflight_calls=14,
        models=settings.models,
        explicit_caps={"default": 7, "astra": 7},
    )
    assert overridden == {"gemini-4-carbon": 7, "gpt-6.3-astra": 7}

    with pytest.raises(ValueError, match="between 1 and 14"):
        derive_club_model_inflight_caps(
            max_concurrent_inflight_calls=14,
            models=settings.models,
            explicit_caps={"gemini-4-carbon": 15},
        )


def test_per_model_semaphores_prevent_astra_starvation_while_capping_ninth_carbon_call(
    tmp_path: Path,
) -> None:
    settings = _load_hybrid_club_settings()
    run_root = tmp_path / "runs" / "2026-12-15-5001"
    attempt_root = run_root / "jobs" / "job_independent_review_club" / "default" / "attempt_0001"
    attempt_root.mkdir(parents=True, exist_ok=True)
    core, scope = _build_club_fixture(run_root, area_count=1, sinks_per_area=1)

    def _noop_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        inner = dict(req.task_input.get("input") or {})
        area_ents = inner.get("area_entities") or []
        lbl = area_ents[0]["label"] if area_ents else "A1"
        payload = {
            "schema": "appsec-review/club-reviewer-observation/1",
            "direction": str(inner.get("direction") or "outside_in"),
            "prediction": "ok",
            "observation_summary": f"Checked {lbl}.",
            "citations": [lbl],
            "strongest_counterevidence": "none",
            "counterevidence_citations": [],
            "uncertainty_and_limits": "none",
            "missing_fact": None,
            "missing_supplier": None,
        }
        raw = json.dumps({"schema": req.schema, "action": "final", "result": payload})
        return ModelResult(proposal=json.loads(raw), input_tokens=32, output_tokens=16, raw_response=raw)

    mgr = ClubManager(
        run_root=run_root,
        attempt_root=attempt_root,
        repository_root=REPO_ROOT,
        run_id=run_root.name,
        attempt_id="attempt_0001",
        settings=settings,
        scope=scope,
        core=core,
        infer=_noop_infer,
        retry_backoff_seconds=(),
    )
    try:
        assert dict(mgr.model_inflight_caps) == {"gemini-4-carbon": 8, "gpt-6.3-astra": 6}

        state_lock = threading.Lock()
        carbon_entered = 0
        eight_carbon_inflight = threading.Event()
        ninth_carbon_entered = threading.Event()

        def _simulated_call(model_name: str, sleep_seconds: float, *, is_ninth: bool = False) -> float:
            nonlocal carbon_entered
            t_call = time.perf_counter()
            with mgr.acquire_model_inflight_slot(model_name):
                mgr._budget.enter_inflight(model_name)
                try:
                    with state_lock:
                        if model_name == "gemini-4-carbon":
                            carbon_entered += 1
                            if carbon_entered == 8:
                                eight_carbon_inflight.set()
                            if is_ninth:
                                ninth_carbon_entered.set()
                    time.sleep(sleep_seconds)
                finally:
                    mgr._budget.exit_inflight(model_name)
            return time.perf_counter() - t_call

        with ThreadPoolExecutor(max_workers=16) as pool:
            first_eight = [pool.submit(_simulated_call, "gemini-4-carbon", 0.25) for _ in range(8)]
            assert eight_carbon_inflight.wait(timeout=1.0), "8 Carbon calls must run concurrently"

            # 9th Carbon call must block on Carbon's cap (8) without stealing global slots from Astra.
            ninth_fut = pool.submit(_simulated_call, "gemini-4-carbon", 0.02, is_ninth=True)
            time.sleep(0.015)
            assert not ninth_carbon_entered.is_set(), "9th Carbon call bypassed Carbon cap of 8"

            # 4 concurrent fast Astra calls (0.02s) must acquire Astra + global slots immediately (< 0.10s).
            t0 = time.perf_counter()
            astra_futs = [pool.submit(_simulated_call, "gpt-6.3-astra", 0.02) for _ in range(4)]
            astra_durations = [f.result(timeout=0.5) for f in astra_futs]
            astra_wall = time.perf_counter() - t0

            assert astra_wall < 0.10, f"Astra calls starved behind Carbon: {astra_wall:.4f}s"
            assert all(d < 0.10 for d in astra_durations)
            assert not ninth_carbon_entered.is_set(), "9th Carbon call entered while first 8 were still sleeping"

            for f in first_eight:
                f.result(timeout=1.0)
            ninth_dur = ninth_fut.result(timeout=1.0)
            assert ninth_dur >= 0.15
            assert ninth_carbon_entered.is_set()

        assert mgr._budget.peak_inflight_by_model["gemini-4-carbon"] == 8
        assert mgr._budget.peak_inflight_by_model["gpt-6.3-astra"] == 4
        assert mgr._budget.peak_inflight_calls == 12

        # Also verify end-to-end _execute_assignment wires acquire_model_inflight_slot cleanly.
        area = scope.board_items[0]
        tm0 = mgr._teams[0]
        e2e_out = mgr._execute_assignment(
            token=tm0.outside_in,
            team_id=tm0.team_id,
            role=Role.CLUB_OUTSIDE_IN_REVIEWER,
            persona="generalist",
            area=area,
            logical_key=f"outside_in|e2e|{area.area_id}",
            phase_name="outside_in_reading",
            task=TASK_OUTSIDE_IN,
            round_num=0,
            task_input={
                "area": area.to_dict(),
                "outside_in_question": "Inspect contract?",
                "direction": ReadingDirection.OUTSIDE_IN.value,
            },
            output_schema=REVIEWER_OBSERVATION_OUTPUT_SCHEMA,
            expander=_make_observation_expander(mgr._schemas, ReadingDirection.OUTSIDE_IN),
            auto_finalize_lifecycle=AssignmentLifecycle.SIGNED_OFF_FINAL,
            max_turns_override=1,
            max_queries_override=0,
        )
        assert e2e_out.succeeded
    finally:
        mgr.store.close()


def test_multi_proposition_embedded_blue_runs_concurrently_and_matches_serial_bytes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import appsec_review.jobs.job_independent_review_club.coordination as coord_mod

    monkeypatch.setattr(coord_mod.secrets, "token_hex", lambda n=32: "a5" * n)
    hybrid = _load_hybrid_club_settings()
    run_root = tmp_path / "runs" / "2026-12-15-5002"
    core, scope = _build_club_fixture(run_root, area_count=1, sinks_per_area=3)
    area_id = scope.board_items[0].area_id

    def _execute_club_mode(mode_name: str, *, max_inflight: int) -> tuple[dict[str, Any], int, list[int]]:
        attempt_root = run_root / "jobs" / "job_independent_review_club" / mode_name / "attempt_0001"
        attempt_root.mkdir(parents=True, exist_ok=True)

        mode_settings = replace(
            hybrid,
            teams=1,
            max_concurrent_inflight_calls=max_inflight,
        )

        blue_lock = threading.Lock()
        active_blue = [0]
        peak_blue = [0]
        props_per_blue_call: list[int] = []
        mgr_ref: list[ClubManager] = []

        def _infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
            del timeout_seconds
            task_name = str(req.task_input.get("task"))
            inner = dict(req.task_input.get("input") or {})
            area_ents = inner.get("area_entities") or []
            sinks = [e["label"] for e in area_ents if e.get("kind") == "sink_site"]
            fallback_lbl = sinks[0] if sinks else (area_ents[0]["label"] if area_ents else "A1")

            if req.role == "club_team_lead" and task_name == "select_and_frame_area":
                payload: dict[str, Any] = {
                    "schema": "appsec-review/club-lead-selection/1",
                    "area_id": area_id,
                    "selection_reason": "Primary service component.",
                    "outside_in_question": "What contract invariants apply?",
                    "inside_out_question": "What sink calls execute?",
                    "shared_boundaries_noted": [],
                }
            elif req.role in {"club_outside_in_reviewer", "club_inside_out_reviewer"}:
                direction = "outside_in" if req.role == "club_outside_in_reviewer" else "inside_out"
                payload = {
                    "schema": "appsec-review/club-reviewer-observation/1",
                    "direction": direction,
                    "prediction": f"Reading {direction}.",
                    "observation_summary": f"Observed {fallback_lbl} across 3 handlers.",
                    "citations": list(sinks[:3]) or [fallback_lbl],
                    "strongest_counterevidence": "None.",
                    "counterevidence_citations": [],
                    "uncertainty_and_limits": "Single area.",
                    "missing_fact": None,
                    "missing_supplier": None,
                }
            elif req.role == "club_team_lead" and task_name == "reconcile_readings":
                assert mgr_ref[0].store.are_both_observations_sealed(mgr_ref[0]._teams[0].team_id, area_id)
                assert len(sinks) >= 3
                payload = {
                    "schema": "appsec-review/club-lead-reconciliation/1",
                    "outcome": "propositions_emitted",
                    "reconciliation_summary": "Three independent sink propositions emitted on svc_00.",
                    "propositions": [
                        {
                            "neutral_predicate": "op_00_0 interpolates untrusted_0 into SQL query dispatch_0.",
                            "security_predicate": "sql_injection",
                            "cwe_id": "CWE-89",
                            "affected_entities": [sinks[0]],
                            "citations": [sinks[0]],
                            "lead_position": "disagrees_proceed",
                        },
                        {
                            "neutral_predicate": "op_00_1 passes untrusted_1 into shell command dispatch_1.",
                            "security_predicate": "command_injection",
                            "cwe_id": "CWE-78",
                            "affected_entities": [sinks[1]],
                            "citations": [sinks[1]],
                            "lead_position": "agrees_narrowed",
                        },
                        {
                            "neutral_predicate": "op_00_2 resolves untrusted_2 relative path in dispatch_2.",
                            "security_predicate": "path_traversal",
                            "cwe_id": "CWE-22",
                            "affected_entities": [sinks[2]],
                            "citations": [sinks[2]],
                            "lead_position": "unresolved_preserved",
                        },
                    ],
                    "cross_team_questions": [],
                    "followup_requests": [],
                }
            else:
                assert req.role == "club_blue_challenger"
                assert req.model == "gpt-6.3-astra"
                assert mgr_ref[0].store.are_both_observations_sealed(mgr_ref[0]._teams[0].team_id, area_id)
                props_in = list(inner.get("propositions") or ())
                with blue_lock:
                    props_per_blue_call.append(len(props_in))
                    active_blue[0] += 1
                    if active_blue[0] > peak_blue[0]:
                        peak_blue[0] = active_blue[0]
                try:
                    time.sleep(0.05)
                finally:
                    with blue_lock:
                        active_blue[0] = max(0, active_blue[0] - 1)

                p = props_in[0]
                pidx = int(p["proposition_index"])
                disp_map = {0: "narrows", 1: "narrows", 2: "unresolved"}
                payload = {
                    "schema": "appsec-review/club-blue-challenge/1",
                    "challenges": [
                        {
                            "proposition_index": pidx,
                            "disposition": disp_map[pidx],
                            "scope_critique": f"Scoped critique for proposition {pidx}.",
                            "alternative_explanation": f"Alternative context for proposition {pidx}.",
                            "citations": list(p["citations"])[:2] or [fallback_lbl],
                        }
                    ],
                }

            raw = json.dumps({"schema": req.schema, "action": "final", "result": payload})
            return ModelResult(proposal=json.loads(raw), input_tokens=64, output_tokens=32, raw_response=raw)

        mgr = ClubManager(
            run_root=run_root,
            attempt_root=attempt_root,
            repository_root=REPO_ROOT,
            run_id="2026-12-15-5002",
            attempt_id="attempt_0001",
            settings=mode_settings,
            scope=scope,
            core=core,
            infer=_infer,
            clock_ns=lambda: 1_000_000_000,
            retry_backoff_seconds=(),
        )
        mgr_ref.append(mgr)
        result = mgr.run()
        return serialize_club_run_result(result), peak_blue[0], props_per_blue_call

    parallel_state, parallel_peak_blue, parallel_props_per_call = _execute_club_mode(
        "parallel",
        max_inflight=14,
    )
    serial_state, serial_peak_blue, serial_props_per_call = _execute_club_mode(
        "serial",
        max_inflight=1,
    )

    assert parallel_props_per_call == [1, 1, 1]
    assert serial_props_per_call == [1, 1, 1]
    assert parallel_peak_blue >= 2
    assert parallel_peak_blue == 3
    assert serial_peak_blue == 1

    assert len(parallel_state["blue_challenges"]) == 3
    assert len(parallel_state["verifier_propositions"]) == 3
    assert {c["disposition"] for c in parallel_state["blue_challenges"]} == {
        BlueChallengeDisposition.NARROWS.value,
        BlueChallengeDisposition.UNRESOLVED.value,
    }

    for key in (
        "board_document",
        "sealed_observations",
        "reconciliations",
        "blue_challenges",
        "followup_records",
        "verifier_propositions",
        "verifier_views",
        "producer_gaps",
    ):
        assert canonical_json(parallel_state[key]) == canonical_json(serial_state[key]), f"mismatch in {key}"
