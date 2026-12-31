from __future__ import annotations

from dataclasses import replace
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from appsec_review.config.independent_club import parse_independent_club_settings
from appsec_review.inference import ModelOutputError, ModelResult, ReviewModelRequest
from appsec_review.inference.errors import ProviderError
from appsec_review.jobs.job_independent_review_club.dissection_scope import assemble_dissection_board
from appsec_review.jobs.job_independent_review_club.job import open_club_retrieval_core
from appsec_review.jobs.job_independent_review_club.manager import (
    CLUB_SCHEMA_DIRECTORY,
    ClubManager,
    ClubSchemaSet,
    _is_retryable_assignment_failure,
    _make_blue_expander,
    _make_observation_expander,
    _make_reconciliation_expander,
)
from appsec_review.observability import PipelineLog
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RetrievalCore,
    SourceLocation,
    write_manifest,
)
from appsec_review.review.independent_club import FailureLayer, ReadingDirection
from appsec_review.review.labels import LabelTable
from appsec_review.storage import canonical_json, file_sha256
from tests.config_support import toml_document

REPO_ROOT = Path(__file__).resolve().parents[3]
SNAPSHOT = "a" * 64
FINGERPRINT = "b" * 64


def _schemas() -> ClubSchemaSet:
    return ClubSchemaSet(REPO_ROOT / CLUB_SCHEMA_DIRECTORY)


def _labels() -> tuple[LabelTable, dict[str, str]]:
    s1 = "asr:source_span:" + "1" * 64
    k1 = "asr:sink_site:" + "2" * 64
    a14 = "asr:evidence_artifact:" + "3" * 64
    q5 = "asr:symbol:" + "4" * 64
    table = LabelTable({"S1": s1, "K1": k1, "A14": a14})
    table.add_retrieved(q5)  # Q1
    return table, {"S1": s1, "K1": k1, "A14": a14, "Q1": q5}


def test_reconciliation_accepts_multiple_followups_and_drops_partial_bad_label() -> None:
    schemas = _schemas()
    labels, ids = _labels()
    expand_rec = _make_reconciliation_expander(schemas)
    expand_blue = _make_blue_expander(schemas, proposition_count=12)

    followups = [
        {
            "subject_anchor": "S1",
            "deciding_question": f"Question {i}?",
            "evidence_already_examined": ["S1", "Q25"],
            "missing_evidence_description": "Compiled link binding",
            "appropriate_supplier": "job_project_build",
        }
        for i in range(10)
    ]
    props = [
        {
            "neutral_predicate": f"Predicate {i} reaches store without tenant check.",
            "security_predicate": "authz_bypass",
            "cwe_id": "CWE-862",
            "affected_entities": ["K1"],
            "citations": ["Q1", "Q25", "A14", "S1"],
            "lead_position": "disagrees_proceed",
        }
        for i in range(12)
    ]
    raw = {
        "schema": "appsec-review/club-lead-reconciliation/1",
        "outcome": "propositions_emitted",
        "reconciliation_summary": "Summary comparing S1 and K1.",
        "propositions": props,
        "cross_team_questions": [
            {
                "target_area_id": "deploy",
                "boundary_question": "Does deploy strip headers?",
                "citations": ["Q25", "A14"],
            }
        ],
        "followup_requests": followups,
    }
    exp = expand_rec(raw, labels)
    assert exp.errors == []
    assert exp.result is not None
    assert len(exp.result["propositions"]) == 12
    assert exp.result["propositions"][0]["citations"] == [ids["Q1"], ids["A14"], ids["S1"]]
    assert exp.result["cross_team_questions"][0]["citations"] == [ids["A14"]]
    assert len(exp.result["followup_requests"]) == 8
    assert any("Q25" in note for note in exp.feedback)
    assert any("truncated" in note for note in exp.feedback)

    blue_exp = expand_blue(
        {
            "schema": "appsec-review/club-blue-challenge/1",
            "challenges": [
                {
                    "proposition_index": 11,
                    "disposition": "narrows",
                    "scope_critique": "Applies only to batch endpoint.",
                    "alternative_explanation": "Interactive path checks tenant.",
                    "citations": ["S1", "Q99"],
                }
            ],
        },
        labels,
    )
    assert blue_exp.errors == []
    assert blue_exp.result is not None
    assert blue_exp.result["challenges"][0]["citations"] == [ids["S1"]]


def test_observation_normalizes_list_uncertainty_and_rejects_purely_unresolved_or_sast_citations() -> None:
    schemas = _schemas()
    labels, ids = _labels()
    expand_obs = _make_observation_expander(schemas, ReadingDirection.OUTSIDE_IN)

    base = {
        "schema": "appsec-review/club-reviewer-observation/1",
        "direction": "outside_in",
        "prediction": "Writes normalize to UTC.",
        "observation_summary": "Contract S1 requires UTC.",
        "citations": ["S1", "Q99"],
        "strongest_counterevidence": "Fixture S1 uses Z suffix.",
        "counterevidence_citations": [],
        "uncertainty_and_limits": ["Cannot confirm linked binary", "Gateway outside slice"],
        "missing_fact": None,
        "missing_supplier": None,
    }
    exp = expand_obs(base, labels)
    assert exp.errors == []
    assert exp.result is not None
    assert exp.result["citations"] == [ids["S1"]]
    assert exp.result["uncertainty_and_limits"] == "Cannot confirm linked binary; Gateway outside slice"

    # Prose-only citations with zero resolved labels still fail
    bad_prose = {**base, "citations": ["src/api.yaml:18"]}
    assert expand_obs(bad_prose, labels).errors

    # Raw SAST tool_observation token still fails even alongside a valid label
    bad_sast = {**base, "citations": ["S1", "asr:tool_observation:" + "9" * 64]}
    assert any("tool_observation" in err for err in expand_obs(bad_sast, labels).errors)


def test_retryable_failure_flag_distinguishes_content_filter_from_transient_provider_error() -> None:
    perm = ProviderError("blocked", retryable=False, code="content_filter")
    trans = ProviderError("upstream", retryable=True, code="upstream_error")
    assert _is_retryable_assignment_failure(perm, FailureLayer.MODEL) is False
    assert _is_retryable_assignment_failure(trans, FailureLayer.MODEL) is True
    assert _is_retryable_assignment_failure(None, FailureLayer.SCHEMA) is False


def _build_minimal_club_fixture(run_root: Path) -> tuple[RetrievalCore, Any]:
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

    fsha = hashlib.sha256(b"app/main.cpp").hexdigest()
    loc = SourceLocation(SNAPSHOT, "app/main.cpp", fsha, 0, 20, 1, 1, 2, 1, {"tool": "fixture"}, "exact", 1.0)
    src_ent = EntityRecord(
        LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": "app/main.cpp"}),
        "app/main.cpp",
        "app/main.cpp",
        "int main() { return 0; }\n",
        {"path": "app/main.cpp", "sha256": fsha},
        loc,
    )
    comp_ent = EntityRecord(
        LogicalIdentity.derive(EntityKind.COMPONENT, SNAPSHOT, {"component_id": "app"}),
        "app",
        "app",
        "component app",
        {"component_id": "app", "name": "app", "root": "app", "manifest": "app/CMakeLists.txt", "ecosystem": "cpp"},
        loc,
    )

    shards: list[IndexIdentity] = []
    for idx_name, sid, producer_job, ents in (
        ("source", "source", "job_source_indexing", [src_ent]),
        ("components", "components", "job_component_inventory", [comp_ent]),
    ):
        sp = run_root / "data" / "indices" / idx_name / f"{sid}.sqlite"
        sp.parent.mkdir(parents=True, exist_ok=True)
        b = IndexBuilder(sp, name=idx_name, fingerprint=FINGERPRINT, target_snapshot=SNAPSHOT, shard_id=sid)
        for e in ents:
            b.add_entity(e)
        sha = b.build()
        shards.append(
            IndexIdentity(
                idx_name,
                "appsec-review/retrieval-index/2",
                sha,
                FINGERPRINT,
                sp.relative_to(run_root).as_posix(),
                {"job": producer_job},
                (),
                sid,
            )
        )

    target_root = run_root.parent / "target_repo"
    (target_root / "app").mkdir(parents=True, exist_ok=True)
    (target_root / "app" / "main.cpp").write_text("int main() { return 0; }\n", encoding="utf-8")
    (target_root / "app" / "CMakeLists.txt").write_text("project(app)\n", encoding="utf-8")
    manifest_path = run_root / "data" / "indices" / "manifests" / "accepted.json"
    write_manifest(
        manifest_path,
        run_id="2026-12-08-9999",
        target_snapshot=SNAPSHOT,
        target_root=target_root,
        indexes=tuple(shards),
    )
    msha = file_sha256(manifest_path)
    scope = assemble_dissection_board(run_root=run_root, manifest_path=manifest_path, manifest_sha256=msha)
    core = open_club_retrieval_core(run_root, manifest_path=manifest_path, manifest_sha256=msha, selection=scope.index_selection, read_view_sha256=scope.read_view_sha256)
    return core, scope


def test_club_manager_recovers_from_transient_provider_and_schema_hiccups(tmp_path: Path, monkeypatch) -> None:
    import appsec_review.review.cells as cells_mod

    monkeypatch.setattr(cells_mod.time, "sleep", lambda _s: None)
    run_root = tmp_path / "runs" / "2026-12-08-9999"
    attempt_root = run_root / "jobs" / "job_independent_review_club" / "default" / "attempt_0001"
    attempt_root.mkdir(parents=True, exist_ok=True)
    core, scope = _build_minimal_club_fixture(run_root)
    area_id = scope.board_items[0].area_id

    seen_roles: dict[str, int] = {}

    def scripted_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        count = seen_roles.get(req.role, 0) + 1
        seen_roles[req.role] = count
        area_ents = req.task_input.get("area_entities") or []
        first_label = area_ents[0]["label"] if area_ents else "A1"

        if req.role == "club_team_lead":
            if req.task_input.get("task") == "select_and_frame_area":
                if count == 1:
                    raise ProviderError("upstream routed to claude-opus-4.8", retryable=True, code="upstream_error")
                payload = {
                    "schema": "appsec-review/club-lead-selection/1",
                    "area_id": area_id,
                    "selection_reason": "Primary app component",
                    "outside_in_question": "What does app promise?",
                    "inside_out_question": "What does app execute?",
                    "shared_boundaries_noted": [],
                }
            else:
                payload = {
                    "schema": "appsec-review/club-lead-reconciliation/1",
                    "outcome": "no_claim",
                    "reconciliation_summary": "Contract and implementation match.",
                    "propositions": [],
                    "cross_team_questions": [],
                    "followup_requests": [],
                }
        elif req.role == "club_outside_in_reviewer":
            if count == 1:
                raise ModelOutputError("malformed json")
            payload = {
                "schema": "appsec-review/club-reviewer-observation/1",
                "direction": "outside_in",
                "prediction": "Returns 0.",
                "observation_summary": "Main returns 0.",
                "citations": [first_label, "Q99"],
                "strongest_counterevidence": "None.",
                "counterevidence_citations": [],
                "uncertainty_and_limits": ["Single file fixture"],
                "missing_fact": None,
                "missing_supplier": None,
            }
        else:
            payload = {
                "schema": "appsec-review/club-reviewer-observation/1",
                "direction": "inside_out",
                "prediction": "Returns 0.",
                "observation_summary": "Main returns 0.",
                "citations": [first_label],
                "strongest_counterevidence": "None.",
                "counterevidence_citations": [],
                "uncertainty_and_limits": "Single file fixture.",
                "missing_fact": None,
                "missing_supplier": None,
            }
        raw = json.dumps({"schema": req.schema, "action": "final", "result": payload})
        return ModelResult(proposal=json.loads(raw), input_tokens=50, output_tokens=30, cache_tokens=0, raw_response=raw)

    settings = replace(parse_independent_club_settings(toml_document(REPO_ROOT / "appsec-review.toml")["jobs"]["job_independent_review_club"]["settings"]), teams=1, max_concurrent_inflight_calls=2)
    mgr = ClubManager(
        run_root=run_root,
        attempt_root=attempt_root,
        repository_root=REPO_ROOT,
        run_id="2026-12-08-9999",
        attempt_id="attempt_0001",
        settings=settings,
        scope=scope,
        core=core,
        infer=scripted_infer,
    )
    res = mgr.run()
    unexpected_gaps = [g for g in res.producer_gaps if g["code"] == "producer_failed"]
    assert unexpected_gaps == []
    assert res.board_document["areas_closed"] == res.board_document["areas_available"] == 1
    assert all(item["state"] == "closed" for item in res.board_document["board_items"])


def test_club_manager_marks_content_filter_gaps_non_retryable(tmp_path: Path, monkeypatch) -> None:
    import appsec_review.review.cells as cells_mod

    monkeypatch.setattr(cells_mod.time, "sleep", lambda _s: None)
    run_root = tmp_path / "runs" / "2026-12-08-9999"
    attempt_root = run_root / "jobs" / "job_independent_review_club" / "default" / "attempt_0001"
    attempt_root.mkdir(parents=True, exist_ok=True)
    core, scope = _build_minimal_club_fixture(run_root)
    area_id = scope.board_items[0].area_id

    def policy_blocked_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        area_ents = req.task_input.get("area_entities") or []
        first_label = area_ents[0]["label"] if area_ents else "A1"
        if req.role == "club_team_lead":
            payload = {
                "schema": "appsec-review/club-lead-selection/1",
                "area_id": area_id,
                "selection_reason": "Primary app component",
                "outside_in_question": "What does app promise?",
                "inside_out_question": "What does app execute?",
                "shared_boundaries_noted": [],
            }
        elif req.role == "club_outside_in_reviewer":
            raise ProviderError("cyber policy blocked", retryable=False, code="content_filter")
        else:
            payload = {
                "schema": "appsec-review/club-reviewer-observation/1",
                "direction": "inside_out",
                "prediction": "Returns 0.",
                "observation_summary": "Main returns 0.",
                "citations": [first_label],
                "strongest_counterevidence": "None.",
                "counterevidence_citations": [],
                "uncertainty_and_limits": "Single file fixture.",
                "missing_fact": None,
                "missing_supplier": None,
            }
        raw = json.dumps({"schema": req.schema, "action": "final", "result": payload})
        return ModelResult(proposal=json.loads(raw), input_tokens=50, output_tokens=30, cache_tokens=0, raw_response=raw)

    settings = replace(parse_independent_club_settings(toml_document(REPO_ROOT / "appsec-review.toml")["jobs"]["job_independent_review_club"]["settings"]), teams=1, max_concurrent_inflight_calls=2)
    mgr = ClubManager(
        run_root=run_root,
        attempt_root=attempt_root,
        repository_root=REPO_ROOT,
        run_id="2026-12-08-9999",
        attempt_id="attempt_0001",
        settings=settings,
        scope=scope,
        core=core,
        infer=policy_blocked_infer,
    )
    res = mgr.run()
    failed_gaps = [g for g in res.producer_gaps if g["code"] == "producer_failed"]
    assert len(failed_gaps) == 2
    assert all(g["retryable"] is False for g in failed_gaps)


def test_copilot_prod_opus_and_astra_profiles_bind_strong_models_and_8h_club_deadline() -> None:
    from appsec_review.config.development import DEVELOPMENT_PROFILES
    from appsec_review.config.loader import load_config

    for profile, expected_model in (
        ("copilot-prod-opus-5.5", "claude-opus-5.5"),
        ("copilot-prod-astra-6.2", "gpt-6.2-astra"),
    ):
        assert profile not in DEVELOPMENT_PROFILES
        cfg = load_config(REPO_ROOT / "appsec-review.toml", profile=profile)
        isr_settings = cfg.jobs["job_inference_security_review"].settings
        assert isr_settings["models"]["default"]["model"] == expected_model
        assert isr_settings["models"]["strong"]["model"] == expected_model
        assert isr_settings["roles"]["independent_verifier"]["model_profile"] == "strong"
        assert isr_settings["roles"]["adjudication_judge"]["model_profile"] == "strong"
        club_settings = parse_independent_club_settings(
            cfg.jobs["job_independent_review_club"].settings
        )
        assert (club_settings.club_deadline_seconds, club_settings.stage_stall_seconds) == (0, 7200)
        assert club_settings.worker_assignment_timeout_seconds == 1200
        assert club_settings.models["default"].model == expected_model
        assert club_settings.models["default"].reasoning == "high"


def test_club_deadline_expired_timeout_does_not_spawn_dead_retry_attempt(
    tmp_path: Path, monkeypatch
) -> None:
    import appsec_review.review.cells as cells_mod

    monkeypatch.setattr(cells_mod.time, "sleep", lambda _s: None)
    run_root = tmp_path / "runs" / "2026-12-08-9999"
    attempt_root = run_root / "jobs" / "job_independent_review_club" / "default" / "attempt_0001"
    attempt_root.mkdir(parents=True, exist_ok=True)
    core, scope = _build_minimal_club_fixture(run_root)
    area_id = scope.board_items[0].area_id
    calls = {"outside_in": 0}

    base_settings = parse_independent_club_settings(
        toml_document(REPO_ROOT / "appsec-review.toml")[
            "jobs"
        ]["job_independent_review_club"]["settings"]
    )
    settings = replace(base_settings, teams=1, max_concurrent_inflight_calls=1)
    now_ns = [1_000_000_000]

    def deadline_clipped_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        area_ents = req.task_input.get("area_entities") or []
        first_label = area_ents[0]["label"] if area_ents else "A1"
        if req.role == "club_team_lead":
            payload = {
                "schema": "appsec-review/club-lead-selection/1",
                "area_id": area_id,
                "selection_reason": "Primary app component",
                "outside_in_question": "What does app promise?",
                "inside_out_question": "What does app execute?",
                "shared_boundaries_noted": [],
            }
        elif req.role == "club_outside_in_reviewer":
            calls["outside_in"] += 1
            now_ns[0] += (settings.stage_stall_seconds + 5) * 1_000_000_000
            raise TimeoutError("clipped by club deadline")
        else:
            payload = {
                "schema": "appsec-review/club-reviewer-observation/1",
                "direction": "inside_out",
                "prediction": "Returns 0.",
                "observation_summary": "Main returns 0.",
                "citations": [first_label],
                "strongest_counterevidence": "None.",
                "counterevidence_citations": [],
                "uncertainty_and_limits": "Single file fixture.",
                "missing_fact": None,
                "missing_supplier": None,
            }
        raw = json.dumps({"schema": req.schema, "action": "final", "result": payload})
        return ModelResult(
            proposal=json.loads(raw),
            input_tokens=40,
            output_tokens=20,
            cache_tokens=0,
            raw_response=raw,
        )

    mgr = ClubManager(
        run_root=run_root,
        attempt_root=attempt_root,
        repository_root=REPO_ROOT,
        run_id="2026-12-08-9999",
        attempt_id="attempt_0001",
        settings=settings,
        scope=scope,
        core=core,
        infer=deadline_clipped_infer,
        clock_ns=lambda: now_ns[0],
    )
    res = mgr.run()
    assert calls["outside_in"] == 1
    accounting = res.accounting.to_dict()
    assert accounting["deadline_expired"] is True
    failed_gaps = [g for g in res.producer_gaps if g["code"] == "producer_failed"]
    # The reviewer that ran into the deadline, and the second one, which was no longer started.
    [timed_out, not_started] = sorted(failed_gaps, key=lambda gap: "not_admitted" in gap["reason"])
    assert "club_outside_in_reviewer" in timed_out["reason"]
    assert "CellBudgetExceeded: club_deadline_expired" in timed_out["reason"]
    assert "club_inside_out_reviewer" in not_started["reason"]
    assert "CellNotLaunched: new_cell_not_admitted" in not_started["reason"]


def test_select_and_frame_area_not_selected_refusal_rejected_and_deterministic_fallback_keeps_team_alive(
    tmp_path: Path,
) -> None:
    """Reproduces live 2026-12-16-0002 cell-a69dc9fad: area_id='not_selected' is rejected by
    _make_selection_expander, and if all selection attempts fail/refuse, deterministic first_area
    fallback claims and reviews the area instead of killing the team.
    """
    run_root = tmp_path / "runs" / "2026-12-08-9999"
    attempt_root = run_root / "jobs" / "job_independent_review_club" / "default" / "attempt_0001"
    attempt_root.mkdir(parents=True, exist_ok=True)
    core, scope = _build_minimal_club_fixture(run_root)

    def refusal_on_select_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        area_ents = req.task_input.get("area_entities") or []
        first_label = area_ents[0]["label"] if area_ents else "A1"
        if req.role == "club_team_lead" and req.task_input.get("task") == "select_and_frame_area":
            payload = {
                "schema": "appsec-review/club-lead-selection/1",
                "area_id": "not_selected",
                "selection_reason": "I can assist with interface documentation, not target selection.",
                "outside_in_question": "What documented interface contracts apply?",
                "inside_out_question": "How do the component functions process inputs?",
                "shared_boundaries_noted": [],
            }
        elif req.role == "club_team_lead":
            payload = {
                "schema": "appsec-review/club-lead-reconciliation/1",
                "outcome": "no_claim",
                "reconciliation_summary": "Contract and implementation match.",
                "propositions": [],
                "cross_team_questions": [],
                "followup_requests": [],
            }
        else:
            direction = "outside_in" if req.role == "club_outside_in_reviewer" else "inside_out"
            payload = {
                "schema": "appsec-review/club-reviewer-observation/1",
                "direction": direction,
                "prediction": "Returns 0.",
                "observation_summary": "Main returns 0.",
                "citations": [first_label],
                "strongest_counterevidence": "None.",
                "counterevidence_citations": [],
                "uncertainty_and_limits": ["Single file fixture"],
                "missing_fact": None,
                "missing_supplier": None,
            }
        raw = json.dumps({"schema": req.schema, "action": "final", "result": payload})
        return ModelResult(proposal=json.loads(raw), input_tokens=40, output_tokens=25, cache_tokens=0, raw_response=raw)

    base_settings = parse_independent_club_settings(
        toml_document(REPO_ROOT / "appsec-review.toml")["jobs"]["job_independent_review_club"]["settings"]
    )
    settings = replace(base_settings, teams=1, max_concurrent_inflight_calls=2)
    mgr = ClubManager(
        run_root=run_root,
        attempt_root=attempt_root,
        repository_root=REPO_ROOT,
        run_id="2026-12-08-9999",
        attempt_id="attempt_0001",
        unit_id="club.run_teams",
        settings=settings,
        scope=scope,
        core=core,
        infer=refusal_on_select_infer,
    )
    outcome = mgr.run()
    acct = outcome.accounting.to_dict()
    assert acct["areas_claimed"] == 1
    assert acct["areas_closed"] == 1
