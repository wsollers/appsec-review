"""Unit regressions for Wave-11 Chunk 31: tool-free single-turn Club reconciliation and astra rescue."""
from __future__ import annotations

from dataclasses import replace
import hashlib
import sqlite3
import json
from pathlib import Path
import tomllib
from typing import Any

import pytest

from appsec_review.config.independent_club import (
    IndependentClubSettings,
    parse_independent_club_settings,
)
from appsec_review.guidance import (
    compose_bundle,
    parse_task,
    pin_bundle,
    render_prompt,
    verify_bundle,
)
from appsec_review.guidance.fragments import estimate_tokens, load_tool_names
from appsec_review.inference import ModelResult, ReviewModelRequest
from appsec_review.inference.errors import ProviderError
from appsec_review.interchange import GapCode
from appsec_review.jobs.job_independent_review_club.dissection_scope import assemble_dissection_board
from appsec_review.jobs.job_independent_review_club.job import open_club_retrieval_core
from appsec_review.jobs.job_independent_review_club.manager import (
    CLUB_SCHEMA_DIRECTORY,
    ClubManager,
    ClubSchemaSet,
)
from appsec_review.jobs.job_independent_review_club.publication import (
    build_and_validate_handoff,
    publish_club_artifacts,
    serialize_club_run_result,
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
from appsec_review.review.independence import ActorRecord, verify_independence
from appsec_review.review.independent_club import (
    COHORT_ACCOUNTING_SCHEMA,
    COHORT_ID,
    PROPOSITION_HANDOFF_SCHEMA,
    RECONCILIATION_SCHEMA,
)
from appsec_review.review.models import (
    Admissibility,
    EvidenceRelation,
    RelationKind,
    Role,
    SecurityPredicate,
)
from appsec_review.storage import canonical_json, file_sha256

REPO_ROOT = Path(__file__).resolve().parents[3]
SNAPSHOT = "c" * 64


def _load_hybrid_club_settings(*, teams: int = 1) -> IndependentClubSettings:
    base_raw = tomllib.loads((REPO_ROOT / "appsec-review.toml").read_text(encoding="utf-8"))["jobs"][
        "job_independent_review_club"
    ]["settings"]
    hybrid_raw = tomllib.loads((REPO_ROOT / "profiles" / "copilot-prod-hybrid.toml").read_text(encoding="utf-8"))[
        "jobs"
    ]["job_independent_review_club"]["settings"]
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
        max_concurrent_inflight_calls=2,
        max_reanalysis_bounces=0,
    )


def _build_two_area_club_fixture(run_root: Path) -> tuple[RetrievalCore, Any]:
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

    specs = (
        (
            "identity",
            "identity/identity.py",
            "identity/pyproject.toml",
            "python",
            "verify_session_token",
            "def verify_session_token(raw_token: str, expected_tenant: str) -> dict:\n"
            "    claims = decode_unverified(raw_token)\n"
            "    return claims\n",
        ),
        (
            "storage",
            "storage/catalog.py",
            "storage/pyproject.toml",
            "python",
            "lookup_catalog_item",
            "def lookup_catalog_item(conn, raw_filter: str):\n"
            "    sql = f\"SELECT id, path FROM items WHERE tag = '{raw_filter}'\"\n"
            "    return conn.execute(sql).fetchall()\n",
        ),
    )

    for comp_id, rel_path, manifest_rel, eco, fn_name, code_body in specs:
        full_src = target_root / rel_path
        full_src.parent.mkdir(parents=True, exist_ok=True)
        full_src.write_text(code_body, encoding="utf-8")
        (target_root / manifest_rel).write_text(f"[project]\nname = '{comp_id}'\n", encoding="utf-8")
        raw = code_body.encode("utf-8")
        fsha = hashlib.sha256(raw).hexdigest()
        loc = SourceLocation(
            SNAPSHOT, rel_path, fsha, 0, len(raw) - 1, 1, 3, 1, 1, {"tool": "fixture"}, "exact", 1.0
        )
        src_entities.append(
            EntityRecord(
                LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": rel_path}),
                rel_path,
                rel_path,
                code_body,
                {"path": rel_path, "sha256": fsha},
                loc,
            )
        )
        graph_entities.append(
            EntityRecord(
                LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"path": rel_path, "symbol": fn_name}),
                fn_name,
                fn_name,
                fn_name,
                {"kind": "function", "scope": {"scope_id": f"py:{comp_id}"}},
                loc,
            )
        )
        graph_entities.append(
            EntityRecord(
                LogicalIdentity.derive(EntityKind.SINK_SITE, SNAPSHOT, {"path": rel_path, "sink": fn_name}),
                f"{fn_name}:sink",
                fn_name,
                code_body.splitlines()[1],
                {
                    "scope": {"scope_id": f"py:{comp_id}"},
                    "admissibility": {"direct_eligible": True},
                    "result": {"sink_class": "security_sensitive"},
                },
                loc,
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
                    "ecosystem": eco,
                },
                loc,
            )
        )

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
    return core, scope


def test_reconcile_readings_guidance_and_bundle_are_tool_free_and_within_token_bound(tmp_path: Path) -> None:
    task_path = REPO_ROOT / "pipeline" / "guidance" / "tasks" / "independent-review-club" / "reconcile_readings.md"
    tools = load_tool_names(REPO_ROOT)
    parsed = parse_task(task_path.read_text(encoding="utf-8"), tools=tools, expected_id="reconcile_readings")
    assert parsed.requests_tools == ()
    assert estimate_tokens(parsed.text) <= parsed.max_tokens
    assert "Synthesize `outside_in_observation` and `inside_out_observation`" in parsed.text
    assert "no retrieval calls needed" in parsed.text
    assert "non-exploit" in parsed.text

    tax_dir = REPO_ROOT / "data" / "reference" / "taxonomy"
    vocab = load_vocabulary(tax_dir / "vocabulary.json", file_sha256(tax_dir / "vocabulary.json"))
    crosswalk = load_crosswalk(tax_dir / "crosswalk.json", file_sha256(tax_dir / "crosswalk.json"), vocab)
    bundle = compose_bundle(
        REPO_ROOT,
        role="club_team_lead",
        persona="generalist",
        stack="python_service",
        task="reconcile_readings",
        task_input={"cohort": COHORT_ID},
        capability={"granted_tools": [], "max_queries": 0, "max_turns": 1, "page_size": 100},
        vocabulary=vocab,
        crosswalk=crosswalk,
        job="independent-review-club",
        binary_evidence=True,
    )
    assert verify_bundle(bundle) == bundle["sha256"]
    receipt_sec = next(sec for sec in bundle["sections"] if sec["name"] == "receipt")
    assert receipt_sec["capability"] == {
        "granted_tools": [],
        "max_queries": 0,
        "max_turns": 1,
        "page_size": 100,
    }
    task_sec = next(sec for sec in bundle["sections"] if sec["name"] == "task")
    assert task_sec["requests_tools"] == []
    rendered = render_prompt(bundle)
    assert "module_source_excerpts" in rendered
    assert "module_binary_dissection" in rendered
    pinned = pin_bundle(tmp_path / "2026-12-15-0300", bundle)
    assert pinned["bundle_sha256"] == bundle["sha256"]


@pytest.mark.parametrize(
    ("configured_reasoning", "expected_reasoning"),
    [
        ("high", "medium"),
        ("xhigh", "medium"),
        ("max", "medium"),
        ("medium", "medium"),
        ("low", "low"),
    ],
    ids=["high-to-medium", "xhigh-to-medium", "max-to-medium", "medium-kept", "low-kept"],
)
def test_club_manager_reconcile_readings_uses_tool_free_single_turn_and_gemini_medium_reasoning(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    configured_reasoning: str,
    expected_reasoning: str,
) -> None:
    import appsec_review.review.cells as cells_mod

    monkeypatch.setattr(cells_mod.time, "sleep", lambda _s: None)

    base_settings = _load_hybrid_club_settings(teams=1)
    default_prof = replace(base_settings.models["default"], reasoning=configured_reasoning)
    settings = replace(
        base_settings,
        models={**dict(base_settings.models), "default": default_prof},
        max_areas_per_run=1,
    )
    assert settings.models["default"].model == "gemini-4-neon"

    run_root = tmp_path / "runs" / "2026-12-15-0301"
    attempt_root = run_root / "jobs" / "job_independent_review_club" / "default" / "attempt_0001"
    attempt_root.mkdir(parents=True, exist_ok=True)
    core, scope = _build_two_area_club_fixture(run_root)
    chosen_area_id = scope.board_items[0].area_id

    observed_reconcile: list[ReviewModelRequest] = []

    def _fake_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        task_name = str(req.task_input.get("task"))
        inner = dict(req.task_input.get("input") or {})
        area_ents = inner.get("area_entities") or []
        sym_lbl = next(
            (e["label"] for e in area_ents if e.get("kind") == "symbol"),
            area_ents[0]["label"] if area_ents else "A1",
        )
        if req.role == "club_team_lead" and task_name == "select_and_frame_area":
            payload: dict[str, Any] = {
                "schema": "appsec-review/club-lead-selection/1",
                "area_id": chosen_area_id,
                "selection_reason": "Identity slice.",
                "outside_in_question": "What token verification contract applies?",
                "inside_out_question": "How does verify_session_token validate signatures?",
                "shared_boundaries_noted": [],
            }
        elif req.role == "club_team_lead" and task_name == "reconcile_readings":
            observed_reconcile.append(req)
            payload = {
                "schema": "appsec-review/club-lead-reconciliation/1",
                "outcome": "no_claim",
                "reconciliation_summary": f"Synthesized {sym_lbl} directly in one turn.",
                "propositions": [],
                "cross_team_questions": [],
                "followup_requests": [],
            }
        elif req.role == "club_outside_in_reviewer":
            payload = {
                "schema": "appsec-review/club-reviewer-observation/1",
                "direction": "outside_in",
                "prediction": "Token signature verified.",
                "observation_summary": f"Contract on {sym_lbl}.",
                "citations": [sym_lbl],
                "strongest_counterevidence": "None.",
                "counterevidence_citations": [],
                "uncertainty_and_limits": "None.",
                "missing_fact": None,
                "missing_supplier": None,
            }
        else:
            payload = {
                "schema": "appsec-review/club-reviewer-observation/1",
                "direction": "inside_out",
                "prediction": "Token signature verified.",
                "observation_summary": f"Implementation on {sym_lbl}.",
                "citations": [sym_lbl],
                "strongest_counterevidence": "None.",
                "counterevidence_citations": [],
                "uncertainty_and_limits": "None.",
                "missing_fact": None,
                "missing_supplier": None,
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
        infer=_fake_infer,
        retry_backoff_seconds=(),
    )
    res = mgr.run()
    assert res.board_document["areas_closed"] == 1
    assert len(observed_reconcile) == 1

    rec_req = observed_reconcile[0]
    assert rec_req.model == "gemini-4-neon"
    assert rec_req.reasoning == expected_reasoning
    assert rec_req.task_input["capability"]["max_turns"] == 1
    assert rec_req.task_input["capability"]["max_queries"] == 0
    assert rec_req.task_input["capability"]["tools"] == []
    assert rec_req.task_input["turn_protocol"]["tool_catalog"] == []

    bundle_path = run_root / "data" / "guidance" / rec_req.guidance_bundle_sha256 / "bundle.json"
    bundle_doc = json.loads(bundle_path.read_text(encoding="utf-8"))
    assert verify_bundle(bundle_doc) == rec_req.guidance_bundle_sha256
    receipt_sec = next(sec for sec in bundle_doc["sections"] if sec["name"] == "receipt")
    assert receipt_sec["capability"]["granted_tools"] == []
    assert receipt_sec["capability"]["max_turns"] == 1
    assert receipt_sec["capability"]["max_queries"] == 0


@pytest.mark.parametrize(
    ("failure_mode", "expected_metric_key"),
    [
        ("timeout", "timed_out"),
        ("provider_error", "failed"),
    ],
    ids=["primary-timeout", "primary-provider-error"],
)
def test_club_manager_cross_model_astra_rescue_recovers_propositions_and_preserves_blindness(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    failure_mode: str,
    expected_metric_key: str,
) -> None:
    import appsec_review.review.cells as cells_mod

    monkeypatch.setattr(cells_mod.time, "sleep", lambda _s: None)

    settings = _load_hybrid_club_settings(teams=1)
    assert settings.models["default"].model == "gemini-4-neon"
    assert settings.models["default"].reasoning == "high"
    assert settings.models["astra"].model == "gpt-6.3-astra"
    assert settings.models["astra"].reasoning == "high"

    run_root = tmp_path / "runs" / "2026-12-15-0302"
    attempt_root = run_root / "jobs" / "job_independent_review_club" / "default" / "attempt_0001"
    attempt_root.mkdir(parents=True, exist_ok=True)
    core, scope = _build_two_area_club_fixture(run_root)
    assert len(scope.board_items) == 2

    reconcile_models_seen: list[tuple[str, bool, str, str]] = []
    primary_cell_by_area: dict[str, str] = {}

    def _rescue_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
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
            avail = inner["available_areas"]
            chosen_id = str(avail[0]["area_id"])
            payload: dict[str, Any] = {
                "schema": "appsec-review/club-lead-selection/1",
                "area_id": chosen_id,
                "selection_reason": f"Inspect {chosen_id} slice.",
                "outside_in_question": "What security invariants does the module interface specify?",
                "inside_out_question": "What checks do the implementation functions actually enforce?",
                "shared_boundaries_noted": [],
            }
        elif req.role == "club_outside_in_reviewer":
            payload = {
                "schema": "appsec-review/club-reviewer-observation/1",
                "direction": "outside_in",
                "prediction": "Callers expect verified tokens and parameterized SQL queries.",
                "observation_summary": f"Outside-in contract for {sym_lbl} requires strict validation.",
                "citations": [sym_lbl],
                "strongest_counterevidence": "None observed.",
                "counterevidence_citations": [],
                "uncertainty_and_limits": "Bounded to module slice.",
                "missing_fact": None,
                "missing_supplier": None,
            }
        elif req.role == "club_inside_out_reviewer":
            payload = {
                "schema": "appsec-review/club-reviewer-observation/1",
                "direction": "inside_out",
                "prediction": "Implementation omits signature verification and interpolates SQL string.",
                "observation_summary": f"Inside-out reading of {sym_lbl} and {sink_lbl} shows missing guard.",
                "citations": [sym_lbl, sink_lbl],
                "strongest_counterevidence": "No dominating guard present.",
                "counterevidence_citations": [],
                "uncertainty_and_limits": "Bounded to module slice.",
                "missing_fact": None,
                "missing_supplier": None,
            }
        elif req.role == "club_team_lead" and task_name == "reconcile_readings":
            area_id = str((inner.get("area") or {}).get("area_id") or "")
            first_cell_id = primary_cell_by_area.setdefault(area_id, req.cell_id)
            is_rescue_cell = req.cell_id != first_cell_id
            reconcile_models_seen.append((area_id, is_rescue_cell, req.model, req.reasoning))
            assert req.task_input["capability"]["max_turns"] == 1
            assert req.task_input["capability"]["max_queries"] == 0
            assert req.task_input["capability"]["tools"] == []
            assert "outside_in_observation" in inner
            assert "inside_out_observation" in inner
            assert "module_source_excerpts" in inner

            if not is_rescue_cell:
                if failure_mode == "timeout":
                    raise TimeoutError("Copilot RPC query timed out after 1200s")
                raise ProviderError(
                    "Copilot session failed during deliberation",
                    retryable=True,
                    code="session_error",
                )

            assert req.model == "gemini-4-hydrogen"
            assert req.reasoning == "high"
            if "identity" in area_id:
                prop = {
                    "neutral_predicate": (
                        "verify_session_token returns claims from decode_unverified on raw_token "
                        "without verifying token signature or expected_tenant."
                    ),
                    "security_predicate": "authn_bypass",
                    "cwe_id": "CWE-347",
                    "affected_entities": [sink_lbl],
                    "citations": [sym_lbl, sink_lbl],
                    "lead_position": "disagrees_proceed",
                }
                summary = "Hydrogen rescue synthesis private narrative for identity area."
            else:
                prop = {
                    "neutral_predicate": (
                        "lookup_catalog_item interpolates raw_filter directly into the SQL WHERE "
                        "clause passed to conn.execute without parameter binding."
                    ),
                    "security_predicate": "sql_injection",
                    "cwe_id": "CWE-89",
                    "affected_entities": [sink_lbl],
                    "citations": [sym_lbl, sink_lbl],
                    "lead_position": "disagrees_proceed",
                }
                summary = "Hydrogen rescue synthesis private narrative for storage area."
            payload = {
                "schema": "appsec-review/club-lead-reconciliation/1",
                "outcome": "propositions_emitted",
                "reconciliation_summary": summary,
                "propositions": [prop],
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
                        "scope_critique": "No dominating guard or parameter binding in module slice.",
                        "alternative_explanation": "Upstream caller might pre-validate inputs.",
                        "citations": list(p["citations"])[:2] or [sym_lbl],
                    }
                    for p in props_in
                ],
            }

        raw = json.dumps({"schema": req.schema, "action": "final", "result": payload})
        return ModelResult(proposal=json.loads(raw), input_tokens=96, output_tokens=48, raw_response=raw)

    mgr = ClubManager(
        run_root=run_root,
        attempt_root=attempt_root,
        repository_root=REPO_ROOT,
        run_id=run_root.name,
        attempt_id="attempt_0001",
        settings=settings,
        scope=scope,
        core=core,
        infer=_rescue_infer,
        retry_backoff_seconds=(),
    )
    result = mgr.run()

    # Zero-loss recovery across both areas
    assert result.board_document["areas_closed"] == 2
    assert result.accounting.areas_closed == 2
    assert result.accounting.areas_uncovered == 0
    assert len(result.reconciliations) == 2
    assert len(result.verifier_propositions) == 2
    assert result.accounting.propositions_emitted == 2
    assert result.accounting.verifier_handoffs_emitted == 2

    # Primary gemini-4-neon ran 3-step ladder (medium -> low -> gemini-4-hydrogen high), then hydrogen rescued in 1 turn per area
    primary_reconciles = [item for item in reconcile_models_seen if not item[1]]
    hydrogen_rescues = [item for item in reconcile_models_seen if item[1]]
    assert len(primary_reconciles) == 6
    for area_key in ("area:identity", "area:storage"):
        area_ladder = [(m, r) for a, _pkg, m, r in primary_reconciles if a == area_key]
        assert area_ladder == [
            ("gemini-4-neon", "medium"),
            ("gemini-4-neon", "low"),
            ("gemini-4-hydrogen", "high"),
        ]
    assert len(hydrogen_rescues) == 2
    assert all(m == "gemini-4-hydrogen" and r == "high" for _, _, m, r in hydrogen_rescues)
    assert not any(m == "gpt-6.3-astra" for _, _, m, _ in reconcile_models_seen)

    # Primary failure is honestly recorded in producer_gaps, metrics, and accounting
    primary_fail_gaps = [
        g for g in result.producer_gaps
        if g["code"] == GapCode.PRODUCER_FAILED.value and "in reconcile_readings on " in g["reason"]
    ]
    assert len(primary_fail_gaps) == 2
    lead_metrics = result.metrics_document["by_role"][Role.CLUB_TEAM_LEAD.value]
    assert lead_metrics[expected_metric_key] == 6
    assert lead_metrics["succeeded"] == 4  # 2 select_area + 2 rescued reconciliations
    assert result.accounting.failures_by_layer["model"] == 2

    by_area = {prop.area_id: prop for prop in result.verifier_propositions}
    assert set(by_area) == {"area:identity", "area:storage"}
    assert by_area["area:identity"].security_predicate is SecurityPredicate.AUTHN_BYPASS
    assert by_area["area:storage"].security_predicate is SecurityPredicate.SQL_INJECTION

    for area_key, narrative_snip in (
        ("area:identity", "Hydrogen rescue synthesis private narrative for identity area."),
        ("area:storage", "Hydrogen rescue synthesis private narrative for storage area."),
    ):
        prop = by_area[area_key]
        assert narrative_snip in prop.forbidden_markers
        assert narrative_snip not in json.dumps(prop.verifier_view(), sort_keys=True)

        origin_actors = [ActorRecord(**rec) for rec in prop.origin_actor_records]
        astra_actors = [act for act in origin_actors if act.model == "gpt-6.3-astra"]
        hydrogen_actors = [act for act in origin_actors if act.model == "gemini-4-hydrogen"]
        # Selection lead, outside_in reviewer, and blue challenger used astra; rescued reconcile lead used hydrogen
        assert len(astra_actors) == 3
        assert len(hydrogen_actors) == 1
        rescue_lead_actor = hydrogen_actors[0]
        assert rescue_lead_actor.actor_id in prop.forbidden_markers

        blind_verifier = ActorRecord(
            actor_id="actor_1_" + ("f" * 64),
            provider="anthropic",
            model="claude-sonnet-5",
            conversation_id="verifier-fresh-conv",
        )
        supporting_rels = [
            EvidenceRelation(
                relation_id=f"rel_{idx}",
                claim_id=prop.claim_id,
                predicate=pred,
                kind=RelationKind.SUPPORTS,
                entity_id=prop.affected_entities[0],
                entity_kind="sink_site",
                admissibility=Admissibility.DIRECT,
                shard_id="graph:gr",
                content_sha256="d" * 64,
                locator="identity/identity.py:2",
                complete=True,
                producing_cell_id="cell_verifier_1",
                retrieval_receipt_sha256="e" * 64,
            )
            for idx, pred in enumerate(prop.required_predicates)
        ]
        clean_bytes = canonical_json(prop.verifier_view())
        indep_ok, indep_gaps = verify_independence(
            blind_verifier,
            origin_actors,
            clean_bytes,
            prop.forbidden_markers,
            supporting_rels,
            prop.required_predicates,
            {"e" * 64},
            claim_id=prop.claim_id,
        )
        assert indep_ok is True
        assert indep_gaps == []

        same_actor_ok, same_actor_gaps = verify_independence(
            rescue_lead_actor,
            origin_actors,
            clean_bytes,
            prop.forbidden_markers,
            supporting_rels,
            prop.required_predicates,
            {"e" * 64},
            claim_id=prop.claim_id,
        )
        assert same_actor_ok is False
        assert any(g.reason == "verifier_actor_not_distinct" for g in same_actor_gaps)

        leaked_ok, leaked_gaps = verify_independence(
            blind_verifier,
            origin_actors,
            clean_bytes + narrative_snip.encode("utf-8"),
            prop.forbidden_markers,
            supporting_rels,
            prop.required_predicates,
            {"e" * 64},
            claim_id=prop.claim_id,
        )
        assert leaked_ok is False
        assert any(g.reason == "verifier_request_contains_forbidden_marker" for g in leaked_gaps)

    state_doc = serialize_club_run_result(result)
    published_refs = publish_club_artifacts(
        run_root=run_root,
        attempt_root=attempt_root,
        state_doc=state_doc,
    )
    handoff_doc = build_and_validate_handoff(
        repository_root=REPO_ROOT,
        settings=settings,
        published_refs_doc=published_refs,
    )
    schemas = ClubSchemaSet(REPO_ROOT / CLUB_SCHEMA_DIRECTORY)
    assert schemas.errors("handoff", handoff_doc) == []

    rec_disk = json.loads(
        (attempt_root / "out" / "sealed_observations" / "reconciliations.json").read_text(encoding="utf-8")
    )
    vh_disk = json.loads((run_root / handoff_doc["verifier_handoffs"]["path"]).read_text(encoding="utf-8"))
    acct_disk = json.loads((run_root / handoff_doc["accounting"]["path"]).read_text(encoding="utf-8"))
    assert rec_disk["schema"] == RECONCILIATION_SCHEMA
    assert rec_disk["count"] == 2
    assert vh_disk["schema"] == PROPOSITION_HANDOFF_SCHEMA
    assert vh_disk["count"] == 2
    assert acct_disk["schema"] == COHORT_ACCOUNTING_SCHEMA
    assert acct_disk["areas_closed"] == 2
    with sqlite3.connect(attempt_root / "coordination" / "club_board.sqlite3") as _conn:
        _lkeys = [r[0] for r in _conn.execute("SELECT logical_key FROM assignments").fetchall()]
    assert sum(1 for k in _lkeys if str(k).endswith("|rescue:hydrogen")) == 2


def test_club_manager_skips_duplicate_rescue_when_astra_absent_or_already_primary(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import appsec_review.review.cells as cells_mod

    monkeypatch.setattr(cells_mod.time, "sleep", lambda _s: None)

    base_raw = tomllib.loads((REPO_ROOT / "appsec-review.toml").read_text(encoding="utf-8"))["jobs"][
        "job_independent_review_club"
    ]["settings"]
    no_astra_settings = replace(
        parse_independent_club_settings(base_raw),
        teams=1,
        max_areas_per_run=1,
        max_concurrent_inflight_calls=2,
    )
    assert "astra" not in no_astra_settings.models

    run_root = tmp_path / "runs" / "2026-12-15-0303"
    attempt_root = run_root / "jobs" / "job_independent_review_club" / "default" / "attempt_0001"
    attempt_root.mkdir(parents=True, exist_ok=True)
    core, scope = _build_two_area_club_fixture(run_root)
    chosen_id = scope.board_items[0].area_id
    reconcile_calls = 0

    def _fail_reconcile_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        nonlocal reconcile_calls
        del timeout_seconds
        task_name = str(req.task_input.get("task"))
        inner = dict(req.task_input.get("input") or {})
        area_ents = inner.get("area_entities") or []
        sym_lbl = area_ents[0]["label"] if area_ents else "A1"
        if req.role == "club_team_lead" and task_name == "select_and_frame_area":
            payload: dict[str, Any] = {
                "schema": "appsec-review/club-lead-selection/1",
                "area_id": chosen_id,
                "selection_reason": "Slice.",
                "outside_in_question": "Contract?",
                "inside_out_question": "Implementation?",
                "shared_boundaries_noted": [],
            }
        elif req.role == "club_team_lead" and task_name == "reconcile_readings":
            reconcile_calls += 1
            raise ProviderError("non-retryable outage", retryable=False, code="content_filter")
        else:
            direction = "outside_in" if req.role == "club_outside_in_reviewer" else "inside_out"
            payload = {
                "schema": "appsec-review/club-reviewer-observation/1",
                "direction": direction,
                "prediction": "P.",
                "observation_summary": "S.",
                "citations": [sym_lbl],
                "strongest_counterevidence": "N.",
                "counterevidence_citations": [],
                "uncertainty_and_limits": "N.",
                "missing_fact": None,
                "missing_supplier": None,
            }
        raw = json.dumps({"schema": req.schema, "action": "final", "result": payload})
        return ModelResult(proposal=json.loads(raw), input_tokens=40, output_tokens=20, raw_response=raw)

    mgr = ClubManager(
        run_root=run_root,
        attempt_root=attempt_root,
        repository_root=REPO_ROOT,
        run_id=run_root.name,
        attempt_id="attempt_0001",
        settings=no_astra_settings,
        scope=scope,
        core=core,
        infer=_fail_reconcile_infer,
        retry_backoff_seconds=(),
    )
    res = mgr.run()
    assert reconcile_calls == 1
    assert res.board_document["areas_closed"] == 0
    assert res.reconciliations == ()

    # Also verify no duplicate rescue when club_team_lead already uses the 'astra' profile
    hybrid = _load_hybrid_club_settings(teams=1)
    astra_primary_settings = replace(
        hybrid,
        role_models={**dict(hybrid.role_models), Role.CLUB_TEAM_LEAD: "astra"},
        max_areas_per_run=1,
    )
    run_astra = tmp_path / "runs" / "2026-12-15-0304"
    attempt_astra = run_astra / "jobs" / "job_independent_review_club" / "default" / "attempt_0001"
    attempt_astra.mkdir(parents=True, exist_ok=True)
    core_a, scope_a = _build_two_area_club_fixture(run_astra)
    chosen_id = scope_a.board_items[0].area_id
    reconcile_calls = 0

    mgr_a = ClubManager(
        run_root=run_astra,
        attempt_root=attempt_astra,
        repository_root=REPO_ROOT,
        run_id=run_astra.name,
        attempt_id="attempt_0001",
        settings=astra_primary_settings,
        scope=scope_a,
        core=core_a,
        infer=_fail_reconcile_infer,
        retry_backoff_seconds=(),
    )
    res_a = mgr_a.run()
    assert reconcile_calls == 1
    assert res_a.board_document["areas_closed"] == 0
    assert res_a.reconciliations == ()
