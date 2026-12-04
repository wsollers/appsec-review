"""Plan 2 regressions: SAST alert accounting, scanner-blind hunt, and blue adjudication wiring."""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path

import pytest

from appsec_review.jobs.job_inference_security_review import stages, teams
from appsec_review.jobs.job_inference_security_review.schemas import schema_set
from appsec_review.review import hunt_plan, ship_block
from appsec_review.review.accounting import exact_accounting
from appsec_review.review.adjudication import summarize_blue_adjudication
from appsec_review.review.capability import (
    SCANNER_BLIND_FORBIDDEN_INDEXES,
    SCANNER_BLIND_FORBIDDEN_TOOLS,
    TOOL_OBSERVATION_PREFIX,
    CellCapability,
)
from appsec_review.review.ledger import LedgerWriter, merge_shards, project
from appsec_review.review.models import (
    Admissibility,
    CellRecord,
    CellStatus,
    Claim,
    EvidenceRelation,
    IntegrityError,
    Lane,
    Predicate,
    RelationKind,
    Role,
)
from appsec_review.review.package_view import PackageView, audit_scanner_blind_leakage
from appsec_review.review.sast_accounting import build_sast_alert_accounting
from appsec_review.review.units import ReviewUnit, Signal, rank_units
from appsec_review.storage import atomic_bytes, canonical_json, file_sha256
from tests.unit.job_inference_security_review.test_t173_evidence_and_budgets import (
    evidence_core,  # noqa: F401
    review_context,  # noqa: F401
)


def _unit(key: str, *, lead_weight: int, structural_weight: int) -> ReviewUnit:
    return ReviewUnit(
        key=key,
        component_id="comp-1",
        trust_boundary_id=None,
        build_unit_id=None,
        range_label="1..50",
        paths=(f"src/{key}.c",),
        source_ids=(f"asr:source_file:{'a' * 64}",),
        leads=(),
        context=(),
        signals=(
            Signal("lead_hints", lead_weight, None),
            Signal("tag_density", structural_weight, None),
            Signal("facets", structural_weight, None),
            Signal("lps", 0, None),
        ),
        operation=None,
    )


def test_scanner_blind_unit_ranking_and_fixed_unit_keys() -> None:
    obs_heavy = _unit("obs_heavy", lead_weight=100, structural_weight=0)
    structural = _unit("structural", lead_weight=0, structural_weight=10)

    legacy = rank_units([obs_heavy, structural], scanner_blind=False)
    blind = rank_units([obs_heavy, structural], scanner_blind=True)

    assert legacy[0].unit.key == "obs_heavy"
    assert blind[0].unit.key == "structural"

    hunted, gaps, _areas, _reasons = hunt_plan.select_units(
        blind,
        5,
        selection=None,
        admitted_ids=set(),
        unit_keys=("obs_heavy", "missing_unit"),
        scanner_blind=True,
    )
    assert [item.unit.key for item in hunted] == ["obs_heavy"]
    accounting = hunt_plan.build_hunt_scope_accounting(
        scanner_blind=True,
        configured_unit_keys=("obs_heavy", "missing_unit"),
        assigned_unit_keys=tuple(item.unit.key for item in hunted),
        completed_unit_keys=("obs_heavy",),
    )
    assert accounting.cohort is hunt_plan.HuntCohort.INDEPENDENT_SCANNER_BLIND
    assert ("missing_unit", "unit_not_in_scope") in accounting.incomplete_units
    _ = gaps


def test_scanner_blind_cell_capability_and_package_view_fail_closed(review_context) -> None:  # noqa: F811
    ctx = review_context
    entity = ctx.core.find(name="parse_token", limit=1)["results"][0]["identity"]
    obs_entity = f"{TOOL_OBSERVATION_PREFIX}{'e' * 64}"

    # Lead lane preserves non-blind capability body (omits scanner_blind key)
    lead_work = teams.PackageWork(
        "pkg-lead",
        Lane.LEAD,
        "4" * 64,
        {"retrieval": {"graph_scopes": []}},
        (1, "pkg-lead"),
        "basis",
        (entity, obs_entity),
        None,
    )
    reg = json.loads((ctx.repository_root / "pipeline/guidance/registry.json").read_text(encoding="utf-8"))
    persona_id = next(k for k, v in reg["personas"].items() if isinstance(v, dict) and "path" in v)
    stack_id = next(k for k, v in reg["stacks"].items() if isinstance(v, dict) and "path" in v)
    hunt_task_id = next(k for k in reg["tasks"]["inference-security-review"] if k not in ("lead_red_stack", "lead_red_preconditions", "lead_red_failure_modes", "blind_verifier", "blue_control", "blue_reachability", "adjudicate_claim", "hunt_campaign_plan", "lead_severity", "chain_composer", "chain_refuter", "chain_weakest_link_verifier"))
    view = PackageView({}, {"K1": entity}, {}, frozenset(), (), frozenset({entity}))
    lead_cell = teams._cell(
        ctx,
        lead_work,
        {"stack": stack_id},
        role=Role.RED_TEAM_ANALYST,
        persona=persona_id,
        task="lead_red_stack",
        kind="red",
        task_input={},
        view=view,
    )
    assert lead_cell.capability.scanner_blind is False
    assert "scanner_blind" not in lead_cell.capability.to_json()
    assert obs_entity in lead_cell.capability.entities

    # Hunt lane with hunt_scanner_blind=True strips forbidden indexes/tools/entities
    ctx = replace(
        ctx,
        settings=replace(
            ctx.settings,
            lanes=replace(ctx.settings.lanes, hunt_scanner_blind=True),
        ),
    )
    hunt_work = teams.PackageWork(
        "pkg-hunt",
        Lane.HUNT,
        "5" * 64,
        {"package_id": "pkg-hunt", "lane": "hunt", "retrieval": {"graph_scopes": []}},
        (1, "pkg-hunt"),
        "basis",
        (entity, obs_entity),
        None,
    )
    hunt_cell = teams._cell(
        ctx,
        hunt_work,
        {"stack": stack_id},
        role=Role.HYPOTHESIS_HUNTER,
        persona=persona_id,
        task=hunt_task_id,
        kind="red",
        task_input={},
        view=view,
        strategy=hunt_task_id,
    )
    assert hunt_cell.capability.scanner_blind is True
    assert hunt_cell.capability.to_json()["scanner_blind"] is True
    assert not (set(hunt_cell.capability.indexes) & set(SCANNER_BLIND_FORBIDDEN_INDEXES))
    assert not (set(hunt_cell.capability.tools) & set(SCANNER_BLIND_FORBIDDEN_TOOLS))
    assert all(not str(item).startswith(TOOL_OBSERVATION_PREFIX) for item in hunt_cell.capability.entities)

    # package_view fails closed if work.document contains leaked scanner fields in blind mode
    leaked_work = replace(
        hunt_work,
        package_id="pkg-hunt-leaked",
        document={
            "package_id": "pkg-hunt-leaked",
            "lane": "hunt",
            "leads": [{"lead_id": "asr:tool_observation:leak"}],
        },
    )
    assert audit_scanner_blind_leakage(leaked_work.document)
    with pytest.raises(IntegrityError, match="scanner_blind_leakage"):
        ctx.package_view(leaked_work)


def test_cross_lane_dedup_blue_summary_and_handoff_plan2_artifacts(review_context, tmp_path: Path) -> None:  # noqa: F811
    ctx = review_context
    schemas = ctx.schemas
    entity = ctx.core.find(name="parse_token", limit=1)["results"][0]["identity"]

    cid = "claim-" + "c" * 64
    lead_pkg = "pkg-lead-1"
    hunt_pkg = "pkg-hunt-1"
    red_lead_cell = "cell-" + "1" * 64
    red_hunt_cell = "cell-" + "2" * 64
    blue_cell = "cell-" + "3" * 64

    lead_claim = Claim(
        cid,
        Lane.LEAD,
        lead_pkg,
        (entity,),
        "CWE-89",
        "sql_injection",
        (),
        "Lead lane SQL injection statement.",
        origin_cell_ids=(red_lead_cell,),
    )
    hunt_claim = Claim(
        cid,
        Lane.HUNT,
        hunt_pkg,
        (entity,),
        "CWE-89",
        "sql_injection",
        (),
        "Hunt lane independent SQL injection statement.",
        origin_cell_ids=(red_hunt_cell,),
    )

    lead_shard = tmp_path / "lead.jsonl"
    w_lead = LedgerWriter(lead_shard, "lead_review.teams")
    w_lead.propose_claim(lead_claim)
    w_lead.add_relation(
        EvidenceRelation(
            "evrel-" + "a" * 64,
            cid,
            Predicate.AFFECTED_CONSTRUCT,
            RelationKind.SUPPORTS,
            entity,
            "symbol",
            Admissibility.DIRECT,
            "symbols",
            "b" * 64,
            "src/auth.py:40",
            True,
            red_lead_cell,
            "c" * 64,
        )
    )
    # Non-decisive blue challenge (weakens, analyst_assessed) must NOT refute the supported claim
    w_lead.add_relation(
        EvidenceRelation(
            "evrel-" + "b" * 64,
            cid,
            Predicate.MISSING_OR_INEFFECTIVE_GUARD,
            RelationKind.CONTRADICTS,
            entity,
            "symbol",
            Admissibility.ANALYST_ASSESSED,
            "symbols",
            "b" * 64,
            "src/auth.py:42",
            True,
            blue_cell,
            "d" * 64
        )
    )
    w_lead.cell_terminal(
        CellRecord(
            cell_id=blue_cell,
            lane=Lane.LEAD,
            package_id=lead_pkg,
            role=Role.BLUE_TEAM_REFUTER,
            persona="auth",
            stack_profile="python_service",
            task="blue_control",
            claim_id=cid,
            status=CellStatus.SUCCEEDED,
            attempts=1,
        )
    )
    w_lead.seal()

    hunt_shard = tmp_path / "hunt.jsonl"
    w_hunt = LedgerWriter(hunt_shard, "hunt_review.teams")
    w_hunt.propose_claim(hunt_claim)
    w_hunt.seal()

    merged = stages.merge_claims(
        [
            {"proposals": {cid: [lead_pkg]}, "independence": {}, "verifier_gaps": {}},
            {"proposals": {cid: [hunt_pkg]}, "independence": {}, "verifier_gaps": {}},
        ],
        [lead_shard, hunt_shard],
        {lead_pkg: (entity,), hunt_pkg: (entity,)},
        [],
    )
    pre_proj = project(merge_shards([lead_shard, hunt_shard]).events)
    adj_path = tmp_path / "adjudication.jsonl"
    adjudication = stages.apply_policy(merged, pre_proj, adj_path, "adjudicate.apply_policy")
    assert adjudication["states"] == {"supported": 1}

    projection = project(merge_shards([lead_shard, hunt_shard, adj_path]).events)
    cview = projection.claims[cid]
    assert {lane.value for lane in cview.origin_lanes} == {"hunt", "lead"}
    assert cview.statement_disagreement is True

    blue_summary = summarize_blue_adjudication(projection, adjudication["adjudications"])
    assert blue_summary["schema"] == "appsec-review/blue-adjudication-summary/1"
    assert blue_summary["counts"]["exposed_to_blue"] == 1
    assert blue_summary["counts"]["direct_challenges"] == 1
    assert blue_summary["counts"]["decisive_refutations"] == 0
    assert blue_summary["counts"]["retained_total"] == 1

    scores = [
        {
            "claim_id": cid,
            "provider": ship_block.SEVERITY_PROVIDER,
            "score_id": "score-" + "d" * 64,
            "sha256": "e" * 64,
            "technical_severity": "high",
        }
    ]
    findings_dir = tmp_path / "findings"
    findings_dir.mkdir()
    findings = stages.finding_packages(
        projection,
        adjudication["adjudications"],
        merged,
        scores,
        manifest_sha256=ctx.core.manifest_sha256,
        out_dir=findings_dir,
        schemas=schemas,
    )
    assert len(findings) == 1
    pkg_json = json.loads((findings_dir / findings[0]["file"]).read_text(encoding="utf-8"))
    assert pkg_json["origin_lanes"] == ["hunt", "lead"]
    assert sorted(pkg_json["proposal_packages"]) == [hunt_pkg, lead_pkg]
    assert pkg_json["statement_disagreement"] is True

    sast_doc = build_sast_alert_accounting(
        manifest={"leads": {"eligible": [{"lead_id": "asr:tool_observation:1", "admitted": True}]}},
        lead_packages_doc={"packages": [{"package_id": lead_pkg, "lead_ids": ["asr:tool_observation:1"]}]},
        lane_doc={"packages": [{"package_id": lead_pkg, "outcome": "proposal", "claim_ids": [cid]}]},
        projection_doc={"claims": {cid: {"state": "supported", "origin_lanes": ["hunt", "lead"]}}},
    )
    assert sast_doc["schema"] == "appsec-review/sast-alert-accounting/1"

    hunt_doc = hunt_plan.build_hunt_scope_accounting(
        scanner_blind=True,
        configured_unit_keys=("u1",),
        assigned_unit_keys=("u1",),
        completed_unit_keys=("u1",),
    ).to_json()
    assert hunt_doc["schema"] == "appsec-review/hunt-scope-accounting/1"

    sast_path = tmp_path / "sast-alert-accounting.json"
    hunt_path = tmp_path / "hunt-scope-accounting.json"
    blue_path = tmp_path / "blue-adjudication-summary.json"
    atomic_bytes(sast_path, canonical_json(sast_doc))
    atomic_bytes(hunt_path, canonical_json(hunt_doc))
    atomic_bytes(blue_path, canonical_json(blue_summary))

    accounting = exact_accounting(
        projection,
        expected_cells={blue_cell: Lane.LEAD},
        expected_packages={lead_pkg: Lane.LEAD, hunt_pkg: Lane.HUNT},
        incomplete_gap_ratio=0.5,
    )
    handoff = stages.build_handoff(
        run_id=ctx.run_id,
        manifest_sha256=ctx.core.manifest_sha256,
        configuration_sha256="1" * 64,
        projection=projection,
        accounting=accounting,
        shards=stages.shard_records(tmp_path, [lead_shard, hunt_shard, adj_path]),
        findings=findings,
        scores=scores,
        package_manifest_sha256="2" * 64,
        lead_package_manifest_sha256="3" * 64,
        coverage={"path": "coverage.json", "sha256": "5" * 64, "rows": 0},
        possible=[],
        schemas=schemas,
        ship_block_policy_sha256="4" * 64,
        verification=ctx.settings.verifier_distinctness(),
        attack_chain_manifest={"path": "chains.json", "sha256": "6" * 64},
        sast_alert_accounting={"path": "sast-alert-accounting.json", "sha256": file_sha256(sast_path)},
        hunt_scope_accounting={"path": "hunt-scope-accounting.json", "sha256": file_sha256(hunt_path)},
        blue_adjudication_summary={"path": "blue-adjudication-summary.json", "sha256": file_sha256(blue_path)},
    )
    assert handoff["sast_alert_accounting"]["path"] == "sast-alert-accounting.json"
    assert handoff["hunt_scope_accounting"]["path"] == "hunt-scope-accounting.json"
    assert handoff["blue_adjudication_summary"]["path"] == "blue-adjudication-summary.json"
