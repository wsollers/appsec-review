from __future__ import annotations

from types import SimpleNamespace
import json
from pathlib import Path

from jsonschema import Draft202012Validator
import pytest
from referencing import Registry, Resource

from appsec_review.review.adjudication import (
    DecidingRow,
    adjudicate,
    classify_blue_claim,
    is_blue_challenging_relation,
    select_unreviewed_claim_ids,
    summarize_blue_adjudication,
)
from appsec_review.review.identity import make_id, sha256_hex
from appsec_review.review.ledger import (
    CLAIM_SCHEMA,
    ClaimView,
    LedgerWriter,
    Projection,
    claim_json,
    merge_shards,
    project,
)
from appsec_review.review.models import (
    Admissibility,
    CellRecord,
    CellStatus,
    Claim,
    ClaimState,
    EvidenceRelation,
    GapClass,
    Lane,
    Predicate,
    RelationKind,
    Role,
    make_gap,
)
from appsec_review.review.obligations import ALWAYS_REQUIRED
from appsec_review.review.team_contracts import (
    BLUE_ADJUDICATION_SUMMARY_SCHEMA,
    BlueClaimClassification,
    BlueClaimSummary,
)

SCHEMA_DIR = Path(__file__).resolve().parents[3] / "docs" / "schemas" / "inference-security-review"


def _claim_validator() -> Draft202012Validator:
    common = json.loads((SCHEMA_DIR / "common.schema.json").read_text(encoding="utf-8"))
    claim = json.loads((SCHEMA_DIR / "claim.schema.json").read_text(encoding="utf-8"))
    registry = Registry().with_resources(
        [
            (common["$id"], Resource.from_contents(common)),
            (claim["$id"], Resource.from_contents(claim)),
        ]
    )
    return Draft202012Validator(claim, registry=registry)


def _entity(name: str) -> str:
    return f"asr:source_span:{sha256_hex(name)}"


def _cell_id(name: str) -> str:
    return make_id("cell", 1, {"name": name})


def _make_claim(
    key: str,
    *,
    lane: Lane = Lane.LEAD,
    package_id: str = "pkg-lead-1",
    statement: str = "unchecked copy in rpc handler",
    preconditions: tuple[str, ...] = ("attacker_controls_request_field",),
    cwe: str | None = "CWE-120",
    cells: tuple[str, ...] | None = None,
) -> Claim:
    entities = (_entity(key),)
    claim_id = make_id(
        "claim",
        1,
        {
            "entities": entities,
            "cwe": cwe,
            "security_predicate": "memory_corruption",
            "preconditions": preconditions,
        },
    )
    origin_cells = cells if cells is not None else (_cell_id(f"origin-{lane.value}-{package_id}-{key}"),)
    return Claim(
        claim_id=claim_id,
        lane=lane,
        package_id=package_id,
        affected_entities=entities,
        weakness_cwe=cwe,
        security_predicate="memory_corruption",
        preconditions=preconditions,
        statement=statement,
        origin_cell_ids=origin_cells,
    )


def _make_relation(
    claim: Claim,
    name: str,
    *,
    predicate: Predicate = Predicate.AFFECTED_CONSTRUCT,
    kind: RelationKind = RelationKind.SUPPORTS,
    producing_cell_id: str,
    admissibility: Admissibility = Admissibility.DIRECT,
    provenance: str | None = None,
) -> EvidenceRelation:
    return EvidenceRelation(
        relation_id=make_id("evidence_relation", 1, {"claim": claim.claim_id, "name": name}),
        claim_id=claim.claim_id,
        predicate=predicate,
        kind=kind,
        entity_id=claim.affected_entities[0],
        entity_kind="source_span",
        admissibility=admissibility,
        shard_id="analysis/default",
        content_sha256=sha256_hex(f"content:{name}"),
        locator="src/handler.c:10-14",
        complete=True,
        producing_cell_id=producing_cell_id,
        retrieval_receipt_sha256=sha256_hex(f"receipt:{name}"),
        provenance=provenance,
    )


def _make_cell(
    name: str,
    *,
    role: Role = Role.BLUE_TEAM_REFUTER,
    lane: Lane = Lane.LEAD,
    package_id: str = "pkg-lead-1",
    claim_id: str | None = None,
    status: CellStatus = CellStatus.SUCCEEDED,
) -> CellRecord:
    cid = _cell_id(name)
    gaps = () if status is CellStatus.SUCCEEDED else (make_gap(GapClass.WORKER_GAP, cid, "cell blocked").gap_id,)
    return CellRecord(
        cid,
        lane,
        package_id,
        role,
        "memory_safety_native",
        "cpp_rpc_service",
        "blue_control",
        claim_id,
        status,
        0 if status is CellStatus.NOT_LAUNCHED else 1,
        gaps,
        sha256_hex(f"prompt:{name}"),
    )


def test_multi_origin_claim_preserves_provenance_and_relations_regardless_of_shard_order(tmp_path: Path) -> None:
    cell_lead = _cell_id("red-lead-1")
    cell_hunt = _cell_id("red-hunt-1")
    lead_claim = _make_claim(
        "shared-vuln",
        lane=Lane.LEAD,
        package_id="pkg-lead-1",
        statement="lead analyst statement on shared buffer overflow",
        cells=(cell_lead,),
    )
    hunt_claim = _make_claim(
        "shared-vuln",
        lane=Lane.HUNT,
        package_id="pkg-hunt-1",
        statement="hunt explorer statement on shared buffer overflow",
        cells=(cell_hunt,),
    )
    assert lead_claim.claim_id == hunt_claim.claim_id

    rel_lead = _make_relation(
        lead_claim,
        "lead-support",
        predicate=Predicate.AFFECTED_CONSTRUCT,
        kind=RelationKind.SUPPORTS,
        producing_cell_id=cell_lead,
    )
    rel_hunt = _make_relation(
        hunt_claim,
        "hunt-support",
        predicate=Predicate.ATTACKER_INPUT_CONTROL,
        kind=RelationKind.SUPPORTS,
        producing_cell_id=cell_hunt,
    )

    lead_path = tmp_path / "lead.jsonl"
    hunt_path = tmp_path / "hunt.jsonl"
    lead_writer = LedgerWriter(lead_path, "lead.teams")
    lead_ev = lead_writer.propose_claim(lead_claim)
    lead_writer.add_relation(rel_lead)
    lead_writer.seal()

    hunt_writer = LedgerWriter(hunt_path, "hunt.teams")
    hunt_ev = hunt_writer.propose_claim(hunt_claim)
    hunt_writer.add_relation(rel_hunt)
    hunt_writer.seal()

    # Raw claim_json inside CLAIM_PROPOSED events stays unchanged so event hashes never drift.
    assert set(lead_ev["body"]["claim"].keys()) == {
        "schema",
        "claim_id",
        "lane",
        "package_id",
        "affected_entities",
        "weakness_cwe",
        "security_predicate",
        "preconditions",
        "statement",
        "state",
        "duplicate_of",
        "origin_cell_ids",
    }
    assert lead_ev["body"]["claim"] == claim_json(lead_claim)
    assert hunt_ev["body"]["claim"] == claim_json(hunt_claim)

    merged_lh = merge_shards([lead_path, hunt_path])
    merged_hl = merge_shards([hunt_path, lead_path])
    proj_lh = project(merged_lh.events)
    proj_hl = project(merged_hl.events)
    proj_rev = project(list(reversed(merged_lh.events)))

    assert proj_lh.to_json() == proj_hl.to_json() == proj_rev.to_json()
    assert proj_lh.sha256() == proj_hl.sha256() == proj_rev.sha256()

    view = proj_lh.claims[lead_claim.claim_id]
    assert view.claim.lane is Lane.LEAD
    assert view.claim.package_id == "pkg-lead-1"
    assert view.claim.statement == "lead analyst statement on shared buffer overflow"
    assert view.claim.origin_cell_ids == tuple(sorted((cell_lead, cell_hunt)))
    assert view.origin_lanes == (Lane.LEAD, Lane.HUNT)
    assert view.proposal_packages == ("pkg-hunt-1", "pkg-lead-1")
    assert view.statement_disagreement is True
    assert len(view.origin_submissions) == 2
    assert [sub.lane for sub in view.origin_submissions] == ["lead", "hunt"]
    assert [sub.package_id for sub in view.origin_submissions] == ["pkg-lead-1", "pkg-hunt-1"]
    assert [sub.origin_cell_ids for sub in view.origin_submissions] == [(cell_lead,), (cell_hunt,)]
    assert [sub.statement for sub in view.origin_submissions] == [
        "lead analyst statement on shared buffer overflow",
        "hunt explorer statement on shared buffer overflow",
    ]
    assert {rel.relation_id for rel in proj_lh.relations[lead_claim.claim_id]} == {
        rel_lead.relation_id,
        rel_hunt.relation_id,
    }


def test_same_statement_multi_package_merge_and_claim_schema_validation(tmp_path: Path) -> None:
    validator = _claim_validator()

    c1 = _make_claim("same-stmt", lane=Lane.HUNT, package_id="pkg-hunt-2", statement="identical statement")
    c2 = _make_claim("same-stmt", lane=Lane.HUNT, package_id="pkg-hunt-1", statement="identical statement")
    assert c1.claim_id == c2.claim_id

    # Raw claim_json validates cleanly against claim.schema.json.
    raw = claim_json(c1)
    assert raw["schema"] == CLAIM_SCHEMA
    validator.validate(raw)

    p1 = tmp_path / "h1.jsonl"
    p2 = tmp_path / "h2.jsonl"
    w1 = LedgerWriter(p1, "hunt.1")
    w1.propose_claim(c1)
    w1.seal()
    w2 = LedgerWriter(p2, "hunt.2")
    w2.propose_claim(c2)
    w2.seal()

    projection = project(merge_shards([p1, p2]).events)
    view = projection.claims[c1.claim_id]
    assert view.claim.package_id == "pkg-hunt-1"
    assert view.origin_lanes == (Lane.HUNT,)
    assert view.proposal_packages == ("pkg-hunt-1", "pkg-hunt-2")
    assert view.statement_disagreement is False
    assert len(view.origin_submissions) == 2

    projected_claim = projection.to_json()["claims"][0]
    validator.validate(projected_claim)
    assert projected_claim["origin_lanes"] == ["hunt"]
    assert projected_claim["proposal_packages"] == ["pkg-hunt-1", "pkg-hunt-2"]
    assert projected_claim["statement_disagreement"] is False
    assert len(projected_claim["origin_submissions"]) == 2

    # Backwards-compatible 3-arg ClaimView constructor still serializes valid claim records.
    compat_proj = Projection(head="a" * 64, claims={c1.claim_id: ClaimView(c1, (), ())}, relations={}, gaps=(), cells={})
    compat_claim = compat_proj.to_json()["claims"][0]
    validator.validate(compat_claim)
    assert compat_claim["origin_lanes"] == ["hunt"]
    assert compat_claim["proposal_packages"] == ["pkg-hunt-2"]
    assert compat_claim["origin_submissions"] == []
    assert compat_claim["statement_disagreement"] is False

    # Schema rejects malformed origin_submissions entries.
    bad = dict(projected_claim)
    bad["origin_submissions"] = [{**projected_claim["origin_submissions"][0], "unexpected": 1}]
    assert not validator.is_valid(bad)


def test_blue_claim_classifications_cover_all_six_mutually_exclusive_outcomes() -> None:
    scope_claim = _make_claim("c-main")
    config_claim = _make_claim("c-cfg", preconditions=("debug_mode_enabled",), cwe=None)
    scope = set(scope_claim.affected_entities) | set(config_claim.affected_entities)

    # 1. NOT_REFERRED (no blue cell for claim)
    not_ref_confirmed = classify_blue_claim(
        claim_id=scope_claim.claim_id,
        final_state=ClaimState.CONFIRMED,
        deciding_row=DecidingRow.CONFIRMED,
        origin_lanes=("lead",),
        proposal_packages=("pkg-lead-1",),
        blue_cells=(),
        relations=(),
    )
    assert not_ref_confirmed.classification is BlueClaimClassification.NOT_REFERRED
    assert not_ref_confirmed.not_referred is True
    assert not_ref_confirmed.exposed_to_blue is False
    assert not_ref_confirmed.retained is True
    assert not_ref_confirmed.decisive_refutation is False

    # 2a. DECISIVE_REFUTATION via R5 CONTRADICTS -> contradicted / not_reachable / not_exploitable
    blue_cell = _make_cell("blue-1", claim_id=scope_claim.claim_id)
    blue_cfg_cell = _make_cell("blue-cfg", claim_id=config_claim.claim_id)

    rel_contra_guard = _make_relation(
        scope_claim,
        "blue-contra-guard",
        predicate=Predicate.MISSING_OR_INEFFECTIVE_GUARD,
        kind=RelationKind.CONTRADICTS,
        producing_cell_id=blue_cell.cell_id,
    )
    adj_contra = adjudicate(scope_claim, [rel_contra_guard], True, scope, ())
    assert adj_contra.state is ClaimState.CONTRADICTED
    s_contra = classify_blue_claim(
        claim_id=scope_claim.claim_id,
        final_state=adj_contra.state,
        deciding_row=adj_contra.deciding_row,
        blue_cells=(blue_cell,),
        relations=(rel_contra_guard,),
    )
    assert s_contra.classification is BlueClaimClassification.DECISIVE_REFUTATION
    assert s_contra.decisive_refutation is True and s_contra.retained is False

    rel_contra_reach = _make_relation(
        scope_claim,
        "blue-contra-reach",
        predicate=Predicate.SOURCE_TO_SINK_REACHABILITY,
        kind=RelationKind.CONTRADICTS,
        producing_cell_id=blue_cell.cell_id,
    )
    adj_unreach = adjudicate(scope_claim, [rel_contra_reach], True, scope, ())
    assert adj_unreach.state is ClaimState.NOT_REACHABLE
    s_unreach = classify_blue_claim(
        claim_id=scope_claim.claim_id,
        final_state=adj_unreach.state,
        deciding_row=adj_unreach.deciding_row,
        blue_cells=(blue_cell,),
        relations=(rel_contra_reach,),
    )
    assert s_unreach.classification is BlueClaimClassification.DECISIVE_REFUTATION

    rel_contra_cfg = _make_relation(
        config_claim,
        "blue-contra-cfg",
        predicate=Predicate.CONFIGURATION_ENABLES,
        kind=RelationKind.CONTRADICTS,
        producing_cell_id=blue_cfg_cell.cell_id,
    )
    adj_cfg = adjudicate(config_claim, [rel_contra_cfg], True, scope, ())
    assert adj_cfg.state is ClaimState.NOT_EXPLOITABLE_IN_OBSERVED_CONFIGURATION
    s_cfg = classify_blue_claim(
        claim_id=config_claim.claim_id,
        final_state=adj_cfg.state,
        deciding_row=adj_cfg.deciding_row,
        blue_cells=(blue_cfg_cell,),
        relations=(rel_contra_cfg,),
    )
    assert s_cfg.classification is BlueClaimClassification.DECISIVE_REFUTATION

    # 2b. DECISIVE_REFUTATION via SUPPORTS on negative predicates non_reachability / non_exploitability
    for neg_pred, final_st in (
        ("non_reachability", ClaimState.NOT_REACHABLE),
        ("non_exploitability", ClaimState.NOT_EXPLOITABLE_IN_OBSERVED_CONFIGURATION),
    ):
        neg_rel = SimpleNamespace(
            relation_id=make_id("evidence_relation", 1, {"neg": neg_pred}),
            claim_id=scope_claim.claim_id,
            origin_cell_id=blue_cell.cell_id,
            kind=RelationKind.SUPPORTS,
            predicate=neg_pred,
            provenance=None,
        )
        assert is_blue_challenging_relation(neg_rel, {blue_cell.cell_id}) is True
        s_neg = classify_blue_claim(
            claim_id=scope_claim.claim_id,
            final_state=final_st,
            blue_cells=(blue_cell,),
            relations=(neg_rel,),
        )
        assert s_neg.classification is BlueClaimClassification.DECISIVE_REFUTATION
        assert s_neg.decisive_refutation is True

    # QUALIFIES from Blue is not a direct refutation challenge.
    qual_rel = _make_relation(
        scope_claim,
        "blue-qualifies",
        predicate=Predicate.MISSING_OR_INEFFECTIVE_GUARD,
        kind=RelationKind.QUALIFIES,
        producing_cell_id=blue_cell.cell_id,
    )
    assert is_blue_challenging_relation(qual_rel, {blue_cell.cell_id}) is False

    # 3. UNRESOLVED_CHALLENGE: contested direct challenge AND incomplete/blocked Blue cell
    red_cell_id = _cell_id("red-1")
    red_supports = [
        _make_relation(scope_claim, f"red-{p.value}", predicate=p, kind=RelationKind.SUPPORTS, producing_cell_id=red_cell_id)
        for p in ALWAYS_REQUIRED
    ]
    adj_contested = adjudicate(scope_claim, [*red_supports, rel_contra_guard], True, scope, ())
    assert adj_contested.state is ClaimState.INSUFFICIENT_EVIDENCE
    s_contested = classify_blue_claim(
        claim_id=scope_claim.claim_id,
        final_state=adj_contested.state,
        deciding_row=adj_contested.deciding_row,
        blue_cells=(blue_cell,),
        relations=(*red_supports, rel_contra_guard),
    )
    assert s_contested.classification is BlueClaimClassification.UNRESOLVED_CHALLENGE
    assert s_contested.unresolved_challenge is True and s_contested.retained is False

    blocked_blue = _make_cell("blue-blocked", claim_id=scope_claim.claim_id, status=CellStatus.BLOCKED)
    s_blocked = classify_blue_claim(
        claim_id=scope_claim.claim_id,
        final_state=ClaimState.INSUFFICIENT_EVIDENCE,
        blue_cells=(blocked_blue,),
        relations=(),
    )
    assert s_blocked.classification is BlueClaimClassification.UNRESOLVED_CHALLENGE
    assert s_blocked.unresolved_challenge is True and s_blocked.direct_challenge is False

    # 4. OVERRIDDEN_CHALLENGE: Blue challenges (non-direct admissibility) while Verifier+Red confirm
    blue_analyst_contra = _make_relation(
        scope_claim,
        "blue-analyst-contra",
        predicate=Predicate.MISSING_OR_INEFFECTIVE_GUARD,
        kind=RelationKind.CONTRADICTS,
        producing_cell_id=blue_cell.cell_id,
        admissibility=Admissibility.ANALYST_ASSESSED,
    )
    adj_confirmed = adjudicate(scope_claim, [*red_supports, blue_analyst_contra], True, scope, ())
    assert adj_confirmed.state is ClaimState.CONFIRMED
    s_overridden = classify_blue_claim(
        claim_id=scope_claim.claim_id,
        final_state=adj_confirmed.state,
        deciding_row=adj_confirmed.deciding_row,
        blue_cells=(blue_cell,),
        relations=(*red_supports, blue_analyst_contra),
    )
    assert s_overridden.classification is BlueClaimClassification.OVERRIDDEN_CHALLENGE
    assert s_overridden.direct_challenge is True and s_overridden.retained is True
    assert s_overridden.decisive_refutation is False

    # 5. RETAINED_UNCHALLENGED: Blue succeeded without challenging, claim confirmed or unresolved
    s_unchallenged = classify_blue_claim(
        claim_id=scope_claim.claim_id,
        final_state=ClaimState.CONFIRMED,
        deciding_row=DecidingRow.CONFIRMED,
        blue_cells=(blue_cell,),
        relations=(*red_supports, qual_rel),
    )
    assert s_unchallenged.classification is BlueClaimClassification.RETAINED_UNCHALLENGED
    assert s_unchallenged.retained is True and s_unchallenged.direct_challenge is False

    s_unchallenged_insuff = classify_blue_claim(
        claim_id=scope_claim.claim_id,
        final_state=ClaimState.INSUFFICIENT_EVIDENCE,
        deciding_row=DecidingRow.INSUFFICIENT_EVIDENCE,
        blue_cells=(blue_cell,),
        relations=(),
    )
    assert s_unchallenged_insuff.classification is BlueClaimClassification.RETAINED_UNCHALLENGED
    assert s_unchallenged_insuff.retained is False

    # 6. DISMISSED_NON_BLUE: exposed to Blue without Blue challenge, dismissed by Verifier or out-of-scope
    verifier_contra = _make_relation(
        scope_claim,
        "verifier-contra",
        predicate=Predicate.AFFECTED_CONSTRUCT,
        kind=RelationKind.CONTRADICTS,
        producing_cell_id=_cell_id("verifier-1"),
    )
    s_non_blue = classify_blue_claim(
        claim_id=scope_claim.claim_id,
        final_state=ClaimState.CONTRADICTED,
        deciding_row=DecidingRow.DIRECT_CONTRADICTION,
        blue_cells=(blue_cell,),
        relations=(verifier_contra,),
    )
    assert s_non_blue.classification is BlueClaimClassification.DISMISSED_NON_BLUE
    assert s_non_blue.decisive_refutation is False and s_non_blue.retained is False


def test_summarize_blue_adjudication_excludes_duplicates_and_deduplicates_candidates(tmp_path: Path) -> None:
    c_not_ref = _make_claim("sum-not-ref", lane=Lane.LEAD, package_id="pkg-lead-1")
    c_refuted_lead = _make_claim("sum-refuted", lane=Lane.LEAD, package_id="pkg-lead-1", statement="lead version")
    c_refuted_hunt = _make_claim("sum-refuted", lane=Lane.HUNT, package_id="pkg-hunt-1", statement="hunt version")
    c_unresolved = _make_claim("sum-unresolved", lane=Lane.HUNT, package_id="pkg-hunt-1")
    c_overridden = _make_claim("sum-overridden", lane=Lane.LEAD, package_id="pkg-lead-2")
    c_unchallenged = _make_claim("sum-unchallenged", lane=Lane.LEAD, package_id="pkg-lead-2")
    c_dismissed = _make_claim("sum-dismissed", lane=Lane.HUNT, package_id="pkg-hunt-2")
    c_dup = _make_claim("sum-duplicate", lane=Lane.HUNT, package_id="pkg-hunt-2")

    shard = tmp_path / "review.jsonl"
    writer = LedgerWriter(shard, "review.teams")
    for clm in (
        c_not_ref,
        c_refuted_lead,
        c_refuted_hunt,
        c_unresolved,
        c_overridden,
        c_unchallenged,
        c_dismissed,
        c_dup,
    ):
        writer.propose_claim(clm)

    b_refuted = _make_cell("b-refuted", claim_id=c_refuted_lead.claim_id)
    b_unresolved = _make_cell("b-unresolved", claim_id=c_unresolved.claim_id, status=CellStatus.BLOCKED)
    b_overridden = _make_cell("b-overridden", claim_id=c_overridden.claim_id)
    b_unchallenged = _make_cell("b-unchallenged", claim_id=c_unchallenged.claim_id)
    b_dismissed = _make_cell("b-dismissed", claim_id=c_dismissed.claim_id)
    for cell in (b_refuted, b_unresolved, b_overridden, b_unchallenged, b_dismissed):
        writer.cell_terminal(cell)
        if cell.status is not CellStatus.SUCCEEDED:
            writer.record_gap(make_gap(GapClass.WORKER_GAP, cell.cell_id, "cell blocked"))

    writer.add_relation(
        _make_relation(
            c_refuted_lead,
            "rel-refuted",
            predicate=Predicate.SOURCE_TO_SINK_REACHABILITY,
            kind=RelationKind.CONTRADICTS,
            producing_cell_id=b_refuted.cell_id,
        )
    )
    writer.add_relation(
        _make_relation(
            c_overridden,
            "rel-overridden",
            predicate=Predicate.MISSING_OR_INEFFECTIVE_GUARD,
            kind=RelationKind.CONTRADICTS,
            producing_cell_id=b_overridden.cell_id,
            admissibility=Admissibility.ANALYST_ASSESSED,
        )
    )

    writer.mark_duplicate(c_dup.claim_id, c_not_ref.claim_id, round=0, reason="r1_duplicate")
    writer.transition(c_not_ref.claim_id, ClaimState.PROPOSED, ClaimState.SUPPORTED, round=0, reason="r6_supported")
    writer.transition(
        c_refuted_lead.claim_id, ClaimState.PROPOSED, ClaimState.CONTRADICTED, round=0, reason="r4_direct_contradiction"
    )
    writer.transition(
        c_unresolved.claim_id,
        ClaimState.PROPOSED,
        ClaimState.INSUFFICIENT_EVIDENCE,
        round=0,
        reason="r7_insufficient_evidence",
    )
    writer.transition(c_overridden.claim_id, ClaimState.PROPOSED, ClaimState.SUPPORTED, round=0, reason="r6_supported")
    writer.transition(
        c_overridden.claim_id, ClaimState.SUPPORTED, ClaimState.CONFIRMED, round=1, reason="r5_confirmed"
    )
    writer.transition(
        c_unchallenged.claim_id, ClaimState.PROPOSED, ClaimState.SUPPORTED, round=0, reason="r6_supported"
    )
    writer.transition(
        c_dismissed.claim_id, ClaimState.PROPOSED, ClaimState.OUT_OF_SCOPE, round=0, reason="r2_out_of_scope"
    )
    writer.seal()

    projection = project(merge_shards([shard]).events)
    adjudications = [
        {"claim_id": c_not_ref.claim_id, "state": "supported", "deciding_row": "r6_supported"},
        {"claim_id": c_refuted_lead.claim_id, "state": "not_reachable", "deciding_row": "r4_direct_contradiction"},
        {"claim_id": c_unresolved.claim_id, "state": "insufficient_evidence", "deciding_row": "r7_insufficient_evidence"},
        {"claim_id": c_overridden.claim_id, "state": "confirmed", "deciding_row": "r5_confirmed"},
        {"claim_id": c_unchallenged.claim_id, "state": "supported", "deciding_row": "r6_supported"},
        {"claim_id": c_dismissed.claim_id, "state": "out_of_scope", "deciding_row": "r2_out_of_scope"},
        {"claim_id": c_dup.claim_id, "state": "duplicate", "deciding_row": "r1_duplicate"},
    ]

    summary = summarize_blue_adjudication(projection, adjudications)
    assert summary["schema"] == BLUE_ADJUDICATION_SUMMARY_SCHEMA
    assert summary["distinct_claims_total"] == 6
    assert summary["duplicate_claim_ids"] == [c_dup.claim_id]
    assert summary["counts"] == {
        "exposed_to_blue": 5,
        "not_referred": 1,
        "direct_challenges": 2,
        "decisive_refutations": 1,
        "unresolved_challenges": 1,
        "overridden_challenges": 1,
        "retained_unchallenged": 1,
        "dismissed_non_blue": 1,
        "retained_total": 3,
    }

    by_id = {entry["claim_id"]: BlueClaimSummary.from_json(entry) for entry in summary["claims"]}
    assert set(by_id) == {
        c_not_ref.claim_id,
        c_refuted_lead.claim_id,
        c_unresolved.claim_id,
        c_overridden.claim_id,
        c_unchallenged.claim_id,
        c_dismissed.claim_id,
    }
    assert by_id[c_refuted_lead.claim_id].origin_lanes == ("lead", "hunt")
    assert by_id[c_refuted_lead.claim_id].proposal_packages == ("pkg-hunt-1", "pkg-lead-1")
    assert by_id[c_refuted_lead.claim_id].classification is BlueClaimClassification.DECISIVE_REFUTATION

    # Fallback when adjudications=() uses view.claim.state and None deciding_row while still excluding duplicates.
    fallback = summarize_blue_adjudication(projection)
    assert fallback["distinct_claims_total"] == 6
    assert fallback["duplicate_claim_ids"] == [c_dup.claim_id]
    assert all(entry["deciding_row"] is None for entry in fallback["claims"])

    # Candidate claim selection deduplicates in deterministic order and skips already-reviewed claims.
    candidates = [
        c_refuted_lead.claim_id,
        c_not_ref.claim_id,
        c_refuted_hunt.claim_id,
        c_unresolved.claim_id,
        c_not_ref.claim_id,
        c_overridden.claim_id,
    ]
    assert select_unreviewed_claim_ids(candidates) == (
        c_refuted_lead.claim_id,
        c_not_ref.claim_id,
        c_unresolved.claim_id,
        c_overridden.claim_id,
    )
    assert select_unreviewed_claim_ids(
        candidates,
        already_reviewed_claim_ids={c_not_ref.claim_id, c_unresolved.claim_id},
    ) == (
        c_refuted_lead.claim_id,
        c_overridden.claim_id,
    )
