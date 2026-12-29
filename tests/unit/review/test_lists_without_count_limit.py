"""Lists that grow with the data stay complete from scoring to the hand-off."""
from __future__ import annotations

from dataclasses import replace
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

from appsec_review.config.inference_review import PocCandidateSettings, parse_inference_review_settings
from appsec_review.jobs.job_inference_security_review import chains, stages
from appsec_review.jobs.job_inference_security_review.independent_club_bridge import synthesize_promoted_club_finding
from appsec_review.jobs.job_poc_generation.brief import build_brief
from appsec_review.jobs.job_poc_generation.candidates import parse_candidates
from appsec_review.retrieval.model import EntityKind
from appsec_review.review import attack_chains as chain
from appsec_review.review.adjudication import DecidingRow, adjudicate
from appsec_review.review.claims import normalize_claim
from appsec_review.review.identity import make_id
from appsec_review.review.independent_club import NeutralVerifierProposition
from appsec_review.review.ledger import LedgerWriter, project
from appsec_review.review.models import (
    ChainStatus,
    Claim,
    ClaimState,
    GapClass,
    Lane,
    Predicate,
    Role,
    SecurityPredicate,
    make_gap,
)
from appsec_review.review.obligations import ALWAYS_REQUIRED
from appsec_review.review.references import CweConsequence
from appsec_review.review.scoring.cwe_impact import ImpactCatalog
from appsec_review.storage import canonical_json
from tests.review.test_attack_chains import accepted_core, challenge, proposal
from tests.unit.job_inference_security_review.test_w4_handoff_cwe_and_remediation import _ent, _rel
from tests.unit.review.test_r3_judge_tiebreak import (
    SCHEMAS,
    _cell_id,
    _make_cell,
    _make_claim,
    _make_relation,
    _raw_inference_settings,
)
from tests.unit.job_poc_generation.test_brief_inputs_and_helpers import _cfg

MANY = 300
CATALOG = ImpactCatalog(
    "current", {"CWE-120": (CweConsequence(0, ("Integrity",), ("Modify Memory",)),)},
    snapshot_id="sha256-" + "9" * 24, manifest_sha256="8" * 64, version="4.20")
POC = PocCandidateSettings(accept_partly=True, risk_ratings=("low", "medium", "high", "critical"))


def _independent(claim_id: str, verifier: str) -> dict:
    return {"verifier_cell_id": verifier, "independent": True, "provider_distinct": True, "verifier_model_distinct": True,
            "review_id": make_id("review", 1, {"cell_id": verifier, "claim_id": claim_id}), "gap_ids": [],
            "status": "succeeded"}


def test_one_claim_keeps_every_relation_gap_and_package_from_scoring_to_the_hand_off(tmp_path: Path) -> None:
    settings = parse_inference_review_settings(_raw_inference_settings())
    claim = _make_claim("many")
    red, verifier = claim.origin_cell_ids[0], _cell_id("ver-many")
    shard, adjudicated, scored = (tmp_path / f"{name}.jsonl" for name in ("lead", "adjudicate", "score"))
    ledger = LedgerWriter(shard, "lead_review.teams")
    ledger.propose_claim(claim)
    required = tuple(ALWAYS_REQUIRED)
    relations = [_make_relation(claim, tag, predicate=predicate, producing_cell_id=cell)
                 for tag, cell in (("red", red), ("ver", verifier)) for predicate in required]
    relations += [_make_relation(claim, f"n{number}", predicate=required[0], producing_cell_id=red) for number in range(MANY)]
    for relation in relations:
        ledger.add_relation(relation)
    gaps = [make_gap(GapClass.COVERAGE_GAP, claim.claim_id, f"reason {number}") for number in range(MANY)]
    for gap in gaps:
        ledger.record_gap(gap)
    ledger.cell_terminal(_make_cell(red, role=Role.RED_TEAM_ANALYST, claim_id=None))
    ledger.cell_terminal(_make_cell(verifier, role=Role.INDEPENDENT_VERIFIER, claim_id=claim.claim_id))
    ledger.seal()

    packages = [claim.package_id, *(f"pkg-{number}" for number in range(69))]
    lane = {"proposals": {claim.claim_id: packages}, "verifier_gaps": {},
            "independence": {claim.claim_id: [_independent(claim.claim_id, verifier)]}}
    merged = stages.merge_claims([lane], [shard], {package: sorted(claim.affected_entities) for package in packages}, [])
    decided = stages.apply_policy(merged, project(stages.merge_verified([shard]).events), adjudicated,
                                  "adjudicate.apply_policy", r3_tiebreak_enabled=False)
    assert decided["adjudications"][0]["state"] == "confirmed", decided["adjudications"]
    scores = stages.score_claims(
        decided["adjudications"], project(stages.merge_verified([shard, adjudicated]).events),
        settings.scoring.cwe_impact_overrides, tmp_path / "scores", scored, "scoring.score_claims", SCHEMAS,
        scoring=settings.scoring, cwe_catalog=CATALOG)["scores"]
    final = project(stages.merge_verified([shard, adjudicated, scored]).events)
    (tmp_path / "findings").mkdir()
    (finding,) = stages.finding_packages(final, decided["adjudications"], merged, scores, manifest_sha256="b" * 64,
                                         out_dir=tmp_path / "findings", schemas=SCHEMAS)
    package = json.loads((tmp_path / "findings" / finding["file"]).read_text(encoding="utf-8"))

    everything = {relation.relation_id for relation in relations}
    score = json.loads((tmp_path / "scores" / scores[0]["file"]).read_text(encoding="utf-8"))
    assert set(score["evidence_relations"]) == everything
    assert set(package["direct_evidence"]) == everything
    assert set(package["gaps"]) >= {gap.gap_id for gap in gaps}
    assert set(package["proposal_packages"]) == set(packages)

    candidates = stages.poc_candidates([finding], [], POC, projection=final)
    assert set(candidates[0]["evidence_refs"]) == everything
    assert len(parse_candidates(candidates)) == 1

    accounting, projection, _ = stages.audit(
        [{"expected_cells": {red: "lead", verifier: "lead"}, "packages": {claim.package_id: "lead"}}],
        [shard, adjudicated, scored], 1.0)
    handoff = stages.build_handoff(
        run_id="r1", manifest_sha256="1" * 64, configuration_sha256="2" * 64, projection=projection,
        accounting=accounting, shards=stages.shard_records(tmp_path, [shard, adjudicated, scored]), findings=[finding],
        scores=scores, package_manifest_sha256="3" * 64, lead_package_manifest_sha256="4" * 64,
        coverage={"path": "coverage.json", "sha256": "5" * 64, "rows": 0}, possible=[], schemas=SCHEMAS,
        ship_block_policy_sha256="6" * 64, verification=settings.verifier_distinctness(), poc_candidate_list=candidates,
        attack_chain_manifest={"path": "chains.json", "sha256": "7" * 64})
    assert set(handoff["gap_ids"]) >= {gap.gap_id for gap in gaps}
    assert set(handoff["poc_candidates"][0]["evidence_refs"]) == everything


def _poc_candidate_we_build_ourselves(tmp_path: Path, places: int) -> dict:
    """A confirmed claim without a model's PoC brief, so its hand-off path is our own list of evidence places."""
    symbol = _ent(EntityKind.SYMBOL, "parse_frame")
    claim = normalize_claim(
        lane=Lane.LEAD, package_id="finding_lead-" + "1" * 64, affected_entities=[symbol], weakness_cwe="CWE-787",
        security_predicate="memory_corruption", preconditions=["attacker_controls_request_field"],
        statement="Out-of-bounds write in parse_frame", accepted_cwe_ids={"CWE-787"}).claim
    required = tuple(ALWAYS_REQUIRED)
    relations = tuple(_rel(claim.claim_id, required[number % len(required)], name=f"n{number}") for number in range(places))
    ledger = LedgerWriter(tmp_path / "lead.jsonl", "lead_review.teams")
    ledger.propose_claim(claim)
    for relation in relations:
        ledger.add_relation(relation)
    ledger.seal()
    projection = project(stages.merge_verified([tmp_path / "lead.jsonl"]).events)
    decision = stages.adjudication_json(adjudicate(claim, relations, verifier_independent=True, scope_entities={symbol}))
    assert decision["state"] == "confirmed"
    (tmp_path / "findings").mkdir()
    findings = stages.finding_packages(
        projection, [decision], {"independence": {claim.claim_id: [_independent(claim.claim_id, "cell-" + "4" * 64)]}}, [],
        manifest_sha256="a" * 64, out_dir=tmp_path / "findings", schemas=SCHEMAS)

    (candidate,) = stages.poc_candidates(findings, [], POC, projection=projection)
    assert set(candidate["poc_basis"]["brief"]["path"]) == {relation.entity_id for relation in relations}
    return candidate


def test_a_poc_path_we_build_ourselves_names_every_place(tmp_path: Path) -> None:
    candidate = _poc_candidate_we_build_ourselves(tmp_path, 40)
    assert len(candidate["poc_basis"]["brief"]["path"]) == 40
    assert parse_candidates([candidate])[0].claim_id == candidate["claim_id"]


def test_a_poc_brief_takes_the_places_that_fit_and_counts_the_others(tmp_path: Path) -> None:
    candidate = parse_candidates([_poc_candidate_we_build_ourselves(tmp_path, 350)])[0]
    path = list(candidate.poc_basis.path)
    assert len(path) == 350
    view = SimpleNamespace(document={"labels": [{"label": "C1", "ref": path[0], "summary": "parse_frame (L16)"}]})

    def built(room: int):
        return build_brief(
            candidate, finding={"title": "Out-of-bounds write in parse_frame"}, package={}, view=view,
            sink={"name": "parse_frame", "path": "src/frame.cpp"}, unit=None, headers=None,
            settings=_cfg(brief={"max_brief_bytes": room}))

    complete = built(1_000_000)
    assert complete.document["poc_basis"]["path"] == path
    assert not any("places on the call path" in gap for gap in complete.gaps)
    size = len(canonical_json(complete.document))
    assert built(size).document == complete.document

    for room in (size - 1, 12_000):
        brief = built(room)
        shown = brief.document["poc_basis"]["path"]
        assert len(canonical_json(brief.document)) <= room
        assert 16 < len(shown) < 350
        assert shown == [*path[:len(shown) - len(shown) // 2], *path[350 - len(shown) // 2:]]
        # First, because the published candidate names only the first few gaps.
        assert brief.gaps[0] in brief.document["gaps"]
        assert brief.gaps[0] == (
            f"the brief shows {len(shown)} of the 350 places on the call path; the {350 - len(shown)} "
            "in its middle do not fit brief.max_brief_bytes")


def test_a_promoted_club_finding_keeps_every_relation(tmp_path: Path) -> None:
    symbol, source = _ent(EntityKind.SYMBOL, "admin_ep"), _ent(EntityKind.SOURCE_FILE, "src/admin.py")
    claim_id = "claim-" + hashlib.sha256(b"many").hexdigest()
    predicates = (Predicate.AFFECTED_CONSTRUCT, Predicate.CONFIGURATION_ENABLES)
    relations = tuple(
        _rel(claim_id, predicates[number % 2], entity_kind="symbol", name=f"n{number}",
             locator="src/admin.py:10-12#b0-5@" + "b" * 64) for number in range(MANY))
    proposition = NeutralVerifierProposition(
        proposition_id="prp_many", claim_id=claim_id, area_id="area:admin", component_id="component:0001",
        neutral_predicate="Unverified check", security_predicate=SecurityPredicate.AUTHN_BYPASS, cwe_id="CWE-290",
        required_predicates=predicates, affected_entities=(symbol,), admitted_evidence_ids=(symbol, source),
        graph_scopes=(), disputed_by_embedded_blue=False, blue_disposition=None, forbidden_markers=(),
        origin_actor_records=())
    promoted = synthesize_promoted_club_finding(
        run_root=tmp_path, out_dir=tmp_path / "club_out", run_id=tmp_path.name, manifest_sha256="c" * 64,
        ledger_head_sha256="d" * 64, proposition=proposition,
        claim=Claim(claim_id, Lane.HUNT, "club_package-" + "a" * 64, (symbol,), "CWE-290", SecurityPredicate.AUTHN_BYPASS,
                    (), proposition.neutral_predicate),
        adjudication_id="adjudication-" + "e" * 64, state=ClaimState.CONFIRMED, deciding_row=DecidingRow.CONFIRMED.value,
        counted_relation_ids=tuple(relation.relation_id for relation in relations), relations=relations,
        predicates=[{"predicate": predicate.value, "required": True, "outcome": "satisfied", "contradicting": [],
                     "supporting": [relation.relation_id for relation in relations if relation.predicate is predicate]}
                    for predicate in predicates],
        verifier_cell_id="cell-" + "e" * 64, verifier_independent=True, granted_entities=(symbol, source),
        locator_paths=("src/admin.py",), admitted_indexes=("source",), schemas=SCHEMAS)

    everything = {relation.relation_id for relation in relations}
    assert set(promoted.finding_projection["direct_evidence"]) == everything
    assert set(promoted.poc_candidate.evidence_refs) == everything
    assert set(promoted.poc_candidate.poc_basis.path) >= {relation.entity_id for relation in relations}


def test_a_chain_keeps_its_crossings_evidence_and_gaps(tmp_path: Path) -> None:
    steps = [chain.ChainStepFinding(claim_id=f"c{number}", standalone_severity="high", security_predicate="ssrf",
                                    unit_key=f"u{number}", trust_boundary=f"b{number}", has_spec_drift=True)
             for number in range(7)]
    _, crossings = chain.evaluate(
        steps, edge_metadata=[{"satisfied_dimensions": ["trust_boundary", "privilege"]}] * 6,
        settings=chain.AttackChainCompositionSettings(max_steps=8), status=ChainStatus.CONFIRMED)
    assert len(crossings) == 24  # four kinds on each of six edges

    item = proposal(accepted_core(tmp_path))
    obligation = item.edges[0].obligations[0]
    evidence = tuple(replace(obligation.evidence[0], relation_id=f"rel:{number:064x}") for number in range(40))
    assert len(replace(obligation, evidence=evidence).evidence) == 40

    context = SimpleNamespace(run_root=tmp_path, run_id="2026-10-28-0001", schemas=SCHEMAS)
    gaps = [f"pair {number} has no link" for number in range(MANY)]
    composed = {"candidates": [], "finding_paths": [], "gaps": gaps,
                "accounting": dict.fromkeys(("proposed", "admitted", "assessed", "capped", "rejected", "deduplicated",
                                             "seeds_received", "seeds_rejected"), 0),
                "exploration": {"expanded": 0, "limit": 1, "frontier": [], "frontier_truncated": False}}
    result = chains.challenge(context, composed, None, kind="weakest_link_verifier", out_dir=tmp_path / "out",
                              ledger_path=tmp_path / "verify.jsonl", stream="verify")
    assert set(result["gaps"]) == set(gaps)


def test_a_challenge_gap_of_full_length_does_not_fail_the_chain(tmp_path: Path) -> None:
    item = proposal(accepted_core(tmp_path))
    status, limitations = chain.decide(item, [replace(challenge(item), gaps=("x" * 2000,))])
    assert status is ChainStatus.QUALIFIED_SUPPORTED
    assert [len(text) for text in limitations if text.startswith("refuter:x")] == [2000]
