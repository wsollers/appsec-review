"""Chain policy tests use real accepted index relations, never model success as proof."""
from __future__ import annotations

from dataclasses import replace
from itertools import permutations
import json
from pathlib import Path
import random

import pytest

from appsec_review.config.attack_chains import AttackChainSettings
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.retrieval import (
    EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, RelationKind, RelationRecord, write_manifest,
)
from appsec_review.retrieval.core import RetrievalCore
from appsec_review.review import attack_chains as chain
from appsec_review.review.identity import make_id, sha256_hex
from appsec_review.review.independence import ActorRecord
from appsec_review.review.ledger import LedgerWriter, merge_shards, project, verify_chain
from appsec_review.review.models import (
    ChainStatus, Claim, ClaimState, ContinuityDimension as Dimension, ContinuityOutcome as Outcome, IntegrityError,
    Lane, SecurityPredicate,
)
from appsec_review.storage import file_sha256

ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = SchemaSet(ROOT / "docs" / "schemas" / "inference-security-review")
ENVIRONMENT = "observed-fixture-v1"
PRODUCER = "job_native_continuity/native-export/1"
KINDS = {Dimension.IDENTITY: RelationKind.SAME_AS, Dimension.PRIVILEGE: RelationKind.SUPPORTS,
         Dimension.TRUST_BOUNDARY: RelationKind.FLOWS_TO, Dimension.ARTIFACT_DEPLOYMENT: RelationKind.LINKS_INTO,
         Dimension.TEMPORAL: RelationKind.OBSERVED_AT}
VALUES = {
    Dimension.IDENTITY: {"output_identity": "principal-1", "input_identity": "principal-1"},
    Dimension.PRIVILEGE: {"principal_out": "principal-1", "principal_in": "principal-1",
                          "provided": ["read", "write"], "required": ["write"]},
    Dimension.TRUST_BOUNDARY: {"destination_zone": "service", "source_zone": "service", "transport_out": "rpc",
                               "transport_in": "rpc", "enforcement_point_out": "auth-1", "enforcement_point_in": "auth-1"},
    Dimension.ARTIFACT_DEPLOYMENT: {"artifact_out": "image-1", "artifact_in": "image-1",
                                   "deployment_out": "service-1", "deployment_in": "service-1",
                                   "configuration_out": "cfg-1", "configuration_in": "cfg-1"},
    Dimension.TEMPORAL: {"a_start": 1, "a_end": 10, "b_start": 1, "b_end": 10, "output_at": 2, "input_at": 3,
                         "version_out": "v1", "version_in": "v1", "configuration_out": "cfg-1", "configuration_in": "cfg-1"},
}
CONTRADICT = {Dimension.IDENTITY: ("input_identity", "principal-2"),
              Dimension.PRIVILEGE: ("required", ["admin"]),
              Dimension.TRUST_BOUNDARY: ("source_zone", "isolated-zone"),
              Dimension.ARTIFACT_DEPLOYMENT: ("deployment_in", "different-service"),
              Dimension.TEMPORAL: ("b_start", 9)}


def actor(name: str, *, model: str | None = None) -> ActorRecord:
    return ActorRecord(make_id("actor", 1, {"name": name}), "fixture", model or name, f"conversation-{name}")


def claims() -> tuple[Claim, Claim]:
    result = []
    for name in ("left", "right"):
        ref = LogicalIdentity.derive(EntityKind.SYMBOL, ENVIRONMENT, {"name": name}).value
        result.append(Claim(make_id("claim", 1, {"name": name}), Lane.HUNT, "package", (ref,), "CWE-120",
                            SecurityPredicate.MEMORY_CORRUPTION, (), f"finding-{name}"))
    return tuple(result)


def accepted_core(tmp_path: Path, *, missing=(), contradicted=(), source_narrative: bool = False,
                  disconnect_artifacts: bool = False, mismatched_temporal_configuration: bool = False):
    run_root = tmp_path / "runs" / "2026-10-28-0001"
    target = tmp_path / "target"
    target.mkdir(parents=True)
    identities = [LogicalIdentity.parse(item.affected_entities[0]) for item in claims()]
    path = run_root / "data" / "indices" / "links.sqlite"
    builder = IndexBuilder(path, name="links", fingerprint="a" * 64, target_snapshot=ENVIRONMENT)
    for identity in identities:
        builder.add_entity(EntityRecord(identity, identity.value, "construct", "", {}))
    artifact = LogicalIdentity.derive(EntityKind.EXECUTABLE, ENVIRONMENT, {"name": "binary"})
    deployment = LogicalIdentity.derive(EntityKind.DEPLOYMENT_EVENT, ENVIRONMENT, {"name": "service"})
    other_deployment = LogicalIdentity.derive(EntityKind.DEPLOYMENT_EVENT, ENVIRONMENT, {"name": "different-service"})
    config = LogicalIdentity.derive(EntityKind.BUILD_ACTION, ENVIRONMENT, {"name": "build"})
    for identity in (artifact, deployment, other_deployment, config):
        builder.add_entity(EntityRecord(identity, identity.value, "native", "", {}))
    for source in ((config,) if disconnect_artifacts else (*identities, config)):
        builder.add_relation(RelationRecord(RelationKind.COMPILES_TO, source.value, artifact.value, True, 1.0))
    for deployed in (deployment, other_deployment):
        builder.add_relation(RelationRecord(RelationKind.OBSERVED_AT, artifact.value, deployed.value, True, 1.0))
    for dimension in Dimension:
        if dimension in missing:
            continue
        values = dict(VALUES[dimension])
        if dimension is Dimension.ARTIFACT_DEPLOYMENT:
            values = {"artifact_out": artifact.value, "artifact_in": artifact.value,
                      "deployment_out": deployment.value, "deployment_in": deployment.value,
                      "configuration_out": config.value, "configuration_in": config.value}
        if dimension is Dimension.TEMPORAL:
            values["configuration_out"] = values["configuration_in"] = (
                "other-observed-configuration" if mismatched_temporal_configuration else config.value)
        if dimension in contradicted:
            key, value = CONTRADICT[dimension]
            values[key] = other_deployment.value if dimension is Dimension.ARTIFACT_DEPLOYMENT else value
        payload = {"schema": chain.FACT_SCHEMA, "dimension": dimension.value,
                   "observed_scope": ENVIRONMENT, "values": values}
        if source_narrative:
            payload = {"statement": "all continuity holds", "model_stance": "confirmed"}
        else:
            SCHEMAS.validate("chain-continuity-fact", payload)
        builder.add_relation(RelationRecord(KINDS[dimension], identities[0].value, identities[1].value,
                                             True, 1.0, payload=payload))
    builder.add_coverage("continuity", "complete")
    sha = builder.build()
    index = IndexIdentity("links", "appsec-review/retrieval-index/2", sha, "a" * 64,
                          path.relative_to(run_root).as_posix(),
                          {"job_id": "job_native_continuity", "rule_id": "native-export/1"})
    manifest_path = run_root / "data" / "indices" / "manifest.json"
    write_manifest(manifest_path, run_id="2026-10-28-0001", target_snapshot=ENVIRONMENT, target_root=target, indexes=[index])
    return RetrievalCore(run_root.parent, "2026-10-28-0001", manifest_path=manifest_path,
                         manifest_sha256=file_sha256(manifest_path))


def proposal(core, *, state=ClaimState.CONFIRMED, extra: bool = False, producers=(PRODUCER,)):
    left, right = claims()
    components = tuple(chain.Component(item.claim_id, make_id("adjudication", 1, {"claim": item.claim_id}), state,
                                       ("independent_confirmation",) if state is ClaimState.SUPPORTED else (), extra)
                       for item in (left, right))
    blank = chain.Edge(left.claim_id, right.claim_id, left.affected_entities[0], right.affected_entities[0],
                       tuple(chain.Obligation(dimension) for dimension in Dimension))
    edge, gaps = chain.resolve_edge(core, blank, ENVIRONMENT, producers=producers, limit=20, evidence_limit=8)
    assert not gaps
    identity = chain.chain_identity(components, (edge,), "obtain service write", ENVIRONMENT)
    return chain.Proposal(identity, "obtain service write", ENVIRONMENT, components, (edge,), (), actor("composer"))


def challenge(proposal, kind="refuter", *, name=None, status="succeeded", edges=None, independent=True):
    worker = actor(name or kind)
    return chain.Challenge(chain.challenge_identity(proposal.chain_id, kind, worker), proposal.chain_id, kind,
                           worker, status, "b" * 64,
                           chain.Artifact("data/receipt.json", "c" * 64) if status == "succeeded" else None,
                           edges or proposal.edges, independent, ())


@pytest.mark.parametrize("dimension", tuple(Dimension))
def test_each_missing_continuity_dimension_independently_caps_confirmation(tmp_path, dimension):
    item = proposal(accepted_core(tmp_path, missing=(dimension,)))
    status, limitations = chain.decide(item, [challenge(item)])
    assert status is ChainStatus.QUALIFIED_SUPPORTED
    assert f"edge:0:{dimension.value}:unresolved" in limitations
    assert all(obligation.outcome is Outcome.SATISFIED for obligation in item.edges[0].obligations
               if obligation.dimension is not dimension)


@pytest.mark.parametrize("dimension", tuple(Dimension))
def test_each_accepted_contradiction_independently_refutes_without_component_mutation(tmp_path, dimension):
    item = proposal(accepted_core(tmp_path, contradicted=(dimension,)))
    before = item.components
    status, limitations = chain.decide(item, [challenge(item)])
    assert status is ChainStatus.REFUTED and any(dimension.value in reason for reason in limitations)
    assert item.components == before and all(component.state is ClaimState.CONFIRMED for component in before)


def test_two_confirmed_findings_without_a_proven_connection_cannot_confirm(tmp_path):
    item = proposal(accepted_core(tmp_path, missing=tuple(Dimension)))
    status, limitations = chain.decide(item, [challenge(item)])
    assert status is ChainStatus.INSUFFICIENT_EVIDENCE
    assert "no_meaningful_accepted_continuity_evidence" in limitations


def test_native_artifact_names_without_accepted_source_build_and_deployment_paths_do_not_prove_continuity(tmp_path):
    item = proposal(accepted_core(tmp_path, disconnect_artifacts=True))
    status, limitations = chain.decide(item, [challenge(item)])
    assert status is ChainStatus.QUALIFIED_SUPPORTED
    assert "edge:0:artifact_deployment:unresolved" in limitations
    assert item.edges[0].obligations[3].evidence[0].reason == (
        "source_build_artifact_configuration_deployment_not_connected")


def test_individually_complete_obligations_in_different_observed_configurations_refute_the_chain(tmp_path):
    item = proposal(accepted_core(tmp_path, mismatched_temporal_configuration=True))
    assert chain.decide(item, [challenge(item)])[0] is ChainStatus.REFUTED
    assert item.edges[0].obligations[3].evidence[0].reason == "artifact_and_temporal_configurations_disagree"


def test_complete_native_evidence_and_successful_independent_refutation_confirms(tmp_path):
    item = proposal(accepted_core(tmp_path))
    assert chain.decide(item, [challenge(item)]) == (ChainStatus.CONFIRMED, ())


def test_supported_component_caps_chain_even_when_every_connection_is_proven(tmp_path):
    item = proposal(accepted_core(tmp_path), state=ClaimState.SUPPORTED)
    status, limitations = chain.decide(item, [challenge(item)])
    assert status is ChainStatus.QUALIFIED_SUPPORTED
    assert sum("supported" in reason for reason in limitations) == 2


@pytest.mark.parametrize("status", ["failed", "timed_out", "invalid", "not_launched", "blocked", "canceled"])
def test_failed_or_capped_refutation_is_never_confirmation(tmp_path, status):
    item = proposal(accepted_core(tmp_path))
    assert chain.decide(item, [challenge(item, status=status)])[0] is ChainStatus.INSUFFICIENT_EVIDENCE
    assert chain.decide(item, [])[0] is ChainStatus.INSUFFICIENT_EVIDENCE


def test_refuter_can_defeat_a_composer_proposal_with_accepted_counterevidence(tmp_path):
    item = proposal(accepted_core(tmp_path / "original"))
    defeated = proposal(accepted_core(tmp_path / "counterevidence", contradicted=(Dimension.PRIVILEGE,)))
    assert chain.decide(item, [challenge(item, edges=defeated.edges)])[0] is ChainStatus.REFUTED


def test_independent_challenge_without_counted_support_cannot_confirm(tmp_path):
    item = proposal(accepted_core(tmp_path))
    empty = replace(item.edges[0], obligations=tuple(chain.Obligation(dimension) for dimension in Dimension))
    assert chain.decide(item, [challenge(item, edges=(empty,))])[0] is ChainStatus.QUALIFIED_SUPPORTED


def test_ship_blocking_chain_requires_an_extra_distinct_model_and_conversation(tmp_path):
    item = proposal(accepted_core(tmp_path), extra=True)
    refuter = challenge(item)
    assert chain.decide(item, [refuter])[0] is ChainStatus.INSUFFICIENT_EVIDENCE
    verifier = challenge(item, "weakest_link_verifier")
    assert chain.decide(item, [refuter, verifier])[0] is ChainStatus.CONFIRMED
    for worker in (replace(verifier.actor, model=refuter.actor.model),
                   replace(verifier.actor, conversation_id=refuter.actor.conversation_id),
                   replace(verifier.actor, prior_response_sha256="b" * 64)):
        altered = replace(verifier, actor=worker,
                          challenge_id=chain.challenge_identity(item.chain_id, verifier.kind, worker))
        assert chain.decide(item, [refuter, altered])[0] is ChainStatus.INSUFFICIENT_EVIDENCE


@pytest.mark.parametrize("source_narrative,commissioned", [(True, True), (False, False)])
def test_narratives_and_uncommissioned_index_rules_cannot_become_proof(tmp_path, source_narrative, commissioned):
    item = proposal(accepted_core(tmp_path, source_narrative=source_narrative),
                    producers=(PRODUCER,) if commissioned else ())
    assert all(obligation.outcome is Outcome.UNRESOLVED for obligation in item.edges[0].obligations)
    assert chain.decide(item, [challenge(item)])[0] is ChainStatus.INSUFFICIENT_EVIDENCE


def test_identity_excludes_evidence_order_actor_completion_and_final_publication_hashes(tmp_path):
    item = proposal(accepted_core(tmp_path))
    changed = replace(item, composer=actor("another"), prerequisites=("preexisting principal",))
    assert changed.chain_id == item.chain_id
    changed_edge = replace(item.edges[0], obligations=tuple(chain.Obligation(dimension) for dimension in Dimension))
    assert chain.chain_identity(item.components, (changed_edge,), item.objective, item.environment) == item.chain_id
    assert chain.chain_identity(item.components, item.edges, item.objective, "different") != item.chain_id


def ledger_claims(writer: LedgerWriter):
    for claim in claims():
        adjudication = make_id("adjudication", 1, {"claim": claim.claim_id})
        writer.propose_claim(claim)
        writer.transition(claim.claim_id, ClaimState.PROPOSED, ClaimState.SUPPORTED, reason="adjudicated",
                          adjudication_id=adjudication)
        writer.transition(claim.claim_id, ClaimState.SUPPORTED, ClaimState.CONFIRMED, reason="adjudicated",
                          adjudication_id=adjudication)


def test_single_ledger_chain_projection_is_immutable_and_merge_order_independent(tmp_path):
    item = proposal(accepted_core(tmp_path / "index"))
    refuter = challenge(item)
    source = LedgerWriter(tmp_path / "claims.jsonl", "adjudication")
    ledger_claims(source)
    source.seal()
    original = project(merge_shards([source.path]).events)
    decisions = []
    for index, actions in enumerate(((0, 1, 2), (2, 0, 1))):
        writer = LedgerWriter(tmp_path / f"chains-{index}.jsonl", "attack_chains")
        status, limitations = chain.decide(item, [refuter])
        decision = chain.Decision(item.chain_id, status, limitations, (refuter.challenge_id,),
                                  chain.Artifact("data/final-chain.json", "d" * 64))
        operations = (lambda: writer.propose_chain(item, chain.Artifact("data/proposal.json", "e" * 64)),
                      lambda: writer.challenge_chain(refuter), lambda: writer.decide_chain(decision))
        for action in actions:
            operations[action]()
        writer.seal()
        for event in verify_chain(writer.path):
            SCHEMAS.validate("ledger-event", event)
        merged = merge_shards([source.path, writer.path])
        projected = project(random.Random(27).sample(list(merged.events), len(merged.events)))
        assert projected.claims == original.claims and projected.relations == original.relations
        assert projected.attack_chains[item.chain_id].decision == decision
        assert merge_shards([writer.path, source.path]).head == merged.head
        decisions.append(projected.sha256())
        with pytest.raises(IntegrityError, match="sealed"):
            writer.decide_chain(decision)
    assert decisions[0] == decisions[1]


def test_ledger_rejects_forged_decision_and_component_adjudication(tmp_path):
    item = proposal(accepted_core(tmp_path / "index"))
    source = LedgerWriter(tmp_path / "claims.jsonl", "adjudication")
    ledger_claims(source)
    source.seal()
    writer = LedgerWriter(tmp_path / "chain.jsonl", "attack_chains")
    writer.propose_chain(item, chain.Artifact("data/proposal.json", "a" * 64))
    writer.decide_chain(chain.Decision(item.chain_id, ChainStatus.CONFIRMED, (), (),
                                      chain.Artifact("data/chain.json", "b" * 64)))
    writer.seal()
    with pytest.raises(IntegrityError, match="deterministic"):
        project(merge_shards([source.path, writer.path]).events)
    forged = replace(item, components=(replace(item.components[0], adjudication_id="adjudication-" + "0" * 64),
                                       *item.components[1:]))
    writer = LedgerWriter(tmp_path / "forged.jsonl", "attack_chains")
    writer.propose_chain(forged, chain.Artifact("data/proposal.json", "a" * 64))
    writer.seal()
    with pytest.raises(IntegrityError, match="final adjudication"):
        project(merge_shards([source.path, writer.path]).events)


def test_chain_identity_and_request_survive_a_new_adjudication_of_the_same_state(tmp_path):
    item = proposal(accepted_core(tmp_path))
    again = tuple(replace(component, adjudication_id=make_id("adjudication", 1, {"attempt": 2, "position": position}))
                  for position, component in enumerate(item.components))
    assert chain.chain_identity(again, item.edges, item.objective, item.environment) == item.chain_id
    assert [chain.request_component(part) for part in again] == [chain.request_component(part) for part in item.components]
    weaker = (replace(again[0], state=ClaimState.SUPPORTED,
                      missing_predicates=("independent_confirmation",)), again[1])
    assert chain.chain_identity(weaker, item.edges, item.objective, item.environment) != item.chain_id


def test_a_proposal_recorded_with_the_earlier_identity_still_loads(tmp_path):
    item = proposal(accepted_core(tmp_path))
    earlier = chain.document(item)
    earlier["chain_id"] = chain._adjudicated_identity(item.components, item.edges, item.objective, item.environment)
    assert earlier["chain_id"] != item.chain_id
    assert chain.proposal_from_json(earlier).chain_id == earlier["chain_id"]
    earlier["components"][0]["adjudication_id"] = "adjudication-" + "0" * 64
    with pytest.raises(ValueError, match="semantic identity"):
        chain.proposal_from_json(earlier)


@pytest.mark.parametrize("values", [{"max_links": 1}, {"max_expansions": 0}, {"max_paths": 0},
                                   {"max_queries": 10}, {"max_turns": 4}, {"max_challenge_cells": 4},
                                   {"allow_model_proof": True},
                                   {"continuity_producers": ["rule", "rule"]}, {"continuity_producers": ["rule"]},
                                   {"continuity_producers": [{}]}])
def test_chain_bounds_and_commissioning_are_closed_and_typed(values):
    with pytest.raises(ValueError):
        AttackChainSettings.from_mapping(values)


def test_chain_guidance_is_bounded_question_data_not_new_authority():
    from appsec_review.guidance.fragments import load_tool_names, parse_task
    for name in ("chain_composer", "chain_refuter", "chain_weakest_link_verifier"):
        path = ROOT / "pipeline" / "guidance" / "tasks" / "inference-security-review" / f"{name}.md"
        assert parse_task(path.read_text(encoding="utf-8"), tools=load_tool_names(ROOT), expected_id=name)


def test_linked_pairs_come_once_with_the_seed_hints_and_the_highest_risk_first():
    ids = ["claim-a", "claim-b", "claim-c", "claim-d"]
    linked = [("claim-b", "claim-a"), ("claim-c", "claim-a"), ("claim-c", "claim-b"), ("claim-b", "claim-d"),
              ("claim-c", "claim-d"), ("claim-d", "claim-zzz")]
    risk = {"claim-a": (1, 0), "claim-b": (0, 1), "claim-c": (0, 3), "claim-d": (0, 0)}  # (unconfirmed, severity)
    link = (chain.Link("same_object", "both use field size"),)
    pairs = chain.LinkedPairs(dict.fromkeys(linked, link), [["claim-a", "claim-d"], ["claim-d", "claim-zzz"]], risk)
    ordered = list(pairs)
    assert ordered == [
        ("claim-a", "claim-d"),                                                       # the admitted seed hint
        ("claim-b", "claim-d"), ("claim-c", "claim-d"), ("claim-c", "claim-b"),       # confirmed, severest first
        ("claim-b", "claim-a"), ("claim-c", "claim-a")]                               # one finding is not confirmed
    every = [(left, right) for left in ids for right in ids]
    assert len(pairs) == 6 and {pair for pair in every if pair in pairs} == set(ordered)
    for count in range(1, 7):
        head = pairs.head(count)
        assert [pair for pair in ordered if pair in head] == ordered[:count]
        assert not [pair for pair in every if pair in head and pair not in ordered]
    assert pairs.links(("claim-c", "claim-a")) == link
    assert [item.kind for item in pairs.links(("claim-a", "claim-d"))] == ["produces_needs"]


def test_no_pair_is_made_of_two_findings_that_are_only_supported():
    link = (chain.Link("call_path", "one calls the other"),)
    risk = {"a": (1, 0), "b": (1, 0), "c": (0, 3)}
    pairs = chain.LinkedPairs({("a", "b"): link, ("b", "c"): link}, [["a", "b"]], risk)
    assert list(pairs) == [("b", "c")] and not pairs.named


def _derived_proposal(tmp_path, right_path: str):
    from tests.review.test_native_continuity import facts
    item = proposal(accepted_core(tmp_path), producers=())
    edge = item.edges[0]
    assert all(obligation.outcome is Outcome.UNRESOLVED for obligation in edge.obligations)
    derived = chain.derived_evidence(edge, facts().derive("src/request.cpp", right_path))
    return replace(item, edges=(chain.with_derived(edge, derived),))


def test_derived_same_native_executable_counts_for_identity_and_privilege_only(tmp_path):
    item = _derived_proposal(tmp_path, "src/session.cpp")
    outcomes = {obligation.dimension: obligation.outcome for obligation in item.edges[0].obligations}
    assert outcomes[Dimension.IDENTITY] is Outcome.SATISFIED and outcomes[Dimension.PRIVILEGE] is Outcome.SATISFIED
    assert all(outcomes[dimension] is Outcome.UNRESOLVED for dimension in
               (Dimension.TRUST_BOUNDARY, Dimension.ARTIFACT_DEPLOYMENT, Dimension.TEMPORAL))
    row = item.edges[0].obligations[0].evidence[0]
    assert row.index == "derived:same_native_executable" and row.shard_id == "build-unit-fixture"
    assert row.derivation["link"]["output_path"] == "build/smoke_server"
    assert item.edges[0].obligations[2].evidence[0].reason.endswith("no_zone_or_enforcement_facts")
    SCHEMAS.validate("attack-chain", {
        "schema": chain.CHAIN_SCHEMA, "run_id": "2026-10-28-0001", "proposal": chain.document(item), "challenges": [],
        "status": "qualified_supported", "limitations": [], "assessment": {
            "objective": item.objective, "path_confidence": "qualified", "prerequisites": [],
            "boundary_exposure": "unresolved", "remediation_choke_points": [],
            "shipment_decision": "not_assessed_by_chain_policy"}})
    assert chain.proposal_from_json(chain.document(item)) == item
    # The derivation does not move the chain identity: it is evidence, not a different path.
    assert item.chain_id == proposal(accepted_core(tmp_path / "again"), producers=()).chain_id
    status, limitations = chain.decide(item, [challenge(item)])
    assert status is ChainStatus.QUALIFIED_SUPPORTED
    assert {"edge:0:trust_boundary:unresolved", "edge:0:artifact_deployment:unresolved",
            "edge:0:temporal:unresolved"} <= set(limitations)
    assert not any(limitation.startswith(("edge:0:identity", "edge:0:privilege")) for limitation in limitations)


def test_two_different_binaries_leave_the_chain_insufficient_not_refuted(tmp_path):
    item = _derived_proposal(tmp_path, "src/synthetic.cpp")
    assert all(obligation.outcome is Outcome.UNRESOLVED for obligation in item.edges[0].obligations)
    assert item.edges[0].obligations[0].evidence[0].reason == "objects_not_linked_into_one_accepted_executable"
    status, limitations = chain.decide(item, [challenge(item)])
    assert status is ChainStatus.INSUFFICIENT_EVIDENCE and "no_meaningful_accepted_continuity_evidence" in limitations


@pytest.mark.parametrize("values", [{"derived_continuity": ["unknown_derivation"]},
                                   {"derived_continuity": ["same_native_executable", "same_native_executable"]},
                                   {"derived_continuity": "same_native_executable"}])
def test_derived_continuity_is_a_closed_vocabulary(values):
    with pytest.raises(ValueError, match="derived_continuity"):
        AttackChainSettings.from_mapping(values)
    assert AttackChainSettings.from_mapping({"derived_continuity": []}).derived_continuity == ()
    assert AttackChainSettings.from_mapping(
        {"derived_continuity": ["same_native_executable"]}).derived_continuity == ("same_native_executable",)


def test_a_succeeded_independent_challenge_with_caveats_qualifies_instead_of_failing_the_chain(tmp_path):
    """Run 2026-11-16-0007: refuter and weakest-link verifier both succeeded independently on derived continuity but
    each recorded a caveat as a gap, which decided insufficient_evidence; a caveat limits a supported chain."""
    from dataclasses import replace as _replace
    item = proposal(accepted_core(tmp_path))
    caveated = _replace(challenge(item), gaps=("prerequisites outside the five dimensions are not re-resolved",))
    status, limitations = chain.decide(item, [caveated])
    assert status is ChainStatus.QUALIFIED_SUPPORTED
    assert "refuter:prerequisites outside the five dimensions are not re-resolved" in limitations
    # A failed challenge is still insufficient evidence, caveat or not.
    failed = _replace(challenge(item, status="failed"), gaps=("x",))
    assert chain.decide(item, [failed])[0] is ChainStatus.INSUFFICIENT_EVIDENCE


def _panel(item, **changed):
    """Two verifiers beside a refuter on the composer's model; ``changed`` replaces options of one verifier."""
    refuter = challenge(item)
    return [refuter, *(challenge(item, "weakest_link_verifier", name=name, **changed.get(name, {}))
                       for name in ("first", "second"))]


def test_two_verifiers_confirm_a_chain_only_together(tmp_path):
    item = proposal(accepted_core(tmp_path / "original"), extra=True)
    against = proposal(accepted_core(tmp_path / "against", contradicted=(Dimension.PRIVILEGE,))).edges
    assert chain.decide(item, _panel(item)) == (ChainStatus.CONFIRMED, ())
    status, reasons = chain.decide(item, _panel(item, second={"edges": against}))
    assert status is ChainStatus.INSUFFICIENT_EVIDENCE
    assert "verifiers disagree" in reasons and any("privilege:contradicted" in reason for reason in reasons)
    assert chain.decide(item, _panel(item, first={"edges": against}, second={"edges": against}))[0] is ChainStatus.REFUTED


@pytest.mark.parametrize("changed", [{"status": "failed"}, {"independent": False}])
def test_one_of_two_chain_verifiers_is_never_enough(tmp_path, changed):
    item = proposal(accepted_core(tmp_path), extra=True)
    status, reasons = chain.decide(item, _panel(item, second=changed))
    assert status is ChainStatus.INSUFFICIENT_EVIDENCE and "only 1 of 2 verifiers answered" in reasons


def test_chain_verifiers_need_two_models_and_one_that_did_not_work_on_the_chain(tmp_path):
    item = proposal(accepted_core(tmp_path), extra=True)
    refuter, first, second = _panel(item)

    def on(entry, model):
        worker = replace(entry.actor, model=model)
        return replace(entry, actor=worker, challenge_id=chain.challenge_identity(item.chain_id, entry.kind, worker))

    assert chain.decide(item, [refuter, on(first, "composer"), second])[0] is ChainStatus.CONFIRMED
    for pair in ((on(first, "same"), on(second, "same")), (on(first, "composer"), on(second, refuter.actor.model))):
        assert chain.decide(item, [refuter, *pair]) == (
            ChainStatus.INSUFFICIENT_EVIDENCE, ("weakest_link_verifier:independence_not_established",))


def test_ledger_reaches_the_same_decision_with_two_verifiers(tmp_path):
    item = proposal(accepted_core(tmp_path / "index"), extra=True)
    source = LedgerWriter(tmp_path / "claims.jsonl", "adjudication")
    ledger_claims(source)
    source.seal()
    challenges = _panel(item)
    writer = LedgerWriter(tmp_path / "chain.jsonl", "attack_chains")
    writer.propose_chain(item, chain.Artifact("data/proposal.json", "a" * 64))
    for entry in challenges:
        writer.challenge_chain(entry)
    status, reasons = chain.decide(item, challenges)
    writer.decide_chain(chain.Decision(item.chain_id, status, reasons, tuple(sorted(e.challenge_id for e in challenges)),
                                      chain.Artifact("data/chain.json", "b" * 64)))
    writer.seal()
    for event in verify_chain(writer.path):
        SCHEMAS.validate("ledger-event", event)
    view = project(merge_shards([source.path, writer.path]).events).attack_chains[item.chain_id]
    assert view.decision.status is ChainStatus.CONFIRMED and len(view.challenges) == 3
