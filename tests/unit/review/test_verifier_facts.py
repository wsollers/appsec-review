"""A single verifier's rejection and checks elsewhere keep a claim open (``verifier_facts``)."""
from __future__ import annotations

from dataclasses import replace

import pytest

from appsec_review.jobs.job_inference_security_review import stages
from appsec_review.jobs.job_inference_security_review.stages import adjudication_json
from appsec_review.review.adjudication import DecidingRow, PredicateOutcome, adjudicate
from appsec_review.review.ledger import LedgerWriter, project
from appsec_review.review.models import Admissibility, ClaimState, RelationKind
from appsec_review.review.packages import SCA_TIER_VERSION_FIXED
from appsec_review.review.value_checks import CHECK, SET, Spot, ValueChecks
from appsec_review.review.verifier_facts import VerifierFacts, checks_row, objection_words, sole_answer
from appsec_review.review.verifier_models import DISAGREES
from tests.unit.review.test_verifier_pair import (
    CLAIM, GUARD, REQUIRED, SITE, SLOTS, _answer, _cell, _relation, _supports,
)

SLOT = SLOTS[:1]
LOADER = ("src/load.c", 1, 40)
SPOT = Spot(CHECK, "src/load.c", 12, "load", (1, 40), ("Image::width",), entry=True)
STORE = Spot(SET, "src/other.c", 5, "other", (1, 9), ("Image::width",))


def _row(answer, **more):
    return {"verifier_cell_id": answer.cell_id, "independent": True, "status": "succeeded", "gap_ids": [],
            **sole_answer(answer), **more}


def _facts(disposition="contradicted", *, checks=None, read=None, **changed):
    row = _row(_answer("v", SLOT[0], disposition, **changed), **(checks_row(checks, read or {}) if checks else {}))
    return VerifierFacts.from_rows(SLOT, [row])


def _refutes(weight=Admissibility.DIRECT, *, kind=RelationKind.CONTRADICTS, cell="v", lines=(130, 131), path="src/handler.c"):
    return replace(_relation(cell, GUARD, lines, kind=kind, path=path), admissibility=weight)


def _decide(relations, facts, independent=True, **options):
    return adjudicate(CLAIM, relations, independent, {SITE}, verifier_facts=facts, **options)


def _reasons(decision):
    return {gap.reason for gap in decision.gaps}


@pytest.mark.parametrize("weight,kind", [
    (Admissibility.ANALYST_ASSESSED, RelationKind.CONTRADICTS),
    (Admissibility.INDIRECT, RelationKind.CONTRADICTS),
    (Admissibility.DIRECT, RelationKind.QUALIFIES),         # what a guard that isn't shown to bound the sink becomes
], ids=["analyst-assessed", "indirect", "guard-qualifies"])
@pytest.mark.parametrize("supports,alone", [
    (sorted(REQUIRED), ClaimState.CONFIRMED), (sorted(REQUIRED)[:1], ClaimState.SUPPORTED)],
                         ids=["all-shown", "part-shown"])
def test_a_rejection_whose_citations_prove_nothing_keeps_the_claim_open(weight, kind, supports, alone):
    relations = [*(item for item in _supports("red") if item.predicate in supports), _refutes(weight, kind=kind)]
    assert _decide(relations, None).state is alone                          # the rejection left no trace
    decision = _decide(relations, _facts())
    assert (decision.state, decision.deciding_row) == (ClaimState.INSUFFICIENT_EVIDENCE, DecidingRow.INSUFFICIENT_EVIDENCE)
    assert DISAGREES in _reasons(decision)
    row = adjudication_json(decision, 0)
    [cited] = row["verifier_objection"]["cited"]
    assert (cited["weight"], cited["proves_it"], cited["predicate"]) == (weight.value, False, GUARD.value)
    words = objection_words(row)
    assert words.startswith("not confirmed: the verifier disagrees") and "why v" in words and "src/handler.c:130-131" in words


def test_a_rejection_without_any_citation_or_proof_of_blindness_counts_too():
    decision = _decide(_supports("red"), _facts(blind=False), independent=False)
    assert decision.state is ClaimState.INSUFFICIENT_EVIDENCE and DISAGREES in _reasons(decision)
    assert decision.verifier_objection["blind"] is False and decision.verifier_objection["cited"] == []


@pytest.mark.parametrize("supports", [_supports("red"), []], ids=["contested", "uncontested"])
def test_a_proven_contradiction_is_decided_as_before(supports):
    relations = [*supports, _refutes()]
    before, after = _decide(relations, None), _decide(relations, _facts())
    assert (after.state, after.deciding_row) == (before.state, before.deciding_row)
    assert after.deciding_row in {DecidingRow.UNRESOLVED_CONTRADICTION, DecidingRow.DIRECT_CONTRADICTION}


@pytest.mark.parametrize("disposition", ["confirmed", "supported", "insufficient_evidence"])
def test_an_answer_that_is_no_rejection_changes_nothing(disposition):
    assert _facts(disposition) is None


@pytest.mark.parametrize("first,second,disagrees", [("contradicted", "confirmed", False), ("confirmed", "contradicted", True)])
def test_the_later_look_of_the_verifier_counts(first, second, disagrees):
    facts = VerifierFacts.from_rows(SLOT, [_row(_answer("v1", SLOT[0], first)),
                                           _row(_answer("v2", SLOT[0], second, position=1))])
    assert (facts is not None and facts.objection is not None) is disagrees


def test_a_claim_is_not_confirmed_while_a_check_where_the_value_comes_in_is_unread():
    checks = ValueChecks(("Image::width",), (SPOT,))
    decision = _decide(_supports("red"), _facts("confirmed", checks=checks))
    assert (decision.state, decision.deciding_row) == (ClaimState.SUPPORTED, DecidingRow.SUPPORTED)
    assert any(text.startswith("not confirmed: code where the value comes in") and "src/load.c:12 in load" in text
               for text in _reasons(decision))
    [guard] = [status for status in decision.predicates if status.predicate is GUARD]
    assert guard.outcome is PredicateOutcome.UNRESOLVED and guard.supporting
    assert _facts("confirmed", checks=checks, read={"src/load.c": {12}}) is None
    assert _facts("confirmed", checks=replace(checks, shown=frozenset({"src/load.c:12"}))) is None


def test_code_that_no_index_has_can_not_be_read_so_the_guard_is_not_shown_to_be_missing():
    absent = "the code that fills Message::m_Count: its type is not in the indexed source, and neither is generated/message.h"
    checks = ValueChecks(("Image::width",), (SPOT,), (absent,), frozenset({"src/load.c:12"}), absent=(absent,))
    decision = _decide(_supports("red"), _facts("confirmed", checks=checks, read={"src/load.c": {12}}))
    assert decision.state is ClaimState.SUPPORTED and decision.checks_elsewhere == {"unread": [absent]}
    # A claim that was not confirmed anyway is no confirmed one held back, but it says the same.
    open_claim = _decide([item for item in _supports("red") if item.predicate is GUARD],
                         _facts("confirmed", checks=checks))
    assert open_claim.state is ClaimState.INSUFFICIENT_EVIDENCE and open_claim.checks_elsewhere is None
    assert any(absent in text for text in _reasons(open_claim))


@pytest.mark.parametrize("checks,counts", [
    (ValueChecks(("Image::width",), (SPOT,), shown=frozenset({"src/load.c:12"})), True),
    (ValueChecks(("Image::width",), (SPOT,), ("fill may have callers that are not known",), frozenset({"src/load.c:12"})), False),
    (ValueChecks(("Image::width",), (SPOT, STORE), shown=frozenset({"src/load.c:12"})), False),
], ids=["every-way-shown", "callers-unknown", "a-writer-not-shown"])
def test_a_check_elsewhere_refutes_only_when_it_is_shown_to_cover_every_path(checks, counts):
    refutes = _refutes(path=LOADER[0], lines=(12, 13))
    decision = _decide([refutes], _facts(checks=checks))
    if counts:
        assert decision.state is ClaimState.CONTRADICTED
        return
    assert decision.state is ClaimState.INSUFFICIENT_EVIDENCE and refutes.relation_id not in decision.counted_relation_ids
    assert any(text.startswith("not refuted: the check at src/load.c:12-13") for text in _reasons(decision))
    assert decision.verifier_objection["cited"][0]["locator"].startswith("src/load.c:12-13")
    inside = _decide([refutes, _refutes()], _facts(checks=checks))          # a guard in the claimed code still proves it
    assert inside.state is ClaimState.CONTRADICTED


def test_with_two_verifiers_an_objection_is_no_fact_of_its_own():
    rows = [_row(_answer(name, slot, "contradicted")) for name, slot in zip("ab", SLOTS, strict=True)]
    assert VerifierFacts.from_rows(SLOTS, rows) is None


def test_the_policy_stage_keeps_the_claim_open_and_a_ruled_out_version_still_settles_it(tmp_path):
    shard = tmp_path / "lead.jsonl"
    writer = LedgerWriter(shard, "lead_review.teams")
    writer.propose_claim(CLAIM)
    for relation in (*_supports("red"), _refutes(Admissibility.INDIRECT)):
        writer.add_relation(relation)
    writer.seal()
    lane = {"proposals": {CLAIM.claim_id: ["p"]}, "verifier_gaps": {},
            "independence": {CLAIM.claim_id: [_row(_answer("v", SLOT[0], "contradicted"))]}}
    merged = stages.merge_claims([lane], [shard], {"p": [SITE]}, [])
    projection = project(stages.merge_verified([shard]).events)

    def applied(name, **options):
        return stages.apply_policy(merged, projection, tmp_path / name, "adjudicate.apply_policy", verifier_slots=SLOT, **options)

    document = applied("open")
    assert document["states"] == {"insufficient_evidence": 1} and document["verifier_objections"] == 1
    assert document["adjudications"][0]["verifier_objection"]["verifier_cell_id"] == _cell("v")
    fixed = applied("fixed", sca_tiers={CLAIM.claim_id: SCA_TIER_VERSION_FIXED})
    assert fixed["states"] == {"contradicted": 1}
