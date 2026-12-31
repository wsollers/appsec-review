"""The list of claims that every verifier confirmed and no machine check could judge."""

import pytest

from appsec_review.jobs import verifier_results_view as view
from appsec_review.reporting.lean_marks import SET_APART
from appsec_review.reporting.unchecked_claims import left_out_note, listed_claims
from appsec_review.review.risk_exceptions import ExceptionView
from appsec_review.review.verifier_models import UNCHECKED, VerifierSlot

SLOTS = tuple(VerifierSlot(f"verifier_{number}", "p", f"model-{number}") for number in (1, 2, 3))


def _answer(slot, result="confirm", places=(), machine_check="machine_check:not_analysed"):
    return {"configured": {"provider": slot.provider, "model": slot.model}, "stand_in": False, "result": result,
            "reason": None, "rationale": f"{slot.model} read the loop.", "contradicts": [], "machine_check": machine_check,
            "supports": [{"predicate": predicate, "locator": locator} for predicate, locator in places]}


def _claim(name, *answers, outcome=UNCHECKED, state="supported"):
    return {"claim_id": f"claim-{name}", "state": state, "statement": f"Fault in {name}",
            "verifier_panel": {"outcome": outcome, "verifiers": list(answers)}}


def _document(*claims, slots=SLOTS[:2], club=(), severities=None):
    blocks = {claim_id: {"inputs": {"technical_severity": {"rating": rating}}} for claim_id, rating in (severities or {}).items()}
    return view.build(run_id="r", ledger_head_sha256="0" * 64, slots=slots, adjudications=claims, club=club,
                      titles={claim["claim_id"]: claim["statement"] for claim in claims}, ship_block_of=blocks.get)


def _report(document, backlog=()):
    return {"verification_backlog": list(backlog), "withheld": [], "verifier_results": document}


BOTH = tuple(map(_answer, SLOTS[:2]))


def test_three_verifiers_club_claims_and_severity_order():
    three = tuple(map(_answer, SLOTS))
    document = _document(_claim("low", *three), _claim("unrated", *three), slots=SLOTS,
                         club=[_claim("club", *three)], severities={"claim-low": "low", "claim-club": "high"})
    rows = listed_claims(_report(document))
    assert [row["claim_id"] for row in rows] == ["claim-club", "claim-low", "claim-unrated"]
    facts = dict(rows[0]["facts"])
    assert facts["Claim"] == "claim-club (independent club)" and facts["Severity"] == "high"
    assert [facts[f"Verifier {number}"].split(":")[0] for number in (1, 2, 3)] == ["model-1", "model-2", "model-3"]
    assert dict(view.summary_lines(document))["Confirmed by all verifiers"] == "0"


@pytest.mark.parametrize(("claim", "note"), [
    (_claim("a", *BOTH, state="duplicate"), True),
    (_claim("a", *BOTH, state="out_of_scope"), True),
    (_claim("a", BOTH[0], _answer(SLOTS[1], "undecided")), True),
    (_claim("a", *BOTH, outcome="confirmed", state="confirmed"), False),
    (_claim("a", *BOTH, outcome="confirmed_with_a_check_elsewhere_unread"), False),
], ids=["duplicate", "out-of-scope", "one-undecided", "confirmed", "check-unread"])
def test_only_a_standing_claim_that_all_confirmed_is_listed(claim, note):
    report = _report(_document(claim))
    assert listed_claims(report) == []
    assert bool(left_out_note(report, [])) is note


def test_the_place_both_verifiers_cite_comes_before_the_others():
    fault, other = "affected_construct", "attacker_control"
    document = _document(_claim(
        "a", _answer(SLOTS[0], places=[(fault, "src/a.c:9-9"), (fault, "src/b.c:1-80#x"), (other, "src/net.c:5-5")]),
        _answer(SLOTS[1], places=[(fault, "src/b.c:1-80"), (fault, "src/b.c:20-30")],
                machine_check="machine_check:inconclusive")))
    row, = document[view.UNCHECKED_LIST]
    assert row["places"] == ["src/b.c:1-80", "src/a.c:9-9", "src/b.c:20-30"]
    assert row["reason"].endswith("the recorded guard data does not settle whether a check bounds the access")


def test_a_run_from_before_the_list_shows_what_its_finding_packages_have():
    package = {"claim_id": "claim-a", "title": "Fault in a", "label": UNCHECKED,
               "ship_block": {"technical_severity": None, "technical_severity_floor": "medium",
                              "technical_severity_ceiling": "high"},
               "independence": {"verifiers": [{"verifier": slot.name, "model": slot.model, "stand_in": False,
                                               "result": "confirm"} for slot in SLOTS[:2]]}}
    document = _document(_claim("a", *BOTH))
    del document[view.UNCHECKED_LIST]
    row, = listed_claims(_report(document, [package, {**package, "claim_id": "claim-b", "label": "other"}]))
    facts = dict(row["facts"])
    assert facts["Severity"] == "not rated yet, between medium and high"
    assert facts["Verifiers"] == "model-1 confirms, model-2 confirms" and facts["Place"] == view.NOT_RECORDED


def test_a_claim_moved_by_a_lean_proof_or_accepted_as_a_risk_is_not_listed():
    document = _document(_claim("a", *BOTH), _claim("b", *BOTH))
    moved = {"claim_id": "claim-a", SET_APART: True}
    assert [row["claim_id"] for row in listed_claims(_report(document, [moved]))] == ["claim-b"]

    accepted = ExceptionView(policy=None, gate={}, record={}, hidden=frozenset({"claim-a"})).prune(document)
    report = _report(accepted)
    assert [row["claim_id"] for row in listed_claims(report)] == ["claim-b"]
    assert dict(view.summary_lines(accepted))["Confirmed by all verifiers, machine check missing"] == "1"
    assert left_out_note(report, listed_claims(report)) is None
