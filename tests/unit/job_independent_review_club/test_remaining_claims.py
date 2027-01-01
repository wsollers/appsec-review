"""No claim of a team lead gets lost without a word: not over a limit, and not because a second answer leaves it out."""
from __future__ import annotations

import json
import re
from dataclasses import replace

import pytest

from appsec_review.jobs.job_independent_review_club.remaining_claims import (
    CLAIMS_PER_ANSWER, PlacedClaim, is_repeated, missing_claims,
)
from tests.unit.job_independent_review_club.test_club_replay_after_restart import _attempts, many, scripted
from tests.unit.job_independent_review_club.test_club_streaming_reanalysis import REPO_ROOT


@pytest.fixture
def club(tmp_path, monkeypatch):
    """Run a club on one area; returns its published claims, record of the area, gaps and number of calls by phase."""

    def run(answer, *, rounds=3, **changed):
        results: list = []
        attempt = _attempts(tmp_path, monkeypatch, 1, areas=2, answer=answer, results=results)
        asked, published = attempt(
            1, board=lambda scope: replace(scope, board_items=scope.board_items[:1]),
            changed=lambda settings: replace(settings, remaining_claim_rounds=rounds, **changed))
        (area,) = results[0].reconciliations
        gaps = {gap["reason"].split(": ")[1]: gap for gap in results[0].producer_gaps if ": club_" in gap["reason"]}
        return sorted(text for _id, text, *_ in published.values()), area, gaps, asked

    return run


def test_a_claim_that_the_second_answer_leaves_out_stays(club):
    texts, area, gaps, asked = club(scripted(many(3), many(2), [[]]))
    assert texts == many(3)
    assert [item["neutral_predicate"] for item in area["propositions"]] == many(3)
    assert area["remaining_claims"]["kept"] == 1 and not gaps
    assert asked["embedded_blue_challenge"] == 2


def test_a_withdrawn_claim_goes_and_its_reason_is_kept(club):
    decision = {"index": 0, "decision": "withdrawn", "merged_into": None, "reason": "The caller checks it."}
    texts, area, gaps, asked = club(scripted(many(3), many(2), [[]], settled=[decision]))
    assert texts == many(2) and not gaps and asked["embedded_blue_challenge"] == 1
    (withdrawn,) = area["withdrawn_propositions"]
    assert (withdrawn["neutral_predicate"], withdrawn["reason"], withdrawn["answer_outcome"]) == (
        many(3)[2], "The caller checks it.", "withdrawn_by_lead")
    assert area["remaining_claims"]["withdrawn"] == 1


def test_all_claims_of_the_first_answer_can_come_back(club):
    texts, area, _gaps, asked = club(scripted(many(2), [], [[]]))
    assert texts == many(2) and area["outcome"] == "propositions_emitted" and asked["embedded_blue_challenge"] == 1


@pytest.mark.parametrize(("decision", "expected"), [
    ({"decision": "merged", "merged_into": 1, "reason": "Same."}, 2),
    ({"decision": "merged", "merged_into": 7, "reason": "Same."}, 3),
    ({"decision": "merged", "merged_into": None, "reason": "Same."}, 3),
    ({"decision": "withdrawn", "merged_into": None, "reason": " "}, 3),
], ids=["merged", "into-nothing", "into-unnamed", "without-a-reason"])
def test_a_merged_claim_is_not_there_twice(club, decision, expected):
    texts, area, _gaps, _asked = club(
        scripted(many(3), many(2), [[]], settled=[{"index": 0, **decision}]))
    assert texts == many(expected)
    assert area["remaining_claims"]["merged"] == ([] if expected == 3 else [
        {"neutral_predicate": many(3)[2], "merged_into": many(2)[1], "reason": "Same."}])


def test_the_lead_is_asked_until_an_answer_is_below_the_limit(club):
    texts, area, gaps, asked = club(scripted(many(12), None, [many(12, 12), many(3, 22)]))
    assert set(texts) == set(many(25)) and not gaps
    assert area["remaining_claims"]["rounds"] == 2 and area["remaining_claims"]["repeated"] == many(2, 22)
    assert asked["reconcile_remaining_claims"] == 2


def test_an_answer_that_repeats_what_is_known_ends_it(club):
    texts, area, gaps, _asked = club(scripted(many(12), None, [many(12)]))
    assert set(texts) == set(many(12)) and area["remaining_claims"]["rounds"] == 1 and not gaps


@pytest.mark.parametrize(("rounds", "count"), [(0, 12), (1, 24)])
def test_a_limit_that_is_still_reached_at_the_end_is_a_gap(club, rounds, count):
    texts, area, gaps, _asked = club(scripted(many(12), None, [many(12, 12)]), rounds=rounds)
    assert len(texts) == count and ("remaining_claims" in area) == bool(rounds)
    assert f"{rounds} of {rounds} configured follow-ups, with {count} claims" in gaps["club_claims_left_out"]["reason"]


def test_without_follow_ups_a_dropped_claim_is_a_gap(club):
    texts, _area, gaps, _asked = club(scripted(many(3), many(1)), rounds=0)
    assert texts == many(1) and "2 of the 3 claims" in gaps["club_claims_dropped"]["reason"]


def test_when_the_follow_up_fails_the_claims_stay_and_it_is_a_gap(club):
    texts, _area, gaps, _asked = club(scripted(many(3), many(1)))
    assert texts == many(3)
    assert "1 claims were there before it, 2 that it was asked about stay" in gaps["club_remaining_claims_failed"]["reason"]


@pytest.mark.parametrize("disposition", ["contradicts", "narrows"])
def test_an_answer_to_the_challenge_drops_only_what_was_contradicted(club, disposition):
    """With rework after the challenge, which the claims after a follow-up get for themselves: no answer sees all of them."""
    first, later = many(12), many(3, 20)
    texts, area, _gaps, asked = club(
        scripted(first, None, [later], disposition=disposition, rework=lambda prior: prior[1:]), max_reanalysis_bounces=2)
    withdrawn = {item["neutral_predicate"]: item["blue_critique"] for item in area.get("withdrawn_propositions", ())}
    assert asked["reconcile_remaining_claims"] == 1
    assert set(texts) | set(withdrawn) == {*first, *later} and not set(texts) & set(withdrawn)
    if disposition == "contradicts":
        assert {first[0], later[0]} <= set(withdrawn) and all(withdrawn.values())
        assert set(texts) & set(first) and set(texts) & set(later)
    else:
        assert not withdrawn


@pytest.mark.parametrize(("disposition", "count"), [("narrows", 1), ("contradicts", 2)])
def test_an_answer_to_the_challenge_that_only_repeats_a_claim_adds_none(club, disposition, count):
    """If Blue contradicted the claim, the other wording may be what the lead makes of that."""
    said, again = ("The copy trusts the length field of the packet", "The copy trusts the length field that the packet carries")
    fault = "An index is read before its bound is known"
    texts, area, _gaps, _asked = club(
        scripted([said], None, disposition=disposition, rework=lambda prior: list(dict.fromkeys([*prior, again, fault]))),
        rounds=0, max_reanalysis_bounces=1)
    assert set(texts) == ({said, fault} if count == 1 else {said, again, fault})
    repeated = area.get("repeated_propositions", [])
    assert [row["neutral_predicate"] for row in repeated] == [again] * (2 - count)
    assert all(row["reason"] and row["represented_by"] not in ("", row["proposition_id"]) for row in repeated)


def test_a_full_answer_to_the_challenge_drops_nothing(club):
    """Fifteen claims came later, and an answer has room for twelve."""
    later = [many(12, 20), many(3, 40)]
    texts, area, _gaps, _asked = club(scripted(many(3), many(1), later, rework=lambda prior: prior[:12]))
    assert set(texts) == {*many(3), *later[0], *later[1]} and "withdrawn_propositions" not in area


def test_what_is_over_the_size_of_an_answer_is_a_gap(club):
    script = scripted(many(18), None, [[]])

    def answer(request):
        result = script(request)
        inner = request.task_input["input"]
        if request.task_input["task"] == "reconcile_readings" and "prior_propositions" not in inner:
            payload = result.proposal["result"]
            label = payload["propositions"][0]["citations"][0]
            payload["followup_requests"] = [{
                "subject_anchor": f"missing{n}", "deciding_question": f"Checked {n}?", "evidence_already_examined": [label],
                "missing_evidence_description": "The rest.", "appropriate_supplier": "job_source_indexing"} for n in range(9)]
            payload["cross_team_questions"] = [
                {"target_area_id": "area:part0", "citations": [label], "boundary_question": f"Checked {n}?"} for n in range(11)]
            result = replace(result, raw_response=json.dumps(result.proposal))
        return result

    _texts, _area, gaps, _asked = club(answer)
    assert "8 of 11 cross_team_questions, 8 of 9 followup_requests, 16 of 18 propositions" in gaps["club_answer_cut"]["reason"]


def test_the_limit_is_the_one_that_the_lead_is_told():
    tasks = REPO_ROOT / "pipeline/guidance/tasks/independent-review-club"
    for name, words in (("reconcile_readings", r"up to (\d+) `propositions`"),
                        ("reconcile_remaining_claims", r"at most (\d+) in one answer")):
        assert re.findall(words, (tasks / f"{name}.md").read_text(encoding="utf-8")) == [str(CLAIMS_PER_ANSWER)]


def _claim(text, *, place="asr:function:a", predicate="memory_corruption", claim_id="c"):
    return PlacedClaim((claim_id, text), predicate, frozenset({place}))


def test_only_the_same_fault_at_the_same_place_in_like_words_counts_as_the_same_claim():
    old = _claim("The copy trusts the length field of the packet")
    reworded = _claim("The copy trusts the length field that the packet carries", claim_id="d")
    assert missing_claims([old], [reworded]) == []
    for other in (_claim(reworded.key[1], place="asr:function:b"), _claim(reworded.key[1], predicate="info_disclosure"),
                  _claim("An index is read before its bound is known")):
        assert missing_claims([old], [other]) == [0] and not is_repeated(other, [old])


def test_one_wording_answers_for_one_claim_only():
    old = [_claim("The copy trusts the length field of the packet"), _claim("The copy trusts the count field of the packet")]
    assert missing_claims(old, [_claim("The copy trusts the count field of this packet")]) == [0]
    assert missing_claims([old[0], old[0]], [old[0]]) == []
