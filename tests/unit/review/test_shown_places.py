"""Reports and trackers show the place that was verified or judged, not merely the one that the finder named first."""
from __future__ import annotations

import errno
import hashlib
import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from appsec_review.review.cited_places import Answer, cited_places, results_of
from appsec_review.review.issue_gate import EVIDENCE, FINDER, RATING
from appsec_review.review.issue_stream import (
    REACHABILITY_STATES, IssueGateWriter, IssueRecord, Rating, rows_so_far,
)
from appsec_review.review.models import IntegrityError
from appsec_review.review.risk_exceptions import MAX_ROW_LOCATIONS, TrackerExceptions, keep_rows
from appsec_review.review.shown_places import (
    NOT_CONFIRMED, NOTES, SHOWN, UNREADABLE, VERIFIED, ShownPlaces, dicts_to_show, excerpt_order, locators_to_show,
    places_to_show, row_fields, shown_places, shown_places_so_far, symbols_to_show,
)
from appsec_review.review.verifier_pair import VerifierResult
from appsec_review.storage import atomic_json
from tests.issue_stream_support import (
    EXPLOITED, FILE_NOT_BUILT, NOT_REACHABLE, REACHABLE, AcceptedReview, claim_id, gate_record,
)

VERIFIER_CELL, FINDER_CELL = "cell-verifier", "cell-finder"
CONFIRM, REJECT, UNDECIDED = VerifierResult.CONFIRM, VerifierResult.REJECT, VerifierResult.UNDECIDED


def at(path: str | None, line: int | None, function: str = "", state: str = "reachable", *origins: str) -> dict[str, Any]:
    return {"path": path, "line": line, "function": function, "from": list(origins or (FINDER,)), "state": state,
            "reasons": [], "judgments": []}


def judged(*places: dict[str, Any], lines: tuple[str, ...] = (), name: str = "wrong", **options) -> IssueRecord:
    """The finder named ``src/wrong.c`` 3-9, function ``wrong``."""
    record = gate_record(name, **options)
    return replace(record, places=places, rating=replace(record.rating, lines=lines))


def cites(where: str, *, cell: str = VERIFIER_CELL, **changes: Any) -> dict[str, Any]:
    return {"predicate": "affected_construct", "kind": "supports", "entity_kind": "ast_node", "producing_cell_id": cell,
            "provenance": "independent_verifier", "locator": f"{where}#b10-90@{'a' * 64}", **changes}


def show(record: IssueRecord | None, *relations: dict[str, Any], result: VerifierResult = CONFIRM) -> ShownPlaces:
    return places_to_show(record, cited_places(relations, {VERIFIER_CELL: result}, {"cell-judge": result}))


def receipt(path: Path, disposition: str, model: str = "model-1", status: str = "succeeded") -> str:
    """The answer of a verifier cell, as it wrote it."""
    atomic_json(path, {"status": status, "model": model, "result": {"proposed_disposition": disposition}})
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verifier(attempt: Path, cell: str, disposition: str, **options: Any) -> list[dict[str, Any]]:
    """The ledger's row of a verifier cell, with its receipt."""
    digest = receipt(attempt / "cells" / cell / "attempt-1.json", disposition, **options)
    return [{"role": "independent_verifier", "attempts": 1, "status": "succeeded", "receipt_sha256": digest}]


def texts(shown: ShownPlaces) -> list[str]:
    return [place.at for place in shown.places]


WRONG = at("src/wrong.c", 3, "wrong", "set_aside_by_model")
RIGHT = at("src/right.c", 40, "right", "reachable", RATING)


def test_the_judged_place_comes_first_and_the_finders_is_kept_as_first_reported() -> None:
    shown = show(judged(WRONG, RIGHT, lines=("src/right.c:40",)))
    assert texts(shown) == ["src/right.c:40"]
    assert shown.first_reported_at.at == "src/wrong.c:3" and [place.at for place in shown.ruled_out] == ["src/wrong.c:3"]
    assert shown.remarks() == [
        "First reported at src/wrong.c:3. Set aside for this issue: a model judged that untrusted input doesn't get here."]
    assert locators_to_show(shown, ["src/wrong.c:3-9", "src/wrong.c", "src/other.c:7"]) == [
        "src/right.c:40", "src/wrong.c", "src/other.c:7"]
    assert symbols_to_show(shown, ["ns::wrong(int)", "right", "helper"]) == ["right", "helper"]
    assert dicts_to_show(shown, [{"path": "src/wrong.c", "start_line": 5}, {"path": "src/other.c", "start_line": 7}]) == [
        {"path": "src/right.c", "start_line": 40, "end_line": 40, "function": "right"}, {"path": "src/other.c", "start_line": 7}]


def test_a_verifiers_own_citation_comes_before_the_judged_places() -> None:
    record = judged(at("src/wrong.c", 3, "wrong"), RIGHT, lines=("src/right.c:40",))
    shown = show(record, cites("src/deep.c:71-73"))
    assert texts(shown) == ["src/deep.c:71", "src/right.c:40", "src/wrong.c:3"]
    assert (shown.places[0].source, shown.places[0].end_line) == (VERIFIED, 73)
    assert shown.first_reported_at.at == "src/wrong.c:3" and shown.remarks() == ["First reported at src/wrong.c:3."]
    # Among several citations the one at the rating's line is the most exact.
    assert texts(show(record, cites("src/deep.c:71-73"), cites("src/right.c:38-41")))[:2] == ["src/right.c:38", "src/deep.c:71"]


@pytest.mark.parametrize("citation", [
    cites("src/deep.c:71-73", cell=FINDER_CELL, provenance="red_discovery"),
    cites("src/deep.c:71-73", predicate="attacker_input_control"),
    cites("src/deep.c:71-73", kind="contradicts"),
    cites("src/deep.c:1-900", entity_kind="source_file"),
    cites("src/deep.c:71-73", locator="src/deep.c"),
], ids=["finder", "other_predicate", "contradicts", "whole_file", "no_lines"])
def test_what_is_no_verified_place_of_the_defect_is_not_shown_as_one(citation) -> None:
    assert texts(show(judged(WRONG, RIGHT), citation)) == ["src/right.c:40"]


def test_a_judges_citation_counts_whoever_produced_the_cell() -> None:
    assert texts(show(judged(RIGHT), cites("src/deep.c:71-73", cell="cell-judge", provenance="adjudication_judge")))[0] == "src/deep.c:71"


def test_a_place_that_was_ruled_out_but_verified_keeps_its_note_and_is_listed_once() -> None:
    shown = show(judged(WRONG, RIGHT), cites("src/wrong.c:5-6"))
    assert texts(shown) == ["src/wrong.c:5", "src/right.c:40"]
    assert shown.places[0].note == NOTES["set_aside_by_model"] and not shown.ruled_out
    assert shown.remarks() == [f"src/wrong.c:5: {NOTES['set_aside_by_model']}.",
                               f"First reported at src/wrong.c:3. Set aside for this issue: {NOTES['set_aside_by_model']}."]


def test_the_line_of_the_rating_is_shown_instead_of_the_start_of_the_function() -> None:
    both = at("src/wrong.c", 3, "wrong", "reachable", FINDER, RATING)
    shown = show(judged(both, lines=("src/wrong.c:8",)))
    assert texts(shown) == ["src/wrong.c:8"] and shown.remarks() == ["First reported at src/wrong.c:3."]


def test_places_from_the_evidence_come_last_and_those_without_a_path_not_at_all() -> None:
    evidence = at("src/caller.c", 90, "caller", "unknown", EVIDENCE)
    nowhere = at(None, None, "", "unknown", RATING)
    shown = show(judged(evidence, nowhere, at("src/wrong.c", 3, "wrong"), RIGHT))
    assert texts(shown) == ["src/right.c:40", "src/wrong.c:3", "src/caller.c:90"]
    assert texts(show(judged(nowhere))) == ["src/wrong.c:3"]     # only the finder's is left


def test_an_issue_that_was_set_aside_shows_no_place_and_an_exploited_one_all_of_them_with_their_notes() -> None:
    aside = show(judged(WRONG, reachability=NOT_REACHABLE))
    assert not aside.places and [place.at for place in aside.ruled_out] == ["src/wrong.c:3"]
    assert locators_to_show(aside, ["src/wrong.c:3-9"]) == ["src/wrong.c:3-9"]     # the reader keeps the finder's
    assert symbols_to_show(aside, ["wrong"]) == ["wrong"]
    assert aside.remarks() == [f"Set aside for this issue: src/wrong.c:3 ({NOTES['set_aside_by_model']})."]
    record = judged(WRONG, rating=EXPLOITED)
    assert record.goes_on
    exploited = show(record)
    assert texts(exploited) == ["src/wrong.c:3"] and not exploited.ruled_out
    assert exploited.remarks() == [f"src/wrong.c:3: {NOTES['set_aside_by_model']}."]


@pytest.mark.parametrize("state", sorted(state for state, then in REACHABILITY_STATES.items() if then == "held"))
def test_a_held_place_stays_affected_after_the_open_ones_and_with_its_note(state: str) -> None:
    held = at("src/wrong.c", 3, "wrong", state)
    shown = show(judged(held, RIGHT))
    assert texts(shown) == ["src/right.c:40", "src/wrong.c:3"] and not shown.ruled_out
    assert shown.remarks() == [f"src/wrong.c:3: {NOTES[state]}.", "First reported at src/wrong.c:3."]
    assert locators_to_show(shown, ["src/wrong.c:3-9"]) == ["src/right.c:40", "src/wrong.c:3"]
    assert symbols_to_show(shown, ["wrong"]) == ["right", "wrong"]
    alone = show(judged(held, reachability=FILE_NOT_BUILT))
    assert texts(alone) == ["src/wrong.c:3"] and alone.remarks() == [f"src/wrong.c:3: {NOTES[state]}."]


def test_places_that_do_not_fit_are_counted() -> None:
    shown = show(judged(*(at(f"src/{name}.c", 9, name) for name in "abcdef"), at("src/g.c", 9, "g", "missing_fact")))
    assert len(shown.places) == SHOWN and shown.remarks()[-1] == "The issue has 3 more places that can't be listed here."


def test_a_wide_range_displaces_no_narrower_place_in_it() -> None:
    record = replace(judged(at("src/wrong.c", 380, "last"), at("src/wrong.c", 220, "middle", "reachable", RATING),
                            lines=("src/wrong.c:220",)),
                     locations=({"path": "src/wrong.c", "start_line": 380, "end_line": 380, "function": "last"},))
    shown = show(record, cites("src/wrong.c:1-400"))
    assert texts(shown) == ["src/wrong.c:220", "src/wrong.c:380"]
    assert shown.remarks() == ["First reported at src/wrong.c:380."]
    # A narrower verified place is the better one, and a range without any other place in it is still shown.
    assert texts(show(record, cites("src/wrong.c:1-400"), cites("src/wrong.c:221-222")))[0] == "src/wrong.c:221"
    wide = show(judged(RIGHT), cites("src/wrong.c:1-400"))
    assert texts(wide) == ["src/wrong.c:1", "src/right.c:40"]
    # What a report has collected itself in the range is still listed.
    assert locators_to_show(wide, ["src/wrong.c:220", "src/wrong.c:1-9"]) == ["src/wrong.c:1", "src/right.c:40", "src/wrong.c:220"]
    line = {"path": "src/wrong.c", "start_line": 380, "end_line": 380}
    assert dicts_to_show(wide, [line])[2:] == [line]


def test_a_wide_range_does_not_hide_that_a_place_in_it_was_set_aside() -> None:
    shown = show(judged(at("src/wrong.c", 220, "wrong", "set_aside_by_model"), RIGHT), cites("src/wrong.c:1-400"))
    assert texts(shown) == ["src/wrong.c:1", "src/right.c:40"] and [place.at for place in shown.ruled_out] == ["src/wrong.c:220"]


@pytest.mark.parametrize("reported", [{"path": "src/wrong.c"}, {"path": "src/wrong.c", "start_line": 9}], ids=["file", "line"])
def test_the_reported_place_is_named_whenever_another_line_is_shown(reported: dict[str, Any]) -> None:
    record = replace(judged(at("src/wrong.c", 8, "wrong", "reachable", RATING)), locations=(reported,))
    line = f":{reported['start_line']}" if "start_line" in reported else ""
    assert show(record).remarks() == [f"First reported at src/wrong.c{line}."]


def test_a_line_that_the_rating_and_another_verifier_name_goes_before_a_confirmed_start_of_the_function() -> None:
    record = judged(RIGHT, at("src/right.c", 52, "right", "reachable", RATING), lines=("src/right.c:40", "src/right.c:52"))

    def order(second: VerifierResult, *confirmed: str) -> list[str]:
        relations = [cites("src/right.c:52-52", cell="second"), *(cites(where) for where in confirmed)]
        return texts(places_to_show(record, cited_places(relations, {VERIFIER_CELL: CONFIRM, "second": second})))

    assert order(UNDECIDED, "src/right.c:31-31") == ["src/right.c:52", "src/right.c:31", "src/right.c:40"]
    # The confirmed place stays first if nobody else, or only a verifier that rejected the issue, names the line.
    assert order(REJECT, "src/right.c:31-31")[0] == "src/right.c:31"
    assert order(UNDECIDED, "src/right.c:31-31", "src/right.c:40-40")[0] == "src/right.c:40"
    held = judged(at("src/right.c", 52, "right", "file_not_built", RATING), RIGHT, lines=("src/right.c:52",))
    relations = [cites("src/right.c:52-52", cell="second"), cites("src/right.c:31-31")]
    assert texts(places_to_show(held, cited_places(relations, {VERIFIER_CELL: CONFIRM, "second": UNDECIDED})))[0] == "src/right.c:31"


def test_a_place_that_was_set_aside_never_goes_before_a_confirmed_one() -> None:
    # The issue goes on only because it is exploited, and the rating and an unsure verifier name the place that was set aside.
    record = judged(at("src/wrong.c", 3, "wrong", "set_aside_by_model", FINDER, RATING), lines=("src/wrong.c:3",), rating=EXPLOITED)
    relations = [cites("src/wrong.c:3-3", cell="second"), cites("src/deep.c:71-73")]
    shown = places_to_show(record, cited_places(relations, {VERIFIER_CELL: CONFIRM, "second": UNDECIDED}))
    assert texts(shown) == ["src/deep.c:71", "src/wrong.c:3"]


def test_a_verifier_that_rejected_the_issue_names_no_place_and_one_that_was_unsure_comes_last() -> None:
    citation = cites("src/deep.c:71-73")
    judge = cites("src/deep.c:71-73", cell="cell-judge", provenance="adjudication_judge")
    for each in (citation, judge):
        assert texts(show(judged(RIGHT), each, result=REJECT)) == ["src/right.c:40"]
        unsure = show(judged(RIGHT), each, result=UNDECIDED)
        assert texts(unsure) == ["src/right.c:40", "src/deep.c:71"]
        assert f"src/deep.c:71: {NOT_CONFIRMED}." in unsure.remarks()
    # It moves no issue whose place was set aside, and brings none of its places back.
    assert not show(judged(WRONG, reachability=NOT_REACHABLE), citation, result=UNDECIDED).places
    assert texts(show(judged(WRONG, RIGHT), cites("src/wrong.c:3-4"), result=UNDECIDED)) == ["src/right.c:40"]
    # Where two of them cited the same place, one confirmation is enough.
    both = cited_places([citation, cites("src/deep.c:71-73", cell="other")], {VERIFIER_CELL: REJECT, "other": CONFIRM})
    assert both[("src/deep.c", 71, 73)].cells == {"other"} and texts(places_to_show(None, both)) == ["src/deep.c:71"]


def test_the_answer_of_a_verifier_decides_what_its_citation_is_worth() -> None:
    answers = {"a": Answer("confirmed", "m-1"), "b": Answer("contradicted", "m-2"), "c": Answer("", "m-3"), "d": None,
               "e": Answer("confirmed", "m-4"), "f": Answer("contradicted", "m-4")}
    assert results_of(answers) == {"a": CONFIRM, "b": REJECT, "c": UNDECIDED, "d": UNDECIDED, "e": UNDECIDED, "f": UNDECIDED}


DAMAGED_PLACES = {
    "unknown_state": {**RIGHT, "state": "from_a_newer_version"}, "no_origin": {key: RIGHT[key] for key in RIGHT if key != "from"},
    "text_line": {**RIGHT, "line": "40"}, "no_row": "src/right.c:40"}


@pytest.mark.parametrize("name", sorted(DAMAGED_PLACES))
def test_a_damaged_place_of_the_gate_costs_only_its_own_issue_and_is_a_gap(tmp_path: Path, name: str) -> None:
    writer = IssueGateWriter(tmp_path, "lead")
    writer.add(judged(WRONG, RIGHT)), writer.add(judged(WRONG, RIGHT, name="other"))
    [rows] = tmp_path.rglob("*.jsonl")
    lines = [json.loads(line) for line in rows.read_text("utf-8").splitlines()]
    lines[0]["places"][1] = DAMAGED_PLACES[name]
    rows.write_text("".join(json.dumps(line) + "\n" for line in lines), "utf-8")
    found = shown_places_so_far([tmp_path], None)
    assert texts(found[claim_id("other")]) == ["src/right.c:40"] and not found[claim_id("wrong")].places
    [gap] = found.gaps
    assert UNREADABLE in gap and claim_id("wrong") in gap
    assert found[claim_id("wrong")].remarks()[0].startswith(UNREADABLE)
    assert locators_to_show(found[claim_id("wrong")], ["src/wrong.c:3"]) == ["src/wrong.c:3"]


@pytest.mark.parametrize("row", ["{not json", "[]", '{"schema": "other"}', '{"issue_id": "%s"}'])
def test_a_damaged_row_of_the_gate_does_not_stop_the_others(tmp_path: Path, row: str) -> None:
    IssueGateWriter(tmp_path, "lead").add(judged(WRONG, RIGHT))
    [rows] = tmp_path.rglob("*.jsonl")
    with rows.open("a", encoding="utf-8") as stream:
        stream.write(row.replace("%s", claim_id("lost")) + "\n")
    found = shown_places_so_far([tmp_path], None)
    assert texts(found[claim_id("wrong")]) == ["src/right.c:40"] and len(found.gaps) == 1
    assert (claim_id("lost") in found) == ("%s" in row) == (claim_id("lost") in found.gaps[0])
    with pytest.raises((IntegrityError, AttributeError)):      # who needs every row still gets the error
        rows_so_far([tmp_path])


def test_places_outside_the_target_are_named_but_not_shown() -> None:
    outside = [at(path, 5, "x", "reachable", RATING) for path in ("/usr/include/x.h", "../other/x.c", "C:\\tools\\x.c")]
    shown = show(judged(*outside, at("src/wrong.c", -4, "x", "reachable", RATING), RIGHT), cites("/opt/x.c:4-5"))
    assert texts(shown) == ["src/right.c:40"]
    assert shown.dropped == ("1 place of this issue can't be shown (negative line number)",
                             "4 places of this issue can't be shown (path outside the target)")
    assert locators_to_show(shown, ["/usr/include/x.h:5", "src/b.c:7"]) == ["src/right.c:40", "src/b.c:7"]


def test_two_spellings_of_a_windows_path_are_one_place() -> None:
    record = judged(at("Src\\Right.c", 40, "right", "reachable", RATING), at("src/right.c", 40, "right"), at("./src/b.c", 7, "b"))
    shown = show(record, cites("SRC\\RIGHT.C:40-41"), cites("src\\right.c:40-42"))
    assert texts(shown) == ["Src/Right.c:40", "src/b.c:7"]
    assert locators_to_show(shown, ["src\\right.c:40", "src/RIGHT.c", "src/b.c:7"]) == ["Src/Right.c:40", "src/b.c:7"]
    # On other systems the case of a path counts.
    assert texts(show(judged(RIGHT, at("src/Right.c", 40, "right")))) == ["src/right.c:40", "src/Right.c:40"]


def test_every_state_that_rules_a_place_out_has_a_text_that_claims_nothing_about_the_code() -> None:
    assert NOTES.keys() == {state for state, then in REACHABILITY_STATES.items() if then != "goes_on"}
    for state in NOTES:
        remarks = show(judged(at("src/wrong.c", 3, "wrong", state), RIGHT)).remarks()
        assert remarks == ([f"First reported at src/wrong.c:3. Set aside for this issue: {NOTES[state]}."]
                           if REACHABILITY_STATES[state] == "set_aside" else
                           [f"src/wrong.c:3: {NOTES[state]}.", "First reported at src/wrong.c:3."])
        assert not any(word in " ".join(remarks).lower() for word in ("vulnerab", "defect", "exploit", "affected", "safe"))


def test_an_excerpt_of_the_shown_place_comes_first_and_one_that_was_ruled_out_last() -> None:
    shown = show(judged(WRONG, RIGHT))
    order = {name: excerpt_order(shown, [name]) for name in ("src/right.c:30-50#b1-2@x", "src/other.c:1-2", "src/wrong.c:3-9", "x")}
    assert list(order.values()) == [0, 1, 2, 1]
    assert excerpt_order(shown, ["src/wrong.c:3-9", "src/other.c:1-2"]) == 1


def test_the_view_that_the_gate_certifies_gives_the_same_places_back() -> None:
    for shown in (show(judged(WRONG, RIGHT)), show(judged(at("src/wrong.c", 3)), cites("src/wrong.c:4-5"))):
        assert ShownPlaces.from_view(shown.view()) == shown


def test_the_places_of_an_accepted_review(tmp_path: Path) -> None:
    review = AcceptedReview(tmp_path / "2026-11-02-0001")
    review.gate(judged(WRONG, RIGHT), judged(name="plain"), judged(RIGHT, name="club_one", lane="club"))
    review.sast("wrong"), review.sast("plain"), review.club("club_one")
    root = review.publish()
    ledger = review.attempt / "out/claim_ledger/projection.json"
    cells = {VERIFIER_CELL: verifier(review.attempt, VERIFIER_CELL, "confirmed"),
             "cell-against": verifier(review.attempt, "cell-against", "contradicted", model="model-2"),
             "cell-lost": verifier(review.attempt, "cell-lost", "confirmed"),
             FINDER_CELL: [{"role": "red_discovery"}]}
    receipt(review.attempt / "cells/cell-lost/attempt-1.json", "confirmed", model="changed")
    projection = {"claims": review.claims, "cells": cells, "judge_verdicts": {
        claim_id("plain"): [{"cell_id": "cell-judge", "verdict": "red_correct"}, {"cell_id": "cell-judge-2", "verdict": "blue_correct"}]},
        "relations": {
            claim_id("wrong"): [cites("src/deep.c:71-73"), cites("src/finder.c:1-2", cell=FINDER_CELL),
                                cites("src/against.c:5-6", cell="cell-against"), cites("src/lost.c:5-6", cell="cell-lost")],
            claim_id("plain"): [cites(f"src/judge{cell}.c:5-6", cell=f"cell-judge{cell}", provenance="adjudication_judge")
                                for cell in ("", "-2")]}}
    atomic_json(ledger, projection)
    club = review.attempt / "out/independent_club_verification"
    atomic_json(club / "promoted/relations/one.json", {"claim_id": claim_id("club_one"), "relations": [
        cites("src/club.c:12-13", cell="cell-club"), cites("src/no.c:12-13", cell="cell-no")]})
    receipt(club / "cells/cell-club/attempt-1.json", "", status="failed")
    receipt(club / "cells/cell-club/attempt-2.json", "confirmed")
    receipt(club / "cells/cell-no/attempt-1.json", "contradicted", model="model-2")
    shown = shown_places(root)
    assert {name: texts(shown[claim_id(name)]) for name in ("wrong", "plain", "club_one")} == {
        "wrong": ["src/deep.c:71", "src/right.c:40", "src/lost.c:5"], "plain": ["src/judge.c:5", "src/plain.c:3"],
        "club_one": ["src/club.c:12", "src/right.c:40"]}
    [gap] = shown.gaps      # the receipt that isn't the one of the ledger
    assert claim_id("wrong") in gap and "don't count as verified" in gap
    # A tracker reads the same places from the attempt itself.
    assert shown_places_so_far([review.attempt], projection) == shown


@pytest.mark.parametrize("content", ["{not json", "[]", '{"relations": []}', '{"claim_id": 7, "relations": []}'])
def test_a_damaged_file_of_the_club_costs_only_its_own_places(tmp_path: Path, content: str) -> None:
    IssueGateWriter(tmp_path, "club").add(judged(WRONG, RIGHT, lane="club"))
    relations = tmp_path / "out/independent_club_verification/promoted/relations"
    receipt(relations.parent.parent / "cells/cell-club/attempt-1.json", "confirmed")
    atomic_json(relations / "one.json", {"claim_id": claim_id("wrong"), "relations": [cites("src/deep.c:71-73", cell="cell-club"), 7]})
    (relations / "two.json").write_text(content, "utf-8")
    found = shown_places_so_far([tmp_path], None)
    assert texts(found[claim_id("wrong")]) == ["src/deep.c:71", "src/right.c:40"]
    assert len(found.gaps) == 2 and "two.json" in found.gaps[0] and claim_id("wrong") in found.gaps[1]


def test_a_ledger_that_can_not_be_read_is_a_gap(tmp_path: Path) -> None:
    IssueGateWriter(tmp_path, "lead").add(judged(WRONG, RIGHT))
    assert not shown_places_so_far([tmp_path], None).gaps       # there is none yet
    atomic_json(tmp_path / "out/claim_ledger/projection.json", {})
    found = shown_places_so_far([tmp_path], None)
    assert texts(found[claim_id("wrong")]) == ["src/right.c:40"] and "ledger" in found.gaps[0]


@pytest.mark.parametrize("fault", [OSError(errno.EIO, "disk"), OSError(errno.EMFILE, "files"), MemoryError()], ids=["disk", "files", "memory"])
def test_a_fault_of_the_machine_is_no_damaged_receipt(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: BaseException) -> None:
    IssueGateWriter(tmp_path, "lead").add(judged(WRONG, RIGHT))
    projection = {"cells": {VERIFIER_CELL: verifier(tmp_path, VERIFIER_CELL, "confirmed")}, "judge_verdicts": {},
                  "relations": {claim_id("wrong"): [cites("src/deep.c:71-73")]}}
    read = Path.read_bytes

    def broken(path: Path) -> bytes:
        if path.name == "attempt-1.json":
            raise fault
        return read(path)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "read_bytes", broken)
        with pytest.raises(type(fault)):
            shown_places_so_far([tmp_path], projection)
    assert texts(shown_places_so_far([tmp_path], projection)[claim_id("wrong")])[0] == "src/deep.c:71"


def test_a_run_whose_gate_recorded_no_places_has_none_to_show(tmp_path: Path) -> None:
    review = AcceptedReview(tmp_path / "2026-11-02-0001")
    review.gate(gate_record("old"))
    review.sast("old")
    root = review.publish()
    relations = {claim_id("old"): [cites("src/deep.c:71-73")]}
    atomic_json(review.attempt / "out/claim_ledger/projection.json", {"claims": review.claims, "cells": {}, "relations": relations})
    assert shown_places(root) == {} == shown_places_so_far([review.attempt], {"cells": {}, "relations": relations})


def test_a_running_review_is_read_up_to_its_last_complete_row(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    IssueGateWriter(tmp_path, "hunt").add(judged(WRONG, RIGHT, lane="hunt"))
    IssueGateWriter(tmp_path, "lead").add(judged(WRONG, RIGHT, lane="lead", name="gone"))
    files = {path.parent.name: path for path in tmp_path.rglob("*.jsonl")}
    with files["hunt"].open("a", encoding="utf-8") as stream:
        stream.write('{"issue_id": "claim-half')
    opened = Path.open

    def removed_meanwhile(path: Path, *args: Any, **options: Any):
        if path == files["lead"]:
            raise FileNotFoundError(path)
        return opened(path, *args, **options)

    monkeypatch.setattr(Path, "open", removed_meanwhile)
    assert [record.issue_id for record in rows_so_far([tmp_path, tmp_path / "no-club-yet"])] == [claim_id("wrong")]
    assert texts(shown_places_so_far([tmp_path], None)[claim_id("wrong")]) == ["src/right.c:40"]


class _HidesFiles:
    """An exception list that hides a row once every file of it is in ``files``."""

    def __init__(self, *files: str) -> None:
        self.files = {(name,) for name in files}

    def decide(self, fact: Any) -> Any:
        hidden = bool(fact.subjects) and set(fact.subjects) <= self.files
        return type("Decision", (), {"hidden": hidden, "expired": None})()


def test_an_accepted_risk_in_one_file_does_not_hide_a_row_that_also_names_another_file() -> None:
    shown = show(judged(WRONG, RIGHT))
    row = {"claim_id": "c", "title": "t", "affected_locations": locators_to_show(shown, ["src/wrong.c:3-9"]), **row_fields(shown)}
    assert row["affected_locations"] == ["src/right.c:40"] and row["other_locations"] == ["src/wrong.c:3"]
    kept = {files: bool(keep_rows(TrackerExceptions(_HidesFiles(*files)), [row], "title"))
            for files in (("src/right.c",), ("src/wrong.c",), ("src/right.c", "src/wrong.c"))}
    assert list(kept.values()) == [True, True, False]
    full = {**row, "affected_locations": ["src/right.c:40"] * MAX_ROW_LOCATIONS}
    assert keep_rows(TrackerExceptions(_HidesFiles("src/right.c", "src/wrong.c")), [full], "title")
