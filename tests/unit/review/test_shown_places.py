"""Reports and trackers show the place that was verified or judged, not merely the one that the finder named first."""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from appsec_review.review.issue_gate import EVIDENCE, FINDER, RATING
from appsec_review.review.issue_stream import (
    REACHABILITY_STATES, IssueGateWriter, IssueRecord, Rating, rows_so_far,
)
from appsec_review.review.risk_exceptions import MAX_ROW_LOCATIONS, TrackerExceptions, keep_rows
from appsec_review.review.shown_places import (
    NOTES, VERIFIED, ShownPlaces, cited_places, dicts_to_show, excerpt_order, locators_to_show, places_to_show, row_fields,
    shown_places, shown_places_so_far, symbols_to_show,
)
from appsec_review.storage import atomic_json
from tests.issue_stream_support import (
    EXPLOITED, FILE_NOT_BUILT, NOT_REACHABLE, REACHABLE, AcceptedReview, claim_id, gate_record,
)

VERIFIER_CELL, FINDER_CELL = "cell-verifier", "cell-finder"
CELLS = {VERIFIER_CELL: [{"role": "independent_verifier"}], FINDER_CELL: [{"role": "red_discovery"}]}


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


def show(record: IssueRecord | None, *relations: dict[str, Any]) -> ShownPlaces:
    return places_to_show(record, cited_places(relations, {VERIFIER_CELL}))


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
    assert texts(show(judged(RIGHT), cites("src/deep.c:71-73", cell="", provenance="adjudication_judge")))[0] == "src/deep.c:71"


def test_a_place_that_was_ruled_out_but_verified_keeps_its_note_and_is_listed_once() -> None:
    shown = show(judged(WRONG, RIGHT), cites("src/wrong.c:5-6"))
    assert texts(shown) == ["src/wrong.c:5", "src/right.c:40"]
    assert shown.places[0].note == NOTES["set_aside_by_model"] and not shown.ruled_out and shown.first_reported_at is None
    assert len(shown.remarks()) == 1


def test_the_line_of_the_rating_is_shown_instead_of_the_start_of_the_function() -> None:
    both = at("src/wrong.c", 3, "wrong", "reachable", FINDER, RATING)
    shown = show(judged(both, lines=("src/wrong.c:8",)))
    assert texts(shown) == ["src/wrong.c:8"] and shown.first_reported_at is None and not shown.remarks()


def test_places_from_the_evidence_come_last_and_those_without_a_path_not_at_all() -> None:
    evidence = at("src/caller.c", 90, "caller", "unknown", EVIDENCE)
    nowhere = at(None, None, "", "unknown", RATING)
    shown = show(judged(evidence, nowhere, at("src/wrong.c", 3, "wrong"), RIGHT))
    assert texts(shown) == ["src/right.c:40", "src/wrong.c:3", "src/caller.c:90"]
    assert texts(show(judged(nowhere))) == ["src/wrong.c:3"]     # only the finder's is left


def test_a_held_issue_shows_no_place_and_an_exploited_one_all_of_them_with_their_notes() -> None:
    unbuilt = at("src/wrong.c", 3, "wrong", "file_not_built")
    held = show(judged(unbuilt, reachability=FILE_NOT_BUILT))
    assert not held.places and [place.at for place in held.ruled_out] == ["src/wrong.c:3"]
    assert locators_to_show(held, ["src/wrong.c:3-9"]) == ["src/wrong.c:3-9"]     # the reader keeps the finder's
    assert symbols_to_show(held, ["wrong"]) == ["wrong"]
    assert held.remarks() == [f"Set aside for this issue: src/wrong.c:3 ({NOTES['file_not_built']})."]
    record = judged(unbuilt, rating=EXPLOITED)
    assert record.goes_on
    exploited = show(record)
    assert texts(exploited) == ["src/wrong.c:3"] and not exploited.ruled_out
    assert exploited.remarks() == [f"src/wrong.c:3: {NOTES['file_not_built']}."]


def test_every_state_that_rules_a_place_out_has_a_text_that_claims_nothing_about_the_code() -> None:
    assert NOTES.keys() == {state for state, then in REACHABILITY_STATES.items() if then != "goes_on"}
    for state in NOTES:
        [remark] = show(judged(at("src/wrong.c", 3, "wrong", state), RIGHT)).remarks()
        assert remark == f"First reported at src/wrong.c:3. Set aside for this issue: {NOTES[state]}."
        assert not any(word in remark.lower() for word in ("vulnerab", "defect", "exploit", "affected", "safe"))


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
    atomic_json(ledger, {"claims": review.claims, "cells": CELLS, "relations": {
        claim_id("wrong"): [cites("src/deep.c:71-73"), cites("src/finder.c:1-2", cell=FINDER_CELL)]}})
    atomic_json(review.attempt / "out/independent_club_verification/promoted/relations/one.json", {
        "claim_id": claim_id("club_one"), "relations": [cites("src/club.c:12-13", cell="cell-of-the-club")]})
    shown = shown_places(root)
    assert {name: texts(shown[claim_id(name)]) for name in ("wrong", "plain", "club_one")} == {
        "wrong": ["src/deep.c:71", "src/right.c:40"], "plain": ["src/plain.c:3"], "club_one": ["src/club.c:12", "src/right.c:40"]}
    # A tracker reads the same places from the attempt itself.
    assert shown_places_so_far([review.attempt], {"cells": CELLS, "relations": {}})[claim_id("club_one")] == shown[claim_id("club_one")]


def test_a_run_whose_gate_recorded_no_places_has_none_to_show(tmp_path: Path) -> None:
    review = AcceptedReview(tmp_path / "2026-11-02-0001")
    review.gate(gate_record("old"))
    review.sast("old")
    root = review.publish()
    relations = {claim_id("old"): [cites("src/deep.c:71-73")]}
    atomic_json(review.attempt / "out/claim_ledger/projection.json", {"claims": review.claims, "cells": CELLS, "relations": relations})
    assert shown_places(root) == {} == shown_places_so_far([review.attempt], {"cells": CELLS, "relations": relations})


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
