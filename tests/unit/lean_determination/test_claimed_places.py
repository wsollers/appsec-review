"""A refutation needs a comparison that ran the claimed code."""
from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import check_determination, refutation_obstacles
from appsec_review.lean.determination.dependencies import DecisionState
from appsec_review.lean.determination.identity import SourceLocation
from appsec_review.lean.determination.inventory import CodeLines
from appsec_review.lean.determination.model import ComparedPlaces, ProvenEvidence
from appsec_review.lean.determination.result import ClaimedLines, ComparedLines
from appsec_review.lean.determination.upkeep import UpkeepAction

from .examples import FUNCTIONS, PATH, Target, claim, closed, confirmed, freeze, function, refuted, sha, tool
from .runs import Decided, make_run
from .test_acceptance import case, reopened
from .test_decision_report import decisions, page
from .test_upkeep import decided as decided_round
from .test_upkeep import planned

R = V.UndecidedReason
OWN = tuple(range(11, 21))
HEADER = "src/packet.h"


def ran(reached: tuple[int, ...], missed: tuple[int, ...] = (), path: str = PATH, *more: ComparedPlaces) -> dict[str, Any]:
    """``parse``, on lines 11 to 20, with the lines that agreed inputs reached and those that they left out."""
    return {"places": (ComparedPlaces(path, reached, missed), *more)}


def at(first: int | None, last: int | None = None, function: str | None = "parse", path: str = PATH) -> SourceLocation:
    return SourceLocation(path, first, last, None, function, None)


def lines(first: int, last: int | None = None, path: str = PATH) -> CodeLines:
    return CodeLines(path, first, last or first)


def stopped(target: Target, place: SourceLocation, function_id: str = "parse") -> str | None:
    """Why no refutation is possible, or None after a refutation passed its check."""
    row = claim(target, locations=(place,))
    proposition = freeze(target, row, function_id=function_id)
    state = target.checked(row, proposition)
    found = refutation_obstacles(row, proposition, state)
    problems = check_determination(refuted(target, row, proposition), row, proposition, state)
    assert bool(found) is bool(problems)
    if not found:
        return None
    (one,) = found
    assert (one.reason, one.subject, one.text in problems) == (R.CLAIMED_PLACE_NOT_COMPARED, function_id, True)
    return one.text


NOBODY = "no agreed input of the comparison of parse ran "
PARTLY = "the agreed inputs of the comparison of parse ran only a part of "


@pytest.mark.parametrize("place, recorded, problem", [
    (at(14), ran((11, 13, 14), (15,)), None),
    (at(14), ran((11, 13, 15), (14,)), NOBODY + f"{PATH}:14"),
    (at(14), ran((11, 13, 14), (14,)), PARTLY + f"{PATH}:14"),
    (at(14), ran((11, 13, 14, 15), (13, 15)), None),
    (at(14), {"places": None}, "nothing shows which lines of parse its comparison ran"),
    (at(14, 18), ran((11, 14, 16), (19,)), None),
    (at(14, 18), ran((11, 14), (16, 18, 19)), NOBODY + f"{PATH}:16-18"),
    (at(13, 18), ran((11, 13, 14, 16), (13, 14, 18, 19)), NOBODY + f"{PATH}:18, and {PARTLY}{PATH}:13-14"),
    (at(11, 14), ran((11, 13, 14), (11,)), PARTLY + f"{PATH}:11"),
    (at(14), ran((11, 13, 15)), f"the comparison of parse recorded no code at {PATH}:14"),
    (at(None), ran((11, 13, 14)), None),
    (at(None), ran((11, 13), (14, 17), PATH, ComparedPlaces(HEADER, (), (3,))),
     "the claim is about all of parse, but " + NOBODY + f"{PATH}:14-17, {HEADER}:3"),
    (at(None), ran((11, 13, 14), (13,)), "the claim is about all of parse, but " + PARTLY + f"{PATH}:13"),
    (at(None), ran((11, 13), (13, 14)), f"the claim is about all of parse, but {NOBODY}{PATH}:14, and {PARTLY}{PATH}:13"),
    (at(11), ran((11, 13, 14)), None),
    (at(11), ran((11, 13, 14), (13,)), "the claim is about all of parse, but " + PARTLY + f"{PATH}:13"),
    (at(11), ran((11, 13), (14,)), "the claim is about all of parse, but " + NOBODY + f"{PATH}:14"),
    (at(12), ran((11, 13), (14,)), "the claim is about all of parse, but " + NOBODY + f"{PATH}:14"),
    (at(90), ran((11, 13), (14,)), "the claim is about all of parse, but " + NOBODY + f"{PATH}:14"),
    (at(14), ran((3,), (), HEADER), f"the comparison of parse recorded no code at {PATH}:14"),
    (at(None), {"places": ()}, "the comparison of parse recorded no code that it ran"),
], ids=["ran", "never-ran", "ran-partly", "partly-elsewhere", "nobody-recorded", "range", "range-partly-missed", "range-both",
        "first-line-partly", "no-code", "whole-function", "whole-function-missed", "whole-function-partly", "whole-function-both",
        "header", "header-partly", "header-missed", "before-the-code", "found-by-name", "code-elsewhere-only", "no-target-code"])
def test_the_claimed_code_has_to_run_in_the_comparison(place: SourceLocation, recorded: dict[str, Any],
                                                        problem: str | None) -> None:
    assert stopped(Target(reached=(("parse", recorded),)), place) == problem


def test_a_function_on_one_line_has_to_run_all_its_code() -> None:
    short = function("parse", 11, "parse", ("read_u16",), end_line=11)
    whole, part, partly = (
        Target(functions=(*Target().functions[:1], short, *Target().functions[2:]), reached=(("parse", row),))
        for row in (ran((11,)), ran((11,), (30,)), ran((11,), (11,))))
    assert stopped(whole, at(11)) is None
    assert stopped(part, at(11)) == f"the claim is about all of parse, but {NOBODY}{PATH}:30"
    assert stopped(partly, at(11)) == f"the claim is about all of parse, but {PARTLY}{PATH}:11"


@pytest.mark.parametrize("recorded, line, never", [
    (ran((11, 12, 13, 16), (14, 15)), 14, True),
    (ran((11, 12, 13, 14, 15), (14,)), 14, False),
], ids=["free(p); on its own line", "if (p) { free(p); r = x > 5 ? 1 : 2; } and if (p && x > 5) r = 1;"])
def test_a_wrong_model_of_code_that_never_ran_refutes_nothing(recorded: dict[str, Any], line: int, never: bool) -> None:
    """The lines come from real comparisons, moved to 11. ``p`` was always null, and the models had ``5 <= x``."""
    target = Target(reached=(("parse", recorded),))
    for place, about in ((at(line), ""), (at(None), "the claim is about all of parse, but ")):
        found = stopped(target, place)
        assert found is not None and found.startswith(about + (NOBODY if never else PARTLY)), found


@pytest.mark.parametrize("missed", [None, "parse", "parse_b"])
def test_every_compiled_definition_at_the_place_has_to_run(missed: str | None) -> None:
    both = Target().changed("two", function("parse", 11, "parse", ("parse_b", "read_u16")), function("parse_b", 11, "other"),
                            scope=("parse", "read_u16", "parse_b"), reached=((missed, ran((13,), (14,))),) if missed else ())
    row = claim(both, locations=(at(14, function=None),))
    proposition = freeze(both, row)
    assert [item.subject for item in refutation_obstacles(row, proposition, both.checked(row, proposition))] == (
        [missed] if missed else [])


OLD = {"parse": ran((11, 13, 14), (16,), PATH, ComparedPlaces(HEADER, (3,), (4,)))}


@pytest.mark.parametrize("edited, recorded, problem", [
    ({}, {}, None),
    ({}, ran((11, 13), (14,)), NOBODY + f"{PATH}:54"),
    ({}, {"written_at": None}, "nothing shows which lines of parse its comparison ran"),
    ({"source_text_sha256": sha("with a comment")}, {}, "nothing shows which lines of parse its comparison ran"),
    ({"source_text_sha256": None}, {}, "nothing shows which lines of parse its comparison ran"),
], ids=["moved", "moved-and-never-ran", "no-place-recorded", "other-text", "unknown-text"])
def test_recorded_lines_move_with_the_function(edited: dict[str, Any], recorded: dict[str, Any], problem: str | None) -> None:
    before = Target(reached=(("parse", {**OLD["parse"], **recorded}),))
    now = before.changed("two", function("parse", 51, "parse", ("read_u16",), **edited), reached=())
    assert now.state.correspondences["parse"] == before.state.correspondences["parse"], "the comparison was kept"
    assert stopped(now, at(54)) == problem


def test_recorded_lines_outside_a_moved_function_are_on_no_known_line() -> None:
    other = CodeLines(HEADER, 3, 4)
    before = Target(reached=(("parse", OLD["parse"]),)).changed("one", function(
        "parse", 11, "parse", ("read_u16",), code_elsewhere=(other,)))
    now = before.changed("two", function("parse", 51, "parse", ("read_u16",), code_elsewhere=(other,)))
    assert stopped(before, at(3, None, None, HEADER)) is None
    assert stopped(now, at(3, None, None, HEADER)) == (
        "the comparison of parse was made in an earlier snapshot, and nothing shows whether it ran the code that is now "
        f"at {HEADER}:3")
    row = claim(now, locations=(at(54),))
    result = closed(refuted(now, row, freeze(now, row)))
    assert next(item.lines for item in result.correspondence if item.function_id == "parse") == ComparedLines(
        (lines(56),), (), (HEADER,), None)


def decided(target: Target, *places: SourceLocation) -> tuple[Any, ...]:
    row = claim(target, locations=places)
    proposition = freeze(target, row)
    state: DecisionState = target.checked(row, proposition)
    return row, proposition, state


def test_a_refutation_names_the_code_that_its_comparisons_left_out() -> None:
    target = Target(reached=(("parse", {**ran((11, 13, 14, 15, 18), (17, 18, 19)), "returned": 40}),
                             ("read_u16", {**ran((1, 2), (4, 8)), "returned": 0})))
    row, proposition, state = decided(target, at(13, 16))
    result = closed(refuted(target, row, proposition))
    assert check_determination(result, row, proposition, state) == ()
    assert {item.function_id: item.lines for item in result.correspondence} == {
        "parse": ComparedLines((lines(17), lines(19)), (lines(18),), (), 40),
        "read_u16": ComparedLines((lines(4, 8),), (), (), 0)}
    assert result.claimed_lines == ClaimedLines((lines(16),))
    for changed in ({"claimed_lines": None}, {"correspondence": tuple(replace(item, lines=None) for item in result.correspondence)}):
        assert check_determination(replace(result, **changed), row, proposition, state) != ()

    text = page(decisions(make_run(target, (row,), (Decided(target, (result,), (proposition,)),))))
    for part in (f"recorded no code at `{PATH}:16`",
                 f"`parse`: never run: `{PATH}:17`, `{PATH}:19`; only partly run: `{PATH}:18`.",
                 f"`read_u16`: never run: `{PATH}:4-8`; it never returned.",
                 "recorded no code on some of the claimed lines"):
        assert part in text, part


def test_nothing_is_said_about_a_comparison_that_ran_everything() -> None:
    target, row, proposition, state = case()
    result = closed(refuted(target, row, proposition))
    assert result.claimed_lines is None and "claimed_lines" not in result.to_dict()
    assert {item.lines for item in result.correspondence} == {ComparedLines((), (), (), None)}
    text = page(decisions(make_run(target, (row,), (Decided(target, (result,), (proposition,)),))))
    assert "Code that the comparison did not run" not in text and "recorded no code" not in text


def test_code_that_never_ran_can_still_be_confirmed_or_left_undecided() -> None:
    target = Target(reached=(("parse", ran((11, 13), (14,))),))
    row, proposition, state = decided(target, at(14))
    result = confirmed(target, row, proposition)
    assert check_determination(closed(result), row, proposition, state) == ()
    left = reopened(result, R.CLAIMED_PLACE_NOT_COMPARED, "parse", counterexample=None, claimed_lines=None)
    assert not any("claimed_place" in text or "obstacle" in text for text in check_determination(left, row, proposition, state))
    for subject, known in (("read_u16", state), ("parse", decided(Target(), at(14))[2])):
        assert check_determination(replace(left, undecided_subject=subject), row, proposition, known) != ()


def test_a_proven_model_needs_no_comparison_that_ran_the_code() -> None:
    row, proposition, state = decided(Target(reached=(("parse", ran((11, 13), (14,))),)), at(14))
    assert [found.reason for found in refutation_obstacles(row, proposition, state)] == [R.CLAIMED_PLACE_NOT_COMPARED]
    record = replace(state.correspondences["parse"], level=V.CorrespondenceLevel.PROVEN,
                     proven=ProvenEvidence("Parse.same", (), tool("lean"), sha("log")))
    known = replace(state, correspondences={**state.correspondences, "parse": closed(record)})
    assert refutation_obstacles(row, proposition, known) == ()


def test_an_earlier_refutation_is_kept_only_if_its_comparison_ran_the_claimed_code() -> None:
    """Records from before the lines were saved don't show it, so what rests on them is decided again."""
    for reached, kept in (((), True), ((("parse", {"places": None}),), False), ((("parse", ran((11, 13), (14,))),), False),
                          ((("parse", ran((11, 13, 14), (14,))),), False)):
        one = Target(reached=reached)
        row = planned(decided_round(one), one.changed("two")).claims[0]
        assert (row.decision.action is UpkeepAction.KEEP, row.result is not None) == (kept, kept), reached


def test_a_refutation_is_kept_when_its_function_only_moved() -> None:
    one = Target()
    moved = replace(next(row for row in FUNCTIONS if row.linkage_name == "parse"), start_line=211, end_line=220)
    row = planned(decided_round(one), one.changed("two", moved)).claims[0]
    assert row.decision.action is UpkeepAction.KEEP and row.result is not None and row.result.claimed_lines is None


@pytest.mark.parametrize("wrong", [
    {"claimed_lines": ClaimedLines(())}, {"claimed_lines": ClaimedLines((lines(15), lines(13)))},
    {"claimed_lines": ClaimedLines((lines(15), lines(15)))}])
def test_malformed_line_lists_are_refused(wrong: dict[str, Any]) -> None:
    target, row, proposition, _ = case()
    result = refuted(target, row, proposition)
    with pytest.raises(ValueError):
        type(result).from_mapping(replace(result, **wrong).to_dict())
    with pytest.raises(ValueError, match="only a refutation"):
        lost = replace(confirmed(target, row, proposition), claimed_lines=ClaimedLines((lines(15),)))
        type(result).from_mapping(lost.to_dict())
