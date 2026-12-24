"""What a comparison counts as evidence, and what blocks it."""

from __future__ import annotations

import json
import tomllib
from fnmatch import fnmatch
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.lean.compare import record
from appsec_review.lean.compare.descriptions import CallChecks
from appsec_review.lean.compare.judge import Run, parse
from appsec_review.lean.compare.outside_calls import Outside
from appsec_review.lean.compare.run import (
    AGREED,
    DIFFERENCES,
    DIFFERS,
    OPEN,
    RUNTIME,
    Comparer,
    Comparison,
    Coverage,
    Tried,
    _Plan,
    _telling,
)
from appsec_review.lean.determination.outside import Outside as Description
from appsec_review.lean.determination.outside import Signature

RETURNS_1 = "0 ok i 1"
RETURNS_2 = "0 ok i 2"
#: Reads an indeterminate value. Only the memory build could confirm it, and these cases have none.
UNDECIDED = "0 ub uninitRead M 0"
OVERFLOW = "0 ub signedOverflow M 0"

FILL = Description.read("external:fill", Signature.of("fill", "void (i32)"), (), "returns")
BLOCKS = [("f", "a.c", 10, 0), ("f", "a.c", 11, 1), ("g", "a.c", 90, 0)]
PATHS = [[0], [1], [2]]


def run_of(text: str) -> Run:
    """The run whose last line is the last of ``text``. The lines before it are its calls and their answers."""
    *before, last = (parse(line)[1] for line in text.split("\n"))
    last.calls = [row for row in before if row.status == "call"]
    for call, answer in zip(last.calls, [row for row in before if row.status == "answer"], strict=False):
        call.answer = answer
    return last


def score(native: list[str], model: list[str], *wrong: list[str], ran: list[int] | None = None,
          outside: tuple[str, ...] = (), unrecorded: frozenset[str] = frozenset(),
          described: dict[str, CallChecks] | None = None, checks: tuple[str, ...] = (),
          saved: dict[int, str] | None = None, before: dict[int, str] | None = None,
          members: tuple[tuple[int, int], ...] = (), tables: dict[str, list[dict]] | None = None) -> Comparison:
    """Judge the cases of one function. ``wrong`` are runs of deliberately wrong models. ``checks`` is what Lean says
    about the first call of each case and the description of ``fill``. ``saved`` and ``before`` are the inputs that
    run again and their old answers. Each case answers with ``now`` and is as long as its number says. ``members`` has
    the place and size of each member of a returned structure. ``tables`` has the lines of each block."""
    cases = [SimpleNamespace(buffers=[], answers="now", line=lambda key, n, i=i: f"case {key}" + "." * i * (key == "case"))
             for i in range(len(native))]
    module = SimpleNamespace(name="M")
    result = Comparison(("a.c", "f"), described=described or {})
    project = SimpleNamespace(registers=lambda unit, symbol: SimpleNamespace(result=SimpleNamespace(ranges=members)), units={})
    library = SimpleNamespace(
        module=lambda key: module, replaced=lambda key: frozenset(), contracts=lambda key: set(), project=project, canonical=lambda key: key,
        closure=lambda key: [key, ("a.c", "g")], translated=lambda key: SimpleNamespace(through=()), callees=lambda key: [],
    )
    plan = _Plan(result, SimpleNamespace(unit="a.c", symbol="f"), module, cases, [(f"wrong {k}", module) for k in range(len(wrong))], library,
                 outside=tuple(Outside(name, name, "i", "i") for name in outside), unrecorded=unrecorded, saved=saved or {}, answered_before=before or {})
    comparer = Comparer(library, None, None, None, Path(), (FILL,))  # type: ignore[arg-type]
    here = {f"0.{i}.{k}": run_of(line) for k, runs in enumerate((model, *wrong)) for i, line in enumerate(runs)}
    there = {f"0.{i}": run_of(line) for i, line in enumerate(native)}
    for run in here.values() if checks else ():
        run.calls[0].checks = list(checks)
    taken = {f"0.{i}": p for i, p in enumerate(ran or [0] * len(native))}
    comparer.score(0, plan, there, here, lambda site: None, (set(), set()), {}, Coverage(BLOCKS, PATHS, taken, again=[[]] * 3, tables=tables or {}))
    return result


def test_agreement_and_a_caught_wrong_model_are_evidence() -> None:
    result = score([RETURNS_1], [RETURNS_1], [RETURNS_2])
    assert result.tested
    assert record.tested_evidence(result).passed
    assert (result.covered, result.regions, result.lines_missed) == (1, 2, [11])


def test_the_evidence_names_the_lines_that_agreed_inputs_reached() -> None:
    def block(*lines: tuple[str, int]) -> dict:
        return {"kind": "code", "lines": [list(x) for x in lines], "call": None}

    table = [block(("/target/src/a.c", 10), ("/usr/include/x.h", 3)), block(("/target/src/a.c", 11), ("/target/b.h", 2))]
    result = score([RETURNS_1, RETURNS_1, UNDECIDED], [RETURNS_1, RETURNS_2, UNDECIDED], ran=[0, 1, 1], tables={"f": table})
    evidence = record.tested_evidence(result)
    assert [(row.source_path, row.reached, row.not_reached) for row in evidence.places or ()] == [
        ("b.h", (), (2,)), ("src/a.c", (10,), (11,))]
    assert (evidence.agreed, evidence.returned) == (1, 1)


@pytest.mark.parametrize(("places", "known"), [
    (None, None), ([("/usr/include/x.h", (1,), ())], ()), ([("/target/a.c", tuple(range(1, 40_000)), ())], None),
], ids=["nobody looked", "library code", "too many lines"])
def test_an_incomplete_list_of_lines_is_no_list(places: list | None, known: tuple | None) -> None:
    assert record.tested_evidence(Comparison(("a.c", "f"), places=places)).places == known


def test_only_the_members_of_a_returned_structure_are_compared() -> None:
    result = score(["0 ok h 07aa01bb"] * 2, ["0 ok h 07??01??", "0 ok h 07??02??"], members=((0, 1), (2, 1)))
    assert (result.values, [why for _, why in result.mismatches]) == (1, ["result byte 2 is 02 in the model, 01 in native"])


def test_the_evidence_names_the_functions_whose_answers_were_recorded() -> None:
    result = score([RETURNS_1], [RETURNS_1], [RETURNS_2])
    result.recorded.update({"send": 3, "print": 2, "clock": 1})
    result.described = {"external:send": CallChecks("send"), "external:print": CallChecks("print"),
                        "external:print/ab": CallChecks("print")}
    rows = record.tested_evidence(result).replaced
    assert [(row.symbol, row.assumption_id, row.recorded, row.chosen) for row in rows] == [
        ("clock", None, 1, 0), ("print", None, 2, 0), ("send", "external:send", 3, 0)]
    assert [row.assumption_ids for row in rows] == [(), ("external:print", "external:print/ab"), ()]


def test_the_evidence_tells_chosen_answers_from_recorded_ones() -> None:
    result = score([RETURNS_1], [RETURNS_1], [RETURNS_2])
    result.chosen.update({"send": 3})
    result.described = {"external:send": CallChecks("send", not_run="calls send, which no run may call")}
    rows = record.tested_evidence(result).replaced
    assert [(row.symbol, row.assumption_id, row.recorded, row.chosen) for row in rows] == [("send", "external:send", 0, 3)]


def test_the_evidence_says_what_no_chosen_answer_may_have_done() -> None:
    result = score([RETURNS_1], [RETURNS_1], [RETURNS_2])
    result.chosen.update({"send": 3})
    result.recorded.update({"clock": 1})
    result.described = {"external:send": CallChecks("send"), "external:send/ab": CallChecks("send"),
                        "external:clock": CallChecks("clock")}
    result.untried = {"external:send": ("changes ptr(ptr(arg1)), 4",), "external:send/ab": ("throws",), "external:clock": ("throws",)}
    rows = record.tested_evidence(result).replaced
    assert [(row.symbol, row.assumption_ids, row.untried) for row in rows] == [
        ("clock", (), ()), ("send", ("external:send", "external:send/ab"), ("changes ptr(ptr(arg1)), 4", "throws"))]


@pytest.mark.parametrize("why", ["", "calls send, which no run may call"], ids=["another function", "not run"])
def test_a_check_that_does_not_count_is_not_in_the_transcript_either(why: str) -> None:
    """Lean checks a call against each description that fits it, also for the other functions of the group."""
    native = "0 call fill i> i 1\n0 answer fill i> r 0 0 0 0 0\n0 ok i 1"
    model = "0 call fill i> i 1\n0 ok i 1"
    described = {"external:fill": CallChecks("fill", not_run=why)} if why else {}
    result = score([native], [model], described=described, checks=("0 kept",))
    assert [(c.checked, c.not_run) for c in result.described.values()] == ([(0, why)] if why else [])
    assert "kept" not in result.transcript
    seen = score([native], [model], described={"external:fill": CallChecks("fill")}, checks=("0 kept",))
    assert seen.described["external:fill"].checked == 1 and '"calls":[["external:fill",0,"kept","",""]]' in seen.transcript


def test_one_mismatch_blocks_the_function() -> None:
    result = score([RETURNS_1, RETURNS_1], [RETURNS_1, RETURNS_2], [RETURNS_2, RETURNS_2])
    assert not result.tested
    evidence = record.tested_evidence(result)
    assert (evidence.agreed, evidence.disagreed, evidence.passed) == (1, 1, False)
    assert record.shortfall(result, evidence).startswith("1 of 2 inputs disagree")


@pytest.mark.parametrize(("native", "model", "before", "result", "why"), [
    (RETURNS_1, RETURNS_1, "now", AGREED, ""),
    (RETURNS_1, RETURNS_2, "now", DIFFERS, "result"),
    (RETURNS_1, RETURNS_1, "then", OPEN, "functions outside the model answered differently"),
    (RETURNS_1, RETURNS_2, "then", DIFFERS, "result"),
    (RETURNS_1, UNDECIDED, "now", OPEN, "indeterminate"),
], ids=["agrees", "differs", "other answers", "differs with other answers", "undecided"])
def test_a_saved_input_says_how_it_came_out(native: str, model: str, before: str, result: str, why: str) -> None:
    found = score([RETURNS_1, native], [RETURNS_1, model], saved={1: "old"}, before={1: before}, ran=[0, 2])
    tried = found.repeated["old"]
    assert (tried.case, tried.result) == ("old", result)
    assert why in tried.why
    assert tried.sure == tried.possible == {("a.c", "f"), ("a.c", "g")}
    assert found.cases == 2 and json.loads(found.transcript.split("\n")[2])["again"]


def test_the_smallest_input_that_differs_is_kept_with_the_functions_that_ran() -> None:
    result = score([RETURNS_1] * 4, [RETURNS_1, RETURNS_2, RETURNS_2, RETURNS_2], ran=[0, 2, 2, 2])
    kept, = result.differences
    assert (kept.case, kept.result) == ("case case.", DIFFERS)
    assert kept.sure == {("a.c", "f"), ("a.c", "g")}
    assert score([RETURNS_1], [RETURNS_1]).differences == []


def test_each_way_through_the_code_keeps_its_own_smallest_difference() -> None:
    """A second fault of the same function would otherwise be forgotten with the first one."""
    result = score([RETURNS_1] * 5, [RETURNS_1, RETURNS_2, RETURNS_2, RETURNS_2, RETURNS_2], ran=[0, 2, 1, 2, 0])
    assert [(x.case, x.sure) for x in result.differences] == [
        ("case case.", {("a.c", "f"), ("a.c", "g")}), ("case case..", {("a.c", "f")}), ("case case....", {("a.c", "f")})]


def test_only_a_few_differences_are_kept_but_one_of_each_kind() -> None:
    found = [Tried("x" * n, DIFFERS, f"result: {n} and {n + 1}") for n in range(DIFFERENCES + 3, 0, -1)]
    other = Tried("y" * 99, DIFFERS, "memory differs")
    kept = _telling([*found, other])
    assert len(kept) == DIFFERENCES
    assert [len(x.case) for x in kept] == [1, 99, 2, 3, 4]


def test_a_saved_input_that_differs_again_is_no_second_difference() -> None:
    assert score([RETURNS_1], [RETURNS_2], saved={0: "case case"}).differences == []
    # With other answers from outside the model, it is another input than the saved one.
    assert score([RETURNS_1], [RETURNS_2], saved={0: "old"}).differences


def test_agreement_without_a_wrong_model_is_no_evidence() -> None:
    result = score([RETURNS_1], [RETURNS_1])
    assert not result.tested
    assert record.shortfall(result, record.tested_evidence(result)) == "no deliberately wrong model is available for this function"


def test_a_wrong_model_that_no_input_tells_apart_is_not_counted_as_caught() -> None:
    result = score([RETURNS_1], [RETURNS_1], [RETURNS_1])
    assert not result.tested
    evidence = record.tested_evidence(result)
    assert (evidence.negative_controls, evidence.unexercised_controls) == (0, ("wrong 0",))
    assert "no input told any of 1" in record.shortfall(result, evidence)


def test_inconclusive_cases_are_no_agreement_and_add_no_coverage() -> None:
    result = score([RETURNS_1, RETURNS_1], [RETURNS_1, UNDECIDED], [RETURNS_2, RETURNS_2], ran=[0, 1])
    evidence = record.tested_evidence(result)
    assert (evidence.compared, evidence.agreed) == (1, 1)
    assert [(row.error_kind, row.cases) for row in evidence.inconclusive] == [("uninitialized_read", 1)]
    # The second case ran the block at line 11, but nothing was learned from it.
    assert (result.covered, result.lines_missed) == (1, [11])


def test_only_inconclusive_cases_are_no_evidence() -> None:
    result = score([RETURNS_1], [UNDECIDED], [RETURNS_2])
    assert not result.tested
    assert record.shortfall(result, record.tested_evidence(result)) == "none of the 1 inputs could be compared"


def test_a_wrong_model_that_an_undecided_case_hides_is_not_caught() -> None:
    """A case that decides nothing about the model cannot show that the comparison would notice an error."""
    result = score([RETURNS_1, RETURNS_1], [RETURNS_1, UNDECIDED], [RETURNS_1, RETURNS_2])
    assert not result.tested
    assert [c.unseen for c in result.controls] == [True]


def test_a_wrong_model_that_differs_only_where_nothing_was_judged_is_listed_as_such() -> None:
    result = score([RETURNS_1] * 3, [RETURNS_1, RETURNS_1, UNDECIDED], [RETURNS_1, RETURNS_1, RETURNS_2])
    evidence = record.tested_evidence(result)
    assert (evidence.negative_controls, evidence.unexercised_controls, evidence.unjudged_controls) == (0, (), ("wrong 0",))
    assert "no input that could be judged told any of 1" in record.shortfall(result, evidence)


def test_too_many_inconclusive_inputs_are_named_as_the_reason() -> None:
    result = score([RETURNS_1] * 3, [RETURNS_1, UNDECIDED, UNDECIDED], [RETURNS_2] * 3)
    evidence = record.tested_evidence(result)
    assert not evidence.passed and evidence.negative_controls_detected == 1
    assert record.shortfall(result, evidence) == "only 1 of the 3 inputs could be judged, and 2 could not"


CALL = "0 call look i>i i 7"


@pytest.mark.parametrize(("answers", "recorded"), [(1, {"look": 1, "atof": 0}), (0, {"look": 0, "atof": 0})])
def test_a_function_that_no_agreed_input_called_is_listed_without_an_answer(
    answers: int, recorded: dict[str, int]
) -> None:
    """The first input makes the call. If the call has no answer, the function agrees only where it returns early."""
    answered = f"{CALL}\n0 answer look i>i r 1 i 1 0 0 0 0\n{RETURNS_1}"
    native = [answered if answers else f"{CALL}\n0 unanswered look", RETURNS_1, RETURNS_1]
    model = [f"{CALL}\n{RETURNS_1}" if answers else f"{CALL}\n0 aborted unanswered", RETURNS_1, RETURNS_1]
    result = score(native, model, [RETURNS_2] * 3, outside=("look",), unrecorded=frozenset({"atof"}))
    evidence = record.tested_evidence(result)
    assert evidence.passed and evidence.agreed == 2 + answers
    assert {row.symbol: row.recorded for row in evidence.replaced} == recorded


@pytest.mark.parametrize("wrong", [OVERFLOW, RETURNS_2], ids=["error", "value"])
def test_a_wrong_model_is_caught_by_one_case(wrong: str) -> None:
    result = score([RETURNS_1, RETURNS_1], [RETURNS_1, RETURNS_1], [RETURNS_1, wrong])
    assert [(c.differs, c.detected) for c in result.controls] == [(True, True)]


def test_the_transcript_names_every_case() -> None:
    result = score([RETURNS_1, RETURNS_1], [RETURNS_1, UNDECIDED], [RETURNS_2, RETURNS_2])
    rows = [json.loads(line) for line in result.transcript.splitlines()]
    assert [row["result"] for row in rows if "result" in row] == ["value", "inconclusive"]


def test_an_installed_package_has_every_native_file() -> None:
    root = Path(__file__).parents[3]
    known = tomllib.loads((root / "pyproject.toml").read_text())["tool"]["setuptools"]["package-data"]
    patterns = known["appsec_review.lean.compare"]
    assert [f for f in RUNTIME if not any(fnmatch(f, p) for p in patterns)] == []
