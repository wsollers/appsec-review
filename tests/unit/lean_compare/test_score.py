"""What a comparison counts as evidence, and what blocks it."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.lean.compare import record
from appsec_review.lean.compare.descriptions import CallChecks
from appsec_review.lean.compare.judge import parse
from appsec_review.lean.compare.run import Comparer, Comparison, Coverage, _Plan

RETURNS_1 = "0 ok i 1"
RETURNS_2 = "0 ok i 2"
#: Reads an indeterminate value. Only the memory build could confirm it, and these cases have none.
UNDECIDED = "0 ub uninitRead M 0"
OVERFLOW = "0 ub signedOverflow M 0"

BLOCKS = [("f", "a.c", 10), ("f", "a.c", 11), ("g", "a.c", 90)]
PATHS = [[0], [1], [2]]


def score(native: list[str], model: list[str], *wrong: list[str], ran: list[int] | None = None) -> Comparison:
    """Judge the cases of one function. ``wrong`` are runs of deliberately wrong models."""
    cases = [SimpleNamespace(buffers=[], line=lambda key, n: f"case {key}") for _ in native]
    module = SimpleNamespace(name="M")
    result = Comparison(("a.c", "f"))
    project = SimpleNamespace(registers=lambda unit, symbol: SimpleNamespace(result=None))
    library = SimpleNamespace(replaced=lambda key: frozenset(), contracts=lambda key: set(), project=project)
    plan = _Plan(result, SimpleNamespace(unit="a.c", symbol="f"), module, cases, [(f"wrong {k}", module) for k in range(len(wrong))], library)
    comparer = Comparer(library, None, None, None, Path())  # type: ignore[arg-type]
    here = {f"0.{i}.{k}": parse(line)[1] for k, runs in enumerate((model, *wrong)) for i, line in enumerate(runs)}
    there = {f"0.{i}": parse(line)[1] for i, line in enumerate(native)}
    taken = {f"0.{i}": p for i, p in enumerate(ran or [0] * len(native))}
    comparer.score(0, plan, there, here, lambda site: None, (set(), set()), {}, Coverage(BLOCKS, PATHS, taken))
    return result


def test_agreement_and_a_caught_wrong_model_are_evidence() -> None:
    result = score([RETURNS_1], [RETURNS_1], [RETURNS_2])
    assert result.tested
    assert record.tested_evidence(result).passed
    assert (result.covered, result.regions, result.lines_missed) == (1, 2, [11])


def test_the_evidence_names_the_functions_whose_answers_were_recorded() -> None:
    result = score([RETURNS_1], [RETURNS_1], [RETURNS_2])
    result.recorded.update({"send": 3, "print": 2, "clock": 1})
    result.described = {"external:send": CallChecks("send"), "external:print": CallChecks("print"),
                        "external:print/ab": CallChecks("print")}
    rows = record.tested_evidence(result).replaced
    assert [(row.symbol, row.assumption_id, row.recorded, row.chosen) for row in rows] == [
        ("clock", None, 1, 0), ("print", None, 2, 0), ("send", "external:send", 3, 0)]


def test_the_evidence_tells_chosen_answers_from_recorded_ones() -> None:
    result = score([RETURNS_1], [RETURNS_1], [RETURNS_2])
    result.chosen.update({"send": 3})
    result.described = {"external:send": CallChecks("send", not_run="calls send, which no run may call")}
    rows = record.tested_evidence(result).replaced
    assert [(row.symbol, row.assumption_id, row.recorded, row.chosen) for row in rows] == [("send", "external:send", 0, 3)]


def test_one_mismatch_blocks_the_function() -> None:
    result = score([RETURNS_1, RETURNS_1], [RETURNS_1, RETURNS_2], [RETURNS_2, RETURNS_2])
    assert not result.tested
    evidence = record.tested_evidence(result)
    assert (evidence.agreed, evidence.disagreed, evidence.passed) == (1, 1, False)
    assert record.shortfall(result, evidence).startswith("1 of 2 inputs disagree")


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


@pytest.mark.parametrize("wrong", [OVERFLOW, RETURNS_2], ids=["error", "value"])
def test_a_wrong_model_is_caught_by_one_case(wrong: str) -> None:
    result = score([RETURNS_1, RETURNS_1], [RETURNS_1, RETURNS_1], [RETURNS_1, wrong])
    assert [(c.differs, c.detected) for c in result.controls] == [(True, True)]


def test_the_transcript_names_every_case() -> None:
    result = score([RETURNS_1, RETURNS_1], [RETURNS_1, UNDECIDED], [RETURNS_2, RETURNS_2])
    rows = [json.loads(line) for line in result.transcript.splitlines()]
    assert [row["result"] for row in rows if "result" in row] == ["value", "inconclusive"]
