"""An input on which a wrong model differed from the compiled code runs again with the right model."""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from appsec_review.lean.compare.controls import CONTROLS, printer_for
from appsec_review.lean.compare.run import AGREED, DIFFERS, OPEN, Comparer, Comparison
from tests.integration.lean_compare.containers import comparer_for

UNIT = "a.cpp"
SOURCE = """extern "C" {
int small(unsigned x) { return x < 10; }
int low(unsigned x) { return x ^ 1; }
int high(unsigned x) { return x ^ 2; }
int pick(unsigned x, const int *at) { return small(x) ? low(x) : high(x) + *at; }
}
"""
#: The wrong model of `small` takes 10 too, so only that number shows it. The native code then calls `high`.
WRONG = next(c for c in CONTROLS if c.name == "a comparison allows equality")


@pytest.fixture(scope="module")
def results(tmp_path_factory: pytest.TempPathFactory) -> tuple[Comparison, Comparison]:
    comparer = comparer_for(tmp_path_factory.mktemp("repeated"), {UNIT: SOURCE})
    library = comparer.library
    text = library.variant((UNIT, "small"), "", printer_for(WRONG, None))
    library.modules[(UNIT, "small")] = text
    before, = comparer.compare(UNIT, ["pick"], 60, 1, 1)
    assert before.difference is not None
    fresh = Comparer(replace(library, modules={}), comparer.capture, comparer.executor, comparer.build, comparer.work)
    case = before.difference.case
    now, = fresh.compare(UNIT, ["pick"], 4, 2, 1, {"pick": [case, case.partition(" p ")[0]]})
    return before, now


def test_the_first_comparison_names_the_input_and_what_ran(results: tuple[Comparison, Comparison]) -> None:
    before, _ = results
    assert before.reason == "" and before.mismatch_count and before.agreed
    tried = before.difference
    assert tried is not None and tried.result == DIFFERS
    assert tried.sure == tried.possible == {(UNIT, "pick"), (UNIT, "small"), (UNIT, "high")}


def test_the_same_input_agrees_with_the_right_model(results: tuple[Comparison, Comparison]) -> None:
    before, now = results
    assert before.difference is not None
    assert (now.reason, now.mismatch_count, now.cases) == ("", 0, 5)
    fits, short = now.repeated[before.difference.case], next(t for c, t in now.repeated.items() if c != before.difference.case)
    assert (fits.result, fits.why, fits.sure) == (AGREED, "", before.difference.sure)
    assert short.result == OPEN and "does not fit" in short.why
