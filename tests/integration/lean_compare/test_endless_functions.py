"""Functions that never end for some inputs. Only those inputs may lose their result."""

from __future__ import annotations

from dataclasses import replace

import pytest

from appsec_review.lean.compare import run
from appsec_review.lean.compare.inputs import Case
from appsec_review.lean.compare.run import Comparer, Comparison
from appsec_review.lean.determination.outside import Outside, Signature
from tests.integration.lean_compare.containers import comparer_for

UNIT = "a.cpp"
SOURCE = """extern "C" {
unsigned digits(unsigned value, unsigned char base) {
  unsigned n = 1;
  for (;;) {
    if (value < base) return n;
    value /= base;
    n++;
  }
}
void settle(unsigned char x) {
  volatile unsigned char seen = x;
  while (seen % 4 == 1) {
  }
}
int use_settle(unsigned char x) {
  settle(x);
  return x > 10 ? 2 : 1;
}
unsigned count(unsigned to) {
  unsigned n = 0;
  while (n < to) n++;
  return n;
}
}
"""
NAMES = ("digits", "use_settle")


@pytest.fixture(scope="module")
def comparer(tmp_path_factory: pytest.TempPathFactory) -> Comparer:
    waits = Outside.read("settle", Signature.of("settle", "void (i8)"), (), "returns")
    return comparer_for(tmp_path_factory.mktemp("endless"), {UNIT: SOURCE}, outside=[waits])


@pytest.fixture(scope="module")
def results(comparer: Comparer) -> dict[str, Comparison]:
    return {r.key[1]: r for r in comparer.compare(UNIT, NAMES, 60, 1, 3)}


@pytest.mark.parametrize(
    ("name", "why"),
    [("digits", "neither side finished within its limit"), ("use_settle", "settle did not come back from the call")],
    ids=NAMES,
)
def test_the_inputs_that_end_are_compared(results: dict[str, Comparison], name: str, why: str) -> None:
    r = results[name]
    assert r.tested, run.describe(r)
    assert list(r.inconclusive) == [why] and r.inconclusive[why] > 3, "more than get the full time"
    assert r.cases == 60 == r.agreed + r.inconclusive[why]


def test_a_model_that_needs_too_much_stack_costs_one_input(
    comparer: Comparer, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(run, "FUEL", 3_000_000)
    plan = comparer.plan((UNIT, "count"), 1, 1, 0)
    assert not isinstance(plan, Comparison), plan.reason
    plan = replace(plan, variants=[], cases=[Case([], [("i", to, 0)]) for to in (3, 2_000_000, 4, 5)])
    with comparer.build.one_turn():
        found, rejected = comparer.model([plan])
    assert not rejected
    assert {cid: (r.status, r.values) for cid, r in found.items()} == {
        "0.0.0": ("ok", [("i", 3)]), "0.1.0": ("fuel", []), "0.2.0": ("ok", [("i", 4)]), "0.3.0": ("ok", [("i", 5)]),
    }
