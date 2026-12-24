"""The lines of a function that the agreed inputs reached, from the native address build."""

from __future__ import annotations

import pytest

from appsec_review.lean.compare import record, run
from appsec_review.lean.compare.run import Comparison
from tests.integration.lean_compare.containers import comparer_for

UNIT, OTHER = "a.cpp", "b.cpp"
SOURCE = """extern "C" {
int grade(int v) {
  int bonus = 0;
  if (v > 1000000000) {
    bonus = v + 2147483647;
    bonus += 1;
  }
  if (v > 5 && v < 3)
    bonus = 7;
  for (int i = 0; i < 3; i++)
    bonus ^= i;
  return bonus;
}
int refuse(int v) {
  if (v < 0)
    throw 7;
  return 1;
}
int ask(int v) {
  int r = 0;
  if (v != 4)
    r = refuse(v);
  r++;
  return r;
}
}
int main() {
  int n = 0;
  if (n)
    n = 3;
  return grade(n);
}
"""
SECOND = """int main() {
  return 5;
}
"""


@pytest.fixture(scope="module")
def results(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Comparison]:
    comparer = comparer_for(tmp_path_factory.mktemp("places"), {UNIT: SOURCE, OTHER: SECOND})
    return {r.key[1]: r for r in comparer.compare(UNIT, ("grade", "refuse", "ask", "main"), 60, 1, 2)}


@pytest.mark.parametrize(
    ("name", "reached", "missed", "wholly"),
    [
        # Line 5 overflows for every input that gets there, so the inputs agree on the error and never finish it.
        ("grade", {2, 3, 4, 5, 8, 10, 11, 12}, {6, 9}, False),
        ("refuse", {14, 15, 16, 17}, set(), False),
        ("ask", {19, 20, 21, 22, 23, 24}, set(), False),
        ("main", {27, 28, 29, 31}, {30}, True),
    ],
    ids=["error", "exception", "caller", "main"],
)
def test_the_lines_that_agreed_inputs_reached(
    results: dict[str, Comparison], name: str, reached: set[int], missed: set[int], wholly: bool
) -> None:
    r = results[name]
    assert r.agreed and not r.mismatches, run.describe(r)
    evidence = record.tested_evidence(r)
    assert evidence.places is not None
    (row,) = evidence.places
    assert row.source_path == UNIT
    assert set(row.reached) == reached and missed <= set(row.not_reached), (row.reached, row.not_reached)
    assert not set(row.reached) & missed
    assert (evidence.returned == evidence.agreed) is wholly and evidence.returned
