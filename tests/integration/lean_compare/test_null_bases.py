"""A null pointer that becomes a pointer to a base class, which no sanitizer checks."""

from __future__ import annotations

import pytest

from appsec_review.lean.compare.judge import NULL_BASE
from appsec_review.lean.compare.run import Comparison
from tests.integration.lean_compare.containers import comparer_for

UNIT = "a.cpp"
SOURCE = """#include <unordered_map>
struct First { int a; };
struct Second {
  int b;
  int get() const { return b; }
};
struct Both : First, Second {};
extern "C" {
int later(const Both *p) {
  return p->get();
}
int empty(int k) {
  std::unordered_map<int, int> m;
  return m.find(k)->second;
}
}
struct Third { int c; int get() const { return c; } }; struct Pair : First, Third {}; extern "C" int same(const Pair *p) { return p->get(); }
"""


@pytest.fixture(scope="module")
def results(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Comparison]:
    comparer = comparer_for(tmp_path_factory.mktemp("bases"), {UNIT: SOURCE})
    return {r.key[1]: r for r in comparer.compare(UNIT, ("later", "empty", "same"), 60, 1, 2)}


def test_a_crash_at_another_line_is_no_difference(results: dict[str, Comparison]) -> None:
    for name in ("later", "empty"):
        found = results[name]
        assert (found.reason, found.mismatches) == ("", [])
        assert found.inconclusive[NULL_BASE], found.inconclusive
    assert results["later"].agreed and not results["empty"].agreed


def test_a_crash_at_the_same_line_is_an_agreed_error(results: dict[str, Comparison]) -> None:
    found = results["same"]
    assert (found.reason, found.mismatches) == ("", [])
    assert found.errors["nullArith, reported at its use"], found.errors
    assert NULL_BASE not in found.inconclusive
