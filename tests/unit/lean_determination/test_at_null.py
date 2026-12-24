"""Tests for the null pointers that a condition rules out without saying so."""
from __future__ import annotations

import pytest

from appsec_review.lean.determination.at_null import ruled_out
from tests.unit.lean_determination import examples
from tests.unit.lean_determination.scenes import NO_UB, Scene

VECTOR = "distance(ptr(p), ptr(p + 8))"


def names(*needs: str) -> tuple[str, ...]:
    return ruled_out(term for _, term in Scene.of(*needs).question(NO_UB).preconditions if term is not None)


@pytest.mark.parametrize(("needs", "found"), [
    (["plain(p, n.toNat)"], ["p"]),
    (["readable(p + 4, n.toNat)", "writable(out, cap.toNat)"], ["p", "out"]),
    (["aligned(p, 4)"], ["p"]),
    (["readable(p, 16)", f"n.toNat ≤ {VECTOR}"], ["ptr(p)", "ptr(p + 8)"]),
    (["readable(p, 16)", f"every(i, 9, 4 * i < {VECTOR} → u32(ptr(p) + 4 * i) < 7)"], ["ptr(p)", "ptr(p + 8)"]),
    (["readable(p, 16)", f"disjoint((p, 16), every(i, 9, (ptr(p) + 8 * i, 8) if 8 * i < {VECTOR}))"], ["ptr(p)", "ptr(p + 8)"]),
    (["readable(p, 16)", f"n.toNat = 0 ∨ n.toNat ≤ {VECTOR}", f"{VECTOR} = 4 ∨ n.toNat = 0"], ["ptr(p)", "ptr(p + 8)"]),
])
def test_a_pointer_that_may_be_empty_but_not_null_is_named(needs: list[str], found: list[str]) -> None:
    assert list(names(*needs)) == found


@pytest.mark.parametrize("needs", [
    ["n.toNat = 0 ∨ plain(p, n.toNat)"],
    ["p = null ∨ plain(p, n.toNat)"],
    ["p ≠ null", "plain(p, n.toNat)"],
    ["readable(p, 4)", "plain(p, n.toNat)"],
    ["terminated(p)", "readable(p, n.toNat)"],
    ["readable(p, 16)", f"ptr(p) = null ∨ {VECTOR} = 8"],
    ["readable(p, 16)", f"n.toNat = 0 ∨ n.toNat ≤ {VECTOR}"],
    ["readable(p, 16)", f"disjoint((p, 16), (ptr(p), {VECTOR}))"],
    ["readable(p, 16)", f"every(i, 9, ptr(p) ≠ null → 4 * i < {VECTOR} → u32(ptr(p) + 4 * i) < 7)"],
])
def test_a_pointer_that_may_be_null_or_is_said_not_to_be_is_not_named(needs: list[str]) -> None:
    assert names(*needs) == ()


def test_the_reading_says_that_such_calls_are_left_out() -> None:
    row = examples.claim(examples.Target())

    def said(*needs: str) -> list[str]:
        scene = Scene.of(*needs)
        return [line for line in scene.reading(row, scene.frozen(row)).left_out if "is null" in line]

    assert said("plain(p, n.toNat)") == [
        "Calls in which p is null, even with a size of 0. A precondition above is false then."]
    assert said("plain(p, n.toNat)", "writable(out, cap.toNat)") == [
        "Calls in which one of these pointers is null, even with a size of 0: p, out. A precondition above is false then."]
    assert said("n.toNat = 0 ∨ plain(p, n.toNat)") == []
