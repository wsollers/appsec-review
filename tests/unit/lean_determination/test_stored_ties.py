"""Which ties to stored pointers do no harm if nothing is reached through a stored pointer."""
from __future__ import annotations

import pytest

from appsec_review.lean.determination.expressions import Scope, Sort, condition
from appsec_review.lean.determination.stored_ties import harmless_ties

SCOPE = Scope((("this_", "Ptr"), ("q", "Ptr"), ("a", "BitVec 64"), ("b", "BitVec 64")))


def ignored(*needs: str) -> bool:
    """Whether all pointers that the conditions tie together may be ignored."""
    terms = [condition(text, SCOPE) for text in needs]
    ties = {item for term in terms for item in term.walk() if item.op in ("=", "≠", "<", "≤", ">", "≥") and (
        item.args[0].sort is Sort.POINTER and "null" not in (item.args[0].op, item.args[1].op) or any(part.name == "distance" for part in item.walk()))}
    assert ties
    return harmless_ties(terms) == ties


INSIDE = {
    "member": ("writable(this_, 80)", "ptr(this_ + 64) = this_ + 48", "plain(ptr(this_ + 64), 16)"),
    "up to the end": ("writable(this_, 80)", "ptr(this_ + 64) = this_ + 48", "plain(ptr(this_ + 64), 32)"),
    "at the end": ("writable(this_, 80)", "ptr(this_ + 64) = this_ + 80"),
    "one of several": ("writable(this_, 80)", "ptr(this_ + 64) = null ∨ ptr(this_ + 64) = this_ ∨ ptr(this_ + 64) = this_ + 8"),
    "two in a row": ("readable(this_, 48)", "ptr(this_) = this_ + 16", "ptr(ptr(this_)) = ptr(this_) + 24"),
    "no variable": ("writable(this_, 32)", "ptr(this_ + 8) = this_ + 16", "not_in_variable(ptr(this_ + 8))", "not_in_variable(this_ + 40)"),
    "stored only": ("from_new(ptr(this_))", "ptr(this_ + 8) = ptr(this_) + 16", "writable(ptr(this_), 500)"),
    "each entry": ("writable(this_, 96)", "every(i, 2, ptr(this_ + 48 * i) = this_ + 48 * i + 16)",
                   "every(i, 2, plain(ptr(this_ + 48 * i), 32))"),
    "limited length": ("writable(this_, 48)", "ptr(this_ + 8) = this_ + 24", "u64(this_ + 16) ≤ 15",
                       "plain(ptr(this_ + 8), u64(this_ + 16) + 1)"),
    "own memory otherwise": (
        "writable(this_, 48)", "plain(ptr(this_ + 8), u64(this_ + 16) + 1)",
        "(ptr(this_ + 8) = this_ + 24 ∧ u64(this_ + 16) ≤ 15) ∨ from_new(ptr(this_ + 8))"),
    "parts without a gap": ("readable(this_, 16)", "readable(this_ + 16, 16)", "ptr(this_) = this_ + 16", "u64(ptr(this_) + 8) = 0"),
}


@pytest.mark.parametrize("needs", INSIDE.values(), ids=INSIDE)
def test_tie_inside_the_promised_bytes_is_ignored(needs: tuple[str, ...]) -> None:
    assert ignored(*needs)


OUTSIDE = {
    # The tied pointer brings more bytes than the object has without it.
    "behind the end": ("readable(this_, 48)", "ptr(this_ + 8) = this_ + 48", "readable(ptr(this_ + 8), 16)"),
    "over the end": ("writable(this_, 80)", "ptr(this_ + 64) = this_ + 48", "plain(ptr(this_ + 64), 33)"),
    "read behind the end": ("readable(this_, 48)", "ptr(this_ + 8) = this_ + 48", "u8(ptr(this_ + 8)) = 0"),
    "before the start": ("readable(this_, 48)", "ptr(this_) = this_ - 16", "readable(ptr(this_), 8)"),
    "read before the start": ("readable(this_, 48)", "ptr(this_) = this_ + 8", "u8(ptr(this_) - 9) = 0"),
    "two in a row": ("readable(this_, 48)", "ptr(this_) = this_ + 16", "ptr(ptr(this_)) = ptr(this_) + 24",
                     "readable(ptr(ptr(this_)), 9)"),
    "two in a row before": ("readable(this_, 48)", "ptr(this_) = this_ + 16", "ptr(ptr(this_)) = ptr(this_) - 24",
                            "readable(ptr(ptr(this_)), 8)"),
    "the other way round": ("readable(this_, 48)", "this_ = ptr(this_) + 16", "u8(ptr(this_)) = 0"),
    "nothing promised": ("ptr(this_) = this_ + 16", "readable(ptr(this_), 8)"),
    "only its place": ("readable(this_, 48)", "ptr(this_) = this_ + 49"),
    "gap at the start": ("readable(this_ + 8, 40)", "ptr(this_ + 8) = this_", "readable(ptr(this_ + 8), 4)"),
    "gap between parts": ("readable(this_, 16)", "readable(this_ + 24, 16)", "ptr(this_) = this_ + 8",
                          "readable(ptr(this_), 16)"),
    # The two sizes cannot be compared.
    "length from memory": ("writable(this_, 48)", "ptr(this_ + 8) = this_ + 24", "plain(ptr(this_ + 8), u64(this_ + 16) + 1)"),
    "length handed in": ("writable(this_, a.toNat)", "ptr(this_ + 8) = this_ + 24", "plain(ptr(this_ + 8), b.toNat)"),
    "text": ("writable(this_, 48)", "ptr(this_ + 8) = this_ + 24", "terminated(ptr(this_ + 8))"),
    "text length": ("writable(this_, 48)", "ptr(this_ + 8) = this_ + 24", "strlen(ptr(this_ + 8)) < 4"),
    "distance": ("writable(this_, 48)", "distance(this_, ptr(this_ + 8)) ≤ a.toNat", "readable(ptr(this_ + 8), 1)"),
    "promised in one case": ("writable(this_, 48) ∨ a.toNat = 0", "readable(this_, 16)", "ptr(this_ + 8) = this_ + 24",
                             "readable(ptr(this_ + 8), 8)"),
    "limited in one case": ("writable(this_, 48)", "ptr(this_ + 8) = this_ + 24", "u64(this_ + 16) ≤ 15 ∨ a.toNat = 0",
                            "plain(ptr(this_ + 8), u64(this_ + 16) + 1)"),
    "limited where not tied": (
        "writable(this_, 48)", "ptr(this_ + 8) = this_ + 24 ∨ from_new(ptr(this_ + 8)) ∧ u64(this_ + 16) ≤ 15",
        "plain(ptr(this_ + 8), u64(this_ + 16) + 1)"),
    # The other case allows the same place.
    "tied in the other case too": ("writable(this_, 32)", "(ptr(this_) = this_ + 16 ∧ a.toNat ≤ 15) ∨ readable(ptr(this_), 500)"),
    # Only what comes later may be missing where an earlier alternative holds.
    "read in every case": ("writable(this_, 32)", "(from_new(ptr(this_)) ∧ u8(ptr(this_) + 1) = 0) ∨ ptr(this_) = this_ + 31"),
    "read for every index": ("writable(this_, 32)", "ptr(this_) = this_ + 24", "¬every(i, 9, u8(ptr(this_) + i) = 0 ∨ a.toNat = i)"),
    # Something else that leads to the same object.
    "two parameters": ("readable(this_, 48)", "q = this_ + 16"),
    "two parameters with one pointer": ("readable(this_, 48)", "ptr(this_) = q", "ptr(this_) = this_ + 16"),
    "two parameters by their distance": ("readable(this_, 48)", "distance(this_, q) = 16"),
    "same place": ("readable(this_, 32)", "ptr(this_) = ptr(this_ + 8)", "ptr(ptr(this_) + 8) = this_ + 16",
                   "readable(ptr(ptr(this_ + 8) + 8), 100)"),
    "same place among entries": ("readable(this_, 32)", "every(i, 2, ptr(this_ + 8 * i) = this_ + 24)", "readable(ptr(this_ + 8), 9)"),
    "other index": ("readable(this_, 100)", "every(i, 4, i < 2 → ptr(this_ + 8 * i) = this_ + 60)",
                    "every(j, 4, j ≥ 1 → readable(ptr(this_ + 8 * j), 41))"),
    "no end to the ties": ("readable(this_, 100)", "ptr(this_) = this_ + 8", "every(i, 9, ptr(this_ + 8 * i + 8) = ptr(this_ + 8 * i) + 16)"),
    "as a copy of other bytes": ("writable(this_, 32)", "ptr(this_) = this_ + 16", "same(ptr(this_), q, 17)"),
    "as the original of other bytes": ("writable(this_, 32)", "ptr(this_) = this_ + 16", "same(q, ptr(this_), 17)"),
    "place behind the pointer": ("writable(this_, 32)", "distance(this_, ptr(this_) + 17) = 33"),
    "distance limited in one case": ("readable(this_, 64)", "(0 ≤ distance(this_, ptr(this_)) ∧ distance(this_, ptr(this_)) ≤ 16) ∨ b.toNat = 0"),
    "promise that may start later": ("readable(this_, 16)", "a.toNat ≤ 16", "readable(this_ + a.toNat, 80)", "ptr(this_) = this_ + 90"),
    "difference": ("readable(this_, 64)", "a.toNat ≤ 8", "ptr(this_) = this_ + 25", "readable(ptr(this_), 40 - a.toNat)"),
    "promise in a chain that may be empty": (
        "chained(i, a.toNat, 8, u64(q + i), writable(this_, 96))", "writable(this_, 48)", "ptr(this_) = this_ + 40", "readable(ptr(this_), 40)"),
    "limit of one index of a loop": (
        "readable(this_, 96)", "ptr(this_) = this_ + 60", "¬ every(i, 4, i ≥ 1 ∨ b.toNat = 0)", "every(i, 4, readable(ptr(this_), 16 * i))"),
    # The other alternative does not always rule the tie out.
    "from the heap or not": ("writable(this_, 80)", "ptr(this_ + 8) = this_ + 48 ∨ ((from_new(ptr(this_ + 8)) ∨ a.toNat = 0) ∧ readable(ptr(this_ + 8), 64))"),
    "start of an object": ("writable(this_, 80)", "ptr(this_ + 8) = this_ ∨ (from_new(ptr(this_ + 8)) ∧ readable(ptr(this_ + 8), 96))"),
    "before an object": ("(ptr(q) = this_ + 16 ∧ writable(this_, 80)) ∨ (from_new(ptr(q)) ∧ readable(ptr(q), 96))", ),
    "same place for two entries": (
        "readable(this_, 96)", "every(i, 4, (i < 2 ∧ ptr(this_ + 8 * u8(q + i)) = this_ + 64) ∨ from_new(ptr(this_ + 8 * u8(q + i))))",
        "every(i, 4, readable(ptr(this_ + 8 * u8(q + i)), 16 * i))"),
    "no end over another pointer": ("readable(this_, 100)", "ptr(this_) = this_ + 32", "every(i, 4, ptr(this_ + 8 * i) = ptr(q) + 8 * i)",
                                    "every(i, 4, readable(ptr(this_ + 8 * i), 48))"),
    # Two entries can be the same one although their indexes have different names or numbers.
    "another name for the index": ("readable(this_, 100)", "every(i, 4, i < 2 → ptr(this_ + 8 * i) = this_ + 60)",
                                   "every(j, 4, j ≥ 2 → ptr(this_ + 8 * j) = this_ + 8)", "every(j, 4, readable(ptr(this_ + 8 * j), 41))"),
    "entries of equal entries": (
        "readable(this_, 96)", "every(i, 2, ptr(this_ + 8 * i) = this_ + 32)", "every(i, 2, i = 0 → ptr(ptr(this_ + 8 * i)) = this_ + 60)",
        "every(i, 2, i = 1 → readable(ptr(ptr(this_ + 8 * i)), 37))"),
    "neighbours of neighbours": (
        "readable(this_, 96)", "every(i, 2, ptr(this_ + 8 * i) = this_ + 32 + 8 * i)", "every(i, 2, i = 0 → ptr(ptr(this_ + 8 * i) + 8) = this_ + 60)",
        "every(i, 2, i = 1 → readable(ptr(ptr(this_ + 8 * i)), 37))"),
    "limited for one entry": (
        "readable(this_, 96)", "every(i, 4, readable(ptr(this_ + 80), 16 * i))",
        "every(i, 4, (i < 2 ∧ ptr(this_ + 8 * i) = this_ + 64 ∧ ptr(this_ + 80) = ptr(this_ + 8 * i)) ∨ from_new(ptr(this_ + 8 * i)))"),
}


@pytest.mark.parametrize("needs", OUTSIDE.values(), ids=OUTSIDE)
def test_tie_that_could_make_the_object_larger_stays(needs: tuple[str, ...]) -> None:
    assert not ignored(*needs)


ALMOST = {
    "read only where it is not tied": ("writable(this_, 32)", "ptr(this_) = this_ + 31 ∨ (from_new(ptr(this_)) ∧ u8(ptr(this_) + 1) = 0)"),
    "same place far enough inside": ("readable(this_, 32)", "ptr(this_) = ptr(this_ + 8)", "ptr(ptr(this_) + 8) = this_ + 16",
                                     "readable(ptr(ptr(this_ + 8) + 8), 16)"),
    "limited for the same entry": (
        "readable(this_, 96)", "every(i, 4, (i < 2 ∧ ptr(this_ + 8 * i) = this_ + 64) ∨ from_new(ptr(this_ + 8 * i)))",
        "every(i, 4, readable(ptr(this_ + 8 * i), 16 * i))"),
    "at some distance": ("readable(this_, 64)", "0 ≤ distance(this_, ptr(this_))", "distance(this_, ptr(this_)) ≤ 24", "readable(ptr(this_), 40)"),
    "not unequal": ("writable(this_, 80)", "¬ ptr(this_ + 64) ≠ this_ + 48"),
    "two names for the index": ("readable(this_, 96)", "every(i, 4, ptr(this_ + 8 * i) = this_ + 60)", "every(j, 4, readable(ptr(this_ + 8 * j), 36))"),
    "places that are never the same": ("readable(this_, 32)", "every(i, 2, ptr(this_ + 16 * i) = this_ + 24)",
                                       "readable(ptr(this_ + 8), 9)"),
    "limited where tied": ("writable(this_, 48)", "ptr(this_) = this_ + 16 ∧ a.toNat ≤ 15 ∨ ptr(this_) = null",
                           "ptr(this_) = null ∨ readable(ptr(this_), a.toNat)"),
}


@pytest.mark.parametrize("needs", ALMOST.values(), ids=ALMOST)
def test_nearly_the_same_conditions_are_ignored(needs: tuple[str, ...]) -> None:
    assert ignored(*needs)


def test_each_object_is_looked_at_by_itself() -> None:
    terms = [condition(text, SCOPE) for text in (
        "readable(this_, 48)", "ptr(this_) = this_ + 16", "readable(q, 8)", "ptr(q) = q + 8", "readable(ptr(q), 1)")]
    assert harmless_ties(terms) == {terms[1]}
