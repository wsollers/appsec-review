"""Overruns through a pointer that a condition ties to the object of an argument.

The functions of the fixture write at an index without a limit, and the list of places without a known end
says nothing about most of them. So only the conditions can tell that a proof does not dismiss a finding
about one. The comments beside the cases give an index that overruns, and what is hit then.
"""
from __future__ import annotations

from functools import cache
from pathlib import Path

import pytest

from appsec_review.lean.determination.member_bounds import unseen
from appsec_review.lean.extract.library import Library
from appsec_review.lean.extract.limits import Limits
from appsec_review.lean.extract.translate import Project, Translated
from tests.unit.lean_determination.scenes import NO_UB, Scene

UNIT = "tied.cpp"
FOLDER = Path(__file__).resolve().parents[3] / "tests/fixtures/lean_extract/tied"
PARAMETERS = (("p", "Log *", "Ptr"), ("o", "char *", "Ptr"), ("n", "size_t", "BitVec 64"))
#: What a contract says about a whole ``Log``, and that its first member leads to its text.
WHOLE = "writable(p, 40)"
TIE = "ptr(p) = p + 16"


@cache
def follows(name: str) -> bool:
    """Whether the function uses memory through a stored pointer."""
    project = Project()
    project.add_unit(UNIT, (FOLDER / "tied.ll").read_text("utf-8"))
    (symbol,) = [s for s in project.units[UNIT].module.defines if s.startswith(f"_Z{len(name)}{name}")]
    assert isinstance(project.translate(UNIT, symbol), Translated)
    limits = Limits(Library(project))
    assert limits.places((UNIT, symbol)) == [] or name in LISTED
    return limits.uses_stored_pointers((UNIT, symbol))


#: What an outside function does with an object is unknown, and little is known about a function behind a
#: pointer. So these have an entry in the list as well.
LISTED = ("given_away", "from_outside", "only_asked", "passed_over_a_pointer")


def blocked(name: str, *needs: str, outside: dict[str, tuple[str, str | None]] | None = None) -> bool:
    """Whether the conditions alone keep a finding about an overrun in the function from being refuted."""
    scene = Scene.of(*needs, parameters=PARAMETERS, outside=outside, unchecked_limits=(), uses_stored_pointers=follows(name))
    return bool(unseen(scene.question(NO_UB), only_past_end=True))


@pytest.mark.parametrize("name", ["at", "at_own", "looked_at"])
def test_a_tie_does_no_harm_if_nobody_follows_the_pointer(name: str) -> None:
    # The model knows the end of the object, and the end of a member that the code names.
    assert not blocked(name, WHOLE, TIE)


@pytest.mark.parametrize("name", [
    "at_text",  # n = 16: the number behind the text
    "at_one_of_two", "copied_from", "filled", "read_as_bytes", "returned", "passed", "passed_over_a_pointer", "stored",
    "given_away", "from_outside", "only_asked"])
def test_every_way_to_follow_the_pointer_counts(name: str) -> None:
    assert blocked(name, WHOLE, TIE)
    assert not blocked(name, WHOLE)


@pytest.mark.parametrize(("name", "needs"), [
    ("at_other", (WHOLE, "o = p + 16")),  # n = 16: the number behind the text
    ("at", (WHOLE, "o = p + 16")),  # n = 16: the text, if the finding is about what comes before it
    ("at_other", (WHOLE, "o = p", "readable(o, 8)")),  # n = 8: `o` may stand for the first member only
    ("at_other", (WHOLE, TIE, "o = ptr(p)")),  # n = 16: as in the first case, by way of the stored pointer
    ("at_other", (WHOLE, "distance(p, o) = 16")),
    ("at_other", (WHOLE, "o = null ∨ o = p + 16")),
])
def test_two_arguments_in_one_object(name: str, needs: tuple[str, ...]) -> None:
    assert blocked(name, *needs)


def test_what_an_outside_function_returns() -> None:
    # `at` stands for code that the generator finds harmless. The rule has to count the result by itself.
    said = "returns; requires readable(arg1, 40); ensures result = arg1 + 16"
    for name in ("at", "from_outside"):
        assert blocked(name, WHOLE, outside={"text_of": ("ptr (ptr)", said)})


@pytest.mark.parametrize(("needs", "is_blocked"), [
    ((WHOLE, TIE, "readable(ptr(p), 24)"), False),
    ((WHOLE, TIE, "readable(ptr(p), 25)"), True),  # n = 40: the object has to be larger than what is said at p
    ((WHOLE, "ptr(p) = p + 40", "readable(ptr(p), 8)"), True),
    # An address before p.
    ((WHOLE, "ptr(p) = p - 8", "readable(ptr(p), 8)"), True),  # n = -1
    ((WHOLE, "ptr(p) = p - 8", "readable(ptr(p), 56)"), True),  # n = 40
    # Several ties in a row.
    ((WHOLE, TIE, "ptr(p + 32) = ptr(p) + 16", "readable(ptr(p + 32), 8)"), False),
    ((WHOLE, TIE, "ptr(p + 32) = ptr(p) + 24", "readable(ptr(p + 32), 8)"), True),  # n = 40
    ((WHOLE, TIE, "ptr(ptr(p)) = ptr(p) + 24", "readable(ptr(ptr(p)), 8)"), True),  # n = 40
    # A size that is only in memory, or that depends on the text, or that holds in one case only.
    ((WHOLE, TIE, "readable(ptr(p), u64(p + 8))", "u64(p + 8) ≤ 24"), False),
    ((WHOLE, TIE, "readable(ptr(p), u64(p + 8))"), True),
    ((WHOLE, TIE, "readable(ptr(p), n.toNat)"), True),
    ((WHOLE, TIE, "terminated(ptr(p))"), True),
    ((WHOLE, TIE, "readable(ptr(p), 24) ∨ readable(ptr(p), 40)"), True),
    (("writable(p, 16)", "writable(p, 40) ∨ u64(p + 8) = 0", TIE, "readable(ptr(p), 24)"), True),
    (("writable(p, n.toNat)", TIE, "readable(ptr(p), 24)"), True),
])
def test_what_is_said_at_the_stored_pointer_has_to_lie_in_the_object(needs: tuple[str, ...], is_blocked: bool) -> None:
    assert blocked("at", *needs) is is_blocked


def test_a_row_that_is_left_for_the_next_one() -> None:
    # Two rows of 16 bytes at p, and a pointer to each of them at o.
    rows = ("writable(p, 32)", "every(i, 2, ptr(o + 8 * i) = p + 16 * i)", "readable(o, 16)")
    assert blocked("at_unknown_row", *rows)  # n = 0: from the first row into the second
    assert blocked("at_row", *rows)  # n = 16: behind the second row
    assert not blocked("in_row", *rows)  # the model knows the end of a row that the code names


def test_without_an_answer_of_the_generator_every_tie_counts() -> None:
    def told(answer: bool | None) -> bool:
        scene = Scene.of(WHOLE, TIE, parameters=PARAMETERS, unchecked_limits=(), uses_stored_pointers=answer)
        return bool(unseen(scene.question(NO_UB), only_past_end=True))

    assert (told(None), told(True), told(False)) == (True, True, False)
