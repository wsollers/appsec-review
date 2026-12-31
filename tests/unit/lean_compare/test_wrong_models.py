"""Which deliberately wrong models a function gets when its text has no rule to replace."""

from __future__ import annotations

import pytest

from appsec_review.lean.compare.controls import wrong_outcomes
from appsec_review.lean.compare.run import Comparer, _Plan
from appsec_review.lean.extract.library import Library
from appsec_review.lean.extract.translate import Translated

from ..lean_extract.programs import project

CODE = """
define dso_local i32 @seven() {
  ret i32 7
}
define dso_local void @quiet() {
  ret void
}
define dso_local i32 @one_more() {
  %a = call i32 @seven()
  %r = add i32 %a, 1
  ret i32 %r
}
define dso_local void @drops() {
  %a = call i32 @seven()
  ret void
}
define dso_local ptr @given(i32 %n, ptr %p) {
  ret ptr %p
}
define dso_local void @nothing(ptr %p, ptr %q) {
  ret void
}
"""
RESULT, OBJECT, CALL = "the result is another one", "an object changes as well", "a call that returns something is left out"


@pytest.mark.parametrize(
    ("symbol", "count", "names"),
    [
        ("seven", 12, [RESULT]),
        ("seven", 0, []),
        ("quiet", 12, []),
        ("one_more", 12, ["addition subtracts", CALL]),
        ("drops", 12, [CALL]),
    ],
    ids=["result", "none-wanted", "no-effect-possible", "own-rules", "call"],
)
def test_the_outcome_is_changed_only_where_no_rule_can_be(symbol: str, count: int, names: list[str]) -> None:
    comparer = Comparer(Library(project(CODE)), None, None, None, None)  # type: ignore[arg-type]
    plan = comparer.plan(("0.cpp", symbol), 1, 1, count)
    assert isinstance(plan, _Plan)
    assert [name for name, _ in plan.variants] == names


@pytest.mark.parametrize(
    ("symbol", "wrong"),
    [("given", {RESULT: "otherResult (", OBJECT: "otherObject [p] ("}), ("nothing", {OBJECT: "otherObject [p, q] ("})],
    ids=["result", "void"],
)
def test_the_change_is_made_around_the_right_model(symbol: str, wrong: dict[str, str]) -> None:
    library, key = Library(project(CODE)), ("0.cpp", symbol)
    translated, right = library.translated(key), library.module(key)
    assert isinstance(translated, Translated)
    made = dict(wrong_outcomes(translated, right))
    assert made.keys() == wrong.keys()
    for name, change in wrong.items():
        assert f":= CxxModel.Wrong.{change}{right.name}.run " in made[name].text
