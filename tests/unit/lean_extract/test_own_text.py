"""The digest of a function's own model text, which later rounds compare to keep an agreement."""
from __future__ import annotations

from collections.abc import Callable

import pytest

from appsec_review.lean.extract.library import Library
from appsec_review.lean.extract.manifest import model_digest, own_text_digest

from .programs import project

DOUBLE = "define dso_local i32 @double(i32 noundef %n) {\n  %r = shl i32 %n, 1\n  ret i32 %r\n}\n"
USER = "define dso_local i32 @user(i32 noundef %n) {\n  %r = call i32 @double(i32 noundef %n)\n  ret i32 %r\n}\n"
BACK = DOUBLE.replace("%r = shl i32 %n, 1", "%m = add i32 %n, -1\n  %r = call i32 @user(i32 noundef %m)")
POINTERS = """
@code = dso_local constant [1 x ptr] [ptr @double], align 8
define dso_local i32 @user(i32 noundef %n) {
  %f = load ptr, ptr @code, align 8
  %r = call i32 %f(i32 noundef %n)
  ret i32 %r
}
"""
TRIPLE = DOUBLE.replace("@double", "@triple").replace("shl i32 %n, 1", "mul i32 %n, 3")
SIZES = "@size = internal constant i32 1, align 4\n" + USER.replace("ret i32 %r", "%s = load i32, ptr @size, align 4\n  "
                                                                    "%t = add i32 %r, %s\n  ret i32 %t") + DOUBLE


def same(digest: Callable[[Library, tuple[str, str], str], str], name: str, before: str, after: str) -> bool:
    one, two = (digest(Library(project(text)), ("0.cpp", name), "support") for text in (before, after))
    return one == two


@pytest.mark.parametrize("before, after, own, whole", [
    (DOUBLE + USER, USER + DOUBLE, True, True),
    (DOUBLE + USER, DOUBLE.replace("n, 1", "n, 2") + USER, True, False),
    (DOUBLE + USER, DOUBLE + USER.replace("ret i32 %r", "%s = add i32 %r, 1\n  ret i32 %s"), False, False),
    (DOUBLE + USER, BACK + USER, False, False),
    (BACK + USER, BACK.replace("%n, -1", "%n, -2") + USER, False, False),
    (DOUBLE + TRIPLE + POINTERS, DOUBLE + TRIPLE + POINTERS.replace("[ptr @double]", "[ptr @triple]"), False, False),
    (SIZES, SIZES.replace("constant i32 1", "constant i32 2"), False, False),
], ids=["order", "called-code", "own-code", "cycle-begins", "inside-a-cycle", "other-pointer-target", "constant"])
def test_only_what_the_function_itself_says_counts(before: str, after: str, own: bool, whole: bool) -> None:
    assert same(own_text_digest, "user", before, after) is own
    assert same(model_digest, "user", before, after) is whole


def test_a_function_that_only_calls_a_cycle_keeps_its_text() -> None:
    top, changed = USER.replace("@double", "@user").replace("@user(i32 noundef %n) {", "@top(i32 noundef %n) {"), BACK.replace("-1", "-2")
    assert same(own_text_digest, "top", BACK + USER + top, changed + USER + top)
    assert not same(own_text_digest, "double", BACK + USER + top, changed + USER + top)


def test_another_support_library_is_another_text() -> None:
    library = Library(project(DOUBLE + USER))
    assert len({own_text_digest(library, ("0.cpp", "user"), support) for support in ("one", "two")}) == 2


def test_functions_with_the_same_body_have_texts_of_their_own() -> None:
    library = Library(project(DOUBLE + DOUBLE.replace("@double", "@other")))
    assert len({own_text_digest(library, ("0.cpp", name), "support") for name in ("double", "other")}) == 2