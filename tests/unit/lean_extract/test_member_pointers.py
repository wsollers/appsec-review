"""Pointers to member functions: which address the model keeps, and what it refuses."""

from __future__ import annotations

import pytest

from appsec_review.lean.extract.library import Library

from .programs import model, project, refusals

UP = "{ i64, i64 } { i64 ptrtoint (ptr @up to i64), i64 0 }"
DOWN = "{ i64, i64 } { i64 ptrtoint (ptr @down to i64), i64 8 }"
CHOICE = f"%c = select i1 %b, {UP}, {DOWN}\n  store {{ i64, i64 }} %c, ptr %at, align 8"
CALL = """%p = load { i64, i64 }, ptr %at, align 8
  %adjust = extractvalue { i64, i64 } %p, 1
  %self = getelementptr inbounds i8, ptr %x, i64 %adjust
  %word = extractvalue { i64, i64 } %p, 0
  %bit = and i64 %word, 1
  %isvirtual = icmp ne i64 %bit, 0
  br i1 %isvirtual, label %virtual, label %plain

virtual:
  %table = load ptr, ptr %self, align 8
  %offset = sub i64 %word, 1
  %slot = getelementptr i8, ptr %table, i64 %offset
  %f = load ptr, ptr %slot, align 8
  br label %end

plain:
  %g = inttoptr i64 %word to ptr
  br label %end

end:
  %h = phi ptr [ %f, %virtual ], [ %g, %plain ]
  %r = call i32 %h(ptr noundef %self)
  ret i32 %r"""


def program(store: str = CHOICE, call: str = CALL) -> str:
    return f"""
define dso_local i32 @up(ptr noundef %x) {{
  ret i32 1
}}
define dso_local i32 @down(ptr noundef %x) {{
  ret i32 2
}}
define dso_local i32 @other(ptr noundef %x) {{
  ret i32 3
}}
define dso_local i64 @word(i64 noundef %n) {{
  ret i64 %n
}}
define dso_local i32 @f(ptr noundef %x, ptr noundef %at, i1 zeroext %b) {{
  {store}
  {call}
}}
"""


def test_a_member_pointer_keeps_the_function_and_the_adjustment() -> None:
    text = model(program())
    one, two = (f'((Ptr.loc (.code "{name}") 0), {n}#64)' for name, n in (("up", 0), ("down", 8)))
    assert f"let c : (Ptr \u00d7 BitVec 64) := (if b then {one} else {two})" in text
    assert "storePtr at_ c.1 8" in text and "storeInt 8 field c.2 8" in text
    assert "let p : Ptr ← loadPtr at_ 8" in text and "memberBit p" in text and "memberSlot p" in text
    table = Library(project(program())).table(("0.cpp", "f"))
    assert table is not None and [e.name for e in table.entries] == ["down", "up"]


def test_a_constant_can_be_stored_directly() -> None:
    assert 'storePtr at_ (Ptr.loc (.code "up") 0) 8' in model(program(f"store {UP}, ptr %at, align 8"))


def test_two_numbers_stay_numbers() -> None:
    text = model(program("%at2 = alloca { i64, i64 }, align 8", """%p = load { i64, i64 }, ptr %at2, align 8
  %one = extractvalue { i64, i64 } %p, 0
  %bit = and i64 %one, 1
  %r = trunc i64 %bit to i32
  ret i32 %r"""))
    assert "loadInt 8 at2 8" in text and "memberBit" not in text


LOADED = "%p = load { i64, i64 }, ptr %at, align 8\n  %word = extractvalue { i64, i64 } %p, 0"
CALLED = "%g = inttoptr i64 %word to ptr\n  %r = call i32 %g(ptr noundef %x)\n  ret i32 %r"
WORD = [("pointer to a member function", "")]
PAIR = [("agg operand of type {i64, i64}", "")]


@pytest.mark.parametrize(
    ("store", "use", "why"),
    [
        pytest.param("store { i64, i64 } { i64 17, i64 0 }, ptr %at, align 8", "", PAIR, id="virtual"),
        pytest.param("store { i64, i64 } { i64 ptrtoint (ptr @data to i64), i64 0 }, ptr %at, align 8", "", PAIR, id="data"),
        pytest.param(CHOICE, "%n = and i64 %word, 3", WORD, id="two bits"),
        pytest.param(CHOICE, "%n = add i64 %word, 1", WORD, id="sum"),
        pytest.param(CHOICE, "%n = icmp eq i64 %word, 0", WORD, id="comparison"),
        pytest.param(CHOICE, "%n = call i64 @word(i64 noundef %word)", WORD, id="argument"),
        pytest.param(CHOICE, "%n = select i1 %b, i64 %word, i64 0", WORD, id="choice"),
        pytest.param(CHOICE, "%n = insertvalue { i64, i64 } %p, i64 3, 1", WORD, id="changed"),
        pytest.param(CHOICE, "store i64 %word, ptr %x, align 8", WORD, id="stored on its own"),
    ],
)
def test_other_uses_are_refused(store: str, use: str, why: list[tuple[str, str]]) -> None:
    text = "@data = dso_local global i32 0, align 4\n" + program(store, f"{LOADED}\n  {use}\n  {CALLED}")
    assert refusals(project(text), "f") == why
