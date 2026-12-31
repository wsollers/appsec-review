"""Pair loads, structures passed by value to outside functions, bit counts and pointers passed as integers."""

from __future__ import annotations

import pytest

from appsec_review.lean.extract.library import Library
from appsec_review.lean.extract.translate import Translated

from .programs import model, project, refusals

PAIR = """
%struct.Id = type {{ i32, %struct.Inner }}
%struct.Inner = type {{ i8, {fields} }}
define dso_local i64 @f(ptr noundef %x) {{
entry:
  %data = getelementptr inbounds %struct.Id, ptr %x, i32 0, i32 1{more}
  %both = load {pair}, ptr %data, align 1
  %second = extractvalue {pair} %both, 1
  ret i64 %second
}}
"""
BY_VALUE = """
%struct.Address = type {{ i32, [16 x i8], i16 }}
define dso_local i32 @f(ptr noundef %a) {{
entry:
  %r = call i32 @send(i32 noundef 3, ptr noundef byval(%struct.Address) align 8 %a)
  %again = call i32 @send(i32 noundef 4, ptr noundef byval(%struct.Address) align 8 %a)
  ret i32 %again
}}
{send}
"""
OUTSIDE = "declare i32 @send(i32 noundef, ptr noundef byval(%struct.Address) align 8)"
OWN = """
define dso_local i32 @send(i32 noundef %n, ptr noundef byval(%struct.Address) align 8 %a) {
entry:
  store i32 %n, ptr %a, align 8
  ret i32 %n
}
"""
BITS = """
define dso_local i32 @f(i32 noundef %x) {{
entry:
  %r = call i32 @llvm.{name}.i32(i32 %x, i1 {open})
  ret i32 %r
}}
declare i32 @llvm.{name}.i32(i32, i1 immarg)
"""
COMPARATOR = """
define internal i32 @less(i64 %c.coerce) {{
entry:
  %c = alloca ptr, align 8
  %p = inttoptr i64 %c.coerce to ptr
  store ptr %p, ptr %c, align 8
  %q = load ptr, ptr %c, align 8
  %v = load i32, ptr %q, align 4
{more}  ret i32 %v
}}
define dso_local i32 @f(ptr noundef %x) {{
entry:
  %i = ptrtoint ptr %x to i64
  %r = call i32 @less(i64 {passed})
  ret i32 %r
}}
"""


def pair(fields: str, ty: str = "{ i64, i64 }", more: str = ", i32 1") -> str:
    return PAIR.format(fields=fields, pair=ty, more=more)


def test_two_registers_are_read_from_a_member() -> None:
    text = model(pair("[16 x i8]"))
    assert text.count("loadInt 8") == 2


def test_an_element_of_an_array_is_a_member_too() -> None:
    assert not refusals(project(pair("[4 x { i64, i64 }]", more=", i32 1, i64 2")), "f")


@pytest.mark.parametrize(
    ("text", "why"),
    [
        (pair("{ i8, i64 }"), "padding"),
        (
            pair("[16 x i8]").replace(
                "%data = getelementptr inbounds %struct.Id, ptr %x, i32 0, i32 1, i32 1",
                "%data = getelementptr inbounds i8, ptr %x, i64 8",
            ),
            "aggregate load",
        ),
        (pair("[2 x <2 x float>]", "{ <2 x float>, i64 }"), "aggregate load"),
    ],
    ids=["unused-bytes", "only-an-address", "vectors"],
)
def test_other_pairs_are_refused(text: str, why: str) -> None:
    assert why in str(refusals(project(text), "f"))


def test_an_outside_function_gets_a_copy_that_ends_with_the_call() -> None:
    p = project(BY_VALUE.format(send=OUTSIDE))
    result = p.translate("0.cpp", "f")
    assert isinstance(result, Translated)
    assert result.externals == {"send": ("i32 (i32, ptr to a copy of %struct.Address)",)}
    text = Library(p).module(("0.cpp", "f")).text
    steps = [
        word
        for line in text.splitlines()
        for word in ("copyParam a 24 8", '"send"', "lifetimeEnd copy")
        if word in line
    ]
    assert steps == ["copyParam a 24 8", '"send"', "lifetimeEnd copy"] * 2
    assert "[.int 32 3#32, .ptr copy]" in text


def test_a_modeled_function_keeps_its_copy() -> None:
    text = model(BY_VALUE.format(send=OWN))
    assert text.count("copyParam a 24 8") == 2 and "lifetimeEnd" not in text


@pytest.mark.parametrize("name", ["ctlz", "cttz", "abs"])
def test_a_count_reports_the_input_without_a_result(name: str) -> None:
    assert f"{name}C x" in model(BITS.format(name=name, open="true"))
    assert refusals(project(BITS.format(name=name, open="false")), "f")


def test_a_pointer_that_travels_as_an_integer_stays_a_pointer() -> None:
    p = project(COMPARATOR.format(more="", passed="%i"))
    assert not refusals(p, "f")
    texts = Library(p).texts(("0.cpp", "f"))
    assert any("(c : Ptr)" in t for t in texts.values())


@pytest.mark.parametrize(
    ("more", "passed"),
    [("  %also = trunc i64 %c.coerce to i32\n", "%i"), ("", "4096")],
    ids=["used-as-a-number", "passed-a-number"],
)
def test_other_integers_are_not_pointers(more: str, passed: str) -> None:
    assert "integer converted to a pointer" in str(
        refusals(project(COMPARATOR.format(more=more, passed=passed)), "f")
    )
