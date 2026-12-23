"""Addresses of constants and functions: the model has to name the one the native build holds."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from appsec_review.lean.compare.calls import native_symbols
from appsec_review.lean.compare.controls import CONTROLS, printer_for
from appsec_review.lean.compare.judge import Case, Run, judge, parse
from appsec_review.lean.compare.run import Comparer
from appsec_review.lean.extract.leanprint import Printer
from appsec_review.lean.extract.library import Library

from ..lean_extract.programs import project

CASE = Case(1, frozenset(), frozenset(), lambda site: None)
TABLE = parse("symbols addresses g:_ZTV1A=4010 f:gone=0 f:work=5000")[1].symbols


def native(text: str) -> Run:
    run = parse(text)[1]
    run.symbols = TABLE
    return run


def stored(at: int) -> Run:
    return native(f"1.0 ok - R 0 b 8 1 {at.to_bytes(8, 'little').hex()} ]")


def model(link: str) -> Run:
    return parse(f"1.0.0 ok - R 0 b 8 1 {'pp' * 8} 0 {link} ]")[1]


def test_the_table_lists_a_missing_symbol_with_address_zero() -> None:
    assert TABLE == {"g:_ZTV1A": 0x4010, "f:gone": 0, "f:work": 0x5000}
    text = native_symbols({"g:_ZTV1A": "_ZTV1A", "f:h@0.cpp": "h"})
    assert '__attribute__((weak)) const char lx_s0[] __asm__("h");' in text
    assert '{"f:h@0.cpp", lx_s0}' in text and '{"g:_ZTV1A", lx_s1}' in text


CASES = [
    ("g:_ZTV1A 16", 0x4020, "value"),
    ("g:_ZTV1A 24", 0x4020, "mismatch"),
    ("g:_ZTV1A 0", 0x5000, "mismatch"),
    ("f:work 0", 0x5000, "value"),
    ("f:work 1", 0x5000, "mismatch"),
    ("f:work 0", 0, "mismatch"),
    ("f:gone 0", 0, "inconclusive"),
    ("f:unlisted 0", 0x6000, "inconclusive"),
]
IDS = [c[0].split(":")[1].replace(" ", "-") + f"-{c[1]:x}" for c in CASES]


@pytest.mark.parametrize(("name", "held", "result"), CASES, ids=IDS)
def test_a_returned_address(name: str, held: int, result: str) -> None:
    run = native(f"1.0 ok {f'x @{held:x}' if held else 'n'}")
    assert judge(run, parse(f"1.0.0 ok p {name}")[1], None, CASE).result == result


@pytest.mark.parametrize(("name", "held", "result"), CASES, ids=IDS)
def test_a_stored_address(name: str, held: int, result: str) -> None:
    assert judge(stored(held), model(name), None, CASE).result == result


TEXTS = {"no": "6e6f00", "on": "6f6e00", "padded": "6e6f??", "longer": "6e6f0000"}


@pytest.mark.parametrize(("text", "result"), [
    ("no", "value"), ("padded", "value"), ("on", "mismatch"), ("longer", "mismatch"),
])
def test_unnamed_constants_are_told_apart_by_their_contents(text: str, result: str) -> None:
    constant = f"R g:const_1 c {len(TEXTS[text]) // 2} 1 {TEXTS[text]} ]"
    run = native("1.0 ok p 0 0 @7000 R 0 g 3 1 6e6f00 ]")
    assert judge(run, parse(f"1.0.0 ok p g:const_1 0 {constant}")[1], None, Case(0, *([frozenset()] * 2), lambda s: None)).result == result
    inside = native(f"1.0 ok - R 0 b 8 1 {(0x7000).to_bytes(8, 'little').hex()} 0 1 0 ] R 1 g 3 1 6e6f00 ]")
    assert judge(inside, parse(f"1.0.0 ok - R 0 b 8 1 {'pp' * 8} 0 g:const_1 0 ] {constant}")[1], None, CASE).result == result


PROGRAM = """
@mine = internal constant i32 4, align 4
@theirs = external constant i32, align 4
define dso_local void @f(ptr %a) {
  store ptr @mine, ptr %a, align 8
  store ptr @theirs, ptr %a, align 8
  store ptr @g, ptr %a, align 8
  store ptr @h, ptr %a, align 8
  ret void
}
define internal void @h() {
  ret void
}
declare void @g()
"""
OTHER = """
@theirs = constant i32 9, align 4
define dso_local void @g() {
  ret void
}
"""


def plans_of(library: Library) -> list[SimpleNamespace]:
    key = ("0.cpp", "f")
    return [SimpleNamespace(result=SimpleNamespace(key=key), library=library, module=library.module(key), cases=[])]


def test_symbols_are_looked_up_where_they_are_defined() -> None:
    p = project(PROGRAM, OTHER)
    comparer = Comparer(Library(p), None, None, None, None)  # type: ignore[arg-type]
    plans = plans_of(comparer.library)
    assert comparer.named(plans) == {  # type: ignore[arg-type]
        "g:mine@0.cpp": ("0.cpp", "mine"),
        "g:theirs": ("1.cpp", "theirs"),
        "f:g": ("1.cpp", "g"),
        "f:h@0.cpp": ("0.cpp", "h"),
    }
    assert comparer.linked_units("0.cpp", plans) == ["1.cpp"]  # type: ignore[arg-type]
    assert comparer.symbols("0.cpp", ["1.cpp"], plans) == {  # type: ignore[arg-type]
        "g:mine@0.cpp": "mine", "g:theirs": "theirs", "f:g": "g", "f:h@0.cpp": "h",
    }


def test_a_file_local_name_that_another_linked_unit_defines_is_not_made_global() -> None:
    p = project(PROGRAM, OTHER + "@mine = internal constant i32 5, align 4\n")
    comparer = Comparer(Library(p), None, None, None, None)  # type: ignore[arg-type]
    plans = plans_of(comparer.library)
    assert "g:mine@0.cpp" not in comparer.symbols("0.cpp", ["1.cpp"], plans)  # type: ignore[arg-type]


def test_wrong_addresses_are_among_the_wrong_models() -> None:
    library = Library(project(PROGRAM, OTHER))
    right = library.variant(("0.cpp", "f"), "", Printer()).text
    rules = {c.rule: c for c in CONTROLS if c.rule in ("address", "function")}
    assert '(Ptr.loc (.glob "theirs") (0 + 8))' in library.variant(
        ("0.cpp", "f"), "", printer_for(rules["address"], None)).text
    assert '(Ptr.loc (.code "g") 1)' in library.variant(("0.cpp", "f"), "", printer_for(rules["function"], None)).text
    assert '(Ptr.loc (.glob "theirs") 0)' in right and '(Ptr.loc (.code "g") 0)' in right


def test_what_a_linked_unit_needs_at_its_start_is_linked_too() -> None:
    entry = "@llvm.global_ctors = appending global [1 x { i32, ptr, ptr }] [{ i32, ptr, ptr } { i32 65535, ptr @start, ptr null }]\n"
    start = entry + "define internal void @start() {\n  call void @%s()\n  ret void\n}\ndeclare void @%s()\n"
    first = "define dso_local void @first() {\n  ret void\n}\n"
    last = "define dso_local void @last() {\n  ret void\n}\n"
    p = project(PROGRAM, OTHER + start % ("first", "first"), first + start % ("last", "last"), last, "@unused = global i32 0\n")
    comparer = Comparer(Library(p), None, None, None, None)  # type: ignore[arg-type]
    assert comparer.linked_units("0.cpp", plans_of(comparer.library)) == ["1.cpp", "2.cpp", "3.cpp"]  # type: ignore[arg-type]


def test_an_initializer_can_call_a_function_without_code() -> None:
    entry = "@llvm.global_ctors = appending global [1 x { i32, ptr, ptr }] [{ i32, ptr, ptr } { i32 65535, ptr @start, ptr null }]\n"
    calls = "".join(f"  call void @{name}()\n" for name in ("there", "missing", "llvm.trap"))
    start = f"define internal void @start() {{\n{calls}  ret void\n}}\n"
    later = "define dso_local void @later() {\n  call void @also_missing()\n  ret void\n}\n"
    declared = "".join(f"declare void @{name}()\n" for name in ("there", "missing", "llvm.trap", "also_missing"))
    p = project(entry + "@data = external global i32\n" + start + later + declared, "define dso_local void @there() {\n  ret void\n}\n")
    comparer = Comparer(Library(p), None, None, None, None)  # type: ignore[arg-type]
    assert comparer.absent(["0.cpp", "1.cpp"]) == ["missing"]
