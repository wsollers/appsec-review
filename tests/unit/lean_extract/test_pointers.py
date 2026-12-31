"""What one function does with addresses, and what library functions do with them."""

from __future__ import annotations

import pytest

from appsec_review.lean.extract import contracts
from appsec_review.lean.extract.llir import Module
from appsec_review.lean.extract.pointers import RESULT, Address, Effect, Effects, Reader, Shift, Sizes, by_rule, outside

from .programs import TARGET

STRING = "St7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE"
DECLARED = """
%pair = type { i32, ptr }
@variable = global i32 0
declare ptr @elsewhere(ptr)
declare void @llvm.memcpy.p0.p0.i64(ptr, ptr, i64, i1)
"""


def effects(body: str, head: str = "ptr %p, ptr %q, i64 %n") -> list[Effect]:
    m = Module(TARGET + DECLARED + f"define ptr @f({head}) {{\nentry:\n  {body}\n}}\n")
    return Reader(m, Sizes(m), m.function("f")).read().steps


def shown(found: list[Effect]) -> list[str]:
    """Each effect in a line: name, result, operands, distance and size, as far as it has them."""
    out = []
    for e in found:
        words = [e.op, f"{e.dst} =" if e.dst else "", *(show(x) for x in e.src)]
        if e.op == "move":
            words.append(f"+{e.shift.at}" + (f"/{e.shift.every}" if e.shift.every else ""))
        if e.op in ("load", "store", "copy", "read", "write"):
            words.append(f"[{'?' if e.size is None else e.size}]")
        if e.op == "call":
            words.append(f"by {show(e.callee)}")
        out.append(" ".join(w for w in words if w).replace(RESULT, "result"))
    return out


def show(x: object) -> str:
    return f"@{x.name}" if isinstance(x, Address) else str(x)


@pytest.mark.parametrize("body,expected", [
    ("%x = load ptr, ptr %p\n  ret ptr %x", ["load x = p [8]", "join result = x"]),
    ("store ptr %q, ptr %p\n  ret ptr null", ["store p q [8]"]),
    ("store i32 1, ptr %p\n  ret ptr null", ["store p None [4]"]),
    ("%x = getelementptr %pair, ptr %p, i32 0, i32 1\n  ret ptr %x", ["move x = p +8", "join result = x"]),
    ("%x = getelementptr %pair, ptr %p, i64 %n, i32 1\n  ret ptr %x", ["move x = p +8/16", "join result = x"]),
    ("%x = select i1 true, ptr %p, ptr @variable\n  ret ptr %x", ["join x = p @variable", "join result = x"]),
    ("%x = atomicrmw add ptr %p, i32 1 seq_cst\n  ret ptr null", ["load x = p [4]", "store p None [4]"]),
], ids=["load", "store", "number", "field", "element", "select", "atomic"])
def test_instructions_become_effects(body: str, expected: list[str]) -> None:
    assert [line for line in shown(effects(body)) if line != "join result = None"] == expected


@pytest.mark.parametrize("kind,size", [("float", 16), ("double", 32), ("i8", 4), ("i1", 1)])
def test_a_vector_is_as_large_as_the_next_power_of_two(kind: str, size: int) -> None:
    [move] = [e for e in effects(f"%x = getelementptr <3 x {kind}>, ptr %p, i64 1\n  ret ptr %x") if e.op == "move"]
    assert move.shift == Shift(size)


def test_an_address_kept_as_a_number_is_followed_but_a_distance_is_not() -> None:
    there = effects("%a = ptrtoint ptr %p to i64\n  %b = add i64 %a, 8\n  %x = inttoptr i64 %b to ptr\n  ret ptr %x")
    assert [e.op for e in there] == ["join", "move", "join", "join"] and there[1].shift == Shift(8)
    apart = effects("%a = ptrtoint ptr %p to i64\n  %b = ptrtoint ptr %q to i64\n  %d = sub i64 %a, %b\n"
                    "  %x = getelementptr i8, ptr %q, i64 %d\n  ret ptr %x")
    assert not [e for e in apart if e.dst == "d"]


@pytest.mark.parametrize("body,reason", [
    ('call void asm sideeffect "nop", "r"(ptr %p)\n  ret ptr null', "assembly"),
    ("%x = va_arg ptr %p, i32\n  ret ptr null", "va_arg"),
], ids=["assembly", "result-is-no-address"])
def test_what_cannot_be_read_is_lost_even_if_it_returns_no_address(body: str, reason: str) -> None:
    lost = [e for e in effects(body) if e.op == "lost"]
    assert len(lost) == 1 and reason in lost[0].what and lost[0].ins is not None
    assert "p" in lost[0].src


def test_calls_name_their_function_or_the_register_that_holds_it() -> None:
    assert "call x = p by @elsewhere" in shown(effects("%x = call ptr @elsewhere(ptr %p)\n  ret ptr %x"))
    assert "call x = p by q" in shown(effects("%x = call ptr %q(ptr %p)\n  ret ptr %x"))


def test_every_effect_keeps_its_instruction_and_an_unknown_length_its_operand() -> None:
    found = effects("call void @llvm.memcpy.p0.p0.i64(ptr %p, ptr %q, i64 %n, i1 false)\n  ret ptr null")
    copy = next(e for e in found if e.op == "copy")
    assert copy.src == ("p", "q") and copy.size is None
    assert getattr(copy.length, "data", None) == "n"
    assert copy.ins is not None and copy.ins.op == "call"


def test_distances_meet_only_where_bytes_can_overlap() -> None:
    assert Shift(0).meets(4, Shift(3), 1) and not Shift(0).meets(4, Shift(4), 1)
    assert Shift(8, 16).meets(4, Shift(40), 4) and not Shift(8, 16).meets(4, Shift(48), 4)
    assert Shift(8, 16).meets(9, Shift(48), 4), "the access is longer than its element"
    assert not Shift(8).meets(None, Shift(0), 8) and Shift(0).meets(None, Shift(100), 1)


def test_every_library_function_of_the_model_is_described() -> None:
    names = [*contracts.LIBC, *(n for n in contracts.SPECIAL if not n.startswith("llvm."))]
    missing = [name for name in names if outside(name) is None]
    assert [name for name in missing if "__to_xstring" not in name] == [], "the program defines __to_xstring itself"


def ops(name: str) -> set[tuple[str, str | None]]:
    """Which parameters are written or released directly."""
    found = outside(name)
    assert isinstance(found, Effects)
    return {(e.op, str(e.src[0])) for e in found.steps if e.op in ("write", "free", "copy", "store")}


@pytest.mark.parametrize("name,expected", [
    ("free", {("free", "0")}),
    ("strlen", set()),
    ("snprintf", {("write", "0")}),
    (f"_ZNK{STRING}4copyEPcmm", {("write", "1")}),
    (f"_ZNK{STRING}4findEPKcmm", set()),
], ids=["free", "strlen", "snprintf", "string-copy", "string-find"])
def test_library_functions_change_only_what_they_are_given(name: str, expected: set[tuple[str, str]]) -> None:
    assert ops(name) == expected


@pytest.mark.parametrize("member", ["4dataEv", "5c_strEv", "cvSt17basic_string_viewIcS2_EEv", "5beginEv"])
def test_members_that_hand_out_the_text_return_its_address(member: str) -> None:
    found = outside(f"_ZNK{STRING}{member}")
    assert found is not None and any(e.dst == RESULT for e in found.steps)


def test_a_string_member_without_a_rule_is_read_as_compiled() -> None:
    assert by_rule(f"_ZN{STRING}6appendEPKc")
    assert not by_rule(f"_ZN{STRING}20resize_and_overwriteIZ1fvEUlPcmE_EEvmT_")
    assert not by_rule("memcpy")
