"""Atomic and volatile accesses as ordinary ones, and arithmetic with more than one overflow rule."""

from __future__ import annotations

import pytest

from .programs import assumptions, model, project, refusals


def function(body: str, result: str = "i32", parameters: str = "ptr %p, i32 %x, i32 %y", more: str = "") -> str:
    return f"define {result} @f({parameters}) {{\n{body}\n}}\n{more}"


@pytest.mark.parametrize(
    ("operation", "stored"),
    [
        ("xchg", "x"),
        ("add", "(r + x)"),
        ("sub", "(r - x)"),
        ("and", "(r &&& x)"),
        ("nand", "((r &&& x) ^^^ 0xffffffff#32)"),
        ("max", "(if (BitVec.slt x r) then r else x)"),
        ("umin", "(if (BitVec.ult r x) then r else x)"),
    ],
)
def test_a_read_modify_write_returns_the_old_value_and_stores_the_new_one(operation: str, stored: str) -> None:
    text = model(function(f"  %r = atomicrmw volatile {operation} ptr %p, i32 %x acq_rel, align 4\n  ret i32 %r"))
    load, store = "let r : BitVec 32 ← loadInt 4 p 4 (site 0)", f"storeInt 4 p {stored} 4 (site 1)"
    assert text.index(load) < text.index(store) < text.index("pure r")


def test_an_atomic_number_is_rounded_as_usual() -> None:
    p = project(function("  %r = atomicrmw fadd ptr %p, double %x seq_cst, align 8\n  ret double %r", "double", "ptr %p, double %x"))
    assert "model:float-environment" in assumptions(p)


def test_a_missing_alignment_is_the_size_of_the_value() -> None:
    assert "loadInt 4 p 4" in model(function("  %r = atomicrmw add ptr %p, i32 %x seq_cst\n  ret i32 %r"))


@pytest.mark.parametrize("ordering", ["acquire", 'syncscope("singlethread") seq_cst'])
def test_the_alignment_behind_an_ordering_is_kept(ordering: str) -> None:
    body = f"  %r = load atomic i32, ptr %p {ordering}, align 4\n  store atomic volatile i32 %x, ptr %p release, align 8\n  ret i32 %r"
    text = model(function(body))
    assert "loadInt 4 p 4 (site 0)" in text and "storeInt 4 p x 8 (site 1)" in text


def exchange(ty: str, words: str = "") -> str:
    body = f"  %r = cmpxchg {words}ptr %p, {ty} %x, {ty} %y acq_rel monotonic, align 8\n  %done = extractvalue {{ {ty}, i1 }} %r, 1"
    return function(f"{body}\n  ret i1 %done", "i1", f"ptr %p, {ty} %x, {ty} %y")


def test_a_compare_exchange_stores_only_after_a_match() -> None:
    text = model(exchange("i32"))
    assert "storeInt 4 p (if (r == x) then y else r) 8" in text and "pure (r == x)" in text


def test_pointers_are_compared_by_the_rule_for_pointers() -> None:
    text = model(exchange("ptr"))
    assert "let same : Bool ← ptrEq r x" in text and "storePtr p (if same then y else r) 8" in text


def test_a_weak_compare_exchange_is_refused() -> None:
    [(construct, detail)] = refusals(project(exchange("i32", "weak ")), "f")
    assert construct == "atomic access" and "weak" in detail


def test_a_fence_changes_nothing() -> None:
    with_fence = function("  fence syncscope(\"singlethread\") seq_cst\n  ret i32 %x")
    assert model(with_fence) == model(function("  ret i32 %x"))


def test_an_atomic_access_relies_on_one_thread() -> None:
    p = project(function("  %r = load atomic i32, ptr %p seq_cst, align 4\n  ret i32 %r"))
    assert assumptions(p) == ("model:one-thread:f",)


def test_a_volatile_variable_stays_in_memory() -> None:
    body = "  %k = alloca i32, align 4\n  store volatile i32 %x, ptr %k, align 4\n  %r = load volatile i32, ptr %k, align 4\n  ret i32 %r"
    text = model(function(body))
    assert "storeInt 4 k x 4" in text and "loadInt 4 k 4" in text


def test_both_overflow_rules_are_checked() -> None:
    text = model(function("  %r = sub nuw nsw i32 %x, %y\n  ret i32 %r"))
    assert "subS x y (site 0)" in text and "subU x y (site 1)" in text


@pytest.mark.parametrize(
    ("operation", "width", "test"),
    [("smul", 32, "smulOverflow"), ("sadd", 64, "saddOverflow"), ("ssub", 8, "ssubOverflow"), ("uadd", 16, "uaddOverflow")],
)
def test_an_overflow_flag_uses_the_signs_and_the_width_of_the_operation(operation: str, width: int, test: str) -> None:
    name, ty = f"@llvm.{operation}.with.overflow.i{width}", f"i{width}"
    body = f"  %r = call {{ {ty}, i1 }} {name}({ty} %x, {ty} %y)\n  %o = extractvalue {{ {ty}, i1 }} %r, 1\n  ret i1 %o"
    text = model(function(body, "i1", f"{ty} %x, {ty} %y", f"declare {{ {ty}, i1 }} {name}({ty}, {ty})\n"))
    assert f"pure (BitVec.{test} x y)" in text
