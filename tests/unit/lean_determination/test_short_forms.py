"""The shorter forms of a long statement: joined conditions, and what its compiled versions have in common."""
from __future__ import annotations

import re

import pytest

from appsec_review.lean.determination import render, stated
from appsec_review.lean.determination.expressions import Scope, Term, condition, defined, joined_condition, lean, lean_condition
from appsec_review.lean.determination.helper_module import with_definitions
from appsec_review.lean.determination.library_module import library_module, scope_with
from appsec_review.lean.determination.model import ModelVariable
from appsec_review.lean.determination.proposition import LeanStatement, Property
from appsec_review.lean.determination.render import Form, longest_text
from appsec_review.lean.determination.said_once import BY_PARTS, once_for_all_versions, one_proof
from tests.unit.lean_determination.boxes import box
from tests.unit.lean_determination.scenes import COPY, NO_UB, Scene, ensures
from tests.unit.lean_determination.test_named_reads import LIST

HERE = Scope(tuple((name, kind) for name, _, kind in COPY))
A, B, C, AGAIN = "u8(p) = 1", "u8(p + 1) = 2", "u8(p + 2) = 3", "u8(p + 1) < 9"


def term(text: str) -> Term:
    return condition(text, HERE)


def there(text: str) -> str:
    """The condition after what says that it can be read."""
    row = term(text)
    return f"({defined(row)} ∧ {lean(row)})"


def read(text: str) -> str:
    return str(defined(term(text)))


def said(text: str) -> str:
    return lean(term(text))


@pytest.mark.parametrize(("text", "joined"), [
    (f"{A} ∧ {B}", f"({there(A)} ∧ {there(B)})"),
    (f"{A} → {B}", f"({read(A)} ∧ ({said(A)} → {there(B)}))"),
    (f"({A} ∧ {B}) → {C}", f"({read(A)} ∧ ({said(A)} → ({read(B)} ∧ ({said(B)} → {there(C)}))))"),
    (f"{A} ∨ {B}", f"({read(A)} ∧ ({said(A)} ∨ {there(B)}))"),
    (f"{A} ∨ {B} ∨ {C}", f"({read(A)} ∧ ({said(A)} ∨ ({read(B)} ∧ ({said(B)} ∨ {there(C)}))))"),
    (f"{B} ∧ {AGAIN}", f"({there(B)} ∧ {said(AGAIN)})"),
    (f"{B} ∨ {AGAIN}", f"({read(B)} ∧ ({said(B)} ∨ {said(AGAIN)}))"),
    (f"({A} ∧ {B}) ∧ {AGAIN}", f"({there(A)} ∧ {there(B)} ∧ {said(AGAIN)})"),
], ids=["and", "implies", "and-implies", "or", "or-or", "and-again", "or-again", "nested-again"])
def test_each_part_says_once_that_what_it_reads_is_there(text: str, joined: str) -> None:
    assert joined_condition(term(text)) == joined


def test_a_repeated_condition_is_joined_for_each_index() -> None:
    joined = joined_condition(term("every(i, 3, u8(p + i) = 1 → u8(p + i + 9) = 2)"))
    assert joined.startswith("(∀ i'' : Nat, i'' < 3 → (((number' mem' (moved' p (i'' : Int)) 1).isSome = true) ∧ (((((number'")
    assert joined.count("∀") == 1 and joined.count("isSome") == 2


@pytest.mark.parametrize("text", [
    f"¬({A} ∧ {B})", f"¬({A} ∨ {B})", f"¬({A} → {B})", "¬every(i, 3, u8(p + i) = 1)", "total(i, 3, u8(p + i) if u8(p) = 1) = 2",
    "u8(p) = u8(p + 1)"], ids=["not-and", "not-or", "not-implies", "not-every", "total", "one"])
def test_what_is_not_a_known_pattern_stays_together(text: str) -> None:
    assert joined_condition(term(text)) == lean_condition(term(text))


@pytest.mark.parametrize("first", [f"¬({A} ∧ {B})", f"¬({A} ∨ {B})", f"({A} ∨ {B})", f"({A} → {B})", "¬every(i, 3, u8(p + i) = 1)"])
def test_what_was_only_read_in_some_cases_is_asked_for_again(first: str) -> None:
    """If p holds 2, the first part of ``¬(u8(p) = 1 ∧ u8(p + 1) = 2)`` is true whether or not the next byte is there."""
    assert joined_condition(term(f"{first} ∧ {AGAIN}")).endswith(f" ∧ {there(AGAIN)})")


def test_a_fact_about_an_object_counts_only_where_it_was_asked_for() -> None:
    """Before the short form existed, the later part of a ``¬`` could count as read. It says more than the condition then."""
    here = scope_with((library_module(box()[1]),), (("b", "Ptr"), ("n", "BitVec 32")))
    asked = condition("¬(n.toNat = 1 ∧ count(b) = 2) ∧ count(b) < 9", here)
    needed = defined(condition("count(b) < 9", here))
    assert needed is not None and str(defined(asked)).count(needed) == 2
    assert joined_condition(asked).endswith(f" ∧ ({needed} ∧ {lean(condition('count(b) < 9', here))}))")


OUT = LIST.replace("ptr(p)", "ptr(out)")
TWICE = Scene.of(LIST, OUT, "u8(p) = 1", parameters=COPY).compiled_twice(needs=("u8(p) = 2", LIST, OUT))


def test_a_later_version_names_what_an_earlier_one_says() -> None:
    plain, short = (TWICE.in_form(form) for form in (Form.PLAIN, Form.NAMED))
    first, second = (short.source.partition(f"\nnamespace Version{n}\n")[2].partition(f"\nend Version{n}\n")[0] for n in (0, 1))
    assert "Version" not in first and re.findall(r"^def (Allowed\d*) ", second, re.MULTILINE) == ["Allowed0", "Allowed"]
    assert re.findall(r"^  (Version0\.Allowed\d|Allowed\d) ", second, re.MULTILINE) == ["Allowed0", "Version0.Allowed0", "Version0.Allowed1"]
    assert second.count("Decidable (Allowed") == 2
    for space in ("Version0", "Version1"):
        told, now = (stated.read(row, f"{row.module}.{space}") for row in (plain, short))
        assert sorted(map(str, told.allowed)) == sorted(map(str, now.allowed)) and told.parameters == now.parameters
        assert told.unread == now.unread == ()


def test_what_belongs_to_one_version_is_never_taken_from_another() -> None:
    def version(module: str) -> list[str]:
        return [f"def constants' (m : Mem) : Bool :=\n  {module}.globals m",
                "/-- Every one of them. -/\ndef Allowed0 (m : Mem) : Prop :=\n  constants' m = true",
                "/-- What is allowed first. -/\ndef Allowed1 (x : Nat) : Prop :=\n  x = 1",
                "instance (x : Nat) : Decidable (Allowed1 x) := by\n  delta Allowed1; infer_instance",
                "/-- The call of f. -/\ndef Covered0 (x : Nat) : Prop :=\n  Allowed1 x",
                "def outcome (x : Nat) : Prop :=\n  Allowed1 x"]
    first, second = version("Model.a"), version("Model.b")
    second[4] = second[4].replace("call of f", "call of g")
    assert once_for_all_versions([first, second]) == (tuple(first), (
        second[0], second[1], second[4].replace("Allowed1", "Version0.Allowed1"),
        second[5].replace("Allowed1", "Version0.Allowed1")))


@pytest.mark.parametrize("text", ["def Other (Allowed0 : Nat) : Prop :=\n  Allowed0 = 1", "def Other : Prop :=\n  _root_.D.Allowed0",
                                  "def Other (Version0 : Nat) : Prop :=\n  True"], ids=["binder", "from-the-root", "version"])
def test_nothing_is_moved_if_a_name_could_mean_something_else(text: str) -> None:
    blocks = ["def Allowed0 : Prop :=\n  True", text]
    assert once_for_all_versions([blocks, blocks]) == (tuple(blocks), tuple(blocks))
    assert once_for_all_versions([blocks[:1], blocks[:1]]) == (tuple(blocks[:1]), ())


def test_the_way_to_decide_a_long_condition_is_written_once() -> None:
    def long(name: str, *ways: str) -> str:
        return f"instance : Decidable ({name}) := by\n  delta {name}; repeat' first\n" + "\n".join(f"    | {way}" for way in ways)
    short = "instance : Decidable (C) := by\n  delta C; infer_instance"
    tactic, *blocks = one_proof([long("A", "exact a"), short, long("B", "exact a", "exact b")])
    assert blocks == [f"instance : Decidable (A) := by\n  {BY_PARTS} A", short, f"instance : Decidable (B) := by\n  {BY_PARTS} B"]
    assert f'local macro "{BY_PARTS}" what:ident' in tactic and "| exact a\n    | exact b" in tactic
    assert one_proof([short]) == (short,)


def test_the_text_of_a_version_has_what_it_names_of_an_earlier_one() -> None:
    """The search looks there for the variables that a statement names, and for numbers worth trying."""
    needs = "not_in_variable(p)", *(f"u8(p + {n}) ≠ {200 + n} ∨ {LIST}" for n in range(2)), "p ≠ variable(text@src/a.cpp)"
    scene = Scene.of(*needs, parameters=COPY, variables=(
        ModelVariable("text@src/a.cpp", "text", "int", 4, False),)).compiled_twice(needs=needs)
    short = scene.in_form(Form.JOINED)
    own, text = (stated.text_of(short, f"{short.module}.Version{n}") for n in (0, 1))
    assert '.glob "text@src/a.cpp"' in own and set(re.findall(r'\(CxxModel\.Ptr\.loc \(\.glob "[^"]+"\) 0\)', own)) == set(
        re.findall(r'\(CxxModel\.Ptr\.loc \(\.glob "[^"]+"\) 0\)', text))
    assert [stated.read(short, f"{short.module}.Version{n}").places for n in (0, 1)] == [{"text@src/a.cpp"}] * 2
    assert re.findall(r"^def (?:Allowed|Limits)\w* ", text, re.MULTILINE)[0] == "def Allowed "
    assert text.count("def Allowed1 ") == 1 and "(201 : Int)" in text and "Decidable (Allowed1" not in text


def test_a_statement_that_is_still_too_long_is_joined(monkeypatch: pytest.MonkeyPatch) -> None:
    rows = " ∧ ".join(f"u32(ptr(p + 8 * i) + {4 * k}) ≤ 99" for k in range(12))
    scene = Scene.of("ptr(p) ≠ null", *(f"every(i, {n}, ptr(p + 8 * i) = null ∨ ({rows}))" for n in range(7, 10)), parameters=COPY)
    named, short, joined = (scene.in_form(form) for form in list(Form)[1:])
    lengths = [longest_text(row) for row in (named, short, joined)]
    assert lengths == sorted(lengths, reverse=True) and len(set(lengths)) == 3
    assert lengths[0] == len(named.source) > len(with_definitions(named))  # the source counts too
    monkeypatch.setattr(render, "_NAME_READS_FROM", 0)
    for limit, expected in ((lengths[0], named), (lengths[0] - 1, short), (lengths[1] - 1, joined)):
        monkeypatch.setattr(render, "LONGEST", limit)
        assert scene.statement(NO_UB) == expected
    monkeypatch.setattr(render, "LONGEST", lengths[2] - 1)
    with pytest.raises(render.NotRendered, match="too long to be kept, or to be read"):
        scene.statement(NO_UB)


@pytest.mark.parametrize("form", list(Form)[1:], ids=lambda form: form.name)
def test_the_search_reads_every_form(form: Form) -> None:
    asked = ensures("result.toNat = 0")
    row = TWICE.in_form(form, asked)
    for space in ("Version0", "Version1"):
        now = stated.read(row, f"{row.module}.{space}")
        assert now.allowed and now.unread == ()
