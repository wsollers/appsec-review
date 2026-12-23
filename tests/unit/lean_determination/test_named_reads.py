"""Names for repeated reads change how a statement looks and nothing that it says."""
from __future__ import annotations

import re

import pytest

from appsec_review.lean.determination import render, stated
from appsec_review.lean.determination.helper_module import with_definitions
from appsec_review.lean.determination.named_reads import with_names, written_out
from appsec_review.lean.determination.proposition import LeanStatement
from tests.unit.lean_determination.scenes import COPY, NO_UB, Scene
from tests.unit.lean_determination.test_outside import calling

LIST = " ∧ ".join(f"(ptr(p) = null ∨ u32(ptr(p) + {4 * row}) ≤ 99)" for row in range(12))
OUTSIDE = f"returns; requires {LIST.replace('(p)', '(arg2)')}; ensures {LIST.replace('(p)', '(arg2)')}"


def both(scene: Scene, monkeypatch: pytest.MonkeyPatch) -> tuple[LeanStatement, LeanStatement]:
    """The statement as it is, and as it would be if it counted as long."""
    plain = scene.statement(NO_UB)
    monkeypatch.setattr(render, "_NAME_READS_FROM", 0)
    return plain, scene.statement(NO_UB)


def without_hash(text: str) -> str:
    return re.sub(r"of_parse_[0-9a-f]+", "of_parse", text)


def test_a_repeated_read_gets_one_name() -> None:
    first, second = "(pointer' mem' (moved' p (8 : Int)))", "(number' mem' ({0}.getD .null) 4)"
    second = second.format(first)
    condition = f"(({first}.isSome = true) ∧ (({second}.isSome = true) ∧ (({second}.getD 0) = (({first}.getD .null)))))"
    named = with_names(condition)
    assert named == ("(let read1' := pointer' mem' (moved' p (8 : Int));\n   let read2' := number' mem' (read1'.getD .null) 4;\n   "
                     "((read1'.isSome = true) ∧ ((read2'.isSome = true) ∧ ((read2'.getD 0) = ((read1'.getD .null))))))")
    assert written_out(named) == condition
    assert written_out(f"def A := {named} ∧\n  {named}\n") == f"def A := {condition} ∧\n  {condition}\n"


@pytest.mark.parametrize("condition", [
    "((pointer' mem' p).isSome = true)",
    "(∀ i'' : Nat, i'' < 9 → (((number' mem' (moved' p (i'' : Int)) 1).isSome = true) ∧ "
    "((number' mem' (moved' p (i'' : Int)) 1).getD 0) = 7))",
    "(((pointer' mem' p) = x) ∧ ((pointer' after' p) = x))",
], ids=["once", "index", "two-memories"])
def test_other_reads_stay_as_they_are(condition: str) -> None:
    assert with_names(condition) == condition


A_ROW = "(pointer' mem' (moved' p ((8 : Int) * (i'' : Int))))"
LAST = "(pointer' mem' (moved' p (400 : Int)))"
CELL = f"(number' mem' (moved' ({A_ROW}.getD .null) (k'' : Int)) 1)"


def test_a_read_that_uses_an_index_gets_its_name_where_the_index_is() -> None:
    row, cell = f"({A_ROW}.isSome = true)", f"(({CELL}.isSome = true) ∧ (({CELL}.getD 0) < ({LAST}.getD .null)))"
    condition = (f"((({LAST}.isSome = true) ∧ ({LAST} = p)) ∧ (∀ i'' : Nat, i'' < 9 → ({row} ∧ (∀ k'' : Nat, k'' < 5 → {cell}))) ∧ "
                 f"((List.range (3)).flatMap fun (i'' : Nat) => (if {row} then [({A_ROW}.getD .null)] else [] : List Ptr)))")
    named = with_names(condition, indexed=True)
    assert named == (
        "(let read1' := pointer' mem' (moved' p (400 : Int));\n   (((read1'.isSome = true) ∧ (read1' = p)) ∧ (∀ i'' : Nat, i'' < 9 → "
        "(let read2' := pointer' mem' (moved' p ((8 : Int) * (i'' : Int)));\n   ((read2'.isSome = true) ∧ (∀ k'' : Nat, k'' < 5 → "
        "(let read3' := number' mem' (moved' (read2'.getD .null) (k'' : Int)) 1;\n   "
        "((read3'.isSome = true) ∧ ((read3'.getD 0) < (read1'.getD .null)))))))) ∧ "
        "((List.range (3)).flatMap fun (i'' : Nat) => (let read2' := pointer' mem' (moved' p ((8 : Int) * (i'' : Int)));\n   "
        "(if (read2'.isSome = true) then [(read2'.getD .null)] else [] : List Ptr)))))")
    assert written_out(named) == condition
    assert written_out(f"{named} ∧\n  {named}") == f"{condition} ∧\n  {condition}"


def test_the_number_of_values_is_read_outside() -> None:
    count = "(number' mem' (moved' p (i'' : Int)) 4)"
    inner = f"(∀ k'' : Nat, k'' < ({count}.getD 0) → (({count}.getD 0) = k''))"
    named = with_names(f"(∀ i'' : Nat, i'' < 9 → {inner})", indexed=True)
    assert named == ("(∀ i'' : Nat, i'' < 9 → (let read1' := number' mem' (moved' p (i'' : Int)) 4;\n   "
                     "(∀ k'' : Nat, k'' < (read1'.getD 0) → ((read1'.getD 0) = k''))))")


def test_only_a_statement_that_is_hard_to_read_gets_names(monkeypatch: pytest.MonkeyPatch) -> None:
    plain, named = both(Scene.of(LIST, LIST, parameters=COPY), monkeypatch)
    assert "let read" not in plain.source and "let read1' := pointer' mem' p;" in named.source
    assert len(named.source) < len(plain.source)
    # Lean finds out by itself that a short condition is decidable, and it is not longer than its names.
    assert both(Scene.of("ptr(p) = null ∨ u8(ptr(p)) = 1", parameters=COPY), monkeypatch)[1].source.count("let read") == 0


def test_reads_with_an_index_get_names_only_if_the_statement_is_too_long_without_them(
        monkeypatch: pytest.MonkeyPatch) -> None:
    rows = " ∧ ".join(f"u32(ptr(p + 8 * i) + {4 * k}) ≤ 99" for k in range(12))
    scene = Scene.of("ptr(p) ≠ null", f"every(i, 9, ptr(p + 8 * i) = null ∨ ({rows}))", parameters=COPY)
    plain, named = both(scene, monkeypatch)
    assert "let read" not in named.source.partition("∀ i''")[2]
    monkeypatch.setattr(render, "LONGEST", len(with_definitions(named)))
    assert scene.statement(NO_UB) == named
    monkeypatch.setattr(render, "LONGEST", len(with_definitions(named)) - 1)
    short = scene.statement(NO_UB)
    assert "i'' < 9 → (let read1' := pointer' mem' (moved' p " in short.source
    assert len(short.source) < len(named.source)
    assert stated.read(short, short.module) == stated.read(plain, plain.module)
    monkeypatch.setattr(render, "LONGEST", len(with_definitions(short)) - 1)
    with pytest.raises(render.NotRendered, match="too long to be read"):
        scene.statement(NO_UB)


@pytest.mark.parametrize("scene", [Scene.of(LIST, LIST, parameters=COPY), calling(OUTSIDE)], ids=["needs", "outside"])
def test_the_search_reads_the_same_conditions(scene: Scene, monkeypatch: pytest.MonkeyPatch) -> None:
    plain, named = both(scene, monkeypatch)
    assert named.source != plain.source and named.module != plain.module
    texts = [without_hash(stated.text_of(row, row.module)) for row in (plain, named)]
    assert texts[0] == texts[1]
    assert stated.read(plain, plain.module) == stated.read(named, named.module)
