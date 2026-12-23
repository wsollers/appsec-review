"""Names for repeated reads change how a statement looks and nothing that it says."""
from __future__ import annotations

import re

import pytest

from appsec_review.lean.determination import render, stated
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


def test_only_a_statement_that_is_hard_to_read_gets_names(monkeypatch: pytest.MonkeyPatch) -> None:
    plain, named = both(Scene.of(LIST, LIST, parameters=COPY), monkeypatch)
    assert "let read" not in plain.source and "let read1' := pointer' mem' p;" in named.source
    assert len(named.source) < len(plain.source)
    # Lean finds out by itself that a short condition is decidable, and it is not longer than its names.
    assert both(Scene.of("ptr(p) = null ∨ u8(ptr(p)) = 1", parameters=COPY), monkeypatch)[1].source.count("let read") == 0


@pytest.mark.parametrize("scene", [Scene.of(LIST, LIST, parameters=COPY), calling(OUTSIDE)], ids=["needs", "outside"])
def test_the_search_reads_the_same_conditions(scene: Scene, monkeypatch: pytest.MonkeyPatch) -> None:
    plain, named = both(scene, monkeypatch)
    assert named.source != plain.source and named.module != plain.module
    texts = [without_hash(stated.text_of(row, row.module)) for row in (plain, named)]
    assert texts[0] == texts[1]
    assert stated.read(plain, plain.module) == stated.read(named, named.module)
