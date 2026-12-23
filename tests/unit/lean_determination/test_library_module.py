"""The Lean module of a described library, and the statement that its stand-in has to meet."""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from appsec_review.lean.determination.expressions import ExpressionError
from appsec_review.lean.determination.libraries import TypeSize
from appsec_review.lean.determination.library_module import library_module, stand_in_statement

from .boxes import SIZES, box, described, symbols


def test_module_is_named_after_its_text() -> None:
    first = library_module(box()[1])
    assert first.name in first.source
    assert library_module(box()[1]) == first
    # A statement is about the type Meaning of exactly one module, so other sizes need another module.
    assert library_module(box(sizes=(TypeSize("box", 24, 8), SIZES[1]))[1]).name != first.name


def test_descriptions_of_functions_do_not_change_the_module() -> None:
    other = library_module(box(described("grow", "returns; alters box(arg1)"))[1])
    assert other.name == library_module(box()[1]).name


def test_every_function_is_in_the_statement_for_the_stand_in() -> None:
    library, use = box()
    source = stand_in_statement(library, use).source
    for number, row in enumerate(library.functions):
        assert f'(ext\' "{row.symbols[0].symbol}"' in source and f"Outside{number} library' ext'" in source
    assert "Lawful" in source and "Rich" in source
    # make and add may throw. That alone must not be a way to meet what is said about their return.
    needed = source[source.index("def statement : Prop"):]
    assert [row for row in ("Returns0", "Throws0", "Returns1", "Returns7", "Throws7") if f"{row} library'" in needed] == [
        "Returns0", "Returns7", "Throws7"]


def _several(text: str = "returns; requires box(arg1)", ends: bool = False, **compiled: str) -> Callable[[dict[str, Any]], object]:
    return described("several", text, symbols=symbols(**compiled), ends_by_exception=ends)


def test_statement_for_the_stand_in_names_the_function_whose_type_does_not_fit() -> None:
    with pytest.raises(ExpressionError, match="several: "):
        stand_in_statement(*box(_several(a="void (i64)")))


def test_functions_of_one_entry_with_equal_types_share_their_definitions() -> None:
    source = stand_in_statement(*box(_several(a="void (ptr)", b="void (ptr)", c="i32 (ptr)"))).source
    assert "∀ symbol' ∈ [\"a\", \"b\"]" in source and "Covered9" in source and "Covered10" not in source


def test_function_that_may_end_the_program_has_its_own_definitions() -> None:
    source = stand_in_statement(*box(_several("returns or ends; requires box(arg1)", True, a="void (ptr)", b="void (ptr)"))).source
    assert "place' = \"a\"" in source and "place' = \"b\"" in source


def test_functions_of_the_stand_in_change_no_variable() -> None:
    # It has to show at least what every statement assumes, and a statement can take the variables to stay the same.
    source = stand_in_statement(*box(_several("returns; requires box(arg1); changes variables", a="void (ptr, ptr)"))).source
    assert not any(name in source for name in ("variedBut'", "calledBack'", "varied'"))


def _question(**changed: object) -> Callable[[dict[str, Any]], object]:
    return lambda raw: raw["terms"]["questions"][0].update(changed)


@pytest.mark.parametrize(("change", "sizes", "message"), [
    (_question(name="old"), SIZES, "already has a meaning"),
    (_question(name="writable"), SIZES, "already has a meaning"),
    (_question(name="string"), SIZES, "already has a meaning"),
    (_question(parameters=[{"name": "k", "type": "number"}]), SIZES, "asks nothing of an object"),
    (lambda raw: None, SIZES[:1], "does not give the size of place"),
])
def test_words_without_a_clear_meaning_are_refused(
        change: Callable[[dict[str, Any]], object], sizes: tuple[TypeSize, ...], message: str) -> None:
    def changed(raw: dict[str, Any]) -> None:
        change(raw)
        raw["functions"] = raw["functions"][:0] + [row for row in raw["functions"] if row["entry_id"] == "drop"]
    with pytest.raises(ExpressionError, match=message):
        library_module(box(changed, sizes)[1])


def test_two_libraries_cannot_share_a_word() -> None:
    words = library_module(box()[1]).words
    with pytest.raises(ExpressionError, match="box is a word of library box-1 and of library box-1"):
        words.along_with([words])
