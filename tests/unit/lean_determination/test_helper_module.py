"""The module of definitions that statements share, and what a reader gets of it."""
from __future__ import annotations

from dataclasses import replace
import re

import pytest

from appsec_review.lean.determination import expressions, helper_module
from appsec_review.lean.determination.helper_module import used_definitions, with_definitions
from appsec_review.lean.determination.proposition import StatementModule
from tests.unit.lean_determination.scenes import NO_UB, Scene, ensures
from tests.unit.lean_determination.test_library_statements import BOX


@pytest.fixture
def fresh() -> object:
    helper_module.every_module.cache_clear()
    yield
    helper_module.every_module.cache_clear()


def names(texts: tuple[str, ...]) -> set[str]:
    return {name for text in texts for name in helper_module._DEFINED.findall(text)}


def test_a_changed_definition_changes_every_statement(monkeypatch: pytest.MonkeyPatch, fresh: object) -> None:
    before = Scene.of("n.toNat = 1").statement(NO_UB)
    assert "aligned'" not in names(used_definitions(before))
    text = expressions.HELPERS["aligned'"]
    monkeypatch.setattr(helper_module, "HELPERS", {**expressions.HELPERS, "aligned'": f"{text}\n-- changed"})
    helper_module.every_module.cache_clear()
    after = Scene.of("n.toNat = 1").statement(NO_UB)
    assert after.source != before.source and after.module != before.module
    assert [row.name for row in after.modules] != [row.name for row in before.modules]


def test_a_later_definition_changes_only_the_statements_that_use_it() -> None:
    first, *later = helper_module.every_module()
    plain = Scene.of("n.toNat = 1").statement(NO_UB)
    assert [row.name for row in plain.modules] == [first[0]]
    for condition, name in (("different_objects(p, out)", "differentObjects'"), ("dangling(p)", "dangling'"),
                            ("not_in_variable(p)", "notInVariable'"), ("in_variable(p, variable(text))", "inVariable'")):
        (own,) = [row for row in later if name in names((row[1],))]
        using = Scene.of("n.toNat = 1", condition).statement(NO_UB)
        assert name not in first[1]
        assert [row.name for row in using.modules] == [first[0], own[0]] and f"import {own[0]}\n" in using.source
        assert own[1].startswith(f"import {first[0]}\n") and name in names(used_definitions(using))


def test_every_definition_is_in_one_module() -> None:
    found = [name for _, text in helper_module.every_module() for name in helper_module._DEFINED.findall(text)]
    assert len(found) == len(set(found)) and set(expressions.HELPERS) < set(found)


def test_reader_gets_what_a_definition_uses_and_nothing_else() -> None:
    statement = Scene.of("terminated(p)").statement(NO_UB)
    assert names(used_definitions(statement)) == {"length'", "untilZero'", "object'", "returned'"}
    text = with_definitions(statement)
    assert names((text,)) == names((statement.source, *used_definitions(statement)))


def test_reader_gets_every_condition_but_not_how_lean_decides_it() -> None:
    statement = Scene.of("terminated(p)").statement(NO_UB)
    source, text = statement.source, with_definitions(statement)
    note, *rest = text.partition("\n\n/-! The definitions it uses")[0].split("\n\n")
    assert note.startswith("/- Left out, because it does not change what the statement means: the instances with which Lean")
    assert "\ninstance " in source and "\ninstance" not in text and "infer_instance" not in text
    assert rest == [
        found for block in source.rstrip("\n").split("\n\n")
        if (found := re.split(r"^instance ", block, flags=re.MULTILINE)[0].rstrip("\n"))]


@pytest.mark.parametrize(("needs", "left_out"), [
    (("string(b)",), "row"), (("apart(string(b), q, n.toNat)",), "row"),
    (("entry(b, 16, 0) = q",), "string"),
    (("map(b, 64) ∧ each(i, u64(b + 40), string(entry(b, 64, i)))", "distinct(string(b, 4))"), "cText")], ids=["string", "apart", "entry", "map"])
def test_reader_gets_every_word_that_is_used_and_the_names_of_the_rest(needs: tuple[str, ...], left_out: str) -> None:
    statement = Scene.of(*needs, parameters=BOX).statement(NO_UB)
    text = with_definitions(statement)
    note, _, rest = text.partition(" -/")
    kept, gone = set(helper_module._DECLARED.findall(rest)), set(re.findall(r"[\w.']+", note))
    for name in (helper_module.OBJECTS, helper_module.MAPS):
        source = next((row.source for row in statement.modules if row.name == name), "")
        there = set(helper_module._DECLARED.findall(source))
        assert there == (there & kept) | (there & gone) and not there & kept & gone
        # A name of the module that the reader sees anywhere is explained.
        used = {word for word in re.findall(r"[\w.']+", re.sub(r"/-.*?-/", "", rest, flags=re.DOTALL))}
        assert not {row for row in there & gone if used & {row, f"{name}.{row}"}}
    assert left_out in gone


def test_reader_gets_what_only_another_module_of_the_statement_uses() -> None:
    statement = Scene.of("n.toNat = 1").statement(ensures("result.toNat = 0"))
    other = StatementModule("Library.of_1", "import CxxModel\n\ndef Library.whole := Determination.aligned'\n")
    text = with_definitions(replace(statement, modules=(*statement.modules, other)))
    assert "def aligned'" not in with_definitions(statement)
    assert "def aligned'" in text and "`Library.of_1`" in text and other.source.strip() in text
