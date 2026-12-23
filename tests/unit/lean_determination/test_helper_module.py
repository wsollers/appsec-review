"""The module of definitions that statements share, and what a reader gets of it."""
from __future__ import annotations

from dataclasses import replace

import pytest

from appsec_review.lean.determination import expressions, helper_module
from appsec_review.lean.determination.helper_module import used_definitions, with_definitions
from appsec_review.lean.determination.proposition import StatementModule
from tests.unit.lean_determination.scenes import NO_UB, Scene, ensures


@pytest.fixture
def fresh() -> object:
    helper_module.helper_module.cache_clear()
    yield
    helper_module.helper_module.cache_clear()


def names(texts: tuple[str, ...]) -> set[str]:
    return {name for text in texts for name in helper_module._DEFINED.findall(text)}


def test_a_changed_definition_changes_every_statement(monkeypatch: pytest.MonkeyPatch, fresh: object) -> None:
    before = Scene.of("n.toNat = 1").statement(NO_UB)
    assert "aligned'" not in names(used_definitions(before))
    text, needs = expressions.HELPERS["aligned'"]
    monkeypatch.setattr(helper_module, "HELPERS", {**expressions.HELPERS, "aligned'": (f"{text}\n-- changed", needs)})
    helper_module.helper_module.cache_clear()
    after = Scene.of("n.toNat = 1").statement(NO_UB)
    assert after.source != before.source and after.module != before.module
    assert [row.name for row in after.modules] != [row.name for row in before.modules]


def test_reader_gets_what_a_definition_uses_and_nothing_else() -> None:
    statement = Scene.of("terminated(p)").statement(NO_UB)
    assert names(used_definitions(statement)) == {"length'", "untilZero'", "object'", "returned'"}
    text = with_definitions(statement)
    assert text.startswith(statement.source.rstrip("\n"))
    assert all(part in text for part in used_definitions(statement)) and "def writable'" not in text


def test_reader_gets_what_only_another_module_of_the_statement_uses() -> None:
    statement = Scene.of("n.toNat = 1").statement(ensures("result.toNat = 0"))
    other = StatementModule("Library.of_1", "import CxxModel\n\ndef Library.whole := Determination.aligned'\n")
    text = with_definitions(replace(statement, modules=(*statement.modules, other)))
    assert "def aligned'" not in with_definitions(statement)
    assert "def aligned'" in text and "`Library.of_1`" in text and other.source.strip() in text
