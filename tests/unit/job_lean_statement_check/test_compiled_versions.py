"""A statement about a function that the build compiles more than once."""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from appsec_review.jobs.job_lean_statement_check.questions import questions_about
from appsec_review.lean.determination.statement_check import StatementCheckRequest
from appsec_review.lean.determination.vocabulary import CheckSubject
from tests.unit.job_lean_statement_check.scene import SOURCE, code_of, finding, target
from tests.unit.lean_determination.examples import function
from tests.unit.lean_determination.scenes import UNITS, Scene
from tests.unit.lean_determination.test_versions import NO_MODEL

NEED = "plain(p, n.toNat)"


def compiled_twice(**settings: Any) -> Scene:
    """``parse`` and its caller ``serve`` are in a header that both ``UNITS`` include."""
    return Scene.of(NEED, target=target()).compiled_twice("parse", "serve", **settings)


def statement(scene: Scene, root: Path) -> StatementCheckRequest:
    claim = finding()
    found = questions_about(code_of(scene, root, SOURCE), {claim.claim_id: claim}, [scene.frozen(claim)])
    assert found.unasked == ()
    (request,) = (row.request for row in found.tasks if row.subject is CheckSubject.LEAN_STATEMENT)
    return request


def test_every_covered_version_is_named_with_its_callers(tmp_path: Path) -> None:
    request = statement(compiled_twice(), tmp_path)
    assert "in each compiled version" in request.question
    assert "int serve(" in "\n".join(row.text for row in request.excerpts)
    for unit in UNITS:
        (line,) = (row for row in request.omitted if row.startswith(f"parse (compiled in {unit}) is covered"))
        assert f"serve (compiled in {unit}) at src/packet.cpp:9" in line


@pytest.mark.parametrize("settings", [NO_MODEL, {"listed": False}], ids=["no-model", "not-in-contract"])
def test_a_version_that_is_not_covered_is_named_as_such(tmp_path: Path, settings: dict[str, Any]) -> None:
    omitted = statement(compiled_twice(**settings), tmp_path).omitted
    assert [row.startswith(f"parse (compiled in {UNITS[1]}) is NOT covered") for row in omitted
            if "covered by the statement" in row].count(True) == 1
    assert any(row.startswith(f"parse (compiled in {UNITS[0]}) is covered") for row in omitted)


def test_a_version_that_nothing_calls_is_not_confused_with_the_other(tmp_path: Path) -> None:
    omitted = statement(Scene.of(NEED, target=target()).compiled_twice("parse"), tmp_path).omitted
    assert f"Nothing in the source calls parse (compiled in {UNITS[1]})." in omitted
    assert not any(row.startswith("Nothing in the source calls") and UNITS[0] in row for row in omitted)


def test_a_function_compiled_once_is_asked_about_without_versions(tmp_path: Path) -> None:
    request = statement(Scene.of(NEED, target=target()), tmp_path)
    assert "version" not in request.question and not any("version" in row for row in request.omitted)
    assert "int serve(" not in "\n".join(row.text for row in request.excerpts)


def test_the_limits_are_asked_about_for_the_entry_of_every_version(tmp_path: Path) -> None:
    """Each of the two programs has its own ``main``, which calls ``serve``."""
    own, claim = target(), finding()
    main = function("main", 12, "main", ("serve",), end_line=14, source_text_sha256=None)
    scene = Scene.of(NEED, target=replace(own, functions=(*own.functions, main))).compiled_twice(
        "parse", "serve", "main")
    found = questions_about(code_of(scene, tmp_path, SOURCE), {claim.claim_id: claim}, [scene.frozen(claim)])
    assert found.unasked == ()
    assert [row.subject_id for row in found.tasks if row.subject is CheckSubject.INPUT_LIMITS] == ["parse", "parse_b"]
