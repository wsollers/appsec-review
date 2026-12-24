"""One statement about several compiled versions of a function."""
from __future__ import annotations

import re
from dataclasses import replace
from typing import Any

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import uncovered_locations
from appsec_review.lean.determination.dependencies import DecisionState
from appsec_review.lean.determination.helper_module import shared_modules
from appsec_review.lean.determination.identity import SourceLocation
from appsec_review.lean.determination.inventory import CallGraph
from appsec_review.lean.determination.result import DeterminationResult
from tests.unit.lean_determination.examples import FUNCTIONS, PATH, Target, claim, function, sha, tool
from tests.unit.lean_determination.scenes import NO_UB, UNITS, Scene, ensures

NEED = "plain(p, n.toNat)"
SHORT = ensures("result.toNat ≤ n.toNat")
STOPS = replace(NO_UB, may_abort=True)
NO_MODEL: dict[str, Any] = {
    "status": V.FunctionModelStatus.NOT_MODELED, "model_symbol": None, "model_sha256": None,
    "model_text_sha256": None, "result_type": None,
    "not_modeled_reason": V.NotModeledReason.INLINE_ASSEMBLY, "not_modeled_detail": "asm at line 3",
    "unchecked_limits": None, "unchecked_elements": None, "unchecked_use": None,
    "model_text_sha256": None}
READ_U16 = SourceLocation(PATH, 4, None, None, "read_u16", sha("line"))
CALLERS = (V.DependencyKind.DIRECT_CALLERS, "read_u16")
WRONG_RESULT = claim(Target(), cwe=None, hint=None, statement="parse returns more than the length it was given.")


def test_one_statement_asks_the_same_of_every_version_under_its_own_preconditions() -> None:
    scene = Scene.of(NEED).compiled_twice(needs=("n.toNat ≤ 8",))
    found = scene.frozen(WRONG_RESULT, SHORT)
    assert found.stated_functions == ("parse", "parse_b")
    assert (found.precondition_ids, set(found.model_functions)) == (("p0", "q0"), {"parse", "parse_b", "read_u16"})
    assert found.statement.imports == ("CxxModel", shared_modules()[0][0], "Model.t.parse", "Model.t.parse_b")

    source, space = found.statement.source, found.statement.constant.removesuffix(".statement")
    head, first, second = re.split(r"\nnamespace Version\d\n", source.partition("\nend Version1\n")[0])
    assert head.count(f"namespace {space}\n") == 1 and "def Allowed" not in head
    for part, model, need, other in ((first, "parse", "plain'", "8 : Int"), (second, "parse_b", "8 : Int", "plain'")):
        allowed = part.partition("def Allowed")[2].partition("instance")[0]
        assert f"Model.t.{model}.run " in part and need in allowed and other not in allowed
        for name in ("outcome", "Holds", "situations", "Occurs", "satisfiable", "exercised", "statement"):
            assert part.count(f"def {name} ") == 1
    assert source.endswith(f"def statement : Prop :=\n  Version0.statement ∧ Version1.statement\n\nend {space}\n")


def test_the_chosen_version_comes_first_and_a_single_one_has_no_numbers() -> None:
    scene, row = Scene.of(NEED).compiled_twice(), claim(Target())
    assert scene.frozen(row, function_id="parse_b").stated_functions == ("parse_b", "parse")
    single = Scene.of(NEED).frozen(row)
    assert single.other_versions == () and "Version" not in single.statement.source


def test_the_reading_says_once_what_all_versions_share_and_names_the_rest() -> None:
    scene = Scene.of(NEED).compiled_twice(needs=("n.toNat ≤ 8",))
    reading = scene.reading(WRONG_RESULT, scene.frozen(WRONG_RESULT, SHORT))
    assert "covers 2: those from src/server.cpp and src/tool.cpp" in reading.claimed[0]
    assert "Version0 and Version1, in this order" in reading.claimed[0]
    assert sum(line.startswith("When it returns") for line in reading.claimed) == 1
    first, second = (f"In the version from {unit}: Precondition 1, " for unit in UNITS)
    assert [line.partition("which")[0] for line in reading.assumed if "Precondition 1" in line] == [first, second]
    assert any(line.startswith(f"Any compiled version of {scene.manifest.functions[0].qualified_name} that the contract")
               for line in reading.left_out)


@pytest.mark.parametrize(("settings", "why"), [
    (NO_MODEL, "has no model: asm at line 3"),
    ({"listed": False}, "is not in the component contract"),
    ({"result_type": "BitVec 16"}, "the property cannot be written for it"),
    ({"needs": ("n.toNat = 0",)}, "the property cannot be written for it"),
], ids=["no-model", "not-in-contract", "other-result", "always-true-there"])
def test_a_version_that_cannot_be_stated_is_left_out_and_blocks_a_refutation(settings: dict[str, Any], why: str) -> None:
    scene, row = Scene.of(NEED).compiled_twice(**settings), WRONG_RESULT
    found = scene.frozen(row, ensures("n.toNat = 0 → result.toNat = 0") if "needs" not in settings else
                         ensures("n.toNat = 0 ∨ result.toNat = 0"))
    assert found.other_versions == () and "Version" not in found.statement.source
    line, = (line for line in scene.reading(row, found).left_out if "IS NOT COVERED" in line)
    assert UNITS[1] in line and why in line and "can confirm the finding but not dismiss it" in line
    state = DecisionState(scene.contract, scene.manifest, scene.graph, {}, tool("checker"), sha("s"), sha("n"))
    assert uncovered_locations(row, found, state) == row.locations


def test_a_version_that_only_the_inventory_knows_blocks_a_refutation_too() -> None:
    scene, row = Scene.of(NEED).compiled_twice(listed=False), claim(Target())
    scene = replace(scene, manifest=replace(scene.manifest, functions=tuple(
        item for item in scene.manifest.functions if item.function_id != "parse_b")))
    found = scene.frozen(row)
    assert any(line.startswith("Any compiled version of parse that the contract does not list. If")
               for line in scene.reading(row, found).left_out)
    state = DecisionState(scene.contract, scene.manifest, scene.graph, {}, tool("checker"), sha("s"), sha("n"))
    assert uncovered_locations(row, found, state) == row.locations


def test_the_chosen_version_itself_is_never_left_out() -> None:
    scene = Scene.of(NEED).compiled_twice(**NO_MODEL)
    refused = scene.freeze(claim(Target()), function_id="parse_b")
    assert isinstance(refused, DeterminationResult)
    assert refused.undecided_reason is V.UndecidedReason.FUNCTION_NOT_MODELED


def test_a_stop_is_accepted_in_the_versions_that_have_one() -> None:
    row = claim(Target())
    scene = Scene.of(NEED).compiled_twice().ending("assert_failed", function_id="parse_b")
    found = scene.frozen(row, STOPS)
    first, second = found.statement.source.partition("namespace Version0")[2].split("namespace Version1")
    assert found.property.may_abort and "def Place" not in first and "def Place" in second
    refused = Scene.of(NEED).compiled_twice().freeze(row, STOPS)
    assert isinstance(refused, DeterminationResult) and "may_abort" in refused.explanation


def test_a_statement_is_refused_when_one_version_cannot_show_the_failure() -> None:
    alone: dict[str, Any] = {"possible_errors": (), "callees": ()}
    refused = Scene.of(NEED).compiled_twice(**alone).freeze(claim(Target()))
    assert isinstance(refused, DeterminationResult)
    assert f"from {UNITS[1]} has no operation that could report out_of_bounds_read" in refused.explanation


def test_shared_claimed_code_needs_every_version_that_calls_it() -> None:
    row = claim(Target(), locations=(READ_U16,))
    assert Scene.of(NEED, pin=CALLERS).compiled_twice().frozen(row).other_versions == ("parse_b",)
    refused = Scene.of(NEED, pin=CALLERS).compiled_twice(**NO_MODEL).freeze(row)
    assert isinstance(refused, DeterminationResult) and f"called by parse, as compiled in {UNITS[1]}" in refused.explanation
    assert not refused.explanation.endswith(",")


def test_claimed_code_with_its_own_copy_in_a_version_left_out_can_still_confirm() -> None:
    row = claim(Target(), locations=(READ_U16,))
    both = Scene.of(NEED, pin=CALLERS).compiled_twice("parse", "read_u16")
    assert set(both.frozen(row).model_functions) == {"parse", "parse_b", "read_u16", "read_u16_b"}
    scene = Scene.of(NEED, pin=CALLERS).compiled_twice("parse", "read_u16", **NO_MODEL)
    found = scene.frozen(row)
    assert set(found.model_functions) == {"parse", "read_u16"}
    state = DecisionState(scene.contract, scene.manifest, scene.graph, {}, tool("checker"), sha("s"), sha("n"))
    assert uncovered_locations(row, found, state) == (READ_U16,)


def test_code_that_only_a_left_out_version_runs_is_not_covered_by_the_others() -> None:
    scene = Scene.of(NEED).compiled_twice("parse", "read_u16", **NO_MODEL)
    extra = function("only_there", 61, "extra")
    inventory = scene.graph.inventory
    rows = tuple(replace(row, callees=(*row.callees, "only_there")) if row.key == f"parse@{UNITS[1]}" else row
                 for row in inventory.functions)
    graph = CallGraph(replace(inventory, functions=(*rows, extra)))
    scene = replace(scene, graph=graph, manifest=replace(scene.manifest, inventory=graph.inventory.ref))
    refused = scene.freeze(claim(Target(functions=(*FUNCTIONS, extra)), locations=(
        SourceLocation(PATH, 64, None, None, "only_there", sha("line")),)))
    assert isinstance(refused, DeterminationResult) and "parse does not call it" in refused.explanation


def test_a_reading_is_refused_for_a_statement_that_hides_a_version() -> None:
    scene, row = Scene.of(NEED).compiled_twice(), claim(Target())
    found = scene.frozen(row)
    with pytest.raises(ValueError, match="does not cover exactly the compiled versions"):
        scene.reading(row, replace(found, other_versions=()))
