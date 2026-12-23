"""What a described call may do to variables of the program and to ``errno`` without its description saying so."""
from __future__ import annotations

from dataclasses import replace
import re

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.expressions import ExpressionError
from appsec_review.lean.determination.libraries import outside_id
from appsec_review.lean.determination.model import BoundaryBody, BoundaryFunction, ModelVariable, ReturnReason
from appsec_review.lean.determination.outside import Outside, Signature
from tests.unit.lean_determination.examples import Target, claim
from tests.unit.lean_determination.scenes import NO_UB, Scene, ensures, left_open
from tests.unit.lean_determination.test_outside import definition, why

OWN = ModelVariable("retries@src/a.cpp", "net::retries", "int", 4, False)
SHARED = ModelVariable("stderr", "stderr", "FILE *", 8, False)
FIXED = ModelVariable("limit", "limit", "const int", 4, True)
PLACE = "returns; ensures result = errno ∧ unchanged(errno, 4)"
ERRNO = "(CxxModel.Ptr.loc (.glob \"(errno)\") 0)"
MINE, THEIRS = '("retries@src/a.cpp", 4)', '("stderr", 8)'
ALL = f"(varied' mem' after' [{MINE}, {THEIRS}])"


def in_project(scene: Scene, symbol: str) -> Scene:
    """The same records if the build compiles ``symbol`` and the contract describes it all the same."""
    body = BoundaryBody(symbol, "src/log.cpp", None, False,
                        (ReturnReason(V.ReturnKind.RETURNS, "It returns.", None, None),), ())
    row = BoundaryFunction.of(symbol, V.BoundarySource.CONTRACT, (f"external:{symbol}",), (body,))
    return replace(scene, manifest=replace(scene.manifest, boundary_functions=(row,)))


def logging(text: str, *needs: str, compiled: str = "void (ptr)", **more: tuple[str, str]) -> Scene:
    """A model with three variables that calls ``log``. No file of the build defines ``stderr``."""
    scene = Scene.of(*needs, outside={"log": (compiled, text), **more}, variables=(OWN, SHARED, FIXED))
    outer = replace(left_open("stderr", "ptr ()"), assumption_id=outside_id("storage", "stderr"),
                    statement="Another file defines stderr.")
    return replace(scene, manifest=replace(
        scene.manifest, generated_assumptions=(*scene.manifest.generated_assumptions, outer),
        functions=tuple(replace(row, assumption_ids=(*row.assumption_ids, outer.assumption_id))
                        if row.function_id == "parse" else row for row in scene.manifest.functions)))


def left(scene: Scene, asked: V.Property = NO_UB) -> str:
    """The memory after a call of ``log``."""
    found = re.search(r"after' = \{ (.*?) with calls", definition(scene.statement(asked).source, "Answer0"))
    assert found is not None
    return found[1]


def test_library_changes_its_own_variables_and_others_only_by_calling_back() -> None:
    assert left(logging("returns")) == (
        f"(varied' mem' after' ([{THEIRS}] ++ (if function' [arg1] then [{MINE}] else [])))")
    assert left(logging("returns", compiled="void (i32)")) == f"(varied' mem' after' [{THEIRS}])"
    assert left(logging("returns; changes variables")) == ALL


def test_code_that_is_not_an_installed_library_changes_every_variable() -> None:
    assert left(in_project(logging("returns"), "log")) == ALL
    scene = logging("returns")
    unlinked = tuple(replace(row, describes=tuple(replace(pin, sha256=None) for pin in row.describes))
                     for row in scene.manifest.generated_assumptions)
    assert left(replace(scene, manifest=replace(scene.manifest, generated_assumptions=unlinked))) == ALL


def test_change_comes_after_the_ranges_and_before_new_objects() -> None:
    scene = in_project(logging("returns; creates; changes arg1, 2"), "log")
    assert left(scene) == (
        f"(grown' (varied' (taken' mem' after' arg1 (2 : Int)) after' [{MINE}, {THEIRS}]) after')")


def test_only_a_statement_that_names_errno_lets_calls_change_it() -> None:
    scene = Scene.of(outside={"log": ("void (i32)", "returns")})
    assert left(scene) == "mem'" and "errno" not in scene.statement(NO_UB).source
    both = Scene.of(outside={"log": ("void (i32)", "returns"), "__errno_location": ("ptr ()", PLACE)}).statement(NO_UB).source
    assert re.findall(r"after' = \{ (.*?) with calls", both) == ["(errnoFrom' mem' after')"] * 2
    assert "hasErrno' mem' = true" in definition(both, "Allowed")
    asked = Scene.of("i32(errno) = 0", outside={"log": ("void (i32)", "returns")})
    assert left(asked) == "(errnoFrom' mem' after')"


def test_reading_warns_of_errno_only_where_a_rule_of_the_model_leaves_it_out() -> None:
    """The real ``malloc`` sets it when it fails, and the model's does not."""
    def warned(needs: str, *symbols: str) -> list[str]:
        scene = Scene.of(needs)
        made = [replace(left_open(symbol, None), assumption_id=f"library:{symbol}") for symbol in symbols]
        scene = replace(scene, manifest=replace(
            scene.manifest, generated_assumptions=(*scene.manifest.generated_assumptions, *made),
            functions=tuple(replace(row, assumption_ids=(*row.assumption_ids, *(new.assumption_id for new in made)))
                            for row in scene.manifest.functions)))
        row = claim(Target())
        return [text for text in scene.reading(row, scene.frozen(row)).warnings if "set errno" in text or "sets errno" in text]

    named = "i32(errno) = 0"
    assert warned(named) == warned(named, "memcpy", "free") == warned("n.toNat = n.toNat", "malloc") == []
    (line,) = warned(named, "free", "malloc", "_Znwm")
    assert "takes it that operator new and malloc never set errno" in line and "free" not in line


@pytest.mark.parametrize("text", ["returns", "returns; creates; ensures writable(result, 4) ∧ initialized(result, 4)",
                                  "returns; ensures result ≠ null → result = errno"])
def test_place_of_errno_has_to_be_errno(text: str) -> None:
    refused = why(Scene.of(outside={"__errno_location": ("ptr ()", text)}))
    assert refused.reason is V.UndecidedReason.PROPERTY_NOT_EXPRESSIBLE and "'ensures result = errno'" in str(refused)


def test_variable_is_named_as_in_the_manifest() -> None:
    needs = "i32(variable(retries@src/a.cpp)) ≤ i32(variable(limit))"
    source = logging("returns", needs).statement(ensures("unchanged(variable(limit), 4)")).source
    assert '.glob "retries@src/a.cpp"' in definition(source, "Allowed")
    assert '.glob "limit"' in definition(source, "Claimed")
    for name, said in (("retries", "retries is not a variable of this model"), ("net::retries", "net::retries is not"),
                       ("(errno)", "takes the name of one variable"), ("a, 4", "takes the name of one variable")):
        assert said in str(why(logging("returns", f"readable(variable({name}), 1)")))


def test_description_serves_models_without_the_variable_it_names() -> None:
    def read(text: str, *variables: ModelVariable) -> Outside:
        return Outside.read("external:log", Signature.read("log, compiled as void (ptr), is not modeled."), ("parse",),
                            f"returns; {text}", variables)

    text = "changes variable(count), 4; ensures plain(variable(count), 4) ∧ plain(errno, 4)"
    count = ModelVariable("count", "count", "int", 4, False)
    has, lacks = read(text, count), read(text, OWN)
    assert has.changes and not has.unknown and not lacks.changes and lacks.unknown == ("count",)
    assert any("about count is left out" in line for line in lacks.reading())
    for part in ("requires plain(variable(count), 4)", "changes arg1, i32(variable(count))",
                 "changes arg1, 4 if i32(variable(count)) > 0"):
        with pytest.raises(ExpressionError, match="count is not a variable of this model"):
            read(part, OWN)


def test_reading_says_what_a_call_may_change() -> None:
    def said(scene: Scene) -> str:
        row = claim(Target())
        return "\n".join(scene.reading(row, scene.frozen(row)).lines)

    project = said(in_project(logging("returns"), "log"))
    assert "It may change every variable of the program that is not constant, to anything, and nothing else." in project
    library = said(logging("returns"))
    assert "It may change the library's own stderr, to anything, and nothing else." in library
    assert "does not change the program's own variables, unless arg1 is the address of a function" in library
