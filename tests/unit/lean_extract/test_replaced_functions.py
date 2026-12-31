"""A function that several files define: the linker replaces a ``weak`` one, also for calls in its own file."""
from __future__ import annotations

from pathlib import Path

import pytest

from appsec_review.lean.determination.identity import SnapshotRef
from appsec_review.lean.determination.inventory import CallGraph
from appsec_review.lean.determination.vocabulary import DependencyKind as K
from appsec_review.lean.extract.capture import Capture, CapturedUnit
from appsec_review.lean.extract.inventory import Origins, Program, build_inventory
from appsec_review.lean.extract.library import Library

from .programs import TARGET, refusals

LIMIT = "define {words}i32 @{name}() {{\n  ret i32 {value}\n}}\n"
CALLER = """define dso_local i32 @f(i32 noundef %n) {
  %limit = call i32 @limit()
  %sum = add i32 %n, %limit
  ret i32 %sum
}
define dso_local i32 @serve(i32 noundef %n) {
  %limit = call i32 @limit()
  %r = call i32 @read(i32 noundef %limit)
  ret i32 %r
}
define dso_local i32 @read(i32 noundef %n) {
  ret i32 %n
}
"""
OWN = {
    "weak": LIMIT.format(words="weak dso_local ", name="limit", value=1111),
    "linkonce": LIMIT.format(words="linkonce dso_local ", name="limit", value=1111),
    "weak-alias": "@limit = weak alias i32 (), ptr @usual\n" + LIMIT.format(words="internal ", name="usual", value=1111),
}
OTHER = {
    "strong": LIMIT.format(words="dso_local ", name="limit", value="VALUE"),
    "alias": "@limit = dso_local alias i32 (), ptr @special\n" + LIMIT.format(words="internal ", name="special", value="VALUE"),
    "weak-too": LIMIT.format(words="weak dso_local ", name="limit", value="VALUE"),
}
WAYS = [("weak", "strong"), ("weak", "alias"), ("weak", "weak-too"), ("linkonce", "strong"), ("weak-alias", "strong")]
ORDERS = pytest.mark.parametrize("name", ["a", "z"], ids=["listed-first", "listed-last"])


def program(folder: Path, **units: str) -> Program:
    folder.mkdir()
    rows = {}
    for name, text in units.items():
        ir = folder / f"{name}.ll"
        ir.write_text(TARGET + text, "utf-8")
        rows[f"{name}.cpp"] = CapturedUnit(f"{name}.cpp", ("clang++", "-c", f"{name}.cpp"), "/target", None, ir)
    return Program(Capture(folder, {"clang++": "clang 18"}, rows))


def graph(folder: Path, **units: str) -> CallGraph:
    return CallGraph(build_inventory(program(folder, **units), SnapshotRef("demo", "one", "sha256-tree", "0" * 64), "build",
                                     Origins(folder, {}), "inventory"))


@ORDERS
@pytest.mark.parametrize("own,other", WAYS)
def test_a_model_does_not_run_a_function_that_the_linker_replaces(tmp_path: Path, own: str, other: str, name: str) -> None:
    found = program(tmp_path / "a", m=OWN[own] + CALLER, **{name: OTHER[other].replace("VALUE", "2222")})
    if not refusals(found.project, "f", "m.cpp"):
        library = Library(found.project)
        parts = [("m.cpp", "f"), *found.project.translate("m.cpp", "f").callees]
        texts = "".join(library.module(it).text for it in parts)
        assert "2222" in texts and "1111" not in texts


@ORDERS
@pytest.mark.parametrize("kind,key", [(K.FUNCTION_CLOSURE, "f"), (K.DIRECT_CALLERS, "read"), (K.TRANSITIVE_CALLERS, "read"), (K.PROGRAM, "program")])
@pytest.mark.parametrize("own,other", WAYS)
def test_a_change_of_the_function_that_really_runs_is_noticed(
    tmp_path: Path, own: str, other: str, kind: K, key: str, name: str,
) -> None:
    found = {graph(tmp_path / str(value), m=OWN[own] + CALLER, **{name: OTHER[other].replace("VALUE", str(value))}).digest(kind, key)
             for value in (2222, 3333)}
    assert None not in found and len(found) == 2


@ORDERS
def test_equal_copies_are_no_obstacle(tmp_path: Path, name: str) -> None:
    found = program(tmp_path / "a", m=OWN["weak"] + CALLER, **{name: OWN["weak"]})
    assert refusals(found.project, "f", "m.cpp") == []


@pytest.mark.parametrize("words", ["", "dso_local ", "internal "])
def test_a_definition_that_nothing_replaces_stays_the_one_that_runs(tmp_path: Path, words: str) -> None:
    own = LIMIT.format(words=words, name="limit", value=1111)
    found = [graph(tmp_path / str(value), m=own + CALLER, z=OTHER["weak-too"].replace("VALUE", str(value))) for value in (2222, 3333)]
    assert found[0].digest(K.FUNCTION_CLOSURE, "f") == found[1].digest(K.FUNCTION_CLOSURE, "f")
    assert refusals(program(tmp_path / "m", m=own + CALLER, z=OTHER["weak-too"].replace("VALUE", "2222")).project, "f", "m.cpp") == []

POINTER = """define dso_local i32 @f(i32 noundef %n) {
  %at = alloca ptr, align 8
  store ptr @limit, ptr %at, align 8
  %to = load ptr, ptr %at, align 8
  %limit = call i32 %to()
  %sum = add i32 %n, %limit
  ret i32 %sum
}
"""


@ORDERS
@pytest.mark.parametrize("own,other", WAYS)
def test_a_pointer_does_not_lead_to_the_replaced_function(tmp_path: Path, own: str, other: str, name: str) -> None:
    found = program(tmp_path / "a", m=OWN[own] + POINTER, **{name: OTHER[other].replace("VALUE", "2222")})
    if not refusals(found.project, "f", "m.cpp"):
        library = Library(found.project)
        parts = [("m.cpp", "f"), *found.project.translate("m.cpp", "f").callees]
        texts = "".join(library.module(it).text for it in parts)
        print(refusals(found.project, "f", "m.cpp"), texts)
        assert "1111" not in texts


@ORDERS
@pytest.mark.parametrize("own,other", WAYS)
def test_a_change_behind_a_pointer_is_noticed(tmp_path: Path, own: str, other: str, name: str) -> None:
    found = {graph(tmp_path / str(value), m=OWN[own] + POINTER, **{name: OTHER[other].replace("VALUE", str(value))})
             .digest(K.FUNCTION_CLOSURE, "f") for value in (2222, 3333)}
    assert None not in found and len(found) == 2
