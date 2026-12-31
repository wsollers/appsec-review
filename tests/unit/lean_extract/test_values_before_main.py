"""Values that code before ``main`` or another file's definition gives to what a caller reads."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

import pytest

from appsec_review.lean.determination.inventory import CallGraph, SnapshotInventory
from appsec_review.lean.determination.vocabulary import DependencyKind as K
from tests.unit.lean_determination.examples import closed

from .test_data_elsewhere import CALLERS, SERVE, graph

EVERY = (K.TRANSITIVE_CALLERS, K.PROGRAM)  # The check of a condition about direct callers asks about such values.
DECLARED = "@min_size = external global i32, align 4\n"
MAIN = """declare i32 @serve(ptr noundef)
define dso_local i32 @main() {
  %r = call i32 @serve(ptr noundef null)
  ret i32 %r
}
"""
# int min_size = atoi("VALUE");
INITIALIZER = """@min_size = dso_local global i32 0, align 4
@llvm.global_ctors = appending global [1 x { i32, ptr, ptr }] [{ i32, ptr, ptr } { i32 65535, ptr @_GLOBAL__sub_I_config.cpp, ptr null }]
define internal void @__cxx_global_var_init() section ".text.startup" {
  store i32 VALUE, ptr @min_size, align 4
  ret void
}
define internal void @_GLOBAL__sub_I_config.cpp() section ".text.startup" {
  call void @__cxx_global_var_init()
  ret void
}
"""
# __attribute__((constructor)) static void configure() { min_size = VALUE; }
CONSTRUCTOR = """@min_size = dso_local global i32 0, align 4
@llvm.global_ctors = appending global [1 x { i32, ptr, ptr }] [{ i32, ptr, ptr } { i32 65535, ptr @configure, ptr null }]
define internal void @configure() {
  store i32 VALUE, ptr @min_size, align 4
  ret void
}
"""


def differ(folder: Path, kind: K, units: Callable[[int], dict[str, str]]) -> bool:
    found = [graph(folder / str(size), **units(size)).digest(kind, "program" if kind is K.PROGRAM else "parse") for size in (2, 0)]
    assert None not in found
    return found[0] != found[1]


@pytest.mark.parametrize("start", [INITIALIZER, CONSTRUCTOR], ids=["initializer", "constructor"])
@pytest.mark.parametrize("together", [False, True], ids=["another_file", "same_file"])
@pytest.mark.parametrize("kind", EVERY)
def test_a_value_that_is_set_before_main_is_recorded(tmp_path: Path, kind: K, together: bool, start: str) -> None:
    def units(size: int) -> dict[str, str]:
        code = start.replace("VALUE", str(size))
        return {"serve": code + SERVE.replace(DECLARED, ""), "app": MAIN} if together else {
            "serve": SERVE, "config": code, "app": MAIN}

    assert differ(tmp_path, kind, units)


@pytest.mark.parametrize("together", [False, True], ids=["another_file", "same_file"])
@pytest.mark.parametrize("kind", CALLERS)
def test_a_weak_constant_that_another_file_replaces_is_recorded(tmp_path: Path, kind: K, together: bool) -> None:
    weak = "@min_size = weak dso_local constant i32 1, align 4\n"
    units = {"serve": SERVE.replace(DECLARED, weak)} if together else {
        "serve": SERVE.replace("global", "constant"), "a": weak}
    assert differ(tmp_path, kind, lambda size: {**units, "z": f"@min_size = dso_local constant i32 {size}, align 4\n"})

def test_a_function_that_starts_code_before_main_hands_over_counts(tmp_path: Path) -> None:
    # A destructor for example: the start only passes its address on.
    code = CONSTRUCTOR.replace("store i32 VALUE, ptr @min_size", "%r = call i32 @atexit(ptr @finish)").replace(", align 4\n  ret", "\n  ret")
    code += "declare i32 @atexit(ptr)\ndefine internal void @finish() {\n  store i32 VALUE, ptr @min_size, align 4\n  ret void\n}\n"
    assert differ(tmp_path, K.TRANSITIVE_CALLERS, lambda size: {
        "serve": SERVE, "config": code.replace("VALUE", str(size)), "app": MAIN})


def test_only_conditions_about_every_caller_depend_on_it(tmp_path: Path) -> None:
    two, none = (graph(tmp_path / str(size), serve=SERVE, config=INITIALIZER.replace("VALUE", str(size)), app=MAIN) for size in (2, 0))
    assert two.own_digest("parse") == none.own_digest("parse")
    for kind in (K.FUNCTION_CLOSURE, K.DIRECT_CALLERS):
        assert two.digest(kind, "parse") == none.digest(kind, "parse")


@pytest.mark.parametrize("kind", EVERY)
def test_a_function_that_no_longer_starts_before_main_is_noticed(tmp_path: Path, kind: K) -> None:
    code = CONSTRUCTOR.replace("VALUE", "2").replace("define internal", "define dso_local")
    lost = "".join(line for line in code.splitlines(True) if "global_ctors" not in line)
    found = [graph(tmp_path / name, serve=SERVE, config=text, app=MAIN).digest(kind, "program" if kind is K.PROGRAM else "parse")
             for name, text in (("with", code), ("without", lost))]
    assert None not in found and found[0] != found[1]


def test_the_inventory_lists_what_starts_first_first(tmp_path: Path) -> None:
    row = "{{ i32, ptr, ptr }} {{ i32 {}, ptr @{}, ptr null }}"
    code = ("@llvm.global_ctors = appending global [2 x { i32, ptr, ptr }] ["
            + ", ".join(row.format(*it) for it in ((65535, "late"), (101, "early"))) + "]\n"
            '@table = internal constant ptr @loaded, section ".init_array", align 8\n'
            + "".join(f"define dso_local void @{name}() {{\n  ret void\n}}\n" for name in ("late", "early", "loaded", "other")))
    inventory = closed(graph(tmp_path / "a", start=code).inventory)
    assert inventory.before_main == ("early", "late", "loaded")
    assert closed(graph(tmp_path / "b", app=MAIN).inventory).before_main == ()


@pytest.mark.parametrize("kind", EVERY)
def test_an_older_inventory_is_not_taken_for_one_without_such_code(tmp_path: Path, kind: K) -> None:
    new = graph(tmp_path / "a", serve=SERVE, app=MAIN).inventory
    old = SnapshotInventory.from_mapping({k: v for k, v in new.to_dict().items() if k != "before_main"})
    assert (new.before_main, old.before_main) == ((), None)
    found = [CallGraph(row).digest(kind, "program" if kind is K.PROGRAM else "parse") for row in (old, new)]
    assert None not in found and found[0] != found[1]


@pytest.mark.parametrize("names", [("main", "main"), ("gone",)], ids=["twice", "not-listed"])
def test_an_inventory_starts_each_of_its_functions_once(tmp_path: Path, names: tuple[str, ...]) -> None:
    found = replace(graph(tmp_path / "a", app=MAIN).inventory, before_main=names)
    with pytest.raises(ValueError, match="names a function twice or one that is not listed"):
        SnapshotInventory.from_mapping(found.to_dict())
