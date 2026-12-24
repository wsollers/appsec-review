"""What a condition about callers records of the data that another file defines."""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from appsec_review.lean.determination.changes import diff_inventories
from appsec_review.lean.determination.identity import SnapshotRef
from appsec_review.lean.determination.inventory import CallGraph, SnapshotInventory
from appsec_review.lean.determination.vocabulary import ChangeCause
from appsec_review.lean.determination.vocabulary import DependencyKind as K
from appsec_review.lean.extract.capture import Capture, CapturedUnit
from appsec_review.lean.extract.inventory import Origins, Program, build_inventory

from .programs import TARGET as IR

CALLERS = (K.DIRECT_CALLERS, K.TRANSITIVE_CALLERS, K.PROGRAM)

SERVE = """@min_size = external global i32, align 4
define dso_local i32 @parse(ptr noundef %p, i32 noundef %n) {
  ret i32 %n
}
define dso_local i32 @serve(ptr noundef %p) {
  %n = load i32, ptr @min_size, align 4
  %r = call i32 @parse(ptr noundef %p, i32 noundef %n)
  ret i32 %r
}
"""
TABLE = """%struct.Row = type { ptr, i32 }
@rows = external global [1 x %struct.Row], align 16
declare void @visit(ptr noundef, i32 noundef)
define dso_local i32 @parse(ptr noundef %p, i32 noundef %n) {
  ret i32 %n
}
define dso_local void @start() {
  %f = load ptr, ptr @rows, align 16
  %n = load i32, ptr getelementptr inbounds (%struct.Row, ptr @rows, i32 0, i32 1), align 8
  call void @visit(ptr noundef %f, i32 noundef %n)
  ret void
}
"""


def graph(folder: Path, **units: str) -> CallGraph:
    folder.mkdir()
    rows = {}
    for name, text in units.items():
        ir = folder / f"{name}.ll"
        ir.write_text(IR + text, "utf-8")
        rows[f"{name}.cpp"] = CapturedUnit(f"{name}.cpp", ("clang++", "-c", f"{name}.cpp"), "/target", None, ir)
    return CallGraph(build_inventory(Program(Capture(folder, {"clang++": "clang 18"}, rows)),
                                     SnapshotRef("demo", "one", "sha256-tree", "0" * 64), "build", Origins(folder, {}), "inventory"))


@pytest.mark.parametrize("word", ["global", "constant"])
@pytest.mark.parametrize("kind", CALLERS)
def test_a_value_that_another_file_gives_to_a_caller_is_recorded(tmp_path: Path, kind: K, word: str) -> None:
    found = {graph(tmp_path / str(size), serve=SERVE.replace("global", word), config=f"@min_size = dso_local {word} i32 {size}, align 4\n")
             .digest(kind, "program" if kind is K.PROGRAM else "parse") for size in (2, 0)}
    assert None not in found and len(found) == 2


@pytest.mark.parametrize("kind", CALLERS)
def test_a_table_of_handlers_in_another_file_is_recorded(tmp_path: Path, kind: K) -> None:
    table = ("%struct.Row = type {{ ptr, i32 }}\ndeclare i32 @parse(ptr noundef, i32 noundef)\n"
             "@rows = dso_local global [1 x %struct.Row] [%struct.Row {{ ptr @parse, i32 {} }}], align 16\n")
    found = {graph(tmp_path / str(size), serve=TABLE, table=table.format(size))
             .digest(kind, "program" if kind is K.PROGRAM else "parse") for size in (2, 0)}
    assert None not in found and len(found) == 2


SIZE = "@min_size = dso_local global i32 {}, align 4\n"


def test_a_model_does_not_depend_on_such_a_value(tmp_path: Path) -> None:
    two, zero = (graph(tmp_path / str(size), serve=SERVE, config=SIZE.format(size)) for size in (2, 0))
    assert two.own_digest("serve") == zero.own_digest("serve")
    assert two.digest(K.FUNCTION_CLOSURE, "serve") == zero.digest(K.FUNCTION_CLOSURE, "serve")
    assert two.rows["serve"].values_elsewhere_sha256 != zero.rows["serve"].values_elsewhere_sha256
    assert two.rows["parse"].values_elsewhere_sha256 is None


def test_a_value_that_only_the_function_itself_uses_counts_for_its_callers(tmp_path: Path) -> None:
    """A condition at its entry can be about the variable, and no caller names it."""
    read = """@min_size = external global i32, align 4
define dso_local i32 @parse() {
  %n = load i32, ptr @min_size, align 4
  ret i32 %n
}
define dso_local i32 @serve() {
  %r = call i32 @parse()
  ret i32 %r
}
"""
    two, zero = (graph(tmp_path / str(size), serve=read, config=SIZE.format(size)) for size in (2, 0))
    for kind in CALLERS[:2]:
        assert two.digest(kind, "parse") != zero.digest(kind, "parse")


@pytest.mark.parametrize("word", ["global", "constant"])
def test_a_value_behind_a_pointer_in_a_third_file_counts(tmp_path: Path, word: str) -> None:
    """``serve`` names its own table, which leads to ``@limits`` in one file and from there to ``@last`` in another."""
    serve = """@limits = external WORD ptr, align 8
@table = internal WORD ptr @limits, align 8
define dso_local ptr @serve() {
  %p = load ptr, ptr @table, align 8
  ret ptr %p
}
""".replace("WORD", word)
    middle = f"@last = external global {{ i32, ptr }}, align 8\n@limits = dso_local {word} ptr @last, align 8\n"
    # It points back, so the way through the variables has no end.
    last = "@limits = external WORD ptr, align 8\n@last = dso_local global {{ i32, ptr }} {{ i32 {}, ptr @limits }}, align 8\n"
    found = {graph(tmp_path / str(size), serve=serve, middle=middle, last=last.replace("WORD", word).format(size))
             .rows["serve"].values_elsewhere_sha256 for size in (2, 0)}
    assert None not in found and len(found) == 2


def test_variables_without_a_value_elsewhere_are_not_mentioned(tmp_path: Path) -> None:
    """Nothing changes for such functions, so what was decided with an older inventory still counts."""
    own = SERVE.replace("external global i32", "dso_local global i32 2")
    unknown = graph(tmp_path / "unknown", serve=SERVE)
    hidden = graph(tmp_path / "hidden", serve=SERVE, config="@min_size = internal global i32 1, align 4\n")
    for code in (unknown, hidden, graph(tmp_path / "own", serve=own)):
        assert code.rows["serve"].values_elsewhere_sha256 is None
    assert unknown.digest(K.PROGRAM, "program") == hidden.digest(K.PROGRAM, "program")


def test_every_definition_and_an_alias_count(tmp_path: Path) -> None:
    weak = SIZE.replace("dso_local", "weak dso_local")
    alias = "@real = internal global i32 {}, align 4\n@min_size = alias i32, ptr @real\n"
    found = [graph(tmp_path / str(n), serve=SERVE, **units).rows["serve"].values_elsewhere_sha256 for n, units in enumerate([
        {"config": SIZE.format(2)}, {"config": SIZE.format(2), "other": weak.format(0)},
        {"config": SIZE.format(2), "other": weak.format(1)}, {"config": alias.format(2)}, {"config": alias.format(0)}])]
    assert None not in found and len(set(found[:3])) == 3 and found[3] != found[4]


@pytest.mark.parametrize("linkage", ["weak dso_local", "common dso_local", "linkonce"])
def test_a_definition_that_another_file_replaces_counts(tmp_path: Path, linkage: str) -> None:
    serve = SERVE.replace("external global i32", f"{linkage} global i32 0")
    alone, two, one = (graph(tmp_path / str(n), serve=serve, **units) for n, units in enumerate(
        [{}, {"config": SIZE.format(2)}, {"config": SIZE.format(1)}]))
    for kind in CALLERS:
        assert len({code.digest(kind, "parse") for code in (alone, two, one)}) == 3
    assert len({code.rows["serve"].own_digest for code in (alone, two, one)}) == 1


def test_an_inventory_without_these_digests_asks_again(tmp_path: Path) -> None:
    code = graph(tmp_path / "new", serve=SERVE, config=SIZE.format(2))
    rows = tuple(replace(row, values_elsewhere_sha256=None) for row in code.inventory.functions)
    old = CallGraph(replace(code.inventory, functions=rows))
    assert SnapshotInventory.from_mapping(code.inventory.to_dict()) == code.inventory
    assert "values_elsewhere_sha256" not in str(old.inventory.to_dict())
    assert old.digest(K.DIRECT_CALLERS, "parse") != code.digest(K.DIRECT_CALLERS, "parse")
    causes = {row.key: row.causes for row in diff_inventories(old, code)}
    assert causes == {"parse": (ChangeCause.DIRECT_CALLERS,), "serve": (ChangeCause.DIRECT_CALLERS,)}
