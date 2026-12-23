"""What a variable holds before any code of the program runs, and what can write it before ``main``."""
from __future__ import annotations

from collections.abc import Collection
from dataclasses import replace
import hashlib
from pathlib import Path
from typing import Any

import pytest

from appsec_review.lean.determination.model import ModelManifest, StartWriter, VariableStart
from appsec_review.lean.extract.starts import Unknown, start, variable_starts
from appsec_review.lean.extract.uncaught import Exceptions
from tests.unit.job_lean_model_generation import fakes
from tests.unit.job_lean_model_generation.test_boundary import Code

COUNT = "count top global i32 0"
ONCE = "[1 x { i32, ptr, ptr }] [{ i32, ptr, ptr } { i32 65535, ptr @init, ptr null }]"
INIT = f"llvm.global_ctors top appending global {ONCE}"
SET, WILD = "ir store i32 1, ptr @count ; ret i32 0", "ir %p = inttoptr i32 %x to ptr ; store i32 1, ptr %p ; ret i32 0"
AWAY = "give ir %r = call i32 @take(ptr @count) ; ret i32 0"


def contents(folder: Path, text: str, *files: str) -> str:
    """The block of ``it``, which is ``text`` in the first file."""
    program, _ = fakes.compiled(folder, {
        "a.cpp": f"it top {text}\nwork and 1\n{COUNT}\n", **{f"{n}.cpp": f"{more}\n" for n, more in enumerate(files)}})
    program.project.statics.place("a.cpp", "it")
    line, = (line for line in start(program.project.statics, "it").text.splitlines() if line.startswith("def "))
    return line.removeprefix("def block : Block := ")


def rows(folder: Path, *lines: str, files: Collection[str] = (), names: str = "count", library: str = "") -> dict[str, VariableStart]:
    program, graph = fakes.compiled(folder, {
        "a.cpp": "\n".join([*lines, ""]), **{f"{n}.cpp": f"{text}\n" for n, text in enumerate(files)}})
    statics = program.project.statics
    known = [statics.place("a.cpp", name).name for name in names.split()]
    found, _ = variable_starts(Exceptions(program, graph, None), statics, known,
                               lambda s: s.name in library.split(), lambda key: key[1])
    return {row.name: row for row in found}


def writers(folder: Path, *lines: str, **more: Any) -> Any:
    """The functions that write ``count``, with who starts them, or the reason why they are not known."""
    row = rows(folder, COUNT, *lines, **more)["count"]
    if row.written_before_main is None:
        return row.writers_reason
    return {w.key: "loader" if w.by_loader else " ".join(w.called_by) for w in row.written_before_main}


@pytest.mark.parametrize("text, block", [
    ("global i32 7, align 4", "{ Block.ofNats 4 [7, 0, 0, 0] with kind := .global }"),
    ("global [9000 x i64] zeroinitializer, align 16",
     "{ kind := .global, align := 16, data := Array.replicate 72000 (.val 0#8) }"),
    ("global { i8, i32 } { i8 0, i32 2 }, align 4", "{ Block.ofNats 4 [0, 256, 256, 256, 2, 0, 0, 0] with kind := .global }"),
    ("global { i16, i16 } { i16 0, i16 undef }, align 2", "{ Block.ofNats 2 [0, 0, 256, 256] with kind := .global }"),
    ("global { ptr, ptr } { ptr getelementptr (i8, ptr @count, i64 2), ptr @work }, align 8",
     '{ Block.ofParts 8 [.ptr (.loc (.glob "count") 2), .ptr (.loc (.code "work") 0)] with kind := .global }'),
    ("linkonce_odr global i32 7, align 4", "{ Block.ofNats 4 [7, 0, 0, 0] with kind := .global }"),
], ids=["number", "zeros", "padding", "undef", "addresses", "same-in-all-files"])
def test_the_block_is_what_the_compiler_wrote(tmp_path: Path, text: str, block: str) -> None:
    """Bytes without a value stay without one: 256 is such a byte."""
    assert contents(tmp_path, text) == block


@pytest.mark.parametrize("text, more, why", [
    ("external global i32", "", "no file of the build defines it"),
    ("thread_local global i32 7", "", "each thread has its own copy of it"),
    ("weak global i32 7", "", "another definition can take its place when the program is linked"),
    ("common global i32 0", "", "another definition can take its place when the program is linked"),
    ("global [9000 x i8] [i8 1, " + ", ".join(["i8 0"] * 8999) + "]", "",
     "it has 9000 bytes that are not all zero, and the limit is 4096"),
    ("weak_odr global i32 7", "it top weak_odr global i32 8", "files of the build give it different contents"),
], ids=["declared", "thread", "weak", "common", "large", "different"])
def test_contents_that_nobody_can_promise_have_a_reason(tmp_path: Path, text: str, more: str, why: str) -> None:
    with pytest.raises(Unknown) as found:
        contents(tmp_path, text, *([more] if more else []))
    assert str(found.value) == why


def test_variables_that_the_contents_lead_to_have_a_row_as_well(tmp_path: Path) -> None:
    lines = COUNT, "fixed top constant i32 1", "next top internal global { ptr, ptr } { ptr @count, ptr @next }", "work and 1"
    found = rows(tmp_path, *lines, "first top global { ptr, ptr, ptr } { ptr @next, ptr @fixed, ptr @work }", names="first")

    assert {name: row.refers_to for name, row in found.items()} == {
        "count": (), "first": ("next@a.cpp",), "next@a.cpp": ("count", "next@a.cpp")}
    assert found["count"].module and found["count"].lean_name == "ModelStart.count.block"
    assert found["next@a.cpp"].module and found["next@a.cpp"].module.module.startswith("ModelStart.next_")


def test_only_what_runs_before_main_is_listed(tmp_path: Path) -> None:
    lines = "init call low", f"low {SET}", f"other {SET}", "main call other low"

    assert writers(tmp_path / "1", *lines) == {}
    assert writers(tmp_path / "2", *lines, INIT) == {"low": "init"}
    assert writers(tmp_path / "3", f"init {SET}", INIT) == {"init": "loader"}


def test_the_writer_is_the_function_that_names_the_variable(tmp_path: Path) -> None:
    read = "ir %r = call i64 @read(i32 0, ptr @count, i64 4) ; ret i32 0"

    assert writers(tmp_path, "init call low", f"low {read}", INIT) == {"low": "init"}


def test_a_function_in_a_list_of_the_loader_or_in_a_table_can_run(tmp_path: Path) -> None:
    lists = f"low {SET}", 'list top internal global [1 x ptr] [ptr @low], section ".init_array", align 8'
    assert writers(tmp_path / "1", *lists) == {"low": "loader"}

    table = f"low {SET}", "table top internal constant [1 x ptr] [ptr @low]"
    init = "init ir %p = load ptr, ptr @table ; ret i32 0"
    assert writers(tmp_path / "2", *table, init, INIT) == {"low": "init"}


@pytest.mark.parametrize("lines, more, why", [
    (("init call give take", "take and 1", f"low {WILD}"), {}, None),
    (("init call give take", f"take {WILD}"), {},
     "give gives its address away, and take can write to such a place before main"),
    (("init call mystery", "last top global ptr @count"), {},
     "another variable or a table holds its address, and init can write to such a place before main"),
    (("init call mystery",), {}, None),
    ((f"init {SET}",), {"library": "count"},
     "an installed library can write it, and a library can have code that runs before main"),
    (('init ir call void asm sideeffect "movl $$1, count", ""() ; ret i32 0',), {}, "inline assembly names it"),
    ((f"init {SET}",), {"files": ["error: no such header"]}, "0.cpp is missing from the compiled code"),
], ids=["given-to-a-reader", "given-to-a-writer", "stored", "not-given-away", "library", "assembly", "missing-file"])
def test_writers_are_unknown_if_other_code_can_write_it(
        tmp_path: Path, lines: tuple[str, ...], more: dict[str, Any], why: str | None) -> None:
    assert writers(tmp_path, *lines, AWAY, INIT, **more) == (why if why else {})


def test_a_manifest_has_the_start_of_each_variable_of_its_models(tmp_path: Path) -> None:
    lines = COUNT, "fixed top constant i32 1", "total top global i32 5", "unused top global i32 1", f"init {SET}", INIT
    use = "work ir %r = load i32, ptr @count ; %s = load i32, ptr @fixed ; %t = load i32, ptr @total ; ret i32 %r"
    code = Code(tmp_path, {"a.cpp": "\n".join([*lines, use, ""])}, ("work",))
    manifest = code.manifest(code.contract())
    row, other = manifest.variable_starts
    text = code.package.starts["ModelStart.count"]

    assert list(code.package.starts) == ["ModelStart.count", "ModelStart.total"] and row.module is not None
    assert (row.name, row.lean_name, row.module.path) == ("count", "ModelStart.count.block", "ModelStart/count.lean")
    assert row.module.sha256 == hashlib.sha256(text.encode()).hexdigest()
    assert row.written_before_main == (StartWriter("init", True, ()),)
    assert row.module not in manifest.modules and not any("ModelStart" in x for x in code.package.modules.values())
    assert ModelManifest.from_mapping(manifest.to_dict()) == manifest

    for wrong, why in (((other,), "has no row for count, which function"),
                       ((replace(row, refers_to=("rest",)), other), "has no row for rest, which variable count refers to"),
                       ((row, row, other), "variable_starts")):
        with pytest.raises(ValueError, match=why):
            ModelManifest.from_mapping(replace(manifest, variable_starts=wrong).to_dict())


@pytest.mark.parametrize("change, why", [
    ({"module": None}, "reason is given exactly if module and lean_name are null"),
    ({"lean_name": None}, "reason is given exactly if module and lean_name are null"),
    ({"reason": "none"}, "reason is given exactly if module and lean_name are null"),
    ({"written_before_main": None}, "writers_reason is given exactly if written_before_main is null"),
    ({"writers_reason": "none"}, "writers_reason is given exactly if written_before_main is null"),
])
def test_a_row_says_what_is_known_or_why_not(change: dict[str, Any], why: str) -> None:
    good = {"name": "count", "module": {"module": "ModelStart.count", "path": "ModelStart/count.lean", "sha256": "a" * 64},
            "lean_name": "ModelStart.count.block", "reason": None, "refers_to": [], "written_before_main": [], "writers_reason": None}
    assert VariableStart.from_mapping(good, "row").name == "count"
    with pytest.raises(ValueError, match=why):
        VariableStart.from_mapping({**good, **change}, "row")
