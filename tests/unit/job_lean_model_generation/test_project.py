"""How the accepted C++ build becomes compile commands."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
import json
from pathlib import Path
import re
from typing import Any

import pytest

from appsec_review.jobs.cpp_index_scopes import IndexScope
from appsec_review.jobs.job_cpp_compiled_analysis.job import normalize_compile_db
from appsec_review.jobs.job_lean_model_generation.project import (
    Project,
    choose_scope,
    compile_project,
    files_all_missing,
    open_project,
    without_code,
    without_optimization,
)
from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.extract.capture import CaptureError, CapturedUnit, CompileUnit, base_arguments
from tests.unit.job_lean_model_generation.fakes import FakeNative, contract_for, project_in
from tests.unit.job_lean_model_generation.harness import scope_of

COMMAND = {"target_path": "a.c", "directory": "/scratch/build", "arguments": ["clang", "-c", "/scratch/source/a.c"]}


@pytest.mark.parametrize("argv, added", [
    (("clang", "-O2", "-DNDEBUG", "a.c"), ("-O0",)),
    (("clang", "-O0", "-O", "a.c"), ("-O0",)),
    (("clang", "-Ofast", "a.c"), ("-O0",)),
    (("clang", "-O3", "-O0", "a.c"), ()),
    (("clang", "-Output", "a.c"), ()),
    (("clang", "a.c"), ()),
], ids=["release", "last-wins", "fast", "already-off", "other-flag", "none"])
def test_optimization_is_switched_off_and_the_recorded_flags_stay_visible(
        argv: tuple[str, ...], added: tuple[str, ...]) -> None:
    assert without_optimization(argv) == argv + added


class Building(FakeNative):
    """Remembers how many files each run of the compiler was given."""

    def __init__(self) -> None:
        super().__init__()
        self.runs: list[int] = []

    def capture(self, project: Any, work: Path) -> Any:
        self.runs.append(len(project.units))
        return super().capture(project, work)


def built(folder: Path, text: str, *options: tuple[str, ...]) -> tuple[CapturedUnit, list[int]]:
    """``a.c`` after a build that compiles it once with each of ``options``, beside a file compiled once."""
    scope = project_in(folder, {"a.c": text, "b.c": "other and 7\n"})
    rows = [{**COMMAND, "arguments": ["clang", *more, "-c", "/scratch/source/a.c"]} for more in options]
    tools, work = Building(), folder / "work"
    captured = compile_project(tools, open_project(scope_of(folder, [*rows, scope.compile_commands[1]]), folder / "io"), work)
    assert not captured.units["b.c"].error and not list(work.glob("again-*"))
    return captured.units["a.c"], tools.runs


def test_a_file_that_every_command_compiles_to_the_same_code_is_one_unit(tmp_path: Path) -> None:
    server, tests = ("-I/scratch/source/zip", "-DUNUSED=1", "-o", "server/a.o"), ("-o", "tests/a.o")
    unit, runs = built(tmp_path / "one", "low and 1\n", server, tests)
    other, _ = built(tmp_path / "two", "low and 1\n", tests, server)

    assert not unit.error and unit.ir_path is not None and unit.ir_path.is_file()
    assert runs == [2, 1], "only the repeated file is compiled again"
    assert unit.argv == other.argv, "the order of the build's commands does not matter"


def test_commands_that_differ_only_in_their_output_are_compiled_once(tmp_path: Path) -> None:
    unit, runs = built(tmp_path, "low and 1\n", ("-o", "server/a.o"), ("-MD", "-MF", "a.d", "-o", "tests/a.o"))
    assert not unit.error and runs == [2]


@pytest.mark.parametrize("text, options, expected", [
    ("low and MASK\n", [("-DMASK=1",), ("-DMASK=1", "-I/x"), ("-DMASK=3",)], "different results; .* in -DMASK=1, -DMASK=3"),
    ("low and 1\n", [("-fwrapv",), ()], "different results; .* in -fwrapv"),
    ("START and 1\n", [("-DSTART=error",), ("-DSTART=low",)], "error and 1"),
], ids=["code", "option-that-the-code-does-not-show", "one-fails"])
def test_a_file_with_several_versions_is_a_failed_unit_where_a_line_needs_one_meaning(
        tmp_path: Path, text: str, options: list[tuple[str, ...]], expected: str) -> None:
    for number, order in enumerate((options, options[::-1])):
        unit, _ = built(tmp_path / str(number), text, *order)
        assert re.search(expected, unit.error) and unit.ir_path is None and unit.ir_sha256 is None


def with_dropped(folder: Path, *dropped: tuple[str, ...]) -> CapturedUnit:
    """``a.c`` after a build that compiles it once for each row, whose command lost the options ``dropped``."""
    scope = project_in(folder, {"a.c": "low and 1\n", "b.c": "other and 7\n"})
    rows = [{**COMMAND, **({"dropped_options": list(options)} if options else {})} for options in dropped]
    project = open_project(scope_of(folder, [*rows, scope.compile_commands[1]]), folder / "io")
    captured = compile_project(FakeNative(), project, folder / "work")
    assert not captured.units["b.c"].error
    return captured.units["a.c"]


@pytest.mark.parametrize("dropped", [
    [("-fplugin=/opt/p.so",)],
    [("-fplugin=/opt/p.so",), ()],
    [(), ("-fplugin=/opt/p.so",)],
], ids=["only-command", "first-of-two", "second-of-two"])
def test_a_file_whose_command_lost_an_option_is_a_failed_unit(tmp_path: Path, dropped: list[tuple[str, ...]]) -> None:
    unit = with_dropped(tmp_path, *dropped)
    assert "-fplugin=/opt/p.so" in unit.error and unit.ir_path is None and unit.ir_sha256 is None


def test_the_options_that_the_cpp_job_drops_reach_the_model_generator(tmp_path: Path) -> None:
    scope = project_in(tmp_path, {"a.c": "low and 1\n", "b.c": "other and 7\n"})
    (tmp_path / "build" / "compile_commands.json").write_text(json.dumps([
        {"directory": "/scratch/build", "file": f"/scratch/source/{name}",
         "arguments": ["clang", *more, "-c", f"/scratch/source/{name}"]}
        for name, more in (("a.c", ["@flags.rsp"]), ("b.c", ["-DUNUSED=1"]))]), encoding="utf-8")
    rows = normalize_compile_db(tmp_path, {"project_key": "p", "project_id": "p", "root": ".",
                                           "case_snapshot": "a" * 64, "files": list(scope.files)})
    captured = compile_project(FakeNative(), open_project(scope_of(tmp_path, rows), tmp_path / "io"), tmp_path / "work")

    assert "@flags.rsp" in captured.units["a.c"].error and captured.units["a.c"].ir_path is None
    assert not captured.units["b.c"].error


WRAPPER = """/* generated by CMake */

#pragma clang system_header
#ifdef __cplusplus
#include "/workspace/src/pch.h"
#endif // __cplusplus
"""


def precompiled(folder: Path, wrapper: str, *more: str) -> tuple[Project, CompileUnit]:
    """The project of a build whose one file CMake compiled with the precompiled header ``wrapper``."""
    scope = project_in(folder, {"src/a.cpp": "low and 1\n", "src/pch.h": ""})
    header = "/workspace/build/app.dir/cmake_pch.hxx"
    for suffix, text in (("", wrapper), (".pch", "made with -O2")):
        path = folder / "build" / "app.dir" / f"cmake_pch.hxx{suffix}"
        path.parent.mkdir(exist_ok=True)
        path.write_text(text, encoding="utf-8")
    (folder / "build" / "compile_commands.json").write_text(json.dumps([{
        "directory": "/workspace/build", "file": "/workspace/src/a.cpp", "arguments": [
            "clang++", "-O2", "-Winvalid-pch", "-Xclang", "-include-pch", "-Xclang", f"{header}.pch", *more,
            "-o", "a.o", "-c", "/workspace/src/a.cpp"]}]))
    rows = normalize_compile_db(folder, {"project_key": "p", "project_id": "p", "root": ".",
                                         "case_snapshot": "a" * 64, "files": list(scope.files)})
    project = open_project(scope_of(folder, rows), folder / "io")
    unit, = project.units
    return project, unit


def test_a_file_that_was_built_with_a_precompiled_header_includes_the_headers_it_was_made_from(tmp_path: Path) -> None:
    """From the build's own command to the compiler, because the C++ job rewrites the command first."""
    header = "/workspace/build/app.dir/cmake_pch.hxx"
    project, unit = precompiled(tmp_path, WRAPPER, "-Xclang", "-include", "-Xclang", header)
    words = " ".join(base_arguments(unit, project.recorded))
    assert "-Xclang -include -Xclang /target/src/pch.h" in words
    assert "cmake_pch" not in words and "-O2" not in words


def test_a_file_whose_precompiled_header_has_no_known_text_counts_as_not_compiled(tmp_path: Path) -> None:
    project, unit = precompiled(tmp_path, WRAPPER)
    with pytest.raises(CaptureError, match="src/a.cpp: .*-include-pch .*cmake_pch.hxx.pch"):
        base_arguments(unit, project.recorded)


def test_the_reason_says_when_only_the_folder_differs() -> None:
    unit = CapturedUnit("a.c", ("clang-18", "a.c"), "/build/one", "1" * 64, Path("a.ll"))
    assert without_code(unit, replace(unit, cwd="/build/two", ir_sha256="2" * 64)).error.endswith("in the folder they run in")


def test_a_project_below_the_target_root_keeps_paths_relative_to_the_target(tmp_path: Path) -> None:
    project_in(tmp_path, {"a.c": "low and 1\n"})
    project = open_project(scope_of(tmp_path, [{**COMMAND, "target_path": "native/a.c"}], root="native"), tmp_path / "tool-io")

    assert [unit.path for unit in project.units] == ["native/a.c"]
    assert (project.source_root / "native" / "a.c").is_file()


def contract_in(folder: Path, *paths: str) -> ComponentContract:
    """A contract with one function in each of the files ``paths``."""
    names = [f"f{number}" for number, _ in enumerate(paths)]
    return ComponentContract.from_mapping(contract_for(
        folder / "contract", {path: f"{name} and 1\n" for path, name in zip(paths, names)}, names))


def projects(folder: Path, files: Mapping[str, str]) -> dict[str, IndexScope]:
    """Projects by their root, each with the files named for it."""
    found = {}
    for number, (root, names) in enumerate(files.items()):
        case = folder / str(number)
        for name in names.split():
            path = case / "source" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("", encoding="utf-8")
        found[root] = scope_of(case, [], root, f"project-{number}")
    return found


@pytest.mark.parametrize("files, wanted, chosen", [
    ({"native": "z.c", ".": "a.c"}, ["a.c"], "."),
    ({"app/core": "a.c", "app": "core/a.c", ".": "app/core/a.c"}, ["app/core/a.c"], "."),
    ({"app/core": "a.c", "app": "core/a.c"}, ["app/core/a.c"], "app"),
    ({".": "app/a.c", "app": "a.c b.c"}, ["app/a.c", "app/b.c"], "app"),
], ids=["only-one", "root", "outermost", "more-files-first"])
def test_a_contract_goes_to_the_outermost_project_with_most_of_its_files(
        tmp_path: Path, files: dict[str, str], wanted: list[str], chosen: str) -> None:
    scopes, contract = projects(tmp_path, files), contract_in(tmp_path, *wanted)
    for order in (list(scopes.values()), list(scopes.values())[::-1]):
        assert choose_scope(order, contract) is scopes[chosen]


def test_a_contract_that_fits_no_project_or_two_equally_is_refused(tmp_path: Path) -> None:
    contract = contract_in(tmp_path, "app/a.c", "app2/b.c")
    scopes = projects(tmp_path, {"app": "a.c", "app2": "b.c", "lib": "c.c"})
    copy = replace(scopes["app"], scope_id="cpp-scope-copy")

    with pytest.raises(ValueError, match="no accepted C\\+\\+ project"):
        choose_scope([scopes["lib"]], contract)
    with pytest.raises(ValueError, match="none of them contains the others: cpp-scope-project-0 in app, .*-1 in app2"):
        choose_scope(list(scopes.values()), contract)
    with pytest.raises(ValueError, match="fits several"):
        choose_scope([scopes["app"], copy], contract)


@pytest.mark.parametrize("files, wanted, missing", [
    ({".": "z.c"}, ["b.c", "app/a.c"], ("app/a.c", "b.c")),
    ({".": "z.c b.c"}, ["b.c", "app/a.c"], ()),
    ({"app": "z.c", "lib": "z.c"}, ["app/a.c", "lib/b.c"], ("app/a.c", "lib/b.c")),
    ({"app": "z.c"}, ["app/a.c", "app2/b.c"], ()),
    ({}, ["a.c"], ()),
], ids=["none-there", "one-there", "two-projects", "outside-every-project", "nothing-built"])
def test_files_are_missing_only_if_a_project_above_them_does_not_list_them(
        tmp_path: Path, files: dict[str, str], wanted: list[str], missing: tuple[str, ...]) -> None:
    assert files_all_missing(list(projects(tmp_path, files).values()), contract_in(tmp_path, *wanted)) == missing


def test_what_the_build_has_and_the_replay_does_not_is_kept_with_the_command(tmp_path: Path) -> None:
    scope = project_in(tmp_path / "case", {"a.c": "low and 1\n"}, ("-O3",), left_out={"a.c": ["-nostdinc"]})
    (command,) = open_project(scope, tmp_path / "tool-io").commands["a.c"]

    assert command.compiler == "clang" and command.left_out == ("-nostdinc", "-O3")
    assert command.unit.argv[-1] == "-O0"
