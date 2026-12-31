"""Source files from which a build makes different code for different programs."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import replace
import hashlib
from pathlib import Path
import re
from typing import Any

import pytest

from appsec_review.jobs.artifacts import LEAN_MODEL_MANIFEST, LEAN_SNAPSHOT_INVENTORY
from appsec_review.jobs.cpp_index_scopes import IndexScope
from appsec_review.jobs.job_lean_model_generation.project import (
    CONTENT_ALGORITHM,
    Compiled,
    Project,
    compile_versions,
    open_project,
    origins_of,
)
from appsec_review.jobs.job_lean_model_generation.unlisted import SHOWN, unlisted_programs, unlisted_use
from appsec_review.lean.determination.component import ComponentContract, Program as CoveredProgram
from appsec_review.lean.determination.dependencies import callers_unseen, program_unseen
from appsec_review.lean.determination.identity import SnapshotRef, source_of_unit, version_unit
from appsec_review.lean.determination.inventory import CallGraph, FileVersion, SnapshotInventory
from appsec_review.lean.extract import library
from appsec_review.lean.extract.capture import Capture
from appsec_review.lean.extract.inventory import Program, build_inventory
from appsec_review.lean.extract.object_access import follow
from appsec_review.lean.extract.uncaught import Exceptions
from tests.unit.job_lean_model_generation import fakes
from tests.unit.job_lean_model_generation.fakes import FakeNative, project_in
from tests.unit.job_lean_model_generation.harness import identity_of, run_job, scope_of
from tests.unit.job_lean_model_generation.test_uncaught import ONCE
from tests.unit.lean_determination.examples import closed

SNAPSHOT = SnapshotRef(fakes.TARGET, fakes.COMMIT, CONTENT_ALGORITHM, "0" * 64, fakes.COMMIT)
PLAIN: tuple[str, ...] = ()
FILES = {"a.c": "low and MASK\nsame and 5\n", "main.c": "main call low\n", "tool.c": "main call same\n"}
SERVER = {"a.c": ("-DMASK=1",), "main.c": PLAIN}
TOOL = {"a.c": ("-DMASK=3",), "tool.c": PLAIN}


def scope_with(case: Path, files: Mapping[str, str], programs: Mapping[str, Mapping[str, Sequence[str]]],
               library: Sequence[str] = ()) -> IndexScope:
    """An accepted build of ``programs``, with the options of each file that they compile.

    The object files of the programs ``library`` are in a static library, which the program links.
    """
    scope_files = project_in(case, files)
    commands, links, outputs = [], [], []
    for program, sources in programs.items():
        made = [f"build/{program}.dir/{path}.o" for path in sources]
        commands += [{"target_path": path, "directory": "/scratch/build", "build_compiler": "clang",
                      "output_path": output, "arguments": [
                          "clang", *options, "-c", f"/scratch/source/{path}", "-o", f"/scratch/{output}"]}
                     for output, (path, options) in zip(made, sources.items(), strict=True)]
        if program in library:
            links.append({"output_path": f"build/lib{program}.a", "input_paths": made})
            made = [f"build/lib{program}.a"]
        links.append({"output_path": f"build/{program}", "input_paths": made})
        (case / "build" / program).write_bytes(program.encode())
        outputs.append({"path": f"build/{program}", "kind": "executable",
                        "sha256": hashlib.sha256(program.encode()).hexdigest()})
    return replace(scope_of(case, commands), link_commands=tuple(links), outputs=tuple(outputs),
                   build_receipt=scope_files.build_receipt)


class Renumbering(FakeNative):
    """Gives debug information other numbers when a command has ``-DUNUSED=1``."""

    def capture(self, project: Project, work: Path) -> Capture:
        captured = super().capture(project, work)
        for path, unit in captured.units.items():
            if "-DUNUSED=1" in unit.argv and unit.ir_path is not None:
                text = re.sub(r"!(\d+)", lambda found: f"!{int(found[1]) + 5000}", unit.text())
                unit.ir_path.write_text(text, "utf-8")
                captured.units[path] = replace(unit, ir_sha256=hashlib.sha256(text.encode()).hexdigest())
        return captured


def made(folder: Path, files: Mapping[str, str], programs: Mapping[str, Mapping[str, Sequence[str]]],
         **settings: Any) -> tuple[Project, Compiled]:
    project = open_project(scope_with(folder / "case", files, programs, **settings), folder / "io")
    built = compile_versions(Renumbering(), project, folder / "work")
    assert not list((folder / "work").glob("again-*"))
    assert {unit.ir_path for unit in built.captured.units.values() if unit.ir_path} == set((folder / "work").glob("*.ll"))
    return project, built


def graph_of(project: Project, built: Compiled) -> tuple[Program, CallGraph]:
    program = Program(built.captured)
    return program, CallGraph(build_inventory(program, SNAPSHOT, fakes.PROFILE, origins_of(project, fakes.IMAGE), "t"))


def test_each_version_is_a_unit_and_nothing_counts_as_unread(tmp_path: Path) -> None:
    project, built = made(tmp_path, FILES, {"server": SERVER, "tool": TOOL})
    first, second = built.versions(project.outputs)
    _, graph = graph_of(project, built)
    rows = [(row.linkage_name, row.unit) for row in graph.inventory.functions if row.source_path == "a.c"]

    assert first == FileVersion("a.c", "a.c", ("build/server.dir/a.c.o",), ("build/server",))
    assert (second.source_path, second.objects, second.programs) == (
        "a.c", ("build/tool.dir/a.c.o",), ("build/tool",))
    assert re.fullmatch(r"a\.c\+[0-9a-f]{8}", second.unit)
    assert not graph.inventory.incomplete_units and graph.inventory.unit_count == 4
    assert sorted(rows, key=str) == [("low", "a.c"), ("low", second.unit), ("same", None)]
    for program in ("main.c", "tool.c"):
        covered = CoveredProgram("covered", program, True, None)
        assert program_unseen(covered, graph) is None and callers_unseen(covered, graph) is None


def test_a_call_that_only_one_version_makes_is_seen(tmp_path: Path) -> None:
    files = {**FILES, "a.c": "low and 1\nsame STEP\n"}
    _, built = made(tmp_path, files, {
        "server": {"a.c": ("-DSTEP=and 5",), "main.c": PLAIN}, "tool": {"a.c": ("-DSTEP=call low",), "tool.c": PLAIN}})
    program = Program(built.captured)
    callers = {name for name, key in program.by_key.items() if "low" in program.callees(key)}
    assert callers == {"main@main.c", next(f"same@{unit}" for unit in built.objects if "+" in unit)}


def test_code_that_differs_only_in_its_debug_numbers_is_one_unit(tmp_path: Path) -> None:
    project, built = made(tmp_path, FILES, {
        "server": SERVER, "tool": {"a.c": ("-DMASK=1", "-DUNUSED=1"), "tool.c": PLAIN}})
    assert set(built.captured.units) == {"a.c", "main.c", "tool.c"} and built.versions(project.outputs) == ()
    assert built.objects["a.c"] == ("build/server.dir/a.c.o", "build/tool.dir/a.c.o")
    assert built.programs(project.outputs)["a.c"] == ("build/server", "build/tool")
    assert len(built.commands["a.c"]) == 2, "both commands are compared with the build"


def test_a_version_keeps_its_name_when_its_options_or_other_programs_change(tmp_path: Path) -> None:
    def units(name: str, programs: Mapping[str, Mapping[str, Sequence[str]]]) -> dict[str, tuple[str, ...]]:
        built = made(tmp_path / name, FILES, programs)[1]
        return {built.objects[unit][0]: (unit, *(row.unit.argv[1] for row in built.commands[unit]))
                for unit in built.objects if source_of_unit(unit) == "a.c"}

    before = units("before", {"server": SERVER, "tool": TOOL})
    after = units("after", {"zoo": {"a.c": ("-DMASK=0",)}, "tool": {**TOOL, "a.c": ("-DMASK=7",)}, "server": SERVER})
    server, tool = "build/server.dir/a.c.o", "build/tool.dir/a.c.o"
    assert before[server] == after[server] == ("a.c", "-DMASK=1")
    assert before[tool][0] == after[tool][0] and (before[tool][1], after[tool][1]) == ("-DMASK=3", "-DMASK=7")
    assert len({unit for unit, _ in after.values()}) == 3


@pytest.mark.parametrize("failing", ["server", "tool", "zoo"])
def test_a_file_with_a_version_that_does_not_compile_stays_unread(tmp_path: Path, failing: str) -> None:
    masks = {"server": "1", "tool": "3", "zoo": "7"}
    programs = {name: {"a.c": (f"-DMASK={mask}", f"-DSTART={'error' if name == failing else 'low'}")}
                for name, mask in masks.items()}
    project, built = made(tmp_path, {"a.c": "START and MASK\n", "b.c": ""}, programs)
    _, graph = graph_of(project, built)
    [unread] = graph.inventory.incomplete_units

    assert set(built.captured.units) == {"a.c"} and unread.path == "a.c" and "error and" in unread.reason
    assert not graph.inventory.functions and built.versions(project.outputs) == ()
    assert len(built.commands["a.c"]) == len(built.objects["a.c"]) == 3


def test_a_program_contains_what_its_static_libraries_were_made_of(tmp_path: Path) -> None:
    project, built = made(tmp_path, FILES, {"server": SERVER, "tool": TOOL}, library=("server",))
    assert built.programs(project.outputs)["a.c"] == ("build/server",)


@pytest.mark.parametrize("unit, source", [
    ("src/a.cpp", "src/a.cpp"), (version_unit("src/a.cpp", "0f" * 32), "src/a.cpp"), ("src/a+b.cpp", "src/a+b.cpp"),
    ("src/a.cpp+12345678x", "src/a.cpp+12345678x"),
])
def test_a_version_names_its_source_file(unit: str, source: str) -> None:
    assert source_of_unit(unit) == source


def test_a_version_must_be_one_of_its_source_file() -> None:
    row = {"unit": "a.c+0123abcd", "source_path": "a.c", "objects": ["build/a.o"], "programs": []}
    assert FileVersion.from_mapping(row, "v") == FileVersion("a.c+0123abcd", "a.c", ("build/a.o",), ())
    with pytest.raises(ValueError, match="not a version of b.c"):
        FileVersion.from_mapping({**row, "source_path": "b.c"}, "v")


def contract_of(graph: CallGraph, *mains: str, entry: str = "low") -> ComponentContract:
    contract = ComponentContract.from_mapping(fakes.draft(graph, [entry]))
    return replace(contract, programs=tuple(
        CoveredProgram(path.removesuffix(".c"), path, False, None) for path in mains))


def looked(folder: Path, files: Mapping[str, str], programs: Mapping[str, Mapping[str, Sequence[str]]],
           *mains: str, **settings: Any) -> dict[str, Any] | None:
    project, built = made(folder, files, programs, **settings)
    program, graph = graph_of(project, built)
    return unlisted_programs(contract_of(graph, *mains), program, graph, built.programs(project.outputs))


USED = {"low.c": "low and 1\n", "main.c": "main call low\n", "tool.c": "main call low\n", "other.c": "main and 1\n"}


def test_a_program_that_the_contract_does_not_list_and_that_uses_its_code_is_named(tmp_path: Path) -> None:
    found = looked(tmp_path, USED, {
        "server": {"low.c": PLAIN, "main.c": PLAIN}, "tool": {"low.c": PLAIN, "tool.c": PLAIN},
        "other": {"other.c": PLAIN}}, "main.c", library=("tool",))
    assert found is not None and found["programs"] == ["build/other", "build/tool"]
    [use] = found["uses"]
    assert (use["name"], use["source_path"], use["start_line"], use["programs"]) == ("main", "tool.c", 1, ["build/tool"])
    text = unlisted_use(found)
    assert text is not None and "main (tool.c:1, in build/tool) uses low" in text


def test_a_version_for_an_unlisted_program_is_searched_too(tmp_path: Path) -> None:
    files = {**USED, "shared.c": "helper STEP\n"}
    found = looked(tmp_path, files, {
        "server": {"low.c": PLAIN, "main.c": PLAIN, "shared.c": ("-DSTEP=and 5",)},
        "tool": {"other.c": PLAIN, "shared.c": ("-DSTEP=call low",)}}, "main.c")
    assert found is not None and [(row["name"], row["source_path"], row["programs"]) for row in found["uses"]] == [
        ("helper", "shared.c", ["build/tool"])]


def test_an_address_in_a_table_of_an_unlisted_program_is_a_use(tmp_path: Path) -> None:
    files = {**USED, "table.c": "table top constant ptr @low\nlow2 and 1\n"}
    found = looked(tmp_path, files, {
        "server": {"low.c": PLAIN, "main.c": PLAIN}, "tool": {"other.c": PLAIN, "table.c": PLAIN}}, "main.c")
    assert found is not None and [(row["name"], row["source_path"]) for row in found["uses"]] == [(None, "table.c")]
    assert "a variable (table.c, in build/tool) uses low" in str(unlisted_use(found))


def test_code_of_a_listed_program_is_no_unlisted_use(tmp_path: Path) -> None:
    programs = {"server": {"low.c": PLAIN, "main.c": PLAIN}, "other": {"other.c": PLAIN}}
    found = looked(tmp_path / "one", USED, programs, "main.c")
    assert found == {"programs": ["build/other"], "units_without_program": 0, "uses": []} and unlisted_use(found) is None
    assert looked(tmp_path / "two", USED, programs) is None, "a contract without programs says nothing about them"


#: Like DDNet's ``config_store`` and ``config_retrieve``: both files include the header that has the text of ``main``.
IN_A_HEADER = {"store.c": "header main call STEP\n", "load.c": "header main call STEP\n", "low.c": "low and 1\n",
               "high.c": "high and 1\n", "tool.c": "main call low\n"}


@pytest.mark.parametrize("steps", [("low", "high"), ("low", "low")], ids=["different", "same"])
def test_two_programs_with_their_main_in_one_header_are_told_apart(tmp_path: Path, steps: tuple[str, str]) -> None:
    programs = {name: {f"{name}.c": (f"-DSTEP={step}",), f"{step}.c": PLAIN}
                for name, step in zip(("store", "load"), steps, strict=True)}
    project, built = made(tmp_path, IN_A_HEADER, {**programs, "tool": {"tool.c": PLAIN, "low.c": PLAIN}})
    program, graph = graph_of(project, built)
    contract = contract_of(graph, "store.c", "load.c")

    assert {program.keys[key] for path in ("store.c", "load.c", "tool.c") for key in program.mains(path)} == {
        "main@store.c", "main@load.c", "main@tool.c"}
    assert [graph.rows[f"main@{path}"].source_path for path in ("store.c", "load.c", "tool.c")] == [
        "inc/shared.h", "inc/shared.h", "tool.c"]
    assert not any(program_unseen(replace(row, callers_checked=True), graph) for row in contract.programs)
    [store], [load] = (program.mains(path) for path in ("store.c", "load.c"))
    assert (program.callees(store), program.callees(load)) == ((steps[0],), (steps[1],))
    found = unlisted_programs(contract, program, graph, built.programs(project.outputs))
    assert found is not None and found["programs"] == ["build/tool"]
    assert [(row["name"], row["source_path"], row["programs"]) for row in found["uses"]] == [
        ("main", "tool.c", ["build/tool"])]
    only_one = unlisted_programs(contract_of(graph, "store.c"), program, graph, built.programs(project.outputs))
    assert only_one is not None and only_one["programs"] == ["build/load", "build/tool"]
    assert (("main", "inc/shared.h", ["build/load"]) in [
        (row["name"], row["source_path"], row["programs"]) for row in only_one["uses"]]) == (steps[1] == "low")


def test_the_only_main_names_its_file_if_its_text_is_in_a_header(tmp_path: Path) -> None:
    project, built = made(tmp_path, IN_A_HEADER, {"store": {"store.c": ("-DSTEP=low",), "low.c": PLAIN}})
    program, graph = graph_of(project, built)
    own, header = (replace(row, callers_checked=True) for row in contract_of(graph, "store.c", "inc/shared.h").programs)

    assert [program.keys[key] for key in program.mains("store.c")] == ["main@store.c"] and not program.mains("inc/shared.h")
    assert program_unseen(own, graph) is None
    assert graph.rows["main@store.c"].unit == "store.c" and "inc/shared.h" in str(program_unseen(header, graph))


def test_all_versions_of_a_main_file_are_part_of_its_program(tmp_path: Path) -> None:
    """Both have the same ``main``, but other code runs before it."""
    files = {"main.c": f"main and 1\ninit and STEP\nllvm.global_ctors top appending {ONCE}\n"}
    project, built = made(tmp_path, files, {"one": {"main.c": ("-DSTEP=1",)}, "two": {"main.c": ("-DSTEP=2",)}})
    program, graph = graph_of(project, built)
    first, second = sorted(built.captured.units)

    assert program.mains("main.c") == ((first, "main"), (second, "main"))
    assert {program.keys[key] for key in program.mains("main.c")} == {"main"}
    ran = Exceptions(program, graph, origins_of(project, fakes.IMAGE)).reached("main.c")
    assert {program.keys[key] for key in ran} == {"main", f"init@{first}", f"init@{second}"}
    assert set(follow(program, "main.c", (), "/target").units) == {first, second}


def test_units_that_no_known_program_contains_are_counted(tmp_path: Path) -> None:
    project, built = made(tmp_path, USED, {"server": {"low.c": PLAIN, "main.c": PLAIN}, "tool": {"tool.c": PLAIN}})
    program, graph = graph_of(project, built)
    found = unlisted_programs(contract_of(graph, "main.c"), program, graph, {
        "low.c": ("build/server",), "main.c": ("build/server",)})
    assert found == {"programs": [], "units_without_program": 1, "uses": []}


def test_a_long_list_of_uses_is_cut_with_its_length() -> None:
    use = {"name": "f", "source_path": "a.c", "start_line": 1, "programs": ["build/t"], "functions": ["low"]}
    assert str(unlisted_use({"uses": [use] * (SHOWN + 2)})).count("a.c:1") == SHOWN
    assert "and 2 more" in str(unlisted_use({"uses": [use] * (SHOWN + 2)}))


def test_the_job_models_code_with_the_version_that_its_program_links(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(library, "LOCK", tmp_path / "lean.lock")
    files = {"a.c": "low and MASK\nsame and 5\n", "b.c": "first call low\nsecond call same\n",
             "main.c": "third call low\nmain and 1\n", "tool.c": "main call second\n"}
    programs = {"server": {"a.c": ("-DMASK=1",), "b.c": PLAIN, "main.c": PLAIN},
                "tool": {"a.c": ("-DMASK=3",), "b.c": PLAIN, "tool.c": PLAIN}}
    project, built = made(tmp_path / "draft", files, programs)
    contract = fakes.draft(graph_of(project, built)[1], ["first", "second", "third"])
    contract["programs"] = [{"program_id": "server", "main_path": "main.c", "callers_checked": False}]

    got = run_job(tmp_path, monkeypatch, identity_of(fakes.TARGET, fakes.COMMIT, None), {"packets": contract},
                  lambda root: (None, [scope_with(root / "data" / "case", files, programs)], {}),
                  lambda *_: FakeNative(), fakes.lean(), "", None)
    inventory = SnapshotInventory.from_mapping(got.read(LEAN_SNAPSHOT_INVENTORY.name, f"{fakes.PROFILE}/snapshot-inventory.json"))
    manifest = got.read(LEAN_MODEL_MANIFEST.name, "packets/model-manifest.json")
    status = {row["linkage_name"]: row["status"] for row in manifest["functions"]}

    assert closed(inventory) == inventory and not inventory.incomplete_units
    assert [row.source_path for row in inventory.file_versions] == ["a.c", "a.c"]
    assert (status["second"], status["third"]) == ("modeled", "modeled")
    assert status["first"] != "modeled", "it is part of both programs"
    [use] = got.component("packets")["unlisted_programs"]["uses"]
    assert (use["name"], use["source_path"], use["programs"]) == ("main", "tool.c", ["build/tool"])
    assert "main (tool.c:1, in build/tool) uses" in got.messages
