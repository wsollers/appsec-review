"""Sources that the build of a project wrote and compiled are part of its programs."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import replace
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from appsec_review.jobs.artifacts import LEAN_GENERATED_SOURCES, LEAN_SNAPSHOT_INVENTORY
from appsec_review.jobs.cpp_index_scopes import IndexScope
from appsec_review.jobs.job_lean_model_generation import generated
from appsec_review.jobs.job_lean_model_generation.project import (
    CONTENT_ALGORITHM,
    Project,
    compile_project,
    in_target,
    open_project,
    origins_of,
)
from appsec_review.lean.determination.component import Program as CoveredProgram
from appsec_review.lean.determination.dependencies import callers_unseen, program_unseen
from appsec_review.lean.determination.identity import SnapshotRef
from appsec_review.lean.determination.inventory import CallGraph, SnapshotInventory
from appsec_review.lean.extract import library
from appsec_review.lean.extract.capture import base_arguments, remap
from appsec_review.lean.extract.inventory import Program, build_inventory
from tests.unit.job_lean_model_generation import fakes
from tests.unit.job_lean_model_generation.fakes import FakeNative, project_in
from tests.unit.job_lean_model_generation.harness import identity_of, run_job
from tests.unit.lean_determination.examples import closed

FILES = {"a.c": "low and 1\n"}
CODEC = "pack call low\n"
SNAPSHOT = SnapshotRef(fakes.TARGET, fakes.COMMIT, CONTENT_ALGORITHM, "0" * 64, fakes.COMMIT)


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def built(case: Path, wrote: Mapping[str, str | bytes], *, files: Mapping[str, str] = FILES, root: str = ".",
          compiles: Sequence[str] = ("generated/codec.c",), options: Sequence[str] = (), folder: str | None = None,
          lost: Sequence[str] = ()) -> IndexScope:
    """An accepted project whose build ``wrote`` these files in its folder and compiled some of them.

    ``folder`` is where the build ran, below the target. The text of the files ``lost`` was not kept.
    """
    scope = project_in(case, files)
    prefix = "" if root == "." else f"{root}/"
    folder = f"{prefix}build" if folder is None else folder
    for name, text in wrote.items():
        path = case / "build" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text if isinstance(text, bytes) else text.encode())
    rows = [{"directory": f"/workspace/{folder}", "file": f"/workspace/{folder}/{name}",
             "arguments": ["clang", *options, "-c", f"/workspace/{folder}/{name}"]} for name in compiles]
    (case / "build" / "compile_commands.json").write_text(json.dumps(rows))
    kept = [path for path in sorted((case / "build").rglob("*")) if path.is_file() and path.name != "compile_commands.json"]
    for name in lost:
        kept.remove(case / "build" / name)
        (case / "build" / name).unlink()
    mapping = {
        "project_key": "main", "project_id": "main", "root": root, "case_snapshot": "c" * 64,
        "source_dir": root, "build_dir": folder,
        "files": [{"target_path": prefix + name, "scratch_path": f"source/{name}", "sha256": digest(text.encode())}
                  for name, text in files.items()],
        "build_files": [{"scratch_path": path.relative_to(case).as_posix(), "sha256": digest(path.read_bytes())}
                        for path in kept]}
    commands = tuple({**row, "target_path": prefix + row["target_path"]} for row in scope.compile_commands)
    return replace(scope, root=root, compile_commands=commands, mapping=mapping)


def graph_of(project: Project, work: Path) -> CallGraph:
    program = Program(compile_project(FakeNative(), project, work))
    return CallGraph(build_inventory(program, SNAPSHOT, fakes.PROFILE, origins_of(project, fakes.IMAGE), "t"))


def problems(project: Project) -> dict[str, str]:
    return {row.path: row.error for row in project.failed}


def test_a_caller_that_exists_only_in_a_generated_source_is_seen(tmp_path: Path) -> None:
    project = open_project(built(tmp_path / "case", {"generated/codec.c": CODEC}), tmp_path / "io")
    graph = graph_of(project, tmp_path / "work")
    codec = next(row for row in graph.inventory.functions if row.linkage_name == "pack")
    low = next(row for row in graph.inventory.functions if row.linkage_name == "low")

    assert (codec.source_path, codec.start_line, codec.outside) == ("build/generated/codec.c", 1, None)
    assert "low" in codec.callees and low.linkage_name in graph.rows
    assert not graph.inventory.incomplete_units and problems(project) == {}
    assert "build/generated/codec.c" in project.generated


@pytest.mark.parametrize("settings, reason", [
    ({"lost": ("generated/codec.c",)}, generated.NO_TEXT),
    ({"files": {**FILES, "build/generated/codec.c": "other and 3\n"}}, generated.REPLACED),
    ({"wrote": {"generated/codec.c": "error no such type"}}, "error no such type"),
], ids=["text-lost", "the-target-has-another-text", "does-not-compile"])
def test_a_generated_source_that_was_not_read_leaves_its_callers_open(
        tmp_path: Path, settings: dict[str, Any], reason: str) -> None:
    given = {"wrote": {"generated/codec.c": CODEC}, "files": FILES, **settings}
    given["files"] = {**given["files"], "main.c": "main call low\n"}
    project = open_project(built(tmp_path / "case", **given), tmp_path / "io")
    graph = graph_of(project, tmp_path / "work")
    [unread] = graph.inventory.incomplete_units
    server = CoveredProgram("server", "main.c", True, None)

    assert unread.path == "build/generated/codec.c" and reason in unread.reason
    assert program_unseen(server, graph) is None, "the program itself is there"
    assert callers_unseen(server, graph) == (
        "a call in build/generated/codec.c would not be seen, because that file was not compiled")
    assert not {"pack", "other"} & {row.linkage_name for row in graph.inventory.functions}


def test_a_generated_source_without_a_command_is_not_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(generated, "_commands_of", lambda *_: {})
    project = open_project(built(tmp_path / "case", {"generated/codec.c": "/* no code yet */\n"}), tmp_path / "io")
    assert problems(project) == {"build/generated/codec.c": generated.NO_COMMAND} and project.headers_only == {}


def test_a_source_generated_outside_the_project_is_not_read(tmp_path: Path) -> None:
    scope = built(tmp_path / "case", {"generated/codec.c": CODEC}, root="app", folder="build")
    project = open_project(scope, tmp_path / "io")
    assert problems(project) == {"app/build/generated/codec.c": generated.NO_PLACE} and project.generated == ()
    assert "/build" in project.mounts.values(), "its headers can still be read"


def test_callers_are_seen_once_every_file_was_compiled(tmp_path: Path) -> None:
    files = {**FILES, "main.c": "main call low\n"}
    project = open_project(built(tmp_path / "case", {"generated/codec.c": CODEC}, files=files), tmp_path / "io")
    assert callers_unseen(CoveredProgram("server", "main.c", True, None), graph_of(project, tmp_path / "work")) is None


@pytest.mark.parametrize("text, options, left_out", [
    ("/* generated by CMake */\n// nothing\n", ("-Xclang", "-emit-pch"), True),
    ("/* generated by CMake */\n", ("-x", "c++-header"), True),
    ("low2 and 1\n", ("-x", "c++-header"), False),
    ("/* no code yet */\n", (), False),
], ids=["precompiled", "as-a-header", "with-code", "an-ordinary-command"])
def test_only_a_source_that_makes_a_header_and_has_no_code_is_left_out(
        tmp_path: Path, text: str, options: tuple[str, ...], left_out: bool) -> None:
    name = "CMakeFiles/server.dir/cmake_pch.hxx.cxx"
    project = open_project(built(tmp_path / "case", {name: text}, compiles=(name,), options=options), tmp_path / "io")
    path = f"build/{name}"

    assert project.headers_only == ({path: generated.ONLY_A_HEADER} if left_out else {})
    assert (path in {*problems(project), *(unit.path for unit in project.units)}) is not left_out


@pytest.mark.parametrize("root, folder, place", [
    (".", "build", "build/"), ("app", "app/out/debug", "app/out/debug/"), ("app", "app", "app/"), (".", ".", ""),
], ids=["root", "below-the-root", "in-the-project-folder", "in-the-target-folder"])
def test_generated_files_stand_where_the_build_wrote_them(tmp_path: Path, root: str, folder: str, place: str) -> None:
    scope = built(tmp_path / "case", {"generated/codec.c": CODEC, "generated/ids.h": "ids", "lib.o": b"\0code"},
                  root=root, folder=folder, options=(f"-I/workspace/{folder}/generated", "-DWHERE=/build/x"))
    project = open_project(scope, tmp_path / "io")
    unit = next(row for row in project.units if row.path.endswith("codec.c"))
    argv = base_arguments(unit, project.recorded)

    assert unit.path == f"{place}generated/codec.c"
    assert remap(unit.directory, project.recorded) == f"/target/{place}".rstrip("/")
    assert {f"/target/{unit.path}", f"-I/target/{place}generated", "-DWHERE=/build/x"} <= set(argv)
    assert (project.source_root / unit.path).read_text() == CODEC
    assert set(project.generated) == {f"{place}{name}" for name in ("config.h", "generated/codec.c", "generated/ids.h")}
    assert "/build" not in project.mounts.values()


def test_accepted_files_can_be_read_only_and_stay_as_they_are(tmp_path: Path) -> None:
    case = tmp_path / "case"
    scope = built(case, {"generated/codec.c": CODEC})
    (case / "build" / "empty").mkdir()
    before = {path.relative_to(case) for path in case.rglob("*")}
    folders = [case, *(path for path in case.rglob("*") if path.is_dir())]
    for folder in folders:
        folder.chmod(0o555)
    try:
        project = open_project(scope, tmp_path / "io")
        assert {path.relative_to(case) for path in case.rglob("*")} == before
    finally:
        for folder in folders:
            folder.chmod(0o755)
    assert (project.source_root / "build" / "empty").is_dir(), "a command can run there"


def test_without_a_record_of_the_build_its_folder_is_only_mounted(tmp_path: Path) -> None:
    scope = replace(built(tmp_path / "case", {"generated/codec.c": CODEC}), mapping=None)
    project = open_project(scope, tmp_path / "io")
    assert [unit.path for unit in project.units] == ["a.c"] and project.generated == ()
    assert project.mounts == {tmp_path / "case" / "build": "/build"}


@pytest.mark.parametrize("value, expected", [
    ("/build", "/target/out"), ("/build/x.h", "/target/out/x.h"), ("-I/build/inc", "-I/target/out/inc"),
    ("-isystem=/build", "-isystem=/target/out"), ("-DROOT=/build", "-DROOT=/build"), ("/builder/x", "/builder/x"),
    ("-ffile-prefix-map=/build=/x", "-ffile-prefix-map=/build=/x"),
])
def test_only_paths_that_are_read_move_with_the_build_folder(value: str, expected: str) -> None:
    assert in_target(value, "out") == expected


def test_the_job_publishes_the_generated_code_that_its_inventory_describes(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(library, "LOCK", tmp_path / "lean.lock")
    pch = "CMakeFiles/server.dir/cmake_pch.hxx.cxx"
    wrote = {"generated/codec.c": CODEC, "generated/unused.c": "unused and 1\n", pch: "/* nothing */\n"}

    def scopes(run_root: Path) -> Any:
        scope = built(run_root / "data" / "case", wrote, compiles=("generated/codec.c", pch))
        rows = json.loads((scope.case_root / "build" / "compile_commands.json").read_text())
        rows[1]["arguments"][1:1] = ["-x", "c++-header"]
        (scope.case_root / "build" / "compile_commands.json").write_text(json.dumps(rows))
        return None, [scope], {}

    got = run_job(tmp_path, monkeypatch, identity_of(fakes.TARGET, fakes.COMMIT, None),
                  {"packets": fakes.contract_for(tmp_path / "contract", FILES, ("low",))}, scopes,
                  lambda *_: FakeNative(), fakes.lean(), "", None)
    raw = got.read(LEAN_SNAPSHOT_INVENTORY.name, f"{fakes.PROFILE}/snapshot-inventory.json")
    inventory = SnapshotInventory.from_mapping(raw)
    folder = got.out / LEAN_GENERATED_SOURCES.name / fakes.PROFILE

    assert closed(inventory) == inventory and not inventory.incomplete_units
    assert [(row.path, row.sha256) for row in inventory.generated_sources] == [
        ("build/generated/codec.c", digest(CODEC.encode()))]
    assert {path.relative_to(folder).as_posix(): path.read_text() for path in folder.rglob("*") if path.is_file()} == {
        "build/generated/codec.c": CODEC}
    assert f"build/{pch}" in json.dumps(got.result) and generated.ONLY_A_HEADER in json.dumps(got.result)
