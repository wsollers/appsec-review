"""Find the other C++ projects of the target and which files each of them compiles.

The analysed build is that of one project. Another project can compile the same file with other macros,
options or headers, as a server does whose container builds only its own folder. The commands of a project
that was not built come from configuring it without a build. If that fails, every file that the project may
compile counts.
"""
from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from functools import cached_property
import json
from pathlib import Path
import posixpath
import re
import shlex
from typing import Any

from appsec_review.jobs.cpp_index_scopes import IndexScope, project_prefix
from appsec_review.jobs.job_cpp_compiled_analysis.job import normalize_compile_db
from appsec_review.lean.determination._fields import is_source_path

from .generated import REPLACED
from .project import TARGET, NativeTools, Project, open_project

SOURCE = re.compile(r"\.(?:c|cc|cp|cpp|cxx|c\+\+|C|CPP|m|mm|cu|S|s)$")
BUILD_FILE = re.compile(
    r"(?:^|/)(?:CMakeLists\.txt|[^/]*\.(?:cmake|mk|am|ac|gyp|gypi|gn|gni|bzl|bazel|vcxproj|pro|pri|ninja)|(?:GNU)?[Mm]akefile[^/]*|"
    r"BUILD|WORKSPACE|Kbuild|SCons\w+|meson\.build|premake\w*\.lua|configure[^/]*|build[^/]*\.(?:sh|py|bat|ps1))$")
OUTSIDE_PATTERN = re.compile(r"\.\.[^\n]*\*")
INCLUDE = re.compile(r"^[ \t]*(?:#|%:|\?\?=)[ \t]*(?:include|include_next|import)\b[ \t]*(.*)$", re.MULTILINE)
COMMENT = re.compile(r"/\*.*?\*/|//[^\n]*", re.DOTALL)
MAIN = re.compile(r"\bmain\s*\(")
PROJECT_COMMAND = re.compile(r"^\s*project\s*\(", re.MULTILINE | re.IGNORECASE)
TARGET_PATH = re.compile(r"""(^|^-[A-Za-z]+|[=:,"'])/target(?=[/"':,]|$)""")
TARGET_OF_OBJECT = re.compile(r"(?:^|/)CMakeFiles/([^/]+)\.dir/")
ADD_TEST = re.compile(r"""add_test\((?:\[(=*)\[.*?\]\1\]|"[^"]*"|\S+)\s+"([^"]+)\"""")
TEST_NAME = re.compile(r"(?:^|[/_.-])tests?(?:[/_.-]|$)", re.IGNORECASE)
LINKED = {"EXECUTABLE", "SHARED_LIBRARY", "MODULE_LIBRARY"}
READ_BYTES = 8 * 1024 * 1024
SHOWN_ERROR = 600


@dataclass(frozen=True)
class OtherProject:
    """One project besides the analysed one.

    ``root`` is its folder, or its ID if ``located`` is false because no record has the folder. ``included`` means
    that the build of a larger project adds this one with ``add_subdirectory``, which settles how its files are
    compiled there. ``scope`` is set for a project that was built, and ``failure`` for one that can't be compared.
    """

    root: str
    build_unit_id: str
    build_system: str | None = None
    located: bool = True
    included: bool = False
    evidence: tuple[str, ...] = ()
    scope: IndexScope | None = None
    failure: str | None = None


def _inside(root: str, outer: str) -> bool:
    return project_prefix(root).startswith(project_prefix(outer))


def find_projects(plan: Mapping[str, Any], scopes: Sequence[IndexScope], unavailable: Mapping[str, str],
                  main: IndexScope) -> tuple[OtherProject, ...]:
    """All C++ projects except ``main``: the built ones, those that failed and those that the plan left out."""
    topology = plan.get("build_topology") or {}
    systems = {row["build_unit_id"]: row for row in topology.get("build_systems") or ()}
    found = [OtherProject(scope.root, scope.case_id, scope=scope) for scope in scopes if scope.scope_id != main.scope_id]
    for case, reason in unavailable.items():
        row = systems.get(case, {})
        found.append(_configurable(OtherProject(row.get("root", case), case, row.get("build_system"), bool(row)), main,
                                   f"it was not built: {reason}"))
    for row in topology.get("subsumed_build_units") or ():
        paths = tuple(sorted({str(item).split(":")[0] for item in row.get("evidence") or ()}))
        found.append(_configurable(OtherProject(
            row["root"], row["build_unit_id"], row.get("build_system"), included=row.get("via") == "add_subdirectory",
            evidence=tuple(path for path in paths if SOURCE.search(path))), main, "it is not part of the review's build plan"))
    return tuple(sorted(found, key=lambda other: (other.root, other.build_unit_id)))


def _configurable(other: OtherProject, main: IndexScope, failure: str) -> OtherProject:
    """The project with ``failure`` if only its own build could tell how it compiles its files."""
    possible = other.located and other.build_system == "cmake" and _inside(other.root, main.root)
    return other if possible else replace(other, failure=failure)


@dataclass(frozen=True)
class Files:
    """The files of the target, with a search for what a file may include.

    The search compares only the last part of an included path. So it finds too much and never too little, except
    for an ``#include`` of a macro, which can be any header, and for a file that is not here, such as one that
    the build writes. That one may include any header too.
    """

    paths: Mapping[str, Path]
    _found: dict[str, tuple[frozenset[str], bool]] = field(default_factory=dict)

    @cached_property
    def by_name(self) -> Mapping[str, tuple[str, ...]]:
        names: dict[str, list[str]] = {}
        for path in self.paths:
            names.setdefault(posixpath.basename(path), []).append(path)
        return {name: tuple(found) for name, found in names.items()}

    def text(self, path: str) -> str:
        file = self.paths.get(path)
        if file is None or not file.is_file():
            return ""
        with file.open("rb") as stream:
            return stream.read(READ_BYTES).decode("utf-8", "replace")

    def includes(self, path: str) -> tuple[frozenset[str], bool]:
        """The files of the target that ``path`` may include itself, and whether it may include any other header."""
        if path not in self._found:
            file = self.paths.get(path)
            names, macro = set(), file is None or not file.is_file()
            for words in INCLUDE.findall(re.sub(r"\\\r?\n", "", self.text(path))):
                named = re.match(r'"([^"]+)"|<([^>]+)>', words)
                macro |= named is None
                if named:
                    names.add(posixpath.basename(named[1] or named[2]))
            self._found[path] = frozenset(other for name in names for other in self.by_name.get(name, ())), macro
        return self._found[path]

    def reached(self, starts: Collection[str], goals: Collection[str], any_header: bool = False) -> set[str]:
        """Those of ``goals`` that one of the files is or may include, and with ``any_header`` every header."""
        seen, todo = set(starts), list(starts)
        while todo:
            found, macro = self.includes(todo.pop())
            any_header |= macro
            todo += found - seen
            seen |= found
        return {goal for goal in goals if goal in seen or any_header and not SOURCE.search(goal)}

    def with_main(self, paths: Iterable[str]) -> tuple[str, ...]:
        return tuple(sorted(path for path in paths if MAIN.search(COMMENT.sub(" ", self.text(path)))))


@dataclass(frozen=True)
class ProjectBuild:
    """How a project compiles its files.

    ``main_paths`` has its files with a ``main``, and nothing if some program has none that was found. ``tests`` names
    the test programs that were left out, and ``generated`` the source files that only its build writes.
    """

    project: Project | None = None
    main_paths: tuple[str, ...] = ()
    tests: tuple[str, ...] = ()
    generated: tuple[str, ...] = ()


def build_of(other: OtherProject, main: IndexScope, source_root: Path, tools: NativeTools, files: Files, folder: Path) -> ProjectBuild:
    """How ``other`` compiles its files. ``folder`` has to stay as long as the result is used."""
    if other.scope is not None:
        project = open_project(other.scope, folder)
        return ProjectBuild(project, built_mains(project, files))
    folder.mkdir(parents=True)
    found = tools.configure(source_root, other.root, folder)
    if found["exit_code"]:
        raise ValueError(f"it can't be configured here: {first_error(found['output'])}")
    return configured_build(found, other.root, main, source_root, files, folder)


def built_mains(project: Project, files: Files) -> tuple[str, ...]:
    """The files with a ``main`` that a built project compiles or includes, and nothing if the text of one is unknown."""
    replaced = {row.path for row in project.failed if row.error == REPLACED}
    texts = Files({**{path: file for path, file in files.paths.items() if path not in replaced},
                   **{path: project.source_root / path for path in project.generated}})
    compiled = {*project.commands, *(row.path for row in project.failed)}
    if not compiled <= texts.paths.keys():
        return ()
    included = texts.reached(compiled, {path for path in texts.paths if SOURCE.search(path)})
    found = texts.with_main(compiled | included)
    return found if all(map(is_source_path, found)) else ()


def first_error(output: str) -> str:
    """The first error of CMake in one line, such as the package that is missing."""
    text = output[max(output.find("CMake Error"), 0):]
    text = re.split(r"\n(?:Call Stack|CMake |-- )", text)[0]
    return " ".join(text.split())[:SHOWN_ERROR] or "CMake gives no reason"


def configured_build(found: Mapping[str, Any], root: str, main: IndexScope, source_root: Path, files: Files,
                     folder: Path) -> ProjectBuild:
    """The build that ``NativeTools.configure`` describes."""
    tests, programs = targets_of_tests(found["targets"], found["tests"]), {row["name"]: row for row in found["targets"]}
    commands, generated = [], []
    for row in found["commands"]:
        owner = TARGET_OF_OBJECT.search(row.get("output") or "")
        if owner and owner[1] in tests:
            continue
        if not row["file"].startswith(f"{TARGET}/"):
            generated.append(row["file"])
            continue
        words = row.get("arguments") or shlex.split(row["command"])
        commands.append({"directory": _moved(row["directory"]), "file": _moved(row["file"]),
                         "arguments": [_moved(word) for word in words]})
    scope = IndexScope(f"configured:{root}", main.case_id, main.project_id, ".", main.case_snapshot, folder,
                       main.files, tuple(_accepted(commands, main, source_root, folder)), {})
    project = replace(open_project(scope, folder), source_root=source_root)
    with_main = files.with_main(project.commands)
    known = all(any(path in with_main for path in _sources(row, found["targets"], root))
                for name, row in programs.items() if row["type"] == "EXECUTABLE" and name not in tests)
    return ProjectBuild(project, with_main if known else (), tuple(sorted(tests)), tuple(sorted(generated)))


def _moved(word: str) -> str:
    """A path of the container in the layout that the C++ job uses, where the target is in ``source``."""
    return TARGET_PATH.sub(r"\1/scratch/source", word)


def _accepted(commands: Sequence[Mapping[str, Any]], main: IndexScope, source_root: Path, folder: Path) -> Sequence[Mapping[str, Any]]:
    """The commands after the checks of the C++ job, which refuses options that load code and paths elsewhere."""
    if not commands:
        return ()
    database = folder / "build" / "compile_commands.json"
    database.unlink(missing_ok=True)
    database.parent.mkdir(exist_ok=True)
    database.write_text(json.dumps(commands), encoding="utf-8")
    (folder / "source").symlink_to(source_root.resolve(), target_is_directory=True)
    return normalize_compile_db(folder, {
        "project_key": main.case_id, "project_id": main.project_id, "root": ".", "case_snapshot": main.case_snapshot,
        "files": [{"target_path": row["target_path"], "scratch_path": f"source/{row['target_path']}", "sha256": row["sha256"]}
                  for row in main.files]})


def _sources(row: Mapping[str, Any], targets: Sequence[Mapping[str, Any]], root: str) -> set[str]:
    """The files of a CMake target and of all that it depends on."""
    by_id, top = {item["id"]: item for item in targets}, f"{TARGET}/{project_prefix(root)}"
    seen, todo = {row["id"]}, [row]
    paths: set[str] = set()
    while todo:
        item = todo.pop()
        paths |= {posixpath.normpath(posixpath.join(top, path)).removeprefix(f"{TARGET}/") for path in item["sources"]}
        for other in item["dependencies"]:
            if other in by_id and other not in seen:
                seen.add(other)
                todo.append(by_id[other])
    return paths


def targets_of_tests(targets: Sequence[Mapping[str, Any]], tests: Iterable[str]) -> set[str]:
    """The names of the CMake targets that end up only in test programs.

    A test program is run by CTest, is not installed and has a source with "test" in its name. The last condition
    keeps a server that CTest starts to test it.
    """
    run = {posixpath.normpath(program) for text in tests for _, program in ADD_TEST.findall(text)}
    real = [row for row in targets if row["type"] != "UTILITY"]
    programs = {row["id"] for row in real if row["type"] == "EXECUTABLE" and not row["installed"]
                and any(posixpath.join("/scratch/build", path) in run for path in row["artifacts"])
                and any(TEST_NAME.search(path) for path in row["sources"])}
    users: dict[str, list[Mapping[str, Any]]] = {row["id"]: [] for row in real}
    for row in real:
        for other in row["dependencies"]:
            users.get(other, []).append(row)
    found = set()
    for row in real:
        seen, todo = {row["id"]: row}, [row]
        while todo:
            for user in users[todo.pop()["id"]]:
                if user["id"] not in seen:
                    seen[user["id"]] = user
                    todo.append(user)
        ends = {key for key, item in seen.items() if item["type"] in LINKED or item["installed"] or not users[key]}
        if ends and ends <= programs:
            found.add(row["name"])
    return found


def may_compile(other: OtherProject, files: Files, goals: Collection[str]) -> set[str]:
    """Those of ``goals`` that a project without known commands may compile or include."""
    if not other.located:
        return set(goals)
    prefix = project_prefix(other.root)
    below = {path for path in files.paths if path.startswith(prefix)}
    texts = [files.text(path) for path in sorted(below) if BUILD_FILE.search(path)]
    if any(OUTSIDE_PATTERN.search(text) for text in texts):
        return set(goals)
    named = {path for path in goals if any(posixpath.basename(path) in text for text in texts)}
    starts = {path for path in below if SOURCE.search(path)} | named | set(other.evidence)
    return {path for path in goals if path.startswith(prefix)} | files.reached(starts, goals)


def is_project(other: OtherProject, files: Files) -> bool:
    """Whether a folder that a larger project includes is made to be built alone too."""
    return PROJECT_COMMAND.search(files.text(f"{project_prefix(other.root)}CMakeLists.txt")) is not None
