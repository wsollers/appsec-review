"""What the build of a project linked: the finished programs, and the project's own libraries that they load.

Only the headers and symbol tables of these files are read. Nothing in them is run.
"""
from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from appsec_review.jobs.cpp_index_scopes import IndexScope
from appsec_review.jobs.job_language_build.elf import loader_facts, symbol_names
from appsec_review.lean.extract.names_used import BuiltFile
from appsec_review.storage.atomic import file_sha256


@dataclass(frozen=True)
class Output:
    """A file that the build left. ``name`` is its path below the case, such as ``build/server``."""

    name: str
    path: Path
    sha256: str


@dataclass(frozen=True)
class Outputs:
    """The programs that each source file was linked into directly, and the shared libraries of the project.

    ``containing`` has the names of all programs that an object file can be part of, through libraries too, and whether
    the program certainly has it because it names the file itself. A program that takes only a part of a static library
    is named for each of its object files.
    """

    programs: Mapping[str, tuple[Output, ...]] = field(default_factory=dict)
    shared: tuple[Output, ...] = ()
    containing: Mapping[str, Mapping[str, bool]] = field(default_factory=dict)


def outputs_of(scope: IndexScope) -> Outputs:
    kinds: dict[str, dict[str, Output]] = defaultdict(dict)
    for row in scope.outputs:
        name, path = str(row["path"]), scope.case_root / PurePosixPath(str(row["path"]))
        if not path.is_symlink() and path.resolve().is_relative_to(scope.case_root.resolve()):
            kinds[str(row["kind"])][name] = Output(name, path, str(row["sha256"]))
    linked: dict[str, set[str]] = defaultdict(set)
    for link in scope.link_commands:
        linked[str(link["output_path"])].update(map(str, link["input_paths"]))
    containing: dict[str, dict[str, bool]] = defaultdict(dict)
    for name in sorted(kinds["executable"]):
        pending, seen = [name], {name}
        while pending:
            new = linked[pending.pop()] - seen
            seen |= new
            pending.extend(new)
        for used in sorted(seen - {name}):
            containing[used][name] = used in linked[name]
    programs: dict[str, dict[str, Output]] = defaultdict(dict)
    for link in scope.link_commands:
        if program := kinds["executable"].get(str(link["output_path"])):
            for used in link["input_paths"]:
                programs[str(used)][program.name] = program
    found: dict[str, dict[str, Output]] = defaultdict(dict)
    for command in scope.compile_commands:
        found[str(command.get("target_path"))].update(programs.get(str(command.get("output_path")), {}))
    return Outputs({path: tuple(rows[name] for name in sorted(rows)) for path, rows in sorted(found.items()) if rows},
                   tuple(row for name, row in sorted(kinds["library"].items()) if ".so" in PurePosixPath(name).suffixes),
                   dict(containing))


def built_programs(outputs: Outputs, main_paths: Iterable[str], names: Collection[str]) -> dict[str, tuple[BuiltFile, ...]]:
    """For each file with a ``main``, its programs and the project's libraries they load, searched for ``names``."""
    own: dict[str, Output] = {}
    for library in outputs.shared:
        own.setdefault(PurePosixPath(library.name).name, library)
        try:
            if soname := loader_facts(library.path)["soname"]:
                own.setdefault(soname, library)
        except (OSError, ValueError):
            pass  # A program that loads it by its file name says so below.
    read: dict[str, tuple[BuiltFile, tuple[Output, ...]]] = {}
    found: dict[str, tuple[BuiltFile, ...]] = {}
    for path in sorted(set(main_paths)):
        files: dict[str, BuiltFile] = {}
        pending = deque(outputs.programs.get(path, ()))
        while pending:
            output = pending.popleft()
            if output.name not in files:
                if output.name not in read:
                    read[output.name] = _read(output, own, names)
                files[output.name], loaded = read[output.name]
                pending.extend(loaded)
        if files:
            found[path] = tuple(files.values())
    return found


def _read(output: Output, own: Mapping[str, Output], names: Collection[str]) -> tuple[BuiltFile, tuple[Output, ...]]:
    def unread(why: str) -> tuple[BuiltFile, tuple[Output, ...]]:
        return BuiltFile(output.name, output.sha256, frozenset(), (), (f"{output.name} {why}.",)), ()

    try:
        if file_sha256(output.path) != output.sha256:
            return unread("is not the file that the build left")
        needed, symbols = loader_facts(output.path)["needed"], symbol_names(output.path, tuple(names))
    except (OSError, ValueError) as error:
        return unread(f"could not be read: {error}")
    defines = {name.split("@")[0] for name in symbols["defined"]}
    missing = () if ".symtab" in symbols["tables"] else (
        f"{output.name} has no full symbol table, so what was linked into it is not known.",)
    return (BuiltFile(output.name, output.sha256, frozenset(defines.intersection(names)),
                      tuple(name for name in needed if name not in own), missing),
            tuple(own[name] for name in needed if name in own))
