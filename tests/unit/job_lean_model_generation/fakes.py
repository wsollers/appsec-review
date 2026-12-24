"""A small C-like language, and a compiler and a Lean for it that need no container.

Each line of a source file is one function of one argument: ``low and 1``, ``next call low``,
``print call puts``, or ``wait asm``. ``both call low puts`` calls one after the other, ``near alias low``
is a second name for ``low``. ``stop ir unreachable`` has the IR of its body, with ``;`` between instructions.
``low from inc/a.h 3`` runs code that is written in that line of a header.
``table top constant ptr null`` is a variable, and ``text assembly .globl low`` is assembly outside functions.
In front of a line, ``local`` keeps a function to its own file, ``image`` says it comes from a header of the
compiler image, ``header`` that it comes from the same line of ``inc/shared.h``, and ``never`` declares that it
does not return. ``fast`` in front of everything else keeps the
line for a compiler that optimizes, and ``slow`` for one that does not. A file whose first word is ``error`` does
not compile.
"""
from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field, replace
import hashlib
from pathlib import Path
import posixpath
import re
from typing import Any

from appsec_review.jobs.cpp_index_scopes import IndexScope
from appsec_review.jobs.job_lean_model_generation.job import LeanTools
from appsec_review.jobs.job_lean_model_generation.project import (
    Project, compile_project, open_project, optimization, origins_of,
)
from appsec_review.lean.determination.identity import OutsideSource, SnapshotRef, Tool
from appsec_review.lean.determination.inventory import CallGraph
from appsec_review.lean.determination.model import LinkedLibrary
from appsec_review.lean.determination.searching import WantedNames
from appsec_review.lean.extract.build_difference import Invocation
from appsec_review.lean.extract.capture import Capture, CapturedUnit, CaptureError, base_arguments
from appsec_review.lean.extract.inventory import Program, build_inventory
from appsec_review.lean.extract.linked import undefined_symbols
from appsec_review.lean.extract.manifest import draft_contract
from appsec_review.lean.extract.names_used import LibraryImports, LinkedFile
from appsec_review.lean.extract.regions import SourceRegions
from appsec_review.lean.runner import LeanCommandOutcome
from tests.unit.job_lean_model_generation.harness import scope_of

COMMIT, TARGET, PROFILE = "a" * 40, "example/packets", "debug"
WORDS = ("local", "image", "header", "never")
NEVER = {"abort", "_exit", "exit", "other_end", "longjmp", "__cxa_throw", "llvm.trap", "llvm.ubsantrap", "_ZSt9terminatev"}
IMAGE = OutsideSource("build-image:1", hashlib.sha256(b"image").hexdigest())
LIBC = "/usr/lib/libc.so.6"
LEAN = Tool("lean", "Lean (version 4.37.1)", hashlib.sha256(b"lean").hexdigest())
HEAD = """target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-linux-gnu"
"""
DEBUG = """!llvm.dbg.cu = !{{!0}}
!llvm.module.flags = !{{!2}}
!0 = distinct !DICompileUnit(language: DW_LANG_C11, file: !1, producer: "clang", isOptimized: false, runtimeVersion: 0, emissionKind: FullDebug)
!1 = !DIFile(filename: "/target/{path}", directory: "/target")
!2 = !{{i32 2, !"Debug Info Version", i32 3}}
!3 = !DISubroutineType(types: !4)
!4 = !{{!5, !5}}
!5 = !DIBasicType(name: "unsigned int", size: 32, encoding: DW_ATE_unsigned)
!6 = !DIFile(filename: "/usr/bin/../include/lib.h", directory: "/target")
!7 = !DIFile(filename: "/target/inc/shared.h", directory: "/target")
"""


def calls(names: Sequence[str], place: int) -> str:
    values = ["%x", *(f"%r{n}" for n in range(1, len(names))), "%r"]
    return "".join(f"  {values[n + 1]} = call i32 @{name}(i32 noundef {values[n]}), !dbg !{place}\n"
                   for n, name in enumerate(names))


def body_of(text: str, place: int) -> str:
    lines = [line.strip() for line in text.split(";")]
    return "".join(f"{line}\n" if line.endswith(":") else f"  {line}, !dbg !{place}\n" for line in lines)


def declared(text: str, here: Collection[str]) -> list[str]:
    """Declarations of the functions that ``text`` calls and the file does not define."""
    found = {name: (kind, re.sub(r" (noundef )?[%\w@.]+(?=,|$)", "", values))
             for kind, name, values in re.findall(r"(?:call|invoke) (\w+) @([\w.$]+)\((.*?)\)", text) if name not in here}
    return [f"declare {kind} @{name}({types}){' #1' * (name in NEVER)}\n" for name, (kind, types) in sorted(found.items())]


def compiled_form(path: str, text: str) -> str:
    """The front-end IR of one source file."""
    rows, marked = [], {word: set[str]() for word in WORDS}
    for line, words in enumerate(text.splitlines(), 1):
        marks = []
        while words.split(" ")[0] in WORDS:
            word, words = words.split(" ", 1)
            marks.append(word)
        for word in marks:
            marked[word].add(words.split()[0])
        if words.strip():
            rows.append((line, *words.split(maxsplit=2)))
    local, image, in_header, never = marked.values()
    here = {name for _, name, *_ in rows}
    body, debug = [HEAD], [DEBUG.format(path=path)]
    for line, name, kind, *rest in rows:
        if kind == "alias":
            body.append(f"@{name} = dso_local alias i32 (i32), ptr @{rest[0]}\n")
            continue
        if kind in ("top", "assembly"):
            body.append(f"@{name} = {rest[0]}\n" if kind == "top" else f'module asm "{rest[0]}"\n')
            continue
        scope, place = 100 + 2 * line, 101 + 2 * line
        steps = {
            "and": lambda: f"  %r = and i32 %x, {rest[0]}, !dbg !{place}\n",
            "call": lambda: calls(rest[0].split(), place),
            "read": lambda: f"  %r = load i32, ptr @{rest[0]}, align 4, !dbg !{place}\n",
            "from": lambda: f"  %r = and i32 %x, 9, !dbg !{1001 + 3 * line}\n",
            "asm": lambda: f'  %r = call i32 asm "nop", "=r,r"(i32 %x), !dbg !{place}\n',
        }
        code = body_of(rest[0], place) if kind == "ir" else f"{steps[kind]()}  ret i32 %r, !dbg !{place}\n"
        marks = " #1" * (name in never) + " personality ptr @__gxx_personality_v0" * (" landingpad " in code)
        body.append(f"define {'internal' if name in local else 'dso_local'} i32 @{name}(i32 noundef %x){marks} "
                    f"!dbg !{scope} {{\nentry:\n{code}}}\n")
        file = "!6" if name in image else "!7" if name in in_header else "!1"
        debug.append(f'!{scope} = distinct !DISubprogram(name: "{name}", scope: {file}, file: {file}, line: {line}, type: !3, '
                     f"scopeLine: {line}, spFlags: DISPFlagDefinition, unit: !0)\n"
                     f"!{place} = !DILocation(line: {line}, column: 1, scope: !{scope})\n")
        if kind == "from":
            header, number = rest[0].split()
            block = 1000 + 3 * line
            debug.append(f"!{block} = !DILexicalBlockFile(scope: !{scope}, file: !{block + 2}, discriminator: 0)\n"
                         f"!{block + 1} = !DILocation(line: {number}, column: 1, scope: !{block})\n"
                         f'!{block + 2} = !DIFile(filename: "/target/{header}", directory: "/target")\n')
    outside = sorted({called for _, _, kind, *rest in rows if kind == "call" for called in rest[0].split()} - here)
    body.extend(f"declare i32 @{name}(i32 noundef)\n" for name in outside)
    body.extend(declared("\n".join(rest[0] for _, _, kind, *rest in rows if kind == "ir"), {*here, *outside}))
    if any(" landingpad " in rest[0] for _, _, kind, *rest in rows if kind == "ir"):
        body.append("declare i32 @__gxx_personality_v0(...)\n")
    body.append("attributes #1 = { noreturn }\n")
    body.extend(f"@{rest[0]} = dso_local constant i32 7, align 4\n" for _, _, kind, *rest in rows if kind == "read")
    return "\n".join([*body, *debug])


def preprocessed(text: str, argv: Sequence[str]) -> str:
    """The lines that this command compiles. The others stay empty, so that the line numbers are right."""
    for name, value in (a[2:].split("=") for a in argv if a.startswith("-D") and "=" in a):
        text = text.replace(name, value)
    here = "fast" if optimization(argv) != "-O0" and "-U__OPTIMIZE__" not in argv else "slow"
    rows = []
    for line in text.splitlines():
        word, _, rest = line.partition(" ")
        rows.append(line if word not in ("fast", "slow") else rest if word == here else "")
    return "".join(f"{row}\n" for row in rows)


def one_library(program: Program, names: WantedNames, imported: Collection[str] = (),
                sonames: Mapping[str, str | None] | None = None) -> LibraryImports:
    """A C library that defines everything the program takes from outside, and imports ``imported``."""
    return LibraryImports(frozenset(names.used), (LIBC,), dict.fromkeys(undefined_symbols(program), (LIBC,)),
                          {LIBC: LinkedFile("c" * 64, frozenset(names.used) & frozenset(imported), (), ())},
                          frozenset(names.defined), {"libc.so.6": LIBC} if sonames is None else sonames)


@dataclass
class FakeNative:
    """``files`` are the libraries of the image, or why they can't be read. ``imported`` are the names that the C
    library of the image imports, for the search of the programs.

    ``comparisons`` has the commands of each compiler run for the comparison with the build. These runs fail
    with ``broken``, if it is given. ``configured`` has what CMake says about the project in each folder, as
    ``cmake`` makes it, and ``images`` has the tools of other images.
    """

    image: OutsideSource = IMAGE
    files: tuple[LinkedLibrary, ...] | CaptureError = ()
    imported: Collection[str] = ()
    broken: Exception | None = None
    comparisons: list[list[tuple[str, ...]]] = field(default_factory=list)
    configured: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    images: Mapping[str, FakeNative] = field(default_factory=dict)

    def configure(self, source_root: Path, root: str, case: Path) -> Mapping[str, Any]:
        return self.configured[root]

    def in_image(self, tool_id: str) -> FakeNative:
        return replace(self.images[tool_id], configured=self.images[tool_id].configured or self.configured)

    def capture(self, project: Project, work: Path) -> Capture:
        work.mkdir(parents=True, exist_ok=True)
        units = {}
        for number, unit in enumerate(project.units):
            text = (project.source_root / unit.path).read_text("utf-8")
            try:
                argv = base_arguments(unit, project.recorded)
            except CaptureError as error:
                units[unit.path] = CapturedUnit(unit.path, unit.argv, unit.directory, None, None, str(error))
                continue
            text = preprocessed(text, argv)
            if text.startswith("error"):
                units[unit.path] = CapturedUnit(unit.path, argv, unit.directory, None, None, text.strip())
                continue
            ir = work / f"{number:04d}.ll"
            ir.write_text(compiled_form(unit.path, text), "utf-8")
            digest = hashlib.sha256(ir.read_bytes()).hexdigest()
            units[unit.path] = CapturedUnit(unit.path, argv, unit.directory, digest, ir, "")
        return Capture(project.source_root, {"clang++-18": "clang version 18"}, units,
                       {str(host): target for host, target in project.mounts.items()})

    def regions(self, captured: Capture, work: Path) -> SourceRegions:
        return SourceRegions({}, tuple(sorted(path for path, unit in captured.units.items() if unit.error)))

    def libraries(self, project: Project, program: Program, work: Path) -> tuple[LinkedLibrary, ...]:
        if isinstance(self.files, CaptureError):
            raise self.files
        return self.files

    def imports(self, project: Project, program: Program, names: WantedNames, work: Path,
                sonames: Collection[str] = ()) -> LibraryImports | str:
        if isinstance(self.files, CaptureError):
            raise self.files
        return one_library(program, names, self.imported)

    def front_end(self, project: Project, commands: Sequence[Invocation], work: Path) -> Sequence[str | CaptureError]:
        self.comparisons.append([argv for argv, _ in commands])
        if self.broken:
            raise self.broken
        found: list[str | CaptureError] = []
        for argv, _ in commands:
            path = next(word for word in argv if word.startswith("/target/")).removeprefix("/target/")
            text = preprocessed((project.source_root / path).read_text("utf-8"), argv)
            found.append(CaptureError(text.strip()) if text.startswith("error") else compiled_form(path, text))
        return found


def cmake(root: str, programs: Mapping[str, Mapping[str, Sequence[str]]], tests: Collection[str] = ()) -> dict[str, Any]:
    """What CMake says about the project in ``root``. ``programs`` has the files of each program, each with its options.

    CTest runs the programs ``tests``.
    """
    commands = [{"directory": "/scratch/build", "file": f"/target/{path}", "output": f"CMakeFiles/{name}.dir/{path}.o",
                 "command": " ".join(["/usr/bin/clang++-18", *options, "-o", f"CMakeFiles/{name}.dir/{path}.o", "-c",
                                      f"/target/{path}"])} for name, files in programs.items() for path, options in files.items()]
    targets = [{"id": f"{name}::@", "name": name, "type": "EXECUTABLE", "installed": False, "artifacts": [name],
                "sources": [posixpath.relpath(path, root) for path in files], "dependencies": []}
               for name, files in programs.items()]
    return {"exit_code": 0, "output": "", "commands": commands, "targets": targets,
            "tests": [f'add_test([=[{name}]=] "/scratch/build/{name}")\n' for name in tests]}


@dataclass
class FakeLean:
    """Accepts every module, except those whose text contains a word of ``refuse``.

    For the components of ``without`` the Lean image is missing.
    """

    refuse: Collection[str] = ()
    without: Collection[str] = ()
    compiled: list[str] = field(default_factory=list)
    tool_id: str = "tool-lean"

    def lean_flags(self) -> tuple[str, ...]:
        return ("-DmaxHeartbeats=1",)

    def execute(self, argv: Sequence[str], *, target_mount_dir: Path, scratch_dir: Path,
                environment: Mapping[str, str]) -> LeanCommandOutcome:
        if set(self.without) & set(scratch_dir.parts):
            return LeanCommandOutcome(False, "image_unavailable", None, "", "", "no such image")
        for level in sorted((scratch_dir / "build").glob("level-*")):
            for name in level.read_text().split():
                text, out = (scratch_dir / f"{name}.lean").read_text(), scratch_dir / "out" / name
                self.compiled.append(name)
                if any(word in text for word in self.refuse):
                    out.with_name(out.name + ".failed").touch()
                    out.with_name(out.name + ".log").write_text("type mismatch")
                    continue
                for suffix in (".olean", ".ilean", ".log"):
                    out.with_name(out.name + suffix).write_text(text)
                want = out.with_name(out.name + ".want").read_text()
                out.with_name(out.name + ".stamp").write_text(f"{want}\n{hashlib.sha256(text.encode()).hexdigest()}\n")
        return LeanCommandOutcome(True, "succeeded", 0, "", "", None)


def lean(runner: FakeLean | None = None, tool: Tool = LEAN) -> Any:
    return lambda _repository, _run, _settings, _folder: LeanTools(runner or FakeLean(), tool)


def project_in(case: Path, files: Mapping[str, str], flags: Sequence[str] = (), build: str = "built",
               left_out: Mapping[str, Sequence[str]] | None = None) -> IndexScope:
    """An accepted project with one compile command for each file, and one generated file in its build folder.

    ``left_out`` has the options of the build that the C++ job did not repeat, for each file with any.
    """
    for name, text in files.items():
        path = case / "source" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    (case / "build").mkdir(parents=True)
    (case / "build" / "config.h").write_text(build, encoding="utf-8")
    commands = [{"target_path": name, "directory": "/scratch/build", "build_compiler": "clang",
                 "arguments": ["clang", *flags, "-c", f"/scratch/source/{name}"],
                 "left_out_options": list((left_out or {}).get(name, ()))} for name in files]
    return scope_of(case, commands)


def scopes(files: Mapping[str, str], flags: Sequence[str] = (), unavailable: Mapping[str, str] | None = None,
           left_out: Mapping[str, Sequence[str]] | None = None) -> Any:
    return lambda run_root: (
        None, [project_in(run_root / "data" / "case", files, flags, left_out=left_out)], unavailable or {})


def compiled(folder: Path, files: Mapping[str, str]) -> tuple[Program, CallGraph]:
    """A project's code and its inventory, read as the job reads them."""
    project = open_project(project_in(folder / "draft", files), folder / "draft-tool-io")
    program = Program(compile_project(FakeNative(), project, folder / "draft-work"))
    snapshot = SnapshotRef.from_mapping({"target": TARGET, "snapshot_id": COMMIT, "content_algorithm": None,
                                         "content_sha256": None, "git_sha": COMMIT})
    return program, CallGraph(build_inventory(program, snapshot, PROFILE, origins_of(project, IMAGE), "draft"))


def draft(graph: CallGraph, entries: Collection[str], name: str = "packets") -> dict[str, Any]:
    keys = [key for key, row in graph.rows.items() if row.linkage_name in entries and row.outside is None]
    return draft_contract(name, "Packet helpers", graph.inventory.snapshot, PROFILE, graph, keys).to_dict()


def contract_for(folder: Path, files: Mapping[str, str], entries: Collection[str], name: str = "packets") -> dict[str, Any]:
    """A contract without assumptions for the functions ``entries`` of a project."""
    return draft(compiled(folder, files)[1], entries, name)


def describing(contract: Mapping[str, Any], *names: str) -> dict[str, Any]:
    """The contract with one more assumption ``external:<name>`` for each name."""
    return {**contract, "assumptions": [*contract["assumptions"], *({
        "assumption_id": f"external:{name}", "kind": "library_behavior", "statement": f"{name} returns.",
        "guarantor": "library", "guarantor_detail": "its author", "formal_role": "hypothesis", "lean_expr": "True",
        "origin": "model", "source_refs": [f"a.c: {name}"], "describes": []} for name in names)]}
