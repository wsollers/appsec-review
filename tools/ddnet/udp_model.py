"""Describe the DDNet UDP code of one snapshot so Lean models can be generated for it.

    python tools/ddnet/udp_model.py database 20.2.1   # configure DDNet and generate its headers
    python tools/ddnet/udp_model.py capture 20.2.1    # compile every unit of the build to LLVM IR
    python tools/ddnet/udp_model.py describe 20.2.1   # write the build record, function list and contracts
    python tools/ddnet/udp_model.py list 20.2.1 [component]  # every function: parameters, facts, callers, programs
    python tools/ddnet/udp_model.py lean 20.2.1       # compile a statement for each complete contract entry
    python tools/ddnet/udp_model.py features 20.2.1   # what stops the remaining functions translating

``database`` and ``capture`` need the checkout and build image that ``ddnet.py`` makes; ``describe`` and
``lean`` need the Lean image. What is written by hand is in ``data/lean/ddnet/udp-components.toml`` and, for each
component, in ``data/lean/ddnet/udp/<component>.toml``. Lines, hashes, callers and translation results
are measured, so running ``describe`` on a new snapshot shows what changed. Working files stay under ``test/tmp/ddnet``.
The first use of a capture reads all of it once; ``saved_build.py`` keeps what later commands need.

The build holds the dedicated server, the game client and the tools. A component's file says ``every_program = true``
once its facts about callers were checked for all of them. Until then its contract covers the server's callers only.
"""
from __future__ import annotations

import argparse
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
import dataclasses
from functools import cached_property
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tomllib
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [item for item in (str(ROOT / "src"), str(ROOT / "tools/ddnet")) if item not in sys.path]

import ddnet  # noqa: E402

from appsec_review.lean.determination import describing, expressions, outside  # noqa: E402
from appsec_review.lean.determination._fields import plain  # noqa: E402
from appsec_review.lean.determination.component import (  # noqa: E402
    ComponentContract, ExternalAssumption, constructed_class, split_name)
from appsec_review.lean.determination.identity import Dependency, OutsideSource, SnapshotRef, Tool  # noqa: E402
from appsec_review.lean.determination.inventory import CallGraph, FunctionFingerprint  # noqa: E402
from appsec_review.lean.determination.libraries import LibraryUse, outside_id  # noqa: E402
from appsec_review.lean.determination.vocabulary import DependencyKind, FunctionRole  # noqa: E402
from appsec_review.lean.extract import callbacks, debuginfo  # noqa: E402
from appsec_review.lean.extract.capture import (  # noqa: E402
    CAPTURE_FLAGS,
    Capture,
    CapturedUnit,
    CompileUnit,
    capture,
    read_compile_commands,
)
from appsec_review.lean.extract.held import Registers  # noqa: E402
from appsec_review.lean.extract.inventory import (  # noqa: E402
    Origins,
    Program,
    build_inventory,
    code_arguments,
)
from appsec_review.lean.extract.leanprint import lean_type  # noqa: E402
from appsec_review.lean.extract.library import LeanBuild, Library  # noqa: E402
from appsec_review.lean.extract.llir import Function as Compiled, Layout, Param, Value, type_text  # noqa: E402
from appsec_review.lean.extract.manifest import (  # noqa: E402
    ModelManifest,
    ModelPackage,
    Toolchain,
    build_manifest,
    component_library,
    contract_function,
    function_id,
    refusal_detail,
    support_tool,
    translator_tool,
)
from appsec_review.lean.extract.translate import (  # noqa: E402
    Project,
    RESERVED,
    Refuse,
    Refused,
    Translated,
    ident,
    scalar,
)
from appsec_review.lean.runner import LeanContainerRunner  # noqa: E402
from saved_build import FILLS, SavedProgram, full_name, load_build  # noqa: E402

SETTINGS = ROOT / "data/lean/ddnet/udp-components.toml"
CONTRACTS = ROOT / "data/lean/components"
RECORDS = ROOT / "data/lean/ddnet"
STATE = ROOT / "test/tmp/ddnet"
BUILD_SCHEMA = "appsec-review/ddnet-udp-build/1"
FUNCTIONS_SCHEMA = "appsec-review/ddnet-udp-functions/1"

#: Where the build image and the capture see the files.
SOURCE, BUILD, DEPENDENCIES = "/src", "/work/build", "/deps"
COMPILE_IMAGE = "tool-native-cpp:1.0.0"

#: The program whose callers every contract covers.
SERVER = "DDNet-Server"
BATCH = 80  # Units per container run, so that a run stays far below the time limit on a busy host.


def settings() -> dict[str, Any]:
    document = tomllib.loads(SETTINGS.read_text(encoding="utf-8"))
    if document["schema"] != "appsec-review/ddnet-udp-components/1":
        raise SystemExit("unsupported udp-components.toml")
    document["component"] = []
    for name in document["components"]:
        part = tomllib.loads((SETTINGS.parent / "udp" / f"{name}.toml").read_text(encoding="utf-8"))
        if shared := part.get("macros", {}).keys() & document["macros"].keys():
            raise SystemExit(f"{name}.toml redefines {sorted(shared)}")
        document["outside"] += part.pop("outside", [])
        document["component"].append({"id": name, **part, "macros": {**document["macros"], **part.get("macros", {})}})
    symbols = [row["symbol"] for row in document["outside"]]
    if repeated := {symbol for symbol in symbols if symbols.count(symbol) > 1}:
        raise SystemExit(f"more than one [[outside]] row for {sorted(repeated)}")
    read_libraries(document)
    share_facts(document)
    return document


def read_libraries(document: dict[str, Any]) -> None:
    """Replace the names under `libraries` by the files. They describe library functions for every project."""
    found, problems = describing.load_libraries(ROOT / describing.LIBRARIES_DIR)
    names = document.get("libraries", ())
    if missing := sorted(set(names) - found.keys()):
        raise SystemExit("\n".join((f"no usable library file for {missing}", *problems)))
    document["libraries"] = {name: found[name] for name in names}
    if twice := sorted(library_symbols(document).keys() & {row["symbol"] for row in document["outside"]}):
        raise SystemExit(f"a library file describes {twice}, so they need no [[outside]] row")


def library_symbols(config: Mapping[str, Any]) -> dict[str, str]:
    """The functions that a library file describes, and the ID of that library."""
    return {item.symbol: name for name, library in config.get("libraries", {}).items()
            for entry in library.functions for item in entry.symbols}


#: What a component says itself about a fact that several of them keep.
OWN_PART = {"id", "established", "kept", "ended", "wordings", "starts_by"}


def share_facts(document: dict[str, Any]) -> None:
    """Fill in the `[[fact]]` rows that components name, so that every contract states them in the same words.

    A component names the fact in an `[[assumption]]` with its ID and says only which of its own functions make
    it true, keep it and end it. `contracts` becomes the other components with a contract that do so.
    """
    facts = {row["id"]: row for row in document.get("fact", ())}
    users: dict[str, list[str]] = {name: [] for name in facts}
    for component in document["component"]:
        for row in component.get("assumption", ()):
            if row["id"] in facts:
                if extra := row.keys() - OWN_PART:
                    raise SystemExit(f"{component['id']}.toml changes the shared fact {row['id']}: {sorted(extra)}")
                users[row["id"]].append(component["id"])
            elif "statement" not in row:
                raise SystemExit(f"{component['id']}.toml uses {row['id']}, but no [[fact]] states it")
    if unused := sorted(name for name, rows in users.items() if not rows):
        raise SystemExit(f"no component keeps the shared facts {unused}")
    finished = {item["id"] for item in written(document)}
    for component in document["component"]:
        component["assumption"] = [
            {"kind": "data_invariant", "guarantor": "component_owner", **facts[row["id"]], **row,
             "contracts": [name for name in users[row["id"]] if name in finished and name != component["id"]]}
            if row["id"] in facts else row for row in component.get("assumption", ())]


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_json(path: Path, value: Mapping[str, Any], *tables: str) -> None:
    """Indented, except that each row of the named tables takes one line."""
    text = json.dumps({**value, **{key: [f"<{key}>"] for key in tables}}, indent=2, ensure_ascii=False)
    for key in tables:
        rows = ",\n    ".join(json.dumps(row, ensure_ascii=False) for row in value[key])
        text = text.replace(f'"<{key}>"', rows)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text + "\n", encoding="utf-8")
    print(path.relative_to(ROOT))


# ---------------------------------------------------------------------------------------- compiling


def checkout(name: str) -> Path:
    return ddnet.checkout_path(name).resolve(strict=True)


def folders(name: str) -> tuple[Path, Path, Path]:
    """The build folder, the headers taken from the build image, and the captured IR."""
    base = STATE / f"programs-{name}"
    return base / "build", base / "headers", base / "ir"


def database(name: str, config: Mapping[str, Any]) -> None:
    build, headers, _ = folders(name)
    shutil.rmtree(build.parent, ignore_errors=True)
    build.mkdir(parents=True)
    headers.mkdir()
    image = ddnet.image_id(ddnet.image_tag(name))
    argv = ["cmake", "-S", SOURCE, "-B", BUILD, "-G", "Ninja", *config["build"]["cmake"]]
    script = "\n".join((
        "set -euo pipefail", "export HOME=/tmp GIT_DIR=/nonexistent",
        '"$@" > /dev/null',
        rf"ninja -C {BUILD} -t targets all | sed -n 's/^\(src\/generated\/[^:]*\):.*/\1/p' > /tmp/generated",
        f"xargs -r ninja -C {BUILD} < /tmp/generated > /dev/null",
    ))
    done = subprocess.run(
        ["docker", "run", "--rm", "--network", "none", "--cpus", "2", "--memory", "4g",
         "--user", f"{build.stat().st_uid}:{build.stat().st_gid}",
         "-v", f"{checkout(name)}:{SOURCE}:ro", "-v", f"{build}:{BUILD}",
         image, "bash", "-c", script, "configure", *argv],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True, check=False)
    if done.returncode:
        raise SystemExit(f"DDNet could not be configured: {' '.join(argv)}\n{done.stdout[-3000:]}")
    archive = subprocess.Popen(
        ["docker", "run", "--rm", "--network", "none", image, "tar", "-C", "/", "-ch",
         *(item.lstrip("/") for item in config["build"]["headers_from_image"])],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
    subprocess.run(["tar", "-x", "-C", str(headers)], stdin=archive.stdout, check=True)
    if archive.wait():
        raise SystemExit("the build image does not have the listed headers")
    print(f"{len(json.loads((build / 'compile_commands.json').read_text()))} units, "
          f"{len(generated_files(build))} generated files")


def generated_files(build: Path) -> dict[str, str]:
    return {str(path.relative_to(build)): sha256(path.read_bytes())
            for path in sorted((build / "src/generated").rglob("*")) if path.is_file()}


def compile_units(name: str, config: Mapping[str, Any]) -> list[CompileUnit]:
    """The units of the build with the recorded flag changes, generated sources included."""
    build, _, _ = folders(name)
    commands = build / "compile_commands.json"
    extra = (*config["build"]["add_flags"],
             *(item for folder in config["build"]["header_folders"]
               for item in ("-idirafter", DEPENDENCIES + folder)))
    units = []
    for unit in (*read_compile_commands(commands, SOURCE), *read_compile_commands(commands, BUILD)):
        at = unit.argv.index("-o")
        units.append(dataclasses.replace(unit, argv=(*unit.argv[:at], *extra, *unit.argv[at:])))
    if twice := [path for path, count in Counter(unit.path for unit in units).items() if count > 1]:
        raise SystemExit(f"compiled twice with different options, or generated under the path of a source: {sorted(twice)}")
    return units


def linked_units(ninja: str) -> dict[str, frozenset[str]]:
    """The programs of the build and the source files whose objects each of them links."""
    programs = {}
    for name, objects in re.findall(r"^build (\S+): CXX_EXECUTABLE_LINKER__\S+ ([^|\n]*)", ninja, re.MULTILINE):
        programs[name] = frozenset(re.sub(r"^CMakeFiles/[^/]+\.dir/|\.o$", "", item)
                                   for item in objects.split() if item.endswith(".o"))
    return programs


def run_capture(name: str, config: Mapping[str, Any]) -> None:
    from appsec_review.container_runtime.catalog import load_catalog
    from appsec_review.container_runtime.executor import ContainerExecutor

    build, headers, work = folders(name)
    shutil.rmtree(work, ignore_errors=True)
    executor = ContainerExecutor(load_catalog(ROOT, resolved_config=None), work)
    units, compilers, captured = sorted(compile_units(name, config), key=lambda unit: unit.path), {}, {}
    for at in range(0, len(units), BATCH):
        part = capture(executor, checkout(name), units[at:at + BATCH], work / f"{at:04d}",
                       recorded={SOURCE: "/target", BUILD: BUILD}, mounts={build: BUILD, headers: DEPENDENCIES})
        compilers = part.compilers
        captured |= part.units
    write_json(work / "capture.json", {
        "compilers": compilers,
        "units": {path: {"argv": unit.argv, "directory": unit.cwd, "sha256": unit.ir_sha256,
                         "file": unit.ir_path.relative_to(work).as_posix() if unit.ir_path else None, "error": unit.error}
                  for path, unit in sorted(captured.items())}})
    failed = {path: unit.error for path, unit in captured.items() if unit.ir_path is None}
    if failed:
        raise SystemExit(f"{len(failed)} units did not compile, so callers would be unknown: {failed}")


def load_capture(name: str) -> Capture:
    _, _, work = folders(name)
    raw = json.loads((work / "capture.json").read_text())
    return Capture(checkout(name), raw["compilers"], {
        path: CapturedUnit(path, tuple(row["argv"]), row["directory"], row["sha256"],
                           work / row["file"] if row["file"] else None, row["error"])
        for path, row in raw["units"].items()})


# --------------------------------------------------------------------------------------- describing


@dataclass(frozen=True)
class Function:
    """One compiled function of the UDP code and what the translator made of it."""

    row: FunctionFingerprint
    component: str
    role: FunctionRole
    key: tuple[str, str]
    code: Compiled
    result: Translated | Refused
    registers: Registers

    @property
    def id(self) -> str:
        return function_id(self.row)

    @property
    def modeled(self) -> bool:
        return isinstance(self.result, Translated)

    @cached_property
    def parameters(self) -> list[tuple[str, str, Param]]:
        """The parameters by the names and Lean types a model gives them, whether or not there is one yet.

        Without this, a contract would change each time the translator learns something. A parameter that
        no model can have is left out.
        """
        names: list[str] = []
        rows = []
        for parameter, held in zip(self.code.params, self.registers.params, strict=True):
            base = ident((parameter.name or "arg").removesuffix(".coerce"))
            base += "_" * (base in RESERVED)
            name = next(item for item in (base, *(f"{base}_{n}" for n in range(2, 99))) if item not in names)
            names.append(name)
            try:
                rows.append((name, lean_type(held.ty if held else scalar(parameter.ty)), parameter))
            except Refuse:
                continue
        if isinstance(self.result, Translated):
            assert [row[:2] for row in rows] == [(n, lean_type(kind)) for n, kind in self.result.program.params], self.key
        return rows

    @property
    def returns(self) -> str:
        """The Lean type of the result, whether or not there is a model yet."""
        held = self.registers.result
        if isinstance(self.result, Translated):
            return lean_type(self.result.program.ret)
        return lean_type(held.ty if held else scalar(self.code.ret))


@dataclass(frozen=True)
class Executable:
    """One program of the build: the functions it contains, and those that can run in it."""

    name: str
    main_path: str
    contains: frozenset[str]
    reached: frozenset[str]


def executables(program: Program, linked: Mapping[str, frozenset[str]]) -> tuple[Executable, ...]:
    """What each program contains and can run.

    It starts at ``main``, at the initialization of globals and at every function whose address one of its
    globals holds, and follows calls and addresses taken to functions of the program's own files.
    """
    rows = []
    for name, units in sorted(linked.items()):
        if missing := units - program.digests.keys():
            raise SystemExit(f"{name} links files that were not compiled here, so callers would be missing: {sorted(missing)}")
        mains = [unit for unit in units if (unit, "main") in program.bodies]
        if len(mains) != 1:
            raise SystemExit(f"{name} has {len(mains)} main functions")
        todo = [key for key in program.bodies if key[0] in units and (key[1] == "main" or key[1].startswith("_GLOBAL__sub_I"))]
        todo += [key for unit in units for symbol in program.digests[unit].global_addresses
                 for key in program.resolve(unit, symbol) if key[0] in units]
        reached: set[tuple[str, str]] = set()
        while todo:
            key = todo.pop()
            if key not in reached:
                reached.add(key)
                todo += [item for item in program.bodies[key].targets if item[0] in units]
        rows.append(Executable(name, mains[0], frozenset(program.keys[key] for key in program.bodies if key[0] in units),
                               frozenset(program.keys[key] for key in reached)))
    return tuple(rows)


class Description:
    """Everything measured about one snapshot."""

    def __init__(self, name: str, config: Mapping[str, Any]) -> None:
        self.name, self.config = name, config
        self.capture = load_capture(name)
        entry = ddnet.snapshots()["snapshots"][name]
        self.snapshot = SnapshotRef(target="ddnet", snapshot_id=name, git_sha=entry["commit"])
        self.entry = entry
        self.scope = re.compile(config["scope"])

    @cached_property
    def program(self) -> SavedProgram:
        """The compiled code. Functions that an assumption describes are the boundary: they get no model."""
        return load_build(folders(self.name)[2], self.capture, self.boundary)

    @property
    def boundary(self) -> list[str]:
        return sorted(row["symbol"] for row in self.config["outside"] if not row.get("library"))

    @cached_property
    def origins(self) -> Origins:
        build, _, _ = folders(self.name)
        generated = sha256(json.dumps(generated_files(build), sort_keys=True).encode())
        other = OutsideSource("system headers of the compile image", sha256(json.dumps(self.capture.compilers).encode()))
        return Origins(self.capture.source_root, {
            "/": other, DEPENDENCIES: other,
            BUILD: OutsideSource("files generated by the DDNet build", generated)})

    @cached_property
    def graph(self) -> CallGraph:
        return CallGraph(build_inventory(self.program, self.snapshot, self.config["profile"], self.origins,
                                         f"ddnet-udp-{self.name}"))

    @cached_property
    def executables(self) -> tuple[Executable, ...]:
        build, _, _ = folders(self.name)
        return executables(self.program, linked_units((build / "build.ninja").read_text()))

    @cached_property
    def library(self) -> Library:
        return Library(self.program.project, self.program.canonical)

    @cached_property
    def build(self) -> LeanBuild:
        folder = folders(self.name)[0].parent / "lean"
        return LeanBuild(LeanContainerRunner(repository_root=ROOT, run_root=folder), folder)

    @cached_property
    def rejected(self) -> dict[str, str]:
        """The models that Lean cannot use, with the first error in the model that causes it."""
        used = {key for f in self.functions if f.modeled for key in self.library.closure(f.key)}
        modules = {module.name: module for module in map(self.library.module, sorted(used))}
        failed = {name: f"error: the module name has {len(name)} characters, too many for a file name"
                  for name in modules if max(map(len, name.split("."))) > 240}
        while more := {name: f"{item}.olean' of module {item} does not exist" for name, module in modules.items()
                       if name not in failed
                       for item in re.findall(r"^import (\S+)", module.text, re.MULTILINE) if item in failed}:
            failed |= more
        self.build.add({name: module.text for name, module in modules.items() if name not in failed})
        failed |= self.build.compile([name for name in modules if name not in failed])

        def cause(name: str) -> str:
            text = failed[name]
            used = re.search(r"imports (\S+), which Lean rejected|of module (\S+) does not exist", text)
            if used:
                return cause(used.group(1) or used.group(2))
            found = re.search(r"error[^:]*: (.*)", text)
            return f"{name}: {found.group(1) if found else text[:200]}"

        return {name: cause(name) for name in failed}

    def blockers(self, function: Function) -> set[tuple[str, str]]:
        """Why there is no usable model of a function: what the translator refuses or Lean rejects."""
        if not function.modeled:
            return self.roots(function.key)
        name, _, message = self.rejected.get(self.library.name(function.key), "").partition(": ")
        return {(f"Lean rejects the model: {re.sub('`.*?`|[0-9]+', '...', message)}", f"{name}: {message}")} if name else set()

    @cached_property
    def members(self) -> Members:
        return Members(self)

    @cached_property
    def writers(self) -> Writers:
        return Writers(self)

    def program_key(self, symbol: str) -> str:
        if symbol not in self.graph.rows:
            raise SystemExit(f"{symbol} is described by an assumption, but this build does not compile it")
        return symbol

    def component(self, row: FunctionFingerprint) -> str:
        assert row.source_path is not None
        for item in self.config["component"]:
            if any(re.search(item["code"], f"{row.source_path} {name}")
                   for name in (plain_name(row.qualified_name), row.qualified_name)):
                return str(item["id"])
        raise SystemExit(f"no component for {row.qualified_name} in {row.source_path}")

    @cached_property
    def functions(self) -> tuple[Function, ...]:
        rows: dict[str, tuple[FunctionFingerprint, str]] = {}
        for key, row in self.graph.rows.items():
            if row.outside is None and row.source_path and self.scope.search(row.source_path):
                rows[key] = (row, self.component(row))
        entries = {item["id"]: item.get("entry", []) for item in self.config["component"]}
        used, out = set(), []
        for key, (row, component) in rows.items():
            name = plain_name(row.qualified_name)
            role = FunctionRole.ENTRY if name in entries[component] else FunctionRole.INTERNAL
            if role is FunctionRole.ENTRY:
                used.add((component, name))
                callers = self.graph.callers(key)
                if callers and not row.address_taken and all(
                        item in rows and rows[item][1] == component for item in callers):
                    raise SystemExit(f"{name} is listed as an entry, but only {component} itself calls it")
            where = self.program.by_key[key]
            code = self.program.project.units[where[0]].module.function(where[1])
            assert code is not None
            found = self.program.project.registers(*where)
            out.append(Function(row, component, role, where, code, self.library.translated(where), found))
        unknown = {(component, name) for component, names in entries.items() for name in names} - used
        if unknown:
            raise SystemExit(f"entries that this build does not compile: {sorted(unknown)}")
        order = {item["id"]: n for n, item in enumerate(self.config["component"])}
        out.sort(key=lambda f: (order[f.component], f.row.source_path, f.row.start_line or 0, f.row.key))
        return tuple(out)

    def roots(self, key: tuple[str, str], seen: set[tuple[str, str]] | None = None) -> set[tuple[str, str]]:
        """What the translator refuses in the function itself and in everything it calls."""
        seen = set() if seen is None else seen
        if key in seen:
            return set()
        seen.add(key)
        result = self.library.translated(key)
        if isinstance(result, Translated):
            return set()
        found = set()
        for reason in result.reasons:
            if reason.callee is None:
                found.add((reason.construct, reason.detail or ""))
            else:
                found |= self.roots(reason.callee, seen)
        return found

    def externals(self, function: Function) -> set[str]:
        return self.open_calls(function.key)

    def open_calls(self, key: tuple[str, str]) -> set[str]:
        """The functions without a model that the model of a function calls. Empty if it has none itself."""
        return set(self.library.externals(key)) if isinstance(self.library.translated(key), Translated) else set()

    def outside_calls(self, key: str) -> dict[str, set[str]]:
        """The outside functions that a compiled function calls itself, and the types of those calls."""
        where, found = self.program.by_key.get(key), dict[str, set[str]]()
        symbols = {row["symbol"] for row in self.config["outside"]} | library_symbols(self.config).keys()
        if where is None or symbols.isdisjoint(self.program.bodies[where].definition.calls):
            return found
        code = self.program.project.units[where[0]].module.function(where[1])
        for ins in (ins for block in (code.blocks if code else ()) for ins in block.instrs if ins.op in ("call", "invoke")):
            if (name := str(ins.info["callee"].data)) in symbols:
                types = f"{type_text(ins.ty)} ({', '.join(type_text(value.ty) for value in ins.args)})"
                found.setdefault(name, set()).add(types)
        return found

    def outside_types(self, functions: Iterable[Function], named: Iterable[str] = ()) -> dict[str, set[str]]:
        """The outside functions that these functions reach, modeled or not, and the types of the calls.

        ``named`` has the keys of functions that they call through a pointer.
        """
        todo, seen, found = [*(f.row.key for f in functions), *named], set(), {}
        while todo:
            key = todo.pop()
            if key in seen or key in self.boundary:
                continue
            seen.add(key)
            for name, types in self.outside_calls(key).items():
                found.setdefault(name, set()).update(types)
            todo += self.graph.rows[key].callees
        return found


def plain_name(name: str) -> str:
    """A qualified name without template arguments."""
    before = ""
    while before != name:
        before, name = name, re.sub(r"<[^<>]*>", "", name)
    return name


def build_record(d: Description) -> dict[str, Any]:
    """Everything needed to compile the same units again and to notice when the result differs.

    Units whose code a model of the UDP code uses are marked. The others matter because they contain callers.
    """
    build, _, _ = folders(d.name)
    modeled = {key[0] for f in d.functions if f.modeled for key in d.library.closure(f.key)}
    units, commands = [], {}
    for path, unit in sorted(d.capture.units.items()):
        generated = f"{BUILD}/{path}" in unit.argv
        source = f"{BUILD}/{path}" if generated else f"/target/{path}"
        command = tuple("{source}" if item == source else item for item in unit.argv)
        text = ((build if generated else d.capture.source_root) / path).read_bytes()
        units.append({"path": path, "command": commands.setdefault(command, f"command-{len(commands) + 1}"),
                      "modeled": path in modeled, "source_sha256": sha256(text),
                      "representation_sha256": unit.ir_sha256})
    header = next(iter(d.program.digests.values())).m.header
    image = f"appsec-review/{COMPILE_IMAGE}"
    return {
        "schema": BUILD_SCHEMA, "snapshot": plain(d.snapshot), "build_profile": d.config["profile"],
        "source": {"repository": ddnet.snapshots()["repository_url"], "commit": d.entry["commit"],
                   "tree": d.entry["tree"], "libs_commit": d.entry["libs_commit"]},
        "compile_image": image, "compilers": d.capture.compilers,
        "target_triple": header.get("triple"), "data_layout": header.get("datalayout"),
        "cmake": d.config["build"]["cmake"], "flags_added": d.config["build"]["add_flags"],
        "capture_flags": list(CAPTURE_FLAGS), "deviations": d.config["build"]["deviations"],
        "programs": [{"program_id": item.name, "main_path": item.main_path, "functions": len(item.contains)}
                     for item in d.executables],
        "program": {"units": len(d.capture.units), "incomplete_units": len(d.graph.inventory.incomplete_units),
                    "functions": len(d.graph.rows), "boundary_functions": d.boundary,
                    "normalization": d.graph.inventory.normalization,
                    "sha256": d.graph.digest(DependencyKind.PROGRAM, "program")},
        "generated_files": [{"path": path, "sha256": digest} for path, digest in generated_files(build).items()],
        "commands": [{"id": key, "arguments": list(command)} for command, key in commands.items()],
        "units": units,
    }


def function_record(d: Description) -> dict[str, Any]:
    rows = []
    for f in d.functions:
        row: dict[str, Any] = {
            "component": f.component, "function_id": f.id, "role": f.role.value,
            "qualified_name": f.row.qualified_name, "linkage_name": f.row.linkage_name, "unit": f.row.unit,
            "source_path": f.row.source_path, "start_line": f.row.start_line, "end_line": f.row.end_line,
            "translates": f.modeled}
        if isinstance(f.result, Refused):
            row["reason"] = refusal_detail(f.result, d.program.project.done, str, str, d.origins)[0].value
            row["blocked_by"] = sorted(": ".join(filter(None, item)) for item in d.blockers(f))
        elif d.blockers(f):
            row |= {"translates": False, "reason": "lean_rejected", "blocked_by": [detail for _, detail in d.blockers(f)]}
        else:
            row["open_calls"] = sorted(d.externals(f))
        rows.append(row)
    translator, support = translator_tool(), support_tool()
    return {"schema": FUNCTIONS_SCHEMA, "snapshot": plain(d.snapshot), "build_profile": d.config["profile"],
            "translator": {"name": translator.name, "version": translator.version, "sha256": translator.sha256},
            "support_library": {"name": support.name, "version": support.version, "sha256": support.sha256},
            "translated": sum(row["translates"] for row in rows), "total": len(rows), "functions": rows}


# ---------------------------------------------------------------------------------------- contracts

MACRO = re.compile(r"\{(\w+):([^{}]*)\}")
MEMBER = re.compile(r"\{(\w+(?:::\w+)*)((?:\.\w+)*)\}")
VARIABLE = re.compile(r"\bvariable\(([^\s()]+)\)")
#: What a text says about where a pointer leads, without looking at the memory there.
PLACE = re.compile(r"different_objects\((?:[^()]|\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\))*\)|\bptr\(variable\([^\s()]+\)\) = null")
OFFSETS = re.compile(r"(\b[A-Za-z]\w*|\)) \+ (\d+) \+ (\d+)\b(?! \*)")


class Members:
    """Offsets and sizes of the target's classes, read from debug information.

    An expression writes ``{CUnpacker.m_pEnd}`` for the offset of a member and ``{CUnpacker}`` for the
    size of the class, so it stays right when members move. If several classes have the same name, the
    class around it is named too: ``{CStun::CProtocol.m_Index}``.
    """

    def __init__(self, d: Description) -> None:
        #: The modules and nodes that define a class completely, by the name of the class alone.
        self.definitions = d.program.classes
        self.found: dict[str, tuple[Any, int]] = {}

    def of_class(self, name: str) -> tuple[Any, int]:
        """The module and node of a complete class definition."""
        if name not in self.found:
            *outer, last = name.split("::")
            rows = {}
            for module, ref in self.definitions.get(last, ()):
                node = scope = module.di(ref) or {}
                around = []
                while scope := module.di(scope.get("scope")) or {}:
                    around.append(scope.get("name"))
                if around[:len(outer)] == outer[::-1]:
                    rows.setdefault(node.get("identifier") or f"line {node.get('line')}", (module, ref))
            if not rows:
                raise SystemExit(f"no debug information for {name}")
            if len(rows) > 1:
                raise SystemExit(f"{len(rows)} classes are named {name}. Name the class around it as well: {sorted(rows)}")
            self.found[name] = next(iter(rows.values()))
        return self.found[name]

    def value(self, match: re.Match[str]) -> str:
        """The number that stands for one ``{Class.member}`` or ``{Class}``."""
        module, ref = self.of_class(match.group(1))
        offset = 0
        for name in match.group(2).split(".")[1:]:
            node = module.di(debuginfo.strip(module, ref)[0]) or {}
            rows = [row for row in map(module.di, module.di_list(node.get("elements")))
                    if row and row.get("tag") == "DW_TAG_member" and row.get("name") == name and not row.get("flags", "").count("Static")]
            if len(rows) != 1:
                raise SystemExit(f"{match.group(0)}: {node.get('name')} has no member {name}")
            offset += int(rows[0].get("offset", 0)) // 8
            ref = rows[0].get("baseType")
        return str(offset if match.group(2) else debuginfo.sizeof(module, ref))


#: Calls that take an address without reading or writing what is there.
MARKERS = re.compile(r"llvm\.(lifetime|dbg|assume|invariant|launder|strip)")


class Writers:
    """Finds every compiled function that can change a member of a class, modeled or not.

    A function counts if it stores to the member, overwrites it or an object that contains it, or passes
    its address to a parameter that is not a pointer to const. A private member has no other way to change in
    valid C++, except through memory that is not declared as the class.

    ``Class::ms_member`` is a static member. A function counts if it does anything but read it.
    """

    def __init__(self, d: Description) -> None:
        self.d = d
        self.found: dict[str, list[FunctionFingerprint]] = {}
        self.known: dict[tuple[str, str], dict[str, bool]] = {}
        self.users: dict[str, list[tuple[FunctionFingerprint, str, str]]] = {}

    def of(self, members: Iterable[str]) -> list[FunctionFingerprint]:
        """The functions that can change any of these members. Each member must have at least one."""
        rows = {row.key: row for member in members for row in self.of_member(member)}
        return sorted(rows.values(), key=lambda row: (str(row.source_path), row.start_line or 0, row.key))

    def of_member(self, member: str) -> list[FunctionFingerprint]:
        if member not in self.found and "." not in member:
            self.found[member] = self.of_variable(member)
        if member not in self.found:
            name = full_name(*self.d.members.of_class(member.partition(".")[0]))
            offset = int(expand(f"{{{member}}}", {}, self.d.members))
            self.found[member] = [row for row, *where in self.users_of(name) if self.writes(row, *where, name, offset)]
            if not self.found[member]:
                raise SystemExit(f"no function writes {member}")
        return self.found[member]

    def of_variable(self, name: str) -> list[FunctionFingerprint]:
        rows = self.of_symbol(f"_ZN{''.join(f'{len(part)}{part}' for part in name.split('::'))}E")
        if not rows:
            raise SystemExit(f"no function writes {name}")
        return rows

    def of_symbol(self, symbol: str) -> list[FunctionFingerprint]:
        """The functions that do anything with a variable except read it."""
        used = re.compile(rf"@{re.escape(symbol)}(?![\w.$])")
        read = re.compile(rf"\s*%\S+ = load [^@]*{used.pattern}")
        units = {path: unit.module for path, unit in self.d.program.project.units.items() if symbol in unit.module.globals_text}
        if holding := [item for module in units.values() for item, text in module.globals_text.items()
                       if item != symbol and used.search(text)]:
            raise SystemExit(f"{symbol}: other variables hold its address: {holding}")
        return [row for key, (unit, own) in self.d.program.by_key.items()
                if unit in units and (row := self.d.graph.rows.get(key)) is not None
                and any(used.search(line) and not read.match(line) for line in units[unit].defines[own])]

    def users_of(self, name: str) -> list[tuple[FunctionFingerprint, str, str]]:
        """The functions that belong to the class or to one around it, or whose code touches either."""
        if name not in self.users:
            self.users[name] = rows = []
            for key, (unit, symbol) in self.d.program.by_key.items():
                if (row := self.d.graph.rows.get(key)) is None:
                    continue
                types, filled = self.d.program.touched[unit, symbol]
                holders = self.holders(unit, name)
                if name in filled or not types.isdisjoint(holders) or self.is_method(row, holders):
                    rows.append((row, unit, symbol))
        return self.users[name]

    @staticmethod
    def is_method(row: FunctionFingerprint, holders: Mapping[str, bool]) -> bool:
        return plain_name(row.qualified_name).rpartition("::")[0] in {kind.partition(".")[2] for kind in holders}

    def writes(self, row: FunctionFingerprint, unit: str, symbol: str, name: str, offset: int) -> bool:
        if name in self.d.program.touched[unit, symbol][1]:
            return True
        holders, function = self.holders(unit, name), self.d.program.project.units[unit].module.function(symbol)
        if function is None:
            return False
        code = [ins for block in function.blocks for ins in block.instrs]
        own = {p.name for p in function.params if "sret" not in p.attrs}
        this = next((p.name for p in function.params if p.name in own), None) if self.is_method(row, holders) else None
        inside, objects = self.addresses(unit, code, holders, offset, {this} - {None})
        for ins in code:
            if ins.op == "store" and ins.args[1].kind == "local" and ins.args[1].data in inside:
                return True
            if ins.op not in ("call", "invoke"):
                continue
            callee = str(ins.info["callee"].data)
            for position, value in enumerate(ins.args):
                if value.kind != "local" or MARKERS.match(callee):
                    continue
                if FILLS.match(callee):
                    if position == 0 and (value.data in inside | objects or self.copied_over(unit, code, ins, holders, offset)):
                        return True
                elif value.data in inside and not self.reads_only(unit, callee, position, ins):
                    return True
        return False

    def copied_over(self, unit: str, code: list[Any], call: Any, holders: Mapping[str, bool], offset: int) -> bool:
        """Whether a copy that starts at one member goes on over the wanted one.

        Generated assignments do that: the compiler makes one copy of members that are next to each other.
        """
        start = next((ins for ins in code if ins.name == call.args[0].data and ins.op == "getelementptr"), None)
        length = call.args[2] if len(call.args) > 2 else None
        if (start is None or length is None or length.kind != "int" or len(start.args) < 3
                or start.info["source"][0] != "named" or start.info["source"][1] not in holders):
            return False
        def holds(kind: Any) -> bool:
            return (kind[1] in holders if kind[0] == "named" else holds(kind[2]) if kind[0] == "array"
                    else kind[0] == "struct" and any(map(holds, kind[2])))

        kind, layout = start.info["source"], Layout(self.d.program.project.units[unit].module)
        places = layout.fields(kind)
        first = places[start.args[2].data]
        wanted = [offset] if holders[kind[1]] else [place for place, part in zip(places, layout.m.expand(kind)[2]) if holds(part)]
        return any(first <= place < first + length.data for place in wanted)

    def holders(self, unit: str, name: str) -> dict[str, bool]:
        """The class's IR types, each with True, and the types of objects that contain it, with False."""
        if (unit, name) not in self.known:
            types = self.d.program.project.units[unit].module.types_text
            kinds = {kind: True for kind in types if re.fullmatch(rf"%?(class|struct)\.{re.escape(name)}(\.\d+)?", kind)}
            new = list(kinds)
            while new:
                # The name of a nested class is quoted.
                inner = re.compile(rf'%"?(?:{"|".join(re.escape(kind.lstrip("%")) for kind in new)})(?![\w.:])')
                new = [kind for kind, body in types.items() if kind not in kinds and inner.search(body)]
                kinds |= dict.fromkeys(new, False)
            self.known[unit, name] = kinds
        return self.known[unit, name]

    def addresses(self, unit: str, code: list[Any], holders: Mapping[str, bool], offset: int,
                  objects: set[Any]) -> tuple[set[Any], set[Any]]:
        """The local values that point into the member, and those that point to an object around it."""
        layout = Layout(self.d.program.project.units[unit].module)
        inside: set[Any] = set()
        objects |= {ins.name for ins in code if ins.op == "alloca" and ins.info["alloc"][0] == "named"
                    and ins.info["alloc"][1] in holders}
        size = -1
        while size != len(inside) + len(objects):
            size = len(inside) + len(objects)
            for ins in code:
                args = [value for value in ins.args or () if isinstance(value, Value)]
                kind = ins.info["source"] if ins.op == "getelementptr" else ("",)
                if kind[0] == "named" and kind[1] in holders:
                    if args[0].kind == "local":
                        objects.add(args[0].data)
                    if holders[kind[1]] and len(args) > 2:
                        start = layout.fields(kind)[args[2].data]
                        if start <= offset < start + layout.size(layout.m.expand(kind)[2][args[2].data]):
                            inside.add(ins.name)
                elif ins.op in ("getelementptr", "phi", "select") and any(value.data in inside for value in args if value.kind == "local"):
                    inside.add(ins.name)
        return inside, objects

    def reads_only(self, unit: str, symbol: str, position: int, call: Any) -> bool:
        """Whether the called function declares this parameter as a pointer or reference to const."""
        hidden = any("sret" in row for row in call.info["attrs"][:1])
        return points_to_const(self.d.program.project.units[unit].module, symbol, position - hidden)


def points_to_const(module: Any, symbol: str, position: int) -> bool:
    """Whether the source declares this parameter, counted from 0 with ``this``, as pointing or referring to const."""
    header = (module.defines.get(symbol) or [module.declares.get(symbol, "")])[0]
    found = re.search(r"!dbg !(\d+)", header)
    kind = module.di((module.di(int(found.group(1))) or {}).get("type")) if found else None
    types = module.di_list((kind or {}).get("types"))
    node = (module.di(types[position + 1]) if position + 1 < len(types) else None) or {}
    while node.get("tag") in ("DW_TAG_typedef", "DW_TAG_const_type") and node.get("baseType"):
        node = module.di(node["baseType"]) or {}
    return (node.get("tag") in ("DW_TAG_pointer_type", "DW_TAG_reference_type")
            and (module.di(node.get("baseType")) or {}).get("tag") == "DW_TAG_const_type")


def expand(text: str, macros: Mapping[str, str], members: Members) -> str:
    """Replace ``{name:a|b}`` by a macro with ``$1`` and ``$2`` filled in, and members by numbers."""
    def one(match: re.Match[str]) -> str:
        body = macros[match.group(1)]
        for n, value in enumerate(match.group(2).split("|"), 1):
            body = body.replace(f"${n}", value.strip())
        if re.search(r"\$\d", body):
            raise SystemExit(f"{match.group(0)} has too few arguments")
        return body

    before = ""
    while before != text:
        before, text = text, MACRO.sub(one, MEMBER.sub(members.value, text))
    text = " ".join(text.split())
    # Offsets of a member and of a part of it are one offset.
    before = ""
    while before != text:
        before, text = text, OFFSETS.sub(lambda m: f"{m.group(1)} + {int(m.group(2)) + int(m.group(3))}", text)
    return re.sub(r"\b(\w+) \+ 0(?=\))", r"\1", text)


def with_clauses(text: str, more: str) -> str:
    """The description ``text`` with more clauses. The format takes ``requires`` and ``ensures`` once, so these are joined."""
    rows = [row.strip() for row in text.split(";")]
    for row in map(str.strip, more.split(";")):
        word, _, condition = row.partition(" ")
        at = next((n for n, old in enumerate(rows) if word in ("requires", "ensures") and old.startswith(f"{word} ")), None)
        if at is None:
            rows.append(row)
        else:
            rows[at] = f"{word} ({rows[at].removeprefix(word).strip()}) ∧ ({condition})"
    return "; ".join(rows)


def applies(patterns: str | list[str], function: Function) -> bool:
    name = plain_name(function.row.qualified_name)
    return any(re.fullmatch(item, name) for item in ([patterns] if isinstance(patterns, str) else patterns))


def names_of(function: Function) -> list[str]:
    """What a fact may call a function: with one of its parameters, by its full name or without template arguments."""
    name = str(function.row.qualified_name)
    plain = plain_name(name)
    return [f"{row}({item[0]})" for row in dict.fromkeys((name, plain)) for item in function.parameters] + [name, plain]


def class_name(function: Function) -> str:
    """The class of a method, without template arguments."""
    return plain_name(function.row.qualified_name).rpartition("::")[0].replace("::", ".")


#: What an assumption about an outside function says about calling it again.
REPEATED = {
    None: "",
    "same": "Calls with the same arguments and the same memory behind them always have the same result.",
    "differs": "Two calls with the same arguments and the same memory behind them can have different results.",
}


def called(callees: Mapping[str, Iterable[str]], start: str) -> set[str]:
    """``start`` and every function that its model can run."""
    seen, todo = {start}, [start]
    while todo:
        todo += (new := {*callees.get(todo.pop(), ())} - seen)
        seen |= new
    return seen


class ContractWriter:
    def __init__(self, d: Description, component: Mapping[str, Any]) -> None:
        self.d, self.component = d, component
        self.functions = [f for f in d.functions if f.component == component["id"]]
        own = component.get("assumption", ())
        self.known = {row["id"]: row for row in own}
        self.own = {row["id"] for row in own}
        self.starts = {row["starts_by"] for row in own if "starts_by" in row}
        self.users: dict[str, list[Function]] = {}
        self.formal: dict[str, set[str]] = {}
        self.wordings: dict[str, dict[str, str]] = {}
        self.sizes: dict[str, set[int]] = {}
        for f in self.functions:
            for name, _, parameter in f.parameters:
                if name == "this_" and "dereferenceable" in parameter.attrs:
                    self.sizes.setdefault(class_name(f), set()).add(parameter.attrs["dereferenceable"])
        #: Duties that leave the object of a fact alone, for functions that do not receive it.
        self.apart: set[str] = set()
        for pattern, _, *other in (words for row in own for words in row.get("wordings", ())):
            for f in self.functions if other else ():
                if applies(pattern, f):
                    name, duty = other
                    try:
                        term = self.read(self.known[duty]["lean"], (*(row[:2] for row in f.parameters), (name, "Ptr")))
                    except expressions.ExpressionError as error:
                        raise SystemExit(f"{duty} in the words of {f.row.qualified_name}: {error}") from error
                    self.apart.add(duty)
                    self.formal.setdefault(duty, set()).add(expressions.show(term))
        for row in own:  # a fact about `this` that no method needs in its own words
            if "lean" in row and row["id"] not in self.apart:
                self.formal[row["id"]] = {expressions.show(self.read(row["lean"], (("this_", "Ptr"),)))}

    @cached_property
    def named(self) -> tuple[str, ...]:
        """The keys of the functions that the component's texts let a pointer hold. A call through the pointer runs them."""
        rows = [*self.component.get("require", ()), *self.component.get("assumption", ())]
        texts = [*(row["lean"] for row in rows if "lean" in row), *(row[1] for item in rows for row in item.get("wordings", ()))]
        names = sorted({name for text in texts for name in expressions.function_names(self.fill(text))})
        for name in names:
            if why := callbacks.problem(self.d.program.project.statics, name):
                raise SystemExit(f'{self.component["id"]}, is_function(p, "{name}"): {why}')
        bodies = (body for name in names for body in self.d.library.targets[name].definitions)
        return tuple(dict.fromkeys(self.d.program.keys[body] for body in bodies))

    def read(self, text: str, parameters: tuple[tuple[str, str], ...], result: str | None = None) -> expressions.Term:
        """A condition with its macros filled in. It may name any function or variable: ``named`` and
        ``check_variables`` check them."""
        text = self.fill(text)
        names = expressions.function_names(text)
        return expressions.condition(text, expressions.Scope(parameters, result, variables=None, functions=names, named=None))

    def condition(self, function: Function, key: str, text: str, lean: str,
                  assumptions: str | list[str], wording: bool = False, confirms_only: bool = False) -> dict[str, Any]:
        """One precondition, read against the function's parameters.

        A `wording` says a fact in the words of this function. The fact itself has another expression.
        """
        name, names = function.row.qualified_name, [assumptions] if isinstance(assumptions, str) else assumptions
        try:
            term = self.read(lean, tuple(row[:2] for row in function.parameters))
        except expressions.ExpressionError as error:
            raise SystemExit(f"{name}, {key}: {error}\n  {self.fill(lean)}") from error
        for item in names:
            if item not in self.known:
                raise SystemExit(f"{name} needs the unknown assumption {item}")
            if wording and "state" in self.known[item]:
                self.wordings.setdefault(item, {})[function.row.key] = expressions.show(term)
            elif not self.known[item].get("ambient"):
                self.formal.setdefault(item, set()).add(expressions.show(term))
            users = self.users.setdefault(item, [])
            if function not in users:
                users.append(function)
        return {"precondition_id": key, "statement": " ".join(text.split()), "lean_expr": expressions.show(term),
                "assumption_ids": names, **({"confirms_only": True} if confirms_only else {})}

    def fill(self, text: str) -> str:
        return expand(text, self.component["macros"], self.d.members)

    def objects(self, function: Function) -> Iterator[dict[str, Any]]:
        """Pointers that C++ itself requires to refer to a live object: ``this``, references and structures by value.

        There is one assumption for each class and for each kind of reference argument. A class template whose
        instances differ in size gets one for each size. A structure passed by value gets one for each class and
        argument, because the condition also names the object.
        """
        unit, symbol = self.d.program.by_key[function.row.key]
        module = self.d.program.project.units[unit].module
        owner = class_name(function)
        own = next((parameter.attrs.get("dereferenceable") for name, _, parameter in function.parameters if name == "this_"), None)
        # A structure passed by value can take two compiled parameters.
        declared = list(dict.fromkeys((parameter.name or "").partition(".coerce")[0]
                                      for parameter in function.code.params if "sret" not in parameter.attrs))
        for name, _, parameter in function.parameters:
            size, align = parameter.attrs.get("dereferenceable"), parameter.attrs.get("align", 1)
            if "byval" in parameter.attrs:
                yield self.passed_by_value(function, name, Layout(module).size(parameter.attrs["byval"]), align, owner, own)
                continue
            if size is None or "sret" in parameter.attrs:
                continue
            what = f"{size} live bytes" + f", aligned to {align}" * (align > 1)
            if name == "this_":
                text = f"`this` points to {what}."
                if owner.endswith(")"):  # a lambda, whose class has no name
                    owner = owner.rpartition(".(")[0]
                    key = f"OBJECT-{owner}.inner-{size}"
                    about = (f"An inner function of {owner} is only called while the object with its captured variables is "
                             f"alive. The object has {what}.")
                else:
                    key = f"OBJECT-{owner}" + f"-{size}" * (len(self.sizes[owner]) > 1)
                    about = (f"A {owner} method is only called on a live object of that class. The object has {what}, and it "
                             "stays alive until the method returns. It may be written unless the method is const.")
            else:
                key, text = f"REFERENCE-{name.strip('_')}-{size}", f"`{name}` refers to {what}."
                about = (f"The reference argument `{name}` always refers to a live object. The object has {what}, and it "
                         "stays alive until the function returns. It may be written unless the reference is to const.")
            self.known.setdefault(key, {
                "id": key, "kind": "caller_obligation", "guarantor": "caller", "statement": about, "pins": ["direct_callers"],
                "why": "C++ requires it of every call. The callers use members of longer-lived objects or their own local variables."})
            const = points_to_const(module, symbol, declared.index((parameter.name or "").partition(".coerce")[0]))
            access = "readable" if const else "writable"
            yield self.condition(function, "object" if name == "this_" else f"reference-{name.strip('_')}", text,
                                 f"{access}({name}, {size})" + f" ∧ aligned({name}, {align})" * (align > 1), key)

    def passed_by_value(self, function: Function, name: str, size: int, align: int, owner: str,
                        own: int | None) -> dict[str, Any]:
        """The copy that a function gets of a structure. The compiled code receives a pointer to it."""
        what = f"{size} live bytes" + f", aligned to {align}" * (align > 1)
        apart = "" if own is None else f" It is no part of the {owner} object that the method works on."
        key = f"VALUE-{owner}-{name.strip('_')}" if owner else f"VALUE-{name.strip('_')}-{size}"
        self.known.setdefault(key, {
            "id": key, "kind": "caller_obligation", "guarantor": "caller", "pins": ["direct_callers"],
            "statement": f"""The argument `{name}` is passed by value, so the function gets a copy that nothing else uses. The copy
            has {what}, may be written, and stays alive until the function returns.{apart} This says nothing about the
            values in it.""",
            "why": "C++ makes the copy for every call. By the x86-64 calling convention it lies in the caller's stack frame."})
        return self.condition(
            function, f"value-{name.strip('_')}", f"`{name}` is a copy of its own with {what}.{apart}",
            f"writable({name}, {size})" + f" ∧ aligned({name}, {align})" * (align > 1)
            + ("" if own is None else f" ∧ separate({name}, {size}, this_, {own})"), key)

    def preconditions(self, function: Function) -> list[dict[str, Any]]:
        rows = list(self.objects(function))
        for item in self.component.get("require", ()):
            if applies(item["of"], function) and item.get("with", "") in ("", *(p[0] for p in function.parameters)):
                rows.append(self.condition(function, item["id"], item["text"], item["lean"], item["assumption"],
                                           item.get("wording", False), item.get("confirms_only", False)))
        return rows

    def describes(self, item: Mapping[str, Any]) -> list[dict[str, Any]]:
        """The code an assumption is about. A caller duty pins the callers of every function that relies on it.

        An outside function is mostly DDNet's own wrapper around the operating system or a library. Then both
        its body and the functions under ``system`` count. The pin ``library:<symbol>`` names a function that
        this build does not compile.
        """
        graph, rows = self.d.graph, []
        if "symbol" in item:
            symbol, system = item["symbol"], item.get("system", ())
            if item.get("library"):
                system = [symbol]
            else:
                body = graph.dependency(DependencyKind.FUNCTION_CLOSURE, self.d.program_key(symbol))
                rows += [body] if system else [body, Dependency(DependencyKind.LIBRARY, symbol, body.sha256)]
            for name in system:
                if name in graph.rows:
                    raise SystemExit(f"{name} is listed as a system function, but this build compiles it")
                rows.append(Dependency(DependencyKind.LIBRARY, name, self.d.origins.outside["/"].sha256))
        for pin in item.get("pins", ()):
            kind, _, subject = pin.partition(":")
            if kind == "program":
                rows.append(graph.dependency(DependencyKind.PROGRAM, "program"))
            elif kind == "library" and subject not in graph.rows:
                rows.append(Dependency(DependencyKind.LIBRARY, subject, self.d.origins.outside["/"].sha256))
            elif subject:
                rows.append(graph.dependency(DependencyKind(kind), self.d.program_key(subject)))
            elif item["id"] in (self.starts | self.apart) - self.users.keys():
                raise SystemExit(f"{item['id']} supports no precondition, so the pin {pin} has to name a function")
            else:
                rows += [graph.dependency(DependencyKind(kind), f.row.key) for f in self.users.get(item["id"], ())]
        unique = {row.key: row for row in rows}
        return [{"kind": row.kind.value, "subject": row.subject, "sha256": row.sha256}
                for _, row in sorted(unique.items())]

    def assumptions(self) -> list[dict[str, Any]]:
        self.known |= {row["id"]: row for row in self.outside()}
        used = {*self.users, *self.own}
        out = []
        for key, item in self.known.items():
            formal = self.formal_text(key, item) if key in used else item.get("lean")
            if formal or key in used or item.get("ends") or item.get("elsewhere"):
                statement = " ".join((*self.fill(item["statement"]).split(), *REPEATED[item.get("repeated")].split(),
                                      *self.writers(item).split()))
                if len(statement) > 2000:
                    raise SystemExit(f"{self.component['id']}: the statement of {key} has {len(statement)} characters, 2000 are allowed")
                out.append({
                    "assumption_id": key, "kind": item["kind"], "statement": statement,
                    "guarantor": item["guarantor"], "guarantor_detail": self.fill(item["why"]),
                    "formal_role": "hypothesis" if formal or item.get("elsewhere") else "ambient", "lean_expr": formal,
                    "origin": "model", "source_refs": item.get("refs", []), "describes": self.describes(item),
                    "keepers": self.keepers(item), "limits": item.get("limits", []), "elsewhere": self.elsewhere(item)})
        return out

    def elsewhere(self, item: Mapping[str, Any]) -> list[dict[str, Any]] | None:
        """Which memory calls to outside functions change although none of their arguments leads there.

        Each `[[assumption.elsewhere]]` is about the functions in `of`, and its `lean` names the memory with their
        parameters. `runs` are the component's functions that the outside code calls, and `keeps` the facts that
        hold afterwards because these functions keep them. The outside functions say `changes elsewhere` in their
        `[[outside_use]]` and name this assumption in `limits`.
        """
        def named(patterns: list[str]) -> list[str]:
            if idle := [row for row in patterns if not any(applies(row, f) for f in self.functions)]:
                raise SystemExit(f"{item['id']} names functions that {self.component['id']} does not have: {idle}")
            return [f.id for f in self.functions if applies(patterns, f)]

        return [{"function_ids": named(row["of"]), "lean_expr": expand(row["lean"], self.component["macros"], self.d.members),
                 "keeps": row.get("keeps", []), "runs": named(row.get("runs", []))} for row in item.get("elsewhere", ())] or None

    def keepers(self, item: Mapping[str, Any]) -> dict[str, Any] | None:
        """For a fact that a class keeps itself: which of its functions make it true, keep it and end it.

        `established` names the functions that make it true, `ended` those that end it, and `kept` functions
        outside the classes that keep it. Every other constructor or destructor ends it, and every other member
        keeps it. A static member gets no object, so it is only listed if it is named here or has its own wording.
        The classes are those named in `state`. `classes` names them instead when others matter: a
        subclass, a class whose functions reach the state from outside, or none. A name without template
        arguments stands for every instance. `Class::Name(pArgument)` names only the overloads with that parameter.

        `wordings` says the fact in the words of other functions, as pairs of a name pattern and an expression.
        They are no preconditions. One for a function that makes the fact true may name its `result`.
        A function that does not receive the object needs two more: a name for the object, which the expression then
        uses, and the duty of the callers that nothing the function writes is part of it. The `lean` of that duty
        uses the same name.

        `starts_by` names the duty of whoever creates the object with the fact already true. `needs` names the
        other facts that a function needs to keep this one, mostly one that says where a stored pointer leads.
        """
        if "state" not in item:
            return None
        named = {name: part for part, key in (("established_by", "established"), ("kept_by", "kept"), ("ended_by", "ended"))
                 for name in item.get(key, ())}
        names = {str(f.row.qualified_name) for f in self.functions}
        if unknown := set(named) - {name for f in self.functions for name in names_of(f)}:
            raise SystemExit(f"{item['id']} names functions that {self.component['id']} does not have: {sorted(unknown)}")
        given = item["classes"] if "classes" in item else {name.rpartition(".")[0] for name in item["state"]}
        sharing = {self.component["id"], *item.get("contracts", ())}
        own = {split_name(str(f.row.qualified_name))[0] for f in self.d.functions if f.component in sharing}
        classes = sorted({part for name in given for part in ([row for row in own if plain_name(row) == name] or [name])})
        rows: dict[str, list[Any]] = {"classes": classes, "established_by": [], "kept_by": [], "ended_by": [],
                                      "wordings": []}
        used = set()
        for f in self.functions:
            name = str(f.row.qualified_name)
            part = next((named[row] for row in names_of(f) if row in named), None)
            speaks = (f.row.key in self.wordings.get(item["id"], {}) or any(row[0] == "this_" for row in f.parameters)
                      or any(applies(row[0], f) for row in item.get("wordings", ())))
            if part or speaks and split_name(name)[0] in classes:
                key = contract_function(f.row, f.role).function_id
                part = part or ("ended_by" if constructed_class(name) else "kept_by")
                rows[part].append(key)
                texts = {(self.wordings.get(item["id"], {}).get(f.row.key),)} - {(None,)}
                for pattern, text, *other in item.get("wordings", ()):
                    if part != "ended_by" and applies(pattern, f):
                        used.add(pattern)
                        texts.add((self.wording(f, item["id"], text, part == "established_by", *other[:1]), *other))
                if len(texts) > 1:
                    raise SystemExit(f"{item['id']} has more than one wording for {name}: {sorted(texts)}")
                rows["wordings"] += [{"function_id": key, **dict(zip(("lean_expr", "object", "apart_by"), row))} for row in texts]
        if unused := {pattern for pattern, *_ in item.get("wordings", ())} - used:
            raise SystemExit(f"{item['id']} has wordings for functions that neither make nor keep it: {sorted(unused)}")
        if item.get("contracts"):
            rows["contracts"] = [contract_id(name) for name in item["contracts"]]
        return {**rows, **({"starts_by": item["starts_by"]} if "starts_by" in item else {}),
                **({"needs": list(item["needs"])} if item.get("needs") else {})}

    def wording(self, function: Function, key: str, text: str, established: bool, *objects: str) -> str:
        """A fact in the words of one function, which may name its result if it makes the fact true."""
        try:
            known = (*(row[:2] for row in function.parameters), *((name, "Ptr") for name in objects))
            term = self.read(text, known, function.returns if established else None)
            return expressions.show(term, not established)
        except expressions.ExpressionError as error:
            raise SystemExit(f"{key} in the words of {function.row.qualified_name}: {error}") from error

    def outside(self) -> Iterator[dict[str, Any]]:
        """The assumptions about the outside functions that the component reaches.

        Each has the ID that the generator gives the function, so the statement about a caller finds it.
        A function of DDNet that ends the process is stated too, without a formal text: the contract then
        names every compiled function that gets no model. Library functions that do so are the generator's.
        A function that a library file describes gets no row. The contract names the library instead.

        The model generation job leaves a function's code out only if the contract describes the function. So a row
        that says neither what the function does nor that it ends the process is refused: the job would model more
        functions than this tool.

        A log line can change memory that no argument leads to. Whether that matters depends on what the
        caller reads next, so the text of a row with `by_contract` ends with the component's own part. If the
        component's calls pass a pointer that leads to such memory, that part adds clauses to the formal text. If
        none does, it can add `changes elsewhere` and name the assumption that says where in `limits`. The row's
        `unnamed` is what its text says about such memory if no assumption names it. A component can also add
        clauses to a row without `by_contract`, for example that the call leaves a variable alone that only this
        component's conditions name.
        """
        described = library_symbols(self.d.config)
        reached = {name: types for name, types in self.d.outside_types(self.functions, self.named).items() if name not in described}
        rows = {row["symbol"]: row for row in self.d.config["outside"]}
        called = (self.d.open_calls(self.d.program.by_key[key]) for key in self.named)
        if unknown := set().union(*(self.d.externals(f) for f in self.functions), *called) - {*rows, *described}:
            raise SystemExit(f"{self.component['id']} calls functions that no assumption describes: {sorted(unknown)}")
        own = {row["symbol"]: row for row in self.component.get("outside_use", ())}
        needed = {symbol for symbol in reached if rows[symbol].get("by_contract")}
        if wrong := needed ^ {symbol for symbol, part in own.items() if symbol in needed or symbol not in reached or "lean" not in part}:
            raise SystemExit(f"{self.component['id']}.toml needs [[outside_use]] for each row it reaches that says by_contract, "
                             f"and otherwise only for one it reaches and adds a `lean` to: {sorted(wrong)}")
        if silent := sorted(symbol for symbol in reached if "lean" not in rows[symbol] and not rows[symbol].get("ends")):
            raise SystemExit(f"{self.component['id']} reaches {', '.join(silent)}. The row in udp-components.toml keeps the code out "
                             "of the models here, but has no `lean`, so the contract cannot describe the function and the model "
                             "generation job follows its code. Add a `lean`, or delete the row.")
        for symbol in sorted(reached):
            item = rows[symbol]
            if part := own.get(symbol):
                unnamed = "" if "limits" in part else item.get("unnamed", "")
                item = {**item, "statement": " ".join(filter(None, (item["statement"], unnamed, part["statement"]))),
                        "limits": part.get("limits", []), "refs": list(dict.fromkeys((*item["refs"], *part["refs"])))}
                if "lean" in part:
                    item["lean"] = with_clauses(item["lean"], expand(part["lean"], self.component["macros"], self.d.members))
            if item.get("ends") and item.get("library"):
                continue
            key, text = outside_id("external", symbol), item.get("lean")
            if text is not None:
                text = " ".join(MEMBER.sub(self.d.members.value, text).split())
                for types in sorted(reached[symbol]):
                    call = outside.Signature.read(f"{symbol}, compiled as {types}, is not modeled.")
                    try:
                        outside.Outside.read(key, call, (), text)
                    except expressions.ExpressionError as error:
                        raise SystemExit(f"{self.component['id']}, {symbol} as {call.compiled}: {error}\n  {text}") from error
            yield {**item, "id": key, "kind": "library_behavior", "lean": text}

    def formal_text(self, key: str, item: Mapping[str, Any]) -> str | None:
        """The one expression that the preconditions resting on an assumption use.

        An assumption without one weighs on every finding about the component, so only facts about outside
        functions and the environment may lack it, and a duty marked `ambient`: the part of others in a fact
        that a class keeps itself, such as not closing the socket that an object holds. A duty that a fact
        names in `starts_by` needs none either.
        """
        if item.get("ambient"):
            if key not in self.users:
                raise SystemExit(f"{key} supports no precondition")
            return None
        found = self.formal.get(key, set())
        if len(found) > 1 and "contracts" in item:
            raise SystemExit(f"{key} is a shared fact, and {self.component['id']} uses other words for it: {sorted(found)}")
        writable = {text.replace("readable", "writable") for text in found}
        if len(found) > 1 and len(writable) == 1:
            return writable.pop()
        if len(found) > 1:
            raise SystemExit(f"{key} stands for {len(found)} different conditions. Split it.")
        if not found and item["kind"] in ("caller_obligation", "data_invariant") and key not in self.starts:
            raise SystemExit(f"{key} supports no precondition")
        return next(iter(found), None)

    def writers(self, item: Mapping[str, Any]) -> str:
        """For a fact that a class keeps itself: every function in the program that could break it."""
        if (item["guarantor"] == "component_owner") != ("state" in item):
            raise SystemExit(f"{item['id']}: `state` goes with the guarantor component_owner, and only with that")
        if "state" not in item:
            return ""
        shown = ", ".join(f"{plain_name(row.qualified_name)} ({Path(str(row.source_path)).name}:{row.start_line})"
                          for row in self.d.writers.of(item["state"]))
        how = ("through a pointer, reference or object of the class" if any("." in name for name in item["state"])
               else "or pass on its address")
        return f"In this build, only these functions write {', '.join(item['state'])} {how}: {shown}."

    def libraries(self) -> list[dict[str, Any]]:
        """The library files that describe a function which the component reaches."""
        described = library_symbols(self.d.config)
        used = {described[name] for name in self.d.outside_types(self.functions, self.named) if name in described}
        return [plain(LibraryUse(name, self.d.config["libraries"][name].identity_sha256, ())) for name in sorted(used)]

    def contract(self) -> ComponentContract:
        functions = []
        for f in self.functions:
            row = plain(contract_function(f.row, f.role))
            functions.append({**row, "preconditions": self.preconditions(f)})
        document = {
            "schema": ComponentContract.SCHEMA, "contract_id": contract_id(self.component["id"]),
            "title": self.component["title"], "snapshot": plain(self.d.snapshot),
            "build_profile": self.d.config["profile"], "functions": functions,
            "assumptions": self.assumptions(),
            "exclusions": [{"subject": row["subject"], "reason": " ".join(row["reason"].split())}
                           for row in (*self.d.config["exclusion"], *self.component.get("exclusion", ()))
                           if not (row.get("server_only") and self.component.get("every_program"))],
            "differences": [*self.d.config.get("difference", ()), *self.component.get("difference", ())],
            "interfaces": self.interfaces(), "programs": self.programs(), "libraries": self.libraries()}
        contract = ComponentContract.from_mapping(document)
        check_places(contract, self.d.capture.source_root)
        package = model_package(self.d, contract, self.component["id"])
        self.check_variables(contract, package.manifest)
        add_libraries(self.d, contract, package)
        document["assumptions"] += other_types(contract.assumptions, package.manifest.generated_assumptions)
        return ComponentContract.from_mapping(document)

    def check_variables(self, contract: ComponentContract, manifest: ModelManifest) -> None:
        """Each condition names only variables that the build has, and a fact lists who could change it.

        If a fact is about the memory that a variable leads to, that is every function whose model has the variable.
        If it only says which object that is, it is every function whose model can give the variable another value. What a
        function outside the model does to the variable is in the conditions about that function.
        """
        models = {row.function_id: {item.name for item in row.variables} for row in manifest.functions if row.modeled}
        callees = {row.function_id: row.callees for row in manifest.functions if row.modeled}
        reached = {f.id: called(callees, f.id) for f in self.functions if f.id in models}
        said = [(f.function_id, row.precondition_id, row.lean_expr) for f in contract.functions for row in f.preconditions]
        for fact in contract.assumptions:
            text, keepers = fact.lean_expr or "", fact.keepers
            if keepers is None or not (names := {*VARIABLE.findall(text)}):
                continue
            listed = (*keepers.established_by, *keepers.kept_by)
            said += [(key, fact.assumption_id, keepers.wording(key) or text) for key in listed]
            storing = {row.key for name in names for row in self.d.writers.of_symbol(name)}
            changing = {f.id for f in self.d.functions if f.row.key in storing}
            if behind := {*VARIABLE.findall(PLACE.sub("", text))}:
                changing |= {key for key in reached if models[key] & behind}
            if missing := sorted(key for key in reached.keys() - {*listed, *keepers.ended_by}
                                 if not changing.isdisjoint(reached[key])):
                raise SystemExit(f"{fact.assumption_id} does not say what these functions do to it: {missing}")
        listed = {row.name for row in manifest.named_variables}
        for key, name, text in said:
            if unknown := {*VARIABLE.findall(text or "")} - models.get(key, {*VARIABLE.findall(text or "")}) - listed:
                raise SystemExit(f"{name}: neither the model of {key} nor the manifest has {sorted(unknown)}")

    def interfaces(self) -> list[dict[str, Any]]:
        """What outside the source feeds the component. Every entry must be reachable from one of the starts."""
        rows, starts = [], {key for key, row in self.d.graph.rows.items() if row.linkage_name == "main"}
        for item in self.component["interface"]:
            called = [f for f in self.functions if plain_name(f.row.qualified_name) in item.get("calls", ())]
            starts |= {f.row.key for f in called}
            rows.append({"interface_id": item["id"], "description": " ".join(item["description"].split()),
                         "calls": [f.id for f in called]})
        reached = set().union(*(self.d.graph.closure(key) for key in starts))
        lost = [f.row.qualified_name for f in self.functions if f.role is FunctionRole.ENTRY and f.row.key not in reached]
        if lost:
            raise SystemExit(f"nothing outside the source leads to these entries: {', '.join(lost)}")
        return rows


    def programs(self) -> list[dict[str, Any]]:
        """The programs that contain functions of the component, and whether its facts were checked for their callers."""
        rows = []
        for item in self.d.executables:
            inside = [f.id for f in self.functions if f.row.key in item.contains]
            if inside:
                rows.append({"program_id": item.name, "main_path": item.main_path,
                             "callers_checked": bool(self.component.get("every_program")) or item.name == SERVER,
                             "function_ids": None if len(inside) == len(self.functions) else inside})
        return rows


def other_types(stated: Iterable[ExternalAssumption], generated: Iterable[ExternalAssumption]) -> list[dict[str, Any]]:
    """What the contract states about an outside function, again for each further ID that the manifest gives it.

    The manifest adds a suffix to the ID when functions call it with another argument list than the first one.
    """
    known = {row.assumption_id: row for row in stated if row.assumption_id.startswith(outside.PREFIX)}
    return [{**plain(known[base]), "assumption_id": row.assumption_id} for row in generated
            for base, slash, _ in [row.assumption_id.rpartition("/")] if slash and base in known]


def model_package(d: Description, contract: ComponentContract, name: str) -> ModelPackage:
    """The models of a contract's functions. The tools in it are placeholders, so its identity means nothing."""
    unknown = sha256(b"only used to check that statements compile")
    chain = Toolchain(Tool("clang", "18", unknown), Tool("lean", "4", unknown), OutsideSource("compile image", unknown))
    library = component_library(contract, d.program, d.graph) if callbacks.named(contract) else d.library
    return build_manifest(d.program, d.graph, contract, chain, d.origins, name, library=library)


def add_libraries(d: Description, contract: ComponentContract, package: ModelPackage) -> ComponentContract:
    """The contract with the library descriptions that its models use, as the model generation job adds them."""
    try:
        return describing.pin_descriptions(describing.expand(contract, d.config.get("libraries", {})), package.manifest)
    except ValueError as error:
        raise SystemExit(str(error)) from error


def check_places(contract: ComponentContract, source: Path) -> None:
    """Stop at a reference to lines that the source does not have. References to web pages are left alone."""
    wrong, lengths = [], {}
    for row in contract.assumptions:
        for place in row.source_refs:
            if match := re.fullmatch(r"([^:]+):(\d+)(?:-(\d+))?", place):
                path, first, last = match[1], int(match[2]), int(match[3] or match[2])
                if path not in lengths:
                    file = source / path
                    lengths[path] = len(file.read_bytes().splitlines()) if file.is_file() else 0
                if not 1 <= first <= last <= lengths[path]:
                    wrong.append(f"{row.assumption_id}: {place}")
    if wrong:
        raise SystemExit(f"{contract.contract_id} refers to lines that the source does not have: {', '.join(wrong)}")


def contract_id(component: str) -> str:
    return f"ddnet-udp.{component}"


def contract_path(name: str, component: str) -> Path:
    return CONTRACTS / f"ddnet-udp-{component}-{name}.json"


def written(config: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """The components whose contract is finished. The others are only in the function list."""
    return [item for item in config["component"] if "title" in item]


def describe(name: str, config: Mapping[str, Any]) -> None:
    d = Description(name, config)
    record = function_record(d)
    write_json(RECORDS / f"udp-build-{name}.json", build_record(d), "units", "generated_files")
    write_json(RECORDS / f"udp-functions-{name}.json", record, "functions")
    for component in written(config):
        write_json(contract_path(name, component["id"]), ContractWriter(d, component).contract().to_dict())
    print(f"{record['translated']} of {record['total']} functions translate")
    for message, count in Counter(d.rejected.values()).items():
        print(f"{count} models are lost because Lean rejects {message}")


def listing(name: str, config: Mapping[str, Any], only: str | None = None) -> None:
    """Every function with its model parameters, what it leaves open, the facts it needs and who calls it.

    A caller marked + is one that the dedicated server never runs. A fact about callers must hold for it too.
    """
    d = Description(name, config)
    ours = {f.row.key: f for f in d.functions}
    writers = [ContractWriter(d, item) for item in config["component"] if "require" in item and only in (None, item["id"])]
    needs = {f.id: sorted({key for row in writer.preconditions(f) for key in row["assumption_ids"]})
             for writer in writers for f in writer.functions}

    def runs(key: str) -> str:
        found = [item.name for item in d.executables if key in item.reached]
        return ", ".join(found) if len(found) < 4 else f"{', '.join(found[:3])} and {len(found) - 3} more"

    component = ""
    for f in d.functions:
        if only not in (None, f.component):
            continue
        if f.component != component:
            component = f.component
            print(f"\n== {component}")
        shown = " ".join(f"{n}:{t}" for n, t, _ in f.parameters) + " | NOT MODELED" * (not f.modeled)
        print(f"{'E' if f.role is FunctionRole.ENTRY else ' '} {plain_name(f.row.qualified_name)} "
              f"{Path(str(f.row.source_path)).name}:{f.row.start_line} | {shown}"
              + (f" | open {', '.join(sorted(d.externals(f)))}" if d.externals(f) else "")
              + " [address taken]" * f.row.address_taken)
        print(f"      runs in: {runs(f.row.key) or 'no program'}")
        if needs.get(f.id):
            print(f"      needs: {', '.join(needs[f.id])}")
        callers = [d.graph.rows[key] for key in sorted(d.graph.callers(f.row.key))]
        server = next(item.reached for item in d.executables if item.name == SERVER)
        inside = sum(r.key in ours and ours[r.key].component == f.component for r in callers)
        print(f"      callers: {len(callers)}" + f", {inside} of them in {f.component}" * bool(inside))
        for r in sorted(callers, key=lambda r: (r.key in server, r.source_path or "", r.start_line or 0)):
            print(f"        {' ' if r.key in server else '+'} {plain_name(r.qualified_name)} "
                  f"({Path(r.source_path or '?').name}:{r.start_line}) in {runs(r.key) or 'no program'}")


# --------------------------------------------------------------------------------------------- Lean


def lean(name: str, config: Mapping[str, Any]) -> int:
    """Turn every complete contract entry into a statement and compile it with its model.

    This shows that the parameters, members and expressions fit the models. It proves nothing.
    """
    from appsec_review.lean.determination.proposition import Property
    from appsec_review.lean.determination.render import NotRendered, read_question, render_statement
    from appsec_review.lean.determination.vocabulary import PropertyTemplate

    d = Description(name, config)
    texts, checks, refused = {}, {}, {}
    for component in written(config):
        contract = ContractWriter(d, component).contract()
        package = model_package(d, contract, component["id"])
        if contract.libraries:
            contract = add_libraries(d, contract, package)
            package = model_package(d, contract, component["id"])
        texts |= package.modules
        for row in package.manifest.functions:
            if contract.function(row.function_id) is None or not row.modeled:
                continue
            try:
                statement = render_statement(read_question(
                    Property(PropertyTemplate.NO_UNDEFINED_BEHAVIOR), row, contract, package.manifest))
            except NotRendered as error:
                refused[row.qualified_name] = str(error)
                continue
            texts |= statement.sources
            checks[statement.module] = (statement.source, row.qualified_name)
    d.build.add(texts)
    d.build.add({key: text for key, (text, _) in checks.items()})
    failed = d.build.compile(checks)
    for what, why in sorted(refused.items()):
        print(f"no statement for {what}: {why}")
    for key, message in sorted(failed.items()):
        print(f"{checks[key][1] if key in checks else key}: {message[:1500]}")
    print(f"{len(checks) - sum(key in checks for key in failed)} of {len(checks)} statements compile; "
          f"{len(refused)} functions have a model but no statement yet")
    return bool(failed)


def features(name: str, config: Mapping[str, Any]) -> None:
    """Order what is missing by how many contract functions it frees once everything above it is supported.

    Components marked `deferred` are left out, because no network datagram gets there.
    """
    d = Description(name, config)
    deferred = {item["id"] for item in config["component"] if item.get("deferred")}
    chosen = [f for f in d.functions if f.component not in deferred]
    blocked: dict[str, tuple[str, set[str]]] = {}
    details: dict[str, set[str]] = {}
    for f in chosen:
        for construct, detail in d.blockers(f):
            blocked.setdefault(f.id, (f.component, set()))[1].add(construct)
            details.setdefault(construct, set()).add(detail)
    print(f"{len(chosen) - len(blocked)} of {len(chosen)} functions have a usable model")
    done: set[str] = set()
    while blocked:
        def gain(item: str) -> tuple[int, int]:
            return (sum(causes <= done | {item} for _, causes in blocked.values()),
                    sum(item in causes for _, causes in blocked.values()))

        best = max(sorted(set().union(*(causes for _, causes in blocked.values())) - done), key=gain)
        frees, needed = gain(best)
        done.add(best)
        free = sorted(key for key, (_, causes) in blocked.items() if causes <= done)
        where = Counter(component for component, causes in blocked.values() if best in causes)
        print(f"\n{best}: needed by {needed} ({', '.join(f'{n} {c}' for c, n in where.most_common())}), frees {frees}"
              f"\n  in: {'; '.join(sorted(details[best]))[:500]}\n  frees: {', '.join(free)}")
        blocked = {key: row for key, row in blocked.items() if key not in free}
    opened = Counter(frozenset(d.externals(f)) for f in chosen if not d.blockers(f))
    print(f"\n{opened.pop(frozenset(), 0)} models call nothing outside; the others call:")
    for names, count in opened.most_common():
        print(f"  {count}: {', '.join(sorted(names))}")


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").partition("\n")[0])
    commands = {"database": database, "capture": run_capture, "describe": describe, "list": listing, "lean": lean,
                "features": features}
    parser.add_argument("command", choices=commands)
    parser.add_argument("snapshot", choices=sorted(ddnet.snapshots()["snapshots"]))
    parser.add_argument("component", nargs="?", help="for list: only this component")
    options, config = parser.parse_args(), settings()
    if options.component:
        if options.command != "list" or options.component not in config["components"]:
            parser.error("only list takes a component, and it must be one of udp-components.toml")
        return int(listing(options.snapshot, config, options.component) or 0)
    return int(commands[options.command](options.snapshot, config) or 0)


if __name__ == "__main__":
    raise SystemExit(main())
