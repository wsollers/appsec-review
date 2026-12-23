"""A compiled DDNet build that starts quickly and stays small in memory.

The generator reads the LLVM IR of every unit, because callers can be anywhere: about 500 MB of text, of which
the description of one component needs the bodies of a few units. The first use of a capture therefore reads
each unit once and saves next to it what the generator asks about all of them: names, types, globals, digests of
the bodies and the places in the source. Later uses load only that. They read a function from its position in the
file, and a whole unit only for its debug information.

What is saved belongs to one capture, one version of the generator and one version of this file. Anything else
is measured again.
"""
from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from dataclasses import astuple, dataclass, field, fields
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from typing import Any

from appsec_review.lean.extract import debuginfo
from appsec_review.lean.extract.capture import Capture, CapturedUnit
from appsec_review.lean.extract.inventory import (
    TOKEN,
    Definition,
    Place,
    Places,
    Program,
    UnitDigests,
    _Body,
    extractor_tool,
)
from appsec_review.lean.extract.llir import Layout, Module, Value, unquote
from appsec_review.lean.extract.translate import Project, Unit

#: Units whose whole text is kept at the same time. The UDP code and what it calls have about 30.
KEPT = 40

#: Functions whose lines are kept at the same time.
KEPT_LINES = 500

#: The fields of a `Place`, in the order in which `astuple` saves them.
PLACE = tuple(row.name for row in fields(Place))

#: Memory functions that change what their first argument points to, and only that.
FILLS = re.compile(r"llvm\.mem(cpy|set|move)|_Z8mem_(zero|copy|move)Pv")

#: A complete class definition in debug information.
CLASS = re.compile(r'!DICompositeType\(.*?\bname: "([^"]*)",.*\bsize: \d+,.*\belements: !\d+')
IDENTIFIER = re.compile(r'\bidentifier: "([^"]*)"')


def captured(path: Path, sha256: str) -> bytes:
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != sha256:
        raise SystemExit(f"{path} is not the file that was captured")
    return data


@lru_cache(maxsize=None)
def check(path: Path, sha256: str) -> None:
    """Compare a file with the capture before the first time that a part of it is read."""
    captured(path, sha256)


@lru_cache(maxsize=KEPT)
def whole(path: Path, sha256: str) -> Module:
    return Module(captured(path, sha256).decode())


@lru_cache(maxsize=KEPT_LINES)
def part(path: Path, sha256: str, start: int, size: int) -> list[str]:
    check(path, sha256)
    with path.open("rb") as file:
        file.seek(start)
        return file.read(size).decode().split("\n")


def text_of(unit: CapturedUnit) -> Module:
    assert unit.ir_path is not None and unit.ir_sha256 is not None
    return whole(unit.ir_path, unit.ir_sha256)


class Lines(Sequence[str]):
    """The lines of one function. The first is known, the others are read when needed.

    ``start`` and ``size`` say in bytes where they are in the file.
    """

    def __init__(self, unit: CapturedUnit, head: str, start: int, size: int) -> None:
        self.unit, self.head, self.start, self.size = unit, head, start, size

    @property
    def lines(self) -> list[str]:
        assert self.unit.ir_path is not None and self.unit.ir_sha256 is not None
        return part(self.unit.ir_path, self.unit.ir_sha256, self.start, self.size)

    def __bool__(self) -> bool:
        return True

    def __len__(self) -> int:
        return len(self.lines)

    def __getitem__(self, at: Any) -> Any:
        return self.head if at == 0 else self.lines[at]

    def __iter__(self) -> Iterator[str]:
        return iter(self.lines)


class SavedModule(Module):
    """One unit with its names, types and globals. It reads its file for a body or for debug information."""

    LIGHT = ("types_text", "globals_text", "aliases", "declares", "header")

    def __init__(self, unit: CapturedUnit, row: Mapping[str, Any]) -> None:
        super().__init__("")
        self.unit = unit
        for name in self.LIGHT:
            setattr(self, name, {sys.intern(key): sys.intern(value) for key, value in row[name].items()})
        self.attributes = {int(key): value for key, value in row["attributes"].items()}
        self.internal_aliases, self.module_asm = set(row["internal_aliases"]), row["module_asm"]
        self.defines = {sys.intern(name): Lines(unit, *lines) for name, lines in row["defines"].items()}

    @property
    def meta(self) -> dict[int, str]:
        return text_of(self.unit).meta

    @meta.setter
    def meta(self, value: dict[int, str]) -> None:
        assert not value

    @staticmethod
    def row(module: Module, text: str) -> dict[str, Any]:
        defines, end = {}, 0
        # `defines` has the functions in the order of the file.
        for name, lines in module.defines.items():
            body = "\n".join(lines)
            start = text.index(body, end)
            end = start + len(body)
            defines[name] = lines[0], start, len(body)
        if not text.isascii():
            defines = {name: (head, len(text[:start].encode()), len(text[start:start + size].encode()))
                       for name, (head, start, size) in defines.items()}
        return {**{name: getattr(module, name) for name in SavedModule.LIGHT},
                "attributes": module.attributes, "internal_aliases": sorted(module.internal_aliases), "module_asm": module.module_asm,
                "defines": defines}


class SavedPlaces(Places):
    def __init__(self, module: Module, rows: Mapping[str, Sequence[Any]]) -> None:
        super().__init__(module)
        self.rows = rows

    def of(self, name: str) -> Place:
        row = dict(zip(PLACE, self.rows[name], strict=True))
        return Place(**{**row, "elsewhere": tuple((file, line) for file, line in row["elsewhere"])})


@dataclass
class SavedUnit:
    """What is known about one unit without reading it."""

    module: SavedModule
    places: Mapping[str, Sequence[Any]]
    #: The first unit that defines a class has it here: its name and its node.
    classes: Sequence[tuple[str, int]]
    build: str = ""
    addresses: frozenset[str] = frozenset()
    #: Whether each function is internal, where it starts, and every field of its `Definition`.
    bodies: dict[str, Sequence[Any]] = field(default_factory=dict)
    #: What it says about types and variables that other units use too.
    known: Mapping[str, tuple[str, frozenset[str]]] = field(default_factory=dict)
    #: What `touched` says about each function.
    touched: dict[str, tuple[frozenset[str], frozenset[str]]] = field(default_factory=dict)


class SavedProgram(Program):
    """The generator's view of the whole build, made from saved digests."""

    def __init__(self, capture: Capture, project: Project, saved: Mapping[str, SavedUnit]) -> None:
        self.saved = saved
        self.touched = {(path, name): row for path, unit in saved.items() for name, row in unit.touched.items()}
        super().__init__(capture, project)

    def _read(self) -> None:
        for path, unit in self.digests.items():
            saved = self.saved[path]
            unit.__dict__.update(global_addresses=saved.addresses, known=saved.known)
            self.places[path] = SavedPlaces(unit.m, saved.places)
            for name, (internal, start, *definition) in saved.bodies.items():
                self.bodies[path, name] = _Body(
                    (path, name), name, internal, Definition(*definition), saved.build, start)
                if not internal:
                    self._where.setdefault(name, []).append((path, name))
            for alias in unit.m.aliases:
                target = unit.m.resolve(alias)
                if target in unit.m.defines and alias not in unit.m.internal_aliases:
                    self._where.setdefault(alias, []).append((path, target))

    @property
    def classes(self) -> dict[str, list[tuple[Module, int]]]:
        """Every complete class definition once, by the name of the class alone."""
        rows: dict[str, list[tuple[Module, int]]] = {}
        for unit in self.saved.values():
            for name, ref in unit.classes:
                rows.setdefault(name, []).append((unit.module, ref))
        return rows


def full_name(module: Any, ref: int | None) -> str:
    """The name of a class with its outer classes and namespaces."""
    names: list[str] = []
    while (node := module.di(ref)) and node["tag_"] in ("DICompositeType", "DINamespace"):
        names.insert(0, str(node.get("name", "(anonymous namespace)")))
        ref = node.get("scope")
    return "::".join(names)


def members_of(module: Any, node: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """The base classes and the members of a class that take up space in each object."""
    return [row for row in map(module.di, module.di_list(node.get("elements")))
            if row and row.get("tag") in ("DW_TAG_member", "DW_TAG_inheritance") and "Static" not in str(row.get("flags", ""))]


def declared_type(module: Any, source: Mapping[Any, Any], value: Any, depth: int = 0) -> int | None:
    """The type that the source declares for what a local value points to, if it does.

    ``source`` has the instruction that makes each value, or the type of the variable. At ``-O0`` every
    pointer comes from a variable, a member or a call, and each of them has a declared type.
    """
    ins = source.get(value.data) if value.kind == "local" and depth < 40 else None
    if ins is None or isinstance(ins, int):
        return ins
    if ins.op == "load":
        return debuginfo.pointee(module, declared_type(module, source, ins.args[0], depth + 1))
    if ins.op in ("phi", "select"):
        rows = (declared_type(module, source, row, depth + 1) for row in ins.args if isinstance(row, Value))
        return next((row for row in rows if row is not None), None)
    if ins.op in ("call", "invoke"):
        head = (module.defines.get(str(ins.info["callee"].data)) or [""])[0]
        found = re.search(r"!dbg !(\d+)", head)
        types = module.di_list((module.di((module.di(int(found.group(1))) or {}).get("type")) or {}).get("types")) if found else []
        return debuginfo.pointee(module, types[0]) if types else None
    if ins.op != "getelementptr":
        return None
    ref, kind, layout = declared_type(module, source, ins.args[0], depth + 1), ins.info["source"], Layout(module)
    for index in ins.args[2:]:
        kind, (_, node) = module.expand(kind), debuginfo.strip(module, ref)
        if kind[0] == "array":
            ref, kind = (node["baseType"] if (node or {}).get("tag") == "DW_TAG_array_type" else ref), kind[2]
        else:
            start = 8 * layout.fields(kind)[index.data]
            # An empty base class comes first and has the same offset as the first member.
            ref = next((row["baseType"] for row in reversed(members_of(module, node or {})) if int(row.get("offset", 0)) == start), None)
            kind = kind[2][index.data]
    return ref


def parts_of(module: Module, ref: int | None, known: dict[int | None, frozenset[str]]) -> frozenset[str]:
    """The full names of a class and of every class that is a part of it, also through arrays."""
    if ref not in known:
        known[ref] = frozenset()
        real, node = debuginfo.strip(module, ref)
        if node and node.get("tag") == "DW_TAG_array_type":
            known[ref] = parts_of(module, node.get("baseType"), known)
        elif node and node["tag_"] == "DICompositeType":
            known[ref] = frozenset({full_name(module, real)}).union(
                *(parts_of(module, row.get("baseType"), known) for row in members_of(module, node)))
    return known[ref]


def touched(module: Module, name: str, known: dict[int | None, frozenset[str]]) -> tuple[frozenset[str], frozenset[str]]:
    """The IR types that a function names, and the classes in all memory that it fills through a pointer."""
    lines, filled = module.defines[name], frozenset[str]()
    types = {unquote(token) for line in lines for token in TOKEN.findall(line) if token[0] == "%"} & module.types_text.keys()
    if any(map(FILLS.search, lines)) and (function := module.function(name)):
        code = [ins for block in function.blocks for ins in block.instrs]
        source: dict[Any, Any] = {ins.name: ins for ins in code if ins.name}
        for match in filter(None, map(debuginfo.DECLARE.search, function.lines)):
            source[match.group(1).strip('"')] = (module.di(int(match.group(2))) or {}).get("type")
        filled = filled.union(*(parts_of(module, declared_type(module, source, ins.args[0]), known) for ins in code
                                if ins.op in ("call", "invoke") and FILLS.match(str(ins.info["callee"].data))))
    return frozenset(types), filled


def units_of(saved: Mapping[str, SavedUnit]) -> dict[str, Unit]:
    return {path: Unit(path, unit.module, Layout(unit.module)) for path, unit in saved.items()}


def new_classes(module: Module, seen: set[tuple[Any, ...]]) -> list[tuple[str, int]]:
    """The class definitions of a unit that no earlier unit has."""
    rows = []
    for ref, text in module.meta.items():
        if not (found := CLASS.search(text)):
            continue
        name, same = found.group(1), IDENTIFIER.search(text)
        key = (same.group(1),) if same else (full_name(module, ref), (module.di(ref) or {}).get("line"))
        if key not in seen:
            rows.append((name, ref))
            seen.add(key)
    return rows


def measure(capture: Capture) -> Iterator[tuple[str, dict[str, Any]]]:
    """What is saved of each unit. It reads one unit at a time."""
    saved, rows, seen = {}, {}, set[tuple[Any, ...]]()
    for path, unit in sorted(capture.units.items()):
        text = unit.text()
        module = Module(text)
        places = Places(module)
        known: dict[int | None, frozenset[str]] = {}
        rows[path] = {"module": SavedModule.row(module, text), "classes": new_classes(module, seen),
                      "places": {name: astuple(places.of(name)) for name in module.defines},
                      "touched": {name: [*map(sorted, touched(module, name, known))] for name in module.defines}}
        saved[path] = SavedUnit(SavedModule(unit, rows[path]["module"]), {}, ())
    program = Program(capture, Project(units=units_of(saved)))
    bodies: dict[str, dict[str, Any]] = {path: {} for path in rows}
    for (path, name), body in program.bodies.items():
        parts = [getattr(body.definition, part.name) for part in fields(Definition)]
        bodies[path][name] = [body.internal, body.start, *(sorted(x) if isinstance(x, frozenset) else x for x in parts)]
    for path in list(rows):
        yield path, {**rows.pop(path), "bodies": bodies.pop(path), "addresses": sorted(program.digests[path].global_addresses),
                     "known": {name: [own, sorted(uses)] for name, (own, uses) in program.digests[path].known.items()},
                     "build": next((program.bodies[path, name].build for name in saved[path].module.defines), "")}


def restore(unit: CapturedUnit, row: Mapping[str, Any]) -> SavedUnit:
    def names(items: Sequence[str]) -> frozenset[str]:
        return frozenset(map(sys.intern, items))

    return SavedUnit(
        SavedModule(unit, row["module"]), row["places"], [(name, ref) for name, ref in row["classes"]],
        row["build"], names(row["addresses"]),
        {sys.intern(name): (internal, tuple(start) if start else None, *(names(x) if isinstance(x, list) else x for x in definition))
         for name, (internal, start, *definition) in row["bodies"].items()},
        {sys.intern(name): (own, names(uses)) for name, (own, uses) in row["known"].items()},
        {sys.intern(name): (names(types), names(filled)) for name, (types, filled) in row["touched"].items()})


def identity(folder: Path) -> str:
    parts = [(folder / "capture.json").read_bytes(), extractor_tool().sha256.encode(), Path(__file__).read_bytes()]
    return hashlib.sha256(b"".join(hashlib.sha256(part).digest() for part in parts)).hexdigest()


def load_build(folder: Path, capture: Capture, boundary: Sequence[str]) -> SavedProgram:
    """The compiled code of a capture whose units all compiled. ``folder`` has its ``capture.json``."""
    file, wanted = folder / "saved.jsonl", identity(folder)
    if not file.is_file() or file.open().readline().strip() != wanted:
        part = file.with_suffix(f".{os.getpid()}")
        with part.open("w") as out:
            print(wanted, file=out)
            for row in measure(capture):
                print(json.dumps(row, separators=(",", ":")), file=out)
        part.replace(file)
    saved = {}
    with file.open() as rows:
        next(rows)
        for path, row in map(json.loads, rows):
            saved[path] = restore(capture.units[path], row)
    return SavedProgram(capture, Project(boundary=boundary, units=units_of(saved)), saved)
