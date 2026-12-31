"""The checked-in evidence of the small C++ program under tests/fixtures/memory_introspection."""

from __future__ import annotations

import json
from collections.abc import Iterable
from functools import cache
from pathlib import Path

from appsec_review.memory_introspection.analysis import analyse
from appsec_review.memory_introspection.clang_ir import PathMap
from appsec_review.memory_introspection.object_code import ObjectFile, ObjectRoute, load_objects
from appsec_review.memory_introspection.program import Program, Unit, load_program
from appsec_review.memory_introspection.records import MemoryRecords, TargetFile, build
from appsec_review.memory_introspection.sites import CompiledSites
from appsec_review.memory_introspection.source_route import SourceRoute

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "memory_introspection"


def program(names: Iterable[str]) -> Program:
    units = [Unit(FIXTURES / "compiled" / f"{name}.ll", f"ir/{name}", f"{name}.cpp") for name in names]
    return load_program(units, PathMap(), 2)


def source(names: Iterable[str]) -> SourceRoute:
    rows = map(json.loads, (FIXTURES / "source-facts.jsonl").read_text(encoding="utf-8").splitlines())
    return SourceRoute([row for row in rows if row["path"] in {"types.h", *(f"{name}.cpp" for name in names)}])


def objects() -> ObjectRoute:
    return ObjectRoute(load_objects([ObjectFile(FIXTURES / "compiled" / "calls.o", "object/calls", "calls.cpp")], 1))


@cache
def records(names: tuple[str, ...], *, compiled: bool = True, read: bool = True, machine_code: bool = False) -> MemoryRecords:
    """The published records of some files, from the chosen kinds of evidence. Callers must not change them."""
    route = source(names) if read else None
    built = [name for name in names if compiled and (FIXTURES / "compiled" / f"{name}.ll").is_file()]
    sites = CompiledSites(analyse(program(built), route)) if compiled else None
    files = [TargetFile(f"{name}.cpp", "project", name in built, "" if name in built else "the build does not compile them")
             for name in names]
    files.append(TargetFile("types.h", "project", False, "nothing includes it", header=True))
    return build(files, sites, route, objects=objects() if machine_code else None)


def line_of(name: str, text: str) -> int:
    """The line of the first place in a source file that holds ``text``."""
    lines = (FIXTURES / "source" / name).read_text(encoding="utf-8").splitlines()
    return next(number for number, line in enumerate(lines, 1) if text in line)
