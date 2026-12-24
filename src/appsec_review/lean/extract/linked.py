"""Which library file of an image has each function that the program calls and doesn't define, and what those
files import.

The code is compiled but never linked, so this is what a build in that image would link without further options.
Only the search for definitions also takes the libraries that the project's finished programs ask for. ``ask`` runs
``harness/libraries.py`` in the image: in the one the project was built in (``build_image_request``), or in the tool
image (``native_request``) if no other is recorded.
"""

from __future__ import annotations

from collections.abc import Callable, Collection, Mapping
from pathlib import Path
from typing import Any

from appsec_review.lean.determination.libraries import Package
from appsec_review.lean.determination.model import LinkedLibrary
from appsec_review.lean.determination.searching import WantedNames

from .inventory import Program
from .manifest import exports
from .names_used import LibraryImports, LinkedFile

#: Answers a request from inside an image, with the given folder for its files.
Ask = Callable[[Path, Mapping[str, Any]], dict[str, Any]]


def undefined_functions(program: Program) -> tuple[str, ...]:
    """The functions that some unit declares and no unit defines, without the compiler's own."""
    declared = {symbol for unit in program.digests.values() for symbol in unit.m.declares}
    return tuple(sorted(symbol for symbol in declared - exports(program).keys() if not symbol.startswith("llvm.")))


def undefined_symbols(program: Program) -> tuple[str, ...]:
    """The functions of ``undefined_functions``, and the variables that some unit names and no unit defines."""
    units = [unit.m for unit in program.digests.values()]
    named = {name for m in units for name in m.globals_text if not name.startswith("llvm.")}
    defined = {name for m in units for name in (*m.globals_text, *m.aliases) if name in m.aliases or m.defines_global(name)}
    return tuple(sorted({*undefined_functions(program), *(named - defined)}))


def _triple(program: Program) -> str | None:
    """The machine that all units are for, if there is only one."""
    triples = {unit.m.header.get("triple") for unit in program.digests.values()}
    return next(iter(triples)) if len(triples) == 1 else None


def library_imports(ask: Ask, program: Program, names: WantedNames, work: Path,
                    sonames: Collection[str] = ()) -> LibraryImports | str:
    """What the libraries of any program of this build import and define, or why that isn't known.

    ``sonames`` are the libraries that the finished programs ask for.
    """
    triple = _triple(program)
    if not triple:
        return "its files are not all compiled for the same machine"
    work.mkdir(parents=True, exist_ok=True)
    result = ask(work, {
        "operation": "imports", "triple": triple, "symbols": undefined_symbols(program), "names": names.used,
        "defined": names.defined, "sonames": sorted(sonames)})
    return LibraryImports(
        frozenset(names.used), tuple(result["always"]), {name: tuple(rows) for name, rows in result["homes"].items()},
        {name: LinkedFile(row["sha256"], frozenset(row["imports"]), tuple(row["needs"]), tuple(row["missing"]),
                          frozenset(row["defines"]),
                          Package.from_mapping(row["package"], "package") if row.get("package") else None)
         for name, row in result["files"].items()}, frozenset(names.defined), result["sonames"])


def linked_libraries(ask: Ask, program: Program, work: Path) -> tuple[LinkedLibrary, ...]:
    """The files for all functions of ``undefined_functions``. Those without a clear answer are in none."""
    symbols, triple = undefined_functions(program), _triple(program)
    if not symbols or not triple:
        return ()
    work.mkdir(parents=True, exist_ok=True)
    result = ask(work, {"operation": "libraries", "triple": triple, "symbols": symbols})
    return tuple(LinkedLibrary.from_mapping(row, "library") for row in result["libraries"])
