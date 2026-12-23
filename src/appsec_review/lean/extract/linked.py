"""Which library file of the tool image has each function that the program calls and doesn't define, and what
those files import.

The code is compiled but never linked, so this isn't read from the target's own build. It is what a build in the
tool image would link without further options.
"""

from __future__ import annotations

from collections.abc import Collection
from pathlib import Path

from appsec_review.container_runtime.executor import ContainerExecutor
from appsec_review.lean.determination.model import LinkedLibrary

from .capture import native_request
from .inventory import Program
from .manifest import exports
from .names_used import LibraryImports, LinkedFile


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


def library_imports(executor: ContainerExecutor, program: Program, names: Collection[str],
                    work: Path) -> LibraryImports | str:
    """What the libraries of any program of this build import, or why that isn't known."""
    triple = _triple(program)
    if not triple:
        return "its files are not all compiled for the same machine"
    work.mkdir(parents=True, exist_ok=True)
    result = native_request(executor, program.capture.source_root, work, {
        "operation": "imports", "triple": triple, "symbols": undefined_symbols(program), "names": sorted(names)})
    return LibraryImports(
        frozenset(names), tuple(result["always"]), {name: tuple(rows) for name, rows in result["homes"].items()},
        {name: LinkedFile(row["sha256"], frozenset(row["imports"]), tuple(row["needs"]), tuple(row["missing"]))
         for name, row in result["files"].items()})


def linked_libraries(executor: ContainerExecutor, program: Program, work: Path) -> tuple[LinkedLibrary, ...]:
    """The files for all functions of ``undefined_functions``. Those without a clear answer are in none."""
    symbols, triple = undefined_functions(program), _triple(program)
    if not symbols or not triple:
        return ()
    work.mkdir(parents=True, exist_ok=True)
    result = native_request(executor, program.capture.source_root, work,
                            {"operation": "libraries", "triple": triple, "symbols": symbols})
    return tuple(LinkedLibrary.from_mapping(row, "library") for row in result["libraries"])
