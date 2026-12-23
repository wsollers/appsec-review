"""Which library file of the tool image has each function that the program calls and doesn't define.

The code is compiled but never linked, so this isn't read from the target's own build. It is what a build in the
tool image would link without further options.
"""

from __future__ import annotations

from pathlib import Path

from appsec_review.container_runtime.executor import ContainerExecutor
from appsec_review.lean.determination.model import LinkedLibrary

from .capture import native_request
from .inventory import Program
from .manifest import exports


def undefined_functions(program: Program) -> tuple[str, ...]:
    """The functions that some unit declares and no unit defines, without the compiler's own."""
    declared = {symbol for unit in program.digests.values() for symbol in unit.m.declares}
    return tuple(sorted(symbol for symbol in declared - exports(program).keys() if not symbol.startswith("llvm.")))


def linked_libraries(executor: ContainerExecutor, program: Program, work: Path) -> tuple[LinkedLibrary, ...]:
    """The files for all functions of ``undefined_functions``. Those without a clear answer are in none."""
    triples = {unit.m.header.get("triple") for unit in program.digests.values()}
    symbols, triple = undefined_functions(program), next(iter(triples), None)
    if not symbols or not triple or len(triples) > 1:
        return ()
    work.mkdir(parents=True, exist_ok=True)
    result = native_request(executor, program.capture.source_root, work,
                            {"operation": "libraries", "triple": triple, "symbols": symbols})
    return tuple(LinkedLibrary.from_mapping(row, "library") for row in result["libraries"])
