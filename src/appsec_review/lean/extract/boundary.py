"""Which compiled functions a contract leaves to an assumption, and which it could.

The contract decides. Its assumption ``external:<symbol>`` keeps a function that the build compiles
outside the model, together with whatever only that function calls. ``build_manifest`` lists these
functions in the manifest, and ``with_boundary`` reads the code the way a manifest describes.
"""

from __future__ import annotations

import copy
from collections.abc import Iterable, Mapping, Sequence

from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.inventory import CallGraph

from .inventory import Key, Program
from .library import Library
from .manifest import MissingAssumption, described_functions, exports, scoped_functions
from .translate import SEVERAL_DEFINITIONS, Project, Refused, Translated


def with_boundary(program: Program, symbols: Iterable[str]) -> Program:
    """The same code, translated with these functions outside the model."""
    project = Project(symbols)
    if project.boundary == program.project.boundary:
        return program
    result = copy.copy(program)
    result.project = project
    project.units, project.ambiguous = program.project.units, result.is_ambiguous
    return result


def bounded_program(contract: ComponentContract, program: Program, extra: Iterable[str] = ()) -> Program:
    """The code as the contract wants it modeled. ``extra`` names more functions to leave outside."""
    return with_boundary(program, described_functions(contract, program) | set(extra))


def missing_assumptions(
    contract: ComponentContract, program: Program, graph: CallGraph
) -> dict[str, tuple[MissingAssumption, ...]]:
    """The contract functions that have no model only because of code outside the contract.

    Each comes with the assumptions that would give it one. They describe the first function outside
    the contract, for example ``uncompress`` and not what ``uncompress`` calls. Every answer was
    tried: with these assumptions the function translates.
    """
    scoped, _ = scoped_functions(contract, graph)
    own = {program.by_key[key] for key in scoped.values()}
    bodies = exports(program)
    library = Library(program.project, program.canonical)
    stopped = {
        name: program.by_key[key]
        for name, key in sorted(scoped.items())
        if isinstance(library.translated(program.by_key[key]), Refused)
    }
    tried: set[str] = set()
    while new := {s for key in stopped.values() for s in _ways_out(program, library, key, own, bodies) or ()} - tried:
        # What follows a refused call is not translated, so the trial can meet further functions.
        tried |= new
        trial = with_boundary(program, program.project.boundary | tried)
        library = Library(trial.project, trial.canonical)
    return {
        name: _outside(program, library, key, graph)
        for name, key in stopped.items()
        if isinstance(library.translated(key), Translated)
    }


def _ways_out(
    program: Program,
    library: Library,
    key: Key,
    own: set[Key],
    bodies: Mapping[str, Sequence[Key]],
    seen: frozenset[Key] = frozenset(),
) -> set[str] | None:
    """The first functions outside the contract that stop ``key``, or None if something else stops it too."""
    found = library.translated(key)
    names: set[str] = set()
    for reason in found.reasons if isinstance(found, Refused) else ():
        callee = reason.callee
        if callee is None:
            if reason.construct != SEVERAL_DEFINITIONS or own & {*map(program.canonical, bodies[reason.detail])}:
                return None
            names.add(reason.detail)
        elif program.canonical(callee) not in own and not program.bodies[callee].internal:
            names.add(callee[1])
        elif callee not in seen:
            deeper = _ways_out(program, library, callee, own, bodies, seen | {key})
            if deeper is None:
                return None
            names |= deeper
    return names


def _outside(program: Program, library: Library, key: Key, graph: CallGraph) -> tuple[MissingAssumption, ...]:
    """What the models of ``key`` leave to an assumption in ``library`` and not in ``program``."""
    found: dict[str, Key] = {}
    for k in library.closure(key):
        t = library.translated(k)
        assert isinstance(t, Translated)
        for symbol in (*t.externals, *t.endings):
            if (body := program.project.find(t.unit, symbol)) is not None:
                found.setdefault(symbol, body)
    return tuple(
        MissingAssumption(symbol, graph.rows[program.keys[body]].source_path) for symbol, body in sorted(found.items())
    )
