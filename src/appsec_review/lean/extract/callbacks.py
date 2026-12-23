"""The functions that a contract says a pointer can hold.

A condition says so with ``is_function(p, "f")``, see ``expressions`` in the determination package. The
same names are put into the table of functions that calls through a pointer can run, so the condition and
the table cannot differ. A name in the table claims nothing: the address in the pointer decides what runs,
and the call of a function that is missing from the table is outside the model. Only the condition can be
wrong, and it is checked like every other condition of the contract.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping

from appsec_review.lean.determination.component import ComponentContract, ExternalAssumption
from appsec_review.lean.determination.expressions import function_names
from appsec_review.lean.determination.model import NamedFunction

from .inventory import Key, Program
from .library import Library
from .statics import Statics, file_local


def named(contract: ComponentContract) -> tuple[str, ...]:
    """Every function that a condition or assumption of the contract names, sorted."""
    entry = (row.lean_expr for item in contract.functions for row in item.preconditions)
    return _names([*entry, *(text for row in contract.assumptions for text in _texts(row))])


def given(contract: ComponentContract, program: Program, scoped: Mapping[str, str]) -> Callable[[Key], tuple[str, ...]]:
    """For ``Library.given``: the functions named by the conditions that hold when a function starts.

    ``scoped`` has the inventory key for each function ID of the contract. A function gets the names from its
    own preconditions, from the assumptions these rest on, and from the invariants it has to keep. What the
    contract says about outside functions can hand out a pointer anywhere, so every function gets those names.
    """
    anywhere = [text for row in contract.assumptions if row.assumption_id.startswith("external:") for text in _texts(row)]
    found: dict[Key, set[str]] = {}
    for item in contract.functions:
        used = {name for row in item.preconditions for name in row.assumption_ids}
        about = [row for row in contract.assumptions
                 if row.assumption_id in used or row.keepers and item.function_id in row.keepers.listed]
        names = _names([*anywhere, *(row.lean_expr for row in item.preconditions), *(text for row in about for text in _texts(row))])
        if names and item.function_id in scoped:
            found.setdefault(program.canonical(program.by_key[scoped[item.function_id]]), set()).update(names)
    return lambda key: tuple(sorted(found.get(key, ())))


def named_functions(contract: ComponentContract, program: Program, library: Library) -> tuple[NamedFunction, ...]:
    """The manifest rows for ``named``. Raises ``ValueError`` for a name that does not mean one function."""
    rows = []
    for name in named(contract):
        if text := problem(program.project.statics, name):
            raise ValueError(f'is_function(p, "{name}") in the contract cannot be used: {text}')
        keys = {program.keys[body] for body in library.targets[name].definitions}
        rows.append(NamedFunction(name, tuple(sorted(keys))))
    return tuple(rows)


def problem(statics: Statics, name: str) -> str:
    """Why ``name`` is not what the models call the address of a function of this build, or nothing."""
    home, symbol = statics.home(name)
    local = symbol != name
    places, inside = set(), set()
    for unit in filter(None, [home]) if local else sorted(statics.units):
        module = statics.units[unit].module
        target = module.resolve(symbol)
        function = target in module.defines or target in module.declares and not target.startswith("llvm.")
        if not function and module.global_var(target) is None:
            continue
        place = statics.place(unit, symbol)
        if not local and place.name.endswith(file_local("", unit)):
            inside.add(place)
        else:
            places.add(place)
    if not places:
        own = sorted(row.name for row in inside if row.code)
        return (f"only one source file can call this function, so it has to be written as {' or '.join(own[:5])}" if own
                else "the build has no function of this name")
    if not all(row.code for row in places):
        return "this is a variable, not a function"
    if other := sorted({row.name for row in places} - {name}):
        return f"this is another name for {' or '.join(other[:5])}, which the models use instead"
    if name in statics.problems:
        return "the program may be linked without this function, and its address is then null"
    return ""


def _texts(row: ExternalAssumption) -> Iterator[str | None]:
    yield row.lean_expr
    for wording in row.keepers.wordings if row.keepers else ():
        yield wording.lean_expr


def _names(texts: Iterable[str | None]) -> tuple[str, ...]:
    return tuple(sorted({name for text in texts if text for name in function_names(text)}))
