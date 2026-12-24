"""The variables that a contract names although no model has to use them.

``in_variable(p, variable(X))`` says that a pointer leads into X, and ``keeps variable(X)`` that a described call
leaves X as it is. A name that nothing in the build has would make such a condition false for every caller, without
anybody noticing. So each name is looked up here, and the manifest lists it with the size of the variable.
"""

from __future__ import annotations

from collections.abc import Callable

from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.model import ModelVariable

from .statics import Statics, Storage, file_local


def named_variables(contract: ComponentContract, statics: Statics,
                    row: Callable[[Storage], ModelVariable]) -> tuple[ModelVariable, ...]:
    """The manifest rows. Raises ``ValueError`` for a name that does not mean one variable that can change."""
    rows = []
    for name in contract.variable_names:
        found = storage(statics, name)
        if isinstance(found, str):
            raise ValueError(f"variable({name}) in the contract cannot be used: {found}")
        rows.append(row(found))
    return tuple(rows)


def storage(statics: Statics, name: str) -> Storage | str:
    """The variable that the models of this build would call ``name``, or why there is none."""
    home, symbol = statics.home(name)
    local = symbol != name
    places, inside = set(), set()
    for unit in filter(None, [home]) if local else sorted(statics.units):
        module = statics.units[unit].module
        target = module.resolve(symbol)
        if target in module.defines or target in module.declares:
            return "this is a function, not a variable"
        if module.global_var(target) is None:
            continue
        place = statics.place(unit, symbol).name
        (inside if not local and place.endswith(file_local("", unit)) else places).add(place)
    if not places:
        return (f"only one source file can use this variable, so it has to be written as {' or '.join(sorted(inside)[:5])}"
                if inside else "the build has no variable of this name")
    if other := sorted(places - {name}):
        return f"this is another name for {' or '.join(other[:5])}, which the models use instead"
    if name in statics.problems:
        return str(statics.problems[name])
    found = statics.known[name]
    if not isinstance(found, Storage) or found.constant:
        return "it is a constant, so not_in_variable(p) already holds for a pointer into it"
    if found.thread_local:
        return "every thread has its own, so the name does not say which one a pointer leads into"
    if not found.defined:
        return "no source file of the build defines it, so nothing shows what can change it"
    return found
