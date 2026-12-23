"""What stays open about the functions that a contract names for a pointer.

A list can fall short in two ways that nothing else reports. A function that the pointer can hold may be
missing from it, which only the check of the assumption can find. Or the model cannot run a listed function,
so whatever depends on the call stays undecided.
"""
from __future__ import annotations

from collections.abc import Iterator

from appsec_review.lean.compare.pointees import MANAGER, Pointees, subprogram
from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.expressions import function_names
from appsec_review.lean.determination.inventory import CallGraph
from appsec_review.lean.determination.vocabulary import AssumptionKind
from appsec_review.lean.extract.callbacks import named
from appsec_review.lean.extract.indirect import leads_to
from appsec_review.lean.extract.inventory import Program
from appsec_review.lean.extract.library import Library
from appsec_review.lean.extract.manifest import assumption_name, component_library

SHOWN = 5


def doubts(contract: ComponentContract, program: Program, graph: CallGraph) -> list[str]:
    """One text for each function that the model cannot run and for each list that leaves functions out."""
    names = named(contract)
    if not names:
        return []
    look = _Lookup(component_library(contract, program, graph), program, graph)
    described = {row.assumption_id for row in contract.assumptions}
    out = [f"calls to {look.label(name)} through a pointer stay undecided, because {why}"
           for name in names if (why := look.cannot_run(name, described))]
    return [*out, *look.left_out(contract)]


class _Lookup:
    def __init__(self, library: Library, program: Program, graph: CallGraph) -> None:
        self.library, self.program, self.graph = library, program, graph
        self.pointees = Pointees(library)
        self._types: dict[str, str] = {}

    def cannot_run(self, name: str, described: set[str]) -> str:
        target = self.library.targets[name]
        if not target.signature:
            return "its arguments are not fixed or cannot be read"
        entry = leads_to(self.library, name, target)
        if entry is not None:
            return f"it is a function {entry.why}" if entry.why else ""
        outside = assumption_name(name)
        return "" if outside in described else f"the model has no code for it and the contract does not describe it with {outside}"

    def left_out(self, contract: ComponentContract) -> Iterator[str]:
        for row in contract.assumptions:
            # An invariant is proved, and the proof fails when a function is missing from it.
            if row.kind is not AssumptionKind.CALLER_OBLIGATION:
                continue
            texts = [row.lean_expr, *(item.lean_expr for function in contract.functions for item in function.preconditions
                                      if row.assumption_id in item.assumption_ids)]
            listed = {name for text in texts if text for name in function_names(text)}
            # Every std::function has a manager of the same type. The function that it calls has the type of the call.
            wanted = {self.type_of(name) for name in listed if not MANAGER.fullmatch(name.partition("@")[0])} - {""}
            if not wanted:
                continue
            missing = sorted(self.label(name) for name in self.pointees.taken - listed if self.type_of(name) in wanted)
            if missing:
                more = f" and {len(missing) - SHOWN} more" if len(missing) > SHOWN else ""
                yield (f"{row.assumption_id} lists the functions a pointer can hold. {len(missing)} other functions of the same "
                       f"type whose address the program uses are not on the list: {', '.join(missing[:SHOWN])}{more}")

    def type_of(self, name: str) -> str:
        """The C++ type of a function that the build defines with debug information, or nothing."""
        if name not in self._types:
            self._types[name] = ""
            if definitions := self.library.targets[name].definitions:
                unit, symbol = definitions[0]
                record = subprogram(self.library.project.units[unit].module, symbol)
                self._types[name] = self.pointees.type_text(unit, record.get("type")) if record else ""
        return self._types[name]

    def label(self, name: str) -> str:
        """How a reader knows the function: its name in the source and its place, or its symbol."""
        definitions = self.library.targets[name].definitions
        if not definitions:
            return _short(name)
        row = self.graph.rows[self.program.keys[definitions[0]]]
        return f"{_short(row.qualified_name)} ({row.source_path}:{row.start_line})" if row.source_path else _short(row.qualified_name)


def _short(text: str) -> str:
    return text if len(text) <= 90 else f"{text[:87]}..."
