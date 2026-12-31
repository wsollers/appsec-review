"""The programs of the build that a contract does not list, and what in them uses its functions.

A contract lists the programs that it speaks for. Its exclusions name the others, often with the reason that they do
not use the described code. That was true for the build it was written for, so every run looks again.

Nothing is decided with the answer. The call graph has this code like any other, so the statement check asks about
each direct caller, and a decision that rests on callers is made again when one is added.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping
from typing import Any

from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.identity import source_of_unit, symbol_key
from appsec_review.lean.determination.inventory import CallGraph
from appsec_review.lean.extract.inventory import Program

SHOWN = 5


def unlisted_programs(contract: ComponentContract, program: Program, graph: CallGraph,
                      programs_of: Mapping[str, tuple[str, ...]]) -> dict[str, Any] | None:
    """None if the contract lists no program. ``programs_of`` has the programs that each compiled unit can be part of.

    ``units_without_program`` counts the units for which the build has no record of that. They are not searched.
    """
    if not contract.programs:
        return None
    mains = {row.main_path for row in contract.programs}
    listed = {name for unit, digests in program.digests.items()
              if source_of_unit(unit) in mains and "main" in digests.m.defines for name in programs_of.get(unit, ())}
    apart = {unit for unit in program.digests if programs_of.get(unit) and listed.isdisjoint(programs_of[unit])}
    wanted = {symbol_key(row.linkage_name, row.unit): row.function_id for row in contract.functions}
    units: dict[str, set[str]] = defaultdict(set)
    for (unit, _), name in program.keys.items():
        units[name].add(unit)

    def use(found: set[str], used: set[str], **where: Any) -> dict[str, Any]:
        return {**where, "programs": sorted({name for unit in found for name in programs_of[unit]}),
                "functions": sorted(wanted[name] for name in used)}

    uses = []
    for name, key in sorted(program.by_key.items()):
        if units[name] <= apart and (used := wanted.keys() & set(program.callees(key))):
            row = graph.rows[name]
            uses.append(use(units[name], used, name=row.qualified_name or row.linkage_name,
                            source_path=row.source_path, start_line=row.start_line))
    # A table or another variable can have the address of a function. A copy in a listed program is known there.
    known = {symbol for unit in program.digests.keys() - apart for symbol in program.digests[unit].global_addresses}
    for unit in sorted(apart):
        named = {program.keys[key] for symbol in program.digests[unit].global_addresses - known
                 for key in program.resolve(unit, symbol)}
        if used := wanted.keys() & named:
            uses.append(use({unit}, used, name=None, source_path=source_of_unit(unit), start_line=None))
    return {"programs": sorted({name for rows in programs_of.values() for name in rows} - listed),
            "units_without_program": sum(not programs_of.get(unit) for unit in program.digests), "uses": uses}


def unlisted_use(found: Mapping[str, Any] | None) -> str | None:
    """What to tell the reader of a run, or None if there is no such use."""
    if not found or not found["uses"]:
        return None
    rows = []
    for row in found["uses"][:SHOWN]:
        place = row["source_path"] or "no known file"
        place += f":{row['start_line']}" if row["start_line"] else ""
        rows.append(f"{row['name'] or 'a variable'} ({place}, in {', '.join(row['programs'])}) uses "
                    f"{', '.join(row['functions'])}")
    more = len(found["uses"]) - SHOWN
    return (f"code that is only in programs which the contract does not list uses its functions: {'; '.join(rows)}"
            f"{f'; and {more} more' if more > 0 else ''}. No decision with this contract is about these programs")
