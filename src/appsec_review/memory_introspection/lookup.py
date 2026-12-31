"""Answer "what does this line do to memory?" from the published records, for a finding or a proof about it.

Given a path and a line, :meth:`MemoryLookup.at` returns the operations there with their argument roles, the chain
of calls down to the standard function, and the allocator the memory comes from or goes back to. No record is not
the same as no operation, so every answer also says what was covered at that place.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping
from pathlib import PurePosixPath
from typing import Any

FOUND, NOTHING_FOUND, NOT_COVERED = "found", "nothing_found", "not_covered"
SCHEMA = "appsec-review/memory-lookup/1"


class MemoryLookup:
    def __init__(self, operations: Iterable[Mapping[str, Any]], wrappers: Iterable[Mapping[str, Any]],
                 allocators: Iterable[Mapping[str, Any]], disagreements: Iterable[Mapping[str, Any]],
                 coverage: Iterable[Mapping[str, Any]]):
        self._operations = _by_path(operations)
        self._wrappers = _by_path({**row, **place} for row in wrappers for place in ({}, *row["also_defined_at"]))
        self._disagreements = _by_path(disagreements)
        self._coverage = _by_path(coverage)
        self.allocators = {(str(row["program"]), str(row["id"])): row for row in allocators}  # an id is unique in its program
        self._allocator_functions: dict[str, list[tuple[int, str, str, str]]] = defaultdict(list)
        for (program, identity), row in self.allocators.items():
            for part, functions in row["functions"].items():
                for function in functions:
                    self._allocator_functions[function["path"]].append((function["line"], part, program, identity))

    def at(self, path: str, line: int, end_line: int | None = None) -> dict[str, Any]:
        """Everything recorded for a line, or for a range of lines when ``end_line`` is given."""
        path = PurePosixPath(path).as_posix()
        last = max(line, end_line or line)

        def inside(rows: Iterable[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
            return [row for row in rows if line <= row["line"] <= last]

        operations = inside(self._operations.get(path, ()))
        functions = self._functions(path, line, last)
        starts = {row["line"] for row in functions} | set(range(line, last + 1))
        wrappers = [row for row in self._wrappers.get(path, ()) if row["line"] in starts]
        parts = [{"program": program, "allocator": identity, "part": part} for start, part, program, identity in
                 sorted(self._allocator_functions.get(path, ())) if start in starts]
        named = {(row["program"], row["allocator"]) for row in (*operations, *wrappers, *parts) if row["allocator"]}
        named |= {(row["program"], role["object"]["allocator"]) for row in operations for role in row["roles"]
                  if role.get("object", {}).get("allocator")}
        covered, why = self._covered(path, functions, {route for row in operations for route in row["evidence"]})
        state = FOUND if operations else NOTHING_FOUND if covered else NOT_COVERED
        return {
            "schema": SCHEMA, "path": path, "line": line, "end_line": last, "state": state, "coverage": why,
            "functions": functions, "operations": operations, "wrappers": wrappers, "allocator_functions": parts,
            "allocators": [self.allocators[identity] for identity in sorted(named) if identity in self.allocators],
            "disagreements": inside(self._disagreements.get(path, ())),
        }

    def _functions(self, path: str, line: int, last: int) -> list[Mapping[str, Any]]:
        """Functions whose body overlaps these lines, when the source route knows where they end."""
        return [row for file in self._coverage.get(path, ()) for row in file["functions"]
                if (row["end_line"] is None and line <= row["line"] <= last)
                or (row["end_line"] is not None and row["line"] <= last and line <= row["end_line"])]

    def _covered(self, path: str, functions: list[Mapping[str, Any]], evidence: set[str]) -> tuple[bool, str]:
        """(whether an answer of "nothing" would mean something here, what the evidence is)"""
        rows = self._coverage.get(path)
        if not rows:
            return False, "this file is not among the C and C++ files the job read"
        if "compiled" in evidence or (functions and all(item["compiled"] for item in functions)):
            source = "source" in evidence or (functions and all(item["source"] for item in functions))
            return True, "compiled and source evidence" if source else "compiled evidence"
        row = max(rows, key=lambda item: (item["compiled"] == "yes", item["source"] == "read"))
        if row["compiled"] in {"yes", "in part"} and not functions:
            return True, "this file has compiled evidence, but no function is recorded at this place"
        if row["source"] == "read":
            return True, "source evidence only: names were matched, with no types, macros or compiled code to confirm them"
        if row["source"] == "partly read" and functions:
            return True, "source evidence only, in a file the parser could not read completely"
        reasons = [row.get("why_not_compiled") or "it has no compiled evidence here", row.get("why_not_read", "")]
        if row["source"] == "partly read":
            reasons.append("the source parser could not read all of this file")
        return False, "; ".join(reason for reason in reasons if reason)


def _by_path(rows: Iterable[Mapping[str, Any]]) -> dict[str, list[Mapping[str, Any]]]:
    found: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for row in rows:
        found[str(row["path"])].append(row)
    return found
