"""Join the independent routes to a program's memory operations into one set of records.

No route is trusted alone. The compiled route sees macros, overloads and types but only for files that were
compiled; the source route sees every file but matches by name; the object code route sees the calls the build
really made, but not their arguments, and not the ones the optimiser removed. Each record names the routes behind
it, and where they contradict each other the record says so and a disagreement row keeps both accounts.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
import hashlib
import json
import re
from typing import Any

from ..owasp_workbench import c_subjects as tags
from . import vocabulary as v
from .allocators import HANDLE
from .object_code import ObjectRoute, ObjectSite
from .sites import FOLLOWED, MEMBER, NO_BODY, NOT_CALLED, UNRESOLVED, UNTRACED, CompiledSites
from .source_route import SourceAllocator, SourceRoute, Wrapper
from .source_route import standard as source_standard
from .source_scan import base

OPERATION_SCHEMA = "appsec-review/memory-operation/1"
WRAPPER_SCHEMA = "appsec-review/memory-wrapper/1"
ALLOCATOR_SCHEMA = "appsec-review/memory-allocator/1"
DISAGREEMENT_SCHEMA = "appsec-review/memory-disagreement/1"
COVERAGE_SCHEMA = "appsec-review/memory-coverage/1"
SUMMARY_SCHEMA = "appsec-review/memory-summary/1"

COMPILED, SOURCE, OBJECT, NAME = "compiled", "source", "object_code", "name"
AGREED, COMPILED_ONLY, SOURCE_ONLY, OBJECT_ONLY, DISAGREE = "agreed", "compiled_only", "source_only", "object_only", "disagree"
CONFIRMED, CANDIDATE, DISPUTED = "confirmed", "candidate", "disputed"
NO_TAG = "no tag today"
LEFT_OUT = "conditional compilation leaves them out, they run only at compile time, or no compiled file uses them"
_SOURCE_KINDS = frozenset({v.CLASS_HEAP, v.ARENA, v.RING, v.ROTATING_BUFFER, v.SLOT_COUNTER, v.POOL, v.FREE_LIST, v.FREE_STACK,
                           v.BLOCK_HEAP, v.GROWABLE_ARENA, v.GROWABLE_SLOT, v.RECYCLER})
_SAME_KIND = ({v.ARENA, v.STACK}, {v.RING, v.ROTATING_BUFFER})  # the source route has one word for both
_LOOKS_LIKE_ALLOCATOR = re.compile(r"(?i)alloc(?!at(?:ed|ion|or))|(?<![a-z])alloc")
_LISTED = frozenset(tags._COPY_CALLS) | frozenset(tags._FORMAT_POSITION) | frozenset(tags._ALLOCATION_POSITION) \
    | frozenset(tags._RELEASE_CALLS) | {"fgets", "gets", "operator new[]", "operator delete", "operator delete[]"}


@dataclass(slots=True)
class TargetFile:
    """One in-scope source file and what compiled evidence exists for it."""

    path: str
    origin: str
    compiled: bool = False  # compiled as a file of its own
    missing: str = ""  # why there is no compiled evidence, when it should have some
    header: bool = False
    disposition: str = ""  # what the target catalogue calls it, such as FIRST_PARTY or TEST


@dataclass(slots=True)
class MemoryRecords:
    """The records of one program: the code that is built and linked together."""

    operations: list[dict[str, Any]] = field(default_factory=list)
    wrappers: list[dict[str, Any]] = field(default_factory=list)
    allocators: list[dict[str, Any]] = field(default_factory=list)
    disagreements: list[dict[str, Any]] = field(default_factory=list)
    coverage: list[dict[str, Any]] = field(default_factory=list)
    gaps: list[dict[str, Any]] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)


def tag(operation: str, name: str) -> str:
    """The tag family that covers an operation today; "" when none does."""
    if operation in {v.COPY, v.MOVE}:
        return tags.COPY_SINK
    if operation == v.STRING:
        return tags.INPUT_ENTRY if name in {"gets", "fgets", "fgetws"} else tags.COPY_SINK
    return {v.FORMAT: tags.FORMAT_SINK, v.ALLOCATE: tags.ALLOCATION_SIZE, v.RESIZE: tags.ALLOCATION_SIZE,
            v.RELEASE: tags.MEMORY_RELEASE}.get(operation, "")


def build(files: Iterable[TargetFile], compiled: CompiledSites | None, source: SourceRoute | None,
          gaps: Iterable[Mapping[str, Any]] = (), program: str = "", objects: ObjectRoute | None = None) -> MemoryRecords:
    return _Join({item.path: item for item in files}, compiled, source, objects, program).run(gaps)


def combine(parts: Iterable[MemoryRecords]) -> MemoryRecords:
    """Put the records of several programs together. Each record keeps its program, so nothing is merged."""
    parts, total = list(parts), MemoryRecords()
    for part in parts:
        for name in ("operations", "wrappers", "allocators", "disagreements", "coverage", "gaps"):
            getattr(total, name).extend(getattr(part, name))
    total.summary = {**summarise(total), "programs": [part.summary for part in parts]}
    return total


def summarise(records: MemoryRecords) -> dict[str, Any]:
    own = [row for row in records.operations if row["origin"] != "vendored"]
    written = [row for row in own if row["written"] != "compiler"]
    disposition = {(row["program"], row["path"]): row["disposition"] or "unknown" for row in records.coverage}

    def count(rows: Iterable[Mapping[str, Any]], key: Callable[[Mapping[str, Any]], Any]) -> dict[str, int]:
        return dict(sorted(Counter(str(key(row)) for row in rows).items()))

    return {
        "schema": SUMMARY_SCHEMA,
        "files": {"in_scope": len(records.coverage), "compiled": count(records.coverage, lambda row: row["compiled"]),
                  "source": count(records.coverage, lambda row: row["source"])},
        "operations": {
            "all": len(records.operations), "project": len(own), "project_written_by_people": len(written),
            "project_added_by_compiler": len(own) - len(written),
            "by_operation": count(written, lambda row: row["operation"]),
            "by_agreement": count(written, lambda row: row["agreement"]["state"]),
            "by_evidence": count(written, lambda row: "+".join(row["evidence"])),
            "by_disposition": count(written, lambda row: disposition.get((row["program"], row["path"]), "not in the catalogue")),
            "by_written": count(own, lambda row: row["written"]),
            "called_name_on_todays_lists": sum(row["name_on_todays_lists"] for row in written),
            "reached_through_wrappers": sum(not row["name_on_todays_lists"] and len(row["chain"]) > 1 for row in written),
            "without_a_tag_today": sum(row["tag"] is None for row in written),
            "one_of_several_possible": sum(row["possible_targets"] > 1 for row in written)},
        "wrappers": {"all": len(records.wrappers), "project": sum(row["origin"] != "vendored" for row in records.wrappers),
                     "project_compiler_made": sum(row["origin"] != "vendored" and row["compiler_made"] for row in records.wrappers),
                     "by_evidence": count(records.wrappers, lambda row: "+".join(row["evidence"]))},
        "allocators": {"by_status": count(records.allocators, lambda row: row["status"]),
                       "confirmed_by_kind": count((row for row in records.allocators if row["status"] == CONFIRMED),
                                                  lambda row: row["kind"])},
        "disagreements": count(records.disagreements, lambda row: row["about"]),
        "gaps": count(records.gaps, lambda row: row["code"]),
    }


class _Join:
    def __init__(self, files: dict[str, TargetFile], compiled: CompiledSites | None, source: SourceRoute | None,
                 objects: ObjectRoute | None, program: str):
        self.files, self.compiled, self.source, self.objects, self.program = files, compiled, source, objects, program
        self.records = MemoryRecords()
        self.compiled_functions = compiled.functions() if compiled else {}
        self.by_path: dict[str, list[int]] = defaultdict(list)
        self.macro_lines: dict[tuple[str, int], str] = {}
        self.made_by_macro: dict[str, list[int]] = defaultdict(list)
        if source:
            for number, function in enumerate(source.functions):
                self.by_path[function.path].append(number)
                if function.macro:
                    self.made_by_macro[function.macro].append(number)
            self.macro_lines = source.macro_lines
        self.expressions = {(path, row[0], row[1]): row for path, rows in (source.expressions if source else {}).items()
                            for row in rows}
        self.names_on_line: dict[tuple[str, int], set[str]] = defaultdict(set)
        for (path, line, _), row in self.expressions.items():
            self.names_on_line[path, line].add(row[3].split("::")[-1] if row[2] == "call" else row[2])
        self.has_compiled = self._functions_with_compiled_evidence()
        self.left_out: dict[str, int] = {}  # compiled file -> functions of it without compiled code
        self.undecided: dict[str, list[dict[str, Any]]] = defaultdict(list)  # reason -> functions named like allocators

    def run(self, gaps: Iterable[Mapping[str, Any]]) -> MemoryRecords:
        self._operations()
        self._wrappers()
        self._object_code()
        self._allocators()
        self._names_without_behaviour()
        self._coverage()
        self._gaps(gaps)
        self._summary()
        return self.records

    # Matching the two routes -------------------------------------------------------------------------

    def _source_function(self, path: str, line: int, name: str) -> int | None:
        """The source function a compiled function came from, directly or through a macro."""
        if self.source is None:
            return None
        wanted = base(name)
        found = [number for number in self.by_path.get(path, ())
                 if self.source.functions[number].line <= line <= self.source.functions[number].end_line
                 and self._same(self.source.functions[number].base, wanted)]
        if found:
            return min(found, key=lambda number: self.source.functions[number].end_line - self.source.functions[number].line)
        macro = self.macro_lines.get((path, line))
        return next((number for number in self.made_by_macro.get(macro or "", ())
                     if self._same(self.source.functions[number].base, wanted)), None)

    @staticmethod
    def _same(first: str, second: str) -> bool:
        return first.replace(" ", "") == second.replace(" ", "")

    def _functions_with_compiled_evidence(self) -> set[int]:
        found = set()
        for path, lines in self.compiled_functions.items():
            for line, names in lines.items():
                for name in names:
                    number = self._source_function(path, line, name)
                    if number is not None:
                        found.add(number)
        return found

    def _enclosing(self, path: str, line: int) -> int | None:
        if self.source is None:
            return None
        found = [number for number in self.by_path.get(path, ())
                 if self.source.functions[number].line <= line <= self.source.functions[number].end_line]
        return min(found, key=lambda number: self.source.functions[number].end_line - self.source.functions[number].line,
                   default=None)

    def _origin(self, path: str) -> str:
        return self.files[path].origin if path in self.files else "unknown"

    # Operations --------------------------------------------------------------------------------------

    def _operations(self) -> None:
        from_source = self._source_operations()
        seen: dict[tuple[str, int, int], list[dict[str, Any]]] = defaultdict(list)
        for row in self.compiled.rows() if self.compiled else ():
            place = (row["path"], row["line"], row["column"])
            record = self._compiled_operation(row, from_source.get(place))
            seen[place].append(record)
            self.records.operations.append(record)
        for place, account in sorted(from_source.items()):
            records = seen.get(place, ())
            if any(record["operation"] == account["operation"] for record in records):
                continue
            reason, contradicts = self._why_only_source(place, account, bool(records))
            if records and contradicts:
                for record in records:
                    record["agreement"] = {"state": DISAGREE, "reason": f"the source route reads it as {account['operation']}"}
                self._disagree("operation", place, account["function"], reason, [
                    {"route": COMPILED, "says": ", ".join(sorted({f"{r['operation']} through {r['underlying']}" for r in records}))},
                    {"route": SOURCE, "says": f"{account['operation']} through {account['chain'][-1]}"}])
                continue
            record = self._source_operation(place, account, reason, contradicts)
            self.records.operations.append(record)
            if contradicts:
                self._disagree("operation", place, account["function"], reason, [
                    {"route": COMPILED, "says": "no memory operation at this call"},
                    {"route": SOURCE, "says": f"{account['operation']} through {' -> '.join(account['chain'])}"}])
        self.records.operations.sort(key=_place)

    def _source_operations(self) -> dict[tuple[str, int, int], dict[str, Any]]:
        found: dict[tuple[str, int, int], dict[str, Any]] = {}
        if self.source is None:
            return found
        for call in self.source.calls():
            function = self.source.functions[call.function]
            texts = self.expressions.get((function.path, call.line, call.column), (0, 0, "", "", ()))[4]
            found[function.path, call.line, call.column] = {
                "function": function.name, "operation": call.meaning.operation, "callee": call.name, "chain": list(call.chain),
                "roles": [{"role": role, "argument": position, **({"value": texts[position]} if position < len(texts) else {})}
                          for position, role in call.meaning.roles],
                "macro": function.macro}
        for place, row in self.expressions.items():
            kind = row[2]
            if place in found or kind not in {"new", "new[]", "delete", "delete[]"}:
                continue
            number = self._enclosing(place[0], place[1])
            released = kind.startswith("delete")
            found[place] = {
                "function": self.source.functions[number].name if number is not None else "", "callee": kind, "macro": "",
                "operation": v.RELEASE if released else v.ALLOCATE, "chain": [f"operator {kind}"],
                "roles": [{"role": v.RELEASED, "argument": 0, "value": row[4][0] if row[4] else ""}] if released else []}
        return found

    def _compiled_operation(self, row: Mapping[str, Any], account: Mapping[str, Any] | None) -> dict[str, Any]:
        first, *others = row["variants"]
        allocator = row["allocator"]
        record = {
            "schema": OPERATION_SCHEMA, "program": self.program, "path": row["path"], "line": row["line"], "column": row["column"],
            "function": first["functions"][0], "origin": row["origin"], "operation": row["operation"],
            "callee": first["callee"], "underlying": row["underlying"], "chain": first["chain"], "roles": first["roles"],
            "allocator": allocator, "allocator_kind": self._kind(allocator), "release_family": row["family"],
            "always_new_memory": first["fresh"] if row["operation"] in {v.ALLOCATE, v.RESIZE} else None,
            "owned_by_library_object": row["library_owned"], "reached": row["reached"],
            "possible_targets": row["possible_targets"], "written": self._written(row),
            "evidence": [COMPILED], "compiled_copies": sum(variant["units"] for variant in row["variants"]),
            "compiled_unit": first["unit"], "object_unit": "",
            **_tagging(row["operation"], row["underlying"], first["callee"]),
        }
        if others:
            record["variants"] = [{"compiler_made" if key == "generated" else key: value for key, value in variant.items()} for variant in others]
            record["also_in"] = sorted({name for variant in row["variants"] for name in variant["functions"]} - {record["function"]})
        if account is not None and account["operation"] == row["operation"]:
            record["evidence"].append(SOURCE)
            record["agreement"] = {"state": AGREED, "reason": ""}
        else:
            record["agreement"] = {"state": COMPILED_ONLY, "reason": self._why_only_compiled(record, account)}
        record["id"] = self._identity("mo", record["path"], record["line"], record["column"], record["operation"], record["underlying"],
                                 allocator)
        return record

    def _kind(self, allocator: str) -> str:
        return allocator.split(":", 1)[0]

    def _written(self, row: Mapping[str, Any]) -> str:
        """Whether a person wrote this operation, a macro did, or the compiler made it, for example from a structure assignment."""
        if row["variants"][0]["generated"]:
            return "compiler"
        path, line = row["path"], row["line"]
        if self.source is None or path not in self.source.expressions:
            return "unknown"
        expression = self.expressions.get((path, line, row["column"]))
        if expression is not None:
            name = expression[3].split("::")[-1]
            if name in self.source.macro_uses:
                return "macro"
            known = source_standard(name)
            if not row["lowered"] or (known is not None and known.operation == row["operation"]):
                return "source"
        if (path, line) in self.macro_lines and (not row["lowered"] or self._in_macro(path, line, row["operation"])):
            return "macro"
        if row["lowered"] or row["in_deleting_destructor"]:
            return "compiler"
        return "unknown" if path in self.source.partly_read else "compiler"

    def _in_macro(self, path: str, line: int, operation: str) -> bool:
        """Whether the text of the macro used at a line calls a standard function that does this."""
        called = {call[0] for number in self.made_by_macro.get(self.macro_lines[(path, line)], ())
                  for call in self.source.functions[number].facts["calls"]}
        return any(known.operation == operation for name in called if (known := source_standard(name)) is not None)

    def _why_only_compiled(self, record: Mapping[str, Any], account: Mapping[str, Any] | None) -> str:
        if account is not None:
            return f"the source route records only {account['operation']} here"
        if self.source is None:
            return "the source route did not run"
        path = record["path"]
        if path not in self.source.expressions:
            return "the source route did not read this file"
        return {"compiler": "the compiler added this operation", "macro": "the call is inside a macro",
                "unknown": "the source parser could not read all of this file"}.get(
                    record["written"], "the source route cannot follow this call by name")

    def _why_only_source(self, place: tuple[str, int, int], account: Mapping[str, Any], other: bool) -> tuple[str, bool]:
        """(reason, whether the compiled evidence contradicts the source route)"""
        if other and self.compiled is not None:
            reason, contradicts = self._along(place, account)
            return ("the two routes read a different operation at this call" if contradicts else reason), contradicts
        if self.compiled is None:
            return "there is no compiled evidence", False
        state = self.compiled.calls.get(place)
        if state == FOLLOWED:
            return self._along(place, account)
        if state == UNRESOLVED:
            return "the compiled evidence does not show what this call reaches", False
        if state is not None:
            return "the compiled evidence has no body for the called function", False
        if account["macro"]:
            return "the call is in a macro body, which compiled code places where the macro is used", False
        number = self._enclosing(place[0], place[1])
        if number is None or number not in self.has_compiled:
            return "there is no compiled evidence for this function", False
        return "the compiled function has no call here, so it is probably conditional code that was not built", False

    def _along(self, place: tuple[str, int, int], account: Mapping[str, Any]) -> tuple[str, bool]:
        """Compare the chain of names the source route followed with the compiled calls."""
        outcome, name = self.compiled.follow(place, account["operation"], [item.removeprefix("::") for item in account["chain"]])
        if outcome == MEMBER:
            return "the compiled code does this to memory that a member of the argument points to, not to the argument", False
        if outcome == UNTRACED:
            return "the compiled code does this, but its route could not trace the memory back to an argument", False
        if outcome == NO_BODY:
            return f"the compiled evidence has no body for {name}, further along the chain", False
        if outcome == NOT_CALLED:
            chain = account["chain"]
            position = next((at for at, item in enumerate(chain) if item.removeprefix("::") == name), 0)
            caller = chain[position - 1] if position else ""
            places = self._places(caller, name) if caller else []
            if places and not any(item in self.compiled.calls for item in places):
                return f"the compiled {caller} has no call to {name}, so it is probably conditional code that was not built", False
            if places and not any(self.compiled.in_function(item, caller) for item in places):
                return f"the call to {name} is in a lambda inside {caller}, which compiled code treats as a separate function", False
            return f"the compiled code calls a different function than {name} here", True
        return "the compiled call does this, but not to memory passed as an argument", True

    def _places(self, caller: str, name: str) -> list[tuple[str, int, int]]:
        """Where the source calls ``name`` inside ``caller``."""
        return [(self.source.functions[number].path, row[2], row[3])
                for number in self.source.named(caller) for row in self.source.functions[number].facts["calls"] if row[0] == name]

    def _source_operation(self, place: tuple[str, int, int], account: Mapping[str, Any], reason: str, contradicts: bool) -> dict[str, Any]:
        path, line, column = place
        last = account["chain"][-1].removeprefix("::")
        name = {"delete": "operator delete", "new": "operator new"}.get(last, last)
        known = source_standard(name)
        underlying = known.name if known else name
        return {
            "schema": OPERATION_SCHEMA, "program": self.program, "path": path, "line": line, "column": column, "function": account["function"],
            "origin": self._origin(path), "operation": account["operation"], "callee": account["callee"],
            "underlying": underlying, "chain": account["chain"], "roles": account["roles"], "allocator": "", "allocator_kind": "",
            "release_family": known.family if known else "", "always_new_memory": None, "owned_by_library_object": False,
            "reached": "matched by name", "possible_targets": 1, "written": "macro" if account["macro"] else "source",
            "evidence": [SOURCE], "compiled_copies": 0, "compiled_unit": "", "object_unit": "",
            **_tagging(account["operation"], underlying, account["callee"]),
            "agreement": {"state": DISAGREE if contradicts else SOURCE_ONLY, "reason": reason},
            "id": self._identity("mo", path, line, column, account["operation"], underlying, ""),
        }

    # Wrappers ----------------------------------------------------------------------------------------

    def _wrappers(self) -> None:
        matched: set[int] = set()
        for row in self.compiled.wrappers() if self.compiled else ():
            agrees = False
            for place in (row, *row["also_defined_at"]):
                number = self._source_function(place["path"], place["line"], row["function"])
                other = self.source.wrappers.get(number) if self.source and number is not None else None
                same = other is not None and other.meaning.operation == row["operation"] and not row["compiler_made"]
                if same or (other is not None and row["operation"] == v.STRING):
                    matched.add(number)
                agrees = agrees or same
            self.records.wrappers.append({
                "schema": WRAPPER_SCHEMA, "program": self.program, "id": self._identity(
                    "mw", row["symbol"], row["operation"], row["underlying"], row["allocator"], row["compiler_made"],
                    *([role["role"], role["argument"], role.get("through")] for role in row["roles"] if role["argument"] is not None)),
                **row, "evidence": [COMPILED, *([SOURCE] if agrees else [])]})
        for number, wrapper in sorted(self.source.wrappers.items()) if self.source else ():
            if number in matched:
                continue
            function = self.source.functions[number]
            operation = wrapper.meaning.operation
            seen = number in self.has_compiled
            others = sorted({row["operation"] for row in self.records.wrappers
                             if row["path"] == function.path and function.line <= row["line"] <= function.end_line
                             and COMPILED in row["evidence"]}) if seen else []
            reason, contradicts = self._why_only_source_wrapper(number, wrapper) if seen else (
                "there is no compiled evidence for this function", False)
            self.records.wrappers.append({
                "schema": WRAPPER_SCHEMA, "program": self.program, "id": self._identity("mw", function.path, function.line, function.name, operation),
                "function": function.name, "symbol": "", "path": function.path, "line": function.line,
                "origin": self._origin(function.path), "operation": operation, "underlying": wrapper.chain[-1], "family": "",
                "allocator": "", "chain": [function.name, *wrapper.chain],
                "roles": [{"role": role, "argument": position, "through": "matched by name"} for position, role in wrapper.meaning.roles],
                "passes_through": None, "size_from_caller": None,
                "returns_memory": "return value" if operation in {v.ALLOCATE, v.RESIZE} else "", "always_new": None, "possible_targets": 1,
                "bodies": 1, "also_defined_at": [], "chain_cut_short": False, "compiler_made": False, "unit": "", "evidence": [SOURCE], "disputed": contradicts, "why_source_only": reason})
            if contradicts:
                self._disagree("wrapper", (function.path, function.line, 0), function.name, reason, [
                    {"route": COMPILED, "says": ", ".join(others) or "not a wrapper"},
                    {"route": SOURCE, "says": f"{operation} through {' -> '.join(wrapper.chain)}"}])
        self.records.wrappers.sort(key=lambda row: (row["path"], row["line"], row["function"], row["operation"], row["id"]))

    def _why_only_source_wrapper(self, number: int, wrapper: Wrapper) -> tuple[str, bool]:
        function = self.source.functions[number]
        places = [(function.path, row[2], row[3]) for row in function.facts["calls"] if row[0] == wrapper.callee]
        if wrapper.callee == "delete":
            places = [place for place, row in self.expressions.items() if place[0] == function.path
                      and function.line <= place[1] <= function.end_line and row[2].startswith("delete")]
        account = {"operation": wrapper.meaning.operation, "chain": wrapper.chain, "macro": function.macro}
        answers = [self._why_only_source(place, account, False) for place in places]
        return next((answer for answer in answers if not answer[1]), answers[0] if answers else (
            "the compiled function does not pass its arguments on to such an operation", True))

    # Object code -------------------------------------------------------------------------------------

    def _object_code(self) -> None:
        """Confirm operations with the machine code, and add the calls only the machine code shows."""
        if self.objects is None:
            return
        meanings: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for row in self.records.wrappers:
            if row["symbol"]:
                meanings[row["symbol"]].append(row)
        here: dict[tuple[str, int], list[dict[str, Any]]] = defaultdict(list)
        for record in self.records.operations:
            here[record["path"], record["line"]].append(record)
        added: dict[str, dict[str, Any]] = {}
        for site in self.objects.sites:
            standard = v.standard(site.symbol)
            found = [{"operation": standard.operation, "underlying": v.unchecked(standard.name), "family": standard.family,
                      "chain": [v.unchecked(standard.name)], "function": v.unchecked(standard.name), "allocator": ""}] \
                if standard else meanings.get(site.symbol, ())
            for meaning in found:
                same = [record for record in here[site.path, site.line] if record["operation"] == meaning["operation"]]
                exact = [record for record in same if record["column"] == site.column]
                if not same and (site.path in self.files or site.path in self.compiled_functions):
                    record = self._object_operation(site, meaning)
                    added.setdefault(record["id"], record)
                for record in exact or (same if len(same) == 1 else ()):
                    if OBJECT in record["evidence"]:
                        continue
                    record["evidence"].append(OBJECT)
                    record["object_unit"] = site.units[0]
                    # A wrapper's symbol says which function is called; only a standard one also says what it does.
                    if record["agreement"]["state"] == SOURCE_ONLY or standard and record["agreement"]["state"] == COMPILED_ONLY:
                        record["agreement"] = {"state": AGREED, "reason": ""}
        self.records.operations += added.values()
        self.records.operations.sort(key=_place)

    def _object_operation(self, site: ObjectSite, meaning: Mapping[str, Any]) -> dict[str, Any]:
        number = self._enclosing(site.path, site.line)
        callee = meaning["function"]
        names = self.names_on_line.get((site.path, site.line), frozenset())
        if base(callee).removeprefix("operator ") in names:
            written = "source"
        elif self.source and names & self.source.macro_uses.keys():
            written = "macro"
        else:  # unoptimised code of the same function has no such call here, so the optimiser or a library put it here
            written = "compiler" if number in self.has_compiled else "unknown"
        return {
            "schema": OPERATION_SCHEMA, "program": self.program, "path": site.path, "line": site.line, "column": site.column,
            "function": self.source.functions[number].name if number is not None else "", "origin": site.origin,
            "operation": meaning["operation"], "callee": callee, "underlying": meaning["underlying"], "chain": meaning["chain"],
            "roles": [], "allocator": meaning["allocator"], "allocator_kind": self._kind(meaning["allocator"]),
            "release_family": meaning["family"], "always_new_memory": None, "owned_by_library_object": False,
            "reached": "direct call", "possible_targets": 1, "written": written, "evidence": [OBJECT], "compiled_copies": 0,
            "compiled_unit": "", "object_unit": site.units[0], **_tagging(meaning["operation"], meaning["underlying"], callee),
            "agreement": {"state": OBJECT_ONLY, "reason": "only the machine code shows this call; it does not show the arguments, and an optimiser can "
                          "make a fill or copy from ordinary assignments"},
            "id": self._identity("mo", site.path, site.line, site.column, meaning["operation"], meaning["underlying"], meaning["allocator"]),
        }

    # Allocators --------------------------------------------------------------------------------------

    def _allocators(self) -> None:
        by_function: dict[int, list[dict[str, Any]]] = defaultdict(list)
        for row in self.compiled.allocators() if self.compiled else ():
            record = {"schema": ALLOCATOR_SCHEMA, "program": self.program, **row, "evidence": [COMPILED], "agreement": {"state": COMPILED_ONLY, "reason": ""}}
            for function in row["functions"]["allocate"]:
                number = self._source_function(function["path"], function["line"], function["function"])
                if number is not None and record not in by_function[number]:
                    by_function[number].append(record)
            self.records.allocators.append(record)
        for item in self.source.allocators if self.source else ():
            records = by_function.get(item.function, ())
            for record in records:  # a template can have several compiled instances
                self._same_allocator(record, item)
            if not records:
                self._source_allocator(item)
        for number, records in by_function.items():
            for record in records:
                if record["kind"] == v.HEAP_WRAPPER and number in self.source.wrappers and SOURCE not in record["evidence"]:
                    record["evidence"].append(SOURCE)
                    record["agreement"] = {"state": AGREED, "reason": ""}
        for record in self.records.allocators:
            if record["agreement"]["state"] == COMPILED_ONLY and not record["agreement"]["reason"]:
                record["agreement"]["reason"] = self._why_only_compiled_allocator(record)
        used = Counter(row["allocator"] for row in self.records.operations if row["allocator"])
        for record in self.records.allocators:
            record["operations"] = used.get(record["id"], 0)
        self.records.allocators.sort(key=lambda row: row["id"])

    def _same_allocator(self, record: dict[str, Any], item: SourceAllocator) -> None:
        if SOURCE not in record["evidence"]:
            record["evidence"].append(SOURCE)
        if item.kind == record["kind"] or any({item.kind, record["kind"]} <= group for group in _SAME_KIND):
            if record["agreement"]["state"] != DISAGREE:
                record["agreement"] = {"state": AGREED, "reason": ""}
            return
        if record["agreement"]["state"] == AGREED:
            return
        function = self.source.functions[item.function]
        reason = f"the source route reads it as {item.kind}; the compiled kind is kept because it sees types and macros"
        record["agreement"] = {"state": DISAGREE, "reason": reason}
        self._disagree("allocator", (function.path, function.line, 0), function.name, reason,
                       [{"route": COMPILED, "says": record["kind"]}, {"route": SOURCE, "says": item.kind}], record["id"])

    def _source_allocator(self, item: SourceAllocator) -> None:
        function = self.source.functions[item.function]
        checked = item.function in self.has_compiled
        why = self._rejection(function.path, function.line, function.end_line) if checked else ""
        reason = (why or "the compiled function shows no such behaviour") if checked else "there is no compiled evidence for this function"
        name = f"{item.kind}:{function.name}"
        taken = {record["id"] for record in self.records.allocators}
        identity, number = f"{name}@source", 1
        while identity in taken:
            number += 1
            identity = f"{name}@source#{number}"

        def describe(position: int) -> dict[str, Any]:
            known = self.source.functions[position]
            return {"function": known.name, "symbol": "", "path": known.path, "line": known.line, "origin": self._origin(known.path),
                    "unit": ""}

        ends = [end for end in v.KINDS[item.kind].ends if end not in {v.INDIVIDUAL, v.RELEASE_ALL}]
        ends += [v.INDIVIDUAL] if any(how == v.RELEASE for _, how in item.release) else []
        ends += [v.RELEASE_ALL] if any(how == v.RESET for _, how in item.release) else []
        self.records.allocators.append({
            "schema": ALLOCATOR_SCHEMA, "program": self.program, "id": identity, "kind": item.kind, "meaning": v.KINDS[item.kind].meaning,
            "status": DISPUTED if checked else CANDIDATE, "owner": function.owner, "hands_out": item.hands_out,
            "functions": {"allocate": [describe(item.function)],
                          "release": [describe(position) for position, how in item.release if how == v.RELEASE],
                          "release_all": [describe(position) for position, how in item.release if how == v.RESET],
                          "rewind": [], "reclaim": [], "initialise": [], "calls_release_all": []},
            "lifetime_ends": ends, "released_by_standard": ["operator delete"] if item.kind == v.CLASS_HEAP else [],
            "state": {"place": item.state} if item.state else {}, "backing": [{"from": "unknown", "name": ""}],
            "reasons": ["the source text matches the pattern of this kind"], "doubts": [*item.doubts, *([reason] if checked else [])],
            "evidence": [SOURCE], "agreement": {"state": DISAGREE if checked else SOURCE_ONLY, "reason": reason}})
        if checked:
            self._disagree("allocator", (function.path, function.line, 0), function.name, reason, [
                {"route": COMPILED, "says": "not an allocator"}, {"route": SOURCE, "says": item.kind}], identity)

    def _rejection(self, path: str, line: int, end_line: int) -> str:
        return next((row["why_not"] for row in self.compiled.rejected()
                     if row["path"] == path and line <= row["line"] <= end_line), "") if self.compiled else ""

    def _why_only_compiled_allocator(self, record: Mapping[str, Any]) -> str:
        if self.source is None:
            return "the source route did not run"
        if record["kind"] not in _SOURCE_KINDS:
            return "the source route does not look for this kind"
        paths = {function["path"] for function in record["functions"]["allocate"]}
        if paths - set(self.source.expressions):
            return "the source route did not read this file"
        if paths & set(self.source.partly_read):
            return "the source parser could not read all of this file"
        return "the source text does not match the pattern of this kind"

    def _names_without_behaviour(self) -> None:
        """A third, weak route: a name that promises an allocator where no route saw one."""
        known = {(function["path"], function["line"]) for record in self.records.allocators for part in record["functions"].values()
                 for function in part}
        known |= {(row["path"], row["line"]) for row in self.records.wrappers}
        named: dict[tuple[str, int], tuple[str, bool]] = {}
        undecided = self.undecided
        for number, function in enumerate(self.source.functions if self.source else ()):
            if _promises_allocator(function.base) and function.line and number not in self.source.hands_out:
                named[function.path, function.name_line] = (function.name, number in self.has_compiled)
        for path, lines in self.compiled_functions.items():
            for line, names in lines.items():
                for name in names:
                    if _promises_allocator(base(name)):
                        named[path, line] = (name, True)
        for (path, line), (name, checked) in sorted(named.items()):
            number = self._source_function(path, line, name)
            lines = {line, *((self.source.functions[number].line,) if number is not None else ())}
            if any((path, item) in known for item in lines) or (number is not None and number in self.source.hands_out):
                continue
            missing = self.compiled.undecided(path, line) if checked and self.compiled else []
            if missing or not checked:
                undecided["it calls functions that have no body in the compiled evidence" if missing
                          else "there is no compiled evidence for it"].append(
                    {"function": name, "path": path, "line": line, **({"calls": missing[:8]} if missing else {})})
                continue
            self._disagree("allocator", (path, line, 0), name, "the name suggests an allocator but no route recognises its behaviour", [
                {"route": NAME, "says": "allocator"}, {"route": COMPILED, "says": "no allocation behaviour found"},
                {"route": SOURCE, "says": "no allocation behaviour found" if number is not None else "function not seen"}])

    # Coverage, gaps and totals -----------------------------------------------------------------------

    def _coverage(self) -> None:
        unread = {path: (status, reason) for path, status, reason in self.source.unread} if self.source else {}
        for path in sorted(self.files):
            item = self.files[path]
            functions = []
            for number in self.by_path.get(path, ()):
                function = self.source.functions[number]
                functions.append({"function": function.name, "line": function.line, "end_line": function.end_line,
                                  "compiled": number in self.has_compiled, "source": True})
            lines = sorted((line, names) for line, names in self.compiled_functions.get(path, {}).items())
            for line, names in lines:
                for name in names:
                    number = self._source_function(path, line, name)
                    if number is None or self.source.functions[number].path != path:  # no source body here, or a macro makes it
                        functions.append({"function": name, "line": line, "end_line": None, "compiled": True, "source": False})
            read = "read" if self.source and path in self.source.expressions else "not read"
            if read == "read" and path in self.source.partly_read:
                read = "partly read"
            left_out = [entry for entry in functions if not entry["compiled"]]
            if functions:
                compiled = "no" if len(left_out) == len(functions) else "in part" if left_out else "yes"
            else:
                compiled = "yes" if item.compiled else "nothing to compile" if item.header and read == "read" else "no"
            row = {"schema": COVERAGE_SCHEMA, "program": self.program, "path": path, "origin": item.origin, "disposition": item.disposition,
                   "compiled": compiled,
                   "source": read, "functions": sorted(functions, key=lambda entry: (entry["line"], entry["function"]))}
            if left_out and (item.compiled or compiled == "in part"):
                row["why_not_compiled"] = LEFT_OUT
                self.left_out[path] = len(left_out)
            elif item.missing and compiled == "no":
                row["why_not_compiled"] = item.missing
            if path in unread:
                row["why_not_read"] = ": ".join(part for part in unread[path] if part)
            self.records.coverage.append(row)

    def _gap(self, code: str, message: str, **detail: Any) -> None:
        self.records.gaps.append({"code": code, "message": message, "program": self.program, **detail})

    def _gaps(self, given: Iterable[Mapping[str, Any]]) -> None:
        self.records.gaps += [{"program": self.program, **gap} for gap in given]
        missing: dict[str, list[str]] = defaultdict(list)
        for item in self.files.values():
            if not item.compiled and not item.header:
                missing[item.missing or "no compiled evidence was produced for it"].append(item.path)
        for reason, paths in sorted(missing.items()):
            self._gap("memory_file_without_compiled_evidence",
                      f"No compiled evidence for {len(paths)} source file(s): {reason}. Only the source route covers them.",
                      paths=sorted(paths))
        if self.left_out:
            self._gap("memory_function_without_compiled_evidence",
                      f"{sum(self.left_out.values())} functions in {len(self.left_out)} compiled files have no compiled code: {LEFT_OUT}. "
                      "Only the source route covers them.", functions_by_path=dict(sorted(self.left_out.items())))
        headers = sorted(item.path for item in self.files.values()
                         if item.header and not self.compiled_functions.get(item.path) and self.by_path.get(item.path))
        if headers:
            self._gap("memory_header_without_compiled_evidence",
                      f"No compiled file uses any function defined in these headers ({len(headers)}).", paths=headers)
        if self.source is None:
            self._gap("memory_source_route_missing", "The source route did not run, so nothing checks the compiled route.")
        else:
            for path, status, reason in self.source.unread:
                self._gap("memory_source_file_not_read", f"The source route could not read {path}: {reason or status}.", paths=[path])
            if self.source.partly_read:
                self._gap("memory_source_file_partly_read",
                          f"The source parser could not place part of {len(self.source.partly_read)} files, so calls there may be missed.",
                          paths=sorted(self.source.partly_read))
            if self.source.ambiguous:
                self._gap("memory_source_name_ambiguous",
                          "Functions share these names but do different things, so the source route does not follow them: "
                          + ", ".join(self.source.ambiguous) + ".")
        numbered = sorted(row["id"] for row in self.records.allocators if row["status"] == CONFIRMED and row["hands_out"] == HANDLE)
        if numbered:
            self._gap("memory_slot_number_uses_not_followed",
                      f"{len(numbered)} allocators hand out slot numbers, not pointers. The calls that take and return their slots are not "
                      "recorded as operations.", allocators=numbered)
        for reason, sites in sorted(self.undecided.items()):
            self._gap("memory_allocator_undecided",
                      f"{len(sites)} functions are named like allocators and could not be decided: {reason}.", sites=sites)
        self._object_gaps()
        if self.compiled is None:
            self._gap("memory_compiled_route_missing", "There is no compiled evidence, so allocators are candidates only.")
            return
        unresolved = self.compiled.unresolved()
        for reason, count in sorted(Counter(row["reason"] for row in unresolved).items()):
            self._gap("memory_indirect_call_unresolved", f"Calls that cannot be followed ({count}): {reason}.",
                      sites=[f"{row['path']}:{row['line']}" for row in unresolved if row["reason"] == reason])
        program, analysis = self.compiled.program, self.compiled.analysis
        for unit, symbol, reason in program.failures:
            self._gap("memory_compiled_body_not_read", f"The reader could not read {symbol or 'the whole file'} in {unit}: {reason}.")
        shared = program.shared_names()
        if shared:
            self._gap("memory_class_name_shared", f"{len(shared)} names belong to several different classes in this build, for example one in "
                      "a client and one in a server. Calls on them can reach the functions of each: " + ", ".join(shared) + ".")
        if program.unsupported:
            self._gap("memory_compiled_construct_unsupported", "Some compiled constructs are not modelled: "
                      + ", ".join(f"{name} ({count})" for name, count in sorted(Counter(program.unsupported).items())) + ".")
        if self.compiled.effects.truncated:
            self._gap("memory_wrapper_chain_cut_short", f"{len(self.compiled.effects.truncated)} wrapper chains are longer than the limit.")
        if not analysis.settled:
            self._gap("memory_analysis_not_settled", f"The allocator analysis was still changing after {analysis.rounds} rounds.")

    def _object_gaps(self) -> None:
        if self.objects is None or not self.objects.read:
            self._gap("memory_object_code_route_missing", "No object file could be read, so nothing checks the other routes against the real build.")
        reasons: dict[str, list[str]] = defaultdict(list)
        for path, reason in self.objects.unread if self.objects else ():
            reasons[reason].append(path)
        for reason, paths in sorted(reasons.items()):
            self._gap("memory_object_file_not_read", f"The object files of {len(paths)} source files could not be read: {reason}.", paths=sorted(paths))
        sites = [f"{row['path']}:{row['line']}" for row in self.records.operations
                 if row["evidence"] == [OBJECT] and row["written"] != "compiler"]
        if sites:
            self._gap("memory_operation_arguments_unknown",
                      f"{len(sites)} memory calls appear only in the machine code, so their arguments are unknown.", sites=sites)

    def _summary(self) -> None:
        compiled = self.compiled
        self.records.summary = {
            **summarise(self.records), "program": self.program,
            "rejected_lookalikes": compiled.rejected() if compiled else [],
            "object_code": {"files_read": len(self.objects.read), "calls_placed": len(self.objects.sites),
                            "calls_without_a_line": self.objects.unplaced} if self.objects else {},
            "library_managed_operations": dict(sorted(compiled.library_managed.items())) if compiled else {},
        }

    def _identity(self, prefix: str, *parts: Any) -> str:
        return _identity(prefix, self.program, *parts)

    def _disagree(self, about: str, place: tuple[str, int, int], function: str, reason: str, accounts: list[dict[str, str]],
                  allocator: str = "") -> None:
        path, line, column = place
        self.records.disagreements.append({
            "schema": DISAGREEMENT_SCHEMA, "program": self.program, "id": self._identity("md", about, path, line, column, function, reason), "about": about,
            "path": path, "line": line, "column": column, "function": function, "origin": self._origin(path), "reason": reason,
            "accounts": accounts, **({"allocator": allocator} if allocator else {})})


def _place(row: Mapping[str, Any]) -> tuple[Any, ...]:
    return row["path"], row["line"], row["column"], row["operation"], row["id"]


def _promises_allocator(name: str) -> bool:
    return bool(_LOOKS_LIKE_ALLOCATOR.search(re.sub(r"<.*", "", name, flags=re.S)))


def _tagging(operation: str, underlying: str, callee: str) -> dict[str, Any]:
    family = tag(operation, underlying)
    return {"tag": family or None, "tag_note": "" if family else NO_TAG,
            "name_on_todays_lists": callee.removeprefix("std::") in _LISTED or callee in {"new[]", "delete", "delete[]"}}


def _identity(prefix: str, *parts: Any) -> str:
    return f"{prefix}-{hashlib.sha256(json.dumps(parts, separators=(',', ':')).encode()).hexdigest()[:20]}"
