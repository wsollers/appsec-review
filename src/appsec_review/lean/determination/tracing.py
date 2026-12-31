"""Finding the code a claim was about in a later snapshot of the target.

A claim is said to be about removed code only when nothing suggests the code still exists under
another name or place. Any doubt is reported as unknown, which leaves the claim undecided.
"""
from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, replace

from .claims import Claim
from .identity import SourceLocation
from .inventory import CallGraph, FunctionFingerprint
from .result import RemovalEvidence
from .vocabulary import ClaimGap, TraceStatus

#: How the names of functions begin that the compiler makes without any code of the target in them: the end of the
#: program after an exception that nothing may catch, and the access to a variable of a thread.
_HELPERS = ("__clang_call_terminate", "_ZTW")
#: The same for functions around code of the target that the debug information describes: the start and the end of
#: variables.
_DESCRIBED = ("__cxx_global_var_init", "__cxx_global_array_dtor", "_GLOBAL__", "__tls_init")


def _last_line(place: SourceLocation) -> int | None:
    return place.end_line or place.start_line


def _on_lines(place: SourceLocation, graph: CallGraph) -> list[FunctionFingerprint]:
    first, last = place.start_line, _last_line(place)
    if first is None or last is None:
        return []
    return [row for row in graph.inventory.functions
            if row.in_target and row.source_path == place.path and row.start_line is not None
            and row.end_line is not None and row.start_line <= last and first <= row.end_line]


def _containing(place: SourceLocation, graph: CallGraph) -> list[FunctionFingerprint]:
    """The functions that have code written at a location outside their own lines."""
    first, last = place.start_line, _last_line(place)
    if first is None or last is None:
        return []
    return [row for row in graph.inventory.functions if any(
        code.source_path == place.path and code.start_line <= last and first <= code.end_line
        for code in row.code_elsewhere)]


def functions_at(place: SourceLocation, graph: CallGraph) -> set[str]:
    """Every compiled definition with target code at a location, including each instantiation of a template.

    At the initial value of a member these are the constructors that store it, and at a default
    argument also the callers that leave the argument out.
    A function the location names is included even when its lines do not match, because the claim
    may be about either. One without lines can be found only by name.
    """
    rows = [*_on_lines(place, graph), *_containing(place, graph)]
    elsewhere = place.function is not None and all(row.qualified_name != place.function for row in rows)
    named = [row for row in graph.inventory.functions
             if row.in_target and place.function is not None and row.qualified_name == place.function
             and row.source_path in (place.path, None) and (elsewhere or row.start_line is None)]
    return {row.key for row in (*rows, *named)}


def _may_hide_code(place: SourceLocation, graph: CallGraph) -> list[FunctionFingerprint]:
    """The compiler-generated functions that could run code of a location without a word about it.

    The debug information places the code of a function that it describes, and an inventory lists those lines.
    A line between them may still hold a constant that the function uses. An inventory without any such lines
    may be older than that list, so its functions say nothing.
    """
    first, last = place.start_line, _last_line(place)
    rows = [row for row in graph.inventory.functions if row.in_target and row.start_line is None
            and row.source_path in (place.path, None) and not row.linkage_name.startswith(_HELPERS)]
    if first is None or last is None or not rows or not any(row.code_elsewhere for row in graph.inventory.functions):
        return rows
    found = []
    for row in rows:
        lines = [code for code in row.code_elsewhere if code.source_path == place.path]
        described = row.qualified_name != row.linkage_name or row.linkage_name.startswith(_DESCRIBED)
        if not described or lines and (min(code.start_line for code in lines) <= last
                                       and first <= max(code.end_line for code in lines)):
            found.append(row)
    return found


def _plain(name: str) -> str:
    """A function's name without what reports often leave out: template arguments, parameters, ``(anonymous namespace)``."""
    name = re.sub(r"\((lambda|(?:unnamed|anonymous) (?!namespace)\w+)\)", r"\1", name.replace("(anonymous namespace)::", ""))
    operator = re.search(r"(?:^|::)operator(?:\(\)|(?=\W)[^(]*)", name)
    start, end = operator.span() if operator else (len(name), len(name))
    before, last = name[:start], name[start:end]
    while (shorter := re.sub(r"<[^<>]*>", "", before)) != before:
        before = shorter
    return (before + last if operator else before.partition("(")[0]).strip()


def _is_called(row: FunctionFingerprint, name: str) -> bool:
    return bool(name) and f"::{_plain(row.qualified_name)}".endswith(f"::{name}")


def why_unclear(place: SourceLocation, graph: CallGraph) -> str | None:
    """Why ``functions_at`` may miss the function that a location is about, or None if nothing suggests that.

    Lines inside one function that spans several lines are taken to be about it. Fewer lines are easily
    those of a neighbour. So a location that names a function has to name one that is there, and a function
    that the compiler generated must not possibly hold the same code.
    """
    first, last = place.start_line, _last_line(place)
    if first is None or last is None:
        return None
    keys = functions_at(place, graph)
    rows = [graph.rows[key] for key in keys]
    if not rows or place.function is not None and any(row.qualified_name == place.function for row in rows):
        return None
    hidden = [row for row in _may_hide_code(place, graph) if row.key not in keys]
    for row in _on_lines(place, graph):
        assert row.start_line is not None and row.end_line is not None
        if row.start_line <= first and last <= row.end_line and row.start_line < row.end_line:
            hidden = [item for item in hidden
                      if item.qualified_name.startswith((f"{row.qualified_name}::", f"{row.qualified_name}("))]
            break
    else:
        if place.function is not None and not any(_is_called(row, _plain(place.function)) for row in rows):
            return f"no compiled function there is called {place.function}"
    return "it may run as part of a function that the compiler generated" if hidden else None


@dataclass(frozen=True, slots=True)
class Trace:
    status: TraceStatus
    key: str | None
    reason: str


_OUTSIDE = "the same function may now be compiled from outside the target"


def _same_code(left: FunctionFingerprint, right: FunctionFingerprint) -> bool:
    return left.representation_sha256 == right.representation_sha256 or (
        left.source_text_sha256 is not None and left.source_text_sha256 == right.source_text_sha256)


def trace_function(key: str, old: CallGraph, new: CallGraph) -> Trace:
    """Where one function of the old snapshot is in the new one."""
    if key in new.rows and not new.rows[key].in_target:
        return Trace(TraceStatus.UNKNOWN, None, _OUTSIDE)
    if key in new.rows:
        return Trace(TraceStatus.PRESENT, key, "a function with the same linkage name is compiled")
    before = old.rows[key]
    if old.inventory.normalization != new.inventory.normalization:
        return Trace(TraceStatus.UNKNOWN, None, "the two inventories were fingerprinted by different rules")
    added = [row for item, row in new.rows.items() if item not in old.rows]
    named = [row for row in added if row.qualified_name == before.qualified_name]
    matches = named or [row for row in added if _same_code(before, row)]
    if any(not row.in_target for row in matches):
        return Trace(TraceStatus.UNKNOWN, None, _OUTSIDE)
    if len(matches) == 1:
        return Trace(TraceStatus.MOVED, matches[0].key,
                     "one new function has the same " + ("qualified name" if named else "code"))
    if matches:
        return Trace(TraceStatus.UNKNOWN, None, f"{len(matches)} new functions could be the same one")
    if new.inventory.incomplete_units:
        return Trace(TraceStatus.UNKNOWN, None, "part of the new snapshot could not be compiled")
    return Trace(TraceStatus.REMOVED, None, "no function has its name or its code")


@dataclass(frozen=True, slots=True)
class FollowedClaim:
    """A claim restated for a later snapshot. ``functions`` are the keys it names there.

    For removed code they are the keys it had, and the locations stay those of the old snapshot.
    """

    claim: Claim
    status: TraceStatus
    functions: tuple[str, ...]
    reason: str


def _shifted(place: SourceLocation, before: FunctionFingerprint, after: FunctionFingerprint) -> SourceLocation | None:
    """The same lines in the new snapshot, when they are inside a function whose text is unchanged."""
    last = _last_line(place)
    if (place.start_line is None or last is None or before.source_text_sha256 is None
            or before.source_text_sha256 != after.source_text_sha256
            or before.start_line is None or before.end_line is None or after.start_line is None
            or not before.start_line <= place.start_line <= last <= before.end_line):
        return None
    shift = after.start_line - before.start_line
    return replace(place, path=after.source_path or place.path, start_line=place.start_line + shift,
                   end_line=None if place.end_line is None else place.end_line + shift)


def _relocated(place: SourceLocation,
               pairs: list[tuple[FunctionFingerprint, FunctionFingerprint]]) -> list[SourceLocation]:
    """Shift the lines when an unchanged function encloses them, otherwise name each whole function.

    Lines can also touch functions inside the enclosing one, such as a lambda. Those move with it.
    """
    names = {before.qualified_name: after.qualified_name for before, after in pairs}
    shifted = [found for before, after in pairs if (found := _shifted(place, before, after))]
    if shifted:
        return [replace(row, function=names.get(row.function, row.function) if row.function else None)
                for row in shifted]
    return [SourceLocation(after.source_path or place.path, function=after.qualified_name) for _, after in pairs]


def follow_claim(claim: Claim, old: CallGraph, new: CallGraph) -> FollowedClaim:
    """Restate a claim for the new snapshot. ``old`` is the last snapshot that had its code."""
    snapshot = new.inventory.snapshot
    gone = replace(claim, snapshot=snapshot).with_gaps(ClaimGap.LOCATION_NOT_IN_SNAPSHOT)

    def unknown(reason: str) -> FollowedClaim:
        return FollowedClaim(gone, TraceStatus.UNKNOWN, (), reason)

    places: dict[SourceLocation, None] = {}
    found: set[str] = set()
    removed: set[str] = set()
    moved = False
    for place in claim.locations:
        keys = sorted(functions_at(place, old))
        if not keys:
            return unknown(f"no compiled function was at {place.path}:{place.start_line or place.function}")
        if (why := why_unclear(place, old)) is not None:
            return unknown(f"{place.path}:{place.start_line}: {why}")
        traces = [(key, trace_function(key, old, new)) for key in keys]
        for key, trace in traces:
            if trace.status is TraceStatus.UNKNOWN:
                return unknown(f"{key}: {trace.reason}")
        kept = [(key, trace.key) for key, trace in traces if trace.key is not None]
        if not kept:
            removed.update(keys)
            continue
        moved = moved or any(trace.status is TraceStatus.MOVED for _, trace in traces)
        found.update(target for _, target in kept)
        places.update(dict.fromkeys(_relocated(place, [(old.rows[key], new.rows[target]) for key, target in kept])))
    if removed and found:
        return unknown("only part of the claimed code still exists")
    if removed:
        return FollowedClaim(gone, TraceStatus.REMOVED, tuple(sorted(removed)), "none of the claimed code exists")
    if not found:
        return unknown("the claim names no location")
    here = replace(claim, snapshot=snapshot, locations=tuple(places)).with_gaps()
    return FollowedClaim(here, TraceStatus.MOVED if moved else TraceStatus.PRESENT, tuple(sorted(found)),
                         "every claimed location was found")


def removal_neighbours(functions: Iterable[str], old: CallGraph,
                       new: CallGraph) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Callers that survived a removal, and the new functions they call instead.

    The removed behaviour may continue in either, so both are reported with the result.
    """
    callers = {key for item in functions for key in old.callers(item) if key in new.rows}
    called = {key for item in callers for key in new.rows[item].callees if key not in old.rows}
    return tuple(sorted(callers)), tuple(sorted(called))


def removal_evidence(followed: FollowedClaim, old: CallGraph, new: CallGraph, *, definitions_in_source: int,
                     search_log_sha256: str) -> RemovalEvidence:
    callers, successors = removal_neighbours(followed.functions, old, new)
    return RemovalEvidence(old.inventory.ref, new.inventory.ref, followed.functions, callers, successors,
                           definitions_in_source, search_log_sha256)
