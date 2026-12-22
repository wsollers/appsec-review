"""Finding the code a claim was about in a later snapshot of the target.

A claim is said to be about removed code only when nothing suggests the code still exists under
another name or place. Any doubt is reported as unknown, which leaves the claim undecided.
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, replace

from .claims import Claim
from .identity import SourceLocation
from .inventory import CallGraph, FunctionFingerprint
from .result import RemovalEvidence
from .vocabulary import ClaimGap, TraceStatus


def functions_at(place: SourceLocation, graph: CallGraph) -> set[str]:
    """Every compiled definition at a location, including each instantiation of a template."""
    if place.start_line is None:
        return {row.key for row in graph.inventory.functions if place.function is not None
                and row.source_path == place.path and row.qualified_name == place.function}
    last = place.end_line or place.start_line
    return {row.key for row in graph.inventory.functions if row.source_path == place.path
            and row.start_line <= last and place.start_line <= row.end_line}


@dataclass(frozen=True, slots=True)
class Trace:
    status: TraceStatus
    key: str | None
    reason: str


def _same_code(left: FunctionFingerprint, right: FunctionFingerprint) -> bool:
    return left.representation_sha256 == right.representation_sha256 or (
        left.source_text_sha256 is not None and left.source_text_sha256 == right.source_text_sha256)


def trace_function(key: str, old: CallGraph, new: CallGraph) -> Trace:
    """Where one function of the old snapshot is in the new one."""
    if key in new.rows:
        return Trace(TraceStatus.PRESENT, key, "a function with the same linkage name is compiled")
    before = old.rows[key]
    if old.inventory.normalization != new.inventory.normalization:
        return Trace(TraceStatus.UNKNOWN, None, "the two inventories were fingerprinted by different rules")
    added = [row for item, row in new.rows.items() if item not in old.rows]
    named = [row for row in added if row.qualified_name == before.qualified_name]
    matches = named or [row for row in added if _same_code(before, row)]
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


def _relocated(place: SourceLocation, before: FunctionFingerprint, after: FunctionFingerprint) -> SourceLocation:
    """Shift the lines when the function's text is unchanged, otherwise name the whole function."""
    if (place.start_line is not None and before.source_text_sha256 is not None
            and before.source_text_sha256 == after.source_text_sha256
            and before.start_line <= place.start_line and (place.end_line or place.start_line) <= before.end_line):
        shift = after.start_line - before.start_line
        return replace(place, path=after.source_path, start_line=place.start_line + shift,
                       end_line=None if place.end_line is None else place.end_line + shift,
                       function=place.function if place.function is None else after.qualified_name)
    return SourceLocation(after.source_path, function=after.qualified_name)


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
        traces = [(key, trace_function(key, old, new)) for key in keys]
        for key, trace in traces:
            if trace.status is TraceStatus.UNKNOWN:
                return unknown(f"{key}: {trace.reason}")
        kept = [(key, trace.key) for key, trace in traces if trace.key is not None]
        if not kept:
            removed.update(keys)
            continue
        moved = moved or any(trace.status is TraceStatus.MOVED for _, trace in traces)
        for key, target in kept:
            found.add(target)
            places[_relocated(place, old.rows[key], new.rows[target])] = None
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
