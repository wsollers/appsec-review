"""Seeds for whole reported data flows.

A path finding's own location is where the data ends up. Seeding only that location leaves the
functions where the data enters, and those it passes through, outside a shallow neighborhood, so the
export can neither see the source nor follow the flow. These helpers seed the flow itself: where it
starts, where it ends, and enough places between for the exported neighborhoods to join up. A flow gets
all of those places or none, because a flow that breaks off cannot be followed.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from appsec_review.indexing.store import ShardSet
from appsec_review.retrieval.observations import (
    SEVERITY_ORDER, normalize_reported_severity, rule_of, scanner_of,
)

from .ledger import (
    MAX_SOURCES_PER_SEED, Seed, SeedScope, SeedSource, _scope_paths, _target_path,
    _verify_extra_observation_shards,
)
from .selection import Span, _interleave, selection_order

FLOW_STEP_TIER = "flow_step"
_LOWEST_FLOW_RANK = SEVERITY_ORDER["high"]
# One flow cannot use more places than this, however many steps it has. Each place also exports the
# callers and callees around it, so evenly spread places still join up along a long flow.
MAX_FLOW_PLACES = 8
# Steps this close together in one file are taken to lie in the same function, or in a direct neighbor.
_NEARBY_LINES = 20

# What CodeQL queries call outside input, wherever it stands in the result message.
_OUTSIDE_MESSAGE = re.compile(
    r"\buser[- ](?:input|provided|supplied|controlled)\b|\buntrusted\b|\bread by\b|\breceived (?:by|from)\b", re.I)
# Plainer words count only in the linked text ``[text](id)``, which names the source. ``external`` alone
# is how the C++ library describes sources that come from its model files, such as Windows file reads.
_LINK = re.compile(r"\[([^\[\]]*)\]\(\d+\)")
_OUTSIDE_SOURCE = re.compile(
    r"^external$|\bcommand[- ]line\b|\benvironment variable|\bwindows registry\b"
    r"|\b(?:network|remote|socket|stdin|standard input)\b", re.I)
# The source step itself: a call that brings data in, or the program's arguments.
_OUTSIDE_STEP = re.compile(
    r"^\**(?:argv|(?:call to )?(?:"
    r"recv|recvfrom|recvmsg|WSARecv(?:From|Ex)?|read|pread|readv|fread|fgets|fgetws|gets|getchar|fgetc|getline"
    r"|scanf|fscanf|msgrcv|mq_receive|getenv|secure_getenv|_?wgetenv|(?:Nt|Zw)?ReadFile(?:Ex)?"
    r"|MapViewOfFile\w*|InternetReadFile(?:Ex[AW])?|WinHttp(?:ReadData|QueryHeaders)(?:Ex)?"
    r"|HttpReceive\w+|GetCommandLine[AW]|GetEnvironment(?:Variable|Strings)[AW]|RegQueryValue(?:Ex)?[AW]"
    r"|RegGetValue[AW])(?: output argument)?)$")
# Weaknesses that exist only because input from outside is trusted: injection, path control, unsafe
# deserialization, request forgery, sizes taken from input. Memory-safety weaknesses are not listed;
# their flows often start at an allocation or a cast.
_OUTSIDE_CWES = frozenset({
    22, 23, 36, 73, 74, 77, 78, 79, 88, 89, 90, 91, 94, 95, 113, 117, 470, 502, 601, 611, 643, 789, 918, 943,
})
_CWE_TAG = re.compile(r"\bcwe-0*(\d+)$", re.I)


@dataclass(frozen=True, slots=True)
class ReportedFlow:
    """The steps of one reported flow that lie in a scope, first to last.

    ``source`` names the finding; the flow's data starts at ``steps[0]``.
    """

    steps: tuple[Span, ...]
    source: SeedSource
    rank: int
    from_outside: bool = False


def _span(location: object) -> Span | None:
    if not isinstance(location, Mapping):
        return None
    path, start, end = _target_path(location.get("path")), location.get("start_line"), location.get("end_line")
    if path is None or type(start) is not int or start < 1:
        return None
    return path, start, end if type(end) is int and end >= start else start


def _first_flow(payload: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """The first of a finding's alternative flows; the others end at the same place."""
    steps = [step for step in payload.get("flows") or () if isinstance(step, Mapping)]
    if not steps:
        return []
    first = (steps[0].get("code_flow"), steps[0].get("thread_flow"))
    return [step for step in steps if (step.get("code_flow"), step.get("thread_flow")) == first]


def starts_outside(payload: Mapping[str, Any]) -> bool:
    """Whether a path finding's data comes from outside the program.

    Network, files, other processes, the environment, the registry and the command line all count. Any
    one of the result message, the source step and the rule's CWE tags is enough.
    """
    message = str(payload.get("message") or "")
    if _OUTSIDE_MESSAGE.search(message) or any(_OUTSIDE_SOURCE.search(text) for text in _LINK.findall(message)):
        return True
    steps = _first_flow(payload)
    if steps and _OUTSIDE_STEP.match(str(steps[0].get("message") or "")):
        return True
    rule = payload.get("rule")
    properties = rule.get("properties") if isinstance(rule, Mapping) else None
    tags = properties.get("tags") if isinstance(properties, Mapping) else None
    found = (_CWE_TAG.search(tag) for tag in (tags if isinstance(tags, (list, tuple)) else ())
             if isinstance(tag, str))
    return any(match is not None and int(match[1]) in _OUTSIDE_CWES for match in found)


def reported_flows(run_root: Path, shards: Sequence[Mapping[str, Any]],
                   scopes: Sequence[SeedScope]) -> dict[str, tuple[ReportedFlow, ...]]:
    """High and critical path findings of ``shards``, by scope and without repeats of the same steps."""
    verified = _verify_extra_observation_shards(run_root, shards)
    by_path = _scope_paths(scopes)
    found: dict[str, dict[tuple[str, tuple[Span, ...]], ReportedFlow]] = {}
    if verified:
        store = ShardSet(run_root, verified)
        for entity in store.entities(store.shards, kinds=("tool_observation",)):
            payload = entity["payload"] if isinstance(entity["payload"], Mapping) else {}
            spans = [span for step in _first_flow(payload) if (span := _span(step.get("location"))) is not None]
            if not spans:
                continue
            severity = normalize_reported_severity(payload)["value"]
            rank = SEVERITY_ORDER.get(severity, len(SEVERITY_ORDER))
            if rank > _LOWEST_FLOW_RANK:
                continue
            source = SeedSource(scanner_of(payload), rule_of(payload), severity, str(entity["identity"]),
                                "current_observation", FLOW_STEP_TIER)
            from_outside = starts_outside(payload)
            steps: dict[str, list[Span]] = {}
            for path, start, end in spans:
                for scope_id, relative in by_path.get(path, ()):
                    mapped = steps.setdefault(scope_id, [])
                    if mapped[-1:] != [(relative, start, end)]:
                        mapped.append((relative, start, end))
            for scope_id, mapped in steps.items():
                flow = ReportedFlow(tuple(mapped), source, rank, from_outside)
                key = (source.rule, flow.steps)
                known = found.setdefault(scope_id, {}).get(key)
                if known is None or source.key() < known.source.key():
                    found[scope_id][key] = flow
    return {scope_id: tuple(flows[key] for key in sorted(flows)) for scope_id, flows in sorted(found.items())}


def _nearby(step: Span, other: Span) -> bool:
    return step[0] == other[0] and abs(step[1] - other[1]) <= _NEARBY_LINES


def flow_places(steps: Sequence[Span]) -> tuple[Span, ...]:
    """The steps that let a depth-1 neighborhood follow a flow: its source, its sink and the way between.

    Results do not say which function a step is in, so a step counts as a change of function when it is in
    another file than, or well away from, every place already taken.
    """
    source, sink = steps[0], steps[-1]
    between: list[Span] = []
    for step in steps[1:-1]:
        if not any(_nearby(step, taken) for taken in (source, sink, *between)):
            between.append(step)
    room = MAX_FLOW_PLACES - 2
    if len(between) > room:
        between = [between[(2 * index + 1) * len(between) // (2 * room)] for index in range(room)]
    return tuple(dict.fromkeys((source, sink, *between)))


def _by_severity(flows: Iterable[ReportedFlow], path_tier: Callable[[str], int]) -> list[ReportedFlow]:
    """First-party flows first, then severity; flows of equal standing take turns between rules."""
    levels: dict[tuple[int, int], dict[str, list[ReportedFlow]]] = {}
    for flow in flows:
        level = (path_tier(flow.steps[-1][0]), flow.rank)
        levels.setdefault(level, {}).setdefault(flow.source.rule, []).append(flow)
    ordered: list[ReportedFlow] = []
    for level in sorted(levels):
        ordered += _interleave([
            selection_order(sorted(levels[level][rule], key=lambda flow: flow.steps),
                            span=lambda flow: flow.steps[-1], priority=lambda _flow: 0)
            for rule in sorted(levels[level])])
    return ordered


def _by_source(flows: Iterable[ReportedFlow], path_tier: Callable[[str], int]) -> list[ReportedFlow]:
    """First-party flows first, then one flow of every distinct source before a second flow of any."""
    tiers: dict[int, dict[Span, list[ReportedFlow]]] = {}
    for flow in _by_severity(flows, path_tier):
        tiers.setdefault(path_tier(flow.steps[-1][0]), {}).setdefault(flow.steps[0], []).append(flow)
    ordered: list[ReportedFlow] = []
    for tier in sorted(tiers):
        ordered += _interleave(selection_order(tiers[tier].values(), span=lambda group: group[0].steps[0],
                                               priority=lambda group: group[0].rank))
    return ordered


def select_flow_seeds(flows: Iterable[ReportedFlow], *, limit: int,
                      path_tier: Callable[[str], int]) -> tuple[Seed, ...]:
    """Places of as many flows as fit in ``limit`` distinct locations.

    Half the places are reserved for flows that start outside the program, distinct sources first, so
    severe flows that start inside it cannot crowd them out. All flows then share what is left by
    severity, and any places still free go to the remaining steps of the flows already chosen.
    """
    known = list(flows)
    chosen: set[Span] = set()
    placed: dict[int, ReportedFlow] = {}

    def place(ordered: Iterable[ReportedFlow], bound: int) -> None:
        for flow in ordered:
            places = chosen.union(flow_places(flow.steps))
            if id(flow) not in placed and len(places) <= bound:
                chosen.update(places)
                placed[id(flow)] = flow

    place(_by_source((flow for flow in known if flow.from_outside), path_tier), (limit + 1) // 2)
    place(_by_severity(known, path_tier), limit)
    used: dict[Span, list[ReportedFlow]] = {}
    for flow in placed.values():
        for step in dict.fromkeys(flow.steps):
            if step in chosen or len(chosen) < limit:
                chosen.add(step)
                used.setdefault(step, []).append(flow)
    return tuple(
        Seed(*span, tuple(sorted({flow.source for flow in crossing}, key=SeedSource.key)[:MAX_SOURCES_PER_SEED]),
             min(flow.rank for flow in crossing))
        for span, crossing in sorted(used.items()))


def merge_sources(seed: Seed, other: Seed) -> Seed:
    """``seed`` with the sources of ``other`` at the same location; one source per observation."""
    sources = {source.observation_id: source for source in (*other.sources, *seed.sources)}
    return Seed(*seed.key, tuple(sorted(sources.values(), key=SeedSource.key)[:MAX_SOURCES_PER_SEED]),
                min(seed.rank, other.rank))
