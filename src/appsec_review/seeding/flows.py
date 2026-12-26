"""Seeds for whole reported data flows.

A path finding's own location is where the data ends up. Seeding only that location leaves the
functions where the data enters, and those it passes through, outside a shallow neighborhood, so the
export can neither see the source nor follow the flow. These helpers seed every step of a reported
flow instead. Whole flows are taken or left: a flow with a missing step cannot be followed.
"""

from __future__ import annotations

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


@dataclass(frozen=True, slots=True)
class ReportedFlow:
    """The steps of one reported flow that lie in a scope, first to last."""

    steps: tuple[Span, ...]
    source: SeedSource
    rank: int


def _span(location: object) -> Span | None:
    if not isinstance(location, Mapping):
        return None
    path, start, end = _target_path(location.get("path")), location.get("start_line"), location.get("end_line")
    if path is None or type(start) is not int or start < 1:
        return None
    return path, start, end if type(end) is int and end >= start else start


def _first_flow(payload: Mapping[str, Any]) -> list[Span]:
    """The first of a finding's alternative flows; the others end at the same place."""
    steps = [step for step in payload.get("flows") or () if isinstance(step, Mapping)]
    if not steps:
        return []
    first = (steps[0].get("code_flow"), steps[0].get("thread_flow"))
    spans = (_span(step.get("location")) for step in steps
             if (step.get("code_flow"), step.get("thread_flow")) == first)
    return [span for span in spans if span is not None]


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
            spans = _first_flow(payload)
            if not spans:
                continue
            severity = normalize_reported_severity(payload)["value"]
            rank = SEVERITY_ORDER.get(severity, len(SEVERITY_ORDER))
            if rank > _LOWEST_FLOW_RANK:
                continue
            source = SeedSource(scanner_of(payload), rule_of(payload), severity, str(entity["identity"]),
                                "current_observation", FLOW_STEP_TIER)
            steps: dict[str, dict[Span, None]] = {}
            for path, start, end in spans:
                for scope_id, relative in by_path.get(path, ()):
                    steps.setdefault(scope_id, {})[(relative, start, end)] = None
            for scope_id, mapped in steps.items():
                flow = ReportedFlow(tuple(mapped), source, rank)
                key = (source.rule, flow.steps)
                known = found.setdefault(scope_id, {}).get(key)
                if known is None or source.key() < known.source.key():
                    found[scope_id][key] = flow
    return {scope_id: tuple(flows[key] for key in sorted(flows)) for scope_id, flows in sorted(found.items())}


def select_flow_seeds(flows: Iterable[ReportedFlow], *, limit: int,
                      path_tier: Callable[[str], int]) -> tuple[Seed, ...]:
    """Steps of as many whole flows as fit in ``limit`` distinct locations.

    First-party flows come first, then severity; flows of equal standing take turns between rules, so
    one rule that reports the same input many times cannot use up the places.
    """
    levels: dict[tuple[int, int], dict[str, list[ReportedFlow]]] = {}
    for flow in flows:
        level = (path_tier(flow.steps[-1][0]), flow.rank)
        levels.setdefault(level, {}).setdefault(flow.source.rule, []).append(flow)
    chosen: dict[Span, list[ReportedFlow]] = {}
    for level in sorted(levels):
        rules = [selection_order(sorted(levels[level][rule], key=lambda flow: flow.steps),
                                 span=lambda flow: flow.steps[-1], priority=lambda _flow: 0)
                 for rule in sorted(levels[level])]
        for flow in _interleave(rules):
            if len(chosen) + sum(step not in chosen for step in flow.steps) <= limit:
                for step in flow.steps:
                    chosen.setdefault(step, []).append(flow)
    return tuple(
        Seed(*span, tuple(sorted({flow.source for flow in used}, key=SeedSource.key)[:MAX_SOURCES_PER_SEED]),
             min(flow.rank for flow in used))
        for span, used in sorted(chosen.items()))


def merge_sources(seed: Seed, other: Seed) -> Seed:
    """``seed`` with the sources of ``other`` at the same location; one source per observation."""
    sources = {source.observation_id: source for source in (*other.sources, *seed.sources)}
    return Seed(*seed.key, tuple(sorted(sources.values(), key=SeedSource.key)[:MAX_SOURCES_PER_SEED]),
                min(seed.rank, other.rank))
