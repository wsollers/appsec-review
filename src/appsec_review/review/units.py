"""Lane B operation units and explicit whole-file fallback, ranked from accepted signals.

An operation unit binds an original source site and its generated boundary context, when supplied.
Fallback units retain stable sorted source ranges so seeded operations cannot hide unmodeled code.
Units are ranked by ``review-unit-rank/6`` from the signals that are available: review
prioritization (LPS), source-history instability (SII), hotspots, distinct security-operation sites,
lead hints weighted by effective severity (high, medium, low, info), and the reference context of the unit's
dependency/artifact advisories:
``advisory_kev`` (``RankWeights.advisory_kev`` points when any advisory is KEV-listed) and
``advisory_epss`` (the highest EPSS percentile times ``RankWeights.advisory_epss``), and
``model_check`` when the threat model names a line of the unit as an authentication or key step. A missing signal,
including an advisory whose KEV or EPSS feed was unavailable, is recorded as ``unknown``; it is never
read as zero. Every weight comes from :class:`~appsec_review.review.ranking.RankWeights`
(``settings.ranking``); retained tag-density setting names now weight deduplicated operation sites.
Only the top ``hunt_max_units`` units receive hunt packages; every other unit is a coverage gap
with reason ``below_hunt_cutoff``.

Units are built from first-party source files only (``SourceFile.disposition``, T-165): vendored, SDK,
generated and test files never become unit members or ``source_ids``, and the collection's leads are
already scoped by ``lead_families.scope_leads``.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
import math
from typing import Any

from appsec_review.config.limits import ALL, CountLimit, limit_count
from appsec_review.indexing.history_coverage import REASON_PREFIX, HistoryCoverage, history_coverage
from appsec_review.retrieval.model import LogicalIdentity
from appsec_review.jobs.job_review_prioritization.composite import COMPOSITE_SCORE_IDENTITY
from appsec_review.review.dispositions import FIRST_PARTY
from appsec_review.review.lead_families import ADVISORY_FAMILIES, Lead, LeadCollection
from appsec_review.review.ranking import DEFAULT_RANK_WEIGHTS, MAX_SIGNAL_POINTS, RankWeights
from appsec_review.review.repeated_patterns import grouped_members
from appsec_review.review.scope import AcceptedScope, ScopeGap
from appsec_review.review.behavior import Operation, opportunity_sites


RANK_RULE = "appsec-review/review-unit-rank/6"
# Effective severities that earn the ``lead_hint_high`` weight.
_HIGH_HINTS = frozenset({"critical", "high"})
SIGNALS = ("lps", "sii", "hotspot", "tag_density", "lead_hints", "advisory_kev", "advisory_epss", "facets",
           "model_check")
# Collation facets (T-5008) that weight a unit: the file is reachable by clients or carries their data.
FACET_SIGNAL_TAGS = {"exposure:client-facing": "facet_exposure", "trust:user-tainted": "facet_trust"}
# Default reference-context weights (points of the 0-1000 signal scale), kept as names for callers.
# KEV is a binary catalog fact; EPSS percentile is scaled. Both are deliberately below a full LPS/SII
# signal: they order hunting, they are not evidence that the target is affected.
KEV_POINTS = DEFAULT_RANK_WEIGHTS.advisory_kev
EPSS_POINTS = DEFAULT_RANK_WEIGHTS.advisory_epss
CUTOFF_REASON = "below_hunt_cutoff"
CONFIGURED_SKIP_REASON = "not_in_configured_hunt_units"
_UNLOCATED = "unlocated"
# Context roles for engineering-signal and dependency entries; each must appear in the
# `inference_context.role` enum of docs/schemas/review-packages.schema.json.
COVERAGE_ROLE, PROFILE_ROLE = "test_coverage", "profile_hotspot"
DEPENDENCY_ROLE, SCORECARD_ROLE = "dependency", "openssf_scorecard"
SIGNAL_CONTEXT_ROLES = frozenset({COVERAGE_ROLE, PROFILE_ROLE, DEPENDENCY_ROLE, SCORECARD_ROLE})
# Ranked-selection producers publish only selected items: no record for a unit is unknown, not zero.
# Exhaustive producers (tags, normalized leads) make an absent record a true zero.
_SIGNAL_PRODUCERS = {"lps": "review_prioritization", "sii": "source_history", "hotspot": "source_history",
                     "tag_density": "security_tagging", "facets": "security_tagging"}
_EXHAUSTIVE = frozenset({"tag_density", "lead_hints", "facets"})


def _engineering_context(scope: AcceptedScope
                         ) -> tuple[dict[str, list[ContextEntry]], dict[str, list[ContextEntry]],
                                    list[ContextEntry]]:
    """Index boundable coverage and supply-chain context once for review-unit assembly.

    Coverage cells are selected by exact accepted path (plus the unit aggregate). Dependency and
    Scorecard entities are run-wide review context: package assembly applies its normal context cap
    and emits an explicit truncation gap when the dependency inventory is larger than that cap.
    """
    by_path: dict[str, list[ContextEntry]] = defaultdict(list)
    by_build: dict[str, list[ContextEntry]] = defaultdict(list)
    coverage = scope.producer("test_coverage")
    for shard in coverage.shards:
        sha = scope.shard_sha256(shard)
        for row in scope.store.entities((shard,), kinds=("coverage_cell",)):
            payload = row["payload"]
            path = payload.get("path")
            aggregate = payload.get("totals") is not None and "producer_path" not in payload
            entry = context_entry(row["identity"], COVERAGE_ROLE, sha)
            if isinstance(path, str) and path:
                by_path[path].append(entry)
            if aggregate and isinstance(payload.get("build_unit_id"), str):
                by_build[payload["build_unit_id"]].append(entry)
    profiles = scope.producer("profile_data")
    for shard in profiles.shards:
        sha = scope.shard_sha256(shard)
        for row in scope.store.entities((shard,), kinds=("hotspot",)):
            payload = row["payload"]
            entry = context_entry(row["identity"], PROFILE_ROLE, sha)
            if isinstance(payload.get("source"), str) and payload["source"]:
                by_path[payload["source"]].append(entry)
            elif isinstance(payload.get("build_unit_id"), str):
                by_build[payload["build_unit_id"]].append(entry)
    dependencies_context: list[ContextEntry] = []
    dependencies = scope.producer("dependency_intelligence")
    for shard in dependencies.shards:
        sha = scope.shard_sha256(shard)
        for row in scope.store.entities((shard,), kinds=("dependency_package", "review_signal")):
            role = DEPENDENCY_ROLE if row["kind"] == "dependency_package" else SCORECARD_ROLE
            dependencies_context.append(context_entry(row["identity"], role, sha))
    return by_path, by_build, dependencies_context


@dataclass(frozen=True, slots=True)
class ContextEntry:
    id: str
    kind: str
    role: str
    shard_sha256: str | None = None
    control_assessment: Mapping[str, Any] | None = None

    def record(self) -> dict[str, Any]:
        return {"id": self.id, "kind": self.kind, "role": self.role,
                **({"control_assessment": dict(self.control_assessment)}
                   if self.control_assessment is not None else {})}


def context_entry(identity: str, role: str, shard_sha256: str | None = None, *,
                  control_assessment: Mapping[str, Any] | None = None) -> ContextEntry:
    return ContextEntry(identity, LogicalIdentity.parse(identity).kind.value, role, shard_sha256, control_assessment)


@dataclass(frozen=True, slots=True)
class Signal:
    signal: str
    value: int | None                 # integer points in [0, 1000]; None when unknown
    # None, "producer_unavailable", "no_record", "feed_unavailable" or "history_unavailable:<reason>"
    reason: str | None

    @property
    def state(self) -> str:
        return "unknown" if self.value is None else "available"

    def record(self) -> dict[str, Any]:
        return {"signal": self.signal, "value": self.value, "state": self.state, "reason": self.reason}


@dataclass(frozen=True, slots=True)
class ReviewUnit:
    key: str
    component_id: str
    trust_boundary_id: str | None
    build_unit_id: str | None
    range_label: str
    paths: tuple[str, ...]
    source_ids: tuple[str, ...]
    leads: tuple[Lead, ...]
    context: tuple[ContextEntry, ...]
    signals: tuple[Signal, ...]
    operation: Mapping[str, Any] | None = None

    @property
    def score(self) -> int:
        return sum(item.value for item in self.signals if item.value is not None)

    @property
    def known_signals(self) -> int:
        return sum(1 for item in self.signals if item.value is not None)

    @property
    def lead_ids(self) -> tuple[str, ...]:
        return tuple(lead.observation_id for lead in self.leads)


@dataclass(frozen=True, slots=True)
class RankedUnit:
    unit: ReviewUnit
    position: int
    unit_count: int

    def rank_record(self) -> dict[str, Any]:
        return {"position": self.position, "unit_count": self.unit_count, "score": self.unit.score,
                "rule": RANK_RULE, "basis": [item.record() for item in self.unit.signals]}


SII_SCORE_IDENTITY = "appsec-review/security-instability-index/1"
HOTSPOT_ENTRY_SCHEMA = "appsec-review/history-hotspot/1"
_UNIT_SCALES = frozenset({"0..1", "unit", "[0,1]", "[0, 1]"})
_PERCENT_SCALES = frozenset({"0..100", "percent", "percentage", "[0,100]", "[0, 100]"})
_COMPOSITE_KEYS = ("base_score", "raw_score", "composite_modifiers", "score_normalization")


def _points(value: Any, scale: float, cap: int = MAX_SIGNAL_POINTS) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(number) or number < 0:
        return None
    return min(cap, int(round(number * scale)))


def _declared_scale(payload: Mapping[str, Any] | None) -> str | None:
    if not isinstance(payload, Mapping):
        return None
    for key in ("score_scale", "scale"):
        if key in payload and payload[key] is not None:
            raw = payload[key]
            if not isinstance(raw, str):
                return "invalid"
            norm = raw.strip().lower()
            if norm in _UNIT_SCALES:
                return "0..1"
            if norm in _PERCENT_SCALES:
                return "0..100"
            return "invalid"
    return None


def _unit_score(value: Any, weight: int = MAX_SIGNAL_POINTS, *, scale: str = "0..1") -> int | None:
    """Monotonic score-to-points conversion using explicit scale metadata (never guessing from ``value > 1``)."""
    if isinstance(value, Mapping):
        if "score_identity" in value or any(name in value for name in _COMPOSITE_KEYS):
            return _priority_score(value, weight)
        declared = _declared_scale(value)
        if declared == "invalid":
            return None
        return _unit_score(value.get("score"), weight, scale=declared or scale)
    if value is None or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(number) or number < 0:
        return None
    norm_scale = scale.strip().lower() if isinstance(scale, str) else ""
    if norm_scale in _UNIT_SCALES:
        return _points(number, float(weight), cap=weight)
    if norm_scale in _PERCENT_SCALES:
        if number > 100.0:
            return None
        return _points(number, weight / 100.0, cap=weight)
    raise ValueError(f"unsupported review unit score scale: {scale!r}")


def _legacy_unversioned_score(value: Any, weight: int = MAX_SIGNAL_POINTS) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(number) or number < 0 or number > 100.0:
        return None
    return _points(number, float(weight) if number <= 1.0 else weight / 100.0, cap=weight)


def _priority_score(
    payload: Mapping[str, Any],
    weight: int = MAX_SIGNAL_POINTS,
    *,
    normalization: Mapping[str, Any] | None = None,
    shard: Mapping[str, Any] | None = None,
) -> int | None:
    # Real job_review_prioritization shards always carry the versioned composite contract.
    # Unversioned legacy fixture rows are accepted only outside real publish.index_priority shards.
    has_composite_fields = "score_identity" in payload or any(name in payload for name in _COMPOSITE_KEYS)
    if not has_composite_fields:
        producer = shard.get("producer") if isinstance(shard, Mapping) else None
        if (isinstance(producer, Mapping) and producer.get("job") == "job_review_prioritization"
                and producer.get("unit") == "publish.index_priority"):
            return None
        declared = _declared_scale(payload)
        if declared == "invalid":
            return None
        if declared == "0..1":
            raw_val = payload.get("score")
            if type(raw_val) not in (int, float) or not 0.0 <= float(raw_val) <= 1.0:
                return None
            return _unit_score(raw_val, weight, scale="0..1")
        if declared == "0..100":
            return _unit_score(payload.get("score"), weight, scale="0..100")
        return _legacy_unversioned_score(payload.get("score"), weight)

    has_explicit_identity = "score_identity" in payload
    if has_explicit_identity and payload.get("score_identity") != COMPOSITE_SCORE_IDENTITY:
        return None
    if "score_normalization" in payload:
        effective_norm = payload.get("score_normalization")
    elif not has_explicit_identity and normalization is not None:
        effective_norm = normalization
    else:
        return None
    if not isinstance(effective_norm, Mapping) or effective_norm.get("rule") != COMPOSITE_SCORE_IDENTITY:
        return None
    configuration = effective_norm.get("configuration_sha256")
    if (not isinstance(configuration, str) or len(configuration) != 64
            or any(char not in "0123456789abcdef" for char in configuration)):
        return None
    maximum, raw = effective_norm.get("maximum"), payload.get("raw_score")
    if type(maximum) not in (int, float) or type(raw) not in (int, float):
        return None
    try:
        if not math.isfinite(maximum) or maximum < 1 or not 0 <= raw <= maximum:
            return None
    except OverflowError:
        return None
    value = payload.get("score")
    if type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= 1:
        return None
    if not math.isclose(float(value), float(raw) / float(maximum), rel_tol=0.0, abs_tol=1e-12):
        return None
    return _unit_score(value, weight, scale="0..1")


def _history_sii_score(payload: Mapping[str, Any], weight: int) -> int | None:
    sii = payload.get("sii")
    if not isinstance(sii, Mapping):
        return None
    declared = _declared_scale(sii) or _declared_scale(payload)
    if declared == "invalid":
        return None
    if declared == "0..1":
        raw_val = sii.get("score")
        if type(raw_val) not in (int, float) or not 0.0 <= float(raw_val) <= 1.0:
            return None
        return _unit_score(raw_val, weight, scale="0..1")
    if (declared == "0..100" or sii.get("identity") == SII_SCORE_IDENTITY
            or "inputs" in sii or "weight_coverage" in sii):
        return _unit_score(sii.get("score"), weight, scale="0..100")
    return _legacy_unversioned_score(sii.get("score"), weight)


def _history_hotspot_score(payload: Mapping[str, Any], weight: int) -> int | None:
    declared = _declared_scale(payload)
    if declared == "invalid":
        return None
    if declared == "0..1":
        raw_val = payload.get("score")
        if type(raw_val) not in (int, float) or not 0.0 <= float(raw_val) <= 1.0:
            return None
        return _unit_score(raw_val, weight, scale="0..1")
    if (declared == "0..100" or payload.get("sii") == SII_SCORE_IDENTITY
            or payload.get("schema") == HOTSPOT_ENTRY_SCHEMA or "inputs" in payload):
        return _unit_score(payload.get("score"), weight, scale="0..100")
    return _legacy_unversioned_score(payload.get("score"), weight)


def _path(row: Mapping[str, Any]) -> str | None:
    location = row.get("location")
    if location is not None:
        return str(location["path"])
    payload = row["payload"]
    subject = payload.get("subject") if isinstance(payload.get("subject"), Mapping) else {}
    value = payload.get("path") or subject.get("path")
    return str(value) if isinstance(value, str) and value else None


def _unit_key(component: str, boundary: str | None, build_unit: str | None, label: str) -> str:
    return f"unit:{component}:{boundary or '-'}:{build_unit or '-'}:{label}"


def build_units(scope: AcceptedScope, collection: LeadCollection, *, unit_max_files: int,
                weights: RankWeights = DEFAULT_RANK_WEIGHTS,
                operations: tuple[Operation, ...] = (),
                model_context: Mapping[str, tuple[Mapping[str, Any], ...]] | None = None) -> tuple[ReviewUnit, ...]:
    """Partition the accepted scope into review units with their signals, in key order."""
    if unit_max_files < 1:
        raise ValueError("unit_max_files must be positive")

    def locate(path: str | None, hint: str | None = None, build_hint: str | None = None) -> tuple[str, str | None]:
        component = scope.component_for(path)
        unit = scope.build_unit_for(path)
        return (component.component_id if component else hint or "unassigned",
                unit.build_unit_id if unit else build_hint)

    groups: dict[tuple[str, str | None], set[str]] = defaultdict(set)
    for item in scope.source_files:
        if item.disposition != FIRST_PARTY:
            continue
        groups[locate(item.path)].add(item.path)
    unlocated: dict[tuple[str, str | None], list[Lead]] = defaultdict(list)
    for lead in collection.leads:
        if lead.path is None:
            unlocated[locate(None, lead.component_hint, lead.build_unit_hint)].append(lead)
        else:
            groups[locate(lead.path, lead.component_hint)].add(lead.path)

    by_path: dict[str, list[Lead]] = defaultdict(list)
    for lead in collection.leads:
        if lead.path is not None:
            by_path[lead.path].append(lead)
    rows = _signal_rows(scope, weights)
    history = history_coverage(scope.store, scope.producer("source_history").shards)
    lead_families_available = any(collection.available.values())
    components = {item.component_id: item for item in scope.components}
    build_units = {item.build_unit_id: item for item in scope.build_units}
    coverage_by_path, coverage_by_build, dependency_context = _engineering_context(scope)

    repeated = frozenset(grouped_members(collection.repeated_patterns))

    units: list[ReviewUnit] = []
    keys = sorted(set(groups) | set(unlocated), key=lambda item: (item[0], item[1] or ""))
    for component_id, build_unit_id in keys:
        paths = sorted(groups.get((component_id, build_unit_id), ()))
        ranges: list[tuple[str, list[str], list[Lead]]] = [
            (f"r{number:04d}", paths[offset:offset + unit_max_files], [])
            for number, offset in enumerate(range(0, len(paths), unit_max_files))]
        if unlocated.get((component_id, build_unit_id)):
            ranges.append((_UNLOCATED, [], list(unlocated[(component_id, build_unit_id)])))
        for label, members, extra in ranges:
            leads = sorted([lead for path in members for lead in by_path.get(path, ())] + extra,
                           key=lambda lead: lead.observation_id)
            context: list[ContextEntry] = []
            if component_id in components:
                context.append(context_entry(components[component_id].identity, "component"))
            context.extend(context_entry(item.identity, "component")
                           for item in scope.shared_owners(component_id, members))
            if build_unit_id in build_units:
                context.append(context_entry(build_units[build_unit_id].identity, "build_unit"))
            context.extend(entry for path in members for entry in coverage_by_path.get(path, ()))
            if build_unit_id is not None:
                context.extend(coverage_by_build.get(build_unit_id, ()))
            context.extend(dependency_context)
            sources = sorted({source.identity for path in members if (source := scope.source_for(path))})
            signals: list[Signal] = []
            member_set = set(members)
            for signal in ("lps", "sii", "hotspot", "tag_density", "facets"):
                producer = _SIGNAL_PRODUCERS[signal]
                if not scope.producer(producer).shards:
                    signals.append(Signal(signal, None, "producer_unavailable"))
                    continue
                matched = [row for row in rows[signal] if row["path"] in member_set]
                if signal == "facets":
                    # Collation is exhaustive over first-party files: no facet row is a true zero.
                    signals.append(Signal(signal, _facet_points(matched, weights), None))
                    continue
                context.extend(context_entry(row["identity"], row["role"], row["shard_sha256"]) for row in matched)
                if signal == "tag_density":
                    sites = opportunity_sites(matched)
                    full = weights.tag_density_full_tags_per_file
                    value = (min(weights.tag_density, (len(sites) * weights.tag_density) // full)
                             if members and (sites or scope.producer(producer).state == "available") else None)
                    signals.append(Signal(signal, value, None if value is not None else "no_record"))
                    continue
                values = [row["value"] for row in matched if row["value"] is not None]
                signals.append(Signal(signal, max(values), None) if values
                               else Signal(signal, None, _no_value_reason(signal, history, members)))
            if lead_families_available:
                signals.append(lead_hints(leads, weights, repeated))
            else:
                signals.append(Signal("lead_hints", None, "producer_unavailable"))
            signals.extend(_advisory_signals(scope, leads, weights))
            unique = {(item.role, item.id): item for item in context}
            units.append(ReviewUnit(
                key=_unit_key(component_id, None, build_unit_id, label), component_id=component_id,
                trust_boundary_id=None, build_unit_id=build_unit_id, range_label=label, paths=tuple(members),
                source_ids=tuple(sources), leads=tuple(leads),
                context=tuple(unique[key] for key in sorted(unique)), signals=tuple(signals)))
    if operations:
        units = _operation_units(scope, units, operations, model_context or {}, weights, rows, history,
                                 repeated)
    units.sort(key=lambda item: item.key)
    return tuple(units)


def _no_value_reason(signal: str, history: HistoryCoverage, paths: Iterable[str]) -> str:
    """Name why no history was read when none covers ``paths``; otherwise the producer has no record."""
    reason = history.unavailable_reason(paths) if _SIGNAL_PRODUCERS[signal] == "source_history" else None
    return REASON_PREFIX + reason if reason else "no_record"


def _operation_units(scope: AcceptedScope, units: list[ReviewUnit], operations: tuple[Operation, ...],
                     model_context: Mapping[str, tuple[Mapping[str, Any], ...]],
                     weights: RankWeights, signal_rows: Mapping[str, list[dict[str, Any]]],
                     history: HistoryCoverage, repeated: Collection[str] = frozenset()) -> list[ReviewUnit]:
    """Keep whole-file fallback coverage; allocate a located lead to at most one exact operation."""
    assigned: set[str] = set()
    result: list[ReviewUnit] = []
    for operation in sorted(operations, key=lambda item: item.operation_id):
        bases = [unit for unit in units if operation.path in unit.paths
                 and unit.component_id == operation.component_id and unit.build_unit_id == operation.build_unit_id]
        if len(bases) != 1:
            raise ValueError("operation does not belong to exactly one fallback review unit")
        base = bases[0]
        leads = tuple(lead for lead in base.leads if lead.observation_id not in assigned
                      and lead.path == operation.path and lead.start_line is not None
                      and operation.start_line <= lead.start_line <= operation.end_line)
        assigned.update(lead.observation_id for lead in leads)
        context = model_context.get(operation.operation_id, ())
        boundaries = {identity for item in context for identity in item["boundary_ids"]}
        boundary = next(iter(boundaries)) if len(boundaries) == 1 else None
        signals = []
        for signal in base.signals:
            if signal.signal == "tag_density":
                signals.append(Signal("tag_density", weights.tag_density // weights.tag_density_full_tags_per_file, None))
            elif signal.signal in {"lps", "sii", "hotspot"}:
                values = [row["value"] for row in signal_rows[signal.signal]
                          if row["path"] == operation.path and row["value"] is not None]
                signals.append(Signal(signal.signal, max(values), None) if values
                               else signal if signal.reason == "producer_unavailable"
                               else Signal(signal.signal, None,
                                           _no_value_reason(signal.signal, history, (operation.path,))))
            elif signal.signal == "facets":
                signals.append(Signal("facets", _facet_points(
                    [row for row in signal_rows["facets"] if row["path"] == operation.path], weights), None)
                               if signal.value is not None else signal)
            elif signal.signal == "lead_hints":
                signals.append(lead_hints(leads, weights, repeated))
        signals.extend(_advisory_signals(scope, leads, weights))
        result.append(replace(
            base, key=_unit_key(base.component_id, boundary, base.build_unit_id, operation.operation_id),
            range_label=operation.operation_id, trust_boundary_id=boundary, paths=(operation.path,),
            source_ids=(operation.source_id,), leads=leads,
            context=tuple(context_entry(identity, role) for identity, role in operation.anchors),
            signals=tuple(signals), operation=operation.record(context)))
    covered_sites = {(operation.path, operation.file_sha256, operation.start_line, operation.end_line,
                      operation.start_byte, operation.end_byte) for operation in operations}
    for unit in units:
        remaining = [row for row in signal_rows["tag_density"]
                     if row["path"] in unit.paths]
        sites = opportunity_sites(remaining) - covered_sites
        remaining_leads = tuple(lead for lead in unit.leads if lead.observation_id not in assigned)
        # Both per-lead signals follow the leads that stay: a fallback unit that kept the hint points of leads
        # allocated to an operation outranked that operation once high leads earned lead_hint_high.
        signals = tuple(Signal("tag_density", min(weights.tag_density,
                        len(sites) * weights.tag_density // weights.tag_density_full_tags_per_file), None)
                        if signal.signal == "tag_density" and signal.value is not None
                        else lead_hints(remaining_leads, weights, repeated)
                        if signal.signal == "lead_hints" and signal.value is not None
                        else signal for signal in unit.signals)
        result.append(replace(unit, leads=remaining_leads, signals=signals))
    return result


def lead_hints(leads: Iterable[Lead], weights: RankWeights = DEFAULT_RANK_WEIGHTS,
               repeated: Collection[str] = frozenset()) -> Signal:
    """The ``lead_hints`` signal: non-duplicate leads weighted by *effective* severity (reported when known, else
    assessed), critical and high at ``lead_hint_high``, the sum capped at ``lead_hints_max``.

    ``repeated`` holds the members of repeated patterns. They earn no points: one rule that fires on the same code
    shape at hundreds of sites says nothing about a single unit, and its representatives still count."""
    points = {"medium": weights.lead_hint_medium, "low": weights.lead_hint_low, "info": weights.lead_hint_info}
    total = 0
    for lead in leads:
        if lead.duplicate_of is not None or lead.observation_id in repeated:
            continue
        severity = lead.effective_severity
        total += weights.lead_hint_high if severity in _HIGH_HINTS else points.get(severity, 0)
    return Signal("lead_hints", min(weights.lead_hints_max, total), None)


def _blind_unit(unit: ReviewUnit) -> ReviewUnit:
    """Return ``unit`` with ``lead_hints`` zeroed so scanner alerts contribute zero rank points."""
    if not any(signal.signal == "lead_hints" and signal.value != 0 for signal in unit.signals):
        return unit
    signals = tuple(
        Signal("lead_hints", 0, None) if signal.signal == "lead_hints" else signal
        for signal in unit.signals
    )
    return replace(unit, signals=signals)


def _rank_key(unit: ReviewUnit, *, scanner_blind: bool = False,
              repeated: Collection[str] = frozenset()) -> tuple:
    """Total points, known signals, then the unit's own weight: lead count, distinct scanners, first path, operation
    line and finally the unit key, so equal scores never fall to the key alone (run 2026-11-16-0005: units 6-13 tied
    and the popen site fell below the cutoff)."""
    operation = unit.operation or {}
    line = operation.get("start_line") if isinstance(operation, Mapping) else None
    leads = () if scanner_blind else [lead for lead in unit.leads if lead.observation_id not in repeated]
    lead_count = len(leads)
    scanner_count = len({lead.scanner for lead in leads})
    # An operation unit precedes the whole-file fallback it was cut from when everything else ties.
    return (-unit.score, -unit.known_signals, -lead_count, -scanner_count,
            unit.paths[0] if unit.paths else "", (0, int(line)) if isinstance(line, int) else (1, 0), unit.key)


def _advisory_signals(scope: AcceptedScope, leads: Iterable[Lead],
                      weights: RankWeights = DEFAULT_RANK_WEIGHTS) -> tuple[Signal, Signal]:
    """KEV and EPSS rank signals of a unit's advisory leads; a missing feed is unknown, not zero."""
    if not scope.producer("dependency_advisories").shards:
        return (Signal("advisory_kev", None, "producer_unavailable"),
                Signal("advisory_epss", None, "producer_unavailable"))
    advisory = [lead for lead in leads if lead.family in ADVISORY_FAMILIES]
    if not advisory:
        return Signal("advisory_kev", 0, None), Signal("advisory_epss", 0, None)
    def reason(feed: str) -> str:
        missing = any(lead.advisory is None or any(item["joins"][feed] == "unavailable"
                                                   for item in lead.advisory["advisories"]) for lead in advisory)
        return "feed_unavailable" if missing else "no_record"

    listed = [lead.kev_listed for lead in advisory]
    if any(value is True for value in listed):
        kev = Signal("advisory_kev", weights.advisory_kev, None)
    elif all(value is False for value in listed):
        kev = Signal("advisory_kev", 0, None)
    else:
        kev = Signal("advisory_kev", None, reason("kev"))
    percentiles = [value for value in (lead.epss_percentile for lead in advisory) if value is not None]
    epss = (Signal("advisory_epss", _points(max(percentiles), weights.advisory_epss), None) if percentiles
            else Signal("advisory_epss", None, reason("epss")))
    return kev, epss


def _facet_points(rows: Iterable[Mapping[str, Any]], weights: RankWeights) -> int:
    """Points for the exposure and trust facets present on the rows' files, capped at the signal scale."""
    present = {str(row.get("tag")) for row in rows}
    return min(MAX_SIGNAL_POINTS, sum(getattr(weights, weight) for tag, weight in FACET_SIGNAL_TAGS.items()
                                      if tag in present))


def _signal_rows(scope: AcceptedScope, weights: RankWeights = DEFAULT_RANK_WEIGHTS
                 ) -> dict[str, list[dict[str, Any]]]:
    rows: dict[str, list[dict[str, Any]]] = {signal: [] for signal in ("lps", "sii", "hotspot", "tag_density",
                                                                     "facets")}
    store = scope.store
    for shard in scope.producer("review_prioritization").shards:
        for row in store.entities((shard,), kinds=("priority_item",)):
            rows["lps"].append({"identity": row["identity"], "path": _path(row), "role": "priority",
                                "value": _priority_score(row["payload"], weights.lps, shard=shard),
                                "shard_sha256": scope.shard_sha256(shard)})
    for shard in scope.producer("source_history").shards:
        for row in store.entities((shard,), kinds=("history_signal", "hotspot")):
            native = str(row["native_id"])
            if row["kind"] == "history_signal" and native.startswith("file:"):
                rows["sii"].append({"identity": row["identity"], "path": _path(row), "role": "history",
                                    "value": _history_sii_score(row["payload"], weights.sii),
                                    "shard_sha256": scope.shard_sha256(shard)})
            elif row["kind"] == "hotspot":
                rows["hotspot"].append({"identity": row["identity"], "path": _path(row), "role": "hotspot",
                                        "value": _history_hotspot_score(row["payload"], weights.hotspot),
                                        "shard_sha256": scope.shard_sha256(shard)})
    for shard in scope.producer("security_tagging").shards:
        for row in store.entities((shard,), kinds=("tag_assignment",)):
            rows["tag_density"].append({"identity": row["identity"], "path": _path(row), "role": "tag",
                                        "value": None, "payload": row["payload"],
                                        "shard_sha256": scope.shard_sha256(shard)})
            name = row.get("name")  # the tag; the payload copy may be redacted by the index sanitizer
            if isinstance(name, str) and name in FACET_SIGNAL_TAGS:
                rows["facets"].append({"identity": row["identity"], "path": _path(row), "role": "tag",
                                       "value": None, "tag": name, "shard_sha256": scope.shard_sha256(shard)})
    for values in rows.values():
        values.sort(key=lambda item: (str(item["path"]), item["identity"]))
    return rows


def rank_units(units: Iterable[ReviewUnit], *, scanner_blind: bool = False,
               repeated: Collection[str] = frozenset()) -> tuple[RankedUnit, ...]:
    """Deterministic rank: total available points, then count of known signals, then lead count, distinct scanners,
    first path, operation line and unit key (``_rank_key``). Under a hunting campaign plan the plan's area order
    stays primary (``review.hunt_plan.HuntSelection``); this rank orders within an area."""
    if not scanner_blind:
        ordered = sorted(units, key=lambda unit: _rank_key(unit, repeated=repeated))
        return tuple(RankedUnit(unit, position, len(ordered)) for position, unit in enumerate(ordered, 1))
    blinded = [_blind_unit(unit) for unit in units]
    ordered = sorted(blinded, key=lambda unit: _rank_key(unit, scanner_blind=True))
    return tuple(RankedUnit(unit, position, len(ordered)) for position, unit in enumerate(ordered, 1))


def resolve_configured_hunt_units(
    units: Sequence[ReviewUnit | RankedUnit],
    unit_keys: Sequence[str],
) -> tuple[tuple[Any, ...], tuple[str, ...]]:
    """Resolve configured ``unit_keys`` in exact caller-supplied order, returning ``(matched, missing_keys)``."""
    by_key: dict[str, ReviewUnit | RankedUnit] = {}
    for item in units:
        key = item.unit.key if isinstance(item, RankedUnit) else item.key
        by_key.setdefault(key, item)
    seen: set[str] = set()
    matched: list[Any] = []
    missing: list[str] = []
    for raw_key in unit_keys:
        key = str(raw_key)
        if key in seen:
            continue
        seen.add(key)
        found = by_key.get(key)
        if found is not None:
            matched.append(found)
        else:
            missing.append(key)
    return tuple(matched), tuple(missing)


def select_hunts(
    ranked: Iterable[RankedUnit | ReviewUnit],
    hunt_max_units: CountLimit,
    *,
    admitted_ids: Iterable[str] = frozenset(),
    lead_hints: Any = None,
    scanner_blind: bool = False,
    unit_keys: Sequence[str] = (),
) -> Any:
    """Every unit, or the top ``hunt_max_units`` by rank, unless ``unit_keys`` fixes an explicit human-scoped batch."""
    del admitted_ids, lead_hints
    if hunt_max_units != ALL and hunt_max_units < 0:
        raise ValueError("hunt_max_units must not be negative")
    items = list(ranked)
    hunt_max_units = limit_count(hunt_max_units, len(items))
    if items and isinstance(items[0], ReviewUnit):
        review_units: list[ReviewUnit] = items  # type: ignore[assignment]
        if unit_keys:
            return resolve_configured_hunt_units(review_units, unit_keys)[0]
        return tuple(review_units[:hunt_max_units])
    ranked_items: list[RankedUnit] = items  # type: ignore[assignment]
    ordered = sorted(ranked_items, key=lambda item: item.position)
    if unit_keys:
        matched, _missing = resolve_configured_hunt_units(ordered, unit_keys)
        matched_keys = {item.unit.key for item in matched}
        gaps = tuple(
            ScopeGap(
                "lane_b_hunt",
                item.unit.key,
                "skipped",
                f"{CONFIGURED_SKIP_REASON}: rank {item.position} of {item.unit_count} is outside configured hunt_unit_keys",
            )
            for item in ordered
            if item.unit.key not in matched_keys
        )
        return matched, gaps
    if scanner_blind and any(
        any(sig.signal == "lead_hints" and sig.value not in (0, None) for sig in item.unit.signals)
        or bool(item.unit.leads)
        for item in ordered
    ):
        ordered = list(rank_units([item.unit for item in ordered], scanner_blind=True))
    gaps = tuple(
        ScopeGap(
            "lane_b_hunt",
            item.unit.key,
            "skipped",
            f"{CUTOFF_REASON}: rank {item.position} of {item.unit_count} exceeds hunt_max_units={hunt_max_units}",
        )
        for item in ordered[hunt_max_units:]
    )
    return tuple(ordered[:hunt_max_units]), gaps
