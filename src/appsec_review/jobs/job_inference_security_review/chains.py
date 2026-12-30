"""Bounded multi-finding attack-chain composition, independent challenges and path verification."""
from __future__ import annotations

from array import array
from bisect import bisect_right
from collections import deque
from contextlib import nullcontext
from dataclasses import dataclass, replace
from hashlib import blake2b
from itertools import islice
import json
from pathlib import Path
import threading
from typing import Any, Callable, Collection, Container, Iterable, Iterator, Mapping, Sequence

from appsec_review.config.inference_review import JOB_ID
from appsec_review.config.limits import ALL, limit_count
from appsec_review.config.vetting import VettingSettings
from appsec_review.graph.contract import MAX_TOOL_DEPTH
from appsec_review.jobs.completion_contracts import ATTACK_CHAIN_MANIFEST_SCHEMA
from appsec_review.machine_faults import raise_machine_fault
from appsec_review.retrieval.core import retrieval_caller
from appsec_review.retrieval.index import INDEX_NAMES
from appsec_review.retrieval.model import LogicalIdentity
from appsec_review.review import attack_chains as policy
from appsec_review.review.capability import CellCapability, IN_PROCESS_TOOLS
from appsec_review.review.cells import RECEIPT_SCHEMA, CellOutcome, CellSpec
from appsec_review.review.chain_composition import AttackChainCompositionSettings, ChainStepFinding
from appsec_review.review.finding_links import Finding, FindingLinks, own_places
from appsec_review.review.identity import make_id, sha256_hex
from appsec_review.review.independence import ActorRecord
from appsec_review.review.issue_stream import final_ratings
from appsec_review.review.ledger import LedgerWriter, Projection
from appsec_review.review.models import (
    CellStatus,
    ChainStatus,
    ClaimState,
    ContinuityDimension,
    ContinuityOutcome,
    GapClass,
    IntegrityError,
    Lane,
    Predicate,
    Role,
    make_gap,
)
from appsec_review.review.native_continuity import NativeLinkFacts
from appsec_review.review.verifier_models import (
    VerifierSlot,
    machine_check_missing,
    models_beside,
    panel_slots,
    same_model,
    stand_in_allowed,
)
from appsec_review.review.verifier_pair import panel_of
from appsec_review.runtime.long_queue import LongQueue, PlaceAccounting
from appsec_review.runtime.work_accounting import account, unfinished_gap
from appsec_review.runtime.work_batches import Slots, default_slots, drain_queue
from appsec_review.storage import file_sha256
from appsec_review.storage.atomic import atomic_chunks
from appsec_review.storage.rows import RowSpool, document_chunks, document_sha256, read_document

from . import finding_paths
from .teams import (
    ReviewContext,
    _Cell,
    _actor,
    _mark_aborted,
    _not_launched,
    _resolve_ctx_remediation_attempts,
    _run,
    resolve_verifier_profile_for_distinct,
)

TASKS = {
    "composer": ("chain_composer", Role.ATTACK_CHAIN_ANALYST, "chain-composer-result"),
    "refuter": ("chain_refuter", Role.BLUE_TEAM_REFUTER, "chain-challenge-result"),
    "weakest_link_verifier": ("chain_weakest_link_verifier", Role.INDEPENDENT_VERIFIER, "chain-challenge-result"),
}
MAX_CONTINUITY_QUERIES = 16
#: Unfinished items a stage document names; its counts cover all of them.
MAX_UNFINISHED_ROWS = 1000
DEFAULT_COMPOSE_BATCH_PAIRS = 25
#: Place of a severity in the risk order; one without a rating comes last.
_SEVERITY_PLACE = {name: place for place, name in enumerate(("critical", "high", "medium", "low"))}
_DEFAULT_TASK_IDS = {
    "composer": "compose_candidates",
    "refuter": "refute_edges",
    "weakest_link_verifier": "verify_weakest_links",
}


def _telemetry_ids(kind: str, stream: str | None = None) -> tuple[str, str]:
    default_task = _DEFAULT_TASK_IDS.get(kind, kind)
    if isinstance(stream, str) and "." in stream:
        left, right = stream.split(".", 1)
        if left and right:
            return left, right
    if isinstance(stream, str) and stream in {"compose_candidates", "refute_edges", "verify_weakest_links"}:
        return "attack_chains", stream
    return "attack_chains", default_task


def _write(ctx: ReviewContext, path: Path, value: Mapping[str, Any]) -> policy.Artifact:
    if path.exists() and file_sha256(path) != document_sha256(value):
        raise IntegrityError("an immutable chain artifact already exists with different bytes")
    atomic_chunks(path, document_chunks(value))
    return policy.Artifact(path.resolve().relative_to(ctx.run_root.resolve()).as_posix(), file_sha256(path))


def read_artifact(run_root: Path, reference: Mapping[str, Any], *, rows: Collection[str] = (),
                  read: Callable[[policy.Artifact], object] | None = None) -> dict[str, Any]:
    """A bound JSON artifact. The arrays named in ``rows`` stay on disk; ``read`` hears of every file."""
    artifact = policy.Artifact(**reference)
    path = (run_root / artifact.path).resolve()
    if run_root.resolve() not in path.parents or not path.is_file() or file_sha256(path) != artifact.sha256:
        raise IntegrityError("chain artifact is unavailable, outside the run, or changed")
    if read is not None:
        read(artifact)
    if rows:
        return read_document(path, rows)
    return json.loads(path.read_text(encoding="utf-8"))


def _empty_edge(left: str, right: str, output_entity: str, input_entity: str) -> policy.Edge:
    return policy.Edge(
        left,
        right,
        output_entity,
        input_entity,
        tuple(policy.Obligation(dimension) for dimension in ContinuityDimension),
    )


class _ResolutionBudgetExceeded(Exception):
    pass


class _BoundedResolutionCore:
    def __init__(self, ctx: Any) -> None:
        self.ctx = ctx
        self.remaining = MAX_CONTINUITY_QUERIES
        self.manifest = ctx.core.manifest
        self.limits = ctx.core.limits

    def _query(self, operation: str, **parameters: Any) -> Any:
        if self.remaining <= 0 or not self.ctx.budget.cell_launch_allowed():
            raise _ResolutionBudgetExceeded
        self.remaining -= 1
        self.ctx.budget.charge(retrieval_queries=1)
        with retrieval_caller(job_id=JOB_ID, caller_kind="attack_chain_continuity", if_unset=True):
            return getattr(self.ctx.core, operation)(**parameters)

    def trace(self, **parameters: Any) -> Any:
        return self._query("trace", **parameters)

    def find(self, **parameters: Any) -> Any:
        return self._query("find", **parameters)


def _native_facts(ctx: Any) -> NativeLinkFacts | None:
    """Load accepted native link facts once per context; ``None`` when no accepted native build exists."""
    lock = getattr(ctx, "_lock", None)
    if lock is not None:
        with lock:
            if getattr(ctx, "_native_continuity_loaded", False):
                return getattr(ctx, "native_continuity", None)
    elif getattr(ctx, "_native_continuity_loaded", False):
        return getattr(ctx, "native_continuity", None)

    facts = getattr(ctx, "native_continuity", None)
    if facts is None and policy.SAME_NATIVE_EXECUTABLE in ctx.settings.attack_chains.derived_continuity:
        facts = NativeLinkFacts.from_run(ctx.run_root)

    if lock is not None:
        with lock:
            ctx.native_continuity = facts
            ctx._native_continuity_loaded = True
    else:
        try:
            ctx.native_continuity = facts
            ctx._native_continuity_loaded = True
        except AttributeError:
            pass
    return facts


def _entity_location(ctx: Any, identity: str) -> Mapping[str, Any] | None:
    locator = getattr(ctx, "location", None)
    if callable(locator):
        return locator(identity)
    try:
        with retrieval_caller(job_id=JOB_ID, caller_kind="attack_chain_continuity", if_unset=True):
            results = ctx.core.find(identity=identity, limit=1)["results"]
        loc = results[0].get("location") if results else None
    except (ValueError, LookupError):
        loc = None
    return loc if isinstance(loc, Mapping) else None


def _executables(ctx: Any, claim: Any, facts: NativeLinkFacts) -> frozenset[tuple[str, str]]:
    """The ``(build unit, binary)`` pairs the claim's code links into; two claims with a common one share it."""
    locations = (_entity_location(ctx, ref) for ref in claim.affected_entities)
    paths = {loc["path"] for loc in locations if loc and isinstance(loc.get("path"), str) and loc["path"]}
    return frozenset((unit.build_unit_id, binary) for unit in facts.units for path in paths
                     for binary in unit.binaries(path))


def _derive(ctx: Any, edge: policy.Edge) -> policy.Edge:
    """Merge configured deterministic derivations into ``edge`` uniformly across composer and challengers."""
    if policy.SAME_NATIVE_EXECUTABLE not in ctx.settings.attack_chains.derived_continuity:
        return edge
    facts = _native_facts(ctx)
    if facts is None:
        return edge
    paths: list[str | None] = []
    for identity in (edge.output_entity, edge.input_entity):
        location = _entity_location(ctx, identity) or {}
        path = location.get("path")
        paths.append(path if isinstance(path, str) and path else None)
    return policy.with_derived(edge, policy.derived_evidence(edge, facts.derive(paths[0], paths[1])))


def _resolve(
    ctx: Any,
    edge: policy.Edge,
    environment: str,
    *,
    cites: Iterable[str] | None = None,
) -> tuple[policy.Edge, tuple[str, ...]]:
    settings = ctx.settings.attack_chains
    resolved = edge
    gaps: tuple[str, ...] = ()
    if settings.continuity_producers:
        try:
            resolved, gaps = policy.resolve_edge(
                _BoundedResolutionCore(ctx),
                edge,
                environment,
                producers=settings.continuity_producers,
                limit=getattr(ctx, "max_page_size", 20),
                evidence_limit=settings.max_evidence_per_obligation,
                cited_relations=cites,
            )
        except _ResolutionBudgetExceeded:
            resolved = replace(
                edge,
                obligations=tuple(policy.Obligation(dimension) for dimension in ContinuityDimension),
            )
            gaps = ("continuity_resolution:query_or_job_budget_exhausted",)
    return _derive(ctx, resolved), gaps


def _cell(
    ctx: ReviewContext,
    kind: str,
    inputs: Mapping[str, Any],
    entities: Sequence[str],
    identity: str,
    *,
    peers: Sequence[Any] | None = None,
    verifier: str | None = None,
) -> _Cell:
    task, role, schema = TASKS[kind]
    if verifier is not None:
        profile, effective_fallback, promoted = ctx.settings.models[verifier], None, False
    elif kind == "weakest_link_verifier":
        profile, effective_fallback, promoted = resolve_verifier_profile_for_distinct(
            ctx.settings,
            origin_red_actors=peers,
            require_distinct=True,
        )
    else:
        profile = ctx.settings.profile_for(role)
        effective_fallback, promoted = None, False
    bounds = ctx.settings.attack_chains
    package_sha = sha256_hex(inputs)
    raw_indexes = getattr(ctx, "index_names", ()) or tuple(
        sorted({str(item["name"]) for item in ctx.core.manifest.get("indexes", ()) if item.get("name") in INDEX_NAMES})
    )
    indexes = tuple(name for name in raw_indexes if name in INDEX_NAMES)
    if hasattr(ctx, "review_grant"):
        _, tools, population = ctx.review_grant(role, indexes, expand=False)
    else:
        role_tools = getattr(ctx, "role_tools", {})
        tools = tuple(sorted(set(role_tools.get(role.value, ())) & IN_PROCESS_TOOLS))
        population = None
    page_size = min(100, int(getattr(ctx, "max_page_size", 20)))
    graph_settings = getattr(ctx.core, "graph_settings", None)
    graph_max_call_depth = getattr(graph_settings, "max_call_depth", None)
    core_limits = getattr(ctx.core, "limits", None)
    core_max_depth = getattr(core_limits, "max_depth", None)
    packages_settings = getattr(getattr(ctx, "settings", None), "packages", None)
    packages_max_depth = getattr(packages_settings, "max_depth", None)
    depth_bounds = [MAX_TOOL_DEPTH, int(getattr(ctx, "max_depth", MAX_TOOL_DEPTH))]
    for candidate in (packages_max_depth, graph_max_call_depth, core_max_depth):
        if type(candidate) is int and candidate >= 1:
            depth_bounds.append(candidate)
    max_depth = max(1, min(depth_bounds))
    capability = CellCapability.issue(
        run_id=ctx.run_id,
        manifest_sha256=ctx.core.manifest_sha256,
        package_id=identity,
        package_sha256=package_sha,
        role=role,
        round=0,
        tools=tools,
        indexes=indexes,
        read_view_sha256=getattr(ctx.core, "read_view_sha256", None),
        entities=entities,
        max_queries=profile.max_queries,
        max_turns=profile.max_turns,
        page_size=page_size,
        max_depth=max_depth,
        max_result_bytes=bounds.max_result_bytes,
    )
    guidance = _bundle_for_cell(
        ctx,
        role=role,
        task=task,
        capability=capability,
        population=population,
    )
    spec = CellSpec(
        manifest_sha256=ctx.core.manifest_sha256,
        lane=Lane.HUNT,
        package_id=identity,
        package_sha256=package_sha,
        claim_id=None,
        role=role,
        persona="generalist",
        stack_profile="generic",
        strategy=None,
        task=task,
        task_input=dict(inputs),
        round=0,
        round_delta_sha256=None,
        evidence_set=tuple(sorted(set(entities))),
        guidance_bundle_sha256=guidance["bundle"]["sha256"],
        guidance_text=guidance["text"],
        provider=profile.provider,
        model=profile.model,
        reasoning=profile.reasoning,
        max_input_tokens=profile.max_input_tokens,
        max_output_tokens=profile.max_output_tokens,
        timeout_seconds=profile.timeout_seconds,
        output_schema=f"appsec-review/{schema}/1",
        validator_version=policy.POLICY,
    )
    return _Cell(
        spec,
        capability,
        kind,
        promoted_for_distinct=promoted,
        effective_fallback=effective_fallback,
        profile_override=profile,
        verifier_slot=verifier,
    )


def _bundle_for_cell(
    ctx: ReviewContext,
    *,
    role: Role,
    task: str,
    capability: CellCapability,
    population: Mapping[str, Any] | None,
) -> Mapping[str, Any]:
    if isinstance(ctx, ReviewContext):
        return ctx.bundle(
            role=role,
            persona="generalist",
            stack="generic",
            task=task,
            lane=Lane.HUNT,
            capability=capability,
            population=population,
        )
    lock = getattr(ctx, "_bundle_lock", None)
    if lock is None:
        lock = threading.Lock()
        try:
            ctx._bundle_lock = lock
        except AttributeError:
            lock = None
    cache = getattr(ctx, "_chain_bundles", None)
    if cache is None:
        cache = {}
        try:
            ctx._chain_bundles = cache
        except AttributeError:
            cache = None
    key = sha256_hex(
        {
            "role": role.value,
            "task": task,
            "tools": list(capability.tools),
            "indexes": list(capability.indexes),
            "max_queries": capability.max_queries,
            "max_turns": capability.max_turns,
            "page_size": capability.page_size,
        }
    )
    if lock is not None and cache is not None:
        with lock:
            cached = cache.get(key)
        if cached is not None:
            return cached
    built = ctx.bundle(
        role=role,
        persona="generalist",
        stack="generic",
        task=task,
        lane=Lane.HUNT,
        capability=capability,
        population=population,
    )
    if lock is not None and cache is not None:
        with lock:
            return cache.setdefault(key, built)
    return built


def _record(writer: LedgerWriter, cell: _Cell) -> None:
    assert cell.record is not None
    writer.cell_terminal(cell.record)
    if cell.outcome:
        for gap in cell.outcome.gaps:
            writer.record_gap(gap)


def _run_cell(
    ctx: ReviewContext,
    cell: _Cell,
    validate: Any,
    *,
    acquire_semaphore: bool = True,
    response_remediation_attempts: int | None = None,
    step_id: str | None = None,
    task_id: str | None = None,
) -> None:
    profile = cell.profile_override if cell.profile_override is not None else ctx.settings.profile_for(cell.spec.role)
    if not profile.enabled:
        cell.record, gap = _not_launched(cell, "model_profile_disabled", GapClass.CHAIN_GAP)
        cell.outcome = CellOutcome(cell.record, None, (gap,), (), (), False, {})
        return
    eff_remediation = _resolve_ctx_remediation_attempts(
        ctx, explicit=response_remediation_attempts
    )
    semaphore = getattr(ctx, "semaphore", None) if acquire_semaphore else None
    gate = semaphore.acquire(Lane.HUNT) if semaphore is not None else nullcontext()
    with gate:
        _run(
            ctx,
            cell,
            validate,
            capture=True,
            response_remediation_attempts=eff_remediation,
            step_id=step_id,
            task_id=task_id,
        )


def _independent(cell: _Cell, others: Sequence[ActorRecord], kind: str, panel: Sequence[VerifierSlot]) -> bool:
    """Whether this challenge counts: an own conversation, and a model apart from the earlier or the other checks."""
    actor = _actor(cell)
    if cell.verifier_slot is None:
        return policy.independent(actor, others, distinct_model=kind == "weakest_link_verifier")
    # One verifier may share the composer's model; the chain policy requires that not all of them do.
    return policy.independent(actor, others) and (
        same_model(actor.model, cell.spec.model) or stand_in_allowed(actor.model, models_beside(panel, cell.verifier_slot)))


@dataclass(frozen=True, slots=True)
class _ChallengePlan:
    proposal: policy.Proposal
    inputs: dict[str, Any]
    cell: _Cell
    peers: tuple[ActorRecord, ...]
    independent: bool
    reason: str | None
    validate: Callable[[Mapping[str, Any]], list[str]] | None


def _valid_candidate_edges(
    projection: Projection,
    ordered_claims: Sequence[str],
    edge_values: Sequence[Mapping[str, Any]],
) -> bool:
    for (left, right), item in zip(zip(ordered_claims, ordered_claims[1:]), edge_values):
        if not isinstance(item, Mapping):
            return False
        out_ent = item.get("output_entity")
        in_ent = item.get("input_entity")
        if not isinstance(out_ent, str) or not isinstance(in_ent, str):
            return False
        try:
            LogicalIdentity.parse(out_ent)
            LogicalIdentity.parse(in_ent)
        except ValueError:
            return False
        if out_ent not in projection.claims[left].claim.affected_entities:
            return False
        if in_ent not in projection.claims[right].claim.affected_entities:
            return False
    return True


def _load_component_severities(ctx: Any, explicit: Mapping[str, str] | None
                               ) -> dict[str, tuple[str | None, str | None]]:
    """The final technical rating of each claim and, for one that has a range instead, the range's upper end."""
    if explicit is not None:
        return {str(k): (str(v), None) for k, v in explicit.items() if isinstance(v, str) and v}
    receipts_root = getattr(ctx, "receipts_root", None)
    if receipts_root is None:
        return {}
    scores_file = Path(receipts_root).parent / "out" / "scores_and_findings" / "scores.json"
    if not scores_file.is_file():
        return {}
    try:
        doc = json.loads(scores_file.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise_machine_fault(exc)
        return {}
    return {cid: (rating.floor, None) if rating.floor == rating.ceiling else (None, rating.upper)
            for cid, rating in final_ratings(doc.get("scores", ())).items()}


def _component_risk(state: str, severity: str | None) -> tuple[int, int]:
    """``(unconfirmed, severity place)``, lower for a higher risk."""
    return int(state != ClaimState.CONFIRMED.value), _SEVERITY_PLACE.get(severity or "", len(_SEVERITY_PLACE))


@dataclass(frozen=True, slots=True)
class _ComposeBatch:
    identity: str
    component_ids: tuple[str, ...]
    admitted_pairs: tuple[tuple[str, str], ...]
    seed_hints: tuple[dict[str, Any], ...]
    candidate_limit: int
    #: Places in the queue of the batch's own pairs, which come first in ``admitted_pairs``; the others only
    #: complete a seed hint and belong to another batch.
    places: tuple[int, ...]

    @property
    def own(self) -> tuple[tuple[str, str], ...]:
        return self.admitted_pairs[:len(self.places)]


def _pair_id(pair: tuple[str, str]) -> str:
    return f"{pair[0]}>{pair[1]}"


def _gap_texts(*groups: Iterable[str]) -> list[str]:
    """Every gap text once, at the length the attack-chain manifest admits."""
    return sorted({text[:2000] for group in groups for text in group if text})


def _hint_pairs(hint: Mapping[str, Any]) -> list[tuple[str, str]]:
    steps = hint["component_claim_ids"]
    return list(zip(steps, steps[1:]))


def _batch_ends(pairs: Iterable[tuple[str, str]], count: int, size: int) -> array[int]:
    """Where each batch of the first ``count`` pairs ends: about ``size`` pairs long, twice that at most.

    A pair's own hash ends a batch, not its place in the queue. A finding that appears, disappears or changes its
    state between two attempts then changes the batches around its pairs only, and the recorded answers to all the
    others still fit.
    """
    shortest = (size + 1) // 2
    ends, start = array("Q"), 0
    for place, (left, right) in enumerate(islice(pairs, count), 1):
        length = place - start
        if length >= 2 * size or length >= shortest and not int.from_bytes(
                blake2b(f"{left}>{right}".encode(), digest_size=4).digest(), "big") % (size - shortest + 1):
            ends.append(place)
            start = place
    if start < count:
        ends.append(count)
    return ends


def _composer_batches(pairs: policy.LinkedPairs, ends: Sequence[int], hints: Sequence[dict[str, Any]],
                      admitted: Container[tuple[str, str]], candidate_limit: int) -> Iterator[_ComposeBatch]:
    """The batches that stop at ``ends``, each pair in exactly one, made while the pairs are read.

    ``candidate_limit`` bounds one batch's reply, not their sum. A seed hint goes to the batch of its first pair.
    A batch is named after its pairs, because its name is part of the request.
    """
    if len(ends) == 1:
        yield _compose_batch("attack-chain-composition", tuple(islice(pairs, ends[0])), range(ends[0]), hints,
                             admitted, candidate_limit)
        return
    placed: dict[int, list[dict[str, Any]]] = {}
    for hint in hints:
        first = min(pairs.named[pair] for pair in _hint_pairs(hint) if pair in admitted)
        placed.setdefault(bisect_right(ends, first), []).append(hint)
    ordered, start = iter(pairs), 0
    for index, end in enumerate(ends):
        own = tuple(islice(ordered, end - start))
        name = sha256_hex(own)[:16]
        yield _compose_batch(f"attack-chain-composition:{name}", own, range(start, end), placed.pop(index, ()),
                             admitted, candidate_limit)
        start = end


def _compose_batch(identity: str, own: Sequence[tuple[str, str]], places: Iterable[int],
                   hints: Sequence[dict[str, Any]], admitted: Container[tuple[str, str]],
                   candidate_limit: int) -> _ComposeBatch:
    """The batch over ``own`` pairs, with the other admitted pairs its hints need and only the findings they name."""
    pairs = dict.fromkeys([*own, *(pair for hint in hints for pair in _hint_pairs(hint) if pair in admitted)])
    named = {cid for pair in pairs for cid in pair} | {cid for hint in hints for cid in hint["component_claim_ids"]}
    return _ComposeBatch(identity, tuple(sorted(named)), tuple(pairs), tuple(hints), candidate_limit, tuple(places))


def _follow_ups(batch: _ComposeBatch, candidates: Sequence[Mapping[str, Any]],
                admitted: Container[tuple[str, str]]) -> list[_ComposeBatch]:
    """The batches for the pairs a full reply left no room for; none when it used every pair or has a single one."""
    used = {pair for candidate in candidates if isinstance(steps := candidate.get("component_claim_ids"), list)
            and all(isinstance(step, str) for step in steps) for pair in zip(steps, steps[1:])}
    left = [(pair, place) for pair, place in zip(batch.own, batch.places) if pair not in used]
    if not left or len(batch.places) == 1:
        return []
    half = (len(left) + 1) // 2
    parts = [left] if len(left) < len(batch.places) else [left[:half], left[half:]]
    follow_ups = []
    for number, part in enumerate(parts, 1):
        own = [pair for pair, _place in part]
        hints = [hint for hint in batch.seed_hints if set(own).intersection(_hint_pairs(hint))]
        follow_ups.append(_compose_batch(f"{batch.identity}.{number}", own, [place for _pair, place in part], hints,
                                         admitted, batch.candidate_limit))
    return follow_ups


def _recorded(work: Mapping[str, Any]) -> dict[str, Any]:
    """The accounting as the stage's document holds it: every count, and the first unfinished items by name."""
    return {**work, "unfinished": work["unfinished"][:MAX_UNFINISHED_ROWS],
            "unfinished_total": len(work["unfinished"])}


def _missing_points(record: Mapping[str, Any]) -> tuple[str, ...]:
    """What a finding of a chain still lacks. For one that every verifier confirmed, that is the machine check."""
    missing = {item["predicate"] for item in record.get("predicates", ())
               if item.get("required") and item.get("outcome") != "satisfied"}
    if record["state"] == ClaimState.SUPPORTED.value and machine_check_missing(panel_of(record)):
        return tuple(sorted(missing - {Predicate.MISSING_OR_INEFFECTIVE_GUARD.value} | {"machine_check_of_missing_guard"}))
    return tuple(sorted(missing)) or (
        ("independent_confirmation",) if record["state"] == ClaimState.SUPPORTED.value else ())


def compose(
    ctx: ReviewContext,
    projection: Projection,
    adjudications: Sequence[Mapping[str, Any]],
    *,
    seeds: Sequence[Mapping[str, Any]] = (),
    out_dir: Path,
    ledger_path: Path,
    stream: str,
    extra_verifier_claims: set[str] | frozenset[str] | None = None,
    component_severities: Mapping[str, str] | None = None,
    component_units: Mapping[str, str] | None = None,
    links: Callable[[Sequence[Finding]], FindingLinks] | None = None,
    vetting: VettingSettings = VettingSettings(),
    gate_decisions: Mapping[str, bool] | None = None,
    slots: Slots | None = default_slots,
    batch_pairs: int = DEFAULT_COMPOSE_BATCH_PAIRS,
) -> dict[str, Any]:
    """Verify cited per-finding paths and compose multi-finding attack-chain candidates when continuity exists.

    A chain is made of supported or confirmed findings whose severity reaches ``vetting`` and, when
    ``gate_decisions`` is given, that the issue gate let through. One that the gate has no decision for stays out
    with a gap: it could have been set aside. Every pair that ``links`` joins or a seed names is queued, highest
    risk first, and composed in batches until the queue is empty. Without ``links`` only the named pairs are.
    ``slots`` decides how many batches run side by side; ``None`` runs them on this thread.
    """
    bounds = ctx.settings.attack_chains
    paths, gaps = [], set()
    entity_cache: dict[tuple[Any, ...], Any] = {}
    for record in sorted(adjudications, key=lambda item: item["claim_id"]):
        if record["state"] not in {ClaimState.SUPPORTED.value, ClaimState.CONFIRMED.value}:
            continue
        cid = record["claim_id"]
        claim = projection.claims[cid].claim
        counted = set(record.get("counted_relation_ids", ()))
        pred = next((p for p in record["predicates"] if p["predicate"] == finding_paths.REACH), {})
        # The same citation set as in the finding package.
        direct = sorted({r for p in record["predicates"] for r in p.get("supporting", ())})
        relations = projection.relations.get(cid, ())
        analyst = sorted(r.relation_id for r in relations if r.kind.value == "supports" and r.complete
                         and r.admissibility.value == "analyst_assessed")
        cited = set(direct + analyst)
        counter = set(pred.get("contradicting", ())) & counted
        candidates = [r for r in relations if r.entity_kind == "dataflow_path" and r.predicate.value == finding_paths.REACH
                      and r.provenance is None and (r.relation_id in cited and r.kind.value == "supports"
                      or finding_paths.cited_alternate(r, cells=projection.cells))]
        if not candidates:
            gaps.add("reported_findings_without_cited_graph_path")
        for relation in sorted(candidates, key=lambda r: r.relation_id):
            path = finding_paths.assess(
                ctx, record, claim, relation,
                counted=relation.relation_id in counted, counter_ids=counter, cache=entity_cache,
            )
            if path["status"] != "statically_supported":
                gaps.add("reported_finding_path_not_statically_supported")
            ctx.schemas.validate("finding-path", path)
            paths.append(path)

    max_links = bounds.max_links
    components: dict[str, policy.Component] = {}
    severities = _load_component_severities(ctx, component_severities)
    reported = below_severity = not_admitted = 0
    without_record: list[str] = []
    for record in sorted(adjudications, key=lambda item: item["claim_id"]):
        if record["state"] not in {ClaimState.SUPPORTED.value, ClaimState.CONFIRMED.value}:
            continue
        cid = record["claim_id"]
        reported += 1
        if not vetting.admits(*severities.get(cid, (None, None))):
            below_severity += 1
            continue
        if gate_decisions is not None and cid not in gate_decisions:
            without_record.append(cid)
            continue
        if gate_decisions is not None and not gate_decisions[cid]:
            not_admitted += 1
            continue
        state = ClaimState(record["state"])
        missing = _missing_points(record)
        requires_extra = (cid in extra_verifier_claims) if extra_verifier_claims is not None else True
        components[cid] = policy.Component(cid, record["adjudication_id"], state, missing, requires_extra)

    if below_severity:
        gaps.add(f"attack_chain_findings_left_out: {below_severity} of {reported} supported or confirmed findings are "
                 f"below the vetting severity ({', '.join(vetting.severities)})")
    if not_admitted:
        gaps.add(f"attack_chain_findings_left_out: {not_admitted} of {reported} supported or confirmed findings were "
                 "set aside before they were vetted")
    if without_record:
        gaps.add(f"attack_chain_findings_left_out: {len(without_record)} of {reported} supported or confirmed findings "
                 "have no record of the issue gate in this attempt; links.left_out_without_gate_record lists them")

    hints: list[dict[str, Any]] = []
    seeds_rejected = 0
    for seed in seeds:
        raw_seed = seed.get("seed") if isinstance(seed, Mapping) else None
        steps = raw_seed.get("steps", ()) if isinstance(raw_seed, Mapping) else ()
        proposal_claims = (
            seed.get("proposal_claims")
            if isinstance(seed, Mapping) and isinstance(seed.get("proposal_claims"), Mapping)
            else {}
        )
        step_ids = [proposal_claims.get(step.get("proposal_id")) for step in steps if isinstance(step, Mapping)]
        if (
            not steps
            or len(step_ids) != len(steps)
            or not 2 <= len(step_ids) <= max_links
            or len(set(step_ids)) != len(step_ids)
            or any(not isinstance(cid, str) or cid not in components for cid in step_ids)
        ):
            seeds_rejected += 1
            continue
        hints.append({"component_claim_ids": step_ids})

    accounting = dict(
        proposed=0,
        admitted=0,
        assessed=0,
        capped=0,
        rejected=0,
        deduplicated=0,
        seeds_received=len(seeds),
        seeds_rejected=seeds_rejected,
    )
    exploration: dict[str, Any] = {
        "expanded": 0,
        "limit": 1 if bounds.max_expansions == ALL else bounds.max_expansions,
        "frontier": [],
        "frontier_truncated": False,
        "eligible": 0,
        "remaining": 0,
    }
    writer = LedgerWriter(ledger_path, stream)
    link_record: dict[str, Any] = {"reported": reported, "left_out_below_vetting_severity": below_severity,
                                   "left_out_not_admitted": not_admitted,
                                   "left_out_without_gate_record": without_record, "findings": len(components),
                                   "confirmed": sum(part.state is ClaimState.CONFIRMED for part in components.values()),
                                   "pairs": 0}

    def nothing() -> dict[str, Any]:
        return _finish(writer, {"finding_paths": paths, "candidates": [], "gaps": _gap_texts(gaps),
                                "accounting": accounting, "exploration": exploration, "expected_cells": {},
                                "links": link_record})

    if len(components) < 2 or ctx.settings.rounds.max_attack_chains == 0:
        return nothing()

    has_producers = bool(bounds.continuity_producers)
    native_facts = _native_facts(ctx) if policy.SAME_NATIVE_EXECUTABLE in bounds.derived_continuity else None
    if not has_producers and native_facts is None:
        return nothing()

    ids = sorted(components)
    predicates = {cid: projection.claims[cid].claim.security_predicate.value for cid in ids}
    risk = {cid: _component_risk(components[cid].state.value, next(filter(None, severities.get(cid, ())), None))
            for cid in ids}
    executables = ({cid: _executables(ctx, projection.claims[cid].claim, native_facts) for cid in ids}
                   if native_facts is not None else dict.fromkeys(ids, frozenset()))
    linked = FindingLinks()
    if links is None:
        gaps.add("attack_chain_links_not_looked_up: only the pairs that chain seeds name are composed")
    else:
        with retrieval_caller(job_id=JOB_ID, caller_kind="attack_chain_links"):
            linked = links([Finding(
                cid, predicates[cid], components[cid].state is ClaimState.CONFIRMED, risk[cid],
                own_places(projection.claims[cid].claim, projection.relations.get(cid, ()),
                           lambda identity: _entity_location(ctx, identity)), executables[cid]) for cid in ids])
        gaps.update(map(str, linked.gaps))
    pairs = policy.LinkedPairs(linked.pairs, [hint["component_claim_ids"] for hint in hints], risk)
    eligible = len(pairs)
    link_record |= {**linked.document(), "pairs": eligible, "pairs_named_by_seeds": len(pairs.named)}
    pair_count = limit_count(bounds.max_expansions, eligible)
    admitted = pairs.head(pair_count)
    usable = [hint for hint in hints if any(pair in admitted for pair in _hint_pairs(hint))]
    if len(usable) < len(hints):
        gaps.add(f"{len(hints) - len(usable)} of {len(hints)} seed hints name no pair of findings that is composed")
    if not eligible:
        return nothing()

    environment = str(ctx.core.manifest["target_snapshot"])
    batch_size = max(1, int(batch_pairs))
    ends = [pair_count] if pair_count <= batch_size else _batch_ends(pairs, pair_count, batch_size)
    queue = LongQueue(_composer_batches(pairs, ends, usable, admitted, bounds.max_candidates_per_composition),
                      len(ends))
    assess_limit = ctx.settings.rounds.max_attack_chains

    def prepare(batch: _ComposeBatch) -> _Cell:
        entities = tuple(sorted({ref for cid in batch.component_ids
                                 for ref in projection.claims[cid].claim.affected_entities}))
        batch_inputs = {
            "environment": environment,
            "components": [
                {
                    **policy.request_component(components[cid]),
                    "affected_entities": list(projection.claims[cid].claim.affected_entities),
                    "security_predicate": predicates[cid],
                    "weakness_cwe": projection.claims[cid].claim.weakness_cwe,
                }
                for cid in batch.component_ids
            ],
            "admitted_pairs": [
                {
                    "from_claim_id": left,
                    "to_claim_id": right,
                    "same_native_executable": bool(executables[left] & executables[right]),
                    "links": [{"kind": link.kind, "evidence": link.evidence} for link in pairs.links((left, right))],
                }
                for left, right in batch.admitted_pairs
            ],
            "seed_hints": list(batch.seed_hints),
            "output_contract": ctx.schemas.documents["chain-composer-result.schema.json"],
            "candidate_limit": batch.candidate_limit,
            "max_links": max_links,
        }
        return _cell(ctx, "composer", batch_inputs, entities, batch.identity)

    expected: dict[str, str] = {}
    records: list[dict[str, Any]] = []
    seen: set[str] = set()
    any_succeeded = False
    pair_work = PlaceAccounting("attack_chain_pairs", eligible)
    pair_work.settle(range(pair_count, eligible), "waiting", f"beyond max_expansions={bounds.max_expansions}")

    def finish(batch: _ComposeBatch, cell: _Cell) -> None:
        nonlocal any_succeeded
        _record(writer, cell)
        expected[cell.cell_id] = Lane.HUNT.value
        if cell.outcome and cell.outcome.result is not None:
            any_succeeded = True
            result = cell.outcome.result
            gaps.update(g for g in result.get("gaps", ()) if isinstance(g, str) and g)
            raw_candidates = list(result["candidates"])
            again: set[int] = set()
            if len(raw_candidates) >= batch.candidate_limit:
                follow_ups = _follow_ups(batch, raw_candidates, admitted)
                queue.extend(follow_ups)
                again = {place for item in follow_ups for place in item.places}
                if not follow_ups:
                    gaps.add(f"{batch.identity}: the reply is full with {len(raw_candidates)} candidates "
                             f"(max_candidates_per_composition={batch.candidate_limit}); its "
                             f"{len(batch.places)} pairs may form more chains")
            pair_work.settle((place for place in batch.places if place not in again), "done")
            accounting["proposed"] += len(raw_candidates)
            composer_actor = _actor(cell)
            for candidate in raw_candidates:
                ordered = candidate.get("component_claim_ids") or ()
                edge_values = candidate.get("edges") or ()
                objective = candidate.get("objective", "")
                prereq_raw = candidate.get("prerequisites") or ()
                if (
                    not isinstance(ordered, list)
                    or not 2 <= len(ordered) <= max_links
                    or len(set(ordered)) != len(ordered)
                    or not isinstance(edge_values, list)
                    or len(edge_values) != len(ordered) - 1
                    or not isinstance(objective, str)
                    or not 1 <= len(objective) <= 1000
                    or any(cid not in components for cid in ordered)
                    or any(pair not in admitted for pair in zip(ordered, ordered[1:]))
                    or not _valid_candidate_edges(projection, ordered, edge_values)
                ):
                    accounting["rejected"] += 1
                    gaps.add("candidate_rejected:nonadjudicated_component_or_unadmitted_edge")
                    continue
                prerequisites = tuple(
                    sorted({p for p in prereq_raw if isinstance(p, str) and 1 <= len(p) <= 2000})
                )
                edges = tuple(
                    _empty_edge(left, right, item["output_entity"], item["input_entity"])
                    for (left, right), item in zip(zip(ordered, ordered[1:]), edge_values)
                )
                parts = tuple(components[cid] for cid in ordered)
                chain_id = policy.chain_identity(parts, edges, objective, environment)
                if chain_id in seen:
                    accounting["deduplicated"] += 1
                    continue
                try:
                    _ = policy.Proposal(chain_id, objective, environment, parts, edges, prerequisites, composer_actor)
                except ValueError:
                    accounting["rejected"] += 1
                    gaps.add("candidate_rejected:invalid_proposal_contract")
                    continue
                seen.add(chain_id)
                is_capped = assess_limit != ALL and accounting["assessed"] >= assess_limit
                if not is_capped:
                    resolved = [_resolve(ctx, edge, environment) for edge in edges]
                    edges = tuple(item[0] for item in resolved)
                    gaps.update(gap for item in resolved for gap in item[1])
                    accounting["assessed"] += 1
                else:
                    accounting["capped"] += 1
                proposal = policy.Proposal(chain_id, objective, environment, parts, edges, prerequisites, composer_actor)
                artifact = _write(ctx, out_dir / f"{chain_id}.proposal.json", policy.document(proposal))
                writer.propose_chain(proposal, artifact)
                records.append(
                    {
                        "chain_id": chain_id,
                        "components": [{"claim_id": part.claim_id, "state": part.state.value} for part in parts],
                        "requires_extra_verifier": proposal.requires_extra_verifier,
                        "artifact": policy.document(artifact),
                        "disposition": "capped" if is_capped else "assessed",
                    }
                )
        else:
            assert cell.record is not None
            reason = f"composition {cell.record.status.value}"
            gaps.add(f"composition:{cell.record.status.value}")
            if cell.record.status is CellStatus.NOT_LAUNCHED:
                # No later batch can be launched either: name their pairs instead of a cell for each batch.
                for item in (batch, *queue.follow_ups):
                    pair_work.settle(item.places, "waiting", reason)
                made = len(ends) - queue.unmade
                pair_work.settle(range(ends[made - 1] if made else 0, pair_count), "waiting", reason)
                queue.clear()
            else:
                pair_work.settle(batch.places, "failed", reason)

    step_id, task_id = _telemetry_ids("composer", stream)
    if len(ends) == 1 or not ctx.settings.profile_for(TASKS["composer"][1]).enabled:
        slots = None
    semaphore = getattr(ctx, "semaphore", None)
    with semaphore.acquire(Lane.HUNT) if semaphore is not None else nullcontext():
        drain_queue(
            queue, prepare,
            lambda cell: _run_cell(ctx, cell, lambda res: ctx.schemas.errors("chain-composer-result", res),
                                   acquire_semaphore=False, step_id=step_id, task_id=task_id),
            finish, slots=slots, name="chain-composer", failed=lambda: _mark_aborted(ctx))

    work, unfinished = pair_work.close(map(_pair_id, pairs), rows=MAX_UNFINISHED_ROWS)
    next_pair = pair_work.first("waiting")
    exploration = {
        "expanded": work["done"] + work["failed"],
        "limit": eligible if bounds.max_expansions == ALL else bounds.max_expansions,
        "frontier": [] if next_pair is None else [
            {"from_claim_id": left, "to_claim_id": right} for left, right in islice(pairs, next_pair, next_pair + 1)],
        "frontier_truncated": next_pair is not None,
        "eligible": eligible,
        "remaining": work["waiting"],
    }
    if unfinished:
        gaps.add(unfinished)
    if accounting["capped"]:
        gaps.add(f"{accounting['capped']} of {len(records)} attack-chain candidates were not assessed "
                 f"(max_attack_chains={ctx.settings.rounds.max_attack_chains})")
    accounting["admitted"] = len(records)
    if any_succeeded and not records:
        gaps.add("no_meaningful_chain_candidates_proposed")

    if accounting["seeds_rejected"]:
        gaps.add("seed_hints_rejected:nonadjudicated_or_invalid_components")
    if not bounds.continuity_producers:
        gaps.add("no_commissioned_native_continuity_producer; source narratives cannot prove chain continuity")

    component_meta = {
        cid: {
            "severity": severities.get(cid, (None, None))[0],
            "predicate": predicates[cid],
            "weakness_cwe": projection.claims[cid].claim.weakness_cwe,
            "unit_key": str((component_units or {}).get(cid) or ""),
            "state": components[cid].state.value,
        }
        for cid in ids
    }
    return _finish(
        writer,
        {
            "finding_paths": paths,
            "work_accounting": work,
            "candidates": sorted(records, key=lambda item: item["chain_id"]),
            "gaps": _gap_texts(gaps),
            "accounting": accounting,
            "exploration": exploration,
            "expected_cells": expected,
            "component_meta": component_meta,
            "links": link_record,
        },
    )


def challenge(
    ctx: ReviewContext,
    composition: Mapping[str, Any],
    previous: Mapping[str, Any] | None,
    *,
    kind: str,
    out_dir: Path,
    ledger_path: Path,
    stream: str,
    slots: Slots | None = default_slots,
) -> dict[str, Any]:
    """Challenge every composed chain, highest risk first; ``slots`` as in :func:`compose`."""
    if kind not in {"refuter", "weakest_link_verifier"}:
        raise IntegrityError("unknown chain challenge kind")
    writer = LedgerWriter(ledger_path, stream)
    if not composition["candidates"]:
        result: dict[str, Any] = {"challenges": [], "expected_cells": {}}
        if kind == "weakest_link_verifier":
            manifest = {
                "schema": ATTACK_CHAIN_MANIFEST_SCHEMA,
                "run_id": ctx.run_id,
                "items": [],
                **{key: composition[key] for key in ("finding_paths", "gaps", "accounting", "exploration")},
            }
            ctx.schemas.validate("attack-chain-manifest", manifest)
            for gap in manifest["gaps"]:
                writer.record_gap(make_gap(GapClass.CHAIN_GAP, "attack_chains", gap))
            result["attack_chain_manifest"] = policy.document(_write(ctx, out_dir / "manifest.json", manifest))
            result["gaps"] = manifest["gaps"]
        return _finish(writer, result)

    if kind == "weakest_link_verifier" and previous is None:
        raise IntegrityError("weakest-link verification requires the prior refuter stage output")

    # Rows of thousands of chains stay on disk; what is kept for each is its name and its place in the order.
    results = RowSpool(ledger_path.parent)
    expected: dict[str, str] = {}
    candidates, refutations = composition["candidates"], previous["challenges"] if previous else ()
    prior = {item["chain_id"]: place for place, item in enumerate(refutations)}
    meta = composition.get("component_meta") or {}

    def chain_risk(summary: Mapping[str, Any]) -> tuple[int, float, str]:
        parts = [_component_risk(part["state"], (meta.get(part["claim_id"]) or {}).get("severity"))
                 for part in summary["components"]]
        return (sum(part[0] for part in parts), sum(part[1] for part in parts) / len(parts), summary["chain_id"])

    # Several verifiers each check every chain on their own; ``None`` is the only challenger of its kind.
    panel = panel_slots(ctx.settings) if kind == "weakest_link_verifier" else ()
    names: tuple[str | None, ...] = tuple(slot.name for slot in panel) or (None,)

    def unit(chain_id: str, name: str | None) -> str:
        return chain_id if name is None else f"{chain_id}:{name}"

    order: list[tuple[tuple[int, float, str], int]] = []
    uncapped = 0
    for place, entry in enumerate(candidates):
        summary = _summary(entry)
        if kind != "weakest_link_verifier" or summary["requires_extra_verifier"]:
            order.append((chain_risk(summary), place))
            uncapped += entry["disposition"] != "capped"
    order.sort()

    def prepare(item: tuple[int, str | None]) -> _ChallengePlan:
        place, name = item
        # One proposal at a time: thousands of them don't fit into memory together.
        entry = candidates[place]
        proposal, capped = _proposal(ctx, entry), entry["disposition"] == "capped"
        if kind == "weakest_link_verifier":
            neutral = {
                "chain_id": proposal.chain_id,
                "environment": proposal.environment,
                "edges": [policy.document(edge) for edge in proposal.edges],
            }
        else:
            neutral = {key: value for key, value in policy.document(proposal).items() if key != "composer"}
        neutral["components"] = [policy.request_component(comp) for comp in proposal.components]
        inputs = {
            "chain": neutral,
            "weakest_first": [
                {"edge_index": index, "dimension": item.dimension.value, "outcome": item.outcome.value}
                for index, edge in enumerate(proposal.edges)
                for item in sorted(
                    edge.obligations,
                    key=lambda value: (value.outcome is ContinuityOutcome.SATISFIED, value.dimension.value),
                )
            ],
            "output_contract": ctx.schemas.documents["chain-challenge-result.schema.json"],
        }
        entities = tuple(
            sorted({identity for edge in proposal.edges for identity in (edge.output_entity, edge.input_entity)})
        )
        peers = [proposal.composer]
        if kind == "weakest_link_verifier" and proposal.chain_id in prior:
            peers.append(_challenge(ctx, refutations[prior[proposal.chain_id]]).actor)
        cell = _cell(ctx, kind, inputs, entities, proposal.chain_id, peers=peers, verifier=name)
        independent = _independent(cell, peers, kind, panel)
        reason: str | None = None
        if capped:
            reason = "max_attack_chains"
        elif not independent:
            reason = "independence_not_established"
        validate_fn: Callable[[Mapping[str, Any]], list[str]] | None = None
        if reason is None:
            expected_keys = [
                (index, dimension.value)
                for index in range(len(proposal.edges))
                for dimension in ContinuityDimension
            ]

            def validate(
                res: Mapping[str, Any],
                *,
                _chain_id: str = proposal.chain_id,
                _expected: list[tuple[int, str]] = expected_keys,
            ) -> list[str]:
                errors = list(ctx.schemas.errors("chain-challenge-result", res))
                if not errors:
                    keys = [(item["edge_index"], item["dimension"]) for item in res["checks"]]
                    if res["chain_id"] != _chain_id or sorted(keys) != sorted(_expected):
                        errors.append("challenge must account for each edge and dimension exactly once")
                return errors

            validate_fn = validate
        return _ChallengePlan(proposal, inputs, cell, tuple(peers), independent, reason, validate_fn)

    done: list[str] = []
    failed: dict[str, str] = {}
    waiting: dict[str, str] = {}

    def finish(item_of: tuple[int, str | None], plan: _ChallengePlan) -> None:
        identity = unit(plan.proposal.chain_id, item_of[1])
        proposal = plan.proposal
        inputs = plan.inputs
        cell = plan.cell
        # Checked again on the model that answered: a refusal can have moved the challenge to another one.
        independent = plan.independent and _independent(cell, plan.peers, kind, panel)
        reason = plan.reason
        if reason is not None:
            cell.record, gap = _not_launched(cell, reason, GapClass.CHAIN_GAP)
            writer.record_gap(gap)
        _record(writer, cell)
        expected[cell.cell_id] = Lane.HUNT.value
        edges = tuple(
            _empty_edge(edge.from_claim_id, edge.to_claim_id, edge.output_entity, edge.input_entity)
            for edge in proposal.edges
        )
        challenge_gaps: list[str] = [reason] if reason else []
        receipt: policy.Artifact | None = None
        request_sha = sha256_hex(inputs)
        if cell.outcome and cell.outcome.receipt_paths:
            receipt_path = cell.outcome.receipt_paths[-1]
            receipt = policy.Artifact(
                receipt_path.resolve().relative_to(ctx.run_root.resolve()).as_posix(),
                file_sha256(receipt_path),
            )
            stored = json.loads(receipt_path.read_text(encoding="utf-8"))
            request_sha = stored["turns"][0]["request_sha256"]
        if cell.outcome and cell.outcome.result is not None:
            cell_result = cell.outcome.result
            challenge_gaps.extend(g for g in cell_result.get("gaps", ()) if isinstance(g, str) and g)
            resolved_edges: list[policy.Edge] = []
            for index, edge in enumerate(edges):
                checks = [check for check in cell_result["checks"] if check["edge_index"] == index]
                resolved, resolution_gaps = _resolve(
                    ctx,
                    edge,
                    proposal.environment,
                    cites={ref for check in checks for ref in check["cites"]},
                )
                obligations: list[policy.Obligation] = []
                for obligation in resolved.obligations:
                    refs = next(
                        check["cites"] for check in checks if check["dimension"] == obligation.dimension.value
                    )
                    obligations.append(
                        policy.Obligation(
                            obligation.dimension,
                            tuple(
                                ref
                                for ref in obligation.evidence
                                if ref.relation_id in refs or ref.index.startswith(policy.DERIVED_INDEX_PREFIX)
                            ),
                        )
                    )
                resolved_edges.append(replace(resolved, obligations=tuple(obligations)))
                challenge_gaps.extend(resolution_gaps)
            edges = tuple(resolved_edges)
        assert cell.record is not None
        item = policy.Challenge(
            policy.challenge_identity(proposal.chain_id, kind, _actor(cell)),
            proposal.chain_id,
            kind,
            _actor(cell),
            cell.record.status.value,
            request_sha,
            receipt,
            edges,
            independent,
            tuple(sorted({g[:2000] for g in challenge_gaps if g})),
        )
        writer.challenge_chain(item)
        document = policy.document(item)
        reference = _write(ctx, ledger_path.parent / "challenges" / f"{item.challenge_id}.json", document)
        results.add(item.challenge_id, {
            **{key: value for key, value in document.items() if key not in {"edges", "gaps"}},
            "gap_count": len(item.gaps), "artifact": policy.document(reference)})
        if cell.outcome and cell.outcome.result is not None:
            done.append(identity)
        elif reason == "max_attack_chains" or (reason is None and cell.record.status is CellStatus.NOT_LAUNCHED):
            waiting[identity] = reason or f"{kind} {cell.record.status.value}"
        else:
            failed[identity] = reason or f"{kind} {cell.record.status.value}"

    step_id, task_id = _telemetry_ids(kind, stream)

    def run(plan: _ChallengePlan) -> None:
        if plan.reason is None:
            _run_cell(ctx, plan.cell, plan.validate, acquire_semaphore=False, step_id=step_id, task_id=task_id)

    if uncapped * len(names) <= 1:
        slots = None
    semaphore = getattr(ctx, "semaphore", None)
    with semaphore.acquire(Lane.HUNT) if semaphore is not None else nullcontext():
        drain_queue(deque((place, name) for _risk, place in order for name in names), prepare, run, finish, slots=slots, name=f"chain-{kind}",
                    failed=lambda: _mark_aborted(ctx))

    work = account(f"attack_chain_{kind}s", (unit(risk[-1], name) for risk, _place in order for name in names), done=done,
                   failed=failed, waiting=waiting)
    result = {"challenges": results.rows(), "expected_cells": expected, "work_accounting": _recorded(work)}
    if gap := unfinished_gap(work):
        result["gaps"] = [gap]
    if kind == "weakest_link_verifier":
        assert previous is not None
        manifest = _publish(ctx, composition, previous, result, out_dir=out_dir, writer=writer)
        result["attack_chain_manifest"] = policy.document(_write(ctx, out_dir / "manifest.json", manifest))
        result["gaps"] = manifest["gaps"]
    return _finish(writer, result)


def _summary(entry: Mapping[str, Any]) -> Mapping[str, Any]:
    """A composed candidate's identity, components and required checks; older documents hold the whole proposal."""
    if "proposal" not in entry:
        return entry
    proposal = policy.proposal_from_json(entry["proposal"])
    return {"chain_id": proposal.chain_id, "requires_extra_verifier": proposal.requires_extra_verifier,
            "components": [{"claim_id": part.claim_id, "state": part.state.value} for part in proposal.components]}


def _proposal(ctx: ReviewContext, entry: Mapping[str, Any]) -> policy.Proposal:
    proposal = policy.proposal_from_json(read_artifact(ctx.run_root, entry["artifact"]))
    if (proposal != policy.proposal_from_json(entry["proposal"]) if "proposal" in entry
            else proposal.chain_id != entry["chain_id"]):
        raise IntegrityError("chain proposal artifact and composition output disagree")
    return proposal


def _challenge(ctx: ReviewContext, item: Mapping[str, Any]) -> policy.Challenge:
    """A challenge of an earlier stage, whose document holds it whole or by reference."""
    return policy.challenge_from_json(item if "artifact" not in item else read_artifact(ctx.run_root, item["artifact"]))


def _publish(
    ctx: ReviewContext,
    composition: Mapping[str, Any],
    refutations: Mapping[str, Any],
    verifications: Mapping[str, Any],
    *,
    out_dir: Path,
    writer: LedgerWriter,
) -> dict[str, Any]:
    by_chain: dict[str, list[tuple[Mapping[str, Any], int]]] = {}
    for stage in (refutations, verifications):
        for place, item in enumerate(stage["challenges"]):
            by_chain.setdefault(item["chain_id"], []).append((stage, place))
    items = RowSpool(writer.path.parent)
    gaps: list[str] = [*composition.get("gaps", ()), *refutations.get("gaps", ()), *verifications.get("gaps", ())]
    chain_gaps: list[str] = []
    meta_map = composition.get("component_meta") or {}
    for entry in composition["candidates"]:
        proposal = _proposal(ctx, entry)
        challenges = tuple(
            sorted((_challenge(ctx, stage["challenges"][place])
                    for stage, place in by_chain.get(proposal.chain_id, ())),
                   key=lambda item: item.challenge_id)
        )
        verified = sum(item.kind == "weakest_link_verifier" for item in challenges)
        if verified not in {0, max(1, len(panel_slots(ctx.settings)))}:
            raise IntegrityError("an attack chain was not given to every configured verifier")
        status, limitations = policy.decide(proposal, challenges)
        boundary_counted = all(
            item.outcome is ContinuityOutcome.SATISFIED
            for edge in proposal.edges
            for item in edge.obligations
            if item.dimension is ContinuityDimension.TRUST_BOUNDARY
        )
        step_findings = [
            ChainStepFinding(
                claim_id=comp.claim_id,
                standalone_severity=meta_map.get(comp.claim_id, {}).get("severity"),
                security_predicate=str(meta_map.get(comp.claim_id, {}).get("predicate") or ""),
                unit_key=str(meta_map.get(comp.claim_id, {}).get("unit_key") or ""),
                weakness_cwe=meta_map.get(comp.claim_id, {}).get("weakness_cwe"),
                state=comp.state.value,
            )
            for comp in proposal.components
        ]
        edge_meta = [
            {
                "satisfied_dimensions": [
                    ob.dimension.value for ob in edge.obligations if ob.outcome is ContinuityOutcome.SATISFIED
                ]
            }
            for edge in proposal.edges
        ]
        composed_sev, crossings = policy.evaluate(
            step_findings,
            edge_metadata=edge_meta,
            settings=AttackChainCompositionSettings(max_steps=ctx.settings.attack_chains.max_links),
            status=status,
        )
        if status in {ChainStatus.CONFIRMED, ChainStatus.QUALIFIED_SUPPORTED} and any(
            step.standalone_severity is None for step in step_findings
        ):
            chain_gaps.append(f"chain_component_severity_missing:{proposal.chain_id}")
        crossing_docs = [item.to_json() for item in crossings]
        artifact = {
            "schema": policy.CHAIN_SCHEMA,
            "run_id": ctx.run_id,
            "proposal": policy.document(proposal),
            "challenges": [policy.document(item) for item in challenges],
            "status": status.value,
            "limitations": list(limitations),
            "assessment": {
                "objective": proposal.objective,
                "path_confidence": {
                    ChainStatus.CONFIRMED: "evidence_complete",
                    ChainStatus.QUALIFIED_SUPPORTED: "qualified",
                    ChainStatus.REFUTED: "defeated",
                    ChainStatus.INSUFFICIENT_EVIDENCE: "unavailable",
                }[status],
                "prerequisites": list(proposal.prerequisites),
                "boundary_exposure": "counted" if boundary_counted else "unresolved",
                "remediation_choke_points": [],
                "shipment_decision": "not_assessed_by_chain_policy",
                "composed_severity": composed_sev,
                "chain_boundary_crossings": crossing_docs,
            },
        }
        ctx.schemas.validate("attack-chain", artifact)
        reference = _write(ctx, out_dir / f"{proposal.chain_id}.json", artifact)
        decision = policy.Decision(
            proposal.chain_id,
            status,
            limitations,
            tuple(item.challenge_id for item in challenges),
            reference,
        )
        writer.decide_chain(decision)
        if status is not ChainStatus.CONFIRMED:
            writer.record_gap(
                make_gap(GapClass.CHAIN_GAP, proposal.chain_id, f"{status.value}:{';'.join(limitations)}")
            )
            chain_gaps.append(f"{proposal.chain_id}:{status.value}")
        items.add(
            "",
            {
                "chain_id": proposal.chain_id,
                "status": status.value,
                "component_claim_ids": [component.claim_id for component in proposal.components],
                "limitations": list(limitations),
                "disposition": entry["disposition"],
                "artifact": policy.document(reference),
                "composed_severity": composed_sev,
                "chain_boundary_crossings": crossing_docs,
            },
        )

    counters = composition["accounting"]
    if (
        counters["admitted"] != len(items)
        or counters["admitted"] != counters["assessed"] + counters["capped"]
        or counters["proposed"] != counters["admitted"] + counters["rejected"] + counters["deduplicated"]
    ):
        raise IntegrityError("attack-chain candidate accounting is not exact")
    manifest = {
        "schema": ATTACK_CHAIN_MANIFEST_SCHEMA,
        "run_id": ctx.run_id,
        "finding_paths": list(composition.get("finding_paths", ())),
        "items": items.rows(),
        "gaps": _gap_texts(gaps, chain_gaps),
        "accounting": dict(counters),
        "exploration": dict(composition["exploration"]),
    }
    deque(ctx.schemas.checked_rows("attack-chain-manifest", manifest, "items"), maxlen=0)
    for gap in manifest["gaps"]:
        writer.record_gap(make_gap(GapClass.CHAIN_GAP, "attack_chains", gap))
    return manifest


def _finish(writer: LedgerWriter, result: Mapping[str, Any]) -> dict[str, Any]:
    receipt = writer.seal()
    return {**result, "ledger_shard": {"events": receipt.event_count, "sha256": file_sha256(writer.path)}}


Read = Callable[[policy.Artifact], object]


def verify_publication(run_root: Path, projection: Projection, reference: Mapping[str, Any], schemas,
                       run_id: str, *, read: Read | None = None) -> dict[str, Any]:
    """Revalidate the manifest and every bound pre-publication artifact against the single ledger.

    ``read`` hears of every file the check depends on, with the hash the file had.
    """
    manifest: dict[str, Any] = {}
    for manifest in verified_chains(run_root, projection, reference, schemas, run_id, read=read):
        pass
    return manifest


def verified_chains(run_root: Path, projection: Projection, reference: Mapping[str, Any], schemas,
                    run_id: str, *, read: Read | None = None) -> Iterator[dict[str, Any]]:
    """:func:`verify_publication` step by step: the manifest once checked, and again after each checked chain."""
    manifest, receipts_root = verify_manifest(run_root, projection, reference, schemas, run_id, read=read)
    yield manifest
    composers: set[ActorRecord] = set()
    for item in manifest["items"]:
        _verify_chain(run_root, projection, item, schemas, run_id, receipts_root, composers, read)
        yield manifest


def verify_manifest(run_root: Path, projection: Projection, reference: Mapping[str, Any], schemas,
                    run_id: str, *, read: Read | None = None) -> tuple[dict[str, Any], Path]:
    """The manifest, whose rows stay on disk, checked against the ledger, and the folder of its cell receipts."""
    manifest = read_artifact(run_root, reference, rows=("items",), read=read)
    parts = Path(reference["path"]).parts
    receipts_root = run_root / "data" / "jobs" / JOB_ID / "cells"
    if len(parts) > 4 and parts[:2] == ("jobs", JOB_ID):
        from appsec_review.runtime.release import read_document
        from appsec_review.storage.shared import safe_path
        attempt_path = Path(*parts[:4])
        claim_file = safe_path(run_root, (attempt_path / "claim.json").as_posix())
        if claim_file.is_file():
            claim = read_document(claim_file)
            if (claim.get("job_id"), claim.get("run_id"), claim.get("attempt_id")) != (JOB_ID, run_id, parts[3]):
                raise IntegrityError("chain manifest belongs to another attempt")
        receipts_root = run_root / attempt_path / "cells"
    elif len(parts) > 5 and parts[:4] == ("data", "jobs", JOB_ID, "attempts"):
        from appsec_review.runtime.release import read_document
        from appsec_review.storage.shared import safe_path
        attempt_path = Path(*parts[:5])
        claim = read_document(safe_path(run_root, (attempt_path / "claim.json").as_posix()))
        if (claim.get("job_id"), claim.get("run_id"), claim.get("attempt_id")) != (JOB_ID, run_id, parts[4]):
            raise IntegrityError("chain manifest belongs to another attempt")
        if claim.get("recovery_boundary") == "whole_job":
            receipts_root = run_root / attempt_path / "cells"
    named, capped = set(), 0
    for item in schemas.checked_rows("attack-chain-manifest", manifest, "items"):
        named.add(item["chain_id"])
        capped += item["disposition"] == "capped"
    if manifest["run_id"] != run_id or named != set(projection.attack_chains):
        raise IntegrityError("attack-chain manifest does not exactly cover the current run's chain ledger")
    if len(manifest["items"]) != len(projection.attack_chains):
        raise IntegrityError("attack-chain manifest duplicates a chain")
    counts = manifest["accounting"]
    if (counts["admitted"] != len(manifest["items"]) or counts["admitted"] != counts["assessed"] + counts["capped"]
            or counts["proposed"] != counts["admitted"] + counts["rejected"] + counts["deduplicated"]
            or counts["capped"] != capped):
        raise IntegrityError("attack-chain manifest candidate accounting is not exact")
    seen = set()
    for path in manifest.get("finding_paths", ()):
        cid, pin = path["claim_id"], path["citation"]
        view = projection.claims.get(cid)
        relations = {r.relation_id: r for r in projection.relations.get(cid, ())}
        relation = relations.get(pin["relation_id"])
        if (view is None or view.claim.state not in {ClaimState.CONFIRMED, ClaimState.SUPPORTED}
                or not view.history or view.history[-1].adjudication_id != path["adjudication_id"]
                or relation is None or relation.claim_id != cid or relation.entity_kind != "dataflow_path"
                or relation.predicate.value != finding_paths.REACH
                or (relation.kind.value != "supports"
                    and not finding_paths.cited_alternate(relation, cells=projection.cells))
                or (pin["shard_id"] == finding_paths.ALT_PATH_SHARD and path["status"] != "unverified")
                or relation.provenance is not None or finding_paths.citation(relation) != pin
                or any(ref not in relations or relations[ref].predicate.value != finding_paths.REACH
                       or relations[ref].kind.value != "contradicts" for ref in path["counter_relations"])
                or pin["relation_id"] in seen):
            raise IntegrityError("finding path does not match the adjudicated ledger citation")
        seen.add(pin["relation_id"])
    return manifest, receipts_root


def _verify_chain(run_root: Path, projection: Projection, item: Mapping[str, Any], schemas, run_id: str,
                  receipts_root: Path, composers: set[ActorRecord], read: Read | None) -> None:
    view = projection.attack_chains[item["chain_id"]]
    proposal = policy.proposal_from_json(read_artifact(run_root, policy.document(view.proposal_artifact), read=read))
    artifact = read_artifact(run_root, item["artifact"], read=read)
    schemas.validate("attack-chain", artifact)
    challenges = [policy.challenge_from_json(document) for document in artifact["challenges"]]
    if (view.decision is None or not policy.same_record(view.proposal, proposal)
            or view.decision.artifact != policy.Artifact(**item["artifact"])
            or artifact["run_id"] != run_id or artifact["proposal"] != policy.document(proposal)
            or artifact["challenges"] != [policy.document(challenge) for challenge in challenges]
            or len(challenges) != len(view.challenges)
            or not all(map(policy.same_record, view.challenges, challenges))
            or item["status"] != artifact["status"] or item["status"] != view.decision.status.value
            or item["limitations"] != artifact["limitations"]
            or item["limitations"] != list(view.decision.limitations)
            or item["component_claim_ids"] != [component.claim_id for component in proposal.components]
            or item.get("composed_severity") != artifact["assessment"].get("composed_severity")
            or item.get("chain_boundary_crossings", []) != artifact["assessment"].get("chain_boundary_crossings", [])):
        raise IntegrityError("attack-chain manifest, artifact and ledger decision disagree")
    if proposal.composer not in composers:  # one composer cell proposes many chains
        _verify_actor_receipt(run_root, projection, proposal.composer, "composer", "succeeded", None, schemas,
                              receipts_root=receipts_root, read=read)
        composers.add(proposal.composer)
    for challenge in view.challenges:
        receipt = _verify_actor_receipt(run_root, projection, challenge.actor, challenge.kind, challenge.status,
                                        challenge.receipt, schemas, receipts_root=receipts_root, read=read)
        if receipt and receipt["turns"][0]["request_sha256"] != challenge.request_sha256:
            raise IntegrityError("chain challenge is not bound to its original independent request")


def _verify_actor_receipt(run_root: Path, projection: Projection, actor, kind: str, status: str,
                          reference: policy.Artifact | None, schemas, *, receipts_root: Path | None = None,
                          read: Read | None = None):
    task, role, schema = TASKS[kind]
    cell_id = actor.conversation_id
    records = projection.cells.get(cell_id, ())
    if (len(records) != 1 or records[0].task != task or records[0].role is not role
            or records[0].status.value != status or records[0].claim_id is not None
            or actor.actor_id != make_id("actor", 1, {"cell_id": cell_id})):
        raise IntegrityError("chain actor is not bound to exactly one matching terminal cell")
    record = records[0]
    if record.receipt_sha256 is None:
        if status != "not_launched" or record.attempts or reference is not None:
            raise IntegrityError("attempted chain work is missing its original receipt")
        return None
    path = ((receipts_root or run_root / "data" / "jobs" / JOB_ID / "cells") / cell_id / f"attempt-{record.attempts}.json")
    expected = policy.Artifact(path.relative_to(run_root).as_posix(), record.receipt_sha256)
    if reference is not None and reference != expected:
        raise IntegrityError("chain challenge receipt is not its terminal cell's receipt")
    receipt = read_artifact(run_root, policy.document(expected), read=read)
    if (receipt.get("schema") != RECEIPT_SCHEMA or receipt.get("cell_id") != cell_id
            or receipt.get("provider") != actor.provider
            or (receipt.get("effective_model") or receipt.get("model")) != actor.model
            or receipt.get("status") != status or receipt.get("attempt") != record.attempts
            or receipt.get("validator_version") != policy.POLICY or not receipt.get("turns")):
        raise IntegrityError("chain actor, status and original cell receipt disagree")
    if status == "succeeded":
        if receipt.get("result_sha256") != sha256_hex(receipt.get("result")):
            raise IntegrityError("chain cell result hash does not match its original result")
        schemas.validate(schema, receipt["result"])
    return receipt
