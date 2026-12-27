"""Bounded multi-finding attack-chain composition, independent challenges and path verification."""
from __future__ import annotations

from contextlib import nullcontext
from dataclasses import dataclass, replace
import json
from pathlib import Path
import threading
from typing import Any, Callable, Iterable, Mapping, Sequence

from appsec_review.config.inference_review import JOB_ID
from appsec_review.graph.contract import MAX_TOOL_DEPTH
from appsec_review.jobs.completion_contracts import ATTACK_CHAIN_MANIFEST_SCHEMA
from appsec_review.retrieval.core import retrieval_caller
from appsec_review.retrieval.index import INDEX_NAMES
from appsec_review.retrieval.model import LogicalIdentity
from appsec_review.review import attack_chains as policy
from appsec_review.review import ship_block
from appsec_review.review.capability import CellCapability, IN_PROCESS_TOOLS
from appsec_review.review.cells import RECEIPT_SCHEMA, CellOutcome, CellSpec
from appsec_review.review.chain_composition import AttackChainCompositionSettings, ChainStepFinding
from appsec_review.review.identity import make_id, sha256_hex
from appsec_review.review.independence import ActorRecord
from appsec_review.review.ledger import LedgerWriter, Projection
from appsec_review.review.models import (
    ChainStatus,
    ClaimState,
    ContinuityDimension,
    ContinuityOutcome,
    GapClass,
    IntegrityError,
    Lane,
    Role,
    make_gap,
)
from appsec_review.review.native_continuity import NativeLinkFacts
from appsec_review.storage import atomic_json, canonical_json, file_sha256
from appsec_review.storage.shared import PublicationThreadPoolExecutor

from . import finding_paths
from .teams import (
    ReviewContext,
    _Cell,
    _actor,
    _await_ordered,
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
MAX_COMPOSE_WORKERS = 8
DEFAULT_COMPOSE_BATCH_PAIRS = 25
MAX_CHALLENGE_WORKERS = 4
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
    if path.exists() and path.read_bytes() != canonical_json(value):
        raise IntegrityError("an immutable chain artifact already exists with different bytes")
    atomic_json(path, value)
    return policy.Artifact(path.resolve().relative_to(ctx.run_root.resolve()).as_posix(), file_sha256(path))


def read_artifact(run_root: Path, reference: Mapping[str, Any]) -> dict[str, Any]:
    artifact = policy.Artifact(**reference)
    path = (run_root / artifact.path).resolve()
    if run_root.resolve() not in path.parents or not path.is_file() or file_sha256(path) != artifact.sha256:
        raise IntegrityError("chain artifact is unavailable, outside the run, or changed")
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


def _pair_shares_native_executable(
    ctx: Any,
    projection: Projection,
    left_id: str,
    right_id: str,
    facts: NativeLinkFacts,
) -> bool:
    left_paths = [
        loc["path"]
        for ref in projection.claims[left_id].claim.affected_entities
        if isinstance((loc := _entity_location(ctx, ref)), Mapping) and isinstance(loc.get("path"), str) and loc["path"]
    ]
    right_paths = [
        loc["path"]
        for ref in projection.claims[right_id].claim.affected_entities
        if isinstance((loc := _entity_location(ctx, ref)), Mapping) and isinstance(loc.get("path"), str) and loc["path"]
    ]
    return any(facts.derive(lp, rp).established for lp in left_paths for rp in right_paths)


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
) -> _Cell:
    task, role, schema = TASKS[kind]
    if kind == "weakest_link_verifier":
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


def _load_component_severities(ctx: Any, explicit: Mapping[str, str] | None) -> dict[str, str]:
    if explicit is not None:
        return {str(k): str(v) for k, v in explicit.items() if isinstance(v, str) and v}
    receipts_root = getattr(ctx, "receipts_root", None)
    if receipts_root is None:
        return {}
    scores_file = Path(receipts_root).parent / "out" / "scores_and_findings" / "scores.json"
    if not scores_file.is_file():
        return {}
    try:
        doc = json.loads(scores_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    by_claim: dict[str, list[Mapping[str, Any]]] = {}
    for row in doc.get("scores", ()):
        if isinstance(row, Mapping) and isinstance(row.get("claim_id"), str):
            by_claim.setdefault(row["claim_id"], []).append(row)
    resolved: dict[str, str] = {}
    for cid, rows in by_claim.items():
        deciding = sorted(
            (r for r in rows if r.get("provider") == ship_block.SEVERITY_PROVIDER),
            key=lambda r: str(r.get("score_id", "")),
        )
        chosen = deciding[0] if deciding else sorted(rows, key=lambda r: str(r.get("score_id", "")))[0]
        rating = chosen.get("technical_severity")
        if isinstance(rating, str) and rating:
            resolved[cid] = rating
    return resolved


@dataclass(frozen=True, slots=True)
class _ComposeBatch:
    identity: str
    component_ids: tuple[str, ...]
    admitted_pairs: tuple[tuple[str, str], ...]
    seed_hints: tuple[dict[str, Any], ...]
    candidate_limit: int


def _partition_composer_batches(
    admitted_pairs: Sequence[tuple[str, str]],
    bounded_hints: Sequence[dict[str, Any]],
    ids: Sequence[str],
    *,
    assess_limit: int,
    batch_pairs: int,
) -> list[_ComposeBatch]:
    eff_batch_pairs = max(1, int(batch_pairs))
    if len(admitted_pairs) <= eff_batch_pairs:
        return [
            _ComposeBatch(
                identity="attack-chain-composition",
                component_ids=tuple(ids),
                admitted_pairs=tuple(admitted_pairs),
                seed_hints=tuple(bounded_hints),
                candidate_limit=assess_limit,
            )
        ]

    raw_chunks = [
        list(admitted_pairs[offset : offset + eff_batch_pairs])
        for offset in range(0, len(admitted_pairs), eff_batch_pairs)
    ]
    n_batches = len(raw_chunks)
    admitted_set = set(admitted_pairs)
    chunk_hints: list[list[dict[str, Any]]] = [[] for _ in range(n_batches)]
    for hint in bounded_hints:
        seq = hint["component_claim_ids"]
        h_pairs = [pair for pair in zip(seq, seq[1:]) if pair in admitted_set]
        target_idx = next(
            (idx for idx, chunk in enumerate(raw_chunks) if any(pair in chunk for pair in h_pairs)),
            0,
        )
        chunk_hints[target_idx].append(hint)
        for pair in h_pairs:
            if pair not in raw_chunks[target_idx]:
                raw_chunks[target_idx].append(pair)

    if assess_limit >= n_batches:
        base_lim, rem_lim = divmod(assess_limit, n_batches)
        limits_per_batch = [base_lim + (1 if idx < rem_lim else 0) for idx in range(n_batches)]
    else:
        limits_per_batch = [1 for _ in range(n_batches)]

    batches: list[_ComposeBatch] = []
    for idx in range(n_batches):
        b_pairs = tuple(raw_chunks[idx])
        b_hints = tuple(chunk_hints[idx])
        b_claim_set = {
            cid for left, right in b_pairs for cid in (left, right)
        } | {
            cid for hint in b_hints for cid in hint["component_claim_ids"]
        }
        b_ids = tuple(cid for cid in ids if cid in b_claim_set)
        batches.append(
            _ComposeBatch(
                identity=f"attack-chain-composition:{idx:04d}",
                component_ids=b_ids,
                admitted_pairs=b_pairs,
                seed_hints=b_hints,
                candidate_limit=limits_per_batch[idx],
            )
        )
    return batches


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
    max_workers: int = MAX_COMPOSE_WORKERS,
    batch_pairs: int = DEFAULT_COMPOSE_BATCH_PAIRS,
) -> dict[str, Any]:
    """Verify cited per-finding paths and compose multi-finding attack-chain candidates when continuity exists."""
    bounds = ctx.settings.attack_chains
    paths, gaps = [], set()
    entity_cache: dict[tuple[Any, ...], Any] = {}
    limit = min(ctx.settings.rounds.max_attack_chains, bounds.max_candidates_per_composition)
    for record in sorted(adjudications, key=lambda item: item["claim_id"]):
        if record["state"] not in {ClaimState.SUPPORTED.value, ClaimState.CONFIRMED.value}:
            continue
        cid = record["claim_id"]
        claim = projection.claims[cid].claim
        counted = set(record.get("counted_relation_ids", ()))
        pred = next((p for p in record["predicates"] if p["predicate"] == finding_paths.REACH), {})
        # Match the actual finding-package citation set (including its publication bounds).
        direct = sorted({r for p in record["predicates"] for r in p.get("supporting", ())})[:256]
        relations = projection.relations.get(cid, ())
        analyst = sorted(r.relation_id for r in relations if r.kind.value == "supports" and r.complete
                         and r.admissibility.value == "analyst_assessed")[:256]
        cited = set(direct + analyst)
        counter = set(pred.get("contradicting", ())) & counted
        candidates = [r for r in relations if r.entity_kind == "dataflow_path" and r.predicate.value == finding_paths.REACH
                      and r.provenance is None and (r.relation_id in cited and r.kind.value == "supports"
                      or finding_paths.cited_alternate(r, cells=projection.cells))]
        if not candidates:
            gaps.add("reported_findings_without_cited_graph_path")
        for relation in sorted(candidates, key=lambda r: r.relation_id):
            if len(paths) >= limit:
                gaps.add("reported_finding_path_assessment_limit")
                break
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
    for record in sorted(adjudications, key=lambda item: item["claim_id"]):
        if record["state"] not in {ClaimState.SUPPORTED.value, ClaimState.CONFIRMED.value}:
            continue
        cid = record["claim_id"]
        state = ClaimState(record["state"])
        missing = tuple(
            sorted(
                item["predicate"]
                for item in record.get("predicates", ())
                if item.get("required") and item.get("outcome") != "satisfied"
            )
        )
        if state is ClaimState.SUPPORTED and not missing:
            missing = ("independent_confirmation",)
        requires_extra = (cid in extra_verifier_claims) if extra_verifier_claims is not None else True
        components[cid] = policy.Component(cid, record["adjudication_id"], state, missing, requires_extra)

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
        "limit": bounds.max_expansions,
        "frontier": [],
        "frontier_truncated": False,
    }
    writer = LedgerWriter(ledger_path, stream)
    assess_limit = min(ctx.settings.rounds.max_attack_chains, bounds.max_candidates_per_composition)
    if len(components) < 2 or assess_limit <= 0:
        return _finish(
            writer,
            {
                "finding_paths": paths,
                "candidates": [],
                "gaps": sorted(gaps),
                "accounting": accounting,
                "exploration": exploration,
                "expected_cells": {},
            },
        )

    has_producers = bool(bounds.continuity_producers)
    native_facts = _native_facts(ctx) if policy.SAME_NATIVE_EXECUTABLE in bounds.derived_continuity else None
    if not has_producers and native_facts is None:
        return _finish(
            writer,
            {
                "finding_paths": paths,
                "candidates": [],
                "gaps": sorted(gaps),
                "accounting": accounting,
                "exploration": exploration,
                "expected_cells": {},
            },
        )

    ids = sorted(components)
    predicates = {cid: projection.claims[cid].claim.security_predicate.value for cid in ids}
    hint_sequences = [hint["component_claim_ids"] for hint in hints]
    seed_pairs = {pair for seq in hint_sequences for pair in zip(seq, seq[1:])}
    ordered_pairs = policy.order_pairs(ids, predicates, hint_sequences)
    same_exec_pairs: dict[tuple[str, str], bool] = {}
    eligible_pairs: list[tuple[str, str]] = []
    for left, right in ordered_pairs:
        if (left, right) not in seed_pairs and not policy.plausible_predicate_pair(predicates[left], predicates[right]):
            continue
        same_exec = (
            _pair_shares_native_executable(ctx, projection, left, right, native_facts)
            if native_facts is not None
            else False
        )
        if not has_producers and not same_exec:
            continue
        same_exec_pairs[(left, right)] = same_exec
        eligible_pairs.append((left, right))

    if not eligible_pairs:
        return _finish(
            writer,
            {
                "finding_paths": paths,
                "candidates": [],
                "gaps": sorted(gaps),
                "accounting": accounting,
                "exploration": exploration,
                "expected_cells": {},
            },
        )

    admitted_pairs = eligible_pairs[: bounds.max_expansions]
    frontier = [
        {"from_claim_id": left, "to_claim_id": right}
        for left, right in eligible_pairs[bounds.max_expansions : bounds.max_expansions + 1]
    ]
    exploration = {
        "expanded": len(admitted_pairs),
        "limit": bounds.max_expansions,
        "frontier": frontier,
        "frontier_truncated": bool(frontier),
    }
    if frontier:
        gaps.add("max_expansions reached; unexplored frontier is not a count of all possible paths")

    environment = str(ctx.core.manifest["target_snapshot"])
    bounded_hints = hints[: bounds.max_candidates_per_composition]
    batches = _partition_composer_batches(
        admitted_pairs,
        bounded_hints,
        ids,
        assess_limit=assess_limit,
        batch_pairs=batch_pairs,
    )
    entities = tuple(
        sorted({ref for cid in ids for ref in projection.claims[cid].claim.affected_entities})
    )
    components_doc = [
        {
            **policy.request_component(components[cid]),
            "affected_entities": list(projection.claims[cid].claim.affected_entities),
            "security_predicate": predicates[cid],
            "weakness_cwe": projection.claims[cid].claim.weakness_cwe,
        }
        for cid in ids
    ]
    cells: list[_Cell] = []
    for batch in batches:
        batch_inputs = {
            "environment": environment,
            "components": components_doc,
            "admitted_pairs": [
                {
                    "from_claim_id": left,
                    "to_claim_id": right,
                    "same_native_executable": same_exec_pairs[(left, right)],
                }
                for left, right in batch.admitted_pairs
            ],
            "seed_hints": list(batch.seed_hints),
            "output_contract": ctx.schemas.documents["chain-composer-result.schema.json"],
            "candidate_limit": batch.candidate_limit,
            "max_links": max_links,
        }
        cells.append(_cell(ctx, "composer", batch_inputs, entities, batch.identity))

    step_id, task_id = _telemetry_ids("composer", stream)
    worker_limit = max(1, min(int(max_workers), MAX_COMPOSE_WORKERS))
    composer_profile = ctx.settings.profile_for(TASKS["composer"][1])
    validate_composer = lambda res: ctx.schemas.errors("chain-composer-result", res)  # noqa: E731
    if not composer_profile.enabled or len(cells) <= 1 or worker_limit <= 1:
        for cell in cells:
            _run_cell(ctx, cell, validate_composer, step_id=step_id, task_id=task_id)
    else:
        semaphore = getattr(ctx, "semaphore", None)
        gate = semaphore.acquire(Lane.HUNT) if semaphore is not None else nullcontext()
        with gate:
            with PublicationThreadPoolExecutor(
                max_workers=min(worker_limit, len(cells)),
                thread_name_prefix="chain-composer",
            ) as pool:
                futures = [
                    pool.submit(
                        _run_cell,
                        ctx,
                        cell,
                        validate_composer,
                        acquire_semaphore=False,
                        step_id=step_id,
                        task_id=task_id,
                    )
                    for cell in cells
                ]
                _await_ordered(futures, ctx=ctx)

    expected: dict[str, str] = {}
    records: list[dict[str, Any]] = []
    admitted_pair_set = set(admitted_pairs)
    seen: set[str] = set()
    any_succeeded = False
    for cell in cells:
        _record(writer, cell)
        expected[cell.cell_id] = Lane.HUNT.value
        if cell.outcome and cell.outcome.result is not None:
            any_succeeded = True
            result = cell.outcome.result
            gaps.update(g for g in result.get("gaps", ()) if isinstance(g, str) and g)
            raw_candidates = list(result["candidates"])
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
                    or any(pair not in admitted_pair_set for pair in zip(ordered, ordered[1:]))
                    or not _valid_candidate_edges(projection, ordered, edge_values)
                ):
                    accounting["rejected"] += 1
                    gaps.add("candidate_rejected:nonadjudicated_component_or_unadmitted_edge")
                    continue
                prerequisites = tuple(
                    sorted({p for p in prereq_raw if isinstance(p, str) and 1 <= len(p) <= 2000})
                )[:256]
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
                is_capped = accounting["assessed"] >= assess_limit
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
                        "proposal": policy.document(proposal),
                        "artifact": policy.document(artifact),
                        "disposition": "capped" if is_capped else "assessed",
                    }
                )
        else:
            assert cell.record is not None
            gaps.add(f"composition:{cell.record.status.value}")

    accounting["admitted"] = len(records)
    if any_succeeded and not records:
        gaps.add("no_meaningful_chain_candidates_proposed")

    if accounting["seeds_rejected"]:
        gaps.add("seed_hints_rejected:nonadjudicated_or_invalid_components")
    if not bounds.continuity_producers:
        gaps.add("no_commissioned_native_continuity_producer; source narratives cannot prove chain continuity")

    severities = _load_component_severities(ctx, component_severities)
    component_meta = {
        cid: {
            "severity": severities.get(cid),
            "predicate": predicates[cid],
            "weakness_cwe": projection.claims[cid].claim.weakness_cwe,
            "unit_key": str((component_units or {}).get(cid) or ""),
            "state": components[cid].state.value,
        }
        for cid in ids
    }
    bounded_gaps = sorted({g[:2000] for g in gaps if g})[:256]
    return _finish(
        writer,
        {
            "finding_paths": paths,
            "candidates": sorted(records, key=lambda item: item["proposal"]["chain_id"]),
            "gaps": bounded_gaps,
            "accounting": accounting,
            "exploration": exploration,
            "expected_cells": expected,
            "component_meta": component_meta,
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
    max_workers: int = MAX_CHALLENGE_WORKERS,
) -> dict[str, Any]:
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

    results: list[dict[str, Any]] = []
    expected: dict[str, str] = {}
    prior = (
        {item["chain_id"]: policy.challenge_from_json(item) for item in previous["challenges"]}
        if previous
        else {}
    )
    plans: list[_ChallengePlan] = []
    for entry in composition["candidates"]:
        proposal = policy.proposal_from_json(read_artifact(ctx.run_root, entry["artifact"]))
        if proposal != policy.proposal_from_json(entry["proposal"]):
            raise IntegrityError("chain proposal artifact and composition output disagree")
        if kind == "weakest_link_verifier" and not proposal.requires_extra_verifier:
            continue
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
            peers.append(prior[proposal.chain_id].actor)
        cell = _cell(ctx, kind, inputs, entities, proposal.chain_id, peers=peers)
        independent = policy.independent(_actor(cell), peers, distinct_model=(kind == "weakest_link_verifier"))
        reason: str | None = None
        if entry["disposition"] == "capped":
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
        plans.append(_ChallengePlan(proposal, inputs, cell, tuple(peers), independent, reason, validate_fn))

    launchable = [plan for plan in plans if plan.reason is None]
    worker_limit = max(1, min(int(max_workers), MAX_CHALLENGE_WORKERS))
    step_id, task_id = _telemetry_ids(kind, stream)
    if launchable:
        any_enabled = any(
            (plan.cell.profile_override if plan.cell.profile_override is not None else ctx.settings.profile_for(TASKS[kind][1])).enabled
            for plan in launchable
        )
        if not any_enabled or len(launchable) <= 1 or worker_limit <= 1:
            for plan in launchable:
                _run_cell(ctx, plan.cell, plan.validate, step_id=step_id, task_id=task_id)
        else:
            semaphore = getattr(ctx, "semaphore", None)
            gate = semaphore.acquire(Lane.HUNT) if semaphore is not None else nullcontext()
            with gate:
                with PublicationThreadPoolExecutor(
                    max_workers=min(worker_limit, len(launchable)),
                    thread_name_prefix=f"chain-{kind}",
                ) as pool:
                    futures = [
                        pool.submit(
                            _run_cell,
                            ctx,
                            plan.cell,
                            plan.validate,
                            acquire_semaphore=False,
                            step_id=step_id,
                            task_id=task_id,
                        )
                        for plan in launchable
                    ]
                    _await_ordered(futures, ctx=ctx)

    for plan in plans:
        proposal = plan.proposal
        inputs = plan.inputs
        cell = plan.cell
        # Checked again on the model that answered: a refusal can have moved the challenge to another one.
        independent = plan.independent and policy.independent(
            _actor(cell), plan.peers, distinct_model=(kind == "weakest_link_verifier"))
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
            tuple(sorted({g[:2000] for g in challenge_gaps if g})[:256]),
        )
        writer.challenge_chain(item)
        results.append(policy.document(item))

    result = {"challenges": sorted(results, key=lambda item: item["challenge_id"]), "expected_cells": expected}
    if kind == "weakest_link_verifier":
        assert previous is not None
        manifest = _publish(ctx, composition, previous, result, out_dir=out_dir, writer=writer)
        result["attack_chain_manifest"] = policy.document(_write(ctx, out_dir / "manifest.json", manifest))
        result["gaps"] = manifest["gaps"]
    return _finish(writer, result)


def _publish(
    ctx: ReviewContext,
    composition: Mapping[str, Any],
    refutations: Mapping[str, Any],
    verifications: Mapping[str, Any],
    *,
    out_dir: Path,
    writer: LedgerWriter,
) -> dict[str, Any]:
    records = [
        policy.challenge_from_json(item)
        for document in (refutations, verifications)
        for item in document["challenges"]
    ]
    items: list[dict[str, Any]] = []
    gaps: list[str] = list(composition.get("gaps", ()))
    meta_map = composition.get("component_meta") or {}
    for entry in composition["candidates"]:
        proposal = policy.proposal_from_json(read_artifact(ctx.run_root, entry["artifact"]))
        challenges = tuple(
            sorted((item for item in records if item.chain_id == proposal.chain_id), key=lambda item: item.challenge_id)
        )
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
            gaps.append(f"chain_component_severity_missing:{proposal.chain_id}")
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
            gaps.append(f"{proposal.chain_id}:{status.value}")
        items.append(
            {
                "chain_id": proposal.chain_id,
                "status": status.value,
                "component_claim_ids": [component.claim_id for component in proposal.components],
                "limitations": list(limitations),
                "disposition": entry["disposition"],
                "artifact": policy.document(reference),
                "composed_severity": composed_sev,
                "chain_boundary_crossings": crossing_docs,
            }
        )

    counters = composition["accounting"]
    if (
        counters["admitted"] != len(items)
        or counters["admitted"] != counters["assessed"] + counters["capped"]
        or counters["proposed"] != counters["admitted"] + counters["rejected"] + counters["deduplicated"]
    ):
        raise IntegrityError("attack-chain candidate accounting is not exact")
    bounded_gaps = sorted({g[:2000] for g in gaps if g})[:256]
    manifest = {
        "schema": ATTACK_CHAIN_MANIFEST_SCHEMA,
        "run_id": ctx.run_id,
        "finding_paths": list(composition.get("finding_paths", ())),
        "items": items,
        "gaps": bounded_gaps,
        "accounting": dict(counters),
        "exploration": dict(composition["exploration"]),
    }
    ctx.schemas.validate("attack-chain-manifest", manifest)
    for gap in manifest["gaps"]:
        writer.record_gap(make_gap(GapClass.CHAIN_GAP, "attack_chains", gap))
    return manifest



def _finish(writer: LedgerWriter, result: Mapping[str, Any]) -> dict[str, Any]:
    receipt = writer.seal()
    return {**result, "ledger_shard": {"events": receipt.event_count, "sha256": file_sha256(writer.path)}}


def verify_publication(run_root: Path, projection: Projection, reference: Mapping[str, Any], schemas,
                       run_id: str) -> dict[str, Any]:
    """Revalidate the manifest and every bound pre-publication artifact against the single ledger."""
    manifest = read_artifact(run_root, reference)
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
    schemas.validate("attack-chain-manifest", manifest)
    if manifest["run_id"] != run_id or {item["chain_id"] for item in manifest["items"]} != set(projection.attack_chains):
        raise IntegrityError("attack-chain manifest does not exactly cover the current run's chain ledger")
    if len(manifest["items"]) != len(projection.attack_chains):
        raise IntegrityError("attack-chain manifest duplicates a chain")
    counts = manifest["accounting"]
    if (counts["admitted"] != len(manifest["items"]) or counts["admitted"] != counts["assessed"] + counts["capped"]
            or counts["proposed"] != counts["admitted"] + counts["rejected"] + counts["deduplicated"]
            or counts["capped"] != sum(item["disposition"] == "capped" for item in manifest["items"])):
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
    for item in manifest["items"]:
        view = projection.attack_chains[item["chain_id"]]
        proposal = policy.proposal_from_json(read_artifact(run_root, policy.document(view.proposal_artifact)))
        artifact = read_artifact(run_root, item["artifact"])
        schemas.validate("attack-chain", artifact)
        if (view.decision is None or proposal != view.proposal
                or view.decision.artifact != policy.Artifact(**item["artifact"])
                or artifact["run_id"] != run_id or artifact["proposal"] != policy.document(view.proposal)
                or artifact["challenges"] != [policy.document(challenge) for challenge in view.challenges]
                or item["status"] != artifact["status"] or item["status"] != view.decision.status.value
                or item["limitations"] != artifact["limitations"]
                or item["limitations"] != list(view.decision.limitations)
                or item["component_claim_ids"] != [component.claim_id for component in proposal.components]
                or item.get("composed_severity") != artifact["assessment"].get("composed_severity")
                or item.get("chain_boundary_crossings", []) != artifact["assessment"].get("chain_boundary_crossings", [])):
            raise IntegrityError("attack-chain manifest, artifact and ledger decision disagree")
        _verify_actor_receipt(run_root, projection, proposal.composer, "composer", "succeeded", None, schemas, receipts_root=receipts_root)
        for challenge in view.challenges:
            receipt = _verify_actor_receipt(run_root, projection, challenge.actor, challenge.kind,
                                            challenge.status, challenge.receipt, schemas, receipts_root=receipts_root)
            if receipt and receipt["turns"][0]["request_sha256"] != challenge.request_sha256:
                raise IntegrityError("chain challenge is not bound to its original independent request")
    return manifest


def _verify_actor_receipt(run_root: Path, projection: Projection, actor, kind: str, status: str,
                          reference: policy.Artifact | None, schemas, *, receipts_root: Path | None = None):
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
    receipt = read_artifact(run_root, policy.document(expected))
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
