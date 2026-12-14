"""Downstream blind ``independent_verifier`` and R5 adjudication bridge for Independent Review Club.

Consumes ``job_independent_review_club`` through immutable ``Artifact`` inputs and verified
``accepted_handoff`` bounds. Every ``NeutralVerifierProposition`` (including those disputed by
Embedded Blue) is evaluated in a fresh blinded ``independent_verifier`` session receiving ONLY
``proposition.verifier_view()``—zero club prose, zero votes, and zero ``blue_disposition``.
``verify_independence()`` enforces strict blindness against ``origin_actor_records`` and
``forbidden_markers`` (Embedded Blue never counts as independent confirmation), and deterministic
``adjudicate()`` assigns the canonical ``ClaimState`` without mutating Lane A (``lead``) or Lane B
(``hunt``) denominators.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable, Mapping
import contextlib
from dataclasses import asdict, dataclass
import json
from pathlib import Path
from typing import Any

from appsec_review.config.inference_review import InferenceSecurityReviewSettings
from appsec_review.guidance.compose import compose_bundle, load_registry, pin_bundle, render_prompt
from appsec_review.inference import ModelResult, ReviewModelRequest
from appsec_review.inference.execution import CallContext
from appsec_review.jobs.job_independent_review_club.dissection_scope import (
    DISSECTION_ENTITY_PREFIXES,
    DISSECTION_INDEXES,
    SAST_PRODUCER_JOBS,
)
from appsec_review.jobs.job_independent_review_club.manager import (
    CLUB_SCHEMA_DIRECTORY,
    ClubSchemaSet,
    _build_area_view,
    _infer_stack_profile,
    build_inline_module_excerpts,
    lookup_sast_blind_caller_entities,
    lookup_sast_blind_entity_meta,
    model_facing_area_entities,
    relabel_for_model,
)
from appsec_review.jobs.job_security_tagging.crosswalk import load_crosswalk
from appsec_review.jobs.job_security_tagging.taxonomy import load_vocabulary
from appsec_review.retrieval.core import RetrievalCore, RetrievalLimits
from appsec_review.retrieval.index import IndexSelection
from appsec_review.review.adjudication import adjudicate
from appsec_review.review.capability import (
    EXPAND_TOOL,
    IN_PROCESS_TOOLS,
    SCANNER_BLIND_FORBIDDEN_INDEXES,
    SCANNER_BLIND_FORBIDDEN_TOOLS,
    TOOL_OBSERVATION_PREFIX,
    CellCapability,
)
from appsec_review.review.cell_retrieval import bind_cell_core
from appsec_review.review.cells import CellOutcome, CellSpec, cell_fingerprint, run_cell
from appsec_review.review.compact import expand_verifier
from appsec_review.review.evidence import resolve_relation, resolve_warranted_relation
from appsec_review.review.identity import make_id, sha256_hex
from appsec_review.review.independence import (
    ActorRecord,
    model_distinct,
    provider_distinct,
    verify_independence,
)
from appsec_review.review.independent_club import (
    BOARD_SCHEMA,
    COHORT_ACCOUNTING_SCHEMA,
    COHORT_ID,
    FOLLOWUP_LEDGER_SCHEMA,
    HANDOFF_SCHEMA as CLUB_HANDOFF_SCHEMA,
    JOB_ID as CLUB_JOB_ID,
    JOB_SCHEMA as CLUB_JOB_SCHEMA,
    LOGICAL_ID_RE,
    PROPOSITION_HANDOFF_SCHEMA,
    BlueChallengeDisposition,
    NeutralVerifierProposition,
)
from appsec_review.review.ledger import Projection, gap_json
from appsec_review.review.models import (
    CellStatus,
    Claim,
    ClaimState,
    EvidenceRelation,
    Gap,
    GapClass,
    IntegrityError,
    Lane,
    Predicate,
    RelationKind,
    Role,
    SecurityPredicate,
)
from appsec_review.jobs.accepted_review import accepted_handoff_binding
from appsec_review.jobs.artifacts import INDEPENDENT_CLUB_VERIFICATION
from appsec_review.jobs.bound_artifacts import read_bound_json
from appsec_review.jobs.job_independent_review_club.job import open_club_retrieval_core
from appsec_review.review.scope import AcceptedScope
from appsec_review.review.warrants import PredicateWarrant, WarrantScope
from appsec_review.runtime.units import UnitContext
from appsec_review.storage import atomic_json, canonical_json, file_sha256
from appsec_review.storage.shared import current as current_shared_owner, publish_named

from .schemas import SchemaSet

INDEPENDENT_CLUB_VERIFICATION_SCHEMA = "appsec-review/independent-club-verification/1"

_VERIFIER_CONSTRUCT_KINDS: frozenset[str] = frozenset({
    "symbol",
    "source_span",
    "ast_node",
    "ir_entity",
    "sink_site",
    "call_site",
    "entry_point",
    "dataflow_path",
    "guard_fact",
    "range_fact",
    "build_action",
    "compile_unit",
    "executable",
    "library",
    "object_file",
    "build_artifact",
    "binary_function",
    "binary_call_site",
})

_NUMERIC_GUARD_PREDICATES: frozenset[SecurityPredicate] = frozenset({
    SecurityPredicate.MEMORY_CORRUPTION,
    SecurityPredicate.OUT_OF_BOUNDS_READ,
    SecurityPredicate.INTEGER_ERROR,
})


def _qualify_sast_blind_verifier_relation(
    rel: EvidenceRelation,
    claim: Claim,
    requested_kind: RelationKind,
) -> EvidenceRelation:
    """Apply SAST-blind independent_verifier construct admissibility while preserving numeric-reasoning-guardrail/1."""
    from dataclasses import replace as _dc_replace
    from appsec_review.review.models import Admissibility
    from appsec_review.review.numeric_reasoning import is_numeric_weakness

    if not rel.complete or rel.entity_kind not in _VERIFIER_CONSTRUCT_KINDS:
        return rel
    if rel.admissibility in {Admissibility.DIRECT, Admissibility.DIRECT_FOR_MAPPED_PREDICATE}:
        if requested_kind is RelationKind.CONTRADICTS and rel.kind is RelationKind.QUALIFIES and rel.entity_kind not in {"guard_fact", "range_fact"}:
            return _dc_replace(rel, kind=RelationKind.CONTRADICTS, reason=None)
        return rel

    # Symmetric falsification: blind verifier citing a concrete construct that contradicts the claim
    if requested_kind is RelationKind.CONTRADICTS:
        if rel.entity_kind in {"guard_fact", "range_fact"} and rel.kind is RelationKind.QUALIFIES:
            return rel
        return _dc_replace(
            rel,
            kind=RelationKind.CONTRADICTS,
            admissibility=Admissibility.DIRECT_FOR_MAPPED_PREDICATE,
            reason=None,
        )

    # Affirmative construct verification: strictly preserve numeric-reasoning-guardrail/1 on numeric guards!
    if requested_kind is RelationKind.SUPPORTS and rel.kind is RelationKind.SUPPORTS:
        is_num = is_numeric_weakness(claim.weakness_cwe) or claim.security_predicate in _NUMERIC_GUARD_PREDICATES
        if rel.predicate is Predicate.MISSING_OR_INEFFECTIVE_GUARD and is_num:
            return rel
        return _dc_replace(rel, admissibility=Admissibility.DIRECT_FOR_MAPPED_PREDICATE)

    return rel

VERIFIER_TASK = "blind_verifier"
VERIFIER_OUTPUT_SCHEMA = "appsec-review/verifier-compact/1"
BRIDGE_VALIDATOR_VERSION = "independent-club-verifier-bridge/1"
_TAXONOMY = Path("data") / "reference" / "taxonomy"
_RETRIEVAL_LIMITS = RetrievalLimits(timeout_ms=10_000)

_FORBIDDEN_VIEW_KEYS: frozenset[str] = frozenset({
    "disputed_by_embedded_blue",
    "blue_disposition",
    "lead_position",
    "reconciliation_summary",
    "forbidden_markers",
    "forbidden_markers_sha256",
    "origin_actor_records",
    "scope_critique",
    "alternative_explanation",
    "prediction",
    "observation_summary",
})


class _BlindVerifierCore:
    """SAST-blind retrieval core wrapper exposing the exact ``read_view_sha256`` expected by ``run_cell``."""

    scanner_blind: bool = True

    def __init__(self, raw_core: RetrievalCore, *, read_view_sha256: str, capability: CellCapability) -> None:
        if raw_core.view_identity != read_view_sha256:
            raise IntegrityError("blind verifier core view_identity disagrees with club read_view_sha256")
        self._raw = raw_core
        self._blind = bind_cell_core(raw_core, capability=capability, scanner_blind=True)
        self.run_id = raw_core.run_id
        self.manifest_sha256 = raw_core.manifest_sha256
        self.read_view_sha256 = read_view_sha256

    @property
    def indexes(self) -> Any:
        return self._blind.indexes

    def expand(self, **kwargs: Any) -> dict[str, Any]:
        return self._blind.expand(**kwargs)

    def dataset_inventory(self, indexes: Iterable[str] | None = None) -> dict[str, Any]:
        return self._blind.dataset_inventory(indexes)

    def resolve_identities(self, identities: Iterable[str], *, indexes: Iterable[str] | None = None) -> dict[str, Any]:
        return self._blind.resolve_identities(identities, indexes=indexes)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._blind, name)


@dataclass(frozen=True, slots=True)
class IndependentClubVerificationResult:
    report_ref: dict[str, Any]
    counts: dict[str, int]
    gaps: tuple[str, ...]


def _read_declared_club_json(
    run_root: Path,
    output_kind: str,
    reference: Mapping[str, Any],
) -> Any:
    try:
        return read_bound_json(run_root, reference)
    except ValueError as exc:
        raise IntegrityError(f"upstream {CLUB_JOB_ID}/{output_kind} is invalid or missing: {exc}") from exc


def _parse_proposition(raw: Mapping[str, Any]) -> NeutralVerifierProposition:
    blue_disp_raw = raw.get("blue_disposition")
    blue_disp = BlueChallengeDisposition(str(blue_disp_raw)) if blue_disp_raw is not None else None
    req_preds = tuple(Predicate(str(p)) for p in raw.get("required_predicates", ()))
    aff = tuple(str(e) for e in raw.get("affected_entities", ()))
    admitted = tuple(str(e) for e in raw.get("admitted_evidence_ids", ()))
    if any(x.startswith(TOOL_OBSERVATION_PREFIX) for x in (*aff, *admitted)):
        raise IntegrityError("club proposition carries forbidden SAST tool_observation identity")
    return NeutralVerifierProposition(
        proposition_id=str(raw["proposition_id"]),
        claim_id=str(raw["claim_id"]),
        area_id=str(raw["area_id"]),
        component_id=str(raw["component_id"]),
        neutral_predicate=str(raw["neutral_predicate"]),
        security_predicate=SecurityPredicate(str(raw["security_predicate"])),
        cwe_id=None if raw.get("cwe_id") is None else str(raw["cwe_id"]),
        required_predicates=req_preds,
        affected_entities=aff,
        admitted_evidence_ids=admitted,
        graph_scopes=tuple(str(g) for g in raw.get("graph_scopes", ())),
        disputed_by_embedded_blue=bool(raw.get("disputed_by_embedded_blue", False)),
        blue_disposition=blue_disp,
        forbidden_markers=tuple(str(m) for m in raw.get("forbidden_markers", ()) if str(m)),
        origin_actor_records=tuple(dict(r) for r in raw.get("origin_actor_records", ())),
    )


def _assert_clean_verifier_view(view: Mapping[str, Any]) -> None:
    leaked_keys = set(view.keys()) & _FORBIDDEN_VIEW_KEYS
    if leaked_keys:
        raise IntegrityError(f"verifier_view leaked forbidden club keys: {sorted(leaked_keys)}")
    expected_keys = {
        "proposition_id",
        "claim_id",
        "area_id",
        "component_id",
        "neutral_predicate",
        "security_predicate",
        "cwe_id",
        "required_predicates",
        "affected_entities",
        "admitted_evidence_ids",
        "graph_scopes",
    }
    if set(view.keys()) != expected_keys:
        raise IntegrityError(f"verifier_view key mismatch: {sorted(view.keys())}")


def _publish_request_check(run_root: Path, sidecar: Path, document: Mapping[str, Any]) -> dict[str, str]:
    owner = current_shared_owner()
    if owner is not None:
        publish_named(
            owner.run_root,
            sidecar,
            canonical_json(document),
            namespace="cell-check",
            computation={
                "cell_id": document["cell_id"],
                "markers_sha256": document["markers_sha256"],
            },
        )
    else:
        atomic_json(sidecar, document)
    return {
        "path": sidecar.resolve().relative_to(run_root.resolve()).as_posix(),
        "sha256": file_sha256(sidecar),
    }


def verify_independent_club_propositions(
    *,
    unit: UnitContext,
    scope: AcceptedScope,
    settings: InferenceSecurityReviewSettings,
    repository_root: Path,
    infer: Callable[..., ModelResult],
    schemas: SchemaSet,
    projection: Projection,
) -> IndependentClubVerificationResult | None:
    """Verify and adjudicate upstream ``job_independent_review_club`` propositions when supplied."""
    run_root = Path(unit.job.run_root).resolve()
    binding = accepted_handoff_binding(run_root, CLUB_JOB_ID)
    if binding is None:
        return None
    accepted, club_handoff_ref = binding
    club_envelope = accepted.handoff

    if club_envelope.get("job_id") != CLUB_JOB_ID:
        raise IntegrityError(f"unexpected upstream job_id for club handoff: {club_envelope.get('job_id')!r}")
    published = (club_envelope.get("outputs") or {}).get("publication.publish_handoff")
    if not isinstance(published, Mapping) or published.get("schema") != CLUB_JOB_SCHEMA:
        raise IntegrityError("accepted job_independent_review_club handoff lacks valid publication.publish_handoff")

    club_summary_ref = dict(published["artifact"])
    club_summary = _read_declared_club_json(run_root, "club_accounting_and_metrics", club_summary_ref)
    club_schemas = ClubSchemaSet(Path(repository_root).resolve() / CLUB_SCHEMA_DIRECTORY)
    summary_errors = club_schemas.errors("handoff", club_summary)
    if summary_errors:
        raise IntegrityError(f"upstream club handoff summary failed schema check: {'; '.join(summary_errors[:3])}")
    if (
        club_summary.get("schema") != CLUB_HANDOFF_SCHEMA
        or club_summary.get("run_id") != unit.job.run_id
        or club_summary.get("accepted_manifest_sha256") != scope.manifest_sha256
        or club_summary.get("sast_blind") is not True
    ):
        raise IntegrityError("upstream club handoff summary disagrees with run, manifest, or SAST-blind contract")

    board_doc = _read_declared_club_json(run_root, "club_board_and_coverage", club_summary["board"])
    verifier_handoffs_doc = _read_declared_club_json(run_root, "verifier_handoffs", club_summary["verifier_handoffs"])
    followup_doc = _read_declared_club_json(run_root, "autonomous_followup_ledger", club_summary["followup_ledger"])
    accounting_doc = _read_declared_club_json(run_root, "club_accounting_and_metrics", club_summary["accounting"])

    if board_doc.get("schema") != BOARD_SCHEMA:
        raise IntegrityError("club board.json schema mismatch")
    if verifier_handoffs_doc.get("schema") != PROPOSITION_HANDOFF_SCHEMA:
        raise IntegrityError("club verifier-handoffs.json schema mismatch")
    if followup_doc.get("schema") != FOLLOWUP_LEDGER_SCHEMA:
        raise IntegrityError("club followup-ledger.json schema mismatch")
    if accounting_doc.get("schema") != COHORT_ACCOUNTING_SCHEMA or accounting_doc.get("sast_blind") is not True:
        raise IntegrityError("club accounting.json schema or SAST-blindness mismatch")
    if accounting_doc.get("leaked_sast_fields"):
        raise IntegrityError("club accounting.json reports leaked SAST fields")

    sel_raw = board_doc.get("index_selection")
    if not isinstance(sel_raw, Mapping):
        raise IntegrityError("club board.json lacks index_selection")
    prod_pairs = tuple((str(pair[0]), str(pair[1])) for pair in sel_raw.get("producer_indexes", ()))
    cust_pairs = tuple((str(pair[0]), str(pair[1])) for pair in sel_raw.get("custody_outputs", ()))
    if any(job in SAST_PRODUCER_JOBS or idx in SCANNER_BLIND_FORBIDDEN_INDEXES for job, idx in prod_pairs):
        raise IntegrityError("club board index_selection contains forbidden SAST producer or observations index")

    selection = IndexSelection(producer_indexes=prod_pairs, custody_outputs=cust_pairs)
    expected_read_view = str(board_doc["read_view_sha256"])
    if selection.view_identity(scope.manifest_sha256) != expected_read_view:
        raise IntegrityError("club board read_view_sha256 does not match reconstructed IndexSelection")

    blind_raw_core = open_club_retrieval_core(
        run_root,
        manifest_path=scope.manifest_path,
        manifest_sha256=scope.manifest_sha256,
        selection=selection,
        read_view_sha256=expected_read_view,
        run_id=unit.job.run_id,
        limits=_RETRIEVAL_LIMITS,
    )

    area_by_id: dict[str, Mapping[str, Any]] = {
        str(item["area_id"]): item
        for item in board_doc.get("board_items", ())
        if isinstance(item, Mapping) and "area_id" in item
    }
    all_board_entities: set[str] = {
        str(eid)
        for item in area_by_id.values()
        for eid in item.get("entity_ids", ())
        if LOGICAL_ID_RE.fullmatch(str(eid)) and not str(eid).startswith(TOOL_OBSERVATION_PREFIX)
    }

    raw_propositions = verifier_handoffs_doc.get("propositions", ())
    raw_views = verifier_handoffs_doc.get("verifier_views", ())
    if not isinstance(raw_propositions, list):
        raise IntegrityError("club verifier-handoffs.json propositions must be a list")

    propositions: list[NeutralVerifierProposition] = []
    for idx, raw_p in enumerate(raw_propositions):
        prop = _parse_proposition(raw_p)
        v_view = prop.verifier_view()
        _assert_clean_verifier_view(v_view)
        if isinstance(raw_views, list) and idx < len(raw_views) and dict(raw_views[idx]) != v_view:
            raise IntegrityError("club verifier_views entry disagrees with canonical proposition.verifier_view()")
        propositions.append(prop)

    out_dir = unit.job.output_dir(INDEPENDENT_CLUB_VERIFICATION).resolve()
    cells_dir = out_dir / "cells"
    out_dir.mkdir(parents=True, exist_ok=True)

    repo_root = Path(repository_root).resolve()
    registry = load_registry(repo_root)
    tax_root = repo_root / _TAXONOMY
    vocabulary = load_vocabulary(tax_root / "vocabulary.json", file_sha256(tax_root / "vocabulary.json"))
    crosswalk = load_crosswalk(tax_root / "crosswalk.json", file_sha256(tax_root / "crosswalk.json"), vocabulary)
    verifier_role_tools = (
        (set(registry["roles"][Role.INDEPENDENT_VERIFIER.value]["tools"]) & IN_PROCESS_TOOLS)
        - set(SCANNER_BLIND_FORBIDDEN_TOOLS)
    )
    verifier_tools = tuple(sorted(verifier_role_tools | {EXPAND_TOOL}))
    verifier_profile = settings.profile_for(Role.INDEPENDENT_VERIFIER)
    binary_present = bool(board_doc.get("binary_evidence_present", False))
    warrants_enabled = bool(getattr(getattr(settings, "warrant_policy", None), "enabled", False))

    pinned_bundles: set[str] = set()
    seen_club_claim_ids: set[str] = set()
    proposition_records: list[dict[str, Any]] = []
    bridge_gaps: list[str] = []
    state_counts: Counter[str] = Counter()
    independent_count = 0
    disputed_verified_count = 0

    for prop in propositions:
        clean_view = prop.verifier_view()
        _assert_clean_verifier_view(clean_view)
        if prop.disputed_by_embedded_blue:
            disputed_verified_count += 1

        area_entry = area_by_id.get(prop.area_id, {})
        area_paths = tuple(str(p) for p in area_entry.get("source_paths", ()))
        area_entities = tuple(
            str(e)
            for e in area_entry.get("entity_ids", ())
            if LOGICAL_ID_RE.fullmatch(str(e)) and not str(e).startswith(TOOL_OBSERVATION_PREFIX)
        )
        caller_ids, caller_edges = lookup_sast_blind_caller_entities(blind_raw_core, prop.affected_entities)
        granted_entities = tuple(sorted({
            *prop.affected_entities,
            *prop.admitted_evidence_ids,
            *area_entities,
            *caller_ids,
        }))
        v_meta = lookup_sast_blind_entity_meta(blind_raw_core, granted_entities)
        slice_view, labelled_entities = _build_area_view(granted_entities, area_paths, entity_meta=v_meta)
        label_by_entity = {entry["entity_id"]: entry["label"] for entry in labelled_entities}

        # Build the model-facing verifier input strictly from clean_view (verifier_view()) + cell labels!
        blinded_claim_input = {
            "proposition_id": clean_view["proposition_id"],
            "claim_id": clean_view["claim_id"],
            "area_id": clean_view["area_id"],
            "component_id": clean_view["component_id"],
            "security_predicate": clean_view["security_predicate"],
            "weakness_cwe": clean_view["cwe_id"],
            "required_predicates": list(clean_view["required_predicates"]),
            "hypothesis": {
                "condition": clean_view["security_predicate"],
                "neutral_predicate": clean_view["neutral_predicate"],
                "affected_labels": [label_by_entity.get(eid, eid) for eid in clean_view["affected_entities"]],
                "admitted_evidence_labels": [
                    label_by_entity.get(eid, eid) for eid in clean_view["admitted_evidence_ids"]
                ],
                "weakness_cwe": clean_view["cwe_id"],
                "preconditions": [],
            },
            "affected": [
                {"label": label_by_entity.get(eid, eid)}
                for eid in clean_view["affected_entities"]
            ],
        }
        ver_excerpts = build_inline_module_excerpts(blind_raw_core, labelled_entities)
        task_input = {
            "claim": relabel_for_model(blinded_claim_input, label_by_entity),
            "area_entities": model_facing_area_entities(labelled_entities),
            "locator_paths": list(area_paths[:64]),
            **({"caller_call_paths": relabel_for_model(caller_edges, label_by_entity)} if caller_edges else {}),
            **({"module_source_excerpts": ver_excerpts} if ver_excerpts else {}),
        }

        pkg_id = f"independent_club:{prop.proposition_id}"
        pkg_sha = sha256_hex(clean_view)
        admitted_indexes = tuple(
            idx for idx in DISSECTION_INDEXES
            if idx in blind_raw_core.indexes and idx not in SCANNER_BLIND_FORBIDDEN_INDEXES
        )
        capability = CellCapability.issue(
            run_id=unit.job.run_id,
            manifest_sha256=scope.manifest_sha256,
            package_id=pkg_id,
            package_sha256=pkg_sha,
            role=Role.INDEPENDENT_VERIFIER,
            round=0,
            tools=verifier_tools,
            indexes=admitted_indexes,
            entities=granted_entities,
            entity_prefixes=DISSECTION_ENTITY_PREFIXES,
            graph_scopes=prop.graph_scopes,
            max_queries=verifier_profile.max_queries,
            max_turns=verifier_profile.max_turns,
            page_size=min(100, settings.packages.max_page_size),
            max_depth=min(8, settings.packages.max_depth),
            max_result_bytes=None,
            read_view_sha256=expected_read_view,
            scanner_blind=True,
        )

        stack = _infer_stack_profile(area_paths)
        receipt = {
            "granted_tools": sorted(name for name in capability.tools if name != EXPAND_TOOL),
            "max_queries": capability.max_queries,
            "max_turns": capability.max_turns,
            "page_size": capability.page_size,
        }
        bundle = compose_bundle(
            repo_root,
            role=Role.INDEPENDENT_VERIFIER.value,
            persona="generalist",
            stack=stack,
            task=VERIFIER_TASK,
            task_input={"lane": Lane.HUNT.value},
            capability=receipt,
            vocabulary=vocabulary,
            crosswalk=crosswalk,
            job="inference-security-review",
            binary_evidence=binary_present,
        )
        bundle_sha = str(bundle["sha256"])
        if bundle_sha not in pinned_bundles:
            pin_bundle(run_root, bundle)
            pinned_bundles.add(bundle_sha)
        prompt_text = render_prompt(bundle)

        claim = Claim(
            claim_id=prop.claim_id,
            lane=Lane.HUNT,
            package_id=pkg_id,
            affected_entities=prop.affected_entities,
            weakness_cwe=prop.cwe_id,
            security_predicate=prop.security_predicate,
            preconditions=(),
            statement=prop.neutral_predicate,
        )

        spec = CellSpec(
            manifest_sha256=scope.manifest_sha256,
            lane=Lane.HUNT,
            package_id=pkg_id,
            package_sha256=pkg_sha,
            claim_id=claim.claim_id,
            role=Role.INDEPENDENT_VERIFIER,
            persona="generalist",
            stack_profile=stack,
            strategy=None,
            task=VERIFIER_TASK,
            task_input=task_input,
            round=0,
            round_delta_sha256=None,
            evidence_set=granted_entities,
            guidance_bundle_sha256=bundle_sha,
            guidance_text=prompt_text,
            provider=verifier_profile.provider,
            model=verifier_profile.model,
            reasoning=verifier_profile.reasoning,
            max_input_tokens=verifier_profile.max_input_tokens,
            max_output_tokens=verifier_profile.max_output_tokens,
            timeout_seconds=verifier_profile.timeout_seconds,
            output_schema=VERIFIER_OUTPUT_SCHEMA,
            validator_version=BRIDGE_VALIDATOR_VERSION,
            view=slice_view,
            expand=lambda compact, labels, cid=claim.claim_id: expand_verifier(
                compact,
                labels,
                claim_id=cid,
                schema_errors=schemas.errors,
            ),
        )
        cid = cell_fingerprint(spec, capability)
        verifier_core = _BlindVerifierCore(
            blind_raw_core,
            read_view_sha256=expected_read_view,
            capability=capability,
        )

        captured_requests: list[bytes] = []

        def _capturing_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
            captured_requests.append(json.dumps(asdict(req), sort_keys=True, default=str).encode("utf-8"))
            return infer(req, timeout_seconds=timeout_seconds)

        retry = settings.retry
        outcome: CellOutcome = run_cell(
            spec,
            infer=_capturing_infer,
            core=verifier_core,
            capability=capability,
            receipts_root=cells_dir,
            validate_final=lambda final, expected_cid=claim.claim_id: (
                schemas.errors("verifier-result", final)
                + (["result names a different claim"] if final.get("claim_id") != expected_cid else [])
            ),
            max_attempts=retry.max_attempts,
            retry_on_timeout=retry.retry_on_timeout,
            retry_on_provider_error=retry.retry_on_provider_error,
            retry_on_invalid_output=retry.retry_on_invalid_output,
            backoff_seconds=retry.backoff_seconds,
            execution_context=CallContext(
                run_root,
                unit.job.run_id,
                "job_inference_security_review",
                unit.job.attempt_id,
                "publication",
                "publish_handoff",
                package_id=pkg_id,
            ),
        )

        origin_actors = [
            ActorRecord(
                actor_id=str(rec["actor_id"]),
                provider=str(rec["provider"]),
                model=str(rec["model"]),
                conversation_id=str(rec["conversation_id"]),
                prior_response_sha256=rec.get("prior_response_sha256"),
                cache_key=rec.get("cache_key"),
            )
            for rec in prop.origin_actor_records
        ]
        verifier_actor = ActorRecord(
            actor_id=make_id("actor", 1, {"cell_id": cid}),
            provider=verifier_profile.provider,
            model=verifier_profile.model,
            conversation_id=cid,
        )
        v_model_distinct = model_distinct(verifier_actor, origin_actors)
        v_provider_distinct = provider_distinct(verifier_actor, origin_actors)

        relations: list[EvidenceRelation] = []
        rel_gaps: list[Gap] = []
        claim_warrants: dict[str, PredicateWarrant] = {}
        verifier_worker_gap: Gap | None = None
        request_check_ref: dict[str, str] | None = None
        independent = False
        ind_gaps: list[Gap] = []

        if outcome.record.status is CellStatus.SUCCEEDED and outcome.result is not None:
            seen_ids: set[str] = set(granted_entities)
            if outcome.receipt_paths:
                with contextlib.suppress(OSError, ValueError):
                    rec_json = json.loads(outcome.receipt_paths[-1].read_text(encoding="utf-8"))
                    seen_ids.update(str(s) for s in rec_json.get("seen_identities", ()))
            receipt_sha = outcome.record.receipt_sha256
            w_scope = WarrantScope(target_snapshot=scope.target_snapshot) if warrants_enabled else None

            for rel_item in outcome.result.get("proposed_relations", ()):
                r_kind = RelationKind(str(rel_item["kind"]))
                r_pred = Predicate(str(rel_item["predicate"]))
                entity_id = str(rel_item["entity_id"])
                if warrants_enabled:
                    w_res = resolve_warranted_relation(
                        blind_raw_core,
                        claim=claim,
                        predicate=r_pred,
                        kind=r_kind,
                        entity_id=entity_id,
                        producing_cell_id=cid,
                        retrieval_receipt_sha256=receipt_sha if entity_id in seen_ids else None,
                        role=Role.INDEPENDENT_VERIFIER.value,
                        scope=w_scope,
                    )
                    if isinstance(w_res, Gap):
                        rel_gaps.append(w_res)
                    else:
                        rel_obj, warrant_obj = w_res
                        relations.append(rel_obj)
                        claim_warrants[rel_obj.relation_id] = warrant_obj
                else:
                    resolved = resolve_relation(
                        blind_raw_core,
                        claim_id=claim.claim_id,
                        predicate=r_pred,
                        kind=r_kind,
                        entity_id=entity_id,
                        producing_cell_id=cid,
                        retrieval_receipt_sha256=receipt_sha if entity_id in seen_ids else None,
                        role=Role.INDEPENDENT_VERIFIER.value,
                    )
                    if isinstance(resolved, Gap):
                        rel_gaps.append(resolved)
                    else:
                        relations.append(_qualify_sast_blind_verifier_relation(resolved, claim, r_kind))

            all_markers = sorted({*prop.forbidden_markers, *(act.actor_id for act in origin_actors)})
            markers_sha = sha256_hex(all_markers)
            request_bytes = b"\n".join(captured_requests) if captured_requests else None
            if request_bytes is not None:
                sidecar = cells_dir / cid / f"independence-attempt-{outcome.record.attempts}.json"
                contains_marker = any(m.encode("utf-8") in request_bytes for m in all_markers if m)
                request_check_ref = _publish_request_check(
                    run_root,
                    sidecar,
                    {
                        "schema": "appsec-review/verifier-request-check/1",
                        "cell_id": cid,
                        "attempt": outcome.record.attempts,
                        "markers_sha256": markers_sha,
                        "request_sha256s": [sha256_hex(b.decode("utf-8")) for b in captured_requests],
                        "contains_forbidden_marker": contains_marker,
                    },
                )

            independent, ind_gaps = verify_independence(
                verifier_actor,
                origin_actors,
                request_bytes,
                prop.forbidden_markers,
                relations,
                prop.required_predicates,
                {receipt_sha} if receipt_sha else set(),
                claim_id=claim.claim_id,
                require_distinct_provider=False,
            )
            if independent:
                independent_count += 1
        else:
            non_auth = [g for g in outcome.gaps if g.gap_class is not GapClass.AUTHORITY_ERROR]
            verifier_worker_gap = non_auth[0] if non_auth else (outcome.gaps[0] if outcome.gaps else None)

        scope_entities = set(granted_entities) | all_board_entities
        adj = adjudicate(
            claim,
            relations,
            verifier_independent=independent,
            scope_entities=scope_entities,
            existing_claim_ids=seen_club_claim_ids,
            verifier_gap=verifier_worker_gap,
            warrants=list(claim_warrants.values()) if warrants_enabled else None,
            warrant_policy_enabled=warrants_enabled,
        )
        seen_club_claim_ids.add(claim.claim_id)
        state_counts[adj.state.value] += 1

        existing_view = projection.claims.get(claim.claim_id)
        overlapping_lanes = (
            sorted({lane.value for lane in (existing_view.origin_lanes or (existing_view.claim.lane,))})
            if existing_view is not None
            else []
        )

        receipt_ref = (
            {
                "path": outcome.receipt_paths[-1].resolve().relative_to(run_root).as_posix(),
                "sha256": outcome.record.receipt_sha256,
            }
            if outcome.receipt_paths and outcome.record.receipt_sha256
            else None
        )
        prop_gaps = [gap_json(g) for g in (*outcome.gaps, *rel_gaps, *ind_gaps, *adj.gaps)]
        if outcome.record.status is not CellStatus.SUCCEEDED:
            bridge_gaps.append(
                f"independent_club_verifier:{prop.proposition_id}:{outcome.record.status.value}"
            )

        proposition_records.append({
            "proposition_id": prop.proposition_id,
            "claim_id": claim.claim_id,
            "cohort": COHORT_ID,
            "area_id": prop.area_id,
            "component_id": prop.component_id,
            "security_predicate": prop.security_predicate.value,
            "cwe_id": prop.cwe_id,
            "required_predicates": [p.value for p in prop.required_predicates],
            "affected_entities": list(prop.affected_entities),
            "disputed_by_embedded_blue": prop.disputed_by_embedded_blue,
            "blue_disposition": None if prop.blue_disposition is None else prop.blue_disposition.value,
            "verifier_cell_id": cid,
            "verifier_status": outcome.record.status.value,
            "verifier_receipt": receipt_ref,
            "verifier_request_check": request_check_ref,
            "verifier_independent": independent,
            "provider_distinct": v_provider_distinct,
            "verifier_model_distinct": v_model_distinct,
            "adjudication_id": adj.adjudication_id,
            "state": adj.state.value,
            "deciding_row": adj.deciding_row.value,
            "policy_sha256": adj.policy_sha256,
            "counted_relation_ids": list(adj.counted_relation_ids),
            "resolved_relations": [
                {
                    "relation_id": r.relation_id,
                    "claim_id": r.claim_id,
                    "predicate": r.predicate.value,
                    "kind": r.kind.value,
                    "entity_id": r.entity_id,
                    "entity_kind": r.entity_kind,
                    "admissibility": r.admissibility.value,
                    "complete": r.complete,
                    "locator": r.locator,
                }
                for r in relations
            ],
            "predicates": [
                {
                    "predicate": ps.predicate.value,
                    "required": ps.required,
                    "outcome": ps.outcome.value,
                    "supporting": list(ps.supporting),
                    "contradicting": list(ps.contradicting),
                }
                for ps in adj.predicates
            ],
            "already_in_claim_ledger": existing_view is not None,
            "overlapping_lanes": overlapping_lanes,
            "gap_ids": list(adj.gap_ids),
            "gaps": prop_gaps,
        })

    if club_summary.get("gap_ids"):
        bridge_gaps.append(
            f"independent_review_club: upstream producer reported {len(club_summary['gap_ids'])} coverage gap(s)"
        )

    claims_by_state = {st.value: int(state_counts.get(st.value, 0)) for st in ClaimState}
    counts = {
        "propositions_total": len(proposition_records),
        "disputed_by_blue_verified": disputed_verified_count,
        "verifier_independent": independent_count,
        "confirmed": claims_by_state[ClaimState.CONFIRMED.value],
        "supported": claims_by_state[ClaimState.SUPPORTED.value],
        "contradicted": (
            claims_by_state[ClaimState.CONTRADICTED.value]
            + claims_by_state[ClaimState.NOT_REACHABLE.value]
            + claims_by_state[ClaimState.NOT_EXPLOITABLE_IN_OBSERVED_CONFIGURATION.value]
        ),
        "insufficient_evidence": claims_by_state[ClaimState.INSUFFICIENT_EVIDENCE.value],
        "unique_to_independent_club": sum(
            1
            for rec in proposition_records
            if rec["state"] in {ClaimState.CONFIRMED.value, ClaimState.SUPPORTED.value}
            and not rec["overlapping_lanes"]
        ),
        "overlapping_with_lanes": sum(
            1
            for rec in proposition_records
            if rec["state"] in {ClaimState.CONFIRMED.value, ClaimState.SUPPORTED.value}
            and bool(rec["overlapping_lanes"])
        ),
    }

    report_doc = {
        "schema": INDEPENDENT_CLUB_VERIFICATION_SCHEMA,
        "run_id": unit.job.run_id,
        "attempt_id": Path(unit.job.attempt_root).name,
        "accepted_manifest_sha256": scope.manifest_sha256,
        "ledger_head_sha256": projection.head,
        "cohort": COHORT_ID,
        "sast_blind": True,
        "read_view_sha256": expected_read_view,
        "club_handoff": dict(club_handoff_ref),
        "club_summary": {
            "path": str(club_summary_ref["path"]),
            "sha256": str(club_summary_ref["sha256"]),
        },
        "club_artifacts": {
            key: {"path": str(club_summary[key]["path"]), "sha256": str(club_summary[key]["sha256"])}
            for key in (
                "board",
                "sealed_observations",
                "blue_challenges",
                "followup_ledger",
                "verifier_handoffs",
                "accounting",
                "metrics",
                "timeline",
            )
        },
        "claims_by_state": claims_by_state,
        "counts": counts,
        "propositions": proposition_records,
        "gaps": bridge_gaps,
    }
    report_path = out_dir / "report.json"
    atomic_json(report_path, report_doc)
    report_ref = {
        "path": report_path.relative_to(run_root).as_posix(),
        "sha256": file_sha256(report_path),
        "size_bytes": report_path.stat().st_size,
    }
    return IndependentClubVerificationResult(
        report_ref=report_ref,
        counts=counts,
        gaps=tuple(bridge_gaps),
    )


__all__ = [
    "INDEPENDENT_CLUB_VERIFICATION_SCHEMA",
    "IndependentClubVerificationResult",
    "verify_independent_club_propositions",
]
