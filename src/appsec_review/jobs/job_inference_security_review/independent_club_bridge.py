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
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from concurrent.futures import Future
import contextlib
from dataclasses import asdict, dataclass, field, replace
import json
from pathlib import Path
import re
import threading
from typing import TYPE_CHECKING, Any

from appsec_review.config.inference_review import InferenceSecurityReviewSettings
from appsec_review.config.limits import AUTO
from appsec_review.config.timeouts import retrieval_limits
from appsec_review.graph.bounds import compiled_function_has_no_guard
from appsec_review.guidance.compose import compose_bundle, load_registry, pin_bundle, render_prompt
from appsec_review.inference import ModelResult, ReviewModelRequest
from appsec_review.inference.execution import CallContext
from appsec_review.inference.refusal_fallback import (
    FALLBACK_PROVIDER, independent_first, resolve_refusal_fallback_models,
)
from appsec_review.inference.response_remediation import resolve_response_remediation_attempts
from appsec_review.jobs.job_independent_review_club.dissection_scope import (
    DISSECTION_ENTITY_PREFIXES,
    DISSECTION_INDEXES,
    EVALUATOR_ROOTS,
    SAST_PRODUCER_JOBS,
    TARGET_GUIDANCE_RE,
    _is_excluded_target_path,
    _normalize_rel_path,
)
from appsec_review.jobs.job_independent_review_club.manager import (
    CLUB_SCHEMA_DIRECTORY,
    ClubSchemaSet,
    _build_area_view,
    _infer_stack_profile,
    build_inline_module_excerpts,
    lookup_sast_blind_caller_entities,
    lookup_sast_blind_entity_meta,
    merge_partial_caller_lists,
    model_facing_area_entities,
    proposition_places,
    ranges_holding,
    relabel_for_model,
)
from appsec_review.jobs.job_inference_security_review.guard_file_facts import (
    EnclosingFunction,
    GraphFile,
    file_fact,
    file_reads,
    pos_int,
    read_file_pages,
    row_line_span,
    spans_overlap,
)
from appsec_review.jobs.job_security_tagging.crosswalk import load_crosswalk
from appsec_review.jobs.job_security_tagging.taxonomy import load_vocabulary
from appsec_review.machine_faults import raise_machine_fault, suppress_unless_machine_fault
from appsec_review.retrieval.core import RetrievalCore, RetrievalLimits, retrieval_caller
from appsec_review.retrieval.index import IndexSelection
from appsec_review.review.adjudication import DecidingRow, adjudicate
from appsec_review.review.capability import (
    NAVIGATION_TOOLS,
    IN_PROCESS_TOOLS,
    SCANNER_BLIND_FORBIDDEN_INDEXES,
    SCANNER_BLIND_FORBIDDEN_TOOLS,
    TOOL_OBSERVATION_PREFIX,
    CellCapability,
    tool_has_granted_index,
)
from appsec_review.review.cell_retrieval import bind_cell_core
from appsec_review.review.cells import CellOutcome, CellSpec, cell_fingerprint, run_cell
from appsec_review.review.compact import expand_verifier
from appsec_review.review.evidence import (
    BoundCheck,
    bound_check,
    read_all_pages,
    read_sinks,
    resolve_relation,
    resolve_warranted_relation,
    sinks_shown_unguarded,
)
from appsec_review.review.identity import make_id, sha256_hex
from appsec_review.review.independence import (
    VERIFIER_REQUEST_CHECK_NAME,
    ActorRecord,
    is_valid_verifier_request_check,
    model_distinct,
    provider_distinct,
    verify_independence,
)
from appsec_review.review.independent_club import (
    BOARD_SCHEMA,
    CHALLENGE_SCHEMA,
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
    count_places,
    ids_beside_lanes,
    source_ranges_from,
)
from appsec_review.review import ship_block
from appsec_review.review.ledger import (
    RELATION_SCHEMA,
    Projection,
    claim_from_json,
    claim_json,
    gap_from_json,
    gap_json,
    relation_from_json,
    relation_json,
)
from appsec_review.review.models import (
    Admissibility,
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
from appsec_review.review.ship_block import ShipBlockInputs, ShipBlockSettings
from appsec_review.review.streaming_pipeline import (
    AtomicMaildirSpool,
    CooperatingStagePipeline,
    PipelineHandle,
    ReanalysisTicket,
    ReanalysisTriggerReason,
    checks_owed,
    evaluate_reanalysis_eligibility,
)
from appsec_review.jobs.accepted_review import accepted_handoff_binding, project_finding, project_score, read_job_outputs
from appsec_review.jobs.artifacts import EMBEDDED_BLUE_CHALLENGES, INDEPENDENT_CLUB_VERIFICATION
from appsec_review.review.claims import normalize_cwe
from appsec_review.review.scoring.application_matrix import LEGACY_CWE_IMPACT_CLASSES
from appsec_review.review.scoring.factors import predicate_fallback_impact
from appsec_review.jobs.bound_artifacts import artifact_ref, read_bound_json
from appsec_review.jobs.job_independent_review_club.job import open_club_worker_core
from appsec_review.review.asked_source import (
    Lines,
    NextSource,
    lines_shown,
    next_source,
    reads_of,
    texts_of,
    together,
)
from appsec_review.review.budget import JobBudget
from appsec_review.review.club_gate import (
    SCORING_STAGE, RatingContext, check_ratings, gate_propositions, not_vetted, ratings_to_keep,
)
from appsec_review.review.issue_gate import IssueGate
from appsec_review.review.issue_stream import LaneClaim, lane_claims
from appsec_review.review.pre_vetting import budget_end, scored_with
from appsec_review.review.provider_outage import HealthCheck, OutageGate, cell_reply, models_of, record_unanswered
from appsec_review.review.risk_exceptions import job_policy, keep_propositions, review_tracker_exceptions
from appsec_review.review.scope import AcceptedScope
from appsec_review.review.secret_redaction import redact_address_passwords
from appsec_review.review.source_reads import source_reads
from appsec_review.review.value_checks import ValueChecks
from appsec_review.review.verifier_context import VerifierContext, claim_context, handed_source_room
from appsec_review.review.verifier_models import machine_check_missing, package_label, panel_slots, stand_ins_for
from appsec_review.review.verifier_facts import LIMIT_RULE_VERSIONS, VerifierFacts, checks_row, sole_answer
from appsec_review.review.verifier_pair import VerifierPanel, cell_answer, record_answer, verifier_summary
from appsec_review.review.verification_queue import (
    QUEUE_LABELS,
    QueuedClaim,
    choose,
    claims_it_stands_for,
    join_same_claims,
    not_challenged_gap,
)
from appsec_review.review.warrants import (
    PredicateWarrant, WarrantScope, bind_warrant_claim_id, warrant_from_json, warrant_json,
)
from appsec_review.runtime.artifacts import resolve_artifact_inputs
from appsec_review.runtime.capacity import model_slots
from appsec_review.runtime.units import UnitContext
from appsec_review.runtime.work_accounting import unfinished_gap
from appsec_review.storage import atomic_bytes, atomic_json, canonical_json, file_sha256
from appsec_review.storage.shared import (
    consume_named,
    current as current_shared_owner,
    publish_named,
)
from appsec_review.storage.validation import validation_scope

from appsec_review.graph.contract import MAX_TOOL_DEPTH

from .evidence_fulfillment import fulfill_evidence_requests
from .schemas import SchemaSet
from .teams import MAX_RESULT_BYTES as _TEAMS_MAX_RESULT_BYTES, has_binary_or_dissection_evidence

if TYPE_CHECKING:
    from appsec_review.jobs.job_poc_generation.candidates import PocCandidate

INDEPENDENT_CLUB_VERIFICATION_SCHEMA = "appsec-review/independent-club-verification/1"
PREVERIFIED_CLUB_PROPOSITIONS_SCHEMA = "appsec-review/independent-club-preverified-propositions/1"
PROMOTED_CLUB_DOWNSTREAM_SCHEMA = "appsec-review/independent-club-promoted-downstream/1"
PROMOTED_CLUB_RELATIONS_SCHEMA = "appsec-review/independent-club-promoted-relations/1"
FINDING_PACKAGE_SCHEMA = "appsec-review/finding-package/2"
PROMOTED_REVIEW_PACKAGE_SCHEMA = "appsec-review/review-package/7"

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
_BROAD_PILLAR_NUMERIC_FALLBACK_CWES: frozenset[str] = frozenset({"CWE-20", "CWE-664"})
_ZERO_GUARD_CONSTRUCT_KINDS: frozenset[str] = frozenset({
    "sink_site",
    "ast_node",
    "symbol",
    "binary_function",
    "call_site",
})
_LOCATOR_SPAN_RE = re.compile(r"^(?P<path>[^:]+):(?P<start>\d+)(?:-(?P<end>\d+))?$")


def _parse_locator_span(locator: str | None) -> tuple[str | None, int | None, int | None]:
    head = str(locator or "").split("#", 1)[0].strip()
    if not head or head.startswith("binary:") or "://" in head:
        return None, None, None
    match = _LOCATOR_SPAN_RE.fullmatch(head)
    if match is None:
        norm_only = _normalize_rel_path(head) if "/" in head and ":" not in head else None
        return norm_only, None, None
    norm_path = _normalize_rel_path(match.group("path"))
    if norm_path is None:
        return None, None, None
    start = int(match.group("start"))
    end = int(match.group("end")) if match.group("end") is not None else start
    if start < 1:
        return norm_path, None, None
    return norm_path, start, max(start, end)


# What the CFG lookups say when a file or line simply has no modelled function or guard. Every other gap means that
# a guard may exist that the lookup could not show.
_EMPTY_CFG_ANSWER_PREFIXES = (
    "no accepted job_tree_sitter_ast analysis shards available",
    "no matching intra-procedural CFG function in accepted analysis shards",
    "no matching CFG guard-dominated block found",
    "CFG coverage is page-local; ",
)


def _cfg_function_outline(record: Mapping[str, Any]) -> dict[str, Any]:
    """What the zero-guard check needs from a function's CFG, without its blocks and edges."""
    return {
        **{key: record.get(key) for key in ("function_id", "function_name", "qualified_name", "start_line", "end_line")},
        "guarded": int(record.get("guard_count") or 0) > 0 or any(
            node.get("guard_dominators") or node.get("guard_expression") for node in record.get("nodes") or ()),
    }


def _tool_confirms_zero_bounds_guard(
    blind_raw_core: Any,
    rel: EvidenceRelation,
    claim: Claim,
) -> bool:
    """Return True iff deterministic SAST-blind tool artifacts cover the enclosing function and record zero guards.

    Graph facts confirm only when the claim's sinks are shown unguarded by their own facts
    (:func:`~appsec_review.review.evidence.sinks_shown_unguarded`). The other tools cannot tell which sink a guard
    belongs to, so any guard or range fact in the function stops them from confirming.

    A lookup that failed, timed out, was cut short or reports a coverage gap is not an empty answer: nothing that
    depends on it can confirm.
    """
    if blind_raw_core is None or not rel.complete or rel.entity_id.startswith(TOOL_OBSERVATION_PREFIX):
        return False
    run_root = getattr(blind_raw_core, "run_root", None)
    # One validation scope for all lookups: each shard is verified once, not again for every page.
    with (validation_scope(run_root) if run_root else contextlib.nullcontext(),
          retrieval_caller(job_id="job_inference_security_review", caller_kind="club_verifier_zero_guard", if_unset=True)):
        return _zero_guard_shown(blind_raw_core, rel, claim)


def _recorded_bound_check(blind_raw_core: Any, rel: EvidenceRelation, claim: Claim,
                          cited: Collection[str] = ()) -> BoundCheck | None:
    """Why no scanner-blind tool artifact confirmed the missing bound ``rel`` cites."""
    if blind_raw_core is None:
        return BoundCheck.NOT_ANALYSED
    run_root = getattr(blind_raw_core, "run_root", None)
    reads = file_reads(blind_raw_core)
    with (validation_scope(run_root) if run_root else contextlib.nullcontext(),
          retrieval_caller(job_id="job_inference_security_review", caller_kind="club_verifier_zero_guard", if_unset=True)):
        return bound_check(
            bind_cell_core(blind_raw_core, scanner_blind=True), rel, claim, cited=cited,
            sinks_of=lambda core, path: reads.get("sinks", path, lambda: read_sinks(core, path)))


def _zero_guard_shown(blind_raw_core: Any, rel: EvidenceRelation, claim: Claim) -> bool:
    blind = bind_cell_core(blind_raw_core, scanner_blind=True)
    raw_max = getattr(getattr(blind_raw_core, "limits", None), "max_results", 64)
    q_limit = max(1, min(64, int(raw_max))) if isinstance(raw_max, int) and not isinstance(raw_max, bool) else 64
    page_limit = min(100, raw_max) if q_limit == 64 and isinstance(raw_max, int) else q_limit

    path, start_line, end_line = _parse_locator_span(rel.locator)

    def read_all(query: Callable[..., Mapping[str, Any]], **parameters: Any) -> list[Mapping[str, Any]] | None:
        try:
            return read_all_pages(query, **parameters)
        except Exception as exc:
            raise_machine_fault(exc)
            return None

    def read_pages(query: Callable[..., Mapping[str, Any]], **parameters: Any) -> Iterator[list[Mapping[str, Any]]]:
        return read_file_pages(query, limit=page_limit, **parameters)

    def read_cfg(query: Callable[..., Mapping[str, Any]], shape: Callable[[Mapping[str, Any]], Any],
                 **parameters: Any) -> tuple[list[Any] | None, bool]:
        """All rows as ``shape`` keeps them (a CFG page is large), and whether the replies named a coverage gap."""
        gaps: list[str] = []

        def shaped(**kwargs: Any) -> Mapping[str, Any]:
            reply = query(**kwargs)
            gaps.extend(str(gap) for gap in reply.get("coverage_gaps") or ())
            if reply.get("gaps_truncated"):
                gaps.append("further coverage gaps were left out")
            return {**reply, "results": [shape(row) for row in reply.get("results") or ()]}

        rows = read_all(shaped, limit=q_limit, **parameters)
        return rows, any(not gap.startswith(_EMPTY_CFG_ANSWER_PREFIXES) for gap in gaps)

    cited = read_all(blind.find, identity=rel.entity_id, limit=1)
    cited_row: Mapping[str, Any] | None = cited[0] if cited else None
    # Whether everything the function-wide checks depend on was read.
    evidence_complete = cited_row is not None

    cited_payload = (
        cited_row.get("payload")
        if isinstance(cited_row, Mapping) and isinstance(cited_row.get("payload"), Mapping)
        else {}
    )
    binary_zero_guards = False
    if rel.entity_kind == "binary_function":
        if cited_payload.get("dominating_guards"):
            return False
        binary_zero_guards = compiled_function_has_no_guard(cited_payload)

    if cited_row is not None:
        c_loc = cited_row.get("location")
        if isinstance(c_loc, Mapping):
            raw_c_path = str(c_loc.get("path") or "")
            if raw_c_path and not raw_c_path.startswith("binary:") and "://" not in raw_c_path:
                norm_c_path = _normalize_rel_path(raw_c_path)
                if norm_c_path is not None and path is None:
                    path = norm_c_path
                r_start, r_end = row_line_span(cited_row)
                if start_line is None and r_start is not None:
                    start_line, end_line = r_start, r_end
        if path is None and isinstance(cited_payload.get("source_file"), str):
            sf = _normalize_rel_path(cited_payload.get("source_file"))
            if sf is not None:
                path = sf
                sl = pos_int(cited_payload.get("source_line"))
                if start_line is None and sl is not None:
                    start_line = end_line = sl

    if path is None:
        return binary_zero_guards
    if _is_excluded_target_path(path):
        return False

    function = EnclosingFunction(
        start_line, max(start_line, end_line if end_line is not None else start_line) if start_line is not None else None)
    if rel.entity_kind == "symbol":
        function.symbols.add(rel.entity_id)
    elif rel.entity_kind == "sink_site":
        function.sinks.add(rel.entity_id)
    if cited_row is not None:
        function.add_links(file_fact(cited_row))
    for aff_eid in claim.affected_entities:
        if isinstance(aff_eid, str) and not aff_eid.startswith(TOOL_OBSERVATION_PREFIX):
            if aff_eid.startswith("asr:symbol:"):
                function.symbols.add(aff_eid)
            elif aff_eid.startswith("asr:sink_site:"):
                function.sinks.add(aff_eid)
    named_sinks = set(function.sinks)
    reads = file_reads(blind_raw_core)

    blind_indexes = getattr(blind, "indexes", None)
    has_analysis_idx = not isinstance(blind_indexes, Mapping) or "analysis" in blind_indexes
    has_graph_idx = not isinstance(blind_indexes, Mapping) or "graph" in blind_indexes

    has_cfg_coverage = False
    if has_analysis_idx:
        cfg_rows = reads.get("cfg", path, lambda: [
            _cfg_function_outline(row) for page in read_pages(blind.query_cfg_function, path=path) for row in page])
        evidence_complete = evidence_complete and cfg_rows is not None

        matched_cfgs: list[tuple[int, int, Mapping[str, Any]]] = []
        for cfg_rec in cfg_rows or ():
            c_start = pos_int(cfg_rec.get("start_line"))
            c_end = pos_int(cfg_rec.get("end_line"))
            if c_start is None:
                continue
            c_end_val = max(c_start, c_end if c_end is not None else c_start)
            fn_name = str(cfg_rec.get("function_name") or "").strip()
            q_name = str(cfg_rec.get("qualified_name") or "").strip()
            if (
                (start_line is not None and spans_overlap(start_line, end_line, c_start, c_end_val))
                or (fn_name and fn_name in function.names)
                or (q_name and q_name in function.names)
            ):
                matched_cfgs.append((c_end_val - c_start, c_start, cfg_rec))

        if matched_cfgs:
            has_cfg_coverage = True
            matched_cfgs.sort(key=lambda item: (item[0], item[1]))
            best_cfg = matched_cfgs[0][2]
            b_start = pos_int(best_cfg.get("start_line"))
            b_end = pos_int(best_cfg.get("end_line"))
            if b_start is not None:
                b_end_val = max(b_start, b_end if b_end is not None else b_start)
                function.widen(b_start, b_end_val)
            for _, _, cfg_rec in matched_cfgs:
                for key in ("function_name", "qualified_name"):
                    val = cfg_rec.get(key)
                    if isinstance(val, str) and val.strip():
                        function.names.add(val.strip())
                if cfg_rec["guarded"]:
                    return False
                if evidence_complete:
                    # The file-wide reply mixes in the gaps of every other function, so ask about this one alone.
                    own, has_gap = read_cfg(
                        blind.query_cfg_function, _cfg_function_outline, path=path, subject=cfg_rec["function_id"])
                    evidence_complete = bool(own) and not has_gap

        if start_line is not None:
            dominators, has_gap = read_cfg(blind.query_guard_dominators, dict, path=path, line=start_line)
            if dominators:
                return False
            evidence_complete = evidence_complete and dominators is not None and not has_gap

    if has_graph_idx:
        graph_file = reads.get("graph", path, lambda: GraphFile(
            read_pages(blind.find, path=path, indexes=("graph",))))
        judged: list[Mapping[str, Any]] = []
        for sink_id in sorted(named_sinks):
            found = read_all(blind.find, identity=sink_id, indexes=("graph",), limit=q_limit)
            if found is None:
                judged = []
                break
            judged += [row for row in found if row.get("kind") == "sink_site"
                       and str((row.get("location") or {}).get("path") or "") == path]

        if graph_file is not None:
            for sid, s_min, s_max, s_name in graph_file.symbols:
                if (
                    sid in function.symbols
                    or (s_name and s_name in function.names)
                    or spans_overlap(function.start, function.end, s_min, s_max)
                ):
                    function.symbols.add(sid)
                    if s_name:
                        function.names.add(s_name)
                    function.widen(s_min, s_max)
            for fact in graph_file.function_rows:
                if function.contains(fact):
                    function.add_links(fact)
                    function.widen(fact.start, fact.end)
            # Without the cited row and every graph row, the function's set of sinks is not known.
            if not judged and cited_row is not None:
                judged = [sink for fact, sink in graph_file.sinks if function.contains(fact)]

        with suppress_unless_machine_fault():
            if sinks_shown_unguarded(blind, judged):
                return True
        if graph_file is None or any(function.contains(fact) for fact in graph_file.active_facts):
            return False

    return evidence_complete and (binary_zero_guards or has_cfg_coverage)


_API_ROUTE_TOKEN_RE = re.compile(
    r"""(?:https?://[^\s"'`/]+|(?<![A-Za-z0-9_.-]))(?P<route>/(?:api|v[1-9][0-9]*)/[A-Za-z0-9_./<>:{}-]+)"""
)
_SOURCE_EXT_SUFFIXES: tuple[str, ...] = (
    ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".py", ".rs", ".go", ".java", ".cs", ".ts", ".tsx", ".jsx",
)
_PEER_CONSTRUCT_KINDS: tuple[str, ...] = ("entry_point", "symbol", "sink_site", "ast_node")
_MAX_PEER_ROUTE_TOKENS = 4
_MAX_PEER_SOURCE_FILES = 4
_MAX_PEER_CONSTRUCTS = 12
_MAX_PEER_EXCERPT_CHARS = 8_000
_SCOPE_TOKEN_RE = re.compile(r"^[!-~]{1,256}$")


def _extract_api_route_tokens(
    neutral_predicate: str,
    excerpts: Sequence[Mapping[str, Any]],
) -> tuple[str, ...]:
    sources: list[str] = [str(neutral_predicate or "")]
    for ex in excerpts:
        if isinstance(ex, Mapping):
            raw_text = ex.get("excerpt") or ex.get("text") or ex.get("content")
            if isinstance(raw_text, str) and raw_text:
                sources.append(raw_text)

    tokens: list[str] = []
    for text in sources:
        for match in _API_ROUTE_TOKEN_RE.finditer(text):
            cleaned = match.group("route").strip().rstrip(".:/-")
            if not cleaned.startswith("/"):
                continue
            static_segments: list[str] = []
            for seg in (part for part in cleaned.split("/") if part):
                if seg.startswith((":", "{", "<")) or any(ch in seg for ch in "{}<>"):
                    break
                if seg.lower().endswith(_SOURCE_EXT_SUFFIXES):
                    static_segments = []
                    break
                static_segments.append(seg)
                if len(static_segments) >= 3:
                    break
            if len(static_segments) < 2:
                continue
            prefix = "/" + "/".join(static_segments)
            if prefix not in tokens:
                tokens.append(prefix)
                if len(tokens) >= _MAX_PEER_ROUTE_TOKENS:
                    return tuple(tokens)
    return tuple(tokens)


def _clip_route_excerpt(raw_ex: str, budget: int, matched_routes: Sequence[str]) -> tuple[str, bool]:
    if len(raw_ex) <= budget:
        return raw_ex, False
    anchor_pos = -1
    for route in matched_routes:
        pos = raw_ex.find(route)
        if pos >= 0:
            anchor_pos = pos
            break
    if anchor_pos < budget // 2:
        return raw_ex[:budget], True
    half = budget // 2
    start = max(0, anchor_pos - half)
    nl = raw_ex.find("\n", start)
    if 0 <= nl < anchor_pos:
        start = nl + 1
    end = min(len(raw_ex), start + budget)
    if end - start < budget and start > 0:
        start = max(0, end - budget)
    return raw_ex[start:end], True


def lookup_sast_blind_dfd_peer_entities(
    blind_raw_core: Any,
    area_paths: Sequence[str],
    excerpts: Sequence[Mapping[str, Any]],
    neutral_predicate: str,
) -> tuple[tuple[str, ...], list[dict[str, Any]]]:
    """Discover cross-component peer route source_file + construct entities and inline excerpts (SAST-blind)."""
    if blind_raw_core is None:
        return (), []

    route_tokens = _extract_api_route_tokens(neutral_predicate, excerpts)
    if not route_tokens:
        return (), []

    area_path_set = {
        norm_p
        for raw_p in area_paths
        for norm_p in (_normalize_rel_path(raw_p),)
        if norm_p is not None
    }
    blind = bind_cell_core(blind_raw_core, scanner_blind=True)
    raw_max = getattr(getattr(blind_raw_core, "limits", None), "max_results", 24)
    max_limit = int(raw_max) if isinstance(raw_max, int) and not isinstance(raw_max, bool) and raw_max >= 1 else 24
    search_limit = min(8, max_limit)
    find_limit = min(24, max_limit)

    blind_indexes = getattr(blind, "indexes", None)
    construct_indexes = tuple(
        idx
        for idx in ("graph", "analysis")
        if not isinstance(blind_indexes, Mapping) or idx in blind_indexes
    )

    peer_paths: list[str] = []
    routes_by_path: dict[str, list[str]] = {}
    source_id_by_path: dict[str, str] = {}
    direct_constructs: list[tuple[str, str, int, str]] = []
    seen_construct_ids: set[str] = set()
    kind_rank = {kind: idx for idx, kind in enumerate(_PEER_CONSTRUCT_KINDS)}

    def _row_peer_path(row: Mapping[str, Any]) -> str | None:
        loc = row.get("location")
        raw_p = loc.get("path") if isinstance(loc, Mapping) else None
        if not raw_p and isinstance(row.get("payload"), Mapping):
            raw_p = row["payload"].get("path")
        if not raw_p and row.get("kind") == "source_file":
            raw_p = row.get("name")
        norm_p = _normalize_rel_path(raw_p)
        if (
            norm_p is None
            or norm_p in area_path_set
            or _is_excluded_target_path(norm_p)
            or TARGET_GUIDANCE_RE.search(norm_p)
            or any(part.lower() in EVALUATOR_ROOTS for part in norm_p.split("/"))
        ):
            return None
        return norm_p

    for route_tok in route_tokens:
        with suppress_unless_machine_fault():
            with retrieval_caller(job_id="job_inference_security_review", caller_kind="club_verifier_dfd_peers", if_unset=True):
                resp = blind.search(query=route_tok, indexes=("source", "graph"), limit=search_limit)
            rows = resp.get("results", ()) if isinstance(resp, Mapping) else ()
            for row in rows:
                if not isinstance(row, Mapping):
                    continue
                eid = str(row.get("identity") or "")
                kind = str(row.get("kind") or "")
                if (
                    not LOGICAL_ID_RE.fullmatch(eid)
                    or eid.startswith(TOOL_OBSERVATION_PREFIX)
                    or kind == "tool_observation"
                    or row.get("index") == "observations"
                ):
                    continue
                peer_p = _row_peer_path(row)
                if peer_p is None:
                    continue
                if peer_p not in routes_by_path:
                    if len(peer_paths) >= _MAX_PEER_SOURCE_FILES:
                        continue
                    peer_paths.append(peer_p)
                    routes_by_path[peer_p] = []
                if route_tok not in routes_by_path[peer_p]:
                    routes_by_path[peer_p].append(route_tok)
                if kind == "source_file":
                    source_id_by_path.setdefault(peer_p, eid)
                elif kind in kind_rank and eid not in seen_construct_ids:
                    seen_construct_ids.add(eid)
                    r_start, _ = row_line_span(row)
                    direct_constructs.append((peer_p, kind, r_start or 0, eid))

    if not peer_paths:
        return (), []

    peer_source_files: list[tuple[str, str]] = []
    for peer_p in peer_paths[:_MAX_PEER_SOURCE_FILES]:
        src_eid = source_id_by_path.get(peer_p)
        if src_eid is None:
            with suppress_unless_machine_fault():
                with retrieval_caller(job_id="job_inference_security_review", caller_kind="club_verifier_dfd_peers", if_unset=True):
                    f_resp = blind.find(kind="source_file", path=peer_p, indexes=("source",), limit=min(2, max_limit))
                for f_row in (f_resp.get("results") or ()) if isinstance(f_resp, Mapping) else ():
                    if isinstance(f_row, Mapping):
                        cand_id = str(f_row.get("identity") or "")
                        if LOGICAL_ID_RE.fullmatch(cand_id) and not cand_id.startswith(TOOL_OBSERVATION_PREFIX):
                            src_eid = cand_id
                            break
        if src_eid is not None:
            peer_source_files.append((src_eid, peer_p))

    route_keywords = tuple(dict.fromkeys(
        seg.lower()
        for tok in route_tokens
        for seg in tok.strip("/").split("/")
        if seg and seg.lower() != "api" and not re.fullmatch(r"v[1-9][0-9]*", seg.lower())
    ))

    scored_constructs: list[tuple[int, int, int, str]] = [
        (0, kind_rank[kind], line_no, eid)
        for _p, kind, line_no, eid in direct_constructs
    ]
    if construct_indexes:
        for peer_p in peer_paths[:_MAX_PEER_SOURCE_FILES]:
            with suppress_unless_machine_fault():
                with retrieval_caller(job_id="job_inference_security_review", caller_kind="club_verifier_dfd_peers", if_unset=True):
                    c_resp = blind.find(path=peer_p, indexes=construct_indexes, limit=find_limit)
                for c_row in (c_resp.get("results") or ()) if isinstance(c_resp, Mapping) else ():
                    if not isinstance(c_row, Mapping):
                        continue
                    cid = str(c_row.get("identity") or "")
                    ckind = str(c_row.get("kind") or "")
                    if (
                        ckind not in kind_rank
                        or cid in seen_construct_ids
                        or not LOGICAL_ID_RE.fullmatch(cid)
                        or cid.startswith(TOOL_OBSERVATION_PREFIX)
                        or c_row.get("index") == "observations"
                    ):
                        continue
                    if _row_peer_path(c_row) != peer_p:
                        continue
                    seen_construct_ids.add(cid)
                    hay = f"{c_row.get('name') or ''} {json.dumps(c_row.get('payload') or {}, sort_keys=True)}".lower()
                    kw_priority = 0 if (route_keywords and any(kw in hay for kw in route_keywords)) else 1
                    c_start, _ = row_line_span(c_row)
                    scored_constructs.append((kw_priority, kind_rank[ckind], c_start or 0, cid))

    scored_constructs.sort()
    chosen_construct_ids = [eid for _, _, _, eid in scored_constructs[:_MAX_PEER_CONSTRUCTS]]

    peer_excerpts: list[dict[str, Any]] = []
    total_chars = 0
    file_count = max(1, len(peer_source_files))
    per_file_cap = _MAX_PEER_EXCERPT_CHARS if file_count == 1 else max(2_000, _MAX_PEER_EXCERPT_CHARS // file_count)
    for src_eid, peer_p in peer_source_files:
        if total_chars >= _MAX_PEER_EXCERPT_CHARS:
            break
        with suppress_unless_machine_fault():
            with retrieval_caller(job_id="job_inference_security_review", caller_kind="club_verifier_dfd_peers", if_unset=True):
                ex_resp = blind.read_excerpt(identity=src_eid, context_lines=0)
            ex_rows = ex_resp.get("results", ()) if isinstance(ex_resp, Mapping) else ()
            if ex_rows and isinstance(ex_rows[0], Mapping):
                raw_ex = str(ex_rows[0].get("excerpt") or "")
                if raw_ex:
                    budget = min(per_file_cap, _MAX_PEER_EXCERPT_CHARS - total_chars)
                    clipped, clipped_trunc = _clip_route_excerpt(raw_ex, budget, routes_by_path.get(peer_p, ()))
                    total_chars += len(clipped)
                    peer_excerpts.append({
                        "label": src_eid,
                        "path": peer_p,
                        "matched_routes": list(routes_by_path.get(peer_p, ())),
                        "truncated": clipped_trunc or bool(ex_rows[0].get("excerpt_truncated")),
                        "excerpt": clipped,
                    })

    peer_entity_ids = tuple(dict.fromkeys([
        *(src_eid for src_eid, _ in peer_source_files),
        *chosen_construct_ids,
    ]))
    return peer_entity_ids, peer_excerpts


def _lookup_peer_graph_scopes(
    blind_raw_core: Any,
    peer_ids: Sequence[str],
    area_by_id: Mapping[str, Mapping[str, Any]],
    peer_paths: Sequence[str],
) -> tuple[str, ...]:
    scopes: set[str] = set()
    peer_path_set = set(peer_paths)
    for item in area_by_id.values():
        item_paths = {str(p) for p in item.get("source_paths", ())}
        if item_paths & peer_path_set:
            for gs in item.get("graph_scopes", ()):
                if isinstance(gs, str) and _SCOPE_TOKEN_RE.fullmatch(gs):
                    scopes.add(gs)
    blind = bind_cell_core(blind_raw_core, scanner_blind=True)
    graph_peer_ids = [
        eid for eid in peer_ids
        if not eid.startswith(("asr:source_file:", "asr:ast_node:", TOOL_OBSERVATION_PREFIX))
    ]
    if graph_peer_ids:
        with suppress_unless_machine_fault():
            with retrieval_caller(job_id="job_inference_security_review", caller_kind="club_verifier_dfd_peers", if_unset=True):
                resolved = blind.resolve_identities(graph_peer_ids, indexes=("graph",))
            if isinstance(resolved, Mapping):
                for env in resolved.values():
                    for row in (env.get("results") or ()) if isinstance(env, Mapping) else ():
                        payload = row.get("payload") if isinstance(row, Mapping) else None
                        sc_obj = payload.get("scope") if isinstance(payload, Mapping) else None
                        sc_id = sc_obj.get("scope_id") if isinstance(sc_obj, Mapping) else None
                        if isinstance(sc_id, str) and _SCOPE_TOKEN_RE.fullmatch(sc_id):
                            scopes.add(sc_id)
    return tuple(sorted(scopes))


def _qualify_sast_blind_verifier_relation(
    rel: EvidenceRelation,
    claim: Claim,
    requested_kind: RelationKind,
    *,
    blind_raw_core: Any = None,
    name_bound_check: bool = False,
    cited: Collection[str] = (),
) -> EvidenceRelation:
    """Apply SAST-blind independent_verifier construct admissibility while preserving numeric-reasoning-guardrail/1.

    ``name_bound_check`` records why no machine check backs a cited missing bound, for the decision over several
    verifiers; ``cited`` are the entities the same answer cites. The citation stays unqualified.
    """
    from dataclasses import replace as _dc_replace
    from appsec_review.review.models import Admissibility
    from appsec_review.review.numeric_reasoning import is_numeric_weakness, normalize_cwe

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
        norm_cwe = normalize_cwe(claim.weakness_cwe)
        if norm_cwe is None or norm_cwe in _BROAD_PILLAR_NUMERIC_FALLBACK_CWES:
            is_num = claim.security_predicate in _NUMERIC_GUARD_PREDICATES
        else:
            is_num = is_numeric_weakness(norm_cwe)
        if rel.predicate is Predicate.MISSING_OR_INEFFECTIVE_GUARD and is_num:
            if (
                rel.entity_kind in _ZERO_GUARD_CONSTRUCT_KINDS
                and blind_raw_core is not None
                and _tool_confirms_zero_bounds_guard(blind_raw_core, rel, claim)
            ):
                return _dc_replace(rel, admissibility=Admissibility.DIRECT_FOR_MAPPED_PREDICATE)
            check = _recorded_bound_check(blind_raw_core, rel, claim, cited) if name_bound_check else None
            return rel if check is None else _dc_replace(rel, reason=check.value)
        return _dc_replace(rel, admissibility=Admissibility.DIRECT_FOR_MAPPED_PREDICATE)

    return rel

VERIFIER_TASK = "blind_verifier"
VERIFIER_OUTPUT_SCHEMA = "appsec-review/verifier-compact/1"
BRIDGE_VALIDATOR_VERSION = "independent-club-verifier-bridge/1"
_TAXONOMY = Path("data") / "reference" / "taxonomy"
_RETRIEVAL_LIMITS = retrieval_limits(None)
MAX_RESULT_BYTES: int = (
    _TEAMS_MAX_RESULT_BYTES
    if isinstance(_TEAMS_MAX_RESULT_BYTES, int)
    and not isinstance(_TEAMS_MAX_RESULT_BYTES, bool)
    and _TEAMS_MAX_RESULT_BYTES > 0
    else 65_536
)
CLUB_VERIFIER_200K_TRANSCRIPT_BYTES: int = 384 * 1024
_PLACE_KINDS: frozenset[str] = frozenset({"source_file", "symbol", "ast_node"})
CLUB_VERIFIER_LARGE_TRANSCRIPT_BYTES: int = 256 * 1024


def _with_file_labels(
    excerpts: Iterable[Mapping[str, Any]], labelled: Iterable[Mapping[str, Any]]
) -> list[dict[str, Any]]:
    """The excerpts with the labels that their files have among ``labelled``."""
    label_by_path = {
        str(ent.get("path")): str(ent["label"])
        for ent in labelled
        if ent.get("kind") == "source_file" and isinstance(ent.get("path"), str)
    }
    return [{**ex, "label": label_by_path.get(str(ex.get("path") or ""), str(ex["label"]))} for ex in excerpts]


def _names_a_place(entity_id: str) -> bool:
    """Whether the entity is only a place in the source, which any verifier can read by its file and lines."""
    return entity_id.split(":", 2)[1] in _PLACE_KINDS


def club_verifier_transcript_budget(max_input_tokens: int) -> int | None:
    """Return cumulative transcript byte budget for a ``club_verification`` cell."""
    tokens = int(max_input_tokens)
    if tokens >= 200_000:
        return min(CLUB_VERIFIER_200K_TRANSCRIPT_BYTES, (tokens * 4) // 2)
    if tokens >= 128_000:
        return CLUB_VERIFIER_LARGE_TRANSCRIPT_BYTES
    return None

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
    promoted_downstream_ref: dict[str, str] | None = None


@dataclass(frozen=True, slots=True)
class SynthesizedPromotedClubFinding:
    proposition_id: str
    claim_id: str
    package_id: str
    finding_package_id: str
    state: str
    package_doc: dict[str, Any]
    package_ref: dict[str, str]
    finding_package_doc: dict[str, Any]
    finding_projection: dict[str, Any]
    finding_ref: dict[str, str]
    poc_candidate_entry: dict[str, Any]
    poc_candidate: PocCandidate
    confirmed_relations: list[dict[str, Any]]
    relations_ref: dict[str, str] | None
    score_refs: tuple[dict[str, str], ...] = ()


@dataclass(frozen=True, slots=True)
class PromotedClubFindings:
    poc_candidates: tuple[PocCandidate, ...] = ()
    findings: dict[str, dict[str, Any]] = field(default_factory=dict)
    package_records: dict[str, dict[str, Any]] = field(default_factory=dict)
    relations_by_claim: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    manifest_ref: dict[str, str] | None = None
    score_refs: tuple[dict[str, str], ...] = ()
    score_records: dict[str, dict[str, str]] = field(default_factory=dict)


def _read_declared_club_json(
    run_root: Path,
    output_kind: str,
    reference: Mapping[str, Any],
) -> Any:
    try:
        return read_bound_json(run_root, reference)
    except ValueError as exc:
        raise IntegrityError(f"upstream {CLUB_JOB_ID}/{output_kind} is invalid or missing: {exc}") from exc


_CLUB_SEVERITY_RANK: Mapping[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
}
_CLUB_CWE_IMPACT_OVERRIDES: Mapping[str, str] = {
    "CWE-79": "medium",
    "CWE-190": "medium",
    "CWE-209": "low",
    "CWE-476": "medium",
    "CWE-502": "critical",
    "CWE-601": "low",
}


def _clean_club_severity(raw: Any) -> str | None:
    if isinstance(raw, str):
        norm = raw.strip().lower()
        if norm in _CLUB_SEVERITY_RANK:
            return norm
    return None


def _derive_club_cwe_predicate_severity(cwe_id: Any, security_predicate: Any) -> str | None:
    norm_cwe = normalize_cwe(str(cwe_id)) if isinstance(cwe_id, str) and cwe_id.strip() else None
    pred_str = str(security_predicate or "").strip().lower()
    if norm_cwe is not None and norm_cwe in _CLUB_CWE_IMPACT_OVERRIDES:
        cwe_band: str | None = _CLUB_CWE_IMPACT_OVERRIDES[norm_cwe]
    elif norm_cwe is not None:
        cwe_band = LEGACY_CWE_IMPACT_CLASSES.get(norm_cwe)
    else:
        cwe_band = None
    fb_imp = predicate_fallback_impact(pred_str)
    pred_band = fb_imp[0] if fb_imp is not None else None
    if norm_cwe in {"CWE-79", "CWE-209", "CWE-601"} and pred_band in {None, "medium", "high"}:
        return cwe_band
    candidates = [b for b in (cwe_band, pred_band) if b in _CLUB_SEVERITY_RANK]
    if not candidates:
        return None
    return max(candidates, key=lambda item: _CLUB_SEVERITY_RANK[item])


def _derive_club_finding_severity(
    proposition: NeutralVerifierProposition,
    *,
    explicit_severity: Any = None,
) -> str:
    for raw_cand in (
        explicit_severity,
        getattr(proposition, "severity", None),
        getattr(proposition, "reported_severity", None),
    ):
        cleaned = _clean_club_severity(raw_cand)
        if cleaned is not None:
            return cleaned
    derived = _derive_club_cwe_predicate_severity(
        proposition.cwe_id,
        proposition.security_predicate.value,
    )
    return derived if derived is not None else "medium"


def _load_embedded_blue_challenges(
    run_root: Path,
    club_summary: Mapping[str, Any],
) -> tuple[dict[str, str] | None, list[dict[str, Any]], frozenset[str], dict[str, int]]:
    """Load ``job_independent_review_club``'s ``embedded_blue_challenges`` cleanly (M2-10)."""
    resolved_run = Path(run_root).resolve()
    declared_ref = club_summary.get("blue_challenges")
    expected_sha = (
        str(declared_ref["sha256"])
        if isinstance(declared_ref, Mapping) and isinstance(declared_ref.get("sha256"), str)
        else None
    )

    resolved_inputs = resolve_artifact_inputs(
        resolved_run,
        replace(EMBEDDED_BLUE_CHALLENGES, optional=True),
    )
    preferred_inputs = sorted(
        resolved_inputs,
        key=lambda item: (0 if item.relative_path == "blue-challenges.json" else 1, item.relative_path),
    )

    chosen_ref: dict[str, str] | None = None
    doc: Any = None

    if isinstance(declared_ref, Mapping) and {"path", "sha256"} <= set(declared_ref):
        cand_path = resolved_run / str(declared_ref["path"])
        if cand_path.is_file():
            doc = _read_declared_club_json(
                resolved_run,
                "embedded_blue_challenges",
                declared_ref,
            )
            chosen_ref = {
                "path": str(declared_ref["path"]),
                "sha256": str(declared_ref["sha256"]),
            }
        elif preferred_inputs:
            matched_item = next(
                (
                    it
                    for it in preferred_inputs
                    if expected_sha is None or file_sha256(it.path) == expected_sha
                ),
                None,
            )
            if matched_item is None:
                raise IntegrityError(
                    f"upstream {CLUB_JOB_ID}/embedded_blue_challenges artifact does not match declared sha256"
                )
            chosen_ref = artifact_ref(resolved_run, matched_item.path.resolve())
            doc = _read_declared_club_json(resolved_run, "embedded_blue_challenges", chosen_ref)
        else:
            # Surface missing declared embedded_blue_challenges deterministically via _read_declared_club_json
            doc = _read_declared_club_json(resolved_run, "embedded_blue_challenges", declared_ref)
    elif preferred_inputs:
        chosen_ref = artifact_ref(resolved_run, preferred_inputs[0].path.resolve())
        doc = _read_declared_club_json(resolved_run, "embedded_blue_challenges", chosen_ref)

    if doc is None:
        return None, [], frozenset(), {}

    if not isinstance(doc, Mapping) or doc.get("schema") != CHALLENGE_SCHEMA:
        raise IntegrityError("club blue-challenges.json schema mismatch")

    raw_rows = (
        doc.get("challenges")
        if isinstance(doc.get("challenges"), list)
        else doc.get("items")
        if isinstance(doc.get("items"), list)
        else ()
    )
    rows: list[dict[str, Any]] = [
        {key: redact_address_passwords(value) if isinstance(value, str) else value for key, value in ch.items()}
        for ch in raw_rows if isinstance(ch, Mapping)
    ]
    attempt_ids = frozenset(
        str(ch["attempt_id"])
        for ch in rows
        if isinstance(ch.get("attempt_id"), str) and ch["attempt_id"].strip()
    )
    disp_counts: Counter[str] = Counter(
        str(ch["disposition"])
        for ch in rows
        if isinstance(ch.get("disposition"), str) and ch["disposition"].strip()
    )
    return chosen_ref, rows, attempt_ids, dict(sorted(disp_counts.items()))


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
        same_place_as=tuple(str(other) for other in raw.get("same_place_as", ())),
    )


def _is_club_blue_challenger_record(
    rec: Mapping[str, Any],
    *,
    blue_attempt_ids: Sequence[str] | frozenset[str] | set[str] = (),
) -> bool:
    role_val = str(rec.get("role") or "").strip().lower()
    if role_val == Role.CLUB_BLUE_CHALLENGER.value:
        return True
    actor_id = str(rec.get("actor_id") or "").strip().lower()
    conv_id = str(rec.get("conversation_id") or "").strip()
    if Role.CLUB_BLUE_CHALLENGER.value in actor_id or Role.CLUB_BLUE_CHALLENGER.value in conv_id.lower():
        return True
    if blue_attempt_ids and conv_id:
        for att_id in blue_attempt_ids:
            if att_id and (conv_id == att_id or conv_id.endswith(f":{att_id}")):
                return True
    return False


def _select_club_origin_red_actors(
    origin_actor_records: Sequence[Mapping[str, Any]],
    *,
    blue_attempt_ids: Sequence[str] | frozenset[str] | set[str] = (),
) -> list[ActorRecord]:
    all_actors = [
        ActorRecord(
            actor_id=str(rec["actor_id"]),
            provider=str(rec["provider"]),
            model=str(rec["model"]),
            conversation_id=str(rec["conversation_id"]),
            prior_response_sha256=rec.get("prior_response_sha256"),
            cache_key=rec.get("cache_key"),
        )
        for rec in origin_actor_records
    ]
    filtered = [
        actor
        for actor, rec in zip(all_actors, origin_actor_records)
        if not _is_club_blue_challenger_record(rec, blue_attempt_ids=blue_attempt_ids)
    ]
    return filtered if filtered else all_actors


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


def _bound_sidecar_ref(run_root: Path, path: Path, **extra: Any) -> dict[str, str]:
    resolved_run = Path(run_root).resolve()
    resolved_path = Path(path).resolve()
    if resolved_run not in resolved_path.parents:
        raise IntegrityError(f"promoted club sidecar escapes run_root: {path}")
    return {
        "path": resolved_path.relative_to(resolved_run).as_posix(),
        "sha256": file_sha256(resolved_path),
        **{str(k): str(v) for k, v in extra.items()},
    }


def _entity_kind_of(entity_id: str) -> str:
    parts = entity_id.split(":", 2)
    return parts[1] if len(parts) == 3 and parts[0] == "asr" else ""


def _bounded_text(raw: str, *, fallback: str, limit: int = 240) -> str:
    cleaned = " ".join(str(raw).split()).strip()
    if not cleaned:
        cleaned = " ".join(str(fallback).split()).strip()
    return (cleaned or "unspecified")[:limit]


def synthesize_promoted_club_finding(
    *,
    run_root: Path,
    out_dir: Path,
    run_id: str,
    manifest_sha256: str,
    ledger_head_sha256: str,
    proposition: NeutralVerifierProposition,
    claim: Claim,
    adjudication_id: str,
    state: ClaimState | str,
    deciding_row: str,
    counted_relation_ids: Sequence[str],
    relations: Sequence[EvidenceRelation],
    predicates: Sequence[Mapping[str, Any]] = (),
    verifier_cell_id: str = "cell-" + "0" * 64,
    verifier_independent: bool = False,
    provider_distinct: bool = False,
    verifier_model_distinct: bool = False,
    gap_ids: Sequence[str] = (),
    granted_entities: Sequence[str] = (),
    locator_paths: Sequence[str] = (),
    admitted_indexes: Sequence[str] = (),
    caller_ids: Sequence[str] = (),
    entity_meta: Mapping[str, Mapping[str, Any]] | None = None,
    core: Any = None,
    schemas: SchemaSet | None = None,
    ship_block_settings: ShipBlockSettings = ShipBlockSettings(),
    require_distinct_model: bool = True,
    proposition_severity: str | None = None,
    policy_sha256: str | None = None,
    scoring_settings: Any | None = None,
    cwe_catalog: Any | None = None,
    evidence: Any | None = None,
    warrants: Sequence[PredicateWarrant] | None = None,
    verifier_panel: Mapping[str, Any] | None = None,
) -> SynthesizedPromotedClubFinding | None:
    """Synthesize hash-bound downstream review-package, finding-package/2, PocCandidate, and relations."""
    from appsec_review.jobs.job_poc_generation.candidates import (
        ENTITY_ID,
        FINDING_ID,
        PACKAGE_ID,
        check_against_review,
        parse_candidates,
    )

    state_val = state.value if isinstance(state, ClaimState) else str(state)
    if state_val not in {ClaimState.CONFIRMED.value, ClaimState.SUPPORTED.value}:
        return None

    resolved_run = Path(run_root).resolve()
    resolved_out = Path(out_dir).resolve()
    promoted_dir = resolved_out / "promoted"

    package_id = f"club_package-{sha256_hex({'proposition_id': proposition.proposition_id, 'claim_id': claim.claim_id})}"
    if not PACKAGE_ID.fullmatch(package_id):
        raise IntegrityError(f"synthesized club package_id is malformed: {package_id}")

    all_candidate_entities: list[str] = []
    for raw_eid in (
        *granted_entities,
        *proposition.affected_entities,
        *proposition.admitted_evidence_ids,
        *caller_ids,
        *(r.entity_id for r in relations),
    ):
        eid = str(raw_eid)
        if eid.startswith(TOOL_OBSERVATION_PREFIX):
            raise IntegrityError("promoted club finding cannot reference SAST tool_observation entity")
        if ENTITY_ID.fullmatch(eid) and eid not in all_candidate_entities:
            all_candidate_entities.append(eid)

    clean_granted = tuple(sorted(all_candidate_entities))
    meta_map: Mapping[str, Mapping[str, Any]]
    if entity_meta is not None:
        meta_map = entity_meta
    elif core is not None:
        meta_map = lookup_sast_blind_entity_meta(core, clean_granted)
    else:
        meta_map = {}

    counted_set = {str(rid) for rid in counted_relation_ids}
    supporting_from_preds = {
        str(rid)
        for p in predicates
        for rid in (p.get("supporting") or ())
        if isinstance(rid, str)
    }
    direct_evidence = sorted(
        supporting_from_preds
        | {
            r.relation_id
            for r in relations
            if r.relation_id in counted_set and r.kind is RelationKind.SUPPORTS
        }
    )
    direct_set = set(direct_evidence)
    counted_relations = [r for r in relations if r.relation_id in direct_set]
    if not counted_relations:
        counted_relations = [r for r in relations if r.kind is RelationKind.SUPPORTS and r.complete]

    entries: list[str] = []

    def _push_entry(eid: str) -> None:
        if (
            ENTITY_ID.fullmatch(eid)
            and not eid.startswith(TOOL_OBSERVATION_PREFIX)
            and eid not in entries
            and len(entries) < 8
        ):
            entries.append(eid)

    for r in counted_relations:
        if r.entity_kind == "entry_point":
            _push_entry(r.entity_id)
    for r in counted_relations:
        if r.predicate in {Predicate.ATTACKER_INPUT_CONTROL, Predicate.SOURCE_TO_SINK_REACHABILITY}:
            _push_entry(r.entity_id)
    for cid_ent in caller_ids:
        _push_entry(str(cid_ent))
    for aff_ent in proposition.affected_entities:
        _push_entry(str(aff_ent))
    for r in counted_relations:
        _push_entry(r.entity_id)
    if not entries:
        for eid in clean_granted:
            _push_entry(eid)

    path_ids: dict[str, None] = {}

    def _push_path(eid: str) -> None:
        if ENTITY_ID.fullmatch(eid) and not eid.startswith(TOOL_OBSERVATION_PREFIX):
            path_ids[eid] = None

    ordered_path_kinds = ("dataflow_path", "call_site", "symbol", "sink_site", "ast_node", "source_span")
    for target_kind in ordered_path_kinds:
        for r in counted_relations:
            if r.entity_kind == target_kind:
                _push_path(r.entity_id)
    for aff_ent in proposition.affected_entities:
        if _entity_kind_of(str(aff_ent)) in ordered_path_kinds:
            _push_path(str(aff_ent))
    for aff_ent in proposition.affected_entities:
        _push_path(str(aff_ent))
    for r in counted_relations:
        _push_path(r.entity_id)
    paths = list(path_ids)

    if not entries and paths:
        entries = [paths[0]]
    if not paths and entries:
        paths = [entries[0]]
    if not entries or not paths:
        return None

    merged_paths: list[str] = []
    for p_str in locator_paths:
        clean_p = str(p_str).strip()
        if clean_p and clean_p not in merged_paths:
            merged_paths.append(clean_p)
    for r in counted_relations:
        loc_head = str(r.locator or "").split("#", 1)[0].split(":", 1)[0].strip()
        if loc_head and "/" in loc_head and loc_head not in merged_paths:
            merged_paths.append(loc_head)
    for eid in clean_granted:
        m_path = str((meta_map.get(eid) or {}).get("path") or "").strip()
        if m_path and m_path not in merged_paths:
            merged_paths.append(m_path)

    source_ids = sorted(eid for eid in clean_granted if _entity_kind_of(eid) == "source_file")
    sink_function: dict[str, Any] | None = None
    for sym_cand in (
        *(r.entity_id for r in counted_relations if r.entity_kind == "symbol"),
        *(eid for eid in proposition.affected_entities if _entity_kind_of(eid) == "symbol"),
        *(eid for eid in clean_granted if _entity_kind_of(eid) == "symbol"),
    ):
        m = meta_map.get(sym_cand) or {}
        sym_name = str(m.get("name") or "").strip()
        sym_path = str(m.get("path") or "").strip()
        lines_raw = str(m.get("lines") or "").split("-", 1)[0].strip()
        sym_line = int(lines_raw) if lines_raw.isdigit() and int(lines_raw) >= 1 else 1
        if sym_name and sym_path:
            sink_function = {
                "name": sym_name,
                "path": sym_path,
                "start_line": sym_line,
                "line": sym_line,
                "basis": "club_evidence",
                "symbol": sym_cand,
            }
            break

    sink_entities = [
        eid
        for eid in dict.fromkeys([
            *(r.entity_id for r in counted_relations if r.entity_kind in {"sink_site", "call_site", "ast_node"}),
            *(eid for eid in proposition.affected_entities if _entity_kind_of(eid) in {"sink_site", "symbol", "ast_node"}),
        ])
        if ENTITY_ID.fullmatch(eid)
    ]
    guard_entities = [
        r.entity_id
        for r in counted_relations
        if r.entity_kind in {"guard_fact", "range_fact"} and ENTITY_ID.fullmatch(r.entity_id)
    ]
    flow_entities = [
        r.entity_id
        for r in counted_relations
        if r.entity_kind == "dataflow_path" and ENTITY_ID.fullmatch(r.entity_id)
    ]

    package_doc: dict[str, Any] = {
        "schema": PROMOTED_REVIEW_PACKAGE_SCHEMA,
        "kind": Lane.HUNT.value,
        "lane": Lane.HUNT.value,
        "lead_family": None,
        "package_id": package_id,
        "run_id": run_id,
        "manifest_sha256": manifest_sha256,
        "cohort": COHORT_ID,
        "proposition_id": proposition.proposition_id,
        "claim_id": claim.claim_id,
        "scope": {
            "component_id": proposition.component_id,
            "build_unit_id": None,
            "partition_key": proposition.area_id,
            "source_ids": source_ids,
            "entities": list(clean_granted),
            "artifact_ids": [],
        },
        "locator_paths": merged_paths,
        "lead_menu": [],
        "neighborhood": {
            "rule": "appsec-review/package-neighborhood/3",
            "call_depth": None,
            "chain": {"reached": False, "depth_limit": None, "hops": [], "entries": []},
            "bound": None,
            "slice": None,
            "function": sink_function,
            "sinks": [{"ref": eid} for eid in sink_entities],
            "ranges": [],
            "guards": [{"ref": eid} for eid in dict.fromkeys(guard_entities)],
            "callers": [],
            "callees": [],
            "flows": [{"ref": eid} for eid in dict.fromkeys(flow_entities)],
            "entries": [{"ref": eid} for eid in entries],
            "corroboration": [],
        },
        "context": [],
        "retrieval": {
            "indexes": list(admitted_indexes),
            "entity_ids": list(clean_granted),
            "graph_families": list(proposition.graph_scopes),
        },
        "coverage_gaps": [],
        "proof_obligations": [p.value for p in proposition.required_predicates],
        "truncation": None,
    }
    pkg_path = promoted_dir / "packages" / f"{package_id}.json"
    atomic_json(pkg_path, package_doc)
    package_ref = _bound_sidecar_ref(resolved_run, pkg_path, lane=Lane.HUNT.value)
    analyst_assessed = sorted({
        r.relation_id
        for r in relations
        if r.kind is RelationKind.SUPPORTS
        and r.complete
        and r.admissibility is Admissibility.ANALYST_ASSESSED
        and r.relation_id not in direct_set
    })
    if state_val == ClaimState.CONFIRMED.value:
        missing_predicates: list[str] = []
    else:
        missing_predicates = sorted({
            str(p["predicate"])
            for p in predicates
            if p.get("required") and p.get("outcome") != "satisfied"
        })[:6]

    verification_review_id = (
        make_id(
            "review",
            1,
            {
                "claim_id": claim.claim_id,
                "verifier_cell_id": verifier_cell_id,
                "cohort": COHORT_ID,
            },
        )
        if state_val == ClaimState.CONFIRMED.value or verifier_independent
        else None
    )
    del proposition_severity
    from appsec_review.jobs.job_inference_security_review import stages as isr_stages
    from appsec_review.review.references import load_cwe_reference
    from appsec_review.review.scoring import (
        UNAVAILABLE_CATALOG,
        ImpactCatalog,
        ImpactOverride,
        ScoreRequest,
        consumed_factors,
        default_registry,
        registry_from_settings,
    )
    from appsec_review.review.scoring.factors import (
        ImpactClassExtractor,
        MissingFactor,
        factor_input,
        predicate_fallback_cwe,
    )

    active_catalog = cwe_catalog
    if active_catalog is None:
        try:
            active_catalog = ImpactCatalog.from_reference(load_cwe_reference(resolved_run))
        except Exception as exc:  # noqa: BLE001
            raise_machine_fault(exc)
            active_catalog = UNAVAILABLE_CATALOG

    base_overrides: dict[str, Any] = (
        dict(scoring_settings.cwe_impact_overrides)
        if scoring_settings is not None and hasattr(scoring_settings, "cwe_impact_overrides")
        else {cwe_k: ImpactOverride(imp_v, "default club CWE impact override")
              for cwe_k, imp_v in _CLUB_CWE_IMPACT_OVERRIDES.items()}
    )
    assume_real_mode = (
        bool(getattr(scoring_settings, "assume_real", True))
        if scoring_settings is not None
        else True
    )
    probe_impact = ImpactClassExtractor(base_overrides, active_catalog)
    effective_overrides = dict(base_overrides)
    pred_str = proposition.security_predicate.value
    norm_claim_cwe = normalize_cwe(claim.weakness_cwe) if claim.weakness_cwe else (
        normalize_cwe(proposition.cwe_id) if proposition.cwe_id else None
    )
    fb_imp = predicate_fallback_impact(pred_str)
    if norm_claim_cwe is None:
        effective_cwe = predicate_fallback_cwe(pred_str) or ("CWE-693" if assume_real_mode else None)
        fb_band = fb_imp[0] if fb_imp is not None else ("medium" if assume_real_mode else None)
        if (
            effective_cwe is not None
            and fb_band is not None
            and effective_cwe not in effective_overrides
            and isinstance(probe_impact.extract_cwe(effective_cwe), MissingFactor)
        ):
            effective_overrides[effective_cwe] = ImpactOverride(
                fb_band,
                f"derived from security_predicate {pred_str} when weakness_cwe is absent",
            )
    else:
        effective_cwe = norm_claim_cwe
        if (
            effective_cwe not in effective_overrides
            and isinstance(probe_impact.extract_cwe(effective_cwe), MissingFactor)
        ):
            legacy_band = LEGACY_CWE_IMPACT_CLASSES.get(effective_cwe) if assume_real_mode else None
            if legacy_band is not None:
                effective_overrides[effective_cwe] = ImpactOverride(
                    legacy_band,
                    f"derived from canonical CWE impact table for {effective_cwe}",
                )
            elif fb_imp is not None and (active_catalog.status != "unavailable" or assume_real_mode):
                effective_overrides[effective_cwe] = ImpactOverride(
                    fb_imp[0],
                    f"derived from security_predicate {pred_str} when {effective_cwe} has no mapped catalog consequence",
                )
            elif assume_real_mode:
                effective_overrides[effective_cwe] = ImpactOverride(
                    "medium",
                    f"derived baseline medium impact when {effective_cwe} ({pred_str}) has no mapped catalog consequence",
                )

    if scoring_settings is not None and hasattr(scoring_settings, "enabled_providers"):
        eff_scoring = (
            replace(scoring_settings, cwe_impact_overrides=effective_overrides, assume_real=assume_real_mode)
            if hasattr(scoring_settings, "__dataclass_fields__")
            else scoring_settings
        )
        score_registry = registry_from_settings(eff_scoring, active_catalog)
    else:
        score_registry = default_registry(
            effective_overrides,
            catalog=active_catalog,
            assume_real=assume_real_mode,
        )

    valid_support_ids = {r.relation_id for r in relations if r.kind is RelationKind.SUPPORTS}
    if predicates:
        score_predicates = [
            {
                **dict(p),
                "supporting": [
                    str(rid)
                    for rid in (p.get("supporting") or ())
                    if str(rid) in valid_support_ids
                ],
            }
            for p in predicates
        ]
    else:
        score_predicates = [
            {
                "predicate": pred_k.value,
                "required": True,
                "outcome": "satisfied",
                "supporting": [
                    r.relation_id
                    for r in counted_relations
                    if r.predicate is pred_k and r.relation_id in valid_support_ids
                ],
            }
            for pred_k in dict.fromkeys(r.predicate for r in counted_relations)
        ]

    supporting_rel_ids = sorted({
        rid
        for item in score_predicates
        for rid in item.get("supporting", ())
    })
    warrants_for_score: list[PredicateWarrant] | None = None
    if warrants is not None:
        warrant_by_rel = {w.relation_id: w for w in warrants if w.claim_id == claim.claim_id}
        if all(rid in warrant_by_rel for rid in supporting_rel_ids):
            warrants_for_score = list(warrant_by_rel.values())

    scope_threats_by_path, source_paths_by_id = isr_stages._load_scope_threat_and_source_maps(evidence)
    threat_extractor = isr_stages._StageThreatExtractor({}, scope_threats_by_path)
    factor_registry = isr_stages._stage_factor_registry(effective_overrides, active_catalog, threat_extractor)
    f_data = factor_input(
        claim_id=claim.claim_id,
        adjudication_id=adjudication_id,
        claim_state=ClaimState(state_val),
        weakness_cwe=effective_cwe,
        affected_entities=claim.affected_entities,
        predicates=score_predicates,
        relations=relations,
        source=evidence,
        kev_listed=None,
        warrants=warrants_for_score,
        security_predicate=pred_str,
    )
    f_data = isr_stages._enrich_factor_input_tags(f_data, claim, {}, evidence, source_paths_by_id)

    eff_policy_sha = policy_sha256 or sha256_hex({"adjudication_policy": "r5", "limits": list(LIMIT_RULE_VERSIONS), "cohort": COHORT_ID})
    claim_score_entries: list[dict[str, Any]] = []
    projected_scores: list[dict[str, Any]] = []
    score_refs_list: list[dict[str, str]] = []

    for provider_id in score_registry.ids():
        provider_obj = score_registry.get(provider_id)
        wanted_factors = consumed_factors(provider_obj)
        s_req = ScoreRequest(
            claim_id=claim.claim_id,
            adjudication_id=adjudication_id,
            claim_state=ClaimState(state_val),
            weakness_cwe=effective_cwe,
            evidence_relation_ids=tuple(supporting_rel_ids),
            environment_sha256=None,
            policy_sha256=eff_policy_sha,
            scorer_actor_id=isr_stages.scorer_actor(provider_obj.implementation_version),
            factors=factor_registry.extract(f_data, wanted_factors) if wanted_factors else None,
        )
        s_outcome = score_registry.score(provider_id, s_req)
        if isinstance(s_outcome, Gap):
            continue
        score_pkg_doc = isr_stages.score_package_json(s_outcome)
        if schemas is not None:
            schemas.validate("score-package", score_pkg_doc)
        score_path = promoted_dir / "scores" / f"{score_pkg_doc['score_id']}.json"
        atomic_bytes(score_path, canonical_json(score_pkg_doc))
        s_ref = _bound_sidecar_ref(resolved_run, score_path)
        score_refs_list.append(s_ref)
        projected_scores.append(project_score(s_ref, score_pkg_doc))
        sev_dim = score_pkg_doc["technical_severity"]
        claim_score_entries.append({
            "score_id": score_pkg_doc["score_id"],
            "claim_id": claim.claim_id,
            "sha256": s_ref["sha256"],
            "file": score_path.name,
            "provider": s_outcome.implementation_version,
            "band": score_pkg_doc["native"].get("rating"),
            "missing_factors": score_pkg_doc["missing_factors"],
            "technical_severity": sev_dim["rating"] if sev_dim else None,
            "severity_assessment": score_pkg_doc["severity_assessment"],
        })

    sb_inputs, sb_displayed = isr_stages._ship_block_inputs(
        ClaimState(state_val),
        claim_score_entries,
        {},
        (),
        bool(verifier_model_distinct),
        machine_check_missing=machine_check_missing(verifier_panel),
    )
    sb_decision = ship_block.decide(
        sb_inputs,
        ship_block_settings,
        require_distinct_model=require_distinct_model,
    )
    sb_record = sb_decision.record(
        sb_inputs,
        adjudication_id=adjudication_id,
        verification_review_id=verification_review_id,
        displayed_context=sb_displayed,
    )
    valid_gap_ids = sorted({
        str(g)
        for g in gap_ids
        if isinstance(g, str) and g.startswith("gap-") and len(g) == 68
    })
    title_text = _bounded_text(
        f"{proposition.security_predicate.value} ({proposition.cwe_id or 'unmapped weakness'})",
        fallback=proposition.security_predicate.value,
        limit=200,
    )
    dedup_score_ids = sorted({entry["score_id"] for entry in claim_score_entries if entry.get("score_id")})[:16]

    finding_body: dict[str, Any] = {
        "schema": FINDING_PACKAGE_SCHEMA,
        "claim_id": claim.claim_id,
        "lane": Lane.HUNT.value,
        "state": state_val,
        "label": package_label(state_val, verifier_panel),
        "title": title_text,
        "adjudication_id": adjudication_id,
        "direct_evidence": direct_evidence,
        "analyst_assessed_evidence": analyst_assessed,
        "missing_predicates": missing_predicates,
        "verification_review_id": verification_review_id,
        "scores": dedup_score_ids,
        "poc": None,
        "attack_chains": [],
        "remediation_inputs": {"safe_regression_artifact": None},
        "independence": {
            "independent": bool(verifier_independent),
            "provider_distinct": bool(provider_distinct),
            "verifier_model_distinct": bool(verifier_model_distinct),
            "judge_model_distinct": None,
            **(
                {
                    "finder_models": list(verifier_panel["finder_models"]),
                    "verifiers": verifier_summary({"verifier_panel": verifier_panel}),
                }
                if verifier_panel is not None
                else {}
            ),
        },
        "judge_verdict": None,
        "lead_severities": [],
        "ship_block": sb_record,
        "gaps": valid_gap_ids,
        "provenance": {
            "run_manifest_sha256": manifest_sha256,
            "ledger_head_sha256": ledger_head_sha256,
        },
        "origin_lanes": [Lane.HUNT.value],
        "proposal_packages": [package_id],
        "statement_disagreement": False,
    }
    finding_package_id = make_id("finding_package", 1, finding_body)
    if not FINDING_ID.fullmatch(finding_package_id):
        raise IntegrityError(f"synthesized finding_package_id is malformed: {finding_package_id}")
    finding_package_doc: dict[str, Any] = {
        **finding_body,
        "finding_package_id": finding_package_id,
    }
    if schemas is not None:
        schemas.validate("finding-package", finding_package_doc)

    finding_path = promoted_dir / "findings" / f"{finding_package_id}.json"
    atomic_json(finding_path, finding_package_doc)
    finding_ref = _bound_sidecar_ref(resolved_run, finding_path)

    ordered_proj_scores = sorted(projected_scores, key=lambda s: str(s["score_id"]))
    scored_rating = sb_inputs.technical_severity
    scored_floor = sb_inputs.severity_floor or scored_rating
    finding_projection: dict[str, Any] = {
        **project_finding(finding_ref, finding_package_doc, ordered_proj_scores),
        "schema": FINDING_PACKAGE_SCHEMA,
        "package_id": package_id,
        "cohort": COHORT_ID,
        "deciding_row": str(deciding_row),
        "weakness_cwe": proposition.cwe_id,
        "security_predicate": proposition.security_predicate.value,
        "statement": proposition.neutral_predicate,
        "affected_entities": list(proposition.affected_entities),
        "verifier_independent": bool(verifier_independent),
        "origin_lanes": [Lane.HUNT.value],
        "proposal_packages": [package_id],
        **(
            {
                "severity": scored_rating,
                "technical_severity": scored_rating,
                "severity_floor": scored_floor,
            }
            if scored_rating is not None
            else ({"severity_floor": scored_floor} if scored_floor is not None else {})
        ),
    }

    def _clean_locator(raw_loc: Any) -> str:
        return str(raw_loc or "").split("#", 1)[0].strip()

    sink_loc = next(
        (
            _clean_locator(r.locator)
            for r in counted_relations
            if _clean_locator(r.locator)
            and (
                r.predicate in {
                    Predicate.AFFECTED_CONSTRUCT,
                    Predicate.SOURCE_TO_SINK_REACHABILITY,
                    Predicate.SECURITY_IMPACT,
                }
                or r.entity_kind in {"sink_site", "symbol", "call_site"}
            )
        ),
        "",
    )
    if not sink_loc:
        sink_loc = next(
            (_clean_locator(r.locator) for r in counted_relations if _clean_locator(r.locator)),
            merged_paths[0] if merged_paths else proposition.area_id,
        )
    sink_loc_short = _bounded_text(sink_loc, fallback=proposition.area_id, limit=96)

    guard_loc = next(
        (
            _clean_locator(r.locator)
            for r in counted_relations
            if _clean_locator(r.locator)
            and (
                r.predicate is Predicate.MISSING_OR_INEFFECTIVE_GUARD
                or r.entity_kind in {"guard_fact", "range_fact"}
            )
        ),
        "",
    )
    input_loc = next(
        (
            _clean_locator(r.locator)
            for r in counted_relations
            if _clean_locator(r.locator)
            and (r.predicate is Predicate.ATTACKER_INPUT_CONTROL or r.entity_kind == "entry_point")
        ),
        "",
    )

    pred_label = proposition.security_predicate.value
    cwe_label = proposition.cwe_id or "unmapped_cwe"
    where_text = (
        f"{sink_loc_short} (guard: {guard_loc[:96]})"
        if guard_loc and guard_loc != sink_loc
        else sink_loc_short
    )
    trigger_row = {
        "field": _bounded_text(
            f"attacker_input@{input_loc[:96]}" if input_loc else "attacker_input",
            fallback="attacker_input",
            limit=240,
        ),
        "where": _bounded_text(where_text, fallback=sink_loc_short, limit=240),
        "constraint": _bounded_text(
            f"Exercise {pred_label} ({cwe_label}) at {sink_loc_short} while negative control does not trigger it",
            fallback=f"Exercise {pred_label} without triggering in negative control",
            limit=240,
        ),
        "why": _bounded_text(
            proposition.neutral_predicate,
            fallback=f"Independent Club verified {pred_label} ({cwe_label}) at {sink_loc_short}",
            limit=240,
        ),
    }
    preconditions = [
        _bounded_text(f"Configuration context at {_clean_locator(r.locator)}", fallback="observed configuration", limit=240)
        for r in counted_relations
        if r.predicate is Predicate.CONFIGURATION_ENABLES and str(r.locator or "").strip()
    ][:8]
    unchecked = machine_check_missing(verifier_panel)
    unknowns = [
        _bounded_text(f"No machine check of the required predicate: {mp}"
                      if unchecked and mp == Predicate.MISSING_OR_INEFFECTIVE_GUARD.value
                      else f"Unconfirmed required predicate: {mp}", fallback=mp, limit=240)
        for mp in missing_predicates
    ][:8]
    brief_body: dict[str, Any] = {
        "entry": entries[:8],
        "path": paths,
        "trigger": [trigger_row],
        "input_format": _bounded_text(
            f"In-memory unit-test call parameters reaching {sink_loc_short}",
            fallback="In-memory unit-test call parameters",
            limit=240,
        ),
        "preconditions": preconditions,
        "expected_observation": _bounded_text(
            proposition.neutral_predicate,
            fallback=f"Compile-only harness exercises {pred_label} ({cwe_label}) at {sink_loc_short}",
            limit=240,
        ),
        "unknowns": unknowns,
    }
    poc_candidate_entry: dict[str, Any] = {
        "claim_id": claim.claim_id,
        "package_id": package_id,
        "state": state_val,
        "judge_verdict": "not_convened",
        "poc_basis": {
            "sha256": sha256_hex(brief_body),
            "brief": brief_body,
        },
        "finding_package": {
            "finding_package_id": finding_package_id,
            "sha256": finding_ref["sha256"],
        },
        "evidence_refs": list(direct_evidence),
    }
    parsed_candidates = parse_candidates([poc_candidate_entry])
    poc_candidate = parsed_candidates[0]
    if not poc_candidate.poc_basis.usable:
        raise IntegrityError(f"synthesized PocCandidate for {claim.claim_id} does not have a usable poc_basis")
    review_mismatches = check_against_review(parsed_candidates, {finding_package_id: finding_projection})
    if review_mismatches:
        raise IntegrityError(f"synthesized PocCandidate disagrees with finding projection: {'; '.join(review_mismatches)}")

    confirmed_relations: list[dict[str, Any]] = []
    relations_ref: dict[str, str] | None = None
    if state_val in {ClaimState.CONFIRMED.value, ClaimState.SUPPORTED.value}:
        cited_relation_ids = set(direct_evidence) | set(analyst_assessed)
        promoted_rel_map: dict[str, EvidenceRelation] = {
            r.relation_id: r for r in counted_relations
        }
        for r in relations:
            if r.relation_id in cited_relation_ids:
                promoted_rel_map[r.relation_id] = r
        confirmed_relations = [
            relation_json(r)
            for r in sorted(promoted_rel_map.values(), key=lambda item: item.relation_id)
        ]
        if schemas is not None:
            for rel_doc in confirmed_relations:
                schemas.validate("evidence-relation", rel_doc)
        rel_path = promoted_dir / "relations" / f"{claim.claim_id}.json"
        atomic_json(
            rel_path,
            {
                "schema": PROMOTED_CLUB_RELATIONS_SCHEMA,
                "claim_id": claim.claim_id,
                "finding_package_id": finding_package_id,
                "relations": confirmed_relations,
            },
        )
        relations_ref = _bound_sidecar_ref(resolved_run, rel_path)

    return SynthesizedPromotedClubFinding(
        proposition_id=proposition.proposition_id,
        claim_id=claim.claim_id,
        package_id=package_id,
        finding_package_id=finding_package_id,
        state=state_val,
        package_doc=package_doc,
        package_ref=package_ref,
        finding_package_doc=finding_package_doc,
        finding_projection=finding_projection,
        finding_ref=finding_ref,
        poc_candidate_entry=poc_candidate_entry,
        poc_candidate=poc_candidate,
        confirmed_relations=confirmed_relations,
        relations_ref=relations_ref,
        score_refs=tuple(sorted(score_refs_list, key=lambda r: r["path"])),
    )


def _pinned_handoff_verification_ref(run_root: Path) -> dict[str, str] | None:
    try:
        bound = accepted_handoff_binding(run_root, "job_inference_security_review")
    except ValueError:
        return None
    if bound is None:
        return None
    _accepted, handoff_ref = bound
    try:
        outputs = read_job_outputs(run_root, handoff_ref)
    except (IntegrityError, ValueError, KeyError):
        outputs = bound[0].handoff.get("outputs") or {}
    if not isinstance(outputs, Mapping):
        return None
    pub = outputs.get("publication.publish_handoff")
    if not isinstance(pub, Mapping):
        return None
    verif_direct = pub.get("independent_club_verification")
    if isinstance(verif_direct, Mapping) and {"path", "sha256"} <= set(verif_direct):
        return {"path": str(verif_direct["path"]), "sha256": str(verif_direct["sha256"])}
    art = pub.get("artifact")
    if isinstance(art, Mapping) and {"path", "sha256"} <= set(art):
        review_doc = read_bound_json(run_root, {"path": str(art["path"]), "sha256": str(art["sha256"])})
        if isinstance(review_doc, Mapping):
            verif_nested = review_doc.get("independent_club_verification")
            if isinstance(verif_nested, Mapping) and {"path", "sha256"} <= set(verif_nested):
                return {"path": str(verif_nested["path"]), "sha256": str(verif_nested["sha256"])}
    return None


def load_promoted_club_findings(run_root: Path) -> PromotedClubFindings:
    """Load and hash-verify promoted novel Independent Club findings from ``INDEPENDENT_CLUB_VERIFICATION``."""
    from appsec_review.jobs.job_poc_generation.candidates import (
        ENTITY_ID,
        check_against_review,
        parse_candidates,
    )

    resolved_root = Path(run_root).resolve()
    resolved_inputs = resolve_artifact_inputs(
        resolved_root,
        replace(INDEPENDENT_CLUB_VERIFICATION, optional=True),
    )
    if not resolved_inputs:
        return PromotedClubFindings()

    report_items = [item for item in resolved_inputs if item.relative_path == "report.json"]
    if not report_items:
        return PromotedClubFindings()
    if len(report_items) > 1:
        raise IntegrityError("multiple independent_club_verification report.json instances are unsupported")
    report_item = report_items[0]

    pinned_verif_ref = _pinned_handoff_verification_ref(resolved_root)
    if pinned_verif_ref is not None:
        pinned_path = (resolved_root / pinned_verif_ref["path"]).resolve()
        if pinned_path != report_item.path.resolve():
            raise IntegrityError("independent_club_verification report.json disagrees with accepted review handoff")
        report_ref = pinned_verif_ref
    else:
        report_ref = artifact_ref(resolved_root, report_item.path)

    report_doc = read_bound_json(resolved_root, report_ref)
    if (
        not isinstance(report_doc, Mapping)
        or report_doc.get("schema") != INDEPENDENT_CLUB_VERIFICATION_SCHEMA
        or report_doc.get("sast_blind") is not True
    ):
        raise IntegrityError("independent_club_verification report.json failed schema or SAST-blind check")

    raw_manifest_ref = report_doc.get("promoted_downstream")
    if raw_manifest_ref is None:
        return PromotedClubFindings()
    if not isinstance(raw_manifest_ref, Mapping) or not ({"path", "sha256"} <= set(raw_manifest_ref)):
        raise IntegrityError("independent_club_verification promoted_downstream reference is malformed")
    manifest_ref = {
        "path": str(raw_manifest_ref["path"]),
        "sha256": str(raw_manifest_ref["sha256"]),
    }
    manifest_doc = read_bound_json(resolved_root, manifest_ref)
    if (
        not isinstance(manifest_doc, Mapping)
        or manifest_doc.get("schema") != PROMOTED_CLUB_DOWNSTREAM_SCHEMA
        or manifest_doc.get("run_id") != report_doc.get("run_id")
        or manifest_doc.get("accepted_manifest_sha256") != report_doc.get("accepted_manifest_sha256")
        or manifest_doc.get("ledger_head_sha256") != report_doc.get("ledger_head_sha256")
        or manifest_doc.get("sast_blind") is not True
    ):
        raise IntegrityError("promoted club downstream manifest disagrees with verification report")

    raw_items = manifest_doc.get("items")
    if not isinstance(raw_items, list):
        raise IntegrityError("promoted club downstream manifest items must be a list")

    report_relations_by_claim: dict[str, dict[str, dict[str, Any]]] = {}
    for prop_rec in report_doc.get("propositions") or ():
        if not isinstance(prop_rec, Mapping):
            continue
        p_cid = str(prop_rec.get("claim_id") or "")
        if not p_cid:
            continue
        p_cell_id = str(prop_rec.get("verifier_cell_id") or "") or None
        raw_v_rec = prop_rec.get("verifier_receipt")
        p_rec_sha = (
            str(raw_v_rec["sha256"])
            if isinstance(raw_v_rec, Mapping) and isinstance(raw_v_rec.get("sha256"), str)
            else None
        )
        claim_rel_map = report_relations_by_claim.setdefault(p_cid, {})
        for raw_rel in prop_rec.get("resolved_relations") or ():
            if not isinstance(raw_rel, Mapping):
                continue
            rid = str(raw_rel.get("relation_id") or "")
            if not rid or rid in claim_rel_map:
                continue
            rel_copy = dict(raw_rel)
            rel_copy.setdefault("schema", RELATION_SCHEMA)
            rel_copy.setdefault("claim_id", p_cid)
            if "producing_cell_id" not in rel_copy and p_cell_id is not None:
                rel_copy["producing_cell_id"] = p_cell_id
            if "retrieval_receipt_sha256" not in rel_copy:
                rel_copy["retrieval_receipt_sha256"] = p_rec_sha
            rel_copy.setdefault("reason", None)
            claim_rel_map[rid] = rel_copy

    findings: dict[str, dict[str, Any]] = {}
    package_records: dict[str, dict[str, Any]] = {}
    relations_by_claim: dict[str, list[dict[str, Any]]] = {}
    all_score_refs: list[dict[str, str]] = []
    score_records: dict[str, dict[str, str]] = {}

    for item in raw_items:
        if not isinstance(item, Mapping):
            raise IntegrityError("promoted club downstream item must be an object")
        pkg_id = str(item.get("package_id") or "")
        f_id = str(item.get("finding_package_id") or "")
        claim_id = str(item.get("claim_id") or "")
        state_val = str(item.get("state") or "")
        if not pkg_id or not f_id or not claim_id or state_val not in {
            ClaimState.CONFIRMED.value,
            ClaimState.SUPPORTED.value,
        }:
            raise IntegrityError("promoted club downstream item has malformed identity or state")
        if f_id in findings or pkg_id in package_records:
            raise IntegrityError("promoted club downstream manifest contains duplicate finding or package identity")

        raw_pkg_ref = item.get("package")
        if not isinstance(raw_pkg_ref, Mapping) or not ({"path", "sha256"} <= set(raw_pkg_ref)):
            raise IntegrityError(f"promoted club package reference for {pkg_id} is malformed")
        pkg_ref = {"path": str(raw_pkg_ref["path"]), "sha256": str(raw_pkg_ref["sha256"])}
        pkg_doc = read_bound_json(resolved_root, pkg_ref)
        if not isinstance(pkg_doc, Mapping) or pkg_doc.get("package_id") != pkg_id:
            raise IntegrityError(f"promoted club package artifact disagrees with {pkg_id}")
        package_records[pkg_id] = {
            "path": pkg_ref["path"],
            "sha256": pkg_ref["sha256"],
            "lane": str(raw_pkg_ref.get("lane") or pkg_doc.get("lane") or Lane.HUNT.value),
        }

        raw_f_ref = item.get("finding_package")
        if not isinstance(raw_f_ref, Mapping) or not ({"path", "sha256"} <= set(raw_f_ref)):
            raise IntegrityError(f"promoted club finding_package reference for {f_id} is malformed")
        f_ref = {"path": str(raw_f_ref["path"]), "sha256": str(raw_f_ref["sha256"])}
        f_doc = read_bound_json(resolved_root, f_ref)
        if (
            not isinstance(f_doc, Mapping)
            or f_doc.get("schema") != FINDING_PACKAGE_SCHEMA
            or f_doc.get("finding_package_id") != f_id
            or f_doc.get("claim_id") != claim_id
            or f_doc.get("state") != state_val
        ):
            raise IntegrityError(f"promoted club finding_package artifact disagrees with {f_id}")

        item_proj_scores: list[dict[str, Any]] = []
        raw_score_refs = item.get("score_packages")
        if isinstance(raw_score_refs, list):
            for raw_s_ref in raw_score_refs:
                if not isinstance(raw_s_ref, Mapping) or not ({"path", "sha256"} <= set(raw_s_ref)):
                    raise IntegrityError(f"promoted club score reference for {f_id} is malformed")
                s_ref = {"path": str(raw_s_ref["path"]), "sha256": str(raw_s_ref["sha256"])}
                s_doc = read_bound_json(resolved_root, s_ref)
                if not isinstance(s_doc, Mapping) or s_doc.get("claim_id") != claim_id:
                    raise IntegrityError(f"promoted club score artifact disagrees with {claim_id}")
                sid = str(s_doc.get("score_id") or "")
                if not sid:
                    raise IntegrityError(f"promoted club score artifact lacks score_id for {claim_id}")
                score_records[sid] = s_ref
                all_score_refs.append(s_ref)
                item_proj_scores.append(project_score(s_ref, s_doc))
        elif f_doc.get("scores"):
            for sid in f_doc["scores"]:
                cand_s_path = (resolved_root / raw_f_ref["path"]).resolve().parent.parent / "scores" / f"{sid}.json"
                if cand_s_path.is_file():
                    s_ref = artifact_ref(resolved_root, cand_s_path)
                    s_doc = read_bound_json(resolved_root, s_ref)
                    score_records[str(sid)] = s_ref
                    all_score_refs.append(s_ref)
                    item_proj_scores.append(project_score(s_ref, s_doc))
        item_proj_scores.sort(key=lambda s: str(s["score_id"]))

        projected_f = project_finding(f_ref, f_doc, item_proj_scores)
        sb_proj = projected_f.get("ship_block") if isinstance(projected_f.get("ship_block"), Mapping) else {}
        loaded_sev = (
            _clean_club_severity(sb_proj.get("technical_severity"))
            or _clean_club_severity(item.get("technical_severity"))
            or _clean_club_severity(item.get("severity"))
            or _clean_club_severity(sb_proj.get("technical_severity_floor"))
            or _clean_club_severity(item.get("severity_floor"))
            or _derive_club_cwe_predicate_severity(item.get("weakness_cwe"), item.get("security_predicate"))
        )
        findings[f_id] = {
            **projected_f,
            "schema": FINDING_PACKAGE_SCHEMA,
            "package_id": pkg_id,
            "cohort": str(item.get("cohort") or COHORT_ID),
            "deciding_row": str(item.get("deciding_row") or ""),
            "weakness_cwe": item.get("weakness_cwe"),
            "security_predicate": str(item.get("security_predicate") or ""),
            "statement": str(item.get("statement") or ""),
            "affected_entities": [str(e) for e in item.get("affected_entities", ())],
            **({"same_place_lane_claims": [dict(row) for row in item["same_place_lane_claims"]]}
               if item.get("same_place_lane_claims") else {}),
            "verifier_independent": bool((f_doc.get("independence") or {}).get("independent", False)),
            "origin_lanes": [str(x) for x in f_doc.get("origin_lanes", (Lane.HUNT.value,))],
            "proposal_packages": [str(x) for x in f_doc.get("proposal_packages", (pkg_id,))],
            **(
                {
                    "severity": loaded_sev,
                    "technical_severity": loaded_sev,
                    "severity_floor": loaded_sev,
                }
                if loaded_sev is not None
                else {}
            ),
        }

        raw_rel_ref = item.get("relations")
        if state_val in {ClaimState.CONFIRMED.value, ClaimState.SUPPORTED.value}:
            rel_by_id: dict[str, dict[str, Any]] = {}
            if raw_rel_ref is not None:
                if not isinstance(raw_rel_ref, Mapping) or not ({"path", "sha256"} <= set(raw_rel_ref)):
                    raise IntegrityError(f"promoted club finding {f_id} has malformed bound relations reference")
                rel_ref = {"path": str(raw_rel_ref["path"]), "sha256": str(raw_rel_ref["sha256"])}
                rel_bundle = read_bound_json(resolved_root, rel_ref)
                if (
                    not isinstance(rel_bundle, Mapping)
                    or rel_bundle.get("schema") != PROMOTED_CLUB_RELATIONS_SCHEMA
                    or rel_bundle.get("claim_id") != claim_id
                    or rel_bundle.get("finding_package_id") != f_id
                    or not isinstance(rel_bundle.get("relations"), list)
                ):
                    raise IntegrityError(f"promoted club relations bundle disagrees with {claim_id}")
                for r_row in rel_bundle["relations"]:
                    if not isinstance(r_row, Mapping) or r_row.get("claim_id") != claim_id:
                        raise IntegrityError(f"promoted club relation row has mismatched claim_id for {claim_id}")
                    ent_id = str(r_row.get("entity_id") or "")
                    if not ENTITY_ID.fullmatch(ent_id) or ent_id.startswith(TOOL_OBSERVATION_PREFIX):
                        raise IntegrityError(f"promoted club relation row has invalid or SAST entity_id for {claim_id}")
                    rid = str(r_row.get("relation_id") or "")
                    if not rid or rid in rel_by_id:
                        raise IntegrityError(f"promoted club relations bundle has missing or duplicate relation_id for {claim_id}")
                    rel_by_id[rid] = dict(r_row)
            elif state_val == ClaimState.CONFIRMED.value:
                raise IntegrityError(f"confirmed promoted club finding {f_id} lacks bound relations reference")

            wanted_direct = {str(rid) for rid in (f_doc.get("direct_evidence") or ())}
            wanted_analyst = {str(rid) for rid in (f_doc.get("analyst_assessed_evidence") or ())}
            wanted_all = wanted_direct | wanted_analyst
            report_claim_rels = report_relations_by_claim.get(claim_id) or {}
            for missing_rid in sorted(wanted_all - set(rel_by_id)):
                fb_row = report_claim_rels.get(missing_rid)
                if fb_row is None:
                    continue
                if fb_row.get("claim_id") != claim_id:
                    raise IntegrityError(f"backfilled club relation row has mismatched claim_id for {claim_id}")
                fb_ent_id = str(fb_row.get("entity_id") or "")
                if not ENTITY_ID.fullmatch(fb_ent_id) or fb_ent_id.startswith(TOOL_OBSERVATION_PREFIX):
                    raise IntegrityError(f"backfilled club relation row has invalid or SAST entity_id for {claim_id}")
                rel_by_id[missing_rid] = dict(fb_row)

            if not (wanted_all <= set(rel_by_id)):
                raise IntegrityError(
                    f"promoted club relations for {claim_id} omit cited evidence relation(s)"
                )
            relations_by_claim[claim_id] = [rel_by_id[rid] for rid in sorted(rel_by_id)]

    poc_candidates = parse_candidates(manifest_doc.get("poc_candidates", []))
    problems = check_against_review(poc_candidates, findings)
    if problems:
        raise IntegrityError("promoted club poc_candidates disagree with promoted findings: " + "; ".join(problems[:3]))
    for cand in poc_candidates:
        if cand.package_id not in package_records:
            raise IntegrityError(f"promoted club poc_candidate {cand.claim_id} references unknown package {cand.package_id}")

    dedup_s_refs = tuple(
        {"path": p_s, "sha256": sha_s}
        for p_s, sha_s in sorted({(r["path"], r["sha256"]) for r in all_score_refs})
    )
    return PromotedClubFindings(
        poc_candidates=poc_candidates,
        findings=findings,
        package_records=package_records,
        relations_by_claim=relations_by_claim,
        manifest_ref=manifest_ref,
        score_refs=dedup_s_refs,
        score_records=score_records,
    )


@dataclass(frozen=True, slots=True)
class _VerifiedPropositionWork:
    idx: int
    prop: NeutralVerifierProposition
    claim: Claim
    area_paths: tuple[str, ...]
    caller_ids: tuple[str, ...]
    granted_entities: tuple[str, ...]
    entity_meta: Mapping[str, Mapping[str, Any]]
    relations: tuple[EvidenceRelation, ...]
    rel_gaps: tuple[Gap, ...]
    claim_warrants: Mapping[str, PredicateWarrant]
    verifier_worker_gap: Gap | None
    request_check_ref: dict[str, str] | None
    independent: bool
    ind_gaps: tuple[Gap, ...]
    outcome: CellOutcome
    cid: str
    v_model_distinct: bool
    v_provider_distinct: bool
    bounces_executed: int = 0
    verifiers: tuple[_VerifierCellRun, ...] = ()  # each verifier's own run, when a claim has several
    rows: tuple[Mapping[str, Any], ...] = ()  # with one verifier: its row of every round (VerifierFacts)


@dataclass(frozen=True, slots=True)
class _VerifierCellRun:
    outcome: CellOutcome
    verifier_actor: ActorRecord
    v_model_distinct: bool
    v_provider_distinct: bool
    relations: tuple[EvidenceRelation, ...]
    rel_gaps: tuple[Gap, ...]
    claim_warrants: Mapping[str, PredicateWarrant]
    verifier_worker_gap: Gap | None
    request_check_ref: dict[str, str] | None
    independent: bool
    ind_gaps: tuple[Gap, ...]
    row: Mapping[str, Any] | None = None          # its independence row; of one verifier only what limits the outcome
    verifiers: tuple[_VerifierCellRun, ...] = ()  # of a joined run


@dataclass(frozen=True, slots=True)
class _PropositionSeedItem:
    idx: int
    prop: NeutralVerifierProposition


@dataclass(frozen=True, slots=True)
class _VerifierSliceState:
    idx: int
    prop: NeutralVerifierProposition
    round_index: int
    area_paths: tuple[str, ...]
    effective_paths: tuple[str, ...]
    effective_graph_scopes: tuple[str, ...]
    caller_ids: tuple[str, ...]
    caller_edges: tuple[Mapping[str, Any], ...]
    granted_entities: tuple[str, ...]
    entity_meta: Mapping[str, Mapping[str, Any]]
    slice_view: Any
    labelled_entities: tuple[Mapping[str, Any], ...]
    ver_excerpts: tuple[Mapping[str, Any], ...]
    peer_excerpts: tuple[Mapping[str, Any], ...]
    prior_digests: tuple[str, ...] = ()
    prior_verifier_actors: tuple[ActorRecord, ...] = ()
    verifier: str | None = None  # which of several verifiers this unit asks
    context: VerifierContext = VerifierContext()
    seen: tuple[Lines, ...] = ()  # the source that each verifier has been shown so far
    rows: tuple[Mapping[str, Any], ...] = ()  # with one verifier: its rows of the rounds before
    before: _VerifiedPropositionWork | None = None  # with one verifier: what stands when a look at handed checks fails


@dataclass(frozen=True, slots=True)
class _ReanalysisBounceEnvelope:
    state: _VerifierSliceState
    latest_work: _VerifiedPropositionWork
    ticket: ReanalysisTicket
    raw_verifier_requests: tuple[Mapping[str, Any], ...]
    source: NextSource | None = None  # what the verifiers named as missing, when the run's source can be read


def _requested_kind_for_predicate(pred: Predicate) -> str:
    if pred is Predicate.CONFIGURATION_ENABLES:
        return "configuration"
    if pred in {
        Predicate.ATTACKER_INPUT_CONTROL,
        Predicate.SOURCE_TO_SINK_REACHABILITY,
        Predicate.MISSING_OR_INEFFECTIVE_GUARD,
    }:
        return "dataflow"
    return "source_line"


def _is_admissible_sast_blind_path(raw_path: Any) -> str | None:
    norm_p = _normalize_rel_path(str(raw_path or ""))
    if (
        norm_p is None
        or _is_excluded_target_path(norm_p)
        or TARGET_GUIDANCE_RE.search(norm_p)
        or any(part.lower() in EVALUATOR_ROOTS for part in norm_p.split("/"))
    ):
        return None
    return norm_p


def _bound_artifact_ref(run_root: Path, path: Path) -> dict[str, Any]:
    resolved_run = Path(run_root).resolve()
    resolved_path = Path(path).resolve()
    if resolved_run not in resolved_path.parents:
        raise IntegrityError(f"club bridge artifact escapes run_root: {path}")
    return {
        "path": resolved_path.relative_to(resolved_run).as_posix(),
        "sha256": file_sha256(resolved_path),
        "size_bytes": resolved_path.stat().st_size,
    }


def _receipt_ref(run_root: Path, outcome: CellOutcome) -> dict[str, Any] | None:
    return (
        {
            "path": outcome.receipt_paths[-1].resolve().relative_to(run_root).as_posix(),
            "sha256": outcome.record.receipt_sha256,
        }
        if outcome.receipt_paths and outcome.record.receipt_sha256
        else None
    )


def _verifier_row(run_root: Path, verifier: str | None, run: _VerifierCellRun, finders: Sequence[ActorRecord],
                  position: int, checks: ValueChecks) -> dict[str, Any]:
    """What a verifier did with a claim: the row that the joint decision and ``VerifierFacts`` read.

    ``verifier`` is its name when a claim has several; the row of the only one has just what can limit the outcome.
    """
    record, answered = run.outcome.record, run.outcome.record.status is CellStatus.SUCCEEDED
    result = run.outcome.result if answered else None
    actor = run.verifier_actor
    answer = cell_answer(
        verifier or Role.INDEPENDENT_VERIFIER.value, record.cell_id, result=result, status=record.status.value,
        gaps=run.outcome.gaps if result is None else run.ind_gaps,
        provider=actor.provider, model=actor.model, position=position,
        missing=texts_of(run.outcome) if result is not None else ())
    limits = checks_row(checks, reads_of(run.outcome)) if result is not None else {}
    if verifier is None:
        return {"verifier_cell_id": record.cell_id, "verifier_status": record.status.value,
                **(sole_answer(answer) if result is not None else {}), **limits}
    return {
        "verifier_cell_id": record.cell_id,
        "verifier_status": record.status.value,
        "verifier_receipt": _receipt_ref(run_root, run.outcome),
        "verifier_request_check": run.request_check_ref,
        "verifier_independent": run.independent,
        "provider_distinct": run.v_provider_distinct,
        "verifier_model_distinct": run.v_model_distinct,
        "verifier": record_answer(answer),
        "finder_models": sorted({f"{item.provider}/{item.model}" for item in finders}),
        **limits,
    }


def _join_verifiers(runs: Sequence[_VerifierCellRun]) -> _VerifierCellRun:
    """One proposition's runs as one: all evidence and gaps, and independent only when every run is."""
    shown = next((run for run in runs if run.outcome.record.status is not CellStatus.SUCCEEDED), runs[0])
    return _VerifierCellRun(
        outcome=shown.outcome,
        verifier_actor=shown.verifier_actor,
        v_model_distinct=any(run.v_model_distinct for run in runs),
        v_provider_distinct=all(run.v_provider_distinct for run in runs),
        relations=tuple({item.relation_id: item for run in runs for item in run.relations}.values()),
        rel_gaps=tuple({item.gap_id: item for run in runs for item in run.rel_gaps}.values()),
        claim_warrants={key: value for run in runs for key, value in run.claim_warrants.items()},
        verifier_worker_gap=next((run.verifier_worker_gap for run in runs if run.verifier_worker_gap), None),
        request_check_ref=shown.request_check_ref,
        independent=all(run.independent for run in runs),
        ind_gaps=tuple({item.gap_id: item for run in runs for item in run.ind_gaps}.values()),
        verifiers=tuple(runs),
    )


def _with_earlier_rounds(
    work: _VerifiedPropositionWork, rounds: Sequence[Sequence[_VerifierCellRun]],
) -> _VerifiedPropositionWork:
    """The settled work with what each of several verifiers said in every round, the first round first.

    The joint decision needs all of it: a verifier that took an answer back must not lose it without a trace, and one
    whose last call failed still has its answer of the round before. ``rounds`` ends with the round of ``work``.
    """
    if len(rounds) < 2:
        return work
    runs = [run for asked in rounds for run in asked]
    standing = [next((asked[index] for asked in reversed(rounds)
                      if asked[index].outcome.record.status is CellStatus.SUCCEEDED), rounds[-1][index])
                for index in range(len(rounds[-1]))]
    joined = _join_verifiers(runs)
    return replace(work, relations=joined.relations, rel_gaps=joined.rel_gaps, ind_gaps=joined.ind_gaps,
                   claim_warrants=joined.claim_warrants, independent=all(run.independent for run in standing),
                   verifiers=tuple(runs))


def _work_to_preverified_item(run_root: Path, work: _VerifiedPropositionWork) -> dict[str, Any]:
    receipt_ref = _receipt_ref(run_root, work.outcome)
    outcome_gaps = {gap.gap_id: gap for run in work.verifiers or (work,) for gap in run.outcome.gaps}
    return {
        "idx": int(work.idx),
        "proposition": work.prop.to_dict(),
        "claim": claim_json(work.claim),
        "area_paths": list(work.area_paths),
        "caller_ids": list(work.caller_ids),
        "granted_entities": list(work.granted_entities),
        "entity_meta": {str(k): dict(v) for k, v in sorted(work.entity_meta.items())},
        "relations": [relation_json(r) for r in work.relations],
        "rel_gaps": [gap_json(g) for g in work.rel_gaps],
        "claim_warrants": {str(k): warrant_json(v) for k, v in sorted(work.claim_warrants.items())},
        "verifier_worker_gap": None if work.verifier_worker_gap is None else gap_json(work.verifier_worker_gap),
        "outcome_gaps": [gap_json(g) for g in (outcome_gaps.values() if work.verifiers else work.outcome.gaps)],
        "ind_gaps": [gap_json(g) for g in work.ind_gaps],
        "request_check_ref": work.request_check_ref,
        "verifier_receipt_ref": receipt_ref,
        "verifier_cell_id": work.cid,
        "verifier_status": work.outcome.record.status.value,
        "verifier_independent": bool(work.independent),
        "v_model_distinct": bool(work.v_model_distinct),
        "v_provider_distinct": bool(work.v_provider_distinct),
        "bounces_executed": int(work.bounces_executed),
        **({"verifiers": [dict(run.row or {}) for run in work.verifiers]} if work.verifiers else {}),
        **({"sole_verifier_rows": [dict(row) for row in work.rows]}
           if VerifierFacts.from_rows((), work.rows) is not None else {}),
    }


def _verifier_workers(settings: Any) -> int:
    roles = getattr(settings, "roles", None)
    if isinstance(roles, Mapping):
        role_cfg = roles.get(Role.INDEPENDENT_VERIFIER)
        if role_cfg is None:
            role_cfg = roles.get(Role.INDEPENDENT_VERIFIER.value)
        workers = getattr(role_cfg, "workers", None)
        if type(workers) is int and workers >= 1:
            return workers
    verifier_cfg = getattr(settings, "verifier", None)
    workers = getattr(verifier_cfg, "workers", None)
    if type(workers) is int and workers >= 1:
        return workers
    return 4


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


def preverify_independent_club_propositions(
    *,
    unit: UnitContext,
    scope: AcceptedScope,
    settings: InferenceSecurityReviewSettings,
    repository_root: Path,
    infer: Callable[..., ModelResult],
    schemas: SchemaSet,
    lookup_workers: Mapping[str, Any] | None = None,
    issue_gate: IssueGate | None = None,
    open_sources: Callable[[], tuple[Any, Callable[[], None]]] | None = None,
) -> dict[str, Any] | None:
    """Run cooperating SAST-blind ``independent_verifier`` verification and persist ``preverified-propositions.json``.

    ``lookup_workers``: ``workers_allowed``, ``on_lookup`` and ``stopping`` for ``open_worker_core``.
    ``issue_gate``: only propositions that pass it are verified; the others are listed under ``set_aside``.
    ``open_sources`` opens the accepted source that the rating shows.
    """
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
    blue_challenges_ref, blue_challenge_rows, blue_attempt_ids, blue_dispositions = (
        _load_embedded_blue_challenges(run_root, club_summary)
    )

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

    blind_raw_core = open_club_worker_core(
        run_root,
        manifest_path=scope.manifest_path,
        manifest_sha256=scope.manifest_sha256,
        selection=selection,
        read_view_sha256=expected_read_view,
        run_id=unit.job.run_id,
        limits=retrieval_limits(unit.job),
        **(lookup_workers or {}),
    )
    try:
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
            # After the comparison with the sealed document, whose text stays as the club wrote it.
            propositions.append(replace(prop, neutral_predicate=redact_address_passwords(prop.neutral_predicate)))
        propositions, accepted_risks = keep_propositions(propositions, area_by_id, job_policy(unit))

        vetted = list(enumerate(propositions))
        set_aside: list[dict[str, Any]] = []
        scoring = None
        unrated: str | None = None
        left_out: str | None = None
        asked_again: dict[str, int] = {}
        reached: dict[int, Any] = {}
        judged: dict[int, tuple[Mapping[str, Any], ...]] = {}
        if issue_gate is not None and propositions:
            attempt_root = Path(unit.job.attempt_root)
            ratings, others = ratings_to_keep(
                verifier_handoffs_doc.get("issue_decisions") or {},
                scored_with(settings, issue_gate.vetting, Path(repository_root).resolve()))
            if issue_gate.vetting.rates and others:
                asked_again = dict(sorted(others.items()))
                unit.job.events.write("INFERENCE_REVIEW_CLUB_RATINGS_ASKED_AGAIN", ratings=others.total(),
                                      because=asked_again)
            records = gate_propositions(
                issue_gate, propositions,
                places=[proposition_places(blind_raw_core, prop) for prop in propositions],
                context=RatingContext(
                    run_root=run_root, run_id=unit.job.run_id, attempt_id=attempt_root.name,
                    attempt_root=attempt_root, repository_root=Path(repository_root).resolve(),
                    budget=JobBudget(attempt_root / "budget", settings.budgets, _new_timing_mode="active_v2"),
                    infer=infer, schemas=schemas),
                settings=settings, open_sources=open_sources, slots=model_slots, ratings=ratings)
            if issue_gate.vetting.rates:
                unrated = check_ratings(
                    ((prop.area_id, record.rating) for prop, record in zip(propositions, records, strict=True)), settings)
            decided = list(zip(vetted, records, strict=True))
            reached = {idx: record.reachability for (idx, _prop), record in decided}
            judged = {idx: record.places for (idx, _prop), record in decided}
            queue = join_same_claims(QueuedClaim(idx, prop, record) for (idx, prop), record in decided if record.goes_on)
            chosen, not_chosen, left_out = choose(queue, settings.club_verification)
            vetted = [(claim.index, claim.prop) for claim in chosen]
            set_aside = sorted((
                *(not_vetted(idx, prop, record) for (idx, prop), record in decided if not record.goes_on),
                *not_chosen,
                *(row for claim in queue for row in claim.repeat_rows())), key=lambda row: row["idx"])
            scoring = budget_end(SCORING_STAGE, {
                prop.proposition_id: record.rating.missing_because for (_idx, prop), record in decided})

        out_dir = unit.job.output_dir(INDEPENDENT_CLUB_VERIFICATION).resolve()
        cells_dir = out_dir / "cells"
        out_dir.mkdir(parents=True, exist_ok=True)
        spool = AtomicMaildirSpool(
            out_dir / "handoff_spool",
            stages=("analysis", "judging", "settled"),
            fsync=False,
        )

        repo_root = Path(repository_root).resolve()
        registry = load_registry(repo_root)
        tax_root = repo_root / _TAXONOMY
        vocabulary = load_vocabulary(tax_root / "vocabulary.json", file_sha256(tax_root / "vocabulary.json"))
        crosswalk = load_crosswalk(tax_root / "crosswalk.json", file_sha256(tax_root / "crosswalk.json"), vocabulary)
        admitted_indexes = tuple(
            idx
            for idx in DISSECTION_INDEXES
            if idx in blind_raw_core.indexes and idx not in SCANNER_BLIND_FORBIDDEN_INDEXES
        )
        raw_verifier_role_tools = (
            ((set(registry["roles"][Role.INDEPENDENT_VERIFIER.value]["tools"]) | {"search"}) & IN_PROCESS_TOOLS)
            - set(SCANNER_BLIND_FORBIDDEN_TOOLS)
        )
        verifier_role_tools = {
            tool
            for tool in raw_verifier_role_tools
            if (tool != "search" or bool(admitted_indexes))
            and tool_has_granted_index(tool, admitted_indexes, scanner_blind=True)
        }
        verifier_tools = tuple(sorted(verifier_role_tools | NAVIGATION_TOOLS))
        slots = panel_slots(settings)
        verifier_profile = settings.profile_for(Role.INDEPENDENT_VERIFIER)
        raw_models = getattr(settings, "models", None)
        raw_fallback_profile = raw_models.get("fallback") if isinstance(raw_models, Mapping) else None
        fallback_profile = (
            raw_fallback_profile
            if raw_fallback_profile is not None and getattr(raw_fallback_profile, "enabled", True)
            else None
        )
        if not getattr(verifier_profile, "enabled", True) and fallback_profile is not None:
            verifier_profile = fallback_profile
        binary_present = bool(board_doc.get("binary_evidence_present", False)) or has_binary_or_dissection_evidence(
            blind_raw_core
        )
        warrants_enabled = bool(getattr(getattr(settings, "warrant_policy", None), "enabled", False))
        verifier_workers = _verifier_workers(settings)
        reader = source_reads(blind_raw_core, job_id="job_inference_security_review")
        # Every verifier of a claim gets the same request, so the smallest window of them decides.
        source_room = min(
            handed_source_room(profile.max_input_tokens)
            for profile in ([settings.models[slot.name] for slot in slots] or [verifier_profile])
        )

        bundle_lock = threading.Lock()
        pinned_bundles: set[str] = set()
        bundle_cache: dict[tuple[str, tuple[str, ...], int, int, int, str], tuple[str, str]] = {}

        def _get_or_pin_bundle(
            stack: str,
            granted_tools: tuple[str, ...],
            max_queries: int,
            max_turns: int,
            page_size: int,
        ) -> tuple[str, str]:
            cache_key = (stack, granted_tools, max_queries, max_turns, page_size, expected_read_view)
            with bundle_lock:
                cached = bundle_cache.get(cache_key)
            if cached is not None:
                return cached
            receipt = {
                "granted_tools": list(granted_tools),
                "max_queries": max_queries,
                "max_turns": max_turns,
                "page_size": page_size,
                "read_view_sha256": expected_read_view,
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
            prompt_text = render_prompt(bundle)
            bundle_sha = str(bundle["sha256"])
            with bundle_lock:
                needs_pin = bundle_sha not in pinned_bundles
            if needs_pin:
                pin_bundle(run_root, bundle, files={"prompt.md": prompt_text})
            with bundle_lock:
                pinned_bundles.add(bundle_sha)
                return bundle_cache.setdefault(cache_key, (bundle_sha, prompt_text))

        budgets_cfg = getattr(settings, "budgets", None)
        effective_page_size = max(
            1,
            min(
                100,
                max(
                    int(settings.packages.max_page_size),
                    int(getattr(budgets_cfg, "page_size", 0) or 0),
                ),
            ),
        )
        configured_result_bytes = getattr(budgets_cfg, "max_result_bytes", None)
        effective_max_result_bytes = (
            int(configured_result_bytes)
            if isinstance(configured_result_bytes, int)
            and not isinstance(configured_result_bytes, bool)
            and configured_result_bytes > 0
            else MAX_RESULT_BYTES
        )
        graph_settings = getattr(blind_raw_core, "graph_settings", None)
        graph_max_call_depth = getattr(graph_settings, "max_call_depth", None)
        core_limits = getattr(blind_raw_core, "limits", _RETRIEVAL_LIMITS)
        core_max_depth = getattr(core_limits, "max_depth", _RETRIEVAL_LIMITS.max_depth)
        depth_candidates = [MAX_TOOL_DEPTH, int(settings.packages.max_depth), _RETRIEVAL_LIMITS.max_depth]
        for depth_candidate in (graph_max_call_depth, core_max_depth):
            if type(depth_candidate) is int and depth_candidate >= 1:
                depth_candidates.append(depth_candidate)
        effective_max_depth = max(1, min(depth_candidates))

        default_granted_tools = tuple(sorted(name for name in verifier_tools if name not in NAVIGATION_TOOLS))
        default_page_size = effective_page_size
        for _idx, prop in vetted:
            pre_area_entry = area_by_id.get(prop.area_id, {})
            pre_area_paths = tuple(str(p) for p in pre_area_entry.get("source_paths", ()))
            pre_stack = _infer_stack_profile(pre_area_paths)
            _get_or_pin_bundle(
                pre_stack,
                default_granted_tools,
                int(verifier_profile.max_queries),
                int(verifier_profile.max_turns),
                default_page_size,
            )
            if fallback_profile is not None and (
                int(fallback_profile.max_queries),
                int(fallback_profile.max_turns),
            ) != (int(verifier_profile.max_queries), int(verifier_profile.max_turns)):
                _get_or_pin_bundle(
                    pre_stack,
                    default_granted_tools,
                    int(fallback_profile.max_queries),
                    int(fallback_profile.max_turns),
                    default_page_size,
                )
            for profile in (settings.models[slot.name] for slot in slots):
                _get_or_pin_bundle(pre_stack, default_granted_tools, int(profile.max_queries),
                                   int(profile.max_turns), default_page_size)

        entity_meta_cache: dict[str, dict[str, Any]] = {}
        entity_meta_lock = threading.RLock()
        caller_entities_cache: dict[Any, Any] = {}
        caller_entities_lock = threading.RLock()
        inflight_guard = threading.Lock()
        inflight_cells: dict[str, Future[_VerifierCellRun]] = {}
        settled_lock = threading.Lock()
        settled_by_idx: dict[int, _VerifiedPropositionWork] = {}
        answered: dict[tuple[int, int], dict[str, _VerifierCellRun]] = {}  # by proposition and round
        max_bounces = int(getattr(settings.rounds, "max_reanalysis_bounces", 0) or 0)
        call_step_id = str(getattr(unit, "step_id", None) or "club_verification")
        call_task_id = str(getattr(unit, "task_id", None) or "verify_propositions")

        def _submit_verifiers(state: _VerifierSliceState, handle: PipelineHandle) -> None:
            for name in [slot.name for slot in slots] or [None]:
                handle.submit_verify_refute(
                    replace(state, verifier=name),
                    bounce_index=state.round_index,
                    spool_payload={
                        "kind": "verify_proposition",
                        "proposition_id": state.prop.proposition_id,
                        "claim_id": state.prop.claim_id,
                        "round": state.round_index,
                        **({"verifier": name} if name is not None else {}),
                    },
                )

        def _all_verifiers(state: _VerifierSliceState, run: _VerifierCellRun) -> _VerifierCellRun | None:
            """The joined run once every verifier of this round is back; ``None`` while one is still at work."""
            finders = _select_club_origin_red_actors(state.prop.origin_actor_records, blue_attempt_ids=blue_attempt_ids)
            row = _verifier_row(run_root, state.verifier, run, finders, state.round_index, state.context.checks)
            if state.verifier is None:
                return replace(run, row=row)
            with settled_lock:
                runs = answered.setdefault((state.idx, state.round_index), {})
                runs[state.verifier] = replace(run, row=row)
                if len(runs) < len(slots):
                    return None
            return _join_verifiers([runs[slot.name] for slot in slots])

        def _settle_work(work: _VerifiedPropositionWork, handle: PipelineHandle) -> None:
            with settled_lock:
                asked = [answered.get((work.idx, index), {}) for index in range(work.bounces_executed + 1)]
            work = _with_earlier_rounds(work, [[runs[slot.name] for slot in slots] for runs in asked if runs])
            settled_payload = _work_to_preverified_item(run_root, work)
            settled_ref = spool.publish(
                "settled",
                settled_payload,
                priority=0,
                ticket_key=work.prop.proposition_id,
            )
            claimed_settled = spool.claim_by_ref(settled_ref)
            if claimed_settled is not None:
                spool.complete(claimed_settled, result_payload=settled_payload)
            with settled_lock:
                settled_by_idx[work.idx] = work
            handle.record_transition(
                "proposition_settled",
                work.claim.claim_id,
                package_id=work.claim.package_id,
                bounce_index=work.bounces_executed,
            )

        split_ranges = tuple(
            part for item in area_by_id.values() for part in source_ranges_from(item.get("source_ranges"))
        )

        def _claim_excerpts(
            prop: NeutralVerifierProposition,
            area_entry: Mapping[str, Any],
            labelled_entities: Sequence[Mapping[str, Any]],
            entity_meta: Mapping[str, Mapping[str, Any]],
            caller_ids: Sequence[str],
        ) -> list[dict[str, Any]]:
            """The source of the claim's area, then the parts of split files that its evidence and callers lie in."""
            own_ranges = source_ranges_from(area_entry.get("source_ranges"))
            return build_inline_module_excerpts(
                blind_raw_core,
                labelled_entities,
                own_paths=tuple(str(path) for path in area_entry.get("source_paths", ())),
                source_ranges=own_ranges,
                extra_ranges=ranges_holding(
                    [part for part in split_ranges if part not in own_ranges],
                    entity_meta,
                    (*prop.affected_entities, *prop.admitted_evidence_ids, *caller_ids),
                ),
            )

        def _on_discovery(seed: _PropositionSeedItem, handle: PipelineHandle) -> None:
            prop = seed.prop
            clean_view = prop.verifier_view()
            _assert_clean_verifier_view(clean_view)

            area_entry = area_by_id.get(prop.area_id, {})
            area_paths = tuple(str(p) for p in area_entry.get("source_paths", ()))
            area_entities = tuple(
                str(e)
                for e in area_entry.get("entity_ids", ())
                if LOGICAL_ID_RE.fullmatch(str(e)) and not str(e).startswith(TOOL_OBSERVATION_PREFIX)
            )
            caller_ids, caller_edges = lookup_sast_blind_caller_entities(
                blind_raw_core,
                prop.affected_entities,
                proposition_texts=(clean_view["neutral_predicate"],),
                cache=caller_entities_cache,
                lock=caller_entities_lock,
            )
            base_granted_entities = tuple(sorted({
                *prop.affected_entities,
                *prop.admitted_evidence_ids,
                *area_entities,
                *caller_ids,
            }))
            v_meta = lookup_sast_blind_entity_meta(
                blind_raw_core,
                base_granted_entities,
                cache=entity_meta_cache,
                lock=entity_meta_lock,
            )
            caller_extra_paths: list[str] = []
            existing_area_path_set = set(area_paths)
            for cid_ent in caller_ids:
                raw_cp = (v_meta.get(cid_ent) or {}).get("path")
                if raw_cp is not None:
                    adm_cp = _is_admissible_sast_blind_path(raw_cp)
                    if adm_cp is not None and adm_cp not in existing_area_path_set and adm_cp not in caller_extra_paths:
                        caller_extra_paths.append(adm_cp)
            if caller_extra_paths and "source" in admitted_indexes:
                blind_seed = bind_cell_core(blind_raw_core, scanner_blind=True)
                extra_sf_ids: list[str] = []
                for c_path in caller_extra_paths[:3]:
                    with suppress_unless_machine_fault():
                        with retrieval_caller(job_id="job_inference_security_review", caller_kind="club_verifier_callers", if_unset=True):
                            sf_resp = blind_seed.find(kind="source_file", path=c_path, indexes=("source",), limit=2)
                        for sf_row in (sf_resp.get("results") or ()) if isinstance(sf_resp, Mapping) else ():
                            if isinstance(sf_row, Mapping):
                                sf_id = str(sf_row.get("identity") or "")
                                if (
                                    LOGICAL_ID_RE.fullmatch(sf_id)
                                    and not sf_id.startswith(TOOL_OBSERVATION_PREFIX)
                                    and sf_id not in base_granted_entities
                                    and sf_id not in extra_sf_ids
                                ):
                                    extra_sf_ids.append(sf_id)
                if extra_sf_ids:
                    base_granted_entities = tuple(sorted({*base_granted_entities, *extra_sf_ids}))
                    v_meta = lookup_sast_blind_entity_meta(
                        blind_raw_core,
                        base_granted_entities,
                        cache=entity_meta_cache,
                        lock=entity_meta_lock,
                    )
            seed_paths = tuple(dict.fromkeys((*area_paths, *caller_extra_paths)))
            slice_view, labelled_entities = _build_area_view(base_granted_entities, seed_paths, entity_meta=v_meta)
            ver_excerpts = _claim_excerpts(prop, area_entry, labelled_entities, v_meta, caller_ids)
            peer_ids, peer_excerpts = lookup_sast_blind_dfd_peer_entities(
                blind_raw_core,
                seed_paths,
                ver_excerpts,
                clean_view["neutral_predicate"],
            )
            effective_paths = seed_paths
            effective_graph_scopes = prop.graph_scopes
            if peer_ids:
                granted_entities = tuple(sorted({*base_granted_entities, *peer_ids}))
                v_meta = lookup_sast_blind_entity_meta(
                    blind_raw_core,
                    granted_entities,
                    cache=entity_meta_cache,
                    lock=entity_meta_lock,
                )
                peer_paths = tuple(
                    str(ex["path"])
                    for ex in peer_excerpts
                    if isinstance(ex.get("path"), str) and ex["path"]
                )
                effective_paths = tuple(dict.fromkeys((*seed_paths, *peer_paths)))
                slice_view, labelled_entities = _build_area_view(
                    granted_entities,
                    effective_paths,
                    entity_meta=v_meta,
                )
                ver_excerpts = _with_file_labels(ver_excerpts, labelled_entities)
                if "graph" in admitted_indexes and prop.graph_scopes:
                    peer_scopes = _lookup_peer_graph_scopes(blind_raw_core, peer_ids, area_by_id, peer_paths)
                    if peer_scopes:
                        effective_graph_scopes = tuple(sorted({*prop.graph_scopes, *peer_scopes}))
            else:
                granted_entities = base_granted_entities

            context = VerifierContext()
            if reader is not None:
                claimed = proposition_places(blind_raw_core, prop)
                context = claim_context(
                    reader,
                    blind_raw_core,
                    places=tuple(dict.fromkeys(
                        (at.path, at.start_line, at.end_line) for at in (*claimed.affected, *claimed.evidence)
                    )),
                    texts=(clean_view["neutral_predicate"],),
                    known_callers=issue_gate.known_callers if issue_gate is not None else None,
                    known_callees=issue_gate.known_callees if issue_gate is not None else None,
                    reachability=reached.get(seed.idx),
                    judged=judged.get(seed.idx, ()),
                    given=lines_shown((*ver_excerpts, *peer_excerpts)),
                    indexes=admitted_indexes,
                    room=source_room,
                )
                handed = [eid for eid in context.identities if eid not in granted_entities]
                if handed:
                    granted_entities = tuple(sorted({*granted_entities, *handed}))
                    v_meta = lookup_sast_blind_entity_meta(
                        blind_raw_core,
                        granted_entities,
                        cache=entity_meta_cache,
                        lock=entity_meta_lock,
                    )
                    effective_paths = tuple(dict.fromkeys(
                        (*effective_paths, *(str(row["location"]["path"]) for row in context.rows))
                    ))
                    slice_view, labelled_entities = _build_area_view(
                        granted_entities, effective_paths, entity_meta=v_meta
                    )
                    ver_excerpts = _with_file_labels(ver_excerpts, labelled_entities)

            state = _VerifierSliceState(
                idx=seed.idx,
                prop=prop,
                round_index=0,
                area_paths=area_paths,
                effective_paths=effective_paths,
                effective_graph_scopes=effective_graph_scopes,
                caller_ids=caller_ids,
                caller_edges=tuple(caller_edges),
                granted_entities=granted_entities,
                entity_meta=v_meta,
                slice_view=slice_view,
                labelled_entities=tuple(labelled_entities),
                ver_excerpts=tuple(ver_excerpts),
                peer_excerpts=tuple(peer_excerpts),
                context=context,
            )
            _submit_verifiers(state, handle)

        def _source_for_next_round(
            state: _VerifierSliceState, cell_run: _VerifierCellRun
        ) -> tuple[NextSource | None, tuple[Lines, ...]]:
            """The source that the verifiers of a round named as missing, and what each has been shown up to now."""
            if reader is None:
                return None, ()
            runs = cell_run.verifiers or (cell_run,)
            in_request = lines_shown((*state.ver_excerpts, *state.peer_excerpts, *state.context.rows))
            earlier = state.seen or ({},) * len(runs)
            seen = tuple(
                together(before, in_request, reads_of(run.outcome)) for before, run in zip(earlier, runs, strict=True)
            )
            return next_source(
                reader,
                [texts_of(run.outcome) for run in runs],
                seen,
                given=lines_shown((*state.ver_excerpts, *state.peer_excerpts, *state.context.kept)),
                read=seen,
                near=tuple(sorted({str(row["location"]["path"]) for row in state.context.claimed}))
                or state.area_paths,
                indexes=admitted_indexes,
                room=max(0, source_room - state.context.kept_bytes),
                due=state.context.checks.due(*seen),
            ), seen

        def _for_profile(spec: CellSpec, capability: CellCapability, profile: Any) -> tuple[CellSpec, CellCapability]:
            """The same question put to another model profile."""
            other_capability = CellCapability.issue(
                run_id=unit.job.run_id,
                manifest_sha256=scope.manifest_sha256,
                package_id=spec.package_id,
                package_sha256=spec.package_sha256,
                role=Role.INDEPENDENT_VERIFIER,
                round=spec.round,
                tools=capability.tools,
                indexes=capability.indexes,
                entities=spec.evidence_set,
                entity_prefixes=capability.entity_prefixes,
                graph_scopes=capability.graph_scopes,
                max_queries=profile.max_queries,
                max_turns=profile.max_turns,
                page_size=capability.page_size,
                max_depth=capability.max_depth,
                max_result_bytes=capability.max_result_bytes,
                read_view_sha256=expected_read_view,
                scanner_blind=True,
            )
            bundle_sha, prompt_text = _get_or_pin_bundle(
                spec.stack_profile,
                tuple(sorted(name for name in other_capability.tools if name not in NAVIGATION_TOOLS)),
                other_capability.max_queries,
                other_capability.max_turns,
                other_capability.page_size,
            )
            clear_kwargs: dict[str, Any] = {}
            for fname in ("fallback_provider", "fallback_model", "fallback_reasoning"):
                if fname in getattr(CellSpec, "__dataclass_fields__", {}):
                    clear_kwargs[fname] = None
            return replace(
                spec,
                guidance_bundle_sha256=bundle_sha,
                guidance_text=prompt_text,
                provider=profile.provider,
                model=profile.model,
                reasoning=profile.reasoning,
                max_input_tokens=profile.max_input_tokens,
                max_output_tokens=profile.max_output_tokens,
                timeout_seconds=profile.timeout_seconds,
                **clear_kwargs,
            ), other_capability

        def _peer_actors(state: _VerifierSliceState, spec: CellSpec, capability: CellCapability) -> tuple[ActorRecord, ...]:
            """The other verifiers of the same round, whose cells this one's request must not name."""
            peers = []
            for slot in slots:
                if state.verifier is None or slot.name == state.verifier:
                    continue
                cell_id = cell_fingerprint(*_for_profile(spec, capability, settings.models[slot.name]))
                peers.append(ActorRecord(actor_id=make_id("actor", 1, {"cell_id": cell_id}), provider=slot.provider,
                                         model=slot.model, conversation_id=cell_id))
            return tuple(peers)

        def _execute_verifier_cell(
            *,
            prop: NeutralVerifierProposition,
            claim: Claim,
            spec: CellSpec,
            capability: CellCapability,
            cid: str,
            granted_entities: tuple[str, ...],
            round_index: int,
            prior_verifier_actors: tuple[ActorRecord, ...],
            effective_fallback: Any | None = fallback_profile,
            last_resort_non_distinct: bool = False,
            verifier: str | None = None,
            peer_actors: tuple[ActorRecord, ...] = (),
            handed_bytes: int = 0,
        ) -> _VerifierCellRun:
            own_fut: Future[_VerifierCellRun] | None = None
            with inflight_guard:
                existing_fut = inflight_cells.get(cid)
                if existing_fut is None:
                    own_fut = Future()
                    inflight_cells[cid] = own_fut
            if existing_fut is not None:
                return existing_fut.result()
            assert own_fut is not None
            try:
                def _run_verifier_once(
                    active_spec: CellSpec,
                    active_cap: CellCapability,
                    req_log: list[bytes],
                    *,
                    attempts_cap: int,
                ) -> CellOutcome:
                    active_core = _BlindVerifierCore(
                        blind_raw_core,
                        read_view_sha256=expected_read_view,
                        capability=active_cap,
                    )

                    def _capturing_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
                        req_log.append(json.dumps(asdict(req), sort_keys=True, default=str).encode("utf-8"))
                        return infer(req, timeout_seconds=timeout_seconds)

                    stand_ins = resolve_refusal_fallback_models(run_root=run_root)
                    if verifier is not None:
                        stand_ins = stand_ins_for(slots, verifier, stand_ins)
                    authors = [actor.model for actor in _select_club_origin_red_actors(
                        prop.origin_actor_records, blue_attempt_ids=blue_attempt_ids)]
                    eff_remediation = (
                        0
                        if attempts_cap <= 1 or not retry.retry_on_invalid_output
                        else resolve_response_remediation_attempts(
                            None, settings=settings, run_root=run_root
                        )
                    )
                    transcript_budget = club_verifier_transcript_budget(active_spec.max_input_tokens)
                    return run_cell(
                        active_spec,
                        infer=_capturing_infer,
                        core=active_core,
                        capability=active_cap,
                        receipts_root=cells_dir,
                        request_check=VERIFIER_REQUEST_CHECK_NAME,
                        validate_final=lambda final, expected_cid=claim.claim_id: (
                            schemas.errors("verifier-result", final)
                            + (["result names a different claim"] if final.get("claim_id") != expected_cid else [])
                        ),
                        max_attempts=attempts_cap,
                        retry_on_timeout=retry.retry_on_timeout,
                        retry_on_provider_error=retry.retry_on_provider_error,
                        retry_on_invalid_output=retry.retry_on_invalid_output,
                        backoff_seconds=retry.backoff_seconds,
                        response_remediation_attempts=eff_remediation,
                        # The source in the request takes the place of answers that the verifier no longer asks for.
                        max_transcript_bytes=transcript_budget and max(transcript_budget // 2, transcript_budget - handed_bytes),
                        execution_context=CallContext(
                            run_root,
                            unit.job.run_id,
                            "job_inference_security_review",
                            unit.job.attempt_id,
                            call_step_id,
                            call_task_id,
                            package_id=active_spec.package_id,
                        ),
                        refusal_models=independent_first(stand_ins, authors),
                    )

                def _executed_model_from_outcome(cell_out: CellOutcome, default_spec: CellSpec) -> tuple[str, str]:
                    if cell_out.receipt_paths:
                        with suppress_unless_machine_fault():
                            rec_doc = json.loads(cell_out.receipt_paths[-1].read_text(encoding="utf-8"))
                            eff_mod = rec_doc.get("effective_model") or rec_doc.get("model")
                            eff_prov = rec_doc.get("provider") or default_spec.provider
                            if isinstance(eff_mod, str) and eff_mod:
                                return str(eff_prov), eff_mod
                    return default_spec.provider, default_spec.model

                retry = settings.retry

                def _ask() -> tuple[CellOutcome, CellSpec, str, list[bytes], str, str, bool]:
                    captured_requests: list[bytes] = []
                    active_spec = spec
                    active_cid = cid
                    outcome: CellOutcome = _run_verifier_once(
                        active_spec,
                        capability,
                        captured_requests,
                        attempts_cap=retry.max_attempts,
                    )

                    used_last_resort_non_distinct = False
                    executed_provider, executed_model = _executed_model_from_outcome(outcome, active_spec)
                    if (
                        # A refused Copilot request has already been to every model of the refusal fallback,
                        # or the fallback is switched off.
                        not (outcome.refused and active_spec.provider == FALLBACK_PROVIDER)
                        and outcome.record.status is not CellStatus.SUCCEEDED
                        and outcome.record.status is not CellStatus.NOT_LAUNCHED
                        and not any(
                            g.gap_class in {GapClass.AUTHORITY_ERROR, GapClass.BUDGET_GAP}
                            for g in outcome.gaps
                        )
                        and effective_fallback is not None
                        and (executed_provider, executed_model) != (effective_fallback.provider, effective_fallback.model)
                        and (active_spec.provider, active_spec.model) != (effective_fallback.provider, effective_fallback.model)
                    ):
                        fb_spec, fb_capability = _for_profile(active_spec, capability, effective_fallback)
                        fb_requests: list[bytes] = []
                        fb_attempts_cap = (
                            1
                            if last_resort_non_distinct
                            else max(1, min(2, int(retry.max_attempts)))
                        )
                        fb_outcome = _run_verifier_once(
                            fb_spec,
                            fb_capability,
                            fb_requests,
                            attempts_cap=fb_attempts_cap,
                        )
                        outcome = fb_outcome
                        active_spec = fb_spec
                        active_cid = fb_outcome.record.cell_id
                        captured_requests = fb_requests
                        executed_provider, executed_model = _executed_model_from_outcome(outcome, active_spec)
                        if last_resort_non_distinct:
                            used_last_resort_non_distinct = True
                    return (outcome, active_spec, active_cid, captured_requests, executed_provider, executed_model,
                            used_last_resort_non_distinct)

                (outcome, active_spec, active_cid, captured_requests, executed_provider, executed_model,
                 used_last_resort_non_distinct) = outages.ask(
                    cid, _ask, lambda asked: cell_reply(asked[0]), group=prop.proposition_id,
                    models=models_of(spec, effective_fallback))

                club_origin_actors = [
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
                origin_reds = _select_club_origin_red_actors(
                    prop.origin_actor_records,
                    blue_attempt_ids=blue_attempt_ids,
                )
                all_origin_actors = [*club_origin_actors, *prior_verifier_actors, *peer_actors]
                verifier_actor = ActorRecord(
                    actor_id=make_id("actor", 1, {"cell_id": active_cid}),
                    provider=executed_provider,
                    model=executed_model,
                    conversation_id=active_cid,
                )
                v_model_distinct = (
                    False
                    if used_last_resort_non_distinct
                    else model_distinct(verifier_actor, origin_reds)
                )
                v_provider_distinct = provider_distinct(verifier_actor, club_origin_actors)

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
                        with suppress_unless_machine_fault():
                            rec_json = json.loads(outcome.receipt_paths[-1].read_text(encoding="utf-8"))
                            seen_ids.update(str(s) for s in rec_json.get("seen_identities", ()))
                    receipt_sha = outcome.record.receipt_sha256
                    w_scope = WarrantScope(target_snapshot=scope.target_snapshot) if warrants_enabled else None

                    cited_ids = {str(item["entity_id"]) for item in outcome.result.get("proposed_relations", ())
                                 if str(item["kind"]) == RelationKind.SUPPORTS.value}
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
                                producing_cell_id=active_cid,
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
                                producing_cell_id=active_cid,
                                retrieval_receipt_sha256=receipt_sha if entity_id in seen_ids else None,
                                role=Role.INDEPENDENT_VERIFIER.value,
                            )
                            if isinstance(resolved, Gap):
                                rel_gaps.append(resolved)
                            else:
                                relations.append(
                                    _qualify_sast_blind_verifier_relation(
                                        resolved,
                                        claim,
                                        r_kind,
                                        blind_raw_core=blind_raw_core,
                                        name_bound_check=bool(slots),
                                        cited=cited_ids,
                                    )
                                )

                    all_markers = sorted({*prop.forbidden_markers, *(act.actor_id for act in all_origin_actors)})
                    markers_sha = sha256_hex(all_markers)
                    request_bytes = b"\n".join(captured_requests) if captured_requests else None
                    replayed_check: dict[str, Any] | None = None
                    sidecar = (
                        cells_dir / active_cid / f"{VERIFIER_REQUEST_CHECK_NAME}-{outcome.record.attempts}.json"
                    )
                    if request_bytes is not None:
                        contains_marker = any(m.encode("utf-8") in request_bytes for m in all_markers if m)
                        request_check_ref = _publish_request_check(
                            run_root,
                            sidecar,
                            {
                                "schema": "appsec-review/verifier-request-check/1",
                                "cell_id": active_cid,
                                "attempt": outcome.record.attempts,
                                "markers_sha256": markers_sha,
                                "request_sha256s": [sha256_hex(b.decode("utf-8")) for b in captured_requests],
                                "contains_forbidden_marker": contains_marker,
                            },
                        )
                    else:
                        # A reused cell sent no request: its recorded check holds for this cell, attempt
                        # and marker set, or the verdict stays not independent.
                        recorded = None
                        with suppress_unless_machine_fault():
                            recorded = json.loads(sidecar.read_text(encoding="utf-8"))
                        if is_valid_verifier_request_check(
                            recorded,
                            cell_id=active_cid,
                            attempt=outcome.record.attempts,
                            markers_sha256=markers_sha,
                        ):
                            owner = current_shared_owner()
                            if owner is not None:
                                consume_named(owner.run_root, sidecar, namespace="cell-check")
                            replayed_check = dict(recorded)
                            request_check_ref = {
                                "path": sidecar.resolve().relative_to(run_root.resolve()).as_posix(),
                                "sha256": file_sha256(sidecar),
                            }

                    independent, ind_gaps = verify_independence(
                        verifier_actor,
                        all_origin_actors,
                        request_bytes,
                        prop.forbidden_markers,
                        relations,
                        prop.required_predicates,
                        {receipt_sha} if receipt_sha else set(),
                        claim_id=claim.claim_id,
                        require_distinct_provider=False,
                        round=round_index,
                        replayed_request_check=replayed_check,
                    )
                else:
                    non_auth = [g for g in outcome.gaps if g.gap_class is not GapClass.AUTHORITY_ERROR]
                    verifier_worker_gap = non_auth[0] if non_auth else (outcome.gaps[0] if outcome.gaps else None)

                cell_run = _VerifierCellRun(
                    outcome=outcome,
                    verifier_actor=verifier_actor,
                    v_model_distinct=v_model_distinct,
                    v_provider_distinct=v_provider_distinct,
                    relations=tuple(relations),
                    rel_gaps=tuple(rel_gaps),
                    claim_warrants=claim_warrants,
                    verifier_worker_gap=verifier_worker_gap,
                    request_check_ref=request_check_ref,
                    independent=independent,
                    ind_gaps=tuple(ind_gaps),
                )
                own_fut.set_result(cell_run)
                return cell_run
            except BaseException as exc:
                own_fut.set_exception(exc)
                raise

        def _on_verify_refute(state: _VerifierSliceState, handle: PipelineHandle) -> None:
            prop = state.prop
            clean_view = prop.verifier_view()
            _assert_clean_verifier_view(clean_view)

            label_by_entity = {str(entry["entity_id"]): str(entry["label"]) for entry in state.labelled_entities}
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
            task_input = {
                "claim": relabel_for_model(blinded_claim_input, label_by_entity),
                "area_entities": model_facing_area_entities(state.labelled_entities),
                "locator_paths": list(state.effective_paths[:64]),
                "run_wide_blind_read_view": True,
                "verification_scope_note": (
                    "Run-wide SAST-blind search and find across repository routes and configs are granted; "
                    "issue at least one targeted retrieval turn before returning insufficient_evidence on "
                    "cross-component endpoints or configurations. A caller_call_paths entry with "
                    "caller_list 'partial' means callers are missing from the list or could not be looked up: "
                    "an unlisted caller is unknown, never proof that no caller exists."
                ),
                **(
                    {"caller_call_paths": relabel_for_model(
                        merge_partial_caller_lists(state.caller_edges), label_by_entity)}
                    if state.caller_edges
                    else {}
                ),
                **({"module_source_excerpts": list(state.ver_excerpts)} if state.ver_excerpts else {}),
                **(
                    {"cross_component_route_excerpts": relabel_for_model(list(state.peer_excerpts), label_by_entity)}
                    if state.peer_excerpts
                    else {}
                ),
                **state.context.task_input(label_by_entity),
            }

            origin_reds_for_prop = _select_club_origin_red_actors(
                prop.origin_actor_records,
                blue_attempt_ids=blue_attempt_ids,
            )
            selected_profile = verifier_profile
            effective_fallback = fallback_profile
            promoted_for_distinct = False
            if state.verifier is not None:       # each of several verifiers keeps its own model
                selected_profile, effective_fallback = settings.models[state.verifier], None
            elif (
                settings.verification.require_distinct_model_for_ship_blocking
                and fallback_profile is not None
                and origin_reds_for_prop
            ):
                primary_probe = ActorRecord("probe-primary", verifier_profile.provider, verifier_profile.model, "probe-primary")
                fallback_probe = ActorRecord("probe-fallback", fallback_profile.provider, fallback_profile.model, "probe-fallback")
                if not model_distinct(primary_probe, origin_reds_for_prop) and model_distinct(
                    fallback_probe, origin_reds_for_prop
                ):
                    selected_profile = fallback_profile
                    promoted_for_distinct = True
                    effective_fallback = (
                        verifier_profile
                        if getattr(verifier_profile, "enabled", True)
                        and (verifier_profile.provider, verifier_profile.model)
                        != (selected_profile.provider, selected_profile.model)
                        else None
                    )

            pkg_id = f"independent_club:{prop.proposition_id}"
            pkg_sha = sha256_hex(clean_view)
            capability = CellCapability.issue(
                run_id=unit.job.run_id,
                manifest_sha256=scope.manifest_sha256,
                package_id=pkg_id,
                package_sha256=pkg_sha,
                role=Role.INDEPENDENT_VERIFIER,
                round=state.round_index,
                tools=verifier_tools,
                indexes=admitted_indexes,
                entities=state.granted_entities,
                entity_prefixes=DISSECTION_ENTITY_PREFIXES,
                graph_scopes=state.effective_graph_scopes,
                max_queries=selected_profile.max_queries,
                max_turns=selected_profile.max_turns,
                page_size=effective_page_size,
                max_depth=effective_max_depth,
                max_result_bytes=effective_max_result_bytes,
                read_view_sha256=expected_read_view,
                scanner_blind=True,
            )

            stack = _infer_stack_profile(state.area_paths)
            bundle_sha, prompt_text = _get_or_pin_bundle(
                stack,
                tuple(sorted(name for name in capability.tools if name not in NAVIGATION_TOOLS)),
                capability.max_queries,
                capability.max_turns,
                capability.page_size,
            )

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

            round_delta = (
                None
                if state.round_index == 0
                else sha256_hex({
                    "bounce_index": state.round_index,
                    "granted_entities": list(state.granted_entities),
                })
            )
            extra_spec_kwargs: dict[str, Any] = {}
            if (
                not promoted_for_distinct
                and effective_fallback is not None
                and (selected_profile.provider, selected_profile.model)
                != (effective_fallback.provider, effective_fallback.model)
            ):
                spec_field_names = getattr(CellSpec, "__dataclass_fields__", {})
                for fname, fval in (
                    ("fallback_provider", effective_fallback.provider),
                    ("fallback_model", effective_fallback.model),
                    ("fallback_reasoning", effective_fallback.reasoning),
                ):
                    if fname in spec_field_names:
                        extra_spec_kwargs[fname] = fval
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
                round=state.round_index,
                round_delta_sha256=round_delta,
                evidence_set=state.granted_entities,
                guidance_bundle_sha256=bundle_sha,
                guidance_text=prompt_text,
                provider=selected_profile.provider,
                model=selected_profile.model,
                reasoning=selected_profile.reasoning,
                max_input_tokens=selected_profile.max_input_tokens,
                max_output_tokens=selected_profile.max_output_tokens,
                timeout_seconds=selected_profile.timeout_seconds,
                output_schema=VERIFIER_OUTPUT_SCHEMA,
                validator_version=BRIDGE_VALIDATOR_VERSION,
                view=state.slice_view,
                expand=lambda compact, labels, expected_claim=claim.claim_id: expand_verifier(
                    compact,
                    labels,
                    claim_id=expected_claim,
                    schema_errors=schemas.errors,
                ),
                **extra_spec_kwargs,
            )
            cid = cell_fingerprint(spec, capability)
            cell_run = _execute_verifier_cell(
                prop=prop,
                claim=claim,
                spec=spec,
                capability=capability,
                cid=cid,
                granted_entities=state.granted_entities,
                round_index=state.round_index,
                prior_verifier_actors=state.prior_verifier_actors,
                effective_fallback=effective_fallback,
                last_resort_non_distinct=promoted_for_distinct,
                verifier=state.verifier,
                peer_actors=_peer_actors(state, spec, capability),
                handed_bytes=state.context.source_bytes,
            )
            joined = _all_verifiers(state, cell_run)
            if joined is None:
                return
            cell_run = joined
            cid = cell_run.outcome.record.cell_id
            rows = () if cell_run.verifiers else (*state.rows, cell_run.row or {})

            work = _VerifiedPropositionWork(
                idx=state.idx,
                prop=prop,
                claim=claim,
                area_paths=state.effective_paths if state.round_index > 0 else state.area_paths,
                caller_ids=state.caller_ids,
                granted_entities=state.granted_entities,
                entity_meta=state.entity_meta,
                relations=cell_run.relations,
                rel_gaps=cell_run.rel_gaps,
                claim_warrants=cell_run.claim_warrants,
                verifier_worker_gap=cell_run.verifier_worker_gap,
                request_check_ref=cell_run.request_check_ref,
                independent=cell_run.independent,
                ind_gaps=cell_run.ind_gaps,
                outcome=cell_run.outcome,
                cid=cid,
                v_model_distinct=cell_run.v_model_distinct,
                v_provider_distinct=cell_run.v_provider_distinct,
                bounces_executed=state.round_index,
                verifiers=cell_run.verifiers,
                rows=rows,
            )

            succeeded = cell_run.outcome.record.status is CellStatus.SUCCEEDED
            if state.before is not None and not succeeded:
                work = replace(state.before, rows=rows, bounces_executed=state.round_index,
                               rel_gaps=(*state.before.rel_gaps, *cell_run.outcome.gaps))
            facts = VerifierFacts.from_rows(slots, rows or [run.row or {} for run in cell_run.verifiers])
            handed = state.context.checks.handed
            if succeeded and (max_bounces > 0 or facts is not None and facts.unread and not handed):
                provisional_adj = adjudicate(
                    claim,
                    cell_run.relations,
                    verifier_independent=cell_run.independent,
                    scope_entities=set(state.granted_entities) | all_board_entities,
                    existing_claim_ids=(),
                    verifier_gap=cell_run.verifier_worker_gap,
                    round=state.round_index,
                    warrants=list(cell_run.claim_warrants.values()) if warrants_enabled else None,
                    warrant_policy_enabled=warrants_enabled,
                    verifier_panel=VerifierPanel.from_rows(slots, [run.row or {} for run in cell_run.verifiers]),
                    verifier_facts=facts,
                )
                if provisional_adj.deciding_row in {DecidingRow.SUPPORTED, DecidingRow.INSUFFICIENT_EVIDENCE}:
                    raw_requests = tuple(
                        dict(req)
                        for run in cell_run.verifiers or (cell_run,)
                        for req in (
                            run.outcome.result.get("evidence_requests", ())
                            if isinstance(run.outcome.result, Mapping)
                            else ()
                        )
                        if isinstance(req, Mapping)
                    )
                    owed = checks_owed(provisional_adj, facts, handed=handed)
                    source, seen = (_source_for_next_round(state, cell_run) if owed or state.round_index < max_bounces
                                    else (None, ()))
                    owed = owed and source is not None
                    if owed:
                        source = replace(source, new=True)
                    found = source is not None and source.new
                    decision = evaluate_reanalysis_eligibility(
                        claim,
                        provisional_adj,
                        cell_run.relations,
                        bounce_index=state.round_index,
                        max_reanalysis_bounces=max_bounces,
                        # Source that a verifier named and has not seen is new evidence, whatever it cited until now.
                        prior_digests=() if found else state.prior_digests,
                        open_requests=raw_requests or ([{"question": "source lines"}] if found else ()),
                    )
                    if decision.eligible or owed:
                        next_bounce = state.round_index + 1
                        if not decision.eligible:       # only the checks are handed over, no further evidence is looked for
                            raw_requests = ()
                            decision = replace(decision, missing_predicates=(),
                                               trigger_reasons=(ReanalysisTriggerReason.MISSING_REQUIRED_PREDICATE,))
                        frontier_entities = tuple(dict.fromkeys(
                            eid
                            for eid in (
                                *(r.entity_id for r in cell_run.relations),
                                *state.caller_ids,
                                *prop.admitted_evidence_ids,
                                *prop.affected_entities,
                            )
                            if LOGICAL_ID_RE.fullmatch(str(eid)) and not str(eid).startswith(TOOL_OBSERVATION_PREFIX)
                        ))
                        ticket = ReanalysisTicket.build(
                            package_id=pkg_id,
                            claim_id=claim.claim_id,
                            bounce_index=next_bounce,
                            trigger_reasons=decision.trigger_reasons,
                            missing_predicates=decision.missing_predicates,
                            target_entities=frontier_entities,
                            prior_evidence_digest=decision.evidence_digest,
                            pending_requests=raw_requests,
                            scanner_blind=True,
                        )
                        next_base_state = replace(
                            state,
                            seen=seen,
                            rows=rows,
                            before=work if owed and not cell_run.verifiers else None,
                            prior_digests=(*state.prior_digests, decision.evidence_digest),
                            prior_verifier_actors=(
                                *state.prior_verifier_actors,
                                *(run.verifier_actor for run in cell_run.verifiers or (cell_run,)),
                            ),
                        )
                        handle.record_transition(
                            "reanalysis_requested",
                            claim.claim_id,
                            package_id=pkg_id,
                            bounce_index=next_bounce,
                            detail=",".join(r.value for r in decision.trigger_reasons),
                        )
                        handle.submit_reanalysis(
                            _ReanalysisBounceEnvelope(
                                state=next_base_state,
                                latest_work=work,
                                ticket=ticket,
                                raw_verifier_requests=raw_requests,
                                source=source,
                            ),
                            bounce_index=next_bounce,
                            spool_payload=ticket.to_json(),
                        )
                        return

            _settle_work(work, handle)

        def _on_reanalysis(env: _ReanalysisBounceEnvelope, handle: PipelineHandle) -> None:
            state = env.state
            prop = state.prop
            old_granted = state.granted_entities
            old_set = set(old_granted)
            blind_core = bind_cell_core(blind_raw_core, scanner_blind=True)

            frontier = list(dict.fromkeys(
                eid
                for eid in (
                    *state.caller_ids,
                    *(r.entity_id for r in env.latest_work.relations),
                    *prop.admitted_evidence_ids,
                    *prop.affected_entities,
                )
                if LOGICAL_ID_RE.fullmatch(str(eid)) and not str(eid).startswith(TOOL_OBSERVATION_PREFIX)
            ))

            extra_caller_ids: list[str] = []
            extra_caller_edges: list[Mapping[str, Any]] = []
            reanalysis_texts = (
                prop.neutral_predicate,
                *(str(r.get("question") or "") for r in env.raw_verifier_requests[:4]),
            )
            for offset in range(0, min(len(frontier), 16), 4):
                c_ids, c_edges = lookup_sast_blind_caller_entities(
                    blind_raw_core,
                    sorted(frontier[offset:offset + 4]),  # shared by the set, so whoever asks first must not matter
                    proposition_texts=reanalysis_texts,
                    cache=caller_entities_cache,
                    lock=caller_entities_lock,
                )
                for cid_ent in c_ids:
                    if (
                        LOGICAL_ID_RE.fullmatch(str(cid_ent))
                        and not str(cid_ent).startswith(TOOL_OBSERVATION_PREFIX)
                        and cid_ent not in extra_caller_ids
                    ):
                        extra_caller_ids.append(str(cid_ent))
                for edge in c_edges:
                    if edge not in extra_caller_edges:
                        extra_caller_edges.append(edge)

            normalized_requests: list[dict[str, Any]] = []
            covered_predicates: set[str] = set()
            for req_idx, raw_req in enumerate(env.raw_verifier_requests):
                pred_str = str(raw_req.get("predicate") or "")
                if pred_str:
                    covered_predicates.add(pred_str)
                clean_anchors = [
                    str(a)
                    for a in raw_req.get("anchors", ())
                    if str(a) in old_set and not str(a).startswith(TOOL_OBSERVATION_PREFIX)
                ]
                if not clean_anchors:
                    clean_anchors = [eid for eid in frontier if eid in old_set][:8]
                normalized_requests.append({
                    "obligation_id": str(
                        raw_req.get("obligation_id")
                        or f"club-ob-{sha256_hex({'claim_id': prop.claim_id, 'bounce': env.ticket.bounce_index, 'idx': req_idx})}"
                    ),
                    "claim_id": prop.claim_id,
                    "predicate": pred_str,
                    "requested_kind": str(raw_req.get("requested_kind") or "dataflow"),
                    "anchors": clean_anchors,
                    "question": str(raw_req.get("question") or f"1-hop evidence for {pred_str}"),
                })

            default_anchors = [eid for eid in frontier if eid in old_set][:12]
            for missing_pred in env.ticket.missing_predicates:
                if missing_pred.value in covered_predicates:
                    continue
                normalized_requests.append({
                    "obligation_id": (
                        f"club-synth-{sha256_hex({'claim_id': prop.claim_id, 'bounce': env.ticket.bounce_index, 'predicate': missing_pred.value})}"
                    ),
                    "claim_id": prop.claim_id,
                    "predicate": missing_pred.value,
                    "requested_kind": _requested_kind_for_predicate(missing_pred),
                    "anchors": default_anchors,
                    "question": f"Resolve {missing_pred.value} across {' '.join(state.effective_paths[:4])}",
                })

            fulfilled_eids: list[str] = []
            if normalized_requests:
                with suppress_unless_machine_fault():
                    fulfillment = fulfill_evidence_requests(
                        blind_core,
                        old_granted,
                        normalized_requests,
                        enable_one_hop_expansion=True,
                    )
                    for eid in fulfillment.extra_entities:
                        if (
                            LOGICAL_ID_RE.fullmatch(str(eid))
                            and not str(eid).startswith(TOOL_OBSERVATION_PREFIX)
                            and str(eid) not in fulfilled_eids
                        ):
                            fulfilled_eids.append(str(eid))
                    for f_item in fulfillment.fulfilled_items:
                        for cit in f_item.get("resolved_citations", ()):
                            c_eid = str(cit.get("entity_id") or "")
                            if (
                                LOGICAL_ID_RE.fullmatch(c_eid)
                                and not c_eid.startswith(TOOL_OBSERVATION_PREFIX)
                                and c_eid not in fulfilled_eids
                            ):
                                fulfilled_eids.append(c_eid)

            traced_neighbor_ids: list[str] = []
            raw_max = getattr(getattr(blind_raw_core, "limits", None), "max_results", 16)
            trace_limit = min(16, int(raw_max)) if isinstance(raw_max, int) and not isinstance(raw_max, bool) and raw_max >= 1 else 16
            for anchor_id in frontier[:8]:
                if len(traced_neighbor_ids) >= 24:
                    break
                with suppress_unless_machine_fault():
                    with retrieval_caller(job_id="job_inference_security_review", caller_kind="club_verifier_reanalysis", if_unset=True):
                        tr_resp = blind_core.trace(identity=anchor_id, depth=1, limit=trace_limit)
                    for row in (tr_resp.get("results") or ()) if isinstance(tr_resp, Mapping) else ():
                        if not isinstance(row, Mapping):
                            continue
                        for key in ("source_id", "target_id", "identity"):
                            nid = str(row.get(key) or "")
                            if (
                                LOGICAL_ID_RE.fullmatch(nid)
                                and not nid.startswith(TOOL_OBSERVATION_PREFIX)
                                and nid not in old_set
                                and nid not in traced_neighbor_ids
                            ):
                                traced_neighbor_ids.append(nid)
                                if len(traced_neighbor_ids) >= 24:
                                    break

            raw_candidate_new = [
                eid
                for eid in dict.fromkeys((
                    *(env.source.identities if env.source is not None else ()),
                    *extra_caller_ids, *fulfilled_eids, *traced_neighbor_ids,
                ))
                if eid not in old_set
                and LOGICAL_ID_RE.fullmatch(eid)
                and not eid.startswith(TOOL_OBSERVATION_PREFIX)
            ]

            clean_new_ids: list[str] = []
            new_valid_paths: list[str] = []
            if raw_candidate_new:
                cand_meta = lookup_sast_blind_entity_meta(
                    blind_raw_core,
                    raw_candidate_new,
                    cache=entity_meta_cache,
                    lock=entity_meta_lock,
                )
                existing_paths = set(state.effective_paths)
                for eid in raw_candidate_new:
                    m = cand_meta.get(eid) or {}
                    raw_p = m.get("path")
                    if raw_p is not None:
                        adm_p = _is_admissible_sast_blind_path(raw_p)
                        if adm_p is None:
                            continue
                        if adm_p not in existing_paths and adm_p not in new_valid_paths:
                            new_valid_paths.append(adm_p)
                    clean_new_ids.append(eid)

                # Also attach source_file entities for newly discovered caller files so inline excerpts cover them.
                find_limit = min(2, trace_limit)
                for new_p in new_valid_paths[:4]:
                    with suppress_unless_machine_fault():
                        with retrieval_caller(job_id="job_inference_security_review", caller_kind="club_verifier_reanalysis", if_unset=True):
                            sf_resp = blind_core.find(kind="source_file", path=new_p, indexes=("source",), limit=find_limit)
                        for sf_row in (sf_resp.get("results") or ()) if isinstance(sf_resp, Mapping) else ():
                            if isinstance(sf_row, Mapping):
                                sf_id = str(sf_row.get("identity") or "")
                                if (
                                    LOGICAL_ID_RE.fullmatch(sf_id)
                                    and not sf_id.startswith(TOOL_OBSERVATION_PREFIX)
                                    and sf_id not in old_set
                                    and sf_id not in clean_new_ids
                                ):
                                    clean_new_ids.append(sf_id)

            new_granted_entities = tuple(sorted({*old_granted, *clean_new_ids}))
            if env.source is None:
                nothing_new = new_granted_entities == old_granted
            else:
                # A further file, function or syntax node is no news to a verifier that can read all of the source.
                nothing_new = not (env.source.new or any(not _names_a_place(eid) for eid in clean_new_ids))
            if nothing_new:
                handle.record_transition(
                    "reanalysis_short_circuited_unchanged_scope",
                    prop.claim_id,
                    package_id=env.ticket.package_id,
                    bounce_index=env.ticket.bounce_index,
                )
                _settle_work(env.latest_work, handle)
                return

            v_meta = lookup_sast_blind_entity_meta(
                blind_raw_core,
                new_granted_entities,
                cache=entity_meta_cache,
                lock=entity_meta_lock,
            )
            merged_paths = tuple(dict.fromkeys((*state.effective_paths, *new_valid_paths)))
            slice_view, labelled_entities = _build_area_view(
                new_granted_entities,
                merged_paths,
                entity_meta=v_meta,
            )
            ver_excerpts = _claim_excerpts(
                prop, area_by_id.get(prop.area_id, {}), labelled_entities, v_meta, (*state.caller_ids, *extra_caller_ids),
            )
            merged_graph_scopes = state.effective_graph_scopes
            if "graph" in admitted_indexes and prop.graph_scopes:
                extra_scopes = _lookup_peer_graph_scopes(blind_raw_core, clean_new_ids, area_by_id, new_valid_paths)
                if extra_scopes:
                    merged_graph_scopes = tuple(sorted({*merged_graph_scopes, *extra_scopes}))

            merged_callers = tuple(dict.fromkeys((
                *state.caller_ids,
                *(cid_ent for cid_ent in extra_caller_ids if cid_ent in set(new_granted_entities)),
            )))
            merged_edges: list[Mapping[str, Any]] = list(state.caller_edges)
            for edge in extra_caller_edges:
                if edge not in merged_edges:
                    merged_edges.append(edge)

            next_state = _VerifierSliceState(
                idx=state.idx,
                prop=prop,
                round_index=env.ticket.bounce_index,
                area_paths=state.area_paths,
                effective_paths=merged_paths,
                effective_graph_scopes=merged_graph_scopes,
                caller_ids=merged_callers,
                caller_edges=tuple(merge_partial_caller_lists(merged_edges)),
                granted_entities=new_granted_entities,
                entity_meta=v_meta,
                slice_view=slice_view,
                labelled_entities=tuple(labelled_entities),
                ver_excerpts=tuple(ver_excerpts),
                peer_excerpts=state.peer_excerpts,
                prior_digests=state.prior_digests,
                prior_verifier_actors=state.prior_verifier_actors,
                context=state.context.with_source(env.source),
                seen=state.seen,
                rows=state.rows,
                before=state.before,
            )
            handle.record_transition(
                "reanalysis_scope_expanded",
                prop.claim_id,
                package_id=env.ticket.package_id,
                bounce_index=env.ticket.bounce_index,
            )
            _submit_verifiers(next_state, handle)

        if vetted:
            def _close_bridge_thread_pool() -> None:
                if hasattr(blind_raw_core, "_close_current_thread_pool"):
                    blind_raw_core._close_current_thread_pool()
                from appsec_review.retrieval.core import close_current_thread_retrieval_pools

                close_current_thread_retrieval_pools()

            def _wrapped_discovery(item: _PropositionSeedItem, h: PipelineHandle) -> None:
                try:
                    _on_discovery(item, h)
                finally:
                    _close_bridge_thread_pool()

            def _wrapped_verify_refute(item: _VerifierSliceState, h: PipelineHandle) -> None:
                try:
                    _on_verify_refute(item, h)
                finally:
                    _close_bridge_thread_pool()

            def _wrapped_reanalysis(item: _ReanalysisBounceEnvelope, h: PipelineHandle) -> None:
                try:
                    _on_reanalysis(item, h)
                finally:
                    _close_bridge_thread_pool()

            if getattr(getattr(settings, "teams", None), "review_teams", None) == AUTO:
                pool_size: dict[str, Any] = {"slots": model_slots}
            else:
                worker_count = max(1, min(len(vetted), verifier_workers))
                pool_size = {"analysis_workers": worker_count,
                             "judging_workers": worker_count * max(1, len(slots))}
            pipeline = CooperatingStagePipeline(
                **pool_size,
                on_discovery=_wrapped_discovery,
                on_verify_refute=_wrapped_verify_refute,
                on_reanalysis=_wrapped_reanalysis,
                spool=spool,
                name_prefix="club-verifier",
            )
            outages = OutageGate(settings.lanes.incomplete_gap_ratio, cancelled=lambda: pipeline.aborted,
                                 health=HealthCheck(infer, run_root, unit.job.run_id, "job_inference_security_review",
                                                    unit.job.attempt_id))
            seeds = [_PropositionSeedItem(idx=idx, prop=prop) for idx, prop in vetted]
            pipeline.run(
                seeds,
                spool_serializer=lambda s: {
                    "kind": "seed_proposition",
                    "idx": s.idx,
                    "proposition_id": s.prop.proposition_id,
                    "claim_id": s.prop.claim_id,
                },
            )
            record_unanswered(unit, outages.finish())
            for idx in sorted(settled_by_idx):
                w = settled_by_idx[idx]
                missing_meta_ids = [
                    r.entity_id
                    for r in w.relations
                    if r.entity_id not in w.entity_meta and not r.entity_id.startswith(TOOL_OBSERVATION_PREFIX)
                ]
                if missing_meta_ids:
                    extra_m = lookup_sast_blind_entity_meta(
                        blind_raw_core,
                        missing_meta_ids,
                        cache=entity_meta_cache,
                        lock=entity_meta_lock,
                    )
                    settled_by_idx[idx] = replace(w, entity_meta={**w.entity_meta, **extra_m})
    finally:
        blind_raw_core.close()

    verified_work = [settled_by_idx[idx] for idx in sorted(settled_by_idx)]
    preverify_gaps: list[str] = [unfinished_gap(scoring)] if scoring is not None else []
    unchallenged = None if blue_challenges_ref is None else not_challenged_gap(
        [prop for _idx, prop in vetted], blue_challenge_rows)
    preverify_gaps.extend(text for text in (unrated, left_out, unchallenged) if text is not None)
    for work in verified_work:
        for run in work.verifiers:
            if run.outcome.record.status is not CellStatus.SUCCEEDED:
                preverify_gaps.append(
                    f"independent_club_verifier:{work.prop.proposition_id}:{(run.row or {})['verifier']['name']}:"
                    f"{run.outcome.record.status.value}"
                )
        if not work.verifiers and work.outcome.record.status is not CellStatus.SUCCEEDED:
            preverify_gaps.append(
                f"independent_club_verifier:{work.prop.proposition_id}:{work.outcome.record.status.value}"
            )
    if club_summary.get("gap_ids"):
        preverify_gaps.append(
            f"independent_review_club: upstream producer reported {len(club_summary['gap_ids'])} coverage gap(s)"
        )

    preverified_doc: dict[str, Any] = {
        "schema": PREVERIFIED_CLUB_PROPOSITIONS_SCHEMA,
        "run_id": unit.job.run_id,
        "attempt_id": Path(unit.job.attempt_root).name,
        "accepted_manifest_sha256": scope.manifest_sha256,
        "sast_blind": True,
        "read_view_sha256": expected_read_view,
        "admitted_indexes": list(admitted_indexes),
        "all_board_entities": sorted(all_board_entities),
        "warrants_enabled": warrants_enabled,
        "club_handoff": dict(club_handoff_ref),
        "club_summary": {
            "path": str(club_summary_ref["path"]),
            "sha256": str(club_summary_ref["sha256"]),
        },
        "club_artifacts": {
            key: (
                dict(blue_challenges_ref)
                if key == "blue_challenges" and blue_challenges_ref is not None
                else {"path": str(club_summary[key]["path"]), "sha256": str(club_summary[key]["sha256"])}
            )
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
        "embedded_blue_challenges": {
            "available": blue_challenges_ref is not None,
            **({"artifact": dict(blue_challenges_ref)} if blue_challenges_ref is not None else {}),
            "count": len(blue_challenge_rows),
            "attempt_ids": sorted(blue_attempt_ids),
            "by_disposition": dict(blue_dispositions),
            "challenges": list(blue_challenge_rows),
        },
        "items": [_work_to_preverified_item(run_root, work) for work in verified_work],
        "set_aside": set_aside,
        "gaps": preverify_gaps,
        **({"ratings_asked_again": asked_again} if asked_again else {}),
        **({"accepted_risk_propositions": accepted_risks} if accepted_risks else {}),
    }
    preverified_path = out_dir / "preverified-propositions.json"
    atomic_json(preverified_path, preverified_doc)
    from appsec_review.reporting.live_issue_trackers import safe_refresh_run_issue_trackers

    safe_refresh_run_issue_trackers(
        run_root,
        repository_root=repository_root,
        stage_hint="isr.club_verification",
        risk_exceptions=review_tracker_exceptions(unit),
    )
    return {
        "enabled": True,
        "preverified": _bound_artifact_ref(run_root, preverified_path),
        "propositions_total": len(propositions),
        "not_vetted": len(set_aside),
        **_why_not_vetted(set_aside),
        "gaps": preverify_gaps,
        "terminal_status": "COMPLETED_WITH_GAPS" if preverify_gaps else "SUCCEEDED",
    }


def _why_not_vetted(rows: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    """How many of the propositions that no verifier saw had passed the issue gate, by what kept them from it."""
    found = Counter(str(row["outcome"]) for row in rows)
    return {name: found[name] for name in QUEUE_LABELS if found[name]}


def _places(rows: Iterable[Mapping[str, Any]]) -> int:
    return count_places((str(row["proposition_id"]), row.get("same_place_as") or ()) for row in rows)


def _lane_claims_at_place(
    row: Mapping[str, Any], claim_ids: Mapping[str, str], lanes_claims: Mapping[str, LaneClaim],
) -> dict[str, Any]:
    """The lanes' claims about the place of this statement that say something else about it.

    The statement stays a finding of its own. Its readers have to see that both are about one place. ``claim_ids`` has the
    claim id that the club gave each proposition: one place has one, which only one of its statements keeps.
    """
    at_place = {claim_ids.get(str(name)) for name in (row["proposition_id"], *(row.get("same_place_as") or ()))}
    found = [
        {"claim_id": claim_id, "lanes": list(lanes_claims[claim_id].lanes)}
        for claim_id in sorted(filter(None, at_place - {row["claim_id"]})) if claim_id in lanes_claims
    ]
    return {"same_place_lane_claims": found} if found else {}


def _under_claim_id(item: Mapping[str, Any], claim_id: str) -> Mapping[str, Any]:
    """A verified proposition, the same but for its claim id. No verifier saw that id, so what they said still holds."""
    old = item["claim"]["claim_id"]
    if claim_id == old:
        return item

    def renamed(name: str, key: str) -> list[dict[str, Any]]:
        return [{**row, key: claim_id} if row[key] == old else dict(row) for row in item.get(name, ())]

    gap = item.get("verifier_worker_gap")
    return {
        **item,
        "proposition": {**item["proposition"], "claim_id": claim_id},
        "claim": {**item["claim"], "claim_id": claim_id},
        "relations": renamed("relations", "claim_id"),
        **{name: renamed(name, "subject_id") for name in ("rel_gaps", "outcome_gaps", "ind_gaps")},
        "verifier_worker_gap": None if gap is None else {**gap, **({"subject_id": claim_id} if gap["subject_id"] == old else {})},
        "claim_warrants": {
            name: warrant_json(bind_warrant_claim_id(warrant_from_json(row), claim_id))
            for name, row in dict(item.get("claim_warrants") or {}).items()
        },
    }


def finalize_independent_club_verification(
    *,
    unit: UnitContext,
    scope: AcceptedScope,
    settings: InferenceSecurityReviewSettings,
    repository_root: Path,
    schemas: SchemaSet,
    projection: Projection,
    preverified_doc: Mapping[str, Any] | None = None,
) -> IndependentClubVerificationResult | None:
    """Finalize R5 adjudication, novelty filtering against ``projection``, and downstream promotion."""
    del repository_root
    run_root = Path(unit.job.run_root).resolve()
    out_dir = unit.job.output_dir(INDEPENDENT_CLUB_VERIFICATION).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    if preverified_doc is None:
        unit_outputs = getattr(unit, "outputs", None)
        if isinstance(unit_outputs, Mapping) and "club_verification.verify_propositions" in unit_outputs:
            cv_out = unit_outputs["club_verification.verify_propositions"]
            if not isinstance(cv_out, Mapping) or not cv_out.get("enabled"):
                return None
            preverified_doc = read_bound_json(run_root, cv_out["preverified"])
        else:
            fallback_path = out_dir / "preverified-propositions.json"
            if not fallback_path.is_file():
                return None
            preverified_doc = json.loads(fallback_path.read_text(encoding="utf-8"))

    if (
        not isinstance(preverified_doc, Mapping)
        or preverified_doc.get("schema") != PREVERIFIED_CLUB_PROPOSITIONS_SCHEMA
        or preverified_doc.get("run_id") != unit.job.run_id
        or preverified_doc.get("accepted_manifest_sha256") != scope.manifest_sha256
        or preverified_doc.get("sast_blind") is not True
    ):
        raise IntegrityError("preverified club propositions artifact failed schema, manifest, or SAST-blind check")

    expected_read_view = str(preverified_doc["read_view_sha256"])
    admitted_indexes = tuple(str(idx) for idx in preverified_doc.get("admitted_indexes", ()))
    all_board_entities = {
        str(eid)
        for eid in preverified_doc.get("all_board_entities", ())
        if LOGICAL_ID_RE.fullmatch(str(eid)) and not str(eid).startswith(TOOL_OBSERVATION_PREFIX)
    }
    warrants_enabled = bool(
        preverified_doc.get(
            "warrants_enabled",
            bool(getattr(getattr(settings, "warrant_policy", None), "enabled", False)),
        )
    )
    club_handoff_ref = dict(preverified_doc["club_handoff"])
    club_summary_ref = dict(preverified_doc["club_summary"])
    club_artifacts = {
        str(k): {"path": str(v["path"]), "sha256": str(v["sha256"])}
        for k, v in dict(preverified_doc["club_artifacts"]).items()
    }
    raw_emb_blue = preverified_doc.get("embedded_blue_challenges")
    if isinstance(raw_emb_blue, Mapping):
        embedded_blue_summary: dict[str, Any] = {
            "available": bool(raw_emb_blue.get("available")),
            **(
                {
                    "artifact": {
                        "path": str(raw_emb_blue["artifact"]["path"]),
                        "sha256": str(raw_emb_blue["artifact"]["sha256"]),
                    }
                }
                if isinstance(raw_emb_blue.get("artifact"), Mapping)
                and {"path", "sha256"} <= set(raw_emb_blue["artifact"])
                else {}
            ),
            "count": int(raw_emb_blue.get("count", 0)),
            "attempt_ids": [str(a) for a in raw_emb_blue.get("attempt_ids", ())],
            "by_disposition": {
                str(k): int(v) for k, v in dict(raw_emb_blue.get("by_disposition") or {}).items()
            },
            "challenges": [
                dict(ch) for ch in raw_emb_blue.get("challenges", ()) if isinstance(ch, Mapping)
            ],
        }
    else:
        fb_ref, fb_rows, fb_att_ids, fb_disp = _load_embedded_blue_challenges(
            run_root,
            {"blue_challenges": club_artifacts["blue_challenges"]}
            if "blue_challenges" in club_artifacts
            else {},
        )
        embedded_blue_summary = {
            "available": fb_ref is not None,
            **({"artifact": dict(fb_ref)} if fb_ref is not None else {}),
            "count": len(fb_rows),
            "attempt_ids": sorted(fb_att_ids),
            "by_disposition": dict(fb_disp),
            "challenges": list(fb_rows),
        }
    blue_challenges_by_prop: dict[str, list[dict[str, Any]]] = {}
    for ch_row in embedded_blue_summary.get("challenges", ()):
        if isinstance(ch_row, Mapping) and isinstance(ch_row.get("proposition_id"), str):
            blue_challenges_by_prop.setdefault(ch_row["proposition_id"], []).append(dict(ch_row))
    bridge_gaps = [str(g) for g in preverified_doc.get("gaps", ())]
    ordered_items = sorted(preverified_doc.get("items", ()), key=lambda item: int(item["idx"]))

    from appsec_review.review.references import load_cwe_reference
    from appsec_review.review.scoring import UNAVAILABLE_CATALOG, ImpactCatalog
    from appsec_review.review.scoring.evidence_source import AcceptedEvidenceSource

    try:
        club_cwe_catalog = ImpactCatalog.from_reference(load_cwe_reference(run_root))
    except Exception as exc:  # noqa: BLE001
        raise_machine_fault(exc)
        club_cwe_catalog = UNAVAILABLE_CATALOG

    club_score_core: RetrievalCore | None = None
    club_evidence_source: AcceptedEvidenceSource | None = None
    scope_manifest_path = getattr(scope, "manifest_path", None)
    scope_run_id = getattr(scope, "run_id", None)
    if (
        ordered_items
        and isinstance(scope_manifest_path, Path)
        and scope_manifest_path.is_file()
        and isinstance(scope_run_id, str)
    ):
        with suppress_unless_machine_fault():
            club_score_core = RetrievalCore(
                run_root.parent,
                scope_run_id,
                manifest_sha256=scope.manifest_sha256,
                manifest_path=scope_manifest_path,
                limits=RetrievalLimits(timeout_ms=10_000),
            )
            club_evidence_source = AcceptedEvidenceSource(club_score_core, scope)

    not_vetted_rows = [dict(row) for row in preverified_doc.get("set_aside", ())]
    claim_ids_by_proposition = {
        str(row["proposition_id"]): str(row["claim_id"])
        for row in (*(item["proposition"] for item in ordered_items), *not_vetted_rows)
    }
    # The club can't know what the lanes say about the same place, so its statements get their final claim ids here.
    lanes_claims = lane_claims(unit.job.attempt_root, projection.claims)
    own_id = ids_beside_lanes({claim_id: item.statement for claim_id, item in lanes_claims.items()})
    ordered_items = [
        _under_claim_id(item, own_id(str(item["claim"]["claim_id"]), str(item["proposition"]["neutral_predicate"])))
        for item in ordered_items
    ]
    for row in not_vetted_rows:
        if row.get("statement"):
            row["claim_id"] = own_id(str(row["claim_id"]), str(row["statement"]))
        row.update(_lane_claims_at_place(row, claim_ids_by_proposition, lanes_claims))
    stands_for = claims_it_stands_for(not_vetted_rows)
    verifier_slots = panel_slots(settings)
    seen_club_claim_ids: set[str] = set()
    promoted_claim_ids: set[str] = set()
    proposition_records: list[dict[str, Any]] = []
    promoted_items: list[dict[str, Any]] = []
    promoted_poc_entries: list[dict[str, Any]] = []
    state_counts: Counter[str] = Counter()
    verifier_decisions: Counter[str] = Counter()
    objections = 0
    independent_count = 0
    disputed_verified_count = 0

    try:
      for raw_item in ordered_items:
          prop = _parse_proposition(raw_item["proposition"])
          claim = claim_from_json(raw_item["claim"])
          area_paths = tuple(str(p) for p in raw_item.get("area_paths", ()))
          caller_ids = tuple(str(c) for c in raw_item.get("caller_ids", ()))
          granted_entities = tuple(str(e) for e in raw_item.get("granted_entities", ()))
          v_meta = {str(k): dict(v) for k, v in dict(raw_item.get("entity_meta") or {}).items()}
          relations = [relation_from_json(r) for r in raw_item.get("relations", ())]
          rel_gaps = [gap_from_json(g) for g in raw_item.get("rel_gaps", ())]
          outcome_gaps = [gap_from_json(g) for g in raw_item.get("outcome_gaps", ())]
          ind_gaps = [gap_from_json(g) for g in raw_item.get("ind_gaps", ())]
          claim_warrants = {
              str(k): warrant_from_json(v)
              for k, v in dict(raw_item.get("claim_warrants") or {}).items()
          }
          verifier_worker_gap = (
              None
              if raw_item.get("verifier_worker_gap") is None
              else gap_from_json(raw_item["verifier_worker_gap"])
          )
          request_check_ref = (
              None
              if raw_item.get("request_check_ref") is None
              else {str(k): str(v) for k, v in dict(raw_item["request_check_ref"]).items()}
          )
          receipt_ref = (
              None
              if raw_item.get("verifier_receipt_ref") is None
              else {str(k): str(v) for k, v in dict(raw_item["verifier_receipt_ref"]).items()}
          )
          independent = bool(raw_item["verifier_independent"])
          cid = str(raw_item["verifier_cell_id"])
          verifier_status = str(raw_item["verifier_status"])
          v_model_distinct = bool(raw_item["v_model_distinct"])
          v_provider_distinct = bool(raw_item["v_provider_distinct"])
          bounces_executed = int(raw_item.get("bounces_executed", 0))
          verifier_rows = [dict(row) for row in raw_item.get("verifiers", ())]
          if verifier_rows and not verifier_slots:
              raise IntegrityError("club propositions were verified by several verifiers, but one is configured")

          if prop.disputed_by_embedded_blue:
              disputed_verified_count += 1
          if independent:
              independent_count += 1

          scope_entities = set(granted_entities) | all_board_entities
          adj = adjudicate(
              claim,
              relations,
              verifier_independent=independent,
              scope_entities=scope_entities,
              existing_claim_ids=seen_club_claim_ids,
              verifier_gap=verifier_worker_gap,
              round=bounces_executed,
              warrants=list(claim_warrants.values()) if warrants_enabled else None,
              warrant_policy_enabled=warrants_enabled,
              verifier_panel=VerifierPanel.from_rows(verifier_slots, verifier_rows),
              verifier_facts=VerifierFacts.from_rows(
                  verifier_slots, verifier_rows or raw_item.get("sole_verifier_rows", ())),
          )
          limits = {name: dict(value) for name in ("verifier_objection", "checks_elsewhere")
                    if (value := getattr(adj, name)) is not None}
          objections += "verifier_objection" in limits
          if adj.verifier_panel is not None:
              v_model_distinct = bool(adj.verifier_panel["distinct_from_finders"])
              verifier_decisions[str(adj.verifier_panel["outcome"])] += 1
          seen_club_claim_ids.add(claim.claim_id)
          state_counts[adj.state.value] += 1

          existing_view = projection.claims.get(claim.claim_id)
          overlapping_lanes = (
              sorted({lane.value for lane in (existing_view.origin_lanes or (existing_view.claim.lane,))})
              if existing_view is not None
              else []
          )
          lane_claims_at_place = _lane_claims_at_place(raw_item["proposition"], claim_ids_by_proposition, lanes_claims)
          same_claims = {"stands_for": stands_for[prop.proposition_id]} if prop.proposition_id in stands_for else {}

          prop_gaps = [gap_json(g) for g in (*outcome_gaps, *rel_gaps, *ind_gaps, *adj.gaps)]
          predicates_json = [
              {
                  "predicate": ps.predicate.value,
                  "required": ps.required,
                  "outcome": ps.outcome.value,
                  "supporting": list(ps.supporting),
                  "contradicting": list(ps.contradicting),
              }
              for ps in adj.predicates
          ]

          synthesized: SynthesizedPromotedClubFinding | None = None
          if (
              adj.state in {ClaimState.CONFIRMED, ClaimState.SUPPORTED}
              and not overlapping_lanes
              and claim.claim_id not in promoted_claim_ids
          ):
              with retrieval_caller(job_id="job_inference_security_review", caller_kind="club_claim_scoring", if_unset=True):
                  synthesized = synthesize_promoted_club_finding(
                      run_root=run_root,
                      out_dir=out_dir,
                      run_id=unit.job.run_id,
                      manifest_sha256=scope.manifest_sha256,
                      ledger_head_sha256=projection.head,
                      proposition=prop,
                      claim=claim,
                      adjudication_id=adj.adjudication_id,
                      state=adj.state,
                      deciding_row=adj.deciding_row.value,
                      counted_relation_ids=adj.counted_relation_ids,
                      relations=relations,
                      predicates=predicates_json,
                      verifier_cell_id=cid,
                      verifier_independent=independent,
                      provider_distinct=v_provider_distinct,
                      verifier_model_distinct=v_model_distinct,
                      gap_ids=adj.gap_ids,
                      granted_entities=granted_entities,
                      locator_paths=area_paths,
                      admitted_indexes=admitted_indexes,
                      caller_ids=caller_ids,
                      entity_meta=v_meta,
                      core=None,
                      schemas=schemas,
                      ship_block_settings=settings.ship_block,
                      require_distinct_model=bool(settings.verification.require_distinct_model_for_ship_blocking),
                      policy_sha256=adj.policy_sha256,
                      scoring_settings=getattr(settings, "scoring", None),
                      cwe_catalog=club_cwe_catalog,
                      evidence=club_evidence_source,
                      warrants=list(claim_warrants.values()) if warrants_enabled else None,
                      verifier_panel=adj.verifier_panel,
                  )
              if synthesized is not None:
                  promoted_claim_ids.add(claim.claim_id)
                  promoted_items.append({
                      "proposition_id": synthesized.proposition_id,
                      "claim_id": synthesized.claim_id,
                      "package_id": synthesized.package_id,
                      "finding_package_id": synthesized.finding_package_id,
                      "cohort": COHORT_ID,
                      "state": synthesized.state,
                      "deciding_row": adj.deciding_row.value,
                      "weakness_cwe": prop.cwe_id,
                      "security_predicate": prop.security_predicate.value,
                      "statement": prop.neutral_predicate,
                      "severity": synthesized.finding_projection.get("severity"),
                      "technical_severity": synthesized.finding_projection.get("technical_severity"),
                      "severity_floor": synthesized.finding_projection.get("severity_floor"),
                      "affected_entities": list(prop.affected_entities),
                      "verifier_independent": independent,
                      "package": synthesized.package_ref,
                      "finding_package": synthesized.finding_ref,
                      "relations": synthesized.relations_ref,
                      "score_packages": list(synthesized.score_refs),
                      **lane_claims_at_place,
                      **same_claims,
                  })
                  promoted_poc_entries.append(synthesized.poc_candidate_entry)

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
              "statement": prop.neutral_predicate,
              "same_place_as": list(prop.same_place_as),
              **lane_claims_at_place,
              **same_claims,
              "disputed_by_embedded_blue": prop.disputed_by_embedded_blue,
              "blue_disposition": None if prop.blue_disposition is None else prop.blue_disposition.value,
              "embedded_blue_challenges": list(blue_challenges_by_prop.get(prop.proposition_id, ())),
              "verifier_cell_id": cid,
              "verifier_status": verifier_status,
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
                      "shard_id": r.shard_id,
                      "content_sha256": r.content_sha256,
                      "admissibility": r.admissibility.value,
                      "complete": r.complete,
                      "locator": r.locator,
                      **(
                          {
                              "producing_cell_id": r.producing_cell_id,
                              "retrieval_receipt_sha256": r.retrieval_receipt_sha256,
                          }
                          if verifier_slots
                          else {}
                      ),
                  }
                  for r in relations
              ],
              "predicates": predicates_json,
              "already_in_claim_ledger": existing_view is not None,
              "overlapping_lanes": overlapping_lanes,
              "promoted_finding_package_id": None if synthesized is None else synthesized.finding_package_id,
              "promoted_package_id": None if synthesized is None else synthesized.package_id,
              "gap_ids": list(adj.gap_ids),
              "gaps": prop_gaps,
              **(
                  {"statement": prop.neutral_predicate, "verifier_panel": dict(adj.verifier_panel),
                   "verifiers": verifier_rows}
                  if adj.verifier_panel is not None
                  else {}
              ),
              **limits,
          })
    finally:
        if club_score_core is not None:
            club_score_core.close()

    claims_by_state = {st.value: int(state_counts.get(st.value, 0)) for st in ClaimState}
    counts = {
        "propositions_total": len(proposition_records) + len(not_vetted_rows),
        "not_vetted": len(not_vetted_rows),
        **_why_not_vetted(not_vetted_rows),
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
        "promoted_findings": len(promoted_items),
        "promoted_poc_candidates": len(promoted_poc_entries),
        **({"verifier_decisions": dict(sorted(verifier_decisions.items()))} if verifier_slots else {}),
        **({"verifier_objections": objections} if objections else {}),
        # The counts above are statements. Several can be about one place and weakness type.
        "places_total": _places([*proposition_records, *not_vetted_rows]),
        "places_evaluated": _places(proposition_records),
        "places_confirmed": _places(
            rec for rec in proposition_records if rec["state"] == ClaimState.CONFIRMED.value),
        "places_supported": _places(
            rec for rec in proposition_records if rec["state"] == ClaimState.SUPPORTED.value),
        "places_shared_with_lanes": _places(
            rec for rec in proposition_records if rec["already_in_claim_ledger"] or rec.get("same_place_lane_claims")),
    }

    ordered_promoted_items = sorted(promoted_items, key=lambda item: str(item["claim_id"]))
    ordered_poc_entries = sorted(promoted_poc_entries, key=lambda entry: str(entry["claim_id"]))
    promoted_manifest_doc = {
        "schema": PROMOTED_CLUB_DOWNSTREAM_SCHEMA,
        "run_id": unit.job.run_id,
        "attempt_id": Path(unit.job.attempt_root).name,
        "accepted_manifest_sha256": scope.manifest_sha256,
        "ledger_head_sha256": projection.head,
        "cohort": COHORT_ID,
        "sast_blind": True,
        "counts": {
            "promoted_total": len(ordered_promoted_items),
            "confirmed": sum(1 for item in ordered_promoted_items if item["state"] == ClaimState.CONFIRMED.value),
            "supported": sum(1 for item in ordered_promoted_items if item["state"] == ClaimState.SUPPORTED.value),
            "poc_candidates": len(ordered_poc_entries),
        },
        "items": ordered_promoted_items,
        "poc_candidates": ordered_poc_entries,
    }
    promoted_manifest_path = out_dir / "promoted" / "promoted-downstream.json"
    atomic_json(promoted_manifest_path, promoted_manifest_doc)
    promoted_manifest_ref = _bound_sidecar_ref(run_root, promoted_manifest_path)

    report_doc = {
        "schema": INDEPENDENT_CLUB_VERIFICATION_SCHEMA,
        "run_id": unit.job.run_id,
        "attempt_id": Path(unit.job.attempt_root).name,
        "accepted_manifest_sha256": scope.manifest_sha256,
        "ledger_head_sha256": projection.head,
        "cohort": COHORT_ID,
        "sast_blind": True,
        "read_view_sha256": expected_read_view,
        "club_handoff": club_handoff_ref,
        "club_summary": club_summary_ref,
        "club_artifacts": club_artifacts,
        "embedded_blue_challenges": embedded_blue_summary,
        "claims_by_state": claims_by_state,
        "counts": counts,
        "propositions": proposition_records,
        "not_vetted": not_vetted_rows,
        "promoted_downstream": promoted_manifest_ref,
        "promoted_findings": [
            {
                "proposition_id": item["proposition_id"],
                "claim_id": item["claim_id"],
                "package_id": item["package_id"],
                "finding_package_id": item["finding_package_id"],
                "state": item["state"],
                "package": item["package"],
                "finding_package": item["finding_package"],
                "relations": item["relations"],
            }
            for item in ordered_promoted_items
        ],
        "promoted_poc_candidates": ordered_poc_entries,
        "gaps": bridge_gaps,
        **{name: preverified_doc[name] for name in ("ratings_asked_again",) if name in preverified_doc},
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
        promoted_downstream_ref=promoted_manifest_ref,
    )


def verify_independent_club_propositions(
    *,
    unit: UnitContext,
    scope: AcceptedScope,
    settings: InferenceSecurityReviewSettings,
    repository_root: Path,
    infer: Callable[..., ModelResult],
    schemas: SchemaSet,
    projection: Projection,
    issue_gate: IssueGate | None = None,
    open_sources: Callable[[], tuple[Any, Callable[[], None]]] | None = None,
) -> IndependentClubVerificationResult | None:
    """Verify and adjudicate upstream ``job_independent_review_club`` propositions when supplied."""
    preverified_out = preverify_independent_club_propositions(
        unit=unit,
        scope=scope,
        settings=settings,
        repository_root=repository_root,
        infer=infer,
        schemas=schemas,
        issue_gate=issue_gate,
        open_sources=open_sources,
    )
    if preverified_out is None or not preverified_out.get("enabled"):
        return None
    run_root = Path(unit.job.run_root).resolve()
    preverified_doc = read_bound_json(run_root, preverified_out["preverified"])
    return finalize_independent_club_verification(
        unit=unit,
        scope=scope,
        settings=settings,
        repository_root=repository_root,
        schemas=schemas,
        projection=projection,
        preverified_doc=preverified_doc,
    )


__all__ = [
    "CLUB_VERIFIER_200K_TRANSCRIPT_BYTES",
    "CLUB_VERIFIER_LARGE_TRANSCRIPT_BYTES",
    "FINDING_PACKAGE_SCHEMA",
    "INDEPENDENT_CLUB_VERIFICATION_SCHEMA",
    "PREVERIFIED_CLUB_PROPOSITIONS_SCHEMA",
    "PROMOTED_CLUB_DOWNSTREAM_SCHEMA",
    "PROMOTED_CLUB_RELATIONS_SCHEMA",
    "PROMOTED_REVIEW_PACKAGE_SCHEMA",
    "IndependentClubVerificationResult",
    "PromotedClubFindings",
    "SynthesizedPromotedClubFinding",
    "club_verifier_transcript_budget",
    "finalize_independent_club_verification",
    "load_promoted_club_findings",
    "lookup_sast_blind_caller_entities",
    "lookup_sast_blind_dfd_peer_entities",
    "preverify_independent_club_propositions",
    "synthesize_promoted_club_finding",
    "verify_independent_club_propositions",
]
