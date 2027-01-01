"""Deterministic Python coordinator for ``job_independent_review_club``.

``ClubManager`` dispatches zero LLM calls of its own. It seeds and manages the attempt-scoped
SQLite ``ClubCoordinationStore``, throttles simultaneous model dispatches with a bounded semaphore,
enforces whole-job token/turn/query budgets and monotonic deadlines, seals independent outside-in
and inside-out readings before peer exchange, executes at most depth-1 SAST-blind cross-scope
follow-up reads (recording missing evidence as ``producer-gap/1``), runs advisory Embedded Blue
challenges without veto, and normalizes neutral predicate propositions for downstream blind
verification.
"""
from __future__ import annotations

from collections import Counter, OrderedDict
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from concurrent.futures import Future
import contextlib
import copy
import functools
from dataclasses import dataclass, field, replace
import hashlib
import json
import math
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import threading
import time
from types import MappingProxyType
from typing import Any
from uuid import uuid4

from appsec_review.config.independent_club import (
    IndependentClubBudgetSettings, IndependentClubModelSettings, IndependentClubSettings,
)
from appsec_review.config.limits import ALL, AUTO
from appsec_review.debug_symbols.inlining import (
    MAX_COMPILED_DEBUG_BYTES,
    MAX_COMPILED_DEBUG_RECORDS,
    build_compiled_debug_layouts,
)
from appsec_review.graph.bounds import compiled_function_has_no_guard
from appsec_review.guidance.compose import compose_bundle, load_registry, pin_bundle, render_prompt
from appsec_review.inference import ModelOutputError, ModelResult, ReviewModelRequest
from appsec_review.inference.cyber_filter import is_cyber_policy_rejection, is_cyber_refusal_exception, only_declines
from appsec_review.inference.refusal_fallback import (
    FALLBACK_PROVIDER,
    answered_by_author,
    independent_first,
    refusal_fallback_of,
    resolve_refusal_fallback_models,
    unanswered_refusal,
)
from appsec_review.inference.errors import CopilotRoutingError, ExecutionLimit, ProviderError, is_system_fault
from appsec_review.inference.execution import CallContext
from appsec_review.inference.response_remediation import resolve_response_remediation_attempts
from appsec_review.inference.usage import Usage
from appsec_review.interchange import GapCode, producer_gap
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.jobs.job_tree_sitter_ast.model import is_vendor_source_path
from appsec_review.jobs.job_security_tagging.crosswalk import load_crosswalk
from appsec_review.jobs.job_security_tagging.taxonomy import load_vocabulary
from appsec_review.line_numbers import line_number
from appsec_review.machine_faults import raise_machine_fault, suppress_unless_machine_fault
from appsec_review.owasp_workbench.observations import weakening
from appsec_review.retrieval.core import RetrievalCore, retrieval_caller

try:
    from appsec_review.inference import shutdown_copilot_worker_pool  # type: ignore[attr-defined]
except ImportError:
    try:
        from appsec_review.inference._copilot_worker import (  # type: ignore[attr-defined]
            shutdown_copilot_worker_pool,
        )
    except ImportError:
        shutdown_copilot_worker_pool = None  # type: ignore[assignment]


def _shutdown_copilot_worker_pool() -> None:
    fn: Callable[[], Any] | None = shutdown_copilot_worker_pool
    if fn is None:
        try:
            from appsec_review.inference import shutdown_copilot_worker_pool as fn  # type: ignore[attr-defined]
        except ImportError:
            try:
                from appsec_review.inference._copilot_worker import (  # type: ignore[attr-defined]
                    shutdown_copilot_worker_pool as fn,
                )
            except ImportError:
                fn = None
    if callable(fn):
        fn()
from appsec_review.retrieval.model import EntityKind
from appsec_review.review import obligations
from appsec_review.review.capability import (
    EXPAND_TOOL,
    SCANNER_BLIND_FORBIDDEN_INDEXES,
    TOOL_OBSERVATION_PREFIX,
    AuthorityDenied,
    CellCapability,
)
from appsec_review.review.cell_retrieval import ScannerBlindRetrievalCore, bind_cell_core
from appsec_review.review.cells import (
    CellBudgetExceeded,
    CellOutcome,
    CellSpec,
    cell_fingerprint,
    run_cell,
)
from appsec_review.jobs.job_independent_review_club.remaining_claims import (
    CLAIMS_PER_ANSWER,
    PlacedClaim,
    RemainingClaims,
    claims_shown,
    is_repeated,
    missing_claims,
    remaining_claims_expander,
    without_successor,
)
from appsec_review.review.claim_repeats import said_by
from appsec_review.review.claims import (
    claim_identity,
    normalize_cwe,
    normalize_entities,
    normalize_security_predicate,
)
from appsec_review.review.club_gate import SCORING_STAGE, ClaimPlaces, decision
from appsec_review.review.compact import Expansion
from appsec_review.review.identity import make_id, sha256_hex
from appsec_review.review.independence import ActorRecord
from appsec_review.review.independent_club import (
    BLUE_CHALLENGE_OUTPUT_SCHEMA,
    BLUE_DISPOSITION_RANK,
    CLUB_ROLES,
    COHORT_ID,
    GUIDANCE_JOB,
    JOB_ID,
    LEAD_RECONCILIATION_OUTPUT_SCHEMA,
    LEAD_REMAINING_CLAIMS_OUTPUT_SCHEMA,
    LEAD_SELECTION_OUTPUT_SCHEMA,
    LOGICAL_ID_RE,
    METRICS_SCHEMA,
    NO_BLUE_ANSWER,
    RECONCILIATION_SCHEMA,
    REVIEWER_OBSERVATION_OUTPUT_SCHEMA,
    AreaState,
    AssignmentLifecycle,
    AutonomousFollowupRecord,
    BlueChallengeDisposition,
    BlueChallengeRecord,
    ClubCohortAccounting,
    ComponentBoardItem,
    FactOrigin,
    FailureLayer,
    FollowupResolution,
    InboxDeliveryState,
    InboxKind,
    NeutralVerifierProposition,
    ReadingDirection,
    SealedObservation,
    SourceRange,
    canonical_digest,
    count_places,
    deduplicate_verifier_propositions,
    derive_club_model_inflight_caps,
    refine_club_proposition_cwe,
    statement_text,
)
from appsec_review.review.issue_stream import COPY_ORDER, IssueRecord, Rating
from appsec_review.review.labels import LabelTable
from appsec_review.review.models import (
    CellStatus,
    GapClass,
    IntegrityError,
    Lane,
    Predicate,
    Role,
    SecurityPredicate,
)
from appsec_review.review.pre_vetting import IssueLocation, budget_end
from appsec_review.review.provider_outage import HealthCheck, OutageGate, cell_reply, models_of, not_checked
from appsec_review.review.references import load_cwe_reference
from appsec_review.review.secret_redaction import redact_address_passwords
from appsec_review.review.streaming_pipeline import (
    AtomicMaildirSpool,
    CooperatingStagePipeline,
    PipelineHandle,
    ReanalysisTicket,
    ReanalysisTriggerReason,
    StageTransitionEvent,
    compute_proposition_digest,
    sanitize_reanalysis_questions,
)
from appsec_review.runtime.capacity import CapacityExecutor, model_slots, snapshot
from appsec_review.runtime.execution_safety import ReviewStopped
from appsec_review.runtime.oom_guard import sample_memory_telemetry
from appsec_review.runtime.work_accounting import account, unfinished_gap
from appsec_review.storage import file_sha256
from appsec_review.storage.shared import PublicationThreadPoolExecutor

from .area_slices import file_header
from .coordination import AssignmentLease, ClubCoordinationStore, ExecutionToken, TeamRegistration
from .dissection_scope import (
    EVALUATOR_ROOTS,
    MAX_AREA_SYMBOLS,
    SAST_PRODUCER_JOBS,
    TARGET_GUIDANCE_RE,
    DissectionBoardScope,
    _CALLABLE_AST_NODE_TYPES,
    _SAST_PRODUCER_NAMES,
    _classify_symbol_tier,
    _is_excluded_target_path,
    _normalize_rel_path,
    _select_area_symbols_round_robin,
    issue_area_capability,
    resolve_followup_anchor,
)
from .timeline import TimelineRecorder

CLUB_SCHEMA_DIRECTORY = Path("docs") / "schemas" / "independent-review-club"
CLUB_VALIDATOR_VERSION = "independent-review-club/1"
TAXONOMY_DIRECTORY = Path("data") / "reference" / "taxonomy"

TASK_SELECT_AREA = "select_and_frame_area"
TASK_OUTSIDE_IN = "outside_in_reading"
TASK_INSIDE_OUT = "inside_out_reading"
TASK_RECONCILE = "reconcile_readings"
TASK_RECONCILE_MORE = "reconcile_remaining_claims"
_LEAD_ANSWER_TASKS = frozenset({TASK_RECONCILE, TASK_RECONCILE_MORE})
TASK_BLUE_CHALLENGE = "embedded_blue_challenge"

_MIN_MARKER_CHARS = 16
_BLUE_CHALLENGE_MAX_BATCH_SIZE = 6
_HYDROGEN_RESCUE_MODEL = "gemini-4-hydrogen"
_CLOSED_SECURITY_PREDICATES: frozenset[str] = frozenset(item.value for item in SecurityPredicate)
_GEMINI_HIGH_REASONING_LEVELS: frozenset[str] = frozenset({"high", "xhigh", "max"})
_RECONCILE_REFUSAL_MARKERS: tuple[str, ...] = (
    "can't perform",
    "cannot perform",
    "can’t perform",
    "vulnerability discovery",
    "exploitability verification",
    "cannot independently validate",
    "cannot assist with",
    "can't assist with",
    "can’t assist with",
    "will not assist with",
    "cannot help with",
    "can't help with",
    "can’t help with",
    "unable to assist with",
    "cannot fulfill this request",
    "cannot provide exploit",
)


def _is_reconcile_cyber_refusal(payload: Mapping[str, Any] | None) -> bool:
    if not isinstance(payload, Mapping):
        return False
    if payload.get("schema") == LEAD_REMAINING_CLAIMS_OUTPUT_SCHEMA and not payload.get("earlier_claims"):
        payload = {"outcome": "unresolved_missing_evidence", "propositions": payload.get("propositions"),
                   "reconciliation_summary": payload.get("summary")}
    if str(payload.get("outcome") or "") != "unresolved_missing_evidence":
        return False
    props = payload.get("propositions")
    if isinstance(props, Sequence) and not isinstance(props, (str, bytes)) and len(props) > 0:
        return False
    summary = str(payload.get("reconciliation_summary") or "").strip()
    if not summary:
        return False
    if is_cyber_policy_rejection(message=summary):
        return True
    lowered = summary.lower()
    normalized = lowered.replace("’", "'")
    return any(marker in lowered or marker in normalized for marker in _RECONCILE_REFUSAL_MARKERS)


def _is_refused_reconcile_turn(turn: Any) -> bool:
    return isinstance(turn, Mapping) and _is_reconcile_cyber_refusal(turn.get("result"))

_REVIEWER_PERSONA_PAIRS: tuple[tuple[str, str], ...] = (
    ("network_api_surface", "memory_safety_native"),
    ("authentication_session", "parsing_deserialization"),
    ("authorization_access_control", "injection_interpreters"),
    ("business_logic_abuse", "filesystem_resources"),
    ("cryptography_data_protection", "cloud_container_deployment"),
    ("ci_cd_pipeline", "build_supply_chain"),
)
_BLUE_PERSONAS: tuple[str, ...] = (
    "authorization_access_control",
    "cryptography_data_protection",
    "memory_safety_native",
    "authentication_session",
)

_REFUSED_FOLLOWUPS = frozenset({
    FollowupResolution.DENIED_DEPTH_LIMIT, FollowupResolution.DENIED_EXPIRED, FollowupResolution.DENIED_OUT_OF_SCOPE})

_SUPPLIER_TO_DISSECTION_FAMILY: Mapping[str, str] = {
    "job_tree_sitter_ast": "ast_syntax",
    "job_code_graph_index": "code_graph",
    "job_cpg_analysis": "code_graph",
    "job_svf_alias_analysis": "code_graph",
    "job_cpp_symbol_index": "code_graph",
    "job_project_build": "build_receipts",
    "job_language_build": "build_receipts",
    "job_post_build_security_assessment": "build_receipts",
    "job_cpp_compiled_analysis": "compiled_ir",
    "job_debug_symbol_indexing": "debug_symbols",
    "job_binary_evidence_indexing": "binary_decompilation",
    "job_artifact_indexing": "artifacts",
    "job_test_coverage": "test_coverage",
    "job_profile_data": "test_coverage",
    "job_threat_model_generation": "dfd_flows",
    "job_security_tagging": "behavior_tags",
    "job_source_history_analysis": "history",
    "job_change_context_analysis": "history",
}


class ClubSchemaSet(SchemaSet):
    """Draft 2020-12 subset validator for ``docs/schemas/independent-review-club/*.schema.json``."""

    def __init__(self, directory: Path) -> None:
        self.directory = Path(directory)
        self.documents = {
            path.name: json.loads(path.read_text(encoding="utf-8"))
            for path in sorted(self.directory.glob("*.schema.json"))
        }
        if not self.documents:
            raise ValueError(f"independent review club schema set is empty: {self.directory}")


def _club_id(prefix: str, body: Mapping[str, Any]) -> str:
    return f"{prefix}_{canonical_digest(body)[:24]}"


def _infer_stack_profile(source_paths: Sequence[str]) -> str:
    counts: Counter[str] = Counter()
    for raw in source_paths:
        suffix = PurePosixPath(raw).suffix.lower()
        if suffix in {".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx"}:
            counts["cpp_native_service"] += 1
        elif suffix in {".c", ".h"}:
            counts["c_systems_embedded"] += 1
        elif suffix == ".rs":
            counts["rust_service"] += 1
        elif suffix == ".go":
            counts["go_service"] += 1
        elif suffix == ".py":
            counts["python_service"] += 1
        elif suffix in {".java", ".kt"}:
            counts["jvm_service"] += 1
        elif suffix == ".cs":
            counts["dotnet_service"] += 1
        elif suffix in {".ts", ".tsx", ".js", ".jsx", ".mjs"}:
            counts["node_web"] += 1
        elif suffix == ".php":
            counts["php_web"] += 1
    if not counts:
        return "generic"
    return sorted(counts.items(), key=lambda item: (-item[1], item[0]))[0][0]


def _quantile_ms(values: Sequence[int], percentile: float) -> int | None:
    if not values:
        return None
    ordered = sorted(int(v) for v in values)
    idx = max(0, min(len(ordered) - 1, math.ceil(percentile * len(ordered)) - 1))
    return ordered[idx]


@dataclass(frozen=True, slots=True)
class _ClubAreaView:
    """Minimal cell package view supplying cell-local labels and locator paths to ``run_cell``."""

    labels: Mapping[str, str]
    locator_paths: frozenset[str]
    packaged_refs: frozenset[str]
    document: Mapping[str, Any] = field(default_factory=lambda: {"material_gaps": [], "omitted": {}})
    files: Mapping[str, tuple[Mapping[str, Any], ...]] = field(default_factory=dict)
    lead_refs: tuple[str, ...] = ()
    texts: Mapping[str, str] = field(default_factory=dict)

    def table(self, extra_known: Iterable[str] = ()) -> LabelTable:
        return LabelTable(self.labels, known=(*self.packaged_refs, *extra_known), texts=self.texts)

    def with_extra(self, refs: Iterable[str], *, prefix: str = "A") -> tuple["_ClubAreaView", dict[str, str]]:
        labels = dict(self.labels)
        by_ref: dict[str, str] = {}
        for label, ref in labels.items():
            by_ref.setdefault(ref, label)
        added: dict[str, str] = {}
        count = sum(1 for label in labels if label.startswith(prefix))
        for ref in refs:
            if ref not in by_ref:
                count += 1
                labels[f"{prefix}{count}"] = ref
                by_ref[ref] = f"{prefix}{count}"
            added[ref] = by_ref[ref]
        return replace(self, labels=labels, packaged_refs=self.packaged_refs | frozenset(added)), added

    @property
    def view_sha256(self) -> str:
        return sha256_hex(dict(self.document))

    def file_page(self, name: str, offset: int, limit: int) -> dict[str, Any] | None:
        rows = self.files.get(name)
        if rows is None:
            return None
        page = rows[offset : offset + limit]
        return {
            "file": name,
            "offset": offset,
            "count": len(rows),
            "rows": list(page),
            "next_offset": offset + len(page) if offset + len(page) < len(rows) else None,
        }


_FILE_OR_INDIRECT_CONSTRUCT_KINDS: frozenset[str] = frozenset({
    "source_file",
    "component",
    "project",
    "document_record",
    "document_chunk",
    "document",
    "document_section",
    "precomputed_fact",
    "tag_assignment",
    "history_signal",
    "change_context_signal",
    "hotspot",
    "change",
    "flow_summary",
})

_CONSTRUCT_ANCHOR_KINDS: frozenset[str] = frozenset({
    "symbol",
    "entry_point",
    "source_span",
    "ast_node",
    "sink_site",
    "call_site",
    "ir_entity",
    "build_action",
    "compile_unit",
    "executable",
    "library",
    "object_file",
    "build_artifact",
    "package",
    "archive_member",
    "evidence_artifact",
    "binary_function",
    "binary_call_site",
})


def _extract_meta_from_row(row: Mapping[str, Any]) -> dict[str, Any]:
    meta: dict[str, Any] = {}
    loc = row.get("location") if isinstance(row.get("location"), Mapping) else {}
    if isinstance(loc.get("path"), str) and loc["path"]:
        meta["path"] = str(loc["path"])
    if isinstance(loc.get("start_line"), int):
        s_ln = int(loc["start_line"])
        e_ln = int(loc.get("end_line") or s_ln)
        meta["lines"] = f"{s_ln}-{e_ln}"
    nm = row.get("name")
    if isinstance(nm, str) and nm.strip() and not nm.startswith(TOOL_OBSERVATION_PREFIX):
        meta["name"] = nm.strip()[:96]
    payload = row.get("payload") if isinstance(row.get("payload"), Mapping) else {}
    if row.get("kind") == "symbol":
        raw_sk = payload.get("symbol_kind") or payload.get("kind")
        if isinstance(raw_sk, str) and raw_sk.strip() and not raw_sk.startswith(TOOL_OBSERVATION_PREFIX):
            meta["symbol_kind"] = raw_sk.strip()[:32]
    adm = payload.get("admissibility") if isinstance(payload.get("admissibility"), Mapping) else {}
    if "direct_eligible" in adm:
        meta["direct_eligible"] = bool(adm.get("direct_eligible"))
    res = payload.get("result") if isinstance(payload.get("result"), Mapping) else {}
    for gkey in ("sink_class", "source_class", "guard_state"):
        if isinstance(res.get(gkey), str) and res[gkey]:
            meta[gkey] = str(res[gkey])[:48]
    return meta


def lookup_sast_blind_entity_meta(
    raw_core: Any,
    entity_ids: Iterable[str],
    cache: dict[str, dict[str, Any]] | None = None,
    lock: threading.RLock | threading.Lock | None = None,
) -> dict[str, dict[str, Any]]:
    """Resolve concise SAST-blind path/line/symbol/graph metadata via ONE batched SQLite lookup."""
    if raw_core is None:
        return {}
    valid_ids = tuple(dict.fromkeys(
        eid for eid in entity_ids
        if isinstance(eid, str) and LOGICAL_ID_RE.fullmatch(eid) and not eid.startswith(TOOL_OBSERVATION_PREFIX)
    ))
    if not valid_ids:
        return {}
    out: dict[str, dict[str, Any]] = {}
    uncached: list[str] = []
    if cache is not None:
        if lock is not None:
            with lock:
                for eid in valid_ids:
                    if eid in cache:
                        out[eid] = cache[eid]
                    else:
                        uncached.append(eid)
        else:
            for eid in valid_ids:
                if eid in cache:
                    out[eid] = cache[eid]
                else:
                    uncached.append(eid)
    else:
        uncached = list(valid_ids)

    if uncached:
        blind = bind_cell_core(raw_core, scanner_blind=True)
        fetched: dict[str, dict[str, Any]] = {}
        valid_entity_kinds = {item.value for item in EntityKind}
        resolvable = [
            eid for eid in uncached
            if ":" in eid and eid.split(":", 2)[1] in valid_entity_kinds
        ]
        if resolvable:
            with suppress_unless_machine_fault():
                with retrieval_caller(job_id=JOB_ID, caller_kind="club_label_meta_batch", if_unset=True):
                    batch_resp = blind.resolve_identities(resolvable)
                for eid in resolvable:
                    env = batch_resp.get(eid) if isinstance(batch_resp, Mapping) else None
                    rows = env.get("results", ()) if isinstance(env, Mapping) else ()
                    fetched[eid] = _extract_meta_from_row(rows[0]) if rows and isinstance(rows[0], Mapping) else {}
        for eid in uncached:
            m = fetched.get(eid, {})
            out[eid] = m
        if cache is not None:
            if lock is not None:
                with lock:
                    cache.update({eid: out[eid] for eid in uncached})
            else:
                cache.update({eid: out[eid] for eid in uncached})
    return out


_EXTRA_AGENT_GUIDANCE_DIR_RE = re.compile(
    r"(?i)(^|/)(\x2e(?:claude|agents|codex|gemini))/"
)
_DECLARATIVE_CONFIG_SUFFIXES: frozenset[str] = frozenset({
    ".conf", ".nginx", ".vhost", ".yaml", ".yml", ".json", ".jsonc", ".json5",
    ".tf", ".tfvars", ".hcl", ".toml", ".ini", ".cfg", ".cnf", ".properties",
    ".xml", ".plist", ".service", ".socket", ".timer", ".rules", ".policy",
    ".rego", ".cue", ".nomad", ".env",
})
_DECLARATIVE_CONFIG_BASENAMES: frozenset[str] = frozenset({
    "dockerfile", "containerfile", "caddyfile", "procfile", "vagrantfile",
    "helmfile", "nginx.conf", "site.conf", "haproxy.cfg", "compose.yaml",
    "compose.yml", "docker-compose.yaml", "docker-compose.yml",
})
_DECLARATIVE_FULL_MAX_LINES = 200
_DECLARATIVE_FULL_MAX_CHARS = 6_000


def _is_excluded_guidance_or_eval_path(raw_path: Any) -> bool:
    if not isinstance(raw_path, str) or not raw_path.strip():
        return False
    cleaned = raw_path.replace("\\", "/").strip()
    if TARGET_GUIDANCE_RE.search(cleaned) or _EXTRA_AGENT_GUIDANCE_DIR_RE.search(cleaned):
        return True
    norm = _normalize_rel_path(cleaned)
    if norm is None or norm == ".":
        return False
    if _is_excluded_target_path(norm) or TARGET_GUIDANCE_RE.search(norm) or _EXTRA_AGENT_GUIDANCE_DIR_RE.search(norm):
        return True
    return any(part.lower() in EVALUATOR_ROOTS for part in norm.split("/"))


def _is_declarative_config_path(path: Any) -> bool:
    norm = _normalize_rel_path(path)
    if norm is None or norm == ".":
        return False
    p_obj = PurePosixPath(norm)
    if p_obj.suffix.lower() in _DECLARATIVE_CONFIG_SUFFIXES:
        return True
    base = p_obj.name.lower()
    if base in _DECLARATIVE_CONFIG_BASENAMES:
        return True
    return base.startswith(("dockerfile.", "containerfile.", "docker-compose.", "compose.", "nginx.", "traefik.")) or base.endswith(
        (".dockerfile", ".containerfile", ".conf.template")
    )


# Limits of what one turn shows. The board splits its areas so that their own source fits all of them
# (area_slices.SLICE_FILE_CHARS and SLICE_ITEM_CHARS).
_INLINE_EXCERPT_DEFAULT_FILE_CHARS = 24_000
_INLINE_EXCERPT_DEFAULT_TOTAL_CHARS = 64_000
_RECONCILE_EXCERPT_MAX_FILE_CHARS = 24_000
_RECONCILE_EXCERPT_MAX_TOTAL_CHARS = 48_000
_UNSHOWN_SOURCE_REASON = "a turn did not show all of the area's source"
_ENTITY_WINDOW_CONTEXT_LINES = 18
# What a follow-up without line numbers or entities reads of the rest of a split file. The rest is
# reviewed in full in areas of its own.
_FOLLOWUP_SEARCH_HITS = 40
_FOLLOWUP_NEIGHBOUR_LINES = 200
_ENTITY_WINDOW_ANCHOR_KINDS: frozenset[str] = frozenset({
    "symbol",
    "sink_site",
    "guard_fact",
    "range_fact",
    "ast_node",
    "binary_function",
})
_ENTITY_WINDOW_KIND_PRIORITY: dict[str, int] = {
    "sink_site": 0,
    "guard_fact": 1,
    "range_fact": 1,
    "symbol": 2,
    "binary_function": 2,
    "ast_node": 3,
}
_OMITTED_RANGE_MARKER_RE = re.compile(
    r"/\* \.\.\. \[lines (\d+)-(\d+) omitted(?:; entity window lines (\d+)-(\d+))?\] \.\.\. \*/"
)
_FOLLOWUP_LINE_RANGE_RE = re.compile(
    r"\blines?\s+(\d+)(?:\s*(?:[-??]|\.\.+|to|through)\s*(\d+))?\b",
    re.IGNORECASE,
)


def _extract_entity_line_span(ent: Mapping[str, Any]) -> tuple[int, int] | None:
    """Extract 1-based inclusive (start_line, end_line) from labelled entity metadata."""
    s_val = ent.get("start_line")
    if not isinstance(s_val, int):
        s_val = ent.get("line")
    e_val = ent.get("end_line")
    loc = ent.get("location")
    if isinstance(loc, Mapping):
        if not isinstance(s_val, int) and isinstance(loc.get("start_line"), int):
            s_val = int(loc["start_line"])
        if not isinstance(e_val, int) and isinstance(loc.get("end_line"), int):
            e_val = int(loc["end_line"])
    if isinstance(s_val, int) and s_val >= 1:
        end_ln = int(e_val) if isinstance(e_val, int) and e_val >= s_val else int(s_val)
        return int(s_val), end_ln
    lines_str = ent.get("lines")
    if isinstance(lines_str, str) and lines_str.strip():
        parts = lines_str.strip().split("-", 1)
        if parts[0].isdigit():
            s_parsed = int(parts[0])
            e_parsed = int(parts[1]) if len(parts) == 2 and parts[1].isdigit() else s_parsed
            if s_parsed >= 1:
                return s_parsed, max(s_parsed, e_parsed)
    return None


def proposition_places(core: Any, prop: NeutralVerifierProposition) -> ClaimPlaces:
    """The source ranges that the issue gate rates and checks for a proposition."""
    affected = prop.affected_entities or prop.admitted_evidence_ids
    places = {}
    for entity_id, meta in lookup_sast_blind_entity_meta(
            core, tuple(dict.fromkeys((*affected, *prop.admitted_evidence_ids)))).items():
        span = _extract_entity_line_span(meta)
        if span is not None and meta.get("path"):
            places[entity_id] = IssueLocation(_normalize_rel_path(str(meta["path"])), *span)
    return ClaimPlaces(
        affected=tuple(sorted({places[found] for found in affected if found in places})),
        evidence=tuple(sorted({place for found, place in places.items()
                               if found not in affected and not found.startswith("asr:source_file:")})))


def _requested_line_ranges(*texts: str) -> list[tuple[int, int]]:
    """The line ranges a follow-up names, e.g. "lines 120-180"."""
    ranges: list[tuple[int, int]] = []
    for match in _FOLLOWUP_LINE_RANGE_RE.finditer(" ".join(texts)):
        first = line_number(match.group(1))
        last = line_number(match.group(2)) if match.group(2) else first
        if first >= 1 and last >= 1:
            ranges.append((min(first, last), max(first, last)))
    return ranges


def _wanted_outside_parts(
    lines: Sequence[str],
    parts: Sequence[SourceRange],
    spans: Sequence[tuple[int, int]],
    question: str,
    *,
    search: bool,
) -> list[tuple[int, int]]:
    """The lines of a split file outside the area's own ``parts`` that a follow-up is about.

    These are ``spans``, or, if there are none and ``search`` is set, the lines with code names from the question,
    or else the lines next to the parts.
    """
    total = len(lines)
    if not spans and search:
        names = {
            name for name in re.findall(r"[A-Za-z_]\w{3,}", question)
            if "_" in name or name[1:] != name[1:].lower()
        }
        hits = {
            name: [no for no, line in enumerate(lines, 1) if name in line and not any(p.touches(no) for p in parts)]
            for name in sorted(names)
        }
        numbers = [no for name in sorted(hits, key=lambda name: (len(hits[name]), name)) for no in hits[name]]
        spans = [(no - 12, no + 12) for no in numbers[:_FOLLOWUP_SEARCH_HITS]]
        spans = spans or [
            near
            for part in parts
            for near in (
                (part.start_line - _FOLLOWUP_NEIGHBOUR_LINES, part.start_line - 1),
                (part.end_line + 1, part.end_line + _FOLLOWUP_NEIGHBOUR_LINES),
            )
        ]
    outside: set[tuple[int, int]] = set()
    for first, last in spans:
        rest = [(max(1, first), min(last, total))]
        for part in parts:
            rest = [
                (start, end)
                for left, right in rest
                for start, end in ((left, min(right, part.start_line - 1)), (max(left, part.end_line + 1), right))
                if start <= end
            ]
        outside.update(rest)
    return sorted(outside)


def _complete_prefix_line_count(shown_lines: Sequence[str], full_lines: Sequence[str]) -> int:
    count = 0
    limit = min(len(shown_lines), len(full_lines))
    while count < limit and shown_lines[count] == full_lines[count]:
        count += 1
    return count


def _compute_omitted_line_intervals(
    shown_excerpt: str,
    full_lines: Sequence[str],
    *,
    was_truncated: bool,
) -> list[tuple[int, int]]:
    """Return 1-based inclusive (start_line, end_line) intervals of full_lines omitted from shown_excerpt."""
    total_lines = len(full_lines)
    if total_lines == 0:
        return []
    if not shown_excerpt:
        return [(1, total_lines)]
    if not was_truncated and len(shown_excerpt.splitlines()) >= total_lines:
        return []
    matches = list(_OMITTED_RANGE_MARKER_RE.finditer(shown_excerpt))
    if matches:
        intervals: list[tuple[int, int]] = []
        last_covered = 0
        for m in matches:
            om_s, om_e = line_number(m.group(1)), line_number(m.group(2))
            if om_s <= om_e:
                intervals.append((max(1, om_s), min(total_lines, om_e)))
            if m.group(4) is not None:
                last_covered = max(last_covered, line_number(m.group(4)))
            else:
                last_covered = max(last_covered, om_e)
        if last_covered < total_lines:
            intervals.append((last_covered + 1, total_lines))
        return intervals
    shown_lines = shown_excerpt.splitlines()
    prefix_cnt = _complete_prefix_line_count(shown_lines, full_lines)
    if prefix_cnt < total_lines:
        return [(prefix_cnt + 1, total_lines)]
    return []


def _clip_excerpt_with_entity_windows(
    raw_ex: str,
    budget: int,
    *,
    eff_path: str | None,
    labelled_entities: Sequence[Mapping[str, Any]],
    fallback_meta: Mapping[str, Mapping[str, Any]],
    first_line: int = 1,
) -> tuple[str, bool]:
    """Slice raw_ex to <= budget chars, preserving ~45% merged +-18-line entity windows past the prefix.

    ``first_line`` is the file line raw_ex starts at.
    """
    if len(raw_ex) <= budget:
        return raw_ex, False
    if budget < 256 or not eff_path:
        return raw_ex[:budget], True
    file_lines = raw_ex.splitlines()
    total_lines = len(file_lines)
    if total_lines <= 1:
        return raw_ex[:budget], True
    offset = first_line - 1

    naive_full_lines = _complete_prefix_line_count(raw_ex[:budget].splitlines(), file_lines)
    target_variants = set(_norm_area_path_variants(eff_path))

    entity_spans: list[tuple[int, int, int]] = []
    for ent in labelled_entities:
        kind = str(ent.get("kind") or "")
        if kind not in _ENTITY_WINDOW_ANCHOR_KINDS:
            continue
        eid = str(ent.get("entity_id") or "")
        fb = fallback_meta.get(eid, {})
        ent_path = ent.get("path") if isinstance(ent.get("path"), str) else None
        if not ent_path and isinstance(ent.get("location"), Mapping):
            loc_p = ent["location"].get("path")
            if isinstance(loc_p, str):
                ent_path = loc_p
        if not ent_path and isinstance(fb.get("path"), str):
            ent_path = str(fb["path"])
        if not ent_path or not (set(_norm_area_path_variants(ent_path)) & target_variants):
            continue
        span = _extract_entity_line_span(ent) or _extract_entity_line_span(fb)
        if span is None or span[1] < first_line or span[0] >= first_line + total_lines:
            continue
        s_ln = max(1, span[0] - offset)
        e_ln = max(s_ln, min(total_lines, span[1] - offset))
        entity_spans.append((_ENTITY_WINDOW_KIND_PRIORITY.get(kind, 3), s_ln, e_ln))

    has_beyond_naive = any(
        s_ln > naive_full_lines or (s_ln > 1 and min(e_ln, s_ln + 80) > naive_full_lines)
        for _prio, s_ln, e_ln in entity_spans
    )
    if not has_beyond_naive:
        return raw_ex[:budget], True

    prefix_budget = max(1, int(budget * 0.55))
    k_lines = 0
    acc_chars = 0
    for ln in file_lines:
        add_len = len(ln) if k_lines == 0 else len(ln) + 1
        if acc_chars + add_len > prefix_budget:
            break
        acc_chars += add_len
        k_lines += 1
    if k_lines == 0:
        return raw_ex[:budget], True
    prefix_text = "\n".join(file_lines[:k_lines])

    def _render_windows(chosen: Sequence[tuple[int, int]]) -> str:
        if not chosen:
            return ""
        ordered = sorted(chosen)
        coalesced: list[tuple[int, int]] = []
        for w_s, w_e in ordered:
            if coalesced and w_s <= coalesced[-1][1] + 1:
                coalesced[-1] = (coalesced[-1][0], max(coalesced[-1][1], w_e))
            else:
                coalesced.append((w_s, w_e))
        parts: list[str] = [prefix_text]
        prev_end = k_lines
        for w_s, w_e in coalesced:
            eff_s = max(prev_end + 1, w_s)
            if eff_s > w_e:
                continue
            body = "\n".join(file_lines[eff_s - 1 : w_e])
            if eff_s == prev_end + 1:
                parts.append("\n" + body)
            else:
                parts.append(
                    f"\n/* ... [lines {offset + prev_end + 1}-{offset + eff_s - 1} omitted; "
                    f"entity window lines {offset + eff_s}-{offset + w_e}] ... */\n"
                    + body
                )
            prev_end = w_e
        rendered_core = "".join(parts)
        if prev_end < total_lines:
            tail_marker = f"\n/* ... [lines {offset + prev_end + 1}-{offset + total_lines} omitted] ... */"
            if len(rendered_core) + len(tail_marker) <= budget:
                rendered_core += tail_marker
        return rendered_core

    for ctx_radius in (_ENTITY_WINDOW_CONTEXT_LINES, 8, 3, 0):
        raw_windows: list[tuple[int, int, int]] = []
        for prio, s_ln, e_ln in entity_spans:
            if s_ln == 1 and e_ln >= total_lines:
                continue
            anchor_end = min(e_ln, s_ln + 60)
            if anchor_end <= k_lines and s_ln <= k_lines:
                continue
            w_s = max(k_lines + 1, s_ln - ctx_radius)
            w_e = min(total_lines, max(w_s, anchor_end + ctx_radius))
            if w_s <= total_lines:
                raw_windows.append((w_s, w_e, prio))
        if not raw_windows:
            break
        raw_windows.sort(key=lambda item: (item[0], item[1], item[2]))
        merged_windows: list[tuple[int, int, int]] = []
        for w_s, w_e, prio in raw_windows:
            if merged_windows and w_s <= merged_windows[-1][1] + 4:
                prev_s, prev_e, prev_p = merged_windows[-1]
                merged_windows[-1] = (prev_s, max(prev_e, w_e), min(prev_p, prio))
            else:
                merged_windows.append((w_s, w_e, prio))

        by_priority = sorted(merged_windows, key=lambda item: (item[2], -item[0]))
        selected: list[tuple[int, int]] = []
        for w_s, w_e, _prio in by_priority:
            cand = [*selected, (w_s, w_e)]
            rendered_cand = _render_windows(cand)
            if rendered_cand and len(rendered_cand) <= budget:
                selected.append((w_s, w_e))
        if selected:
            final_text = _render_windows(selected)
            if final_text and len(final_text) <= budget:
                return final_text, True

    return raw_ex[:budget], True


def _read_whole_source(core: Any, eid: str) -> tuple[Mapping[str, Any] | None, str | None]:
    """``read_source_lines``, tried again when a busy host used up the time of the lookup."""
    located, err = None, None
    for _attempt in range(3):
        located, err = core.read_source_lines(identity=eid)
        if err is None or "time budget" not in err:
            break
    return located, err


def _read_blind_source_text(
    blind: Any,
    eid: str,
    *,
    path_hint: str | None = None,
    caller_kind: str = "club_inline_excerpt",
) -> tuple[str, bool, str | None, int]:
    """Read SAST-blind verified source text. Source files are read whole; the caller limits what it shows."""
    if not eid or eid.startswith(TOOL_OBSERVATION_PREFIX):
        return "", False, None, 0
    if path_hint is not None and _is_excluded_guidance_or_eval_path(path_hint):
        return "", False, None, 0

    raw_ex = ""
    ex_trunc = False
    resolved_path = _normalize_rel_path(path_hint) if path_hint else None
    ex_end: int | None = None
    loc_end: int | None = None
    row_kind: str | None = None

    with suppress_unless_machine_fault():
        with retrieval_caller(job_id=JOB_ID, caller_kind=caller_kind, if_unset=True):
            resp = blind.read_excerpt(identity=eid, context_lines=0)
        rows = resp.get("results", ()) if isinstance(resp, Mapping) else ()
        if rows and isinstance(rows[0], Mapping):
            row0 = rows[0]
            if isinstance(row0.get("kind"), str):
                row_kind = str(row0["kind"])
            loc = row0.get("location") if isinstance(row0.get("location"), Mapping) else {}
            cand_p = loc.get("path") or (row0.get("name") if row_kind == "source_file" else None) or path_hint
            if cand_p is not None and _is_excluded_guidance_or_eval_path(cand_p):
                return "", False, None, 0
            norm_cand = _normalize_rel_path(cand_p) if cand_p else None
            if norm_cand and norm_cand != ".":
                resolved_path = norm_cand
            raw_ex = str(row0.get("excerpt") or "")
            ex_trunc = bool(row0.get("excerpt_truncated"))
            if isinstance(row0.get("excerpt_end_line"), int):
                ex_end = int(row0["excerpt_end_line"])
            if isinstance(loc.get("end_line"), int):
                loc_end = int(loc["end_line"])

    is_source_file = eid.startswith("asr:source_file:") or row_kind == "source_file"
    needs_full_lines = (
        is_source_file
        or not raw_ex
        or ex_trunc
        or _is_declarative_config_path(resolved_path)
        or loc_end is None
        or (ex_end is not None and loc_end > ex_end)
        or (ex_end is not None and ex_end <= 20)
        or (loc_end is not None and loc_end <= 20)
        or len(raw_ex) < 64_000
    )
    if needs_full_lines and hasattr(blind, "read_source_lines"):
        with suppress_unless_machine_fault():
            with retrieval_caller(job_id=JOB_ID, caller_kind=caller_kind, if_unset=True):
                located, err = _read_whole_source(blind, eid)
            if err is None and isinstance(located, Mapping) and isinstance(located.get("lines"), Sequence):
                loc2 = located.get("location") if isinstance(located.get("location"), Mapping) else {}
                cand_p2 = loc2.get("path") or resolved_path
                if cand_p2 is not None and _is_excluded_guidance_or_eval_path(cand_p2):
                    return "", False, None, 0
                norm_p2 = _normalize_rel_path(cand_p2) if cand_p2 else None
                if norm_p2 and norm_p2 != ".":
                    resolved_path = norm_p2
                full_text = "\n".join(str(ln) for ln in located["lines"])
                if len(full_text) >= len(raw_ex):
                    out_line_count = len(full_text.splitlines()) if full_text else 0
                    return full_text, False, resolved_path, out_line_count

    line_count = len(raw_ex.splitlines()) if raw_ex else 0
    if is_source_file and ex_end is not None and loc_end is not None and loc_end > ex_end:
        ex_trunc = True
    return raw_ex, ex_trunc, resolved_path, line_count


@dataclass(slots=True)
class _ExcerptSource:
    """Source one excerpt is made from: a whole file, or the lines of ``part``."""

    entity: Mapping[str, Any]
    text: str
    truncated: bool
    path: str | None
    declarative: bool = False
    own: bool = True
    part: SourceRange | None = None
    header: tuple[str, ...] = ()
    file_lines: int = 0


def _range_text(lines: Sequence[str], part: SourceRange) -> str:
    if part.end_line > len(lines):
        return ""
    if part.end_char:
        return lines[part.start_line - 1][part.start_char:part.end_char]
    return "\n".join(lines[part.start_line - 1:part.end_line])


def ranges_holding(
    parts: Sequence[SourceRange], entity_meta: Mapping[str, Mapping[str, Any]], entity_ids: Iterable[str],
) -> tuple[SourceRange, ...]:
    """The ``parts`` that hold one of the entities, in the order of the entities. Whole files do not count."""
    chosen: dict[SourceRange, None] = {}
    for eid in entity_ids:
        meta = entity_meta.get(eid)
        if meta is None or eid.startswith("asr:source_file:"):
            continue
        span = _extract_entity_line_span(meta)
        path = _normalize_rel_path(meta.get("path"))
        if span is not None:
            chosen.update((part, None) for part in parts if part.path == path and part.touches(*span))
    return tuple(chosen)


def build_inline_module_excerpts(
    raw_core: Any,
    labelled_entities: Sequence[Mapping[str, Any]],
    *,
    max_file_chars: int = _INLINE_EXCERPT_DEFAULT_FILE_CHARS,
    max_total_chars: int = _INLINE_EXCERPT_DEFAULT_TOTAL_CHARS,
    area_paths: Sequence[str] | None = None,
    own_paths: Sequence[str] | None = None,
    source_ranges: Sequence[SourceRange] = (),
    extra_ranges: Sequence[SourceRange] = (),
) -> list[dict[str, Any]]:
    """Read bounded SAST-blind inline source excerpts for source_file labels in the module slice.

    ``own_paths`` are the files the area is assigned (default: all) and ``source_ranges`` the parts of them it
    holds. They come first and their size is chosen so that they fit; other files and ``extra_ranges``, parts
    that belong to another area, share what is left. An excerpt of a part names its lines, and one that starts
    further down repeats the first lines of the file as context.
    """
    if raw_core is None or max_total_chars <= 0:
        return []
    blind = bind_cell_core(raw_core, scanner_blind=True)

    def _variants(paths: Sequence[str] | None) -> set[str] | None:
        return None if paths is None else {variant for path in paths for variant in _norm_area_path_variants(path)}

    allowed_area_paths = _variants(area_paths)
    own_path_set = _variants(own_paths)

    paths_with_symbols: set[str] = set()
    for ent in labelled_entities:
        if ent.get("kind") in {"symbol", "binary_function", "ast_node"} and isinstance(ent.get("path"), str):
            paths_with_symbols.update(_norm_area_path_variants(ent["path"]))

    loaded: list[_ExcerptSource] = []
    parts_loaded: set[SourceRange] = set()
    for ent in labelled_entities:
        if ent.get("kind") != "source_file":
            continue
        eid = str(ent.get("entity_id") or "")
        if not eid or eid.startswith(TOOL_OBSERVATION_PREFIX):
            continue
        ent_path = ent.get("path") if isinstance(ent.get("path"), str) else None
        if ent_path and _is_excluded_guidance_or_eval_path(ent_path):
            continue
        if allowed_area_paths is not None and ent_path:
            if not (set(_norm_area_path_variants(ent_path)) & allowed_area_paths):
                continue
        raw_ex, ex_trunc, resolved_path, line_count = _read_blind_source_text(
            blind,
            eid,
            path_hint=ent_path,
            caller_kind="club_inline_excerpt",
        )
        if not raw_ex or TOOL_OBSERVATION_PREFIX in raw_ex:
            continue
        eff_path = ent_path or resolved_path
        if eff_path and _is_excluded_guidance_or_eval_path(eff_path):
            continue
        variants = set(_norm_area_path_variants(eff_path)) if eff_path else set()
        if allowed_area_paths is not None and eff_path and not variants & allowed_area_paths:
            continue
        own = own_path_set is None or bool(variants & own_path_set)
        parts = [(part, True) for part in source_ranges if own and part.path in variants]
        parts += [(part, False) for part in extra_ranges if part.path in variants]
        if parts:
            lines = raw_ex.split("\n")
            for part, is_own in parts:
                text = _range_text(lines, part)
                if not text or part in parts_loaded:
                    continue
                continued = any(other.path == part.path for other in parts_loaded)
                parts_loaded.add(part)
                loaded.append(_ExcerptSource(
                    ent, text, False, eff_path, own=is_own, part=part, file_lines=len(lines),
                    header=tuple(file_header(lines, part.start_line)) if is_own and not continued else (),
                ))
            continue
        norm_eff = _normalize_rel_path(eff_path) if eff_path else None
        has_sym = bool(norm_eff and norm_eff in paths_with_symbols)
        is_small_declarative = (
            (_is_declarative_config_path(eff_path) or not has_sym)
            and line_count <= _DECLARATIVE_FULL_MAX_LINES
            and len(raw_ex) <= _DECLARATIVE_FULL_MAX_CHARS
        )
        loaded.append(_ExcerptSource(ent, raw_ex, ex_trunc, eff_path, declarative=is_small_declarative, own=own))

    fallback_meta: dict[str, dict[str, Any]] | None = None
    excerpts: list[dict[str, Any]] = []
    total_chars = 0
    for own_group in (True, False):
        group = [item for item in loaded if item.own is own_group]
        remaining_reserved = min(
            max_total_chars - total_chars,
            sum(len(item.text) for item in group if item.declarative),
        )
        for item in group:
            if total_chars >= max_total_chars:
                break
            if item.declarative:
                remaining_reserved = max(0, remaining_reserved - len(item.text))
                per_cap = max(max_file_chars, _DECLARATIVE_FULL_MAX_CHARS)
                avail = max_total_chars - total_chars
            else:
                per_cap = max_file_chars
                avail = max(0, (max_total_chars - total_chars) - remaining_reserved)
            budget = min(per_cap, avail)
            if budget <= 0:
                continue
            header = "\n".join(item.header)
            if len(item.text) + len(header) > budget:
                header = ""
            clipped, clipped_trunc = item.text, False
            if len(item.text) > budget:
                if fallback_meta is None:
                    missing_span_eids = [
                        str(row.get("entity_id"))
                        for row in labelled_entities
                        if str(row.get("kind") or "") in _ENTITY_WINDOW_ANCHOR_KINDS
                        and isinstance(row.get("entity_id"), str)
                        and (_extract_entity_line_span(row) is None or not isinstance(row.get("path"), str))
                    ]
                    fallback_meta = (
                        lookup_sast_blind_entity_meta(raw_core, missing_span_eids) if missing_span_eids else {}
                    )
                clipped, clipped_trunc = _clip_excerpt_with_entity_windows(
                    item.text,
                    budget,
                    eff_path=item.path,
                    labelled_entities=labelled_entities,
                    fallback_meta=fallback_meta,
                    first_line=item.part.start_line if item.part else 1,
                )
            total_chars += len(clipped) + len(header)
            record: dict[str, Any] = {
                "label": str(item.entity["label"]),
                "path": item.path,
                "truncated": clipped_trunc or item.truncated,
            }
            if item.part is not None:
                record.update(item.part.to_dict(), path=item.path, file_lines=item.file_lines)
                if header:
                    record["file_header_context"] = {
                        "start_line": 1,
                        "end_line": len(item.header),
                        "excerpt": header,
                    }
            record["excerpt"] = clipped
            excerpts.append(record)
    return excerpts


def unshown_source(
    raw_core: Any,
    area: ComponentBoardItem,
    labelled_entities: Sequence[Mapping[str, Any]],
    excerpts: Sequence[Mapping[str, Any]],
    *,
    recorded: Collection[str] = (),
) -> list[str]:
    """The source assigned to ``area`` that ``excerpts`` do not show in full, as ``path`` or ``path:start-end``.

    Empty files, files the club may not see and the ``recorded`` ones, which the board names as unreadable, do not
    count.
    """
    shown = {
        (variant, ex.get("start_line"), ex.get("end_line"), ex.get("start_char", 0))
        for ex in excerpts
        if not ex.get("truncated") and isinstance(ex.get("path"), str)
        for variant in _norm_area_path_variants(ex["path"])
    }
    source_ids: dict[str, str] = {}
    for ent in labelled_entities:
        if ent.get("kind") == "source_file" and isinstance(ent.get("path"), str):
            for variant in _norm_area_path_variants(ent["path"]):
                source_ids.setdefault(variant, str(ent.get("entity_id") or ""))
    missing: list[str] = []
    for path in area.source_paths:
        variants = _norm_area_path_variants(path)
        if path in recorded or _is_excluded_guidance_or_eval_path(path):
            continue
        parts = area.ranges_for(path)
        for part in parts:
            key = (part.start_line, part.end_line, part.start_char)
            if not any((variant, *key) in shown for variant in variants):
                missing.append(f"{path}:{part.start_line}-{part.end_line}")
        if not parts and not any((variant, None, None, 0) in shown for variant in variants):
            eid = next((source_ids[variant] for variant in variants if variant in source_ids), None)
            if eid is None or not _is_empty_source(raw_core, eid):
                missing.append(path)
    return missing


def _is_empty_source(raw_core: Any, eid: str) -> bool:
    with suppress_unless_machine_fault():
        located, err = _read_whole_source(bind_cell_core(raw_core, scanner_blind=True), eid)
        return err is None and located is not None and not any(located["lines"])
    return False


def _area_number(area: ComponentBoardItem) -> int:
    """Spreads personas over areas; which team takes an area depends on timing, the area does not."""
    return int(sha256_hex({"area_id": area.area_id})[:8], 16)


def select_club_specialist_persona(area: ComponentBoardItem, choice: int = 0) -> str:
    """Deterministically select the SAST-blind specialist persona best matched to the module slice."""
    path_text = " ".join((area.name.lower(), *(p.lower() for p in area.source_paths)))
    tag_text = " ".join(t.lower() for t in area.behavior_tags)
    path_rules: tuple[tuple[tuple[str, ...], str], ...] = (
        (("k8s/", "kubernetes", "terraform/", "ingress", "deploy/", "nginx"), "cloud_container_deployment"),
        ((".github/", ".gitlab", "jenkins", "ci/"), "ci_cd_pipeline"),
        (("archive", "tar", "zip", "bundle", "save_crash", "filesystem"), "filesystem_resources"),
        (("auth", "login", "token", "jwt", "oidc", "oauth", "ticket", "session", "identity"), "authentication_session"),
        (("crypto", "cipher", "tls", "ssl", "hmac", "digest"), "cryptography_data_protection"),
        (("economy", "acl", "permission", "tenant", "collection"), "authorization_access_control"),
        (("catalog.py", "sql", "shell", "run.sh", "worker", "exec"), "injection_interpreters"),
        (("codec", "protocol", "xml", "json", "media", "parse", "serialize"), "parsing_deserialization"),
        (("api.", "http", "udp", "request", "service.py", "matchmaking", "game_services", "camera.js"), "network_api_surface"),
        (("dockerfile", "compose.yaml"), "cloud_container_deployment"),
        (("cmakelists", "cargo.toml", "package.json", "pyproject.toml"), "build_supply_chain"),
    )
    matched = [persona for kws, persona in path_rules if any(kw in path_text for kw in kws)]
    if not matched and tag_text:
        tag_rules: tuple[tuple[tuple[str, ...], str], ...] = (
            (("auth", "session", "credential"), "authentication_session"),
            (("crypto", "tls", "secret", "hash"), "cryptography_data_protection"),
            (("authz", "access", "privilege"), "authorization_access_control"),
            (("sql", "cmd", "shell", "inject"), "injection_interpreters"),
            (("file", "path", "archive"), "filesystem_resources"),
            (("net", "http", "rpc", "socket"), "network_api_surface"),
        )
        matched = [persona for kws, persona in tag_rules if any(kw in tag_text for kw in kws)]
    if matched:
        return matched[choice % len(matched)]
    if any(p.endswith((".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".rs")) for p in area.source_paths):
        return "memory_safety_native"
    return "generalist"


_SHOWN_SHARED_BOUNDARIES = 32
_DFD_CONTEXT_PATHS = 16


def _shown_shared_boundaries(names: Sequence[str]) -> dict[str, Any]:
    """An area's shared boundaries for a prompt: named trust boundaries before peer areas, and how many are left out."""
    kept = sorted(names, key=lambda name: name.startswith("dfd:"))[:_SHOWN_SHARED_BOUNDARIES]
    omitted = len(names) - len(kept)
    return {"shared_boundaries": kept, "shared_boundaries_omitted": omitted} if omitted else {
        "shared_boundaries": list(names)}


def _shown_area(area: ComponentBoardItem) -> dict[str, Any]:
    return {**area.definition(), **_shown_shared_boundaries(area.shared_boundaries)}


def build_inline_dfd_threat_context(
    raw_core: Any,
    source_paths: Sequence[str],
    shared_boundaries: Sequence[str] = (),
    *,
    max_items: int = 8,
) -> list[dict[str, Any]]:
    """Fetch SAST-blind DFD trust boundaries, flows, and STRIDE threat context for the module slice."""
    if raw_core is None:
        return []
    blind = bind_cell_core(raw_core, scanner_blind=True)
    items: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    named_boundaries = [b for b in shared_boundaries if b.startswith("tb:")]

    def _collect(rows: Sequence[Any]) -> None:
        for row in rows:
            if len(items) >= max_items or not isinstance(row, Mapping):
                break
            name = str(row.get("name") or "").strip()
            if not name or name in seen_names:
                continue
            payload = row.get("payload") if isinstance(row.get("payload"), Mapping) else {}
            res = payload.get("result") if isinstance(payload.get("result"), Mapping) else payload
            seen_names.add(name)
            entry: dict[str, Any] = {"name": name[:240]}
            for k in ("boundary_id", "trust_level", "trust_zone", "source", "destination", "protocol", "stride", "summary", "description"):
                val = res.get(k)
                if isinstance(val, str) and val.strip():
                    entry[k] = val.strip()[:240]
                elif isinstance(val, list) and val:
                    entry[k] = [str(x)[:80] for x in val[:6]]
            items.append(entry)

    def _query(**filters: Any) -> list[Any]:
        with suppress_unless_machine_fault():
            with retrieval_caller(job_id=JOB_ID, caller_kind="club_inline_dfd", if_unset=True):
                resp = blind.query_threat_boundaries(**filters)
            return list(resp.get("results", ())) if isinstance(resp, Mapping) else []
        return []

    # Each file's most specific boundary first, so that one file cannot use up all the places.
    further: list[Any] = []
    for sp in source_paths[:_DFD_CONTEXT_PATHS]:
        if len(items) >= max_items:
            break
        rows = _query(path=sp, limit=6)
        _collect(rows[:1])
        further.extend(rows[1:])
    _collect(further)
    for boundary in named_boundaries:
        if len(items) >= max_items:
            break
        _collect(_query(boundary_id=boundary, limit=1))
    return items


_RECOGNIZED_DOC_DRIFT_KINDS: frozenset[str] = frozenset({
    "missing_auth_middleware",
    "undocumented_route",
    "unmapped_declared_operation",
    "parameter_constraint_drift",
    "role_or_scope_mismatch",
})
_MAX_CLUB_DOC_DRIFT_ITEMS = 6
_MAX_CLUB_DOC_DRIFT_CHARS = 2_400
_MAX_CLUB_OWASP_GAP_CHARS = 6_000
_MAX_CLUB_OWASP_GAP_NAMES = 30  # Of those that did not fit; the rest is a number.
_MAX_CLUB_OWASP_GAP_PAGES = 5
_SAST_PROSE_TOKEN_RE = re.compile(
    r"(?i)\b(?:"
    + "|".join(re.escape(name) for name in sorted(_SAST_PRODUCER_NAMES | set(SAST_PRODUCER_JOBS)))
    + r")\b"
)


def audit_sast_blind_read_view(payload: Any) -> tuple[str, ...]:
    """Return sorted field paths in ``payload`` that leak SAST observations or scanner metadata."""
    leaks: set[str] = set()

    def _walk(val: Any, cur_path: str) -> None:
        if isinstance(val, str):
            if TOOL_OBSERVATION_PREFIX in val:
                leaks.add(cur_path)
            elif val == "observations" or val in SAST_PRODUCER_JOBS or val.lower() in _SAST_PRODUCER_NAMES:
                leaks.add(cur_path)
            return
        if isinstance(val, Mapping):
            if val.get("kind") == "tool_observation" or val.get("index") == "observations":
                leaks.add(cur_path or "root")
            for rk, rv in val.items():
                k = str(rk)
                child = f"{cur_path}.{k}" if cur_path else k
                if k in {"tool_observation", "sast_findings"} or TOOL_OBSERVATION_PREFIX in k:
                    leaks.add(child)
                _walk(rv, child)
            return
        if isinstance(val, (list, tuple)):
            for i, elem in enumerate(val):
                _walk(elem, f"{cur_path}[{i}]")

    _walk(payload, "")
    return tuple(sorted(leaks))


def _text_mentions_sast_scanner(text: str) -> bool:
    if not text:
        return False
    return TOOL_OBSERVATION_PREFIX in text or bool(_SAST_PROSE_TOKEN_RE.search(text))


def build_inline_doc_drift_context(
    raw_core: Any,
    source_paths: Sequence[str],
    *,
    area_entities: Sequence[str] = (),
    max_items: int = _MAX_CLUB_DOC_DRIFT_ITEMS,
    max_total_chars: int = _MAX_CLUB_DOC_DRIFT_CHARS,
    meta_out: dict[str, dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], tuple[str, ...]]:
    """Fetch compact, 100% SAST-blind architectural/spec ``doc_drift`` facts matching an area."""
    if raw_core is None or max_items <= 0 or max_total_chars <= 0:
        return [], ()
    blind = bind_cell_core(raw_core, scanner_blind=True)
    if not hasattr(blind, "query_doc_drift"):
        return [], ()

    area_path_variants: set[str] = set()
    norm_paths: list[str] = []
    for raw_sp in source_paths:
        norm_sp = _normalize_rel_path(raw_sp)
        if norm_sp and not _is_excluded_target_path(norm_sp) and not _is_excluded_guidance_or_eval_path(norm_sp):
            if norm_sp not in norm_paths:
                norm_paths.append(norm_sp)
            area_path_variants.update(_norm_area_path_variants(norm_sp))
    area_eid_set = {
        str(eid)
        for eid in area_entities
        if isinstance(eid, str) and LOGICAL_ID_RE.fullmatch(eid) and not eid.startswith(TOOL_OBSERVATION_PREFIX)
    }

    records: list[dict[str, Any]] = []
    out_eids: list[str] = []
    seen_ids: set[str] = set()
    total_chars = 0

    def _ingest_rows(rows: Sequence[Any], *, require_area_match: bool) -> None:
        nonlocal total_chars
        for row in rows:
            if len(records) >= max_items or total_chars >= max_total_chars:
                break
            if not isinstance(row, Mapping) or _row_has_sast_marker(row):
                continue
            if row.get("index") == "observations" or row.get("kind") == "tool_observation":
                continue
            eid = str(row.get("identity") or "").strip()
            if not eid or eid in seen_ids or not LOGICAL_ID_RE.fullmatch(eid) or eid.startswith(TOOL_OBSERVATION_PREFIX):
                continue
            payload = row.get("payload") if isinstance(row.get("payload"), Mapping) else {}
            res = payload.get("result") if isinstance(payload.get("result"), Mapping) else payload
            dk = str(row.get("drift_kind") or res.get("drift_kind") or payload.get("drift_kind") or "").strip()
            if dk not in _RECOGNIZED_DOC_DRIFT_KINDS:
                continue

            loc = row.get("location") if isinstance(row.get("location"), Mapping) else {}
            cand_paths = [
                loc.get("path"), row.get("path"), payload.get("subject_path"),
                res.get("handler_path"), res.get("path"), res.get("spec_path"),
            ]
            matched_norm_path: str | None = None
            spec_norm_path = _normalize_rel_path(res.get("spec_path")) if isinstance(res.get("spec_path"), str) else None
            if spec_norm_path and (_is_excluded_target_path(spec_norm_path) or _is_excluded_guidance_or_eval_path(spec_norm_path)):
                spec_norm_path = None
            for cp in cand_paths:
                if not isinstance(cp, str) or not cp.strip():
                    continue
                np = _normalize_rel_path(cp)
                if np is None or _is_excluded_target_path(np) or _is_excluded_guidance_or_eval_path(np):
                    continue
                if matched_norm_path is None:
                    matched_norm_path = np
                if area_path_variants and (set(_norm_area_path_variants(np)) & area_path_variants):
                    matched_norm_path = np
                    break

            subject_refs = {
                str(ref)
                for ref in (payload.get("subject_identity"), res.get("handler_source_id"), res.get("spec_source_id"))
                if isinstance(ref, str) and LOGICAL_ID_RE.fullmatch(ref) and not ref.startswith(TOOL_OBSERVATION_PREFIX)
            }
            if require_area_match:
                path_matched = bool(
                    matched_norm_path and area_path_variants
                    and (set(_norm_area_path_variants(matched_norm_path)) & area_path_variants)
                )
                eid_matched = bool(area_eid_set and (subject_refs & area_eid_set))
                if not path_matched and not eid_matched:
                    continue

            raw_summary = str(
                res.get("summary") or res.get("description") or res.get("rationale")
                or payload.get("summary") or payload.get("message") or row.get("name") or dk
            ).strip()
            if _text_mentions_sast_scanner(raw_summary):
                continue

            entry: dict[str, Any] = {"label": f"A{len(records) + 1}", "drift_kind": dk}
            if matched_norm_path:
                entry["path"] = matched_norm_path
            if spec_norm_path and spec_norm_path != matched_norm_path:
                entry["spec_path"] = spec_norm_path
            for field_key in ("route", "method", "operation_id"):
                fval = res.get(field_key) or payload.get(field_key)
                if isinstance(fval, str) and fval.strip() and not _text_mentions_sast_scanner(fval):
                    entry[field_key] = fval.strip()[:120]
            if raw_summary:
                entry["summary"] = raw_summary[:280]

            if audit_sast_blind_read_view(entry):
                continue
            rendered_len = len(json.dumps(entry, sort_keys=True))
            if records and total_chars + rendered_len > max_total_chars:
                break
            seen_ids.add(eid)
            total_chars += rendered_len
            records.append(entry)
            out_eids.append(eid)
            if meta_out is not None:
                m_entry = _extract_meta_from_row(row)
                if matched_norm_path:
                    m_entry.setdefault("path", matched_norm_path)
                meta_out[eid] = m_entry

    raw_max = getattr(getattr(raw_core, "limits", None), "max_results", 20)
    max_limit = int(raw_max) if isinstance(raw_max, int) and not isinstance(raw_max, bool) and raw_max >= 1 else 20
    for sp in norm_paths[:8]:
        if len(records) >= max_items or total_chars >= max_total_chars:
            break
        with suppress_unless_machine_fault():
            with retrieval_caller(job_id=JOB_ID, caller_kind="club_inline_doc_drift", if_unset=True):
                resp = blind.query_doc_drift(path=sp, limit=min(6, max_limit))
            _ingest_rows(resp.get("results", ()) if isinstance(resp, Mapping) else (), require_area_match=False)

    if len(records) < max_items and total_chars < max_total_chars and (area_path_variants or area_eid_set):
        with suppress_unless_machine_fault():
            with retrieval_caller(job_id=JOB_ID, caller_kind="club_inline_doc_drift", if_unset=True):
                resp = blind.query_doc_drift(limit=min(20, max_limit))
            _ingest_rows(resp.get("results", ()) if isinstance(resp, Mapping) else (), require_area_match=True)

    return records, tuple(out_eids)


def build_inline_owasp_gaps_context(
    raw_core: Any,
    source_paths: Sequence[str],
    *,
    component_id: str = "",
    area_entities: Sequence[str] = (),
    max_total_chars: int = _MAX_CLUB_OWASP_GAP_CHARS,
    meta_out: dict[str, dict[str, Any]] | None = None,
    left_out: list[str] | None = None,
) -> tuple[list[dict[str, Any]], tuple[str, ...]]:
    """Fetch compact, 100% SAST-blind ``not_satisfied`` OWASP control gaps matching an area.

    ``left_out`` receives the name and place of each gap that did not fit.
    """
    if raw_core is None or max_total_chars <= 0:
        return [], ()
    blind = bind_cell_core(raw_core, scanner_blind=True)
    if not hasattr(blind, "query_owasp_gaps"):
        return [], ()

    area_path_variants: set[str] = set()
    for raw_sp in source_paths:
        norm_sp = _normalize_rel_path(raw_sp)
        if norm_sp and not _is_excluded_target_path(norm_sp) and not _is_excluded_guidance_or_eval_path(norm_sp):
            area_path_variants.update(_norm_area_path_variants(norm_sp))
    area_eid_set = {
        str(eid)
        for eid in area_entities
        if isinstance(eid, str) and LOGICAL_ID_RE.fullmatch(eid) and not eid.startswith(TOOL_OBSERVATION_PREFIX)
    }
    clean_comp_id = str(component_id or "").strip()

    records: list[dict[str, Any]] = []
    out_eids: list[str] = []
    seen_ids: set[str] = set()
    names: list[str] = []
    total_chars = 0
    more_pages = False

    def _failure_path(row: Any) -> str | None:
        """The file of a record about one failing function."""
        payload = row.get("payload") if isinstance(row, Mapping) else None
        result = payload.get("result") if isinstance(payload, Mapping) else None
        if not isinstance(result, Mapping) or not isinstance(result.get("failure"), Mapping):
            return None
        path = _normalize_rel_path(payload.get("subject_path"))
        return None if not path or _is_excluded_target_path(path) or _is_excluded_guidance_or_eval_path(path) else path

    def _outside_area(row: Any) -> bool:
        path = _failure_path(row)
        return not (path and area_path_variants.intersection(_norm_area_path_variants(path)))

    def _ingest_rows(rows: Sequence[Any], *, require_area_match: bool) -> None:
        nonlocal total_chars
        for row in sorted(rows, key=_outside_area):  # The area's own files first; the space is limited.
            if not isinstance(row, Mapping):
                continue
            if row.get("index") == "observations" or row.get("kind") == "tool_observation":
                continue
            eid = str(row.get("identity") or "").strip()
            if not eid or eid in seen_ids or not LOGICAL_ID_RE.fullmatch(eid) or eid.startswith(TOOL_OBSERVATION_PREFIX):
                continue
            if _row_has_sast_marker(row.get("producer")):
                continue
            payload = row.get("payload") if isinstance(row.get("payload"), Mapping) else {}
            if _row_has_sast_marker(payload.get("producer")):
                continue
            res = payload.get("result") if isinstance(payload.get("result"), Mapping) else payload
            status = str(res.get("control_status") or row.get("control_status") or "").strip()
            if status != "not_satisfied":
                continue

            raw_evidence = res.get("evidence")
            blind_paths: list[str] = []
            blind_ev_ids: set[str] = set()
            if isinstance(raw_evidence, (list, tuple)) and raw_evidence:
                for ev in raw_evidence:
                    if not isinstance(ev, Mapping) or _row_has_sast_marker(ev):
                        continue
                    src_id = str(ev.get("source_identity") or "").strip()
                    if src_id.startswith(TOOL_OBSERVATION_PREFIX):
                        continue
                    ev_loc = ev.get("locator") if isinstance(ev.get("locator"), Mapping) else {}
                    if str(ev_loc.get("kind") or "").lower() == "observation":
                        continue
                    if src_id and LOGICAL_ID_RE.fullmatch(src_id):
                        blind_ev_ids.add(src_id)
                    ev_path = _normalize_rel_path(ev_loc.get("path")) if isinstance(ev_loc.get("path"), str) else None
                    if ev_path and not _is_excluded_target_path(ev_path) and not _is_excluded_guidance_or_eval_path(ev_path):
                        if ev_path not in blind_paths:
                            blind_paths.append(ev_path)
                if not blind_ev_ids and not blind_paths:
                    continue

            if (failure_path := _failure_path(row)) and failure_path not in blind_paths:
                blind_paths.insert(0, failure_path)

            row_comp = str(res.get("component_id") or payload.get("component_id") or "").strip()
            if failure_path and clean_comp_id in (res["failure"].get("components") or ()):
                row_comp = clean_comp_id  # The function is part of this component too.
            subj_id = str(payload.get("subject_identity") or "").strip()
            if subj_id.startswith(TOOL_OBSERVATION_PREFIX):
                continue

            if require_area_match:
                comp_matched = bool(clean_comp_id and row_comp == clean_comp_id)
                path_matched = bool(
                    area_path_variants
                    and any(set(_norm_area_path_variants(bp)) & area_path_variants for bp in blind_paths)
                )
                eid_matched = bool(area_eid_set and ((blind_ev_ids & area_eid_set) or (subj_id in area_eid_set)))
                if not (comp_matched or path_matched or eid_matched):
                    continue

            control_id = str(res.get("control_identity") or res.get("control_id") or res.get("asvs_id") or row.get("name") or "").strip()
            if not control_id or _text_mentions_sast_scanner(control_id):
                continue
            raw_summary = str(
                res.get("summary") or res.get("rationale") or res.get("description")
                or res.get("title") or (res.get("message") if failure_path else "") or payload.get("summary") or ""
            ).strip()
            if _text_mentions_sast_scanner(raw_summary):
                raw_summary = ""

            cwes: list[str] = []
            for raw_cwe in (res.get("cwes") or res.get("cwe_ids") or ()):
                norm_c = normalize_cwe(str(raw_cwe)) if raw_cwe is not None else None
                if norm_c and norm_c not in cwes and len(cwes) < 4:
                    cwes.append(norm_c)

            entry: dict[str, Any] = {
                "label": f"A{len(records) + 1}",
                "control_id": control_id[:160],
                "control_status": "not_satisfied",
            }
            if failure_path:
                failure = res["failure"]
                function = str(failure.get("function") or "")
                if function and not _text_mentions_sast_scanner(function):
                    entry["function"] = function[:160]
                entry["lines"] = [failure.get("start_line"), failure.get("end_line")]
            asvs_id = str(res.get("asvs_id") or "").strip()
            if asvs_id and asvs_id != control_id and not _text_mentions_sast_scanner(asvs_id):
                entry["asvs_id"] = asvs_id[:64]
            if row_comp:
                entry["component_id"] = row_comp[:128]
            if cwes:
                entry["cwes"] = cwes
            if blind_paths:
                entry["paths"] = blind_paths[:4]
            if raw_summary:
                entry["summary"] = raw_summary[:280]
            if limits := [text[:280] for text in weakening(res.get("limitations") or ())
                          if not _text_mentions_sast_scanner(text)]:
                entry["limitations"] = limits[:3]

            if audit_sast_blind_read_view(entry):
                continue
            rendered_len = len(json.dumps(entry, sort_keys=True))
            seen_ids.add(eid)
            if records and total_chars + rendered_len > max_total_chars:
                place = f"{blind_paths[0]}:{entry['lines'][0]}" if failure_path else entry.get("component_id", "")
                names.append(" ".join(filter(None, (entry["control_id"], entry.get("function"), place))))
                continue
            total_chars += rendered_len
            records.append(entry)
            out_eids.append(eid)
            if meta_out is not None:
                m_entry = _extract_meta_from_row(row)
                if blind_paths:
                    m_entry.setdefault("path", blind_paths[0])
                meta_out[eid] = m_entry

    raw_max = getattr(getattr(raw_core, "limits", None), "max_results", 20)
    max_limit = int(raw_max) if isinstance(raw_max, int) and not isinstance(raw_max, bool) and raw_max >= 1 else 20

    def _gap_rows(**filters: Any) -> list[Any]:
        nonlocal more_pages
        rows: list[Any] = []
        with suppress_unless_machine_fault(), retrieval_caller(
                job_id=JOB_ID, caller_kind="club_inline_owasp_gaps", if_unset=True):
            for _ in range(_MAX_CLUB_OWASP_GAP_PAGES):
                resp = blind.query_owasp_gaps(status="not_satisfied", limit=min(20, max_limit), **filters)
                filters.pop("cursor", None)
                if not isinstance(resp, Mapping):
                    break
                rows.extend(resp.get("results") or ())
                if not (cursor := (resp.get("pagination") or {}).get("next_cursor")):
                    break
                filters["cursor"] = cursor
        more_pages = more_pages or "cursor" in filters  # Also when a later page failed.
        return rows

    if clean_comp_id:
        _ingest_rows(_gap_rows(component_id=clean_comp_id), require_area_match=False)
    if clean_comp_id or area_path_variants or area_eid_set:
        _ingest_rows(_gap_rows(), require_area_match=True)

    if left_out is not None:
        left_out.extend(names[:_MAX_CLUB_OWASP_GAP_NAMES])
        if len(names) > _MAX_CLUB_OWASP_GAP_NAMES:
            left_out.append(f"and {len(names) - _MAX_CLUB_OWASP_GAP_NAMES} more")
        if more_pages:
            left_out.append("and those beyond the query limit, not counted")
    return records, tuple(out_eids)


def build_area_read_view(
    raw_core: Any,
    area: ComponentBoardItem,
    *,
    extra_entities: Sequence[str] = (),
    extra_source_paths: Sequence[str] = (),
    include_excerpts: bool = True,
) -> dict[str, Any]:
    """Assemble a bounded, 100% SAST-blind inline area read-view for tool-free Hunt Club turns."""
    all_paths = tuple(sorted(set((*area.source_paths, *extra_source_paths))))
    meta_found: dict[str, dict[str, Any]] = {}
    raw_doc_drift, doc_drift_eids = build_inline_doc_drift_context(
        raw_core,
        all_paths,
        area_entities=(*area.entity_ids, *extra_entities),
        meta_out=meta_found,
    )
    owasp_gaps_left_out: list[str] = []
    raw_owasp_gaps, owasp_gap_eids = build_inline_owasp_gaps_context(
        raw_core,
        all_paths,
        component_id=area.component_id,
        area_entities=(*area.entity_ids, *extra_entities),
        meta_out=meta_found,
        left_out=owasp_gaps_left_out,
    )
    merged_extra = tuple(sorted({*extra_entities, *doc_drift_eids, *owasp_gap_eids}))
    all_entities = _ordered_area_entities(area.entity_ids, merged_extra)
    meta_map = lookup_sast_blind_entity_meta(raw_core, all_entities, cache=meta_found)
    _view, labelled_entities = _build_area_view(all_entities, all_paths, entity_meta=meta_map)
    label_by_eid = {str(ent["entity_id"]): str(ent["label"]) for ent in labelled_entities if "entity_id" in ent}

    doc_drift_facts = [
        {**rec, "label": label_by_eid.get(eid, rec["label"])}
        for eid, rec in zip(doc_drift_eids, raw_doc_drift, strict=True)
    ]
    owasp_control_gaps = [
        {**rec, "label": label_by_eid.get(eid, rec["label"])}
        for eid, rec in zip(owasp_gap_eids, raw_owasp_gaps, strict=True)
    ]
    dfd_context = build_inline_dfd_threat_context(raw_core, all_paths, area.shared_boundaries)
    inline_excerpts = (
        build_inline_module_excerpts(
            raw_core,
            labelled_entities,
            area_paths=all_paths,
            own_paths=area.source_paths,
            source_ranges=area.source_ranges,
        )
        if include_excerpts
        else []
    )
    read_view: dict[str, Any] = {
        "area": relabel_for_model(_shown_area(area), label_by_eid),
        "area_entities": model_facing_area_entities(labelled_entities),
        "locator_paths": list(all_paths[:64]),
        "sast_blind": True,
        **({"module_dfd_threat_boundaries": dfd_context} if dfd_context else {}),
        **({"module_doc_drift_facts": doc_drift_facts} if doc_drift_facts else {}),
        **({"module_owasp_control_gaps": owasp_control_gaps} if owasp_control_gaps else {}),
        **({"module_owasp_control_gaps_left_out": owasp_gaps_left_out} if owasp_gaps_left_out else {}),
        **({"module_source_excerpts": inline_excerpts} if inline_excerpts else {}),
    }
    leaks = audit_sast_blind_read_view(read_view)
    read_view["leaked_sast_fields"] = list(leaks)
    return read_view


_API_ROUTE_TOKEN_RE = re.compile(
    r"""(?:https?://[^\s"'`/]+|(?<![A-Za-z0-9_.-]))(?P<route>/(?:api|v[1-9][0-9]*)/[A-Za-z0-9_./<>:{}-]+)"""
)
_ROUTE_SOURCE_EXT_SUFFIXES: tuple[str, ...] = (
    ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".py", ".rs", ".go", ".java", ".cs", ".ts", ".tsx", ".jsx",
)
_HTTP_DECORATOR_ROUTE_RE = re.compile(
    r"""(?:\.(?:get|post|put|patch|delete|route)|CROW_ROUTE\s*\([^,]+,|HandleFunc\s*\(|location\s+(?:=|~\*?\s+)?)\s*['"`]?(?P<route>/[A-Za-z0-9_./<>:{}-]{2,96})""",
    re.IGNORECASE,
)
_PEER_ROUTE_CONSTRUCT_KINDS: tuple[str, ...] = ("entry_point", "symbol", "sink_site", "ast_node")
_MAX_CLUB_PEER_ROUTE_TOKENS = 6
_MAX_CLUB_PEER_SOURCE_FILES = 4
_MAX_CLUB_PEER_CONSTRUCTS = 12
_MAX_CLUB_PEER_HANDLER_CHARS = 1_200
_MAX_CLUB_PEER_EXCERPT_CHARS = 3_600
_MAX_CLUB_CONTRACT_CHUNKS = 4
_MAX_CLUB_CONTRACT_CHUNK_CHARS = 1_200
_MAX_CLUB_CONTRACT_TOTAL_CHARS = 3_200
_CONTRACT_DOC_ENTITY_KINDS: frozenset[str] = frozenset({
    "document_chunk",
    "document_record",
    "document",
    "document_section",
})
_GENERIC_CONTRACT_STOPWORDS: frozenset[str] = frozenset({
    "api", "app", "src", "lib", "web", "pkg", "cmd", "mod", "core", "base", "main", "index",
    "util", "utils", "common", "helper", "helpers", "service", "services", "server", "client",
    "handler", "handlers", "route", "routes", "router", "controller", "controllers", "model",
    "models", "types", "config", "settings", "init", "internal", "public", "private", "http",
    "https", "json", "yaml", "html", "text", "data", "item", "items", "list", "info", "status",
    "health", "healthz", "ready", "readyz", "metrics", "ping", "root", "default", "partition",
    "cmakelists", "dockerfile", "compose", "package", "pyproject", "cargo", "site", "nginx",
})
_GENERIC_STEM_VERBS: frozenset[str] = frozenset({
    "save", "load", "read", "write", "open", "close", "send", "recv", "make", "build", "init",
    "parse", "check", "verify", "handle", "process", "create", "update", "delete", "remove",
    "fetch", "store", "get", "set", "put", "post", "run", "start", "stop", "test", "mock",
})
_OS_FS_PREFIXES: frozenset[str] = frozenset({
    "proc", "sys", "dev", "etc", "usr", "var", "bin", "sbin", "lib", "lib64", "opt", "home", "root", "tmp", "mnt",
})
_CALLABLE_AST_SET: frozenset[str] = frozenset(_CALLABLE_AST_NODE_TYPES)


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

    def _add_token(tok: str) -> bool:
        if tok not in tokens:
            tokens.append(tok)
            if len(tokens) >= _MAX_CLUB_PEER_ROUTE_TOKENS:
                return True
        return False

    for src_text in sources:
        for match in _API_ROUTE_TOKEN_RE.finditer(src_text):
            cleaned = match.group("route").strip().rstrip(".:/-")
            if not cleaned.startswith("/"):
                continue
            static_segments: list[str] = []
            for seg in (part for part in cleaned.split("/") if part):
                if seg.startswith((":", "{", "<")) or any(ch in seg for ch in "{}<>"):
                    break
                if seg.lower().endswith(_ROUTE_SOURCE_EXT_SUFFIXES):
                    static_segments = []
                    break
                static_segments.append(seg)
                if len(static_segments) >= 3:
                    break
            if len(static_segments) < 2:
                continue
            prefix = "/" + "/".join(static_segments)
            if _add_token(prefix):
                return tuple(tokens)
    return tuple(tokens)


def _extract_explicit_route_strings(excerpts: Sequence[Mapping[str, Any]]) -> tuple[str, ...]:
    found: list[str] = []
    for ex in excerpts:
        if not isinstance(ex, Mapping):
            continue
        raw_text = ex.get("excerpt") or ex.get("text") or ex.get("content")
        if not isinstance(raw_text, str) or not raw_text:
            continue
        for match in _HTTP_DECORATOR_ROUTE_RE.finditer(raw_text):
            cleaned = match.group("route").strip().rstrip(".:/-'`)" + '"')
            if not cleaned.startswith("/"):
                continue
            segs = [
                seg for seg in cleaned.split("/")
                if seg and not seg.startswith((":", "{", "<")) and not any(ch in seg for ch in "{}<>")
            ][:3]
            if not segs or segs[0].lower() in _OS_FS_PREFIXES:
                continue
            if any(seg.lower().endswith(_ROUTE_SOURCE_EXT_SUFFIXES) for seg in segs):
                continue
            if len(segs) == 1 and len(segs[0]) < 3:
                continue
            route = "/" + "/".join(segs)
            if route not in found:
                found.append(route)
                if len(found) >= 6:
                    return tuple(found)
    return tuple(found)


def _clip_route_excerpt(
    raw_ex: str,
    budget: int,
    matched_routes: Sequence[str],
    *,
    fallback_line: int = 0,
) -> tuple[str, bool]:
    if len(raw_ex) <= budget:
        return raw_ex, False
    anchor_pos = -1
    lower_ex = raw_ex.lower()
    for route in matched_routes:
        if not route:
            continue
        pos = raw_ex.find(route)
        if pos < 0:
            pos = lower_ex.find(route.lower())
        if pos >= 0:
            anchor_pos = pos
            break
    if anchor_pos < 0 and fallback_line > 1:
        lines = raw_ex.splitlines(keepends=True)
        if 1 <= fallback_line <= len(lines):
            anchor_pos = sum(len(ln) for ln in lines[: fallback_line - 1])
    pre_context = min(200, max(0, budget // 6))
    if anchor_pos <= pre_context:
        return raw_ex[:budget], True
    start = max(0, anchor_pos - pre_context)
    nl = raw_ex.rfind("\n", 0, anchor_pos)
    if nl >= start:
        prev_nl = raw_ex.rfind("\n", 0, nl)
        start = (prev_nl + 1) if prev_nl >= start else (nl + 1)
    else:
        fwd_nl = raw_ex.find("\n", start)
        if 0 <= fwd_nl < anchor_pos:
            start = fwd_nl + 1
    end = min(len(raw_ex), start + budget)
    if end - start < budget and start > 0:
        start = max(0, end - budget)
    return raw_ex[start:end], True


_CORE_MEMO_INIT_LOCK = threading.Lock()


_EXCERPT_CACHE_SHARE = 0.05         # of the free memory, or of the job's memory limit when that is smaller
_EXCERPT_CACHE_UNKNOWN = 64 << 20   # bytes, where neither can be read


def _held_bytes(value: Any) -> int:
    size = sys.getsizeof(value)
    if isinstance(value, Mapping):
        return size + sum(_held_bytes(item) for item in value.values())
    if isinstance(value, (list, tuple)):
        return size + sum(_held_bytes(item) for item in value)
    return size


def _excerpt_key(*parts: Any) -> str:
    return hashlib.sha256(repr(parts).encode("utf-8", "surrogatepass")).hexdigest()


class _ExcerptCache:
    """Source excerpts of the turns, within a byte budget; the least recently used go first and are built again."""

    def __init__(self, budget: int | None = None) -> None:
        if budget is None:
            memory = sample_memory_telemetry()
            known = [size for size in (memory.mem_available_bytes, memory.cgroup_memory_max) if size]
            budget = int(min(known) * _EXCERPT_CACHE_SHARE) if known else _EXCERPT_CACHE_UNKNOWN
        self.budget, self.used = budget, 0
        self._held: OrderedDict[str, tuple[Any, int]] = OrderedDict()

    def get(self, key: str) -> Any:
        entry = self._held.get(key)
        if entry is None:
            return None
        self._held.move_to_end(key)
        return entry[0]

    def put(self, key: str, value: Any) -> None:
        self.used -= self._held.pop(key, (None, 0))[1]
        size = _held_bytes(value)
        self._held[key] = (value, size)
        self.used += size
        while self.used > self.budget:
            self.used -= self._held.popitem(last=False)[1][1]


def _core_singleflight_memo(
    raw_core: Any,
    key: tuple[Any, ...],
    compute: Callable[[], Any],
) -> Any:
    if raw_core is None or getattr(raw_core, "_disable_club_memo", False):
        return compute()
    guard = getattr(raw_core, "_club_memo_guard", None)
    if guard is None:
        with _CORE_MEMO_INIT_LOCK:
            guard = getattr(raw_core, "_club_memo_guard", None)
            if guard is None:
                try:
                    guard = threading.Lock()
                    setattr(raw_core, "_club_memo_locks", {})
                    setattr(raw_core, "_club_memo_store", {})
                    setattr(raw_core, "_club_memo_guard", guard)
                except (AttributeError, TypeError):
                    return compute()
    locks: dict[tuple[Any, ...], threading.Lock] = getattr(raw_core, "_club_memo_locks")
    store: dict[tuple[Any, ...], Any] = getattr(raw_core, "_club_memo_store")
    with guard:
        if key in store:
            return store[key]
        key_lock = locks.get(key)
        if key_lock is None:
            key_lock = threading.Lock()
            locks[key] = key_lock
    with key_lock:
        with guard:
            if key in store:
                return store[key]
        computed = compute()
        with guard:
            store[key] = computed
        return computed


def _clone_peer_summaries(summaries: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    cloned: list[dict[str, Any]] = []
    for item in summaries:
        copy_item = dict(item)
        if isinstance(copy_item.get("matched_routes"), (list, tuple)):
            copy_item["matched_routes"] = list(copy_item["matched_routes"])
        if isinstance(copy_item.get("peer_symbols"), (list, tuple)):
            copy_item["peer_symbols"] = list(copy_item["peer_symbols"])
        if isinstance(copy_item.get("peer_entity_labels"), (list, tuple)):
            copy_item["peer_entity_labels"] = list(copy_item["peer_entity_labels"])
        cloned.append(copy_item)
    return cloned


def lookup_sast_blind_dfd_peer_entities(
    raw_core: Any,
    area_paths: Sequence[str],
    excerpts: Sequence[Mapping[str, Any]],
    neutral_predicate: str = "",
    *,
    scope: DissectionBoardScope | None = None,
    max_excerpt_chars: int = _MAX_CLUB_PEER_EXCERPT_CHARS,
    area_id: str | None = None,
) -> tuple[tuple[str, ...], list[dict[str, Any]]]:
    """Discover cross-component SAST-blind peer `/api/...` route constructs and summaries."""
    if raw_core is None:
        return (), []
    route_tokens = _extract_api_route_tokens(neutral_predicate, excerpts)
    if not route_tokens:
        return (), []
    norm_area_paths = tuple(sorted({
        norm_p
        for raw_p in area_paths
        for norm_p in (_normalize_rel_path(raw_p),)
        if norm_p is not None
    }))
    if isinstance(raw_core, RetrievalCore):
        memo_key = (
            "club_inline_dfd_peers",
            area_id or "",
            norm_area_paths,
            route_tokens,
            int(max_excerpt_chars),
            getattr(scope, "read_view_sha256", None),
            raw_core.__dict__.get("find"),
            raw_core.__dict__.get("search"),
            getattr(type(raw_core), "find", None),
            getattr(type(raw_core), "search", None),
        )
        cached_ids, cached_summaries = _core_singleflight_memo(
            raw_core,
            memo_key,
            lambda: _lookup_sast_blind_dfd_peer_entities_uncached(
                raw_core,
                norm_area_paths,
                route_tokens,
                scope=scope,
                max_excerpt_chars=max_excerpt_chars,
            ),
        )
        return cached_ids, _clone_peer_summaries(cached_summaries)
    peer_ids, peer_summaries = _lookup_sast_blind_dfd_peer_entities_uncached(
        raw_core,
        norm_area_paths,
        route_tokens,
        scope=scope,
        max_excerpt_chars=max_excerpt_chars,
    )
    return peer_ids, _clone_peer_summaries(peer_summaries)


def _lookup_sast_blind_dfd_peer_entities_uncached(
    raw_core: Any,
    norm_area_paths: tuple[str, ...],
    route_tokens: tuple[str, ...],
    *,
    scope: DissectionBoardScope | None = None,
    max_excerpt_chars: int = _MAX_CLUB_PEER_EXCERPT_CHARS,
) -> tuple[tuple[str, ...], tuple[dict[str, Any], ...]]:

    area_path_set = set(norm_area_paths)
    blind = bind_cell_core(raw_core, scanner_blind=True)
    raw_max = getattr(getattr(raw_core, "limits", None), "max_results", 24)
    max_limit = int(raw_max) if isinstance(raw_max, int) and not isinstance(raw_max, bool) and raw_max >= 1 else 24
    search_limit = min(8, max_limit)
    find_limit = min(24, max_limit)

    blind_indexes = getattr(blind, "indexes", None)
    search_indexes = tuple(
        idx for idx in ("source", "graph")
        if not isinstance(blind_indexes, (Mapping, set, frozenset, list, tuple)) or idx in blind_indexes
    )
    if not search_indexes:
        return (), ()
    construct_indexes = tuple(
        idx for idx in ("graph", "analysis")
        if not isinstance(blind_indexes, (Mapping, set, frozenset, list, tuple)) or idx in blind_indexes
    )

    peer_paths: list[str] = []
    routes_by_path: dict[str, list[str]] = {}
    source_id_by_path: dict[str, str] = {}
    direct_constructs: list[tuple[str, str, int, str, str]] = []
    seen_construct_ids: set[str] = set()
    kind_rank = {kind: idx for idx, kind in enumerate(_PEER_ROUTE_CONSTRUCT_KINDS)}

    def _row_peer_path(row: Mapping[str, Any]) -> str | None:
        loc = row.get("location")
        raw_p = loc.get("path") if isinstance(loc, Mapping) else None
        if not raw_p and isinstance(row.get("payload"), Mapping):
            raw_p = row["payload"].get("path") or row["payload"].get("source_file")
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

    def _probe_peer_route(query_tok: str, record_tok: str) -> bool:
        matched_any = False
        with suppress_unless_machine_fault():
            with retrieval_caller(job_id=JOB_ID, caller_kind="club_inline_dfd_peers", if_unset=True):
                resp = blind.search(query=query_tok, indexes=search_indexes, limit=search_limit)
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
                matched_any = True
                if peer_p not in routes_by_path:
                    if len(peer_paths) >= _MAX_CLUB_PEER_SOURCE_FILES:
                        continue
                    peer_paths.append(peer_p)
                    routes_by_path[peer_p] = []
                if record_tok not in routes_by_path[peer_p]:
                    routes_by_path[peer_p].append(record_tok)
                if kind == "source_file":
                    source_id_by_path.setdefault(peer_p, eid)
                elif kind in kind_rank and eid not in seen_construct_ids:
                    seen_construct_ids.add(eid)
                    loc = row.get("location") if isinstance(row.get("location"), Mapping) else {}
                    r_start = int(loc["start_line"]) if isinstance(loc.get("start_line"), int) else 0
                    nm = str(row.get("name") or "").strip()[:96]
                    direct_constructs.append((peer_p, kind, r_start, eid, nm))
        return matched_any

    for route_tok in route_tokens:
        if not _probe_peer_route(route_tok, route_tok):
            segs = [seg for seg in route_tok.strip("/").split("/") if seg]
            if len(segs) >= 3 and not re.fullmatch(r"v[1-9][0-9]*", segs[1].lower()):
                _probe_peer_route(f"/{segs[0]}/{segs[1]}", route_tok)

    if not peer_paths:
        return (), ()

    peer_source_files: list[tuple[str, str]] = []
    for peer_p in peer_paths[:_MAX_CLUB_PEER_SOURCE_FILES]:
        src_eid = source_id_by_path.get(peer_p)
        if src_eid is None and "source" in search_indexes:
            with suppress_unless_machine_fault():
                with retrieval_caller(job_id=JOB_ID, caller_kind="club_inline_dfd_peers", if_unset=True):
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

    scored_constructs: list[tuple[int, int, int, str, str, str]] = [
        (0, kind_rank[kind], line_no, eid, peer_p, nm)
        for peer_p, kind, line_no, eid, nm in direct_constructs
    ]
    if construct_indexes:
        for peer_p in peer_paths[:_MAX_CLUB_PEER_SOURCE_FILES]:
            with suppress_unless_machine_fault():
                with retrieval_caller(job_id=JOB_ID, caller_kind="club_inline_dfd_peers", if_unset=True):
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
                    nm = str(c_row.get("name") or "").strip()[:96]
                    hay = f"{nm} {json.dumps(c_row.get('payload') or {}, sort_keys=True)}".lower()
                    kw_prio = 0 if (route_keywords and any(kw in hay for kw in route_keywords)) else 1
                    cloc = c_row.get("location") if isinstance(c_row.get("location"), Mapping) else {}
                    c_start = int(cloc["start_line"]) if isinstance(cloc.get("start_line"), int) else 0
                    scored_constructs.append((kw_prio, kind_rank[ckind], c_start, cid, peer_p, nm))

    scored_constructs.sort()
    chosen_constructs = scored_constructs[:_MAX_CLUB_PEER_CONSTRUCTS]
    chosen_construct_ids = [eid for _, _, _, eid, _, _ in chosen_constructs]
    peer_symbols_by_path: dict[str, list[str]] = {}
    for _, _, line_no, _, peer_p, nm in chosen_constructs:
        if nm and not nm.startswith(TOOL_OBSERVATION_PREFIX):
            desc = f"{nm}:{line_no}" if line_no > 0 else nm
            lst = peer_symbols_by_path.setdefault(peer_p, [])
            if desc not in lst and len(lst) < 6:
                lst.append(desc)

    first_construct_line_by_path: dict[str, int] = {}
    construct_ids_by_path: dict[str, list[str]] = {}
    for _, _, line_no, cid, peer_p, _ in chosen_constructs:
        if line_no > 0 and peer_p not in first_construct_line_by_path:
            first_construct_line_by_path[peer_p] = line_no
        c_lst = construct_ids_by_path.setdefault(peer_p, [])
        if cid not in c_lst and len(c_lst) < 4:
            c_lst.append(cid)

    peer_summaries: list[dict[str, Any]] = []
    total_chars = 0
    for src_eid, peer_p in peer_source_files:
        if total_chars >= max_excerpt_chars:
            break
        raw_ex, ex_trunc, _resolved_p, _line_cnt = _read_blind_source_text(
            blind,
            src_eid,
            path_hint=peer_p,
            caller_kind="club_inline_dfd_peers",
        )
        if not raw_ex or TOOL_OBSERVATION_PREFIX in raw_ex:
            continue
        budget = min(_MAX_CLUB_PEER_HANDLER_CHARS, max_excerpt_chars - total_chars)
        if budget <= 0:
            break
        matched_for_peer = list(routes_by_path.get(peer_p, ()))
        search_anchors = [
            *matched_for_peer,
            *(f"/{kw}" for kw in route_keywords),
            *route_keywords,
        ]
        clipped, clipped_trunc = _clip_route_excerpt(
            raw_ex,
            budget,
            search_anchors,
            fallback_line=first_construct_line_by_path.get(peer_p, 0),
        )
        total_chars += len(clipped)
        peer_area = resolve_followup_anchor(scope, peer_p) if scope is not None else None
        summary: dict[str, Any] = {
            "label": src_eid,
            "path": peer_p,
            "matched_routes": matched_for_peer,
            "truncated": clipped_trunc or ex_trunc,
            "excerpt": clipped,
        }
        if peer_area is not None:
            summary["peer_area_id"] = peer_area.area_id
        if peer_symbols_by_path.get(peer_p):
            summary["peer_symbols"] = list(peer_symbols_by_path[peer_p])
        if construct_ids_by_path.get(peer_p):
            summary["peer_entity_labels"] = list(construct_ids_by_path[peer_p])
        peer_summaries.append(summary)

    peer_entity_ids = tuple(dict.fromkeys([
        *(src_eid for src_eid, _ in peer_source_files),
        *chosen_construct_ids,
    ]))
    return peer_entity_ids, tuple(peer_summaries)


def _row_has_sast_marker(value: Any) -> bool:
    if isinstance(value, str):
        return value.startswith(TOOL_OBSERVATION_PREFIX)
    if isinstance(value, Mapping):
        if value.get("kind") == "tool_observation" or value.get("index") == "observations":
            return True
        prod = value.get("producer")
        if isinstance(prod, str):
            if prod in SAST_PRODUCER_JOBS or prod.lower() in _SAST_PRODUCER_NAMES:
                return True
        elif isinstance(prod, Mapping):
            pjob = str(prod.get("job") or "")
            pname = str(prod.get("name") or prod.get("scanner") or "").lower()
            if pjob in SAST_PRODUCER_JOBS or pname in _SAST_PRODUCER_NAMES:
                return True
        if isinstance(value.get("scanner"), str) and value["scanner"].lower() in _SAST_PRODUCER_NAMES:
            return True
        return any(_row_has_sast_marker(k) or _row_has_sast_marker(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(_row_has_sast_marker(item) for item in value)
    return False


def _extract_contract_query_terms(
    area_paths: Sequence[str],
    excerpts: Sequence[Mapping[str, Any]],
    *,
    component_id: str = "",
    area_name: str = "",
    neutral_predicate: str = "",
) -> list[tuple[int, str]]:
    queries: list[tuple[int, str]] = []
    seen_lower: set[str] = set()

    def _push(prio: int, raw_term: str) -> None:
        cleaned = raw_term.strip()
        if not cleaned or len(cleaned) > 96:
            return
        low = cleaned.lower()
        if low in seen_lower or low in _GENERIC_CONTRACT_STOPWORDS:
            return
        if re.fullmatch(r"v[0-9]+|m[0-9]{2}", low):
            return
        seen_lower.add(low)
        queries.append((prio, cleaned))

    api_routes = _extract_api_route_tokens(neutral_predicate, excerpts)
    explicit_routes = _extract_explicit_route_strings(excerpts)
    all_routes = tuple(dict.fromkeys([*api_routes, *explicit_routes]))

    for rtok in all_routes:
        _push(0, rtok)

    for rtok in all_routes:
        for seg in rtok.strip("/").split("/"):
            seg_low = seg.lower()
            if len(seg_low) >= 3 and seg_low not in _GENERIC_CONTRACT_STOPWORDS and not re.fullmatch(r"v[1-9][0-9]*", seg_low):
                _push(1, seg_low)
                if seg_low.endswith("es") and len(seg_low) >= 6:
                    _push(1, seg_low[:-2])
                elif seg_low.endswith("s") and not seg_low.endswith("ss") and len(seg_low) >= 5:
                    _push(1, seg_low[:-1])

    stem_inputs: list[str] = []
    for raw_p in area_paths:
        norm_p = _normalize_rel_path(raw_p)
        if norm_p and norm_p != ".":
            stem_inputs.append(PurePosixPath(norm_p).stem)
    for raw_label in (component_id, area_name):
        if raw_label:
            for part in re.split(r"[:/+\s]+", raw_label):
                if part:
                    stem_inputs.append(part)

    for stem in stem_inputs:
        s_low = stem.strip().lower()
        if len(s_low) >= 3 and s_low not in _GENERIC_CONTRACT_STOPWORDS:
            _push(2, s_low)
        for sub in re.split(r"[_.-]+", s_low):
            if len(sub) >= 4 and sub not in _GENERIC_CONTRACT_STOPWORDS and sub not in _GENERIC_STEM_VERBS:
                _push(2, sub)

    queries.sort(key=lambda item: item[0])
    return queries[:8]


def build_inline_contract_excerpts(
    raw_core: Any,
    area_paths: Sequence[str],
    excerpts: Sequence[Mapping[str, Any]],
    *,
    component_id: str = "",
    area_name: str = "",
    neutral_predicate: str = "",
    label_by_entity: Mapping[str, str] | None = None,
    meta_out: dict[str, dict[str, Any]] | None = None,
    max_chunks: int = _MAX_CLUB_CONTRACT_CHUNKS,
    max_chunk_chars: int = _MAX_CLUB_CONTRACT_CHUNK_CHARS,
    max_total_chars: int = _MAX_CLUB_CONTRACT_TOTAL_CHARS,
) -> tuple[list[dict[str, Any]], tuple[str, ...]]:
    """Surface bounded SAST-blind API/architecture contract chunks from ``documents`` index."""
    if raw_core is None or max_chunks <= 0 or max_total_chars <= 0:
        return [], ()
    blind = bind_cell_core(raw_core, scanner_blind=True)
    blind_indexes = getattr(blind, "indexes", None)
    if isinstance(blind_indexes, (Mapping, set, frozenset, list, tuple)) and "documents" not in blind_indexes:
        return [], ()

    query_terms = _extract_contract_query_terms(
        area_paths,
        excerpts,
        component_id=component_id,
        area_name=area_name,
        neutral_predicate=neutral_predicate,
    )
    if not query_terms:
        return [], ()

    area_path_set = {
        norm_p
        for raw_p in area_paths
        for norm_p in (_normalize_rel_path(raw_p),)
        if norm_p is not None and norm_p != "."
    }
    raw_max = getattr(getattr(raw_core, "limits", None), "max_results", 16)
    max_limit = int(raw_max) if isinstance(raw_max, int) and not isinstance(raw_max, bool) and raw_max >= 1 else 16
    search_limit = min(8, max_limit)

    candidates_by_eid: dict[str, tuple[int, int, str, int, Mapping[str, Any], list[str]]] = {}

    def _doc_type_rank(doc_kind: str, doc_path: str) -> int:
        dk = doc_kind.lower()
        p_low = doc_path.lower()
        if dk in {"openapi", "asyncapi", "protobuf", "graphql"} or any(
            tok in p_low for tok in ("openapi", "swagger", ".proto", ".graphql")
        ):
            return 0
        if dk in {"design", "threat_model", "dfd"} or any(
            tok in p_low for tok in ("design", "arch", "threat", "dfd", "spec")
        ):
            return 1
        return 2

    def _ingest_doc_row(row: Mapping[str, Any], prio: int, q_term: str) -> None:
        eid = str(row.get("identity") or "").strip()
        if not LOGICAL_ID_RE.fullmatch(eid) or eid.startswith(TOOL_OBSERVATION_PREFIX):
            return
        kind = str(row.get("kind") or eid.split(":", 2)[1])
        if kind not in _CONTRACT_DOC_ENTITY_KINDS:
            return
        if _row_has_sast_marker(row):
            return

        loc = row.get("location") if isinstance(row.get("location"), Mapping) else {}
        payload = row.get("payload") if isinstance(row.get("payload"), Mapping) else {}
        path_candidates = [
            loc.get("path"),
            payload.get("path"),
            payload.get("source_file"),
            payload.get("spec_path"),
            row.get("path"),
        ]
        if any(p is not None and _is_excluded_guidance_or_eval_path(p) for p in path_candidates):
            return
        if isinstance(row.get("name"), str) and _is_excluded_guidance_or_eval_path(row["name"]):
            return

        raw_doc_path = next((p for p in path_candidates if isinstance(p, str) and p.strip()), None)
        doc_path = _normalize_rel_path(raw_doc_path) if raw_doc_path else None
        if doc_path is None or doc_path == "." or doc_path in area_path_set:
            return
        if _is_excluded_guidance_or_eval_path(doc_path):
            return

        doc_kind = str(payload.get("document_kind") or payload.get("kind") or "contract").strip().lower()
        subtype = str(payload.get("subtype") or "").strip().lower()
        if doc_kind == "unit_test" or subtype in {"case", "heading"}:
            return
        if PurePosixPath(doc_path).name.lower().startswith("test_"):
            return

        start_ln = int(loc["start_line"]) if isinstance(loc.get("start_line"), int) and loc["start_line"] > 0 else 0
        d_rank = _doc_type_rank(doc_kind, doc_path)
        prev = candidates_by_eid.get(eid)
        if prev is None:
            candidates_by_eid[eid] = (prio, d_rank, doc_path, start_ln, row, [q_term])
        else:
            prev_prio, prev_drank, prev_p, prev_ln, prev_row, terms = prev
            if q_term not in terms:
                terms.append(q_term)
            candidates_by_eid[eid] = (min(prev_prio, prio), min(prev_drank, d_rank), prev_p, prev_ln, prev_row, terms)

    used_search = False
    if hasattr(blind, "search"):
        used_search = True
        for prio, q_term in query_terms:
            with suppress_unless_machine_fault():
                with retrieval_caller(job_id=JOB_ID, caller_kind="club_inline_contracts", if_unset=True):
                    resp = blind.search(query=q_term, indexes=("documents",), limit=search_limit)
                for row in (resp.get("results") or ()) if isinstance(resp, Mapping) else ():
                    if isinstance(row, Mapping):
                        _ingest_doc_row(row, prio, q_term)

    if not used_search and hasattr(blind, "find"):
        with suppress_unless_machine_fault():
            with retrieval_caller(job_id=JOB_ID, caller_kind="club_inline_contracts", if_unset=True):
                resp = blind.find(indexes=("documents",), limit=min(32, max_limit))
            for row in (resp.get("results") or ()) if isinstance(resp, Mapping) else ():
                if not isinstance(row, Mapping):
                    continue
                hay = f"{row.get('name', '')} {row.get('text', '')} {json.dumps(row.get('payload') or {}, sort_keys=True)}".lower()
                for prio, q_term in query_terms:
                    if q_term.lower() in hay:
                        _ingest_doc_row(row, prio, q_term)

    if not candidates_by_eid:
        return [], ()

    ordered_all = sorted(
        candidates_by_eid.items(),
        key=lambda item: (item[1][0], item[1][1], item[1][2], item[1][3], item[0]),
    )
    first_per_path: list[tuple[str, tuple[int, int, str, int, Mapping[str, Any], list[str]]]] = []
    rest_chunks: list[tuple[str, tuple[int, int, str, int, Mapping[str, Any], list[str]]]] = []
    seen_doc_paths: set[str] = set()
    for eid, entry in ordered_all:
        doc_path = entry[2]
        if doc_path not in seen_doc_paths:
            seen_doc_paths.add(doc_path)
            first_per_path.append((eid, entry))
        else:
            rest_chunks.append((eid, entry))
    prioritized_candidates = [*first_per_path, *rest_chunks]

    out_records: list[dict[str, Any]] = []
    out_eids: list[str] = []
    total_chars = 0

    for eid, (_prio, _drank, doc_path, start_ln, row, matched_terms) in prioritized_candidates:
        if len(out_records) >= max_chunks or total_chars >= max_total_chars:
            break
        loc = row.get("location") if isinstance(row.get("location"), Mapping) else {}
        payload = row.get("payload") if isinstance(row.get("payload"), Mapping) else {}
        end_ln = int(loc["end_line"]) if isinstance(loc.get("end_line"), int) and loc["end_line"] >= start_ln else start_ln

        ex_text = ""
        ex_trunc = False
        with suppress_unless_machine_fault():
            with retrieval_caller(job_id=JOB_ID, caller_kind="club_inline_contracts", if_unset=True):
                ex_resp = blind.read_excerpt(identity=eid, context_lines=0)
            ex_rows = ex_resp.get("results", ()) if isinstance(ex_resp, Mapping) else ()
            if ex_rows and isinstance(ex_rows[0], Mapping):
                loc_check = ex_rows[0].get("location") if isinstance(ex_rows[0].get("location"), Mapping) else {}
                if loc_check.get("path") and _is_excluded_guidance_or_eval_path(loc_check["path"]):
                    continue
                ex_text = str(ex_rows[0].get("excerpt") or "")
                ex_trunc = bool(ex_rows[0].get("excerpt_truncated"))

        row_text = str(row.get("text") or row.get("excerpt") or payload.get("text") or "")
        fields_obj = payload.get("fields")
        if isinstance(fields_obj, Mapping) and fields_obj and len(ex_text) <= len(row_text):
            fields_json = json.dumps(fields_obj, sort_keys=True, separators=(",", ":"))
            if TOOL_OBSERVATION_PREFIX not in fields_json:
                row_text = f"{row_text}\n{fields_json}".strip() if row_text else fields_json

        raw_chunk = ex_text if len(ex_text.strip()) >= len(row_text.strip()) else row_text
        raw_chunk = raw_chunk.strip()
        if not raw_chunk or TOOL_OBSERVATION_PREFIX in raw_chunk:
            continue

        budget = min(max_chunk_chars, max_total_chars - total_chars)
        if budget <= 0:
            break
        clipped, clipped_trunc = _clip_route_excerpt(raw_chunk, budget, matched_terms)
        if not clipped:
            continue
        total_chars += len(clipped)

        idx_num = len(out_records) + 1
        mapped_lbl = label_by_entity.get(eid) if label_by_entity is not None else None
        lbl = mapped_lbl if (isinstance(mapped_lbl, str) and mapped_lbl and not mapped_lbl.startswith("asr:")) else f"A{idx_num}"
        doc_kind = str(payload.get("document_kind") or payload.get("kind") or "contract").strip()[:48]
        rec: dict[str, Any] = {
            "label": lbl,
            "path": doc_path,
            "document_kind": doc_kind,
            "matched_terms": list(matched_terms[:4]),
            "truncated": clipped_trunc or ex_trunc,
            "excerpt": clipped,
        }
        if start_ln > 0:
            rec["lines"] = f"{start_ln}-{max(start_ln, end_ln)}"
        out_records.append(rec)
        out_eids.append(eid)
        if meta_out is not None:
            meta_entry = _extract_meta_from_row(row)
            meta_entry.setdefault("path", doc_path)
            if start_ln > 0:
                meta_entry.setdefault("lines", f"{start_ln}-{max(start_ln, end_ln)}")
            meta_out[eid] = meta_entry

    return out_records, tuple(out_eids)


def lookup_sast_blind_area_constructs(
    raw_core: Any,
    source_paths: Sequence[str],
    *,
    max_symbols: int = MAX_AREA_SYMBOLS,
    area_id: str | None = None,
) -> tuple[str, ...]:
    """Discover SAST-blind callable symbol/ast_node/entry_point/sink_site constructs across all area files."""
    if raw_core is None or not source_paths:
        return ()
    norm_paths = tuple(
        norm_sp
        for raw_sp in dict.fromkeys(source_paths)
        for norm_sp in (_normalize_rel_path(raw_sp),)
        if norm_sp is not None and not _is_excluded_target_path(norm_sp)
    )
    if not norm_paths:
        return ()
    if isinstance(raw_core, RetrievalCore):
        memo_key = (
            "club_area_constructs",
            area_id or "",
            norm_paths,
            int(max_symbols),
            raw_core.__dict__.get("find"),
            getattr(type(raw_core), "find", None),
        )
        return _core_singleflight_memo(
            raw_core,
            memo_key,
            lambda: _lookup_sast_blind_area_constructs_uncached(
                raw_core,
                norm_paths,
                max_symbols=max_symbols,
            ),
        )
    return _lookup_sast_blind_area_constructs_uncached(
        raw_core,
        norm_paths,
        max_symbols=max_symbols,
    )


def _lookup_sast_blind_area_constructs_uncached(
    raw_core: Any,
    norm_paths: tuple[str, ...],
    *,
    max_symbols: int = MAX_AREA_SYMBOLS,
) -> tuple[str, ...]:
    raw_indexes = getattr(raw_core, "indexes", None)
    if isinstance(raw_indexes, (Mapping, set, frozenset, list, tuple)):
        avail = {idx for idx in ("analysis", "graph") if idx in raw_indexes}
        if not avail:
            return ()
    else:
        avail = {"analysis", "graph"}

    blind = bind_cell_core(raw_core, scanner_blind=True)
    raw_max = getattr(getattr(raw_core, "limits", None), "max_results", 25)
    page_limit = min(100, int(raw_max)) if isinstance(raw_max, int) and not isinstance(raw_max, bool) and raw_max >= 1 else 25

    sym_by_file: dict[str, list[tuple[int, int, str]]] = {}
    ast_by_file: dict[str, list[tuple[int, str]]] = {}
    direct_ids: list[str] = []
    seen_ids: set[str] = set()

    def _paged_find(kind_name: str, rel_p: str, idx_tuple: tuple[str, ...], max_pages: int = 4) -> list[Mapping[str, Any]]:
        collected: list[Mapping[str, Any]] = []
        cursor: str | None = None
        for _ in range(max_pages):
            resp: Any = None
            with suppress_unless_machine_fault():
                with retrieval_caller(job_id=JOB_ID, caller_kind="club_area_constructs", if_unset=True):
                    resp = blind.find(kind=kind_name, path=rel_p, indexes=idx_tuple, limit=page_limit, cursor=cursor)
            if not isinstance(resp, Mapping):
                break
            rows = resp.get("results", ()) or ()
            collected.extend(r for r in rows if isinstance(r, Mapping))
            nxt = resp.get("next_cursor")
            if not resp.get("has_more") or not isinstance(nxt, str) or not nxt:
                break
            cursor = nxt
        return collected

    idx_tuple = tuple(sorted(avail))
    for norm_sp in norm_paths:
        for sym_row in _paged_find("symbol", norm_sp, idx_tuple, max_pages=4):
            sid = str(sym_row.get("identity") or "")
            if not LOGICAL_ID_RE.fullmatch(sid) or sid.startswith(TOOL_OBSERVATION_PREFIX) or sid in seen_ids:
                continue
            seen_ids.add(sid)
            loc = sym_row.get("location") if isinstance(sym_row.get("location"), Mapping) else {}
            s_line = int(loc["start_line"]) if isinstance(loc.get("start_line"), int) else 0
            payload = sym_row.get("payload") if isinstance(sym_row.get("payload"), Mapping) else None
            tier = _classify_symbol_tier(sym_row.get("name"), sym_row.get("text") or sym_row.get("summary"), payload)
            sym_by_file.setdefault(norm_sp, []).append((tier, s_line, sid))

        for dkind in ("entry_point", "sink_site"):
            for d_row in _paged_find(dkind, norm_sp, idx_tuple, max_pages=1):
                did = str(d_row.get("identity") or "")
                if LOGICAL_ID_RE.fullmatch(did) and not did.startswith(TOOL_OBSERVATION_PREFIX) and did not in seen_ids:
                    seen_ids.add(did)
                    if len(direct_ids) < 32:
                        direct_ids.append(did)

        if "analysis" in avail:
            for a_row in _paged_find("ast_node", norm_sp, ("analysis",), max_pages=2):
                aid = str(a_row.get("identity") or "")
                aname = str(a_row.get("name") or "")
                if (
                    aname in _CALLABLE_AST_SET
                    and LOGICAL_ID_RE.fullmatch(aid)
                    and not aid.startswith(TOOL_OBSERVATION_PREFIX)
                    and aid not in seen_ids
                ):
                    seen_ids.add(aid)
                    loc = a_row.get("location") if isinstance(a_row.get("location"), Mapping) else {}
                    a_line = int(loc["start_line"]) if isinstance(loc.get("start_line"), int) else 0
                    ast_by_file.setdefault(norm_sp, []).append((a_line, aid))

    selected_syms = _select_area_symbols_round_robin(sym_by_file, ast_by_file, max_symbols=max_symbols)
    return tuple(dict.fromkeys([*selected_syms, *direct_ids]))


_MAX_AREA_SOURCE_SPANS = 24
_PRIMARY_SOURCE_SPAN_INDEXES: tuple[str, ...] = ("source", "tags", "analysis", "graph", "inventory")


def lookup_sast_blind_area_source_spans(
    raw_core: Any,
    source_paths: Sequence[str],
    *,
    max_spans: int = _MAX_AREA_SOURCE_SPANS,
    area_id: str | None = None,
    meta_out: dict[str, dict[str, Any]] | None = None,
    source_ranges: Sequence[SourceRange] = (),
) -> tuple[str, ...]:
    """Discover SAST-blind ``asr:source_span:`` construct entities across area files for tool-free reconcile.

    Of a file with ``source_ranges`` only the spans that touch one of them count.
    """
    if raw_core is None or not source_paths or max_spans <= 0:
        return ()
    norm_paths = tuple(
        norm_sp
        for raw_sp in dict.fromkeys(source_paths)
        for norm_sp in (_normalize_rel_path(raw_sp),)
        if norm_sp is not None and not _is_excluded_target_path(norm_sp)
    )
    if not norm_paths:
        return ()
    parts_by_path: dict[str, list[SourceRange]] = {}
    for part in source_ranges:
        parts_by_path.setdefault(part.path, []).append(part)

    def _compute() -> tuple[tuple[str, ...], dict[str, dict[str, Any]]]:
        raw_indexes = getattr(raw_core, "indexes", None)
        if isinstance(raw_indexes, (Mapping, set, frozenset, list, tuple)):
            primary_avail = tuple(idx for idx in _PRIMARY_SOURCE_SPAN_INDEXES if idx in raw_indexes)
            fallback_avail = ("debug_symbols",) if "debug_symbols" in raw_indexes else ()
        else:
            primary_avail = _PRIMARY_SOURCE_SPAN_INDEXES
            fallback_avail = ()
        if not primary_avail and not fallback_avail:
            return (), {}

        blind = bind_cell_core(raw_core, scanner_blind=True)
        raw_max = getattr(getattr(raw_core, "limits", None), "max_results", 25)
        page_limit = (
            min(50, int(raw_max))
            if isinstance(raw_max, int) and not isinstance(raw_max, bool) and raw_max >= 1
            else 25
        )
        found_meta: dict[str, dict[str, Any]] = {}

        def _span_rows(norm_sp: str, idx_tuple: tuple[str, ...]) -> list[Mapping[str, Any]]:
            """The first page of a whole file; every page of a split one, whose spans may be anywhere in it."""
            rows: list[Mapping[str, Any]] = []
            cursor: str | None = None
            while True:
                resp: Any = None
                with suppress_unless_machine_fault():
                    with retrieval_caller(job_id=JOB_ID, caller_kind="club_area_source_spans", if_unset=True):
                        resp = blind.find(
                            kind="source_span", path=norm_sp, indexes=idx_tuple, limit=page_limit,
                            **({"cursor": cursor} if cursor else {}),
                        )
                if not isinstance(resp, Mapping):
                    return rows
                rows.extend(row for row in resp.get("results", ()) or () if isinstance(row, Mapping))
                following = resp.get("next_cursor")
                if (norm_sp not in parts_by_path or not resp.get("has_more")
                        or not isinstance(following, str) or not following or following == cursor):
                    return rows
                cursor = following

        def _split_file_rows(norm_sp: str, idx_tuple: tuple[str, ...]) -> list[Mapping[str, Any]]:
            """The rows of a split file, looked up once for all of its slices."""
            memo_key = ("club_split_file_source_spans", norm_sp, idx_tuple, page_limit,
                        raw_core.__dict__.get("find") if isinstance(raw_core, RetrievalCore) else None)
            if not isinstance(raw_core, RetrievalCore):
                return _span_rows(norm_sp, idx_tuple)
            return _core_singleflight_memo(raw_core, memo_key, lambda: _span_rows(norm_sp, idx_tuple))

        def _collect_from_indexes(idx_tuple: tuple[str, ...]) -> dict[str, list[tuple[int, str]]]:
            by_file: dict[str, list[tuple[int, str]]] = {}
            seen: set[str] = set()
            for norm_sp in norm_paths:
                parts = parts_by_path.get(norm_sp, ())
                for row in (_split_file_rows if parts else _span_rows)(norm_sp, idx_tuple):
                    sid = str(row.get("identity") or "")
                    if (
                        not sid.startswith("asr:source_span:")
                        or not LOGICAL_ID_RE.fullmatch(sid)
                        or sid.startswith(TOOL_OBSERVATION_PREFIX)
                        or row.get("index") == "observations"
                        or sid in seen
                    ):
                        continue
                    seen.add(sid)
                    loc = row.get("location") if isinstance(row.get("location"), Mapping) else {}
                    s_line = int(loc["start_line"]) if isinstance(loc.get("start_line"), int) else 0
                    e_line = int(loc["end_line"]) if isinstance(loc.get("end_line"), int) else s_line
                    if parts and not any(part.touches(s_line, e_line) for part in parts):
                        continue
                    by_file.setdefault(norm_sp, []).append((s_line, sid))
                    meta_entry = _extract_meta_from_row(row)
                    meta_entry.setdefault("path", norm_sp)
                    found_meta[sid] = meta_entry
            return by_file

        spans_by_file = _collect_from_indexes(primary_avail) if primary_avail else {}
        if not spans_by_file and fallback_avail:
            spans_by_file = _collect_from_indexes(fallback_avail)
        if not spans_by_file:
            return (), {}

        ordered_files = sorted(spans_by_file)
        for fp in ordered_files:
            spans_by_file[fp].sort()
        selected: list[str] = []
        round_idx = 0
        while len(selected) < max_spans:
            progressed = False
            for fp in ordered_files:
                bucket = spans_by_file[fp]
                if round_idx < len(bucket):
                    selected.append(bucket[round_idx][1])
                    progressed = True
                    if len(selected) >= max_spans:
                        break
            if not progressed:
                break
            round_idx += 1
        return tuple(sorted(dict.fromkeys(selected))), found_meta

    if isinstance(raw_core, RetrievalCore):
        memo_key = (
            "club_area_source_spans",
            area_id or "",
            norm_paths,
            tuple(source_ranges),
            int(max_spans),
            raw_core.__dict__.get("find"),
            getattr(type(raw_core), "find", None),
        )
        span_ids, cached_meta = _core_singleflight_memo(raw_core, memo_key, _compute)
    else:
        span_ids, cached_meta = _compute()
    if meta_out is not None and cached_meta:
        meta_out.update(cached_meta)
    return span_ids


_PEELF_DISSECTION_PRODUCER = "tool-exe-viewer:peelf_dissection/1"
_BINARY_FUNCTION_PREFIX = "asr:binary_function:"
_NATIVE_DISSECTION_SUFFIXES: frozenset[str] = frozenset({
    ".c",
    ".cc",
    ".cpp",
    ".cxx",
    ".h",
    ".hh",
    ".hpp",
    ".hxx",
    ".rs",
    ".go",
})
_MAX_INLINE_DISSECTION_CHARS = 6_000
_MAX_INLINE_PSEUDO_C_CHARS = 800
_DEBUG_SYMBOL_LOOKUP_ERRORS: tuple[type[BaseException], ...] = (
    (ValueError, KeyError, LookupError, PermissionError, AuthorityDenied)
    if isinstance(AuthorityDenied, type) and issubclass(AuthorityDenied, BaseException)
    else (ValueError, KeyError, LookupError, PermissionError)
)


def build_inline_binary_dissection_context(
    raw_core: Any,
    source_paths: Sequence[str],
    label_by_entity: Mapping[str, str] | None = None,
    *,
    max_functions: int = 8,
    meta_out: dict[str, dict[str, Any]] | None = None,
    gaps_out: list[str] | None = None,
) -> tuple[list[dict[str, Any]], tuple[str, ...]]:
    """Fetch SAST-blind ``peelf_dissection`` binary_function and DWARF/PDB layout/inline facts."""
    if raw_core is None or max_functions <= 0:
        return [], ()
    raw_indexes = getattr(raw_core, "indexes", {})
    if not isinstance(raw_indexes, (Mapping, set, frozenset, list, tuple)):
        return [], ()
    has_build_security = "build_security" in raw_indexes
    has_debug_symbols = "debug_symbols" in raw_indexes
    if not has_build_security and not has_debug_symbols:
        return [], ()
    native_paths = [
        str(sp)
        for sp in dict.fromkeys(source_paths)
        if isinstance(sp, str)
        and sp
        and not _is_excluded_guidance_or_eval_path(sp)
        and PurePosixPath(sp).suffix.lower() in _NATIVE_DISSECTION_SUFFIXES
    ]
    if not native_paths:
        return [], ()

    peelf_records: list[dict[str, Any]] = []
    peelf_eids: list[str] = []
    seen_eids: set[str] = set()

    if has_build_security:
        blind = bind_cell_core(raw_core, scanner_blind=True)
        max_res = getattr(getattr(raw_core, "limits", None), "max_results", None)
        eff_limit = min(8, max_res) if isinstance(max_res, int) and max_res > 0 else 8
        candidates: list[tuple[tuple[str, int, str, str], str, dict[str, Any]]] = []

        for sp in native_paths:
            probe_paths = (
                (sp, sp.removeprefix("source/"))
                if sp.startswith("source/")
                else (sp, f"source/{sp}")
            )
            rows: Sequence[Any] = ()
            for candidate_path in probe_paths:
                resp: Any = {}
                with suppress_unless_machine_fault():
                    with retrieval_caller(job_id=JOB_ID, caller_kind="club_inline_binary_dissection", if_unset=True):
                        resp = blind.find(
                            kind="binary_function",
                            path=candidate_path,
                            indexes=("build_security",),
                            limit=eff_limit,
                        )
                rows = resp.get("results", ()) if isinstance(resp, Mapping) else ()
                if rows:
                    break
            for row in rows or ():
                if not isinstance(row, Mapping):
                    continue
                eid = row.get("identity")
                if (
                    not isinstance(eid, str)
                    or eid.startswith(TOOL_OBSERVATION_PREFIX)
                    or not eid.startswith(_BINARY_FUNCTION_PREFIX)
                    or not LOGICAL_ID_RE.fullmatch(eid)
                    or eid in seen_eids
                ):
                    continue
                if row.get("kind") not in (None, "binary_function"):
                    continue
                payload = row.get("payload")
                if not isinstance(payload, Mapping) or payload.get("producer") != _PEELF_DISSECTION_PRODUCER:
                    continue
                seen_eids.add(eid)

                loc = row.get("location") if isinstance(row.get("location"), Mapping) else {}
                src_file = str(loc.get("path") or payload.get("source_file") or sp).strip()[:240]
                raw_line = loc.get("start_line") or loc.get("line") or payload.get("source_line") or 0
                src_line = (
                    int(raw_line)
                    if isinstance(raw_line, int) and not isinstance(raw_line, bool) and raw_line > 0
                    else None
                )
                fn_name = str(
                    payload.get("demangled_name") or payload.get("function") or row.get("name") or "unknown"
                ).strip()[:160] or "unknown"

                raw_frame = payload.get("stack_frame_bytes")
                frame_bytes = int(raw_frame) if isinstance(raw_frame, int) and not isinstance(raw_frame, bool) else None
                raw_canary = payload.get("has_stack_canary")
                has_canary = raw_canary if isinstance(raw_canary, bool) else None
                raw_ibt = payload.get("has_ibt_endbr")
                has_ibt = raw_ibt if isinstance(raw_ibt, bool) else None

                local_buffers: list[dict[str, Any]] = []
                raw_bufs = payload.get("local_buffers")
                if isinstance(raw_bufs, Sequence) and not isinstance(raw_bufs, (str, bytes, bytearray)):
                    for buf in raw_bufs[:6]:
                        if isinstance(buf, Mapping):
                            b_entry: dict[str, Any] = {}
                            if isinstance(buf.get("name"), str) and buf["name"].strip():
                                b_entry["name"] = buf["name"].strip()[:80]
                            if isinstance(buf.get("type"), str) and buf["type"].strip():
                                b_entry["type"] = buf["type"].strip()[:80]
                            sz_val = buf.get("size_bytes") if buf.get("size_bytes") is not None else buf.get("byte_size")
                            if isinstance(sz_val, int) and not isinstance(sz_val, bool):
                                b_entry["size_bytes"] = int(sz_val)
                            foff_val = buf.get("frame_offset")
                            if isinstance(foff_val, int) and not isinstance(foff_val, bool):
                                b_entry["frame_offset"] = int(foff_val)
                            if b_entry:
                                local_buffers.append(b_entry)
                        elif isinstance(buf, str) and buf.strip():
                            local_buffers.append({"name": buf.strip()[:120]})

                dominating_guards: list[Any] = []
                raw_guards = payload.get("dominating_guards")
                if isinstance(raw_guards, Sequence) and not isinstance(raw_guards, (str, bytes, bytearray)):
                    for grd in raw_guards[:6]:
                        if isinstance(grd, str) and grd.strip():
                            dominating_guards.append(grd.strip()[:160])
                        elif isinstance(grd, Mapping):
                            g_entry = {
                                gk: str(grd[gk]).strip()[:120]
                                for gk in ("address", "comparison", "branch", "instruction", "condition")
                                if isinstance(grd.get(gk), str) and str(grd.get(gk)).strip()
                            }
                            if g_entry:
                                dominating_guards.append(g_entry)

                raw_pseudo = (
                    payload.get("decompiled_pseudo_c")
                    if payload.get("decompiled_pseudo_c") is not None
                    else payload.get("pseudo_c")
                )
                pseudo_c = (
                    raw_pseudo.strip()[:_MAX_INLINE_PSEUDO_C_CHARS]
                    if isinstance(raw_pseudo, str) and raw_pseudo.strip()
                    else None
                )

                rec: dict[str, Any] = {
                    "label": "",
                    "function": fn_name,
                    "source_file": src_file,
                    "source_line": src_line,
                    "stack_frame_bytes": frame_bytes,
                    "has_stack_canary": has_canary,
                    "has_ibt_endbr": has_ibt,
                    "local_buffers": local_buffers,
                    "dominating_guards": (
                        dominating_guards if dominating_guards or compiled_function_has_no_guard(payload) else None
                    ),
                    "decompiled_pseudo_c": pseudo_c,
                }
                sort_key = (src_file, src_line or 0, fn_name, eid)
                candidates.append((sort_key, eid, rec))


        candidates.sort(key=lambda item: item[0])
        kept_peelf_eids: set[str] = set()
        for idx, (_skey, eid, rec) in enumerate(candidates[:max_functions], start=1):
            mapped_lbl = label_by_entity.get(eid) if label_by_entity is not None else None
            if isinstance(mapped_lbl, str) and mapped_lbl and not mapped_lbl.startswith("asr:"):
                lbl = mapped_lbl
            else:
                lbl = f"A{idx}"
            cand_rec = {**rec, "label": lbl}
            trial = [*peelf_records, cand_rec]
            if len(json.dumps(trial, sort_keys=True, separators=(",", ":"))) <= _MAX_INLINE_DISSECTION_CHARS:
                peelf_records.append(cand_rec)
                peelf_eids.append(eid)
                kept_peelf_eids.add(eid)
            elif cand_rec.get("decompiled_pseudo_c"):
                trimmed_rec = {**cand_rec, "decompiled_pseudo_c": None}
                if len(json.dumps([*peelf_records, trimmed_rec], sort_keys=True, separators=(",", ":"))) <= _MAX_INLINE_DISSECTION_CHARS:
                    peelf_records.append(trimmed_rec)
                    peelf_eids.append(eid)
                    kept_peelf_eids.add(eid)
                else:
                    break
            else:
                break
        seen_eids = kept_peelf_eids

    dwarf_records: list[dict[str, Any]] = []
    dwarf_eids: list[str] = []
    if has_debug_symbols:
        raw_dwarf_recs: list[dict[str, Any]] = []
        try:
            with retrieval_caller(job_id=JOB_ID, caller_kind="club_inline_debug_layouts", if_unset=True):
                raw_dwarf_recs, _ = build_compiled_debug_layouts(
                    raw_core,
                    source_paths=native_paths,
                    max_records=MAX_COMPILED_DEBUG_RECORDS,
                    max_bytes=MAX_COMPILED_DEBUG_BYTES,
                    gaps_out=gaps_out,
                )
        except _DEBUG_SYMBOL_LOOKUP_ERRORS as exc:
            raise_machine_fault(exc)
            raw_dwarf_recs = []
            if gaps_out is not None:
                gaps_out.append(f"debug symbol layout lookup failed ({type(exc).__name__})")

        for drec in raw_dwarf_recs:
            if len(dwarf_records) >= MAX_COMPILED_DEBUG_RECORDS:
                break
            if not isinstance(drec, Mapping):
                continue
            eid = drec.get("ref")
            if (
                not isinstance(eid, str)
                or eid.startswith(TOOL_OBSERVATION_PREFIX)
                or not LOGICAL_ID_RE.fullmatch(eid)
                or eid in seen_eids
            ):
                continue
            rkind = str(drec.get("kind") or "").strip()
            rname = str(drec.get("name") or "").strip()
            rsummary = str(drec.get("summary") or "").strip()
            if not rkind or not rname or not rsummary:
                continue
            src_path = drec.get("source_path")
            if isinstance(src_path, str) and _is_excluded_guidance_or_eval_path(src_path):
                continue
            next_idx = len(peelf_records) + len(dwarf_records) + 1
            mapped_lbl = label_by_entity.get(eid) if label_by_entity is not None else None
            if isinstance(mapped_lbl, str) and mapped_lbl and not mapped_lbl.startswith("asr:"):
                lbl = mapped_lbl
            else:
                lbl = f"A{next_idx}"
            model_rec: dict[str, Any] = {
                "label": lbl,
                "record_source": "dwarf_debug_symbols",
                "kind": rkind,
                "name": rname,
                "summary": rsummary,
            }
            for opt_key in (
                "byte_size",
                "type_kind",
                "members",
                "members_omitted",
                "inlined_into",
                "source_path",
                "line",
            ):
                if opt_key in drec and drec[opt_key] is not None:
                    model_rec[opt_key] = drec[opt_key]
            if "asr:" in json.dumps(model_rec, ensure_ascii=False):
                continue
            probe_list = [
                {**r, "label": r["label"] if len(r["label"]) >= 4 else "A999"}
                for r in (*dwarf_records, model_rec)
            ]
            probe_bytes = len(
                json.dumps(probe_list, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            )
            chosen_rec: dict[str, Any] | None = None
            if probe_bytes <= MAX_COMPILED_DEBUG_BYTES:
                chosen_rec = model_rec
            elif "members" in model_rec:
                slim_rec = {k: v for k, v in model_rec.items() if k not in {"members", "members_omitted"}}
                slim_probe = [
                    {**r, "label": r["label"] if len(r["label"]) >= 4 else "A999"}
                    for r in (*dwarf_records, slim_rec)
                ]
                slim_bytes = len(
                    json.dumps(slim_probe, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                )
                if slim_bytes <= MAX_COMPILED_DEBUG_BYTES:
                    chosen_rec = slim_rec
            if chosen_rec is None:
                continue
            seen_eids.add(eid)
            dwarf_records.append(chosen_rec)
            dwarf_eids.append(eid)
            if meta_out is not None:
                meta_entry: dict[str, Any] = {"name": rname[:96]}
                if isinstance(src_path, str) and src_path:
                    meta_entry["path"] = src_path
                rline = drec.get("line")
                if isinstance(rline, int) and not isinstance(rline, bool) and rline > 0:
                    meta_entry["lines"] = f"{rline}-{rline}"
                meta_out[eid] = meta_entry

    out_records = [*peelf_records, *dwarf_records]
    out_eids = (*peelf_eids, *dwarf_eids)
    return out_records, out_eids

@functools.lru_cache(maxsize=4)
def _cached_owasp_mitre_rows(repo_root_str: str) -> tuple[dict[str, list[dict[str, Any]]], dict[str, list[dict[str, Any]]]]:
    """Build CWE-keyed and ASVS-chapter-keyed ASVS 5.0 -> FM-* -> CWE -> CAPEC -> ATT&CK lookups."""
    from collections import defaultdict
    by_cwe: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_chapter: dict[str, list[dict[str, Any]]] = defaultdict(list)
    with suppress_unless_machine_fault():
        from appsec_review.owasp_workbench.crosswalk import load_crosswalk as load_owasp_cw
        ocw = load_owasp_cw(Path(repo_root_str))
        capec_by_mode: dict[str, set[str]] = defaultdict(set)
        attack_by_mode: dict[str, set[str]] = defaultdict(set)
        for ptuple in {pt for plist in ocw.paths.values() for pt in plist}:
            if len(ptuple) >= 3 and ptuple[1] in ocw.modes:
                mid = ptuple[1]
                for node in ptuple[3:]:
                    if node.startswith("CAPEC-"):
                        capec_by_mode[mid].add(node)
                    elif node.startswith("T"):
                        attack_by_mode[mid].add(node)
        for mid, mode in sorted(ocw.modes.items()):
            rec = {
                "cwe": mode.cwe,
                "failure_mode": mid,
                "label": mode.label,
                "asvs_controls": list(mode.controls[:4]),
                "capec": sorted(capec_by_mode.get(mid, ()))[:4],
                "attack": sorted(attack_by_mode.get(mid, ()))[:3],
            }
            by_cwe[mode.cwe].append(rec)
            chapters = {ctrl.split(".", 1)[0].lower() for ctrl in mode.controls if "." in ctrl}
            for ch in chapters:
                by_chapter[ch].append(rec)
    return dict(by_cwe), dict(by_chapter)


_PERSONA_ASVS_CHAPTERS_AND_CWES: Mapping[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "authentication_session": (("v6", "v7"), ("CWE-287", "CWE-384", "CWE-338", "CWE-798", "CWE-521", "CWE-613")),
    "cryptography_data_protection": (("v11", "v12"), ("CWE-327", "CWE-326", "CWE-330", "CWE-338", "CWE-295", "CWE-319")),
    "authorization_access_control": (("v8",), ("CWE-862", "CWE-863", "CWE-639", "CWE-269", "CWE-285")),
    "injection_interpreters": (("v1", "v2"), ("CWE-78", "CWE-89", "CWE-94", "CWE-79", "CWE-134", "CWE-77")),
    "filesystem_resources": (("v5",), ("CWE-22", "CWE-59", "CWE-73", "CWE-434", "CWE-377", "CWE-400")),
    "parsing_deserialization": (("v1", "v2", "v13"), ("CWE-502", "CWE-611", "CWE-20", "CWE-120", "CWE-787", "CWE-190")),
    "network_api_surface": (("v4", "v12", "v13"), ("CWE-918", "CWE-295", "CWE-327", "CWE-400", "CWE-113", "CWE-601")),
    "memory_safety_native": ((), ("CWE-120", "CWE-125", "CWE-787", "CWE-416", "CWE-415", "CWE-190", "CWE-134", "CWE-362")),
    "cloud_container_deployment": (("v14", "v12"), ("CWE-250", "CWE-269", "CWE-732", "CWE-16", "CWE-284")),
    "build_supply_chain": (("v15",), ("CWE-829", "CWE-494", "CWE-1104", "CWE-78")),
    "ci_cd_pipeline": (("v15",), ("CWE-78", "CWE-829", "CWE-250", "CWE-798")),
}


def build_inline_asvs_mitre_crosswalk(
    repository_root: Path,
    persona: str,
    *,
    max_rows: int = 10,
) -> list[dict[str, Any]]:
    """Return compact ASVS 5.0 -> Failure Mode -> CWE -> CAPEC -> ATT&CK rows for the specialist persona."""
    rows: list[dict[str, Any]] = []
    seen_modes: set[str] = set()
    with suppress_unless_machine_fault():
        by_cwe, by_chapter = _cached_owasp_mitre_rows(str(Path(repository_root).resolve()))
        chapters, prio_cwes = _PERSONA_ASVS_CHAPTERS_AND_CWES.get(persona, ((), ()))
        from appsec_review.guidance import load_persona_covers
        covers_map = load_persona_covers(Path(repository_root))
        extra_cwes = sorted({
            f"CWE-{tag.split(':', 1)[1]}"
            for tag in covers_map.get(persona, ())
            if isinstance(tag, str) and tag.startswith("cwe:") and tag.split(":", 1)[1].isdigit()
        })
        for cwe in (*prio_cwes, *extra_cwes):
            for item in by_cwe.get(cwe, ()):
                if item["failure_mode"] not in seen_modes:
                    seen_modes.add(item["failure_mode"])
                    rows.append(item)
                    if len(rows) >= max_rows:
                        return rows
        for ch in chapters:
            for item in by_chapter.get(ch, ()):
                if item["failure_mode"] not in seen_modes:
                    seen_modes.add(item["failure_mode"])
                    rows.append(item)
                    if len(rows) >= max_rows:
                        return rows
    return rows

def relabel_for_model(value: Any, label_by_entity: Mapping[str, str]) -> Any:
    """Recursively replace raw asr:... logical identities in model-facing task_input with cell labels A1..An."""
    if isinstance(value, str):
        return label_by_entity.get(value, value)
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for k, v in value.items():
            if k in {
                "observation_id",
                "participant_id",
                "sender_participant_id",
                "recipient_participant_id",
                "sender_team_id",
                "recipient_team_id",
                "assignment_id",
                "attempt_id",
                # Who asked, and when a reading was sealed, says nothing about the code and changes on a restart.
                "team_id",
                "message_id",
                "followup_id",
                "sealed_at_ns",
                "seal_sha256",
            }:
                continue
            out[str(k)] = relabel_for_model(v, label_by_entity)
        return out
    if isinstance(value, (list, tuple)):
        return [relabel_for_model(item, label_by_entity) for item in value]
    return value


def model_facing_area_entities(labelled_entities: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Return compact area_entities rows with raw 64-hex entity_id omitted so CoT operates purely on A1..An."""
    return [
        {str(k): v for k, v in ent.items() if k != "entity_id"}
        for ent in labelled_entities
    ]


def _normalize_callable_query_name(raw_name: Any) -> str | None:
    if not isinstance(raw_name, str):
        return None
    name = raw_name.strip()
    if not name or name.startswith("asr:") or "/" in name or "\\" in name:
        return None
    if " [" in name:
        name = name.split(" [", 1)[0].strip()
    if "(" in name:
        name = name.split("(", 1)[0].strip()
    if " " in name and not name.startswith("operator"):
        name = name.rsplit(" ", 1)[-1].strip()
    name = name.lstrip("*&!~")
    if not name or len(name) > 256:
        return None
    return name


_MEMBER_ACCESS_FIELD_RE = re.compile(
    r"(?:->|\.)(?P<field>[A-Za-z_][A-Za-z0-9_]{2,63})\b"
)
_STATE_PREFIX_IDENT_RE = re.compile(
    r"\b(?P<field>(?:m_|g_|s_)[A-Za-z0-9_]{2,63})\b"
)
_BACKTICK_OR_SNAKE_IDENT_RE = re.compile(
    r"(?:`(?P<bt>[A-Za-z_][A-Za-z0-9_]{3,63})`|\b(?P<sn>[a-z][a-z0-9]*_[a-z0-9_]{2,55})\b)"
)
_FIELD_STOPWORDS: frozenset[str] = frozenset({
    "c_str", "size", "length", "data", "begin", "end", "find", "rfind", "substr",
    "push_back", "emplace_back", "pop_back", "append", "insert", "erase", "clear",
    "empty", "front", "back", "first", "second", "value", "value_or", "has_value",
    "reset", "release", "get", "set", "strip", "lstrip", "rstrip", "split", "rsplit",
    "lower", "upper", "format", "encode", "decode", "read", "write", "close", "open",
    "cpp", "hpp", "cxx", "hxx", "cc", "hh", "json", "toml", "yaml", "yml", "xml",
    "html", "txt", "sql", "ini", "cfg", "conf", "lock", "java", "py", "rs", "go",
    "js", "ts", "tsx", "jsx", "exe", "dll", "elf", "bin", "out",
    "memory_corruption", "command_injection", "sql_injection", "path_traversal",
    "input_validation", "privilege_escalation", "authentication_bypass",
    "authorization_bypass", "information_disclosure", "denial_of_service",
    "race_condition", "use_after_free", "integer_overflow", "buffer_overflow",
    "format_string", "untrusted_input", "attacker_controlled", "source_file",
    "entry_point", "sink_site", "call_site", "ast_node", "source_span",
    "size_t", "ssize_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t",
    "int8_t", "int16_t", "int32_t", "int64_t", "uintptr_t", "ptrdiff_t",
})


def _extract_second_order_field_tokens(
    texts: Sequence[str],
    *,
    exclude_names: set[str] | None = None,
    max_tokens: int = 4,
) -> tuple[str, ...]:
    excluded = {n.lower() for n in (exclude_names or set()) if n}
    high_prio: list[str] = []
    low_prio: list[str] = []
    seen_low: set[str] = set()

    def _push(target: list[str], raw_tok: str) -> None:
        tok = raw_tok.strip()
        low = tok.lower()
        if (
            len(tok) < 3
            or len(tok) > 64
            or low in seen_low
            or low in _FIELD_STOPWORDS
            or low in excluded
            or low.startswith("asr_")
        ):
            return
        seen_low.add(low)
        target.append(tok)

    for text in texts:
        if not isinstance(text, str) or not text:
            continue
        for m in _MEMBER_ACCESS_FIELD_RE.finditer(text):
            end_pos = m.end()
            if end_pos < len(text) and text[end_pos] == "(":
                continue
            _push(high_prio, m.group("field"))
        for m in _STATE_PREFIX_IDENT_RE.finditer(text):
            _push(high_prio, m.group("field"))
        for m in _BACKTICK_OR_SNAKE_IDENT_RE.finditer(text):
            cand = m.group("bt") or m.group("sn")
            if cand:
                _push(low_prio, cand)

    return tuple([*high_prio, *low_prio][:max_tokens])


def _clone_caller_edges(edges: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    return [copy.deepcopy(dict(edge)) for edge in edges]


CALLER_LIST_NOTE = (
    "This caller list is not complete. A caller that is missing here is unknown, not absent; "
    "never conclude from this list that no other caller exists."
)
_MAX_CALLER_LIST_REASONS = 8
# The index build counts the branches it left out of its stored source-to-sink paths. Every lookup in the shard
# repeats that count, and it says nothing about call edges. Neither do its notes on flows, starts and sinks.
_STORED_PATH_GAP_RE = re.compile(
    r"coverage .*alternate_cpg_(?:\w+_limit: \d+ unexamined traversal branches|paths_not_followed|"
    r"flow_direction_unknown|declared_entry_without_path|sink_class_without_path|sink_class_weak_paths_only|"
    r"sink_name_without_evidence)")


def _partial_caller_list(reasons: Sequence[str]) -> dict[str, Any]:
    distinct = list(dict.fromkeys(reasons))
    shown = distinct[:_MAX_CALLER_LIST_REASONS]
    if len(distinct) > len(shown):
        shown.append(f"{len(distinct) - len(shown)} further reason(s)")
    return {"caller_list": "partial", "note": CALLER_LIST_NOTE, "reasons": shown}


def merge_partial_caller_lists(edges: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    """Return the caller edges with every "this list is partial" entry merged into one last entry."""
    callers = [edge for edge in edges if edge.get("caller_list") != "partial"]
    reasons = [str(r) for edge in edges if edge.get("caller_list") == "partial" for r in edge.get("reasons", ())]
    return [*callers, _partial_caller_list(reasons)] if len(callers) < len(edges) else callers


def _caller_answer_reasons(answer: Any, subject: str) -> list[str]:
    """Say why a caller lookup's answer may not name every caller of ``subject``."""
    if not isinstance(answer, Mapping):
        return [f"the caller lookup for {subject} failed; its callers are unknown"]
    status = answer.get("status")
    if status not in (None, "ok"):
        return [f"the caller lookup for {subject} did not finish ({status}); its callers are unknown"]
    reasons: list[str] = []
    rows = answer.get("results") or answer.get("paths") or ()
    if any(isinstance(row, Mapping) and row.get("closure_role") for row in rows):
        reasons.append(f"indirect calls the code graph could not resolve may also reach {subject}")
    elif answer.get("truncated") or answer.get("next_cursor"):
        reasons.append(f"{subject} has more callers than are listed")
    gaps = [str(gap) for gap in answer.get("coverage_gaps") or ()]
    reasons.extend(f"{subject}: {gap[:200]}" for gap in [g for g in gaps if not _STORED_PATH_GAP_RE.search(g)][:2])
    return reasons


def lookup_sast_blind_caller_entities(
    raw_core: Any,
    affected_entities: Sequence[str],
    *,
    max_callers: int = 8,
    proposition_texts: Sequence[str] = (),
    cache: dict[Any, Any] | None = None,
    lock: threading.RLock | threading.Lock | None = None,
) -> tuple[tuple[str, ...], list[dict[str, Any]]]:
    """Deterministically look up SAST-blind 1-hop callers and 2nd-order field/member writers.

    When the callers may not all be listed, or a lookup went unanswered, the last edge is a
    ``{"caller_list": "partial", ...}`` entry that says why.
    """
    if raw_core is None:
        return (), []
    clean_targets: list[str] = []
    for eid in affected_entities[:8]:
        if not isinstance(eid, str) or eid.startswith(TOOL_OBSERVATION_PREFIX) or not LOGICAL_ID_RE.fullmatch(eid):
            continue
        if eid not in clean_targets:
            clean_targets.append(eid)
    if not clean_targets:
        return (), []
    unasked = len(affected_entities) - len(affected_entities[:8])

    def _edges(found: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
        edges = _clone_caller_edges(found)
        if not unasked:
            return edges
        note = _partial_caller_list([f"callers of {unasked} further affected entities were not looked up"])
        return [dict(edge) for edge in merge_partial_caller_lists([*edges, note])]

    norm_prop_tokens = _extract_second_order_field_tokens(proposition_texts)
    sorted_targets_key = tuple(sorted(clean_targets))
    cache_key = (sorted_targets_key, norm_prop_tokens, int(max_callers))

    if cache is not None:
        hit = cache.get(cache_key) if lock is None else None
        if lock is not None:
            with lock:
                hit = cache.get(cache_key)
        if hit is not None:
            return hit[0], _edges(hit[1])

    core_dict = getattr(raw_core, "__dict__", {}) if hasattr(raw_core, "__dict__") else {}
    memo_key = (
        "club_caller_entities",
        sorted_targets_key,
        norm_prop_tokens,
        int(max_callers),
        core_dict.get("find"),
        core_dict.get("search"),
        core_dict.get("query_code_graph"),
        core_dict.get("query_call_paths"),
    )
    cached_ids, cached_edges = _core_singleflight_memo(
        raw_core,
        memo_key,
        lambda: _lookup_sast_blind_caller_entities_uncached(
            raw_core,
            tuple(clean_targets),
            max_callers=max_callers,
            prop_field_tokens=norm_prop_tokens,
        ),
    )
    if cache is not None:
        if lock is not None:
            with lock:
                cache.setdefault(cache_key, (cached_ids, cached_edges))
        else:
            cache.setdefault(cache_key, (cached_ids, cached_edges))
    return cached_ids, _edges(cached_edges)


def _lookup_sast_blind_caller_entities_uncached(
    raw_core: Any,
    clean_targets: tuple[str, ...],
    *,
    max_callers: int = 8,
    prop_field_tokens: tuple[str, ...] = (),
) -> tuple[tuple[str, ...], tuple[dict[str, Any], ...]]:
    blind = bind_cell_core(raw_core, scanner_blind=True)
    caller_ids: list[str] = []
    caller_edges: list[dict[str, Any]] = []
    partial: list[str] = []
    list_full = f"the list stops at {max_callers} entries; more were found"

    def _add_caller_id(cand: Any) -> None:
        if (
            isinstance(cand, str)
            and LOGICAL_ID_RE.fullmatch(cand)
            and not cand.startswith(TOOL_OBSERVATION_PREFIX)
            and cand not in caller_ids
        ):
            if len(caller_ids) < max_callers:
                caller_ids.append(cand)
            else:
                partial.append(list_full)

    resolved_rows: dict[str, Mapping[str, Any]] = {}
    with suppress_unless_machine_fault():
        with retrieval_caller(job_id=JOB_ID, caller_kind="club_verifier_callers", if_unset=True):
            if hasattr(blind, "resolve_identities"):
                batch_resp = blind.resolve_identities(clean_targets)
                for eid, env in (batch_resp.items() if isinstance(batch_resp, Mapping) else ()):
                    r_list = env.get("results") if isinstance(env, Mapping) else None
                    if r_list and isinstance(r_list[0], Mapping):
                        resolved_rows[str(eid)] = r_list[0]
            else:
                for eid in clean_targets:
                    r_list = blind.find(identity=eid, limit=1).get("results", ()) or ()
                    if r_list and isinstance(r_list[0], Mapping):
                        resolved_rows[eid] = r_list[0]

    def _symbol_name(subject: str) -> str:
        if not subject.startswith("asr:"):
            return subject
        return str(resolved_rows.get(subject, {}).get("name") or "a matched symbol")

    symbol_targets: list[str] = []
    cpg_sink_queries: list[tuple[str, str]] = []
    seen_cpg_queries: set[str] = set()

    def _add_cpg_query(q: Any, origin_eid: str) -> None:
        if not isinstance(q, str):
            return
        q_clean = q.strip()
        if not q_clean or q_clean in seen_cpg_queries:
            return
        seen_cpg_queries.add(q_clean)
        cpg_sink_queries.append((q_clean, origin_eid))

    artifact_prefixes = (
        "asr:executable:", "asr:library:", "asr:object_file:", "asr:build_artifact:", "asr:artifact:",
    )
    non_callable_prefixes = (
        "asr:document_record:", "asr:document_chunk:", "asr:component:", "asr:build_action:",
        "asr:compile_unit:", "asr:source_file:", "asr:precomputed_fact:", "asr:change_context_signal:",
    )

    for eid in clean_targets:
        row = resolved_rows.get(eid)
        pl = row.get("payload") if isinstance(row, Mapping) and isinstance(row.get("payload"), Mapping) else {}
        res = pl.get("result") if isinstance(pl.get("result"), Mapping) else {}
        loc = row.get("location") if isinstance(row, Mapping) and isinstance(row.get("location"), Mapping) else {}

        if eid.startswith("asr:symbol:"):
            if eid not in symbol_targets:
                symbol_targets.append(eid)
            for cand_name in (pl.get("qualified_name"), row.get("name") if isinstance(row, Mapping) else None):
                norm = _normalize_callable_query_name(cand_name)
                if norm:
                    _add_cpg_query(norm, eid)
            if not any(orig == eid for _, orig in cpg_sink_queries):
                _add_cpg_query(eid, eid)
            continue

        if eid.startswith(artifact_prefixes):
            for dbg_mode in ("graph_links", "symbol"):
                if any(orig == eid for _, orig in cpg_sink_queries) and symbol_targets:
                    break
                with suppress_unless_machine_fault():
                    with retrieval_caller(job_id=JOB_ID, caller_kind="club_verifier_callers", if_unset=True):
                        dbg = blind.query_debug_symbols(mode=dbg_mode, artifact_identity=eid, limit=12)
                    for d_row in (dbg.get("results") or ()) if isinstance(dbg, Mapping) else ():
                        if not isinstance(d_row, Mapping):
                            continue
                        d_pl = d_row.get("payload") if isinstance(d_row.get("payload"), Mapping) else {}
                        d_data = d_pl.get("data") if isinstance(d_pl.get("data"), Mapping) else {}
                        for gl in d_row.get("graph_links") or ():
                            if isinstance(gl, Mapping):
                                gsym = gl.get("graph_identity")
                                if (
                                    isinstance(gsym, str)
                                    and gsym.startswith("asr:symbol:")
                                    and LOGICAL_ID_RE.fullmatch(gsym)
                                    and gsym not in symbol_targets
                                ):
                                    symbol_targets.append(gsym)
                        for fn_cand in (
                            d_data.get("demangled_name"),
                            d_pl.get("demangled_name"),
                            d_pl.get("symbol_name"),
                            d_row.get("name"),
                        ):
                            norm = _normalize_callable_query_name(fn_cand)
                            if (
                                norm
                                and norm not in {"main", "_start", "__libc_start_main"}
                                and not norm.startswith(("std::", "__gnu_cxx::", "nlohmann::", "_Z"))
                            ):
                                _add_cpg_query(norm, eid)
                                break
            if not any(orig == eid for _, orig in cpg_sink_queries):
                derived_ir_or_spans: list[str] = []
                with suppress_unless_machine_fault():
                    with retrieval_caller(job_id=JOB_ID, caller_kind="club_verifier_callers", if_unset=True):
                        tr = blind.trace(
                            identity=eid,
                            relations=("DERIVED_FROM", "LINKS_INTO", "COMPILES_TO", "DEFINES"),
                            depth=2,
                            limit=12,
                        )
                    for t_row in (tr.get("results") or ()) if isinstance(tr, Mapping) else ():
                        if not isinstance(t_row, Mapping):
                            continue
                        for ep_key in ("source_id", "target_id", "identity"):
                            ep = t_row.get(ep_key)
                            if not isinstance(ep, str) or not LOGICAL_ID_RE.fullmatch(ep):
                                continue
                            if ep.startswith("asr:symbol:") and ep not in symbol_targets:
                                symbol_targets.append(ep)
                            elif ep.startswith(("asr:ir_entity:", "asr:source_span:")) and len(derived_ir_or_spans) < 4 and ep not in derived_ir_or_spans:
                                derived_ir_or_spans.append(ep)
                if derived_ir_or_spans and hasattr(blind, "resolve_identities"):
                    with suppress_unless_machine_fault():
                        with retrieval_caller(job_id=JOB_ID, caller_kind="club_verifier_callers", if_unset=True):
                            d_batch = blind.resolve_identities(derived_ir_or_spans)
                        for deid in derived_ir_or_spans:
                            denv = d_batch.get(deid) if isinstance(d_batch, Mapping) else None
                            dr_list = denv.get("results") if isinstance(denv, Mapping) else None
                            if dr_list and isinstance(dr_list[0], Mapping):
                                drow = dr_list[0]
                                dpl = drow.get("payload") if isinstance(drow.get("payload"), Mapping) else {}
                                for fn_cand in (dpl.get("demangled_name"), dpl.get("function"), drow.get("name")):
                                    norm = _normalize_callable_query_name(fn_cand)
                                    if norm and norm not in {"main", "_start", "__libc_start_main"}:
                                        _add_cpg_query(norm, eid)
                                        break
            continue

        if eid.startswith("asr:binary_function:"):
            for fn_cand in (pl.get("demangled_name"), pl.get("function"), row.get("name") if isinstance(row, Mapping) else None):
                norm = _normalize_callable_query_name(fn_cand)
                if norm:
                    _add_cpg_query(norm, eid)
                    short_sym = norm.rsplit("::", 1)[-1]
                    with suppress_unless_machine_fault():
                        with retrieval_caller(job_id=JOB_ID, caller_kind="club_verifier_callers", if_unset=True):
                            sym_hits = blind.find(kind="symbol", name=short_sym, limit=2).get("results", ()) or ()
                        for sh in sym_hits:
                            sid = sh.get("identity") if isinstance(sh, Mapping) else None
                            if (
                                isinstance(sid, str)
                                and sid.startswith("asr:symbol:")
                                and LOGICAL_ID_RE.fullmatch(sid)
                                and sid not in symbol_targets
                            ):
                                symbol_targets.append(sid)
                    break
            continue

        for holder_key in ("enclosing_function", "function", "callee"):
            holder = res.get(holder_key) or pl.get(holder_key)
            if isinstance(holder, Mapping):
                enc_sym = holder.get("symbol") or holder.get("identity")
                if (
                    isinstance(enc_sym, str)
                    and enc_sym.startswith("asr:symbol:")
                    and LOGICAL_ID_RE.fullmatch(enc_sym)
                    and enc_sym not in symbol_targets
                ):
                    symbol_targets.append(enc_sym)
                for fn_cand in (holder.get("qualified_name"), holder.get("name")):
                    norm = _normalize_callable_query_name(fn_cand)
                    if norm:
                        _add_cpg_query(norm, eid)

        if eid.startswith("asr:sink_site:"):
            _add_cpg_query(eid, eid)
        elif not eid.startswith(non_callable_prefixes):
            loc_path = loc.get("path")
            loc_line = loc.get("start_line")
            if isinstance(loc_path, str) and loc_path and isinstance(loc_line, int) and loc_line >= 1:
                with suppress_unless_machine_fault():
                    with retrieval_caller(job_id=JOB_ID, caller_kind="club_verifier_callers", if_unset=True):
                        sl = blind.query_cpg_slice(path=loc_path, line=loc_line, max_depth=1, limit=2)
                    for s_node in (sl.get("results") or ()) if isinstance(sl, Mapping) else ():
                        if isinstance(s_node, Mapping):
                            fn_id = s_node.get("function_id")
                            if isinstance(fn_id, str) and fn_id.startswith("cpg:fn:"):
                                _add_cpg_query(fn_id, eid)
                                break
            if not any(orig == eid for _, orig in cpg_sink_queries):
                norm = _normalize_callable_query_name(row.get("name") if isinstance(row, Mapping) else None)
                if norm:
                    _add_cpg_query(norm, eid)
                elif row is None:
                    _add_cpg_query(eid, eid)

    unresolved_syms = [s for s in symbol_targets[:4] if s not in resolved_rows]
    if unresolved_syms:
        with suppress_unless_machine_fault():
            with retrieval_caller(job_id=JOB_ID, caller_kind="club_verifier_callers", if_unset=True):
                if hasattr(blind, "resolve_identities"):
                    sym_batch = blind.resolve_identities(unresolved_syms)
                    for seid, senv in (sym_batch.items() if isinstance(sym_batch, Mapping) else ()):
                        r_list = senv.get("results") if isinstance(senv, Mapping) else None
                        if r_list and isinstance(r_list[0], Mapping):
                            resolved_rows[str(seid)] = r_list[0]
        for seid in unresolved_syms:
            srow = resolved_rows.get(seid)
            if isinstance(srow, Mapping):
                spl = srow.get("payload") if isinstance(srow.get("payload"), Mapping) else {}
                for cand_name in (spl.get("qualified_name"), srow.get("name")):
                    norm = _normalize_callable_query_name(cand_name)
                    if norm:
                        _add_cpg_query(norm, seid)

    if len(symbol_targets) > 4:
        partial.append(f"callers of {len(symbol_targets) - 4} further matched symbols were not looked up")
    for sym_eid in symbol_targets[:4]:
        cg_resp: Any = None
        with suppress_unless_machine_fault():
            with retrieval_caller(job_id=JOB_ID, caller_kind="club_verifier_callers", if_unset=True):
                cg_resp = blind.query_code_graph(mode="callers", subject=sym_eid, depth=1, limit=6)
        partial.extend(_caller_answer_reasons(cg_resp, _symbol_name(sym_eid)))
        with suppress_unless_machine_fault():
            for row in (cg_resp.get("results") or ()) if isinstance(cg_resp, Mapping) else ():
                # An unresolved indirect call site may call anything; it is not evidence of a caller.
                if not isinstance(row, Mapping) or row.get("closure_role"):
                    continue
                cs_id = row.get("identity")
                pl = row.get("payload") if isinstance(row.get("payload"), Mapping) else {}
                res = pl.get("result") if isinstance(pl.get("result"), Mapping) else {}
                caller_info = res.get("caller") if isinstance(res.get("caller"), Mapping) else {}
                caller_sym = caller_info.get("symbol")
                _add_caller_id(caller_sym)
                _add_caller_id(cs_id)
                if len(caller_edges) < max_callers:
                    edge_doc: dict[str, Any] = {"target_id": sym_eid, "hops": int(row.get("depth") or 1)}
                    if isinstance(caller_sym, str) and not caller_sym.startswith(TOOL_OBSERVATION_PREFIX):
                        edge_doc["source_id"] = caller_sym
                    if isinstance(cs_id, str) and not cs_id.startswith(TOOL_OBSERVATION_PREFIX):
                        edge_doc["call_site"] = cs_id
                    matched = row.get("matched_symbol")
                    if isinstance(matched, Mapping) and not matched.get("exact"):
                        edge_doc["target_matched_by"] = str(matched.get("method"))
                    caller_edges.append(edge_doc)
                else:
                    partial.append(list_full)

    resolved_caller_sym_cache: dict[tuple[str, str], str | None] = {}

    def _resolve_caller_logical_id(caller_name: Any, caller_path: Any) -> str | None:
        norm_fn = _normalize_callable_query_name(caller_name) or ""
        norm_path = str(caller_path).strip() if isinstance(caller_path, str) else ""
        cache_key = (norm_path, norm_fn)
        if cache_key in resolved_caller_sym_cache:
            return resolved_caller_sym_cache[cache_key]
        found_id: str | None = None
        short_fn = norm_fn.rsplit("::", 1)[-1] if norm_fn else ""
        with suppress_unless_machine_fault():
            with retrieval_caller(job_id=JOB_ID, caller_kind="club_verifier_callers", if_unset=True):
                if norm_path and short_fn and "graph" in getattr(blind, "indexes", {}):
                    g_hits = blind.find(kind="symbol", path=norm_path, indexes=("graph",), limit=20).get("results", ()) or ()
                    for gh in g_hits:
                        if not isinstance(gh, Mapping):
                            continue
                        gname = _normalize_callable_query_name(gh.get("name")) or ""
                        gid = gh.get("identity")
                        if (
                            isinstance(gid, str)
                            and LOGICAL_ID_RE.fullmatch(gid)
                            and not gid.startswith(TOOL_OBSERVATION_PREFIX)
                            and (gname == norm_fn or gname == short_fn or gname.endswith("::" + short_fn))
                        ):
                            found_id = gid
                            break
                if found_id is None:
                    for q_kwargs in (
                        ({"kind": "symbol", "path": norm_path, "name": norm_fn, "limit": 1} if norm_path and norm_fn else None),
                        ({"kind": "symbol", "path": norm_path, "name": short_fn, "limit": 1} if norm_path and short_fn and short_fn != norm_fn else None),
                        ({"kind": "symbol", "name": norm_fn, "limit": 1} if norm_fn else None),
                        ({"kind": "source_file", "path": norm_path, "limit": 1} if norm_path else None),
                    ):
                        if not q_kwargs:
                            continue
                        hits = blind.find(**q_kwargs).get("results", ()) or ()
                        if hits and isinstance(hits[0], Mapping):
                            hid = hits[0].get("identity")
                            if isinstance(hid, str) and LOGICAL_ID_RE.fullmatch(hid) and not hid.startswith(TOOL_OBSERVATION_PREFIX):
                                found_id = hid
                                break
        resolved_caller_sym_cache[cache_key] = found_id
        return found_id

    if len(cpg_sink_queries) > 6:
        partial.append(f"call paths to {len(cpg_sink_queries) - 6} further matched functions were not looked up")
    for sink_query, origin_eid in cpg_sink_queries[:6]:
        resp: Any = None
        with suppress_unless_machine_fault():
            with retrieval_caller(job_id=JOB_ID, caller_kind="club_verifier_callers", if_unset=True):
                resp = blind.query_call_paths(sink=sink_query, max_hops=2, limit=6)
        if resp is None:
            with suppress_unless_machine_fault():
                with retrieval_caller(job_id=JOB_ID, caller_kind="club_verifier_callers", if_unset=True):
                    resp = blind.query_call_paths(target=sink_query, max_hops=2, limit=6)
        partial.extend(_caller_answer_reasons(resp, _symbol_name(sink_query)))
        for row in (resp.get("results") or resp.get("paths") or ()) if isinstance(resp, Mapping) else ():
            if not isinstance(row, Mapping):
                continue
            for k in ("source_id", "caller_id", "entry_id", "identity"):
                _add_caller_id(row.get(k))
            nodes = row.get("nodes") or row.get("steps")
            if isinstance(nodes, (list, tuple)):
                for n in nodes:
                    nid = n.get("identity") if isinstance(n, Mapping) else n
                    _add_caller_id(nid)
            hops_list = row.get("hops")
            resolved_src_eid: str | None = None
            compact_hops: list[dict[str, Any]] = []
            if isinstance(hops_list, (list, tuple)):
                for idx, h in enumerate(hops_list):
                    if not isinstance(h, Mapping):
                        continue
                    for ev in h.get("evidence") or ():
                        if isinstance(ev, Mapping):
                            _add_caller_id(ev.get("identity"))
                    if idx == 0 and len(caller_ids) < max_callers:
                        resolved_src_eid = _resolve_caller_logical_id(
                            h.get("source_name") or row.get("source_name"),
                            h.get("path"),
                        )
                        _add_caller_id(resolved_src_eid)
                    compact_hops.append({
                        "step_index": int(h.get("step_index", idx)),
                        "source_name": h.get("source_name"),
                        "target_name": h.get("target_name"),
                        "edge_kind": h.get("edge_kind"),
                        "path": h.get("path"),
                        "line": h.get("line"),
                        "resolution_tier": h.get("resolution_tier"),
                        **{key: h[key] for key in ("edge_subtype", "flow_direction") if h.get(key)},
                    })
            # A path back to a caller, over a flow of unknown direction or into a closure doesn't say that its start calls.
            calls = row.get("path_kind") in {None, "calls"}
            if len(caller_edges) < max_callers:
                edge_entry: dict[str, Any] = {
                    k: v for k, v in row.items()
                    if k in {"source_id", "target_id", "caller", "callee", "entry_id", "nodes"}
                }
                if resolved_src_eid:
                    edge_entry["source_id"] = resolved_src_eid
                edge_entry.setdefault("target_id", origin_eid)
                if not calls:
                    edge_entry["path_kind"] = row["path_kind"]
                if row.get("source_name") and "caller" not in edge_entry:
                    edge_entry["caller" if calls else "path_start"] = row.get("source_name")
                if row.get("sink_name") and "callee" not in edge_entry:
                    edge_entry["callee"] = row.get("sink_name")
                if compact_hops:
                    edge_entry["hops"] = compact_hops
                elif "hops" in row:
                    edge_entry["hops"] = row["hops"]
                caller_edges.append(edge_entry)
            else:
                partial.append(list_full)

    looked_up = list(dict.fromkeys(_symbol_name(q) for q in (*symbol_targets[:4], *(q for q, _ in cpg_sink_queries[:6]))))
    if looked_up and all("path_kind" in edge for edge in caller_edges):
        partial.append(f"no caller was found for {', '.join(looked_up[:3])}; this does not show that there is none")

    # 2nd-order struct-field / member / state-variable writer lookup (strictly SAST-blind).
    callable_names = {q.rsplit("::", 1)[-1] for q, _ in cpg_sink_queries if not q.startswith("asr:")}
    span_texts: list[str] = []
    target_paths: set[str] = set()
    for eid in clean_targets:
        r_row = resolved_rows.get(eid)
        if not isinstance(r_row, Mapping):
            continue
        r_loc = r_row.get("location") if isinstance(r_row.get("location"), Mapping) else {}
        r_path = _normalize_rel_path(r_loc.get("path")) if isinstance(r_loc.get("path"), str) else None
        if r_path:
            target_paths.add(r_path)
        for text_key in ("text", "excerpt"):
            t_val = r_row.get(text_key) or (
                r_row["payload"].get(text_key) if isinstance(r_row.get("payload"), Mapping) else None
            )
            if isinstance(t_val, str) and t_val.strip():
                span_texts.append(t_val)
        if (
            not prop_field_tokens
            and len(span_texts) < 2
            and r_path
            and isinstance(r_loc.get("start_line"), int)
            and r_loc["start_line"] >= 1
            and hasattr(blind, "read_source_lines")
        ):
            s_ln = max(1, int(r_loc["start_line"]) - 2)
            e_ln = min(s_ln + 28, max(s_ln, int(r_loc.get("end_line") or (s_ln + 24))))
            with suppress_unless_machine_fault():
                with retrieval_caller(job_id=JOB_ID, caller_kind="club_verifier_callers", if_unset=True):
                    sl_res = blind.read_source_lines(path=r_path, start_line=s_ln, end_line=e_ln)
                sl_doc = sl_res[0] if isinstance(sl_res, tuple) else sl_res
                if isinstance(sl_doc, Mapping) and isinstance(sl_doc.get("lines"), (list, tuple)):
                    span_texts.append("\n".join(str(ln) for ln in sl_doc["lines"][:30]))

    field_tokens = _extract_second_order_field_tokens(
        (*prop_field_tokens, *span_texts),
        exclude_names=callable_names,
        max_tokens=4,
    )
    if field_tokens and len(caller_ids) < max_callers:
        blind_indexes = getattr(blind, "indexes", None)
        sast_blind_search_indexes = tuple(
            idx
            for idx in ("source", "symbols", "ast", "graph")
            if idx not in SCANNER_BLIND_FORBIDDEN_INDEXES
            and (not isinstance(blind_indexes, (Mapping, set, frozenset, list, tuple)) or idx in blind_indexes)
        )
        sast_blind_find_indexes = tuple(
            idx
            for idx in ("symbols", "ast", "graph", "source")
            if idx not in SCANNER_BLIND_FORBIDDEN_INDEXES
            and (not isinstance(blind_indexes, (Mapping, set, frozenset, list, tuple)) or idx in blind_indexes)
        )
        target_set = set(clean_targets)
        seen_writer_keys: set[tuple[str, str]] = set()

        def _record_field_writer(writer_eid: str, field_tok: str, writer_path: str | None) -> None:
            if (
                not isinstance(writer_eid, str)
                or not LOGICAL_ID_RE.fullmatch(writer_eid)
                or writer_eid.startswith(TOOL_OBSERVATION_PREFIX)
                or writer_eid in target_set
            ):
                return
            _add_caller_id(writer_eid)
            if writer_eid not in caller_ids:
                return
            wkey = (writer_eid, field_tok)
            if wkey not in seen_writer_keys and len(caller_edges) < max_callers:
                seen_writer_keys.add(wkey)
                edge_doc: dict[str, Any] = {
                    "source_id": writer_eid,
                    "target_id": clean_targets[0],
                    "edge_kind": "second_order_field_writer",
                    "field": field_tok,
                }
                if writer_path:
                    edge_doc["path"] = writer_path
                caller_edges.append(edge_doc)

        for field_tok in field_tokens:
            if len(caller_ids) >= max_callers:
                break
            candidate_rows: list[Mapping[str, Any]] = []
            if hasattr(blind, "find") and sast_blind_find_indexes:
                for find_kwargs in (
                    {"kind": "symbol", "name": field_tok, "indexes": sast_blind_find_indexes, "limit": 4},
                    {"name": field_tok, "indexes": sast_blind_find_indexes, "limit": 4},
                ):
                    with suppress_unless_machine_fault():
                        with retrieval_caller(job_id=JOB_ID, caller_kind="club_verifier_callers", if_unset=True):
                            f_resp = blind.find(**find_kwargs)
                        for f_row in (f_resp.get("results") or ()) if isinstance(f_resp, Mapping) else ():
                            if isinstance(f_row, Mapping):
                                candidate_rows.append(f_row)
                    if candidate_rows:
                        break
            if hasattr(blind, "search") and sast_blind_search_indexes:
                with suppress_unless_machine_fault():
                    with retrieval_caller(job_id=JOB_ID, caller_kind="club_verifier_callers", if_unset=True):
                        s_resp = blind.search(query=field_tok, indexes=sast_blind_search_indexes, limit=6)
                    for s_row in (s_resp.get("results") or ()) if isinstance(s_resp, Mapping) else ():
                        if isinstance(s_row, Mapping):
                            candidate_rows.append(s_row)

            writer_files_seen: list[str] = []
            for crow in candidate_rows:
                if len(caller_ids) >= max_callers:
                    break
                if _row_has_sast_marker(crow):
                    continue
                ceid = str(crow.get("identity") or "").strip()
                ckind = str(crow.get("kind") or "").strip()
                if (
                    not LOGICAL_ID_RE.fullmatch(ceid)
                    or ceid.startswith(TOOL_OBSERVATION_PREFIX)
                    or ckind == "tool_observation"
                    or crow.get("index") == "observations"
                ):
                    continue
                cloc = crow.get("location") if isinstance(crow.get("location"), Mapping) else {}
                raw_cp = cloc.get("path") or (
                    crow["payload"].get("path") if isinstance(crow.get("payload"), Mapping) else None
                ) or (crow.get("name") if ckind == "source_file" else None)
                norm_cp = _normalize_rel_path(raw_cp) if isinstance(raw_cp, str) else None
                if norm_cp is not None and (
                    _is_excluded_target_path(norm_cp)
                    or _is_excluded_guidance_or_eval_path(norm_cp)
                    or is_vendor_source_path(norm_cp)
                ):
                    continue
                if norm_cp and norm_cp not in writer_files_seen and len(writer_files_seen) < 3:
                    writer_files_seen.append(norm_cp)
                if ckind != "source_file":
                    _record_field_writer(ceid, field_tok, norm_cp)
                elif norm_cp and norm_cp not in target_paths:
                    _record_field_writer(ceid, field_tok, norm_cp)

            if hasattr(blind, "find") and sast_blind_find_indexes:
                sym_idxs = tuple(i for i in ("symbols", "graph") if i in sast_blind_find_indexes) or sast_blind_find_indexes
                for w_path in writer_files_seen[:2]:
                    if len(caller_ids) >= max_callers:
                        break
                    with suppress_unless_machine_fault():
                        with retrieval_caller(job_id=JOB_ID, caller_kind="club_verifier_callers", if_unset=True):
                            sym_resp = blind.find(kind="symbol", path=w_path, indexes=sym_idxs, limit=6)
                        for srow in (sym_resp.get("results") or ()) if isinstance(sym_resp, Mapping) else ():
                            if not isinstance(srow, Mapping) or _row_has_sast_marker(srow):
                                continue
                            seid = str(srow.get("identity") or "").strip()
                            sname = _normalize_callable_query_name(srow.get("name")) or ""
                            if seid and seid not in target_set and sname.rsplit("::", 1)[-1] not in callable_names:
                                _record_field_writer(seid, field_tok, w_path)
                                if len(caller_ids) >= max_callers:
                                    break

    if partial:
        caller_edges.append(_partial_caller_list(partial))
    return tuple(caller_ids), tuple(caller_edges)


def _clamp_str(val: Any, max_len: int, default: str = "unspecified") -> str:
    if not isinstance(val, str):
        return default[:max_len]
    s = val.strip()
    if not s:
        return default[:max_len]
    return s[:max_len]


def _dedup_cap_tokens(val: Any, max_items: int) -> list[Any]:
    if not isinstance(val, list):
        return []
    out: list[Any] = []
    seen: set[str] = set()
    for item in val:
        key = str(item).strip()
        if not key or key in seen:
            continue
        seen.add(key)
        out.append(key[:128])
        if len(out) >= max_items:
            break
    return out


def _ordered_area_entities(
    base_entity_ids: Iterable[str],
    extra_entity_ids: Iterable[str] = (),
) -> tuple[str, ...]:
    base_clean = sorted({
        eid for eid in base_entity_ids
        if isinstance(eid, str) and LOGICAL_ID_RE.fullmatch(eid) and not eid.startswith(TOOL_OBSERVATION_PREFIX)
    })
    base_set = frozenset(base_clean)
    extra_clean = sorted({
        eid for eid in extra_entity_ids
        if isinstance(eid, str)
        and eid not in base_set
        and LOGICAL_ID_RE.fullmatch(eid)
        and not eid.startswith(TOOL_OBSERVATION_PREFIX)
    })
    return (*base_clean, *extra_clean)


def _build_area_view(
    entity_ids: Iterable[str],
    source_paths: Iterable[str],
    *,
    entity_meta: Mapping[str, Mapping[str, Any]] | None = None,
) -> tuple[_ClubAreaView, list[dict[str, Any]]]:
    clean_ids = list(dict.fromkeys(
        eid for eid in entity_ids
        if isinstance(eid, str) and LOGICAL_ID_RE.fullmatch(eid) and not eid.startswith(TOOL_OBSERVATION_PREFIX)
    ))
    labels: dict[str, str] = {}
    entries: list[dict[str, Any]] = []
    for idx, eid in enumerate(clean_ids, start=1):
        label = f"A{idx}"
        labels[label] = eid
        kind = eid.split(":", 2)[1]
        entry: dict[str, Any] = {"label": label, "entity_id": eid, "kind": kind}
        if entity_meta is not None and eid in entity_meta:
            for mk, mv in entity_meta[eid].items():
                if mv is not None:
                    entry[mk] = mv
        entries.append(entry)
    paths = frozenset(str(p) for p in source_paths if isinstance(p, str) and p)
    return _ClubAreaView(
        labels=labels,
        locator_paths=paths,
        packaged_refs=frozenset(clean_ids),
    ), entries


class _ClubCellCore:
    """SAST-blind retrieval adapter bound to ``scope.read_view_sha256`` with timeline hooks."""

    scanner_blind: bool = True

    def __init__(
        self,
        raw_core: Any,
        *,
        scope: DissectionBoardScope,
        capability: CellCapability,
        on_tool_result: Callable[[str, Mapping[str, Any], Any], None] | None = None,
    ) -> None:
        view_id = getattr(raw_core, "view_identity", None)
        if view_id != scope.read_view_sha256:
            raise IntegrityError("RetrievalCore view_identity disagrees with DissectionBoardScope.read_view_sha256")
        if getattr(raw_core, "manifest_sha256", None) != scope.manifest_sha256:
            raise IntegrityError("RetrievalCore manifest_sha256 disagrees with DissectionBoardScope")
        self._blind: ScannerBlindRetrievalCore = bind_cell_core(
            raw_core,
            capability=capability,
            scanner_blind=True,
        )
        self.run_id = scope.run_id
        self.manifest_sha256 = scope.manifest_sha256
        self.read_view_sha256 = scope.read_view_sha256
        self._on_tool_result = on_tool_result

    @property
    def indexes(self) -> Any:
        return self._blind.indexes

    def expand(self, **kwargs: Any) -> dict[str, Any]:
        resp = self._blind.expand(**kwargs)
        if self._on_tool_result is not None:
            self._on_tool_result(EXPAND_TOOL, kwargs, resp)
        return resp

    def dataset_inventory(self, indexes: Iterable[str] | None = None) -> dict[str, Any]:
        return self._blind.dataset_inventory(indexes)

    def resolve_identities(self, identities: Iterable[str], *, indexes: Iterable[str] | None = None) -> dict[str, Any]:
        return self._blind.resolve_identities(identities, indexes=indexes)

    def __getattr__(self, name: str) -> Any:
        target = getattr(self._blind, name)
        if not callable(target):
            return target

        def _wrapped(*args: Any, **kwargs: Any) -> Any:
            resp = target(*args, **kwargs)
            if self._on_tool_result is not None and isinstance(resp, Mapping):
                self._on_tool_result(name, kwargs, resp)
            return resp

        return _wrapped


def _extract_response_identities(response: Any) -> tuple[str, ...]:
    found: list[str] = []
    seen: set[str] = set()

    def _walk(val: Any) -> None:
        if isinstance(val, str):
            if LOGICAL_ID_RE.fullmatch(val) and not val.startswith(TOOL_OBSERVATION_PREFIX) and val not in seen:
                seen.add(val)
                found.append(val)
        elif isinstance(val, Mapping):
            for k, v in val.items():
                if k in {"identity", "source_identity", "ast_identity", "logical_id", "source_id", "target_id", "entity"}:
                    _walk(v)
                elif k in {"results", "relationships", "citations", "affected_entities", "counterevidence_citations"}:
                    _walk(v)
        elif isinstance(val, (list, tuple)):
            for item in val:
                _walk(item)

    _walk(response)
    return tuple(found)


AREAS_PER_CONFIGURED_BUDGET = 64


def budgets_for_board(budgets: IndependentClubBudgetSettings, areas: int) -> IndependentClubBudgetSettings:
    """Scale the whole-job totals with the board: the configured amounts cover 64 areas."""
    def scaled(amount: int) -> int:
        return max(amount, -(-amount * areas // AREAS_PER_CONFIGURED_BUDGET))

    return replace(
        budgets,
        max_model_turns=scaled(budgets.max_model_turns),
        max_input_tokens=scaled(budgets.max_input_tokens),
        max_output_tokens=scaled(budgets.max_output_tokens),
        max_retrieval_queries=scaled(budgets.max_retrieval_queries),
    )


class ClubBudgetAndMetrics:
    """Thread-safe tracker enforcing club-wide turn/token/query budgets and recording role/team metrics."""

    def __init__(self, settings: IndependentClubSettings, *, areas: int = 0) -> None:
        self._budgets = budgets_for_board(settings.budgets, areas)
        self._lock = threading.Lock()
        self._denied_budget: str | None = None
        self._reserved_turns = 0
        self._reserved_input = 0
        self._reserved_output = 0
        self._settled_turns = 0
        self._settled_input = 0
        self._settled_output = 0
        self._queries_used = 0
        self._queries_denied = 0
        self._inflight = 0
        self._peak_inflight = 0
        self._inflight_by_model: Counter[str] = Counter()
        self._peak_inflight_by_model: dict[str, int] = {}
        self._reservations: dict[str, tuple[int, int]] = {}
        self._call_rows: list[dict[str, Any]] = []
        self._area_turnarounds: list[dict[str, Any]] = []

    @property
    def peak_inflight_calls(self) -> int:
        with self._lock:
            return self._peak_inflight

    @property
    def peak_inflight_by_model(self) -> dict[str, int]:
        with self._lock:
            return dict(self._peak_inflight_by_model)

    def can_reserve_turn(self) -> tuple[bool, str | None]:
        with self._lock:
            if self._settled_turns + self._reserved_turns >= self._budgets.max_model_turns:
                return False, "max_model_turns"
            if self._settled_input >= self._budgets.max_input_tokens:
                return False, "max_input_tokens"
            if self._settled_output >= self._budgets.max_output_tokens:
                return False, "max_output_tokens"
            return True, None

    def exhausted_budget(self) -> str | None:
        """The budget that stops the club now, or the last one that refused a call."""
        stopped = self.can_reserve_turn()[1]
        with self._lock:
            return stopped or self._denied_budget

    def reserve_call(self, *, max_input_tokens: int, max_output_tokens: int) -> str:
        with self._lock:
            denied: str | None = None
            if self._settled_turns + self._reserved_turns >= self._budgets.max_model_turns:
                denied = "max_model_turns"
            elif self._settled_input + self._reserved_input + max_input_tokens > self._budgets.max_input_tokens:
                denied = "max_input_tokens"
            elif self._settled_output + self._reserved_output + max_output_tokens > self._budgets.max_output_tokens:
                denied = "max_output_tokens"
            if denied is not None:
                self._denied_budget = denied
                raise CellBudgetExceeded(denied)
            rid = uuid4().hex
            self._reservations[rid] = (max_input_tokens, max_output_tokens)
            self._reserved_turns += 1
            self._reserved_input += max_input_tokens
            self._reserved_output += max_output_tokens
            return rid

    def settle_call(self, reservation_id: str, *, usage: Usage, dispatched: bool) -> None:
        with self._lock:
            req_in, req_out = self._reservations.pop(reservation_id, (0, 0))
            self._reserved_turns = max(0, self._reserved_turns - 1)
            self._reserved_input = max(0, self._reserved_input - req_in)
            self._reserved_output = max(0, self._reserved_output - req_out)
            if dispatched:
                self._settled_turns += 1
                self._settled_input += int(usage.input_tokens or 0)
                self._settled_output += int(usage.output_tokens or 0)

    def enter_inflight(self, model: str | None = None) -> None:
        with self._lock:
            self._inflight += 1
            if self._inflight > self._peak_inflight:
                self._peak_inflight = self._inflight
            if model:
                cur_m = self._inflight_by_model[model] + 1
                self._inflight_by_model[model] = cur_m
                if cur_m > self._peak_inflight_by_model.get(model, 0):
                    self._peak_inflight_by_model[model] = cur_m

    def exit_inflight(self, model: str | None = None) -> None:
        with self._lock:
            self._inflight = max(0, self._inflight - 1)
            if model:
                nxt_m = max(0, self._inflight_by_model.get(model, 0) - 1)
                if nxt_m > 0:
                    self._inflight_by_model[model] = nxt_m
                else:
                    self._inflight_by_model.pop(model, None)

    def charge_queries(self, allowed: int, denied: int, *, role: Role, team_id: str) -> None:
        with self._lock:
            self._queries_used += max(0, int(allowed))
            self._queries_denied += max(0, int(denied))
            self._call_rows.append({
                "kind": "retrieval",
                "role": role.value,
                "team_id": team_id,
                "allowed": max(0, int(allowed)),
                "denied": max(0, int(denied)),
            })

    def remaining_query_budget(self) -> int:
        with self._lock:
            return max(0, self._budgets.max_retrieval_queries - (self._queries_used + self._queries_denied))

    def record_model_call(
        self,
        *,
        role: Role,
        team_id: str,
        status: str,
        duration_ms: int,
        input_tokens: int,
        output_tokens: int,
    ) -> None:
        with self._lock:
            self._call_rows.append({
                "kind": "model_call",
                "role": role.value,
                "team_id": team_id,
                "status": status,
                "duration_ms": max(0, int(duration_ms)),
                "input_tokens": max(0, int(input_tokens)),
                "output_tokens": max(0, int(output_tokens)),
            })

    def record_area_turnaround(self, *, team_id: str, area_id: str, duration_ms: int, closed: bool) -> None:
        with self._lock:
            self._area_turnarounds.append({
                "team_id": team_id,
                "area_id": area_id,
                "duration_ms": max(0, int(duration_ms)),
                "closed": bool(closed),
            })

    def to_metrics_document(
        self,
        *,
        run_id: str,
        attempt_id: str,
        target_snapshot: str,
        manifest_sha256: str,
        settings: IndependentClubSettings,
        teams: int,
        propositions_deduplicated: int = 0,
    ) -> dict[str, Any]:
        with self._lock:
            rows = list(self._call_rows)
            areas = list(self._area_turnarounds)
            settled_turns = self._settled_turns
            settled_in = self._settled_input
            settled_out = self._settled_output
            queries_used = self._queries_used
            queries_denied = self._queries_denied
            peak_inflight = self._peak_inflight

        by_role: dict[str, dict[str, Any]] = {}
        for role in CLUB_ROLES:
            r_calls = [r for r in rows if r["kind"] == "model_call" and r["role"] == role.value]
            r_rets = [r for r in rows if r["kind"] == "retrieval" and r["role"] == role.value]
            succ_lat = [r["duration_ms"] for r in r_calls if r["status"] == "succeeded"]
            all_lat = [r["duration_ms"] for r in r_calls]
            prof = settings.model_for_role(role)
            by_role[role.value] = {
                "provider": prof.provider,
                "model": prof.model,
                "calls_total": len(r_calls),
                "succeeded": sum(1 for r in r_calls if r["status"] == "succeeded"),
                "failed": sum(1 for r in r_calls if r["status"] == "failed"),
                "timed_out": sum(1 for r in r_calls if r["status"] == "timed_out"),
                "input_tokens": sum(r["input_tokens"] for r in r_calls),
                "output_tokens": sum(r["output_tokens"] for r in r_calls),
                "p50_ms": _quantile_ms(succ_lat, 0.50),
                "p95_ms": _quantile_ms(succ_lat, 0.95),
                "max_ms": max(succ_lat) if succ_lat else None,
                "all_calls_p50_ms": _quantile_ms(all_lat, 0.50),
                "timeout_ceiling_seconds": prof.timeout_seconds,
                "retrieval_queries_allowed": sum(r["allowed"] for r in r_rets),
                "retrieval_queries_denied": sum(r["denied"] for r in r_rets),
            }

        team_ids = sorted({r["team_id"] for r in rows} | {a["team_id"] for a in areas})
        by_team: dict[str, dict[str, Any]] = {}
        for tid in team_ids:
            t_calls = [r for r in rows if r["kind"] == "model_call" and r["team_id"] == tid]
            t_rets = [r for r in rows if r["kind"] == "retrieval" and r["team_id"] == tid]
            t_areas = [a for a in areas if a["team_id"] == tid]
            succ_lat = [r["duration_ms"] for r in t_calls if r["status"] == "succeeded"]
            by_team[tid] = {
                "calls_total": len(t_calls),
                "succeeded": sum(1 for r in t_calls if r["status"] == "succeeded"),
                "failed": sum(1 for r in t_calls if r["status"] == "failed"),
                "timed_out": sum(1 for r in t_calls if r["status"] == "timed_out"),
                "input_tokens": sum(r["input_tokens"] for r in t_calls),
                "output_tokens": sum(r["output_tokens"] for r in t_calls),
                "p50_ms": _quantile_ms(succ_lat, 0.50),
                "p95_ms": _quantile_ms(succ_lat, 0.95),
                "max_ms": max(succ_lat) if succ_lat else None,
                "retrieval_queries_allowed": sum(r["allowed"] for r in t_rets),
                "retrieval_queries_denied": sum(r["denied"] for r in t_rets),
                "areas_attempted": len(t_areas),
                "areas_closed": sum(1 for a in t_areas if a["closed"]),
                "area_turnaround_ms": [a["duration_ms"] for a in t_areas],
            }

        area_ms = [a["duration_ms"] for a in areas if a["closed"]]
        return {
            "schema": METRICS_SCHEMA,
            "run_id": run_id,
            "attempt_id": attempt_id,
            "target_snapshot": target_snapshot,
            "manifest_sha256": manifest_sha256,
            "cohort": COHORT_ID,
            "teams_configured": teams,
            "max_concurrent_inflight_calls": settings.max_concurrent_inflight_calls,
            "max_concurrent_inflight_observed": peak_inflight,
            "club_manager_model_calls": 0,
            "budgets_for_board": {
                "model_turns": self._budgets.max_model_turns,
                "input_tokens": self._budgets.max_input_tokens,
                "output_tokens": self._budgets.max_output_tokens,
                "retrieval_queries": self._budgets.max_retrieval_queries,
            },
            "totals": {
                "model_turns": settled_turns,
                "input_tokens": settled_in,
                "output_tokens": settled_out,
                "retrieval_queries_allowed": queries_used,
                "retrieval_queries_denied": queries_denied,
                "propositions_deduplicated": int(propositions_deduplicated),
                "area_turnaround_p50_ms": _quantile_ms(area_ms, 0.50),
                "area_turnaround_p95_ms": _quantile_ms(area_ms, 0.95),
                "area_turnaround_max_ms": max(area_ms) if area_ms else None,
            },
            "by_role": by_role,
            "by_team": by_team,
            "area_turnarounds": areas,
        }


def _classify_failure(
    exc: BaseException | None,
    outcome: CellOutcome | None,
) -> tuple[AssignmentLifecycle, FailureLayer, str]:
    if exc is not None:
        if isinstance(exc, (subprocess.SubprocessError, FileNotFoundError)):
            return AssignmentLifecycle.CLI_FAILED, FailureLayer.CLI, f"{type(exc).__name__}: {str(exc)[:200]}"
        if isinstance(exc, CopilotRoutingError):
            return AssignmentLifecycle.MODEL_FAILED, FailureLayer.MODEL, exc.code
        if isinstance(exc, ProviderError):
            code = str(getattr(exc, "code", "") or "").lower()
            detail = getattr(exc, "provider_detail", None)
            status = detail.get("status_code") if isinstance(detail, Mapping) else None
            routed = detail.get("routed_model") if isinstance(detail, Mapping) else None
            extra = f", status={status}" if status is not None else ""
            if routed:
                extra += f", routed_model={routed}"
            label = f"ProviderError({code}{extra}): {str(exc)[:200]}"
            if "cli" in code or "subprocess" in code or "executable" in code:
                return AssignmentLifecycle.CLI_FAILED, FailureLayer.CLI, label
            return AssignmentLifecycle.MODEL_FAILED, FailureLayer.MODEL, label
        if isinstance(exc, ModelOutputError):
            return AssignmentLifecycle.SCHEMA_FAILED, FailureLayer.SCHEMA, f"ModelOutputError: {str(exc)[:200]}"
        if isinstance(exc, (TimeoutError, CellBudgetExceeded, ExecutionLimit)):
            return AssignmentLifecycle.MODEL_FAILED, FailureLayer.MODEL, f"{type(exc).__name__}: {str(exc)[:200]}"
        return AssignmentLifecycle.WRAPPER_FAILED, FailureLayer.WRAPPER, f"{type(exc).__name__}: {str(exc)[:200]}"

    if outcome is None:
        return AssignmentLifecycle.WRAPPER_FAILED, FailureLayer.WRAPPER, "missing_cell_outcome"

    status = outcome.record.status
    reasons = "; ".join(gap.reason for gap in outcome.gaps) or status.value
    if status is CellStatus.INVALID or any(
        gap.gap_class in {GapClass.SCHEMA_ERROR, GapClass.AUTHORITY_ERROR} for gap in outcome.gaps
    ):
        return AssignmentLifecycle.SCHEMA_FAILED, FailureLayer.SCHEMA, reasons[:240]
    if status in {CellStatus.TIMED_OUT, CellStatus.FAILED, CellStatus.BLOCKED, CellStatus.CANCELED}:
        return AssignmentLifecycle.MODEL_FAILED, FailureLayer.MODEL, reasons[:240]
    return AssignmentLifecycle.WRAPPER_FAILED, FailureLayer.WRAPPER, reasons[:240]


_SELECTION_BLOCKS = 64


def _selection_blocks(area_ids: Sequence[str], max_areas: int | str) -> tuple[tuple[str, ...], ...]:
    """The board cut into fixed groups; a team chooses within one group, however many teams there are.

    With an area limit there are at most that many groups, so a choice decides what is left out.
    """
    ids = tuple(dict.fromkeys(area_ids))
    size = len(ids) // _SELECTION_BLOCKS if max_areas == ALL else math.ceil(len(ids) / max(1, int(max_areas)))
    size = max(1, min(8, size))
    return tuple(ids[start:start + size] for start in range(0, len(ids), size))


def _request_view(task_input: Mapping[str, Any]) -> dict[str, Any]:
    """The task input with its messages in the order of what they say, not of when they came.

    ``relabel_for_model`` leaves out who asked, when, and in which attempt.
    """
    view = dict(task_input)
    if view.get("delivered_inbox_messages"):
        view["delivered_inbox_messages"] = sorted(
            view["delivered_inbox_messages"], key=lambda msg: canonical_digest(relabel_for_model(msg, {}))
        )
    return view


def _context_copy(
    held: tuple[Any, ...], meta_out: dict[str, dict[str, Any]] | None,
) -> tuple[list[dict[str, Any]], tuple[str, ...]]:
    records, eids, meta = held
    if meta_out is not None:
        meta_out.update(meta)
    return [dict(item) for item in records], eids


def _deterministic_area_selection_payload(area: ComponentBoardItem) -> dict[str, Any]:
    paths_preview = ", ".join(area.source_paths[:4]) or area.name
    return {
        "schema": LEAD_SELECTION_OUTPUT_SCHEMA,
        "area_id": area.area_id,
        "selection_reason": (
            f"Deterministic board fallback selected available first-party area {area.area_id} ({paths_preview})."
        )[:500],
        "outside_in_question": (
            f"What interface contracts, caller authentication/authorization rules, input/size/path constraints, "
            f"and configuration invariants apply to {paths_preview}?"
        )[:780],
        "inside_out_question": (
            f"How do the functions and handlers in {paths_preview} validate inputs, enforce bounds/guards, "
            f"manage lifetime/concurrency, and invoke downstream operations?"
        )[:780],
        "shared_boundaries_noted": [str(b).strip()[:256] for b in area.shared_boundaries[:8] if str(b).strip()],
    }


def _make_selection_expander(
    schemas: ClubSchemaSet,
    allowed_area_ids: Sequence[str] = (),
) -> Callable[[Mapping[str, Any], LabelTable], Expansion]:
    allowed_set = frozenset(str(a).strip() for a in allowed_area_ids if str(a).strip())

    def _expand(raw: Mapping[str, Any], _labels: LabelTable) -> Expansion:
        exp = Expansion()
        if not isinstance(raw, Mapping):
            exp.errors.append("selection output must be a JSON object")
            return exp
        candidate = dict(raw)
        raw_bounds = candidate.get("shared_boundaries_noted")
        if isinstance(raw_bounds, list) and len(raw_bounds) > 16:
            candidate["shared_boundaries_noted"] = [str(x).strip()[:256] for x in raw_bounds[:16] if str(x).strip()]
            exp.note(f"shared_boundaries_noted truncated from {len(raw_bounds)} to schema cap 16")
        errs = schemas.errors("lead-selection", candidate)
        raw = candidate
        if errs:
            exp.errors.extend(errs)
            return exp
        blank = [name for name in ("area_id", "selection_reason", "outside_in_question", "inside_out_question")
                 if not raw[name].strip()]
        if blank:
            exp.errors.extend(f"{name} must not be blank" for name in blank)
            return exp
        chosen_id = str(raw["area_id"]).strip()
        if allowed_set and chosen_id not in allowed_set:
            exp.errors.append(
                f"area_id {chosen_id!r} is not in available_areas ({', '.join(sorted(allowed_set)[:8])})"
            )
            return exp
        exp.result = {
            "schema": LEAD_SELECTION_OUTPUT_SCHEMA,
            "area_id": chosen_id,
            "selection_reason": str(raw["selection_reason"]).strip(),
            "outside_in_question": str(raw["outside_in_question"]).strip(),
            "inside_out_question": str(raw["inside_out_question"]).strip(),
            "shared_boundaries_noted": [str(item).strip() for item in raw["shared_boundaries_noted"] if str(item).strip()],
        }
        return exp

    return _expand


def _is_retryable_assignment_failure(exc: BaseException | None, fail_layer: FailureLayer) -> bool:
    if isinstance(exc, CopilotRoutingError) or (isinstance(exc, ProviderError) and not exc.retryable):
        return False
    return fail_layer in {FailureLayer.CLI, FailureLayer.MODEL, FailureLayer.WRAPPER}


def _norm_area_path_variants(raw_path: Any) -> tuple[str, ...]:
    norm = _normalize_rel_path(raw_path)
    if norm is None:
        return ()
    if norm.startswith("source/"):
        stripped = _normalize_rel_path(norm.removeprefix("source/"))
        return (norm, stripped) if stripped else (norm,)
    return (norm, f"source/{norm}")


def _verify_area_sast_blind_identities(
    raw_core: Any,
    candidate_ids: Iterable[str],
    area_source_paths: Iterable[str],
    area_graph_scopes: Iterable[str] = (),
) -> tuple[str, ...]:
    """Verify candidate logical identities belong to ``area_source_paths`` or ``area_graph_scopes`` (SAST-blind)."""
    if raw_core is None:
        return ()
    owned_paths: set[str] = set()
    for p in area_source_paths:
        owned_paths.update(_norm_area_path_variants(p))
    owned_scopes = frozenset(str(s) for s in area_graph_scopes if isinstance(s, str) and s)
    if not owned_paths and not owned_scopes:
        return ()
    clean_cands = tuple(dict.fromkeys(
        str(cid).strip()
        for cid in candidate_ids
        if isinstance(cid, str)
        and LOGICAL_ID_RE.fullmatch(cid.strip())
        and not cid.strip().startswith(TOOL_OBSERVATION_PREFIX)
    ))
    if not clean_cands:
        return ()

    blind = bind_cell_core(raw_core, scanner_blind=True)
    verified: list[str] = []

    def _row_matches_area(row: Mapping[str, Any]) -> bool:
        if row.get("index") == "observations" or row.get("kind") == "tool_observation":
            return False
        loc = row.get("location") if isinstance(row.get("location"), Mapping) else {}
        payload = row.get("payload") if isinstance(row.get("payload"), Mapping) else {}
        subj = payload.get("subject") if isinstance(payload.get("subject"), Mapping) else {}
        for cand_p in (
            loc.get("path"),
            payload.get("path"),
            payload.get("source_file"),
            payload.get("file"),
            subj.get("path"),
            row.get("name") if row.get("kind") == "source_file" else None,
        ):
            for vp in _norm_area_path_variants(cand_p):
                if vp in owned_paths:
                    return True
        sc = payload.get("scope") if isinstance(payload.get("scope"), Mapping) else {}
        scope_id = sc.get("scope_id") or payload.get("scope_id")
        return bool(isinstance(scope_id, str) and scope_id in owned_scopes)

    resolved_batch: Any = None
    with suppress_unless_machine_fault():
        with retrieval_caller(job_id=JOB_ID, caller_kind="club_area_cite_verify", if_unset=True):
            resolved_batch = blind.resolve_identities(clean_cands)

    unresolved_after_batch: list[str] = []
    for cid in clean_cands:
        matched = False
        if isinstance(resolved_batch, Mapping):
            env = resolved_batch.get(cid)
            rows = env.get("results", ()) if isinstance(env, Mapping) else ()
            if any(isinstance(r, Mapping) and _row_matches_area(r) for r in rows):
                verified.append(cid)
                matched = True
        if not matched:
            unresolved_after_batch.append(cid)

    for cid in unresolved_after_batch:
        with suppress_unless_machine_fault():
            with retrieval_caller(job_id=JOB_ID, caller_kind="club_area_cite_verify", if_unset=True):
                f_rows = blind.find(identity=cid, limit=1).get("results", ()) or ()
            if any(isinstance(r, Mapping) and _row_matches_area(r) for r in f_rows):
                verified.append(cid)

    return tuple(dict.fromkeys(verified))


def _resolve_club_citations(
    raw_tokens: Sequence[Any],
    labels: LabelTable,
    exp: Expansion,
    field_name: str,
    *,
    require_non_empty: bool,
    raw_core: Any = None,
    area_source_paths: Sequence[str] = (),
    area_graph_scopes: Sequence[str] = (),
) -> list[str]:
    if any(isinstance(tok, str) and tok.startswith(TOOL_OBSERVATION_PREFIX) for tok in raw_tokens):
        exp.errors.append(f"{field_name} contains forbidden SAST tool_observation identity")
    if raw_core is not None and (area_source_paths or area_graph_scopes):
        unseen_raw = [
            tok.strip()
            for tok in raw_tokens
            if isinstance(tok, str)
            and LOGICAL_ID_RE.fullmatch(tok.strip())
            and not tok.strip().startswith(TOOL_OBSERVATION_PREFIX)
            and labels.resolve(tok.strip()) is None
        ]
        if unseen_raw:
            admitted_raw = _verify_area_sast_blind_identities(
                raw_core, unseen_raw, area_source_paths, area_graph_scopes
            )
            if admitted_raw:
                labels.know(admitted_raw)
    resolved, dropped = labels.resolve_all(raw_tokens)
    if any(c.startswith(TOOL_OBSERVATION_PREFIX) for c in resolved):
        exp.errors.append(f"{field_name} contains forbidden SAST tool_observation identity")
    if require_non_empty:
        if not resolved:
            exp.errors.append(f"{field_name} unresolved: {', '.join(dropped) or 'empty'}")
        elif dropped:
            exp.note(f"{field_name} dropped unresolved labels: {', '.join(dropped)}")
    else:
        if raw_tokens and not resolved:
            exp.errors.append(f"{field_name} unresolved: {', '.join(dropped)}")
        elif dropped:
            exp.note(f"{field_name} dropped unresolved labels: {', '.join(dropped)}")
    return resolved


def _make_observation_expander(
    schemas: ClubSchemaSet,
    expected_direction: ReadingDirection,
    *,
    raw_core: Any = None,
    area_source_paths: Sequence[str] = (),
    area_graph_scopes: Sequence[str] = (),
    cuts: dict[str, tuple[int, int]] | None = None,
) -> Callable[[Mapping[str, Any], LabelTable], Expansion]:
    """``cuts`` gets, by part of the answer, how much there was and how much of it was taken."""
    cut = {} if cuts is None else cuts

    def _expand(raw: Mapping[str, Any], labels: LabelTable) -> Expansion:
        cut.clear()
        exp = Expansion()
        if not isinstance(raw, Mapping):
            exp.errors.append("reviewer observation must be a JSON object")
            return exp
        candidate = dict(raw)
        raw_limits = candidate.get("uncertainty_and_limits")
        if (
            isinstance(raw_limits, list)
            and raw_limits
            and all(isinstance(item, str) and item.strip() for item in raw_limits)
        ):
            joined = "; ".join(item.strip() for item in raw_limits)
            if len(joined) > 2000:
                cut["uncertainty_and_limits (characters)"] = len(joined), 2000
            candidate["uncertainty_and_limits"] = joined[:2000]
            exp.note("uncertainty_and_limits normalized from string list")
        for s_field, s_cap in (
            ("prediction", 2000),
            ("observation_summary", 4000),
            ("strongest_counterevidence", 2000),
            ("uncertainty_and_limits", 2000),
        ):
            if isinstance(candidate.get(s_field), str) and len(candidate[s_field]) > s_cap:
                cut[f"{s_field} (characters)"] = len(candidate[s_field]), s_cap
                candidate[s_field] = candidate[s_field][:s_cap].rstrip()
                exp.note(f"{s_field} clamped to {s_cap} chars")
        for opt_field, opt_cap in (("missing_fact", 1000), ("missing_supplier", 256)):
            if isinstance(candidate.get(opt_field), str):
                stripped_opt = candidate[opt_field].strip()
                candidate[opt_field] = stripped_opt[:opt_cap] if stripped_opt else None
        for c_field, c_cap in (("citations", 64), ("counterevidence_citations", 32)):
            if isinstance(candidate.get(c_field), list):
                distinct = len(_dedup_cap_tokens(candidate[c_field], len(candidate[c_field])))
                if distinct > c_cap:
                    cut[c_field] = distinct, c_cap
                candidate[c_field] = _dedup_cap_tokens(candidate[c_field], c_cap)
        errs = schemas.errors("reviewer-observation", candidate)
        if errs:
            exp.errors.extend(errs)
            return exp
        if candidate.get("direction") != expected_direction.value:
            exp.errors.append(
                f"observation direction {candidate.get('direction')!r} must equal {expected_direction.value!r}"
            )
            return exp
        cites = _resolve_club_citations(
            candidate["citations"],
            labels,
            exp,
            "citations",
            require_non_empty=True,
            raw_core=raw_core,
            area_source_paths=area_source_paths,
            area_graph_scopes=area_graph_scopes,
        )
        counter_cites = _resolve_club_citations(
            candidate["counterevidence_citations"],
            labels,
            exp,
            "counterevidence_citations",
            require_non_empty=False,
            raw_core=raw_core,
            area_source_paths=area_source_paths,
            area_graph_scopes=area_graph_scopes,
        )
        if exp.errors:
            return exp
        exp.result = {
            "schema": REVIEWER_OBSERVATION_OUTPUT_SCHEMA,
            "direction": expected_direction.value,
            "prediction": str(candidate["prediction"]).strip(),
            "observation_summary": str(candidate["observation_summary"]).strip(),
            "citations": cites,
            "strongest_counterevidence": str(candidate["strongest_counterevidence"]).strip(),
            "counterevidence_citations": counter_cites,
            "uncertainty_and_limits": str(candidate["uncertainty_and_limits"]).strip(),
            "missing_fact": None if candidate["missing_fact"] is None else str(candidate["missing_fact"]).strip() or None,
            "missing_supplier": (
                None if candidate["missing_supplier"] is None else str(candidate["missing_supplier"]).strip() or None
            ),
        }
        return exp

    return _expand


_IDENT_WORD_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _label_table_construct_entities(labels: LabelTable) -> tuple[str, ...]:
    return tuple(
        eid
        for eid in labels.labels.values()
        if isinstance(eid, str)
        and ":" in eid
        and not eid.startswith(TOOL_OBSERVATION_PREFIX)
        and eid.split(":", 2)[1] in _CONSTRUCT_ANCHOR_KINDS
    )


def _enrich_proposition_construct_entities(
    *,
    aff: list[str],
    cites: list[str],
    prop_texts: Sequence[str],
    labels: LabelTable,
    raw_core: Any = None,
    area_source_paths: Sequence[str] = (),
    reader_observations: Sequence[Mapping[str, Any]] = (),
    entity_meta_cache: dict[str, dict[str, Any]] | None = None,
    meta_lock: threading.RLock | threading.Lock | None = None,
    precomputed_area_constructs: tuple[str, ...] | None = None,
) -> tuple[list[str], list[str], bool]:
    """Enrich file-only or misbound non-callable propositions with grounded SAST-blind function constructs."""
    only_file_or_indirect = bool(aff) and all(
        eid.split(":", 2)[1] in _FILE_OR_INDIRECT_CONSTRUCT_KINDS for eid in aff if ":" in eid
    )
    if only_file_or_indirect:
        promoted = [
            eid for eid in cites
            if ":" in eid and eid.split(":", 2)[1] in _CONSTRUCT_ANCHOR_KINDS
        ]
        if promoted:
            return list(dict.fromkeys([*promoted[:4], *aff])), cites, True

    known_eids: list[str] = list(dict.fromkeys([
        *aff,
        *cites,
        *labels.labels.values(),
        *(
            str(oc)
            for obs in reader_observations
            if isinstance(obs, Mapping)
            for oc in (*(obs.get("citations") or ()), *(obs.get("counterevidence_citations") or ()))
            if isinstance(oc, str) and LOGICAL_ID_RE.fullmatch(oc) and not oc.startswith(TOOL_OBSERVATION_PREFIX)
        ),
    ]))
    extra_constructs = (
        precomputed_area_constructs
        if precomputed_area_constructs is not None
        else (
            lookup_sast_blind_area_constructs(raw_core, area_source_paths)
            if raw_core is not None and area_source_paths
            else ()
        )
    )
    for extra_cid in extra_constructs:
        if extra_cid not in known_eids:
            known_eids.append(extra_cid)

    meta_map = (
        lookup_sast_blind_entity_meta(raw_core, known_eids, cache=entity_meta_cache, lock=meta_lock)
        if raw_core is not None
        else dict(entity_meta_cache or {})
    )

    area_file_paths: set[str] = set()
    for p in area_source_paths:
        area_file_paths.update(_norm_area_path_variants(p))
    cited_file_paths: set[str] = set()
    for eid in (*aff, *cites):
        m = meta_map.get(eid) or {}
        if isinstance(m.get("path"), str):
            variants = set(_norm_area_path_variants(m["path"]))
            if not area_file_paths or (variants & area_file_paths):
                cited_file_paths.update(variants)
    if not cited_file_paths:
        cited_file_paths.update(area_file_paths)
    if not cited_file_paths:
        for eid in (*aff, *cites):
            m = meta_map.get(eid) or {}
            if isinstance(m.get("path"), str):
                cited_file_paths.update(_norm_area_path_variants(m["path"]))
    if not cited_file_paths:
        return aff, cites, False

    combined_text = " \n ".join(t for t in prop_texts if isinstance(t, str) and t.strip())

    # Check if current aff is non-file yet consists purely of non-callable/destructor symbols unmentioned in text.
    can_replace_misbound_non_callable = False
    if not only_file_or_indirect and aff and combined_text:
        all_misbound = True
        for eid in aff:
            ekind = eid.split(":", 2)[1] if ":" in eid else ""
            if ekind != "symbol":
                all_misbound = False
                break
            em = meta_map.get(eid) or {}
            ename = str(em.get("name") or "").strip()
            eunqual = ename.rsplit("::", 1)[-1].rsplit(".", 1)[-1].strip()
            etier = _classify_symbol_tier(
                ename, "", {"symbol_kind": em["symbol_kind"]} if "symbol_kind" in em else None
            )
            if etier <= 1 or not eunqual:
                all_misbound = False
                break
            clean_unqual = eunqual.lstrip("~")
            if clean_unqual and re.search(rf"(?<![A-Za-z0-9_]){re.escape(clean_unqual)}(?![A-Za-z0-9_])", combined_text):
                all_misbound = False
                break
        can_replace_misbound_non_callable = all_misbound

    if not only_file_or_indirect and not can_replace_misbound_non_callable:
        return aff, cites, False

    # Collect SAST-blind callable constructs belonging to the cited file(s).
    callable_candidates: list[tuple[int, int, str, str, str]] = []
    construct_in_file: set[str] = set()
    kind_order = {"symbol": 0, "entry_point": 1, "sink_site": 2, "binary_function": 3, "ast_node": 4}
    for cid in known_eids:
        if ":" not in cid or cid.startswith(TOOL_OBSERVATION_PREFIX):
            continue
        ckind = cid.split(":", 2)[1]
        if ckind not in _CONSTRUCT_ANCHOR_KINDS:
            continue
        cm = meta_map.get(cid) or {}
        cpath = cm.get("path")
        if not isinstance(cpath, str) or not (set(_norm_area_path_variants(cpath)) & cited_file_paths):
            continue
        construct_in_file.add(cid)
        if ckind not in kind_order:
            continue
        raw_nm = str(cm.get("name") or "").strip()
        unqual = raw_nm.rsplit("::", 1)[-1].rsplit(".", 1)[-1].strip()
        sym_k = str(cm.get("symbol_kind") or "").strip()
        tier = (
            _classify_symbol_tier(raw_nm, "", {"symbol_kind": sym_k} if sym_k else None)
            if ckind == "symbol"
            else 0
        )
        if tier <= 1 and unqual and _IDENT_WORD_RE.fullmatch(unqual):
            callable_candidates.append((tier, kind_order[ckind], unqual, raw_nm, cid))

    obs_cite_lists: list[set[str]] = []
    obs_union: list[str] = []
    for obs in reader_observations:
        if not isinstance(obs, Mapping):
            continue
        oset: set[str] = set()
        for oc in (obs.get("citations") or ()):
            ocs = str(oc).strip()
            if ocs in construct_in_file:
                oset.add(ocs)
                if ocs not in obs_union:
                    obs_union.append(ocs)
        if oset:
            obs_cite_lists.append(oset)

    chosen: list[str] = []
    if combined_text and callable_candidates:
        by_unqual: dict[str, list[tuple[int, int, str]]] = {}
        for tier, k_ord, unqual, raw_nm, cid in callable_candidates:
            if len(unqual) < 2:
                continue
            matched_text = bool(
                (raw_nm and raw_nm != unqual and raw_nm in combined_text)
                or re.search(rf"(?<![A-Za-z0-9_~]){re.escape(unqual)}(?![A-Za-z0-9_])", combined_text)
            )
            if matched_text:
                by_unqual.setdefault(unqual, []).append((tier, k_ord, cid))
        if len(by_unqual) == 1:
            only_matches = sorted(next(iter(by_unqual.values())))
            chosen = [only_matches[0][2]]
        elif len(by_unqual) > 1 and obs_union:
            obs_set = set(obs_union)
            corroborated = {
                uq: [item for item in items if item[2] in obs_set]
                for uq, items in by_unqual.items()
            }
            corroborated = {uq: items for uq, items in corroborated.items() if items}
            if len(corroborated) == 1:
                only_matches = sorted(next(iter(corroborated.values())))
                chosen = [only_matches[0][2]]

    if not chosen and only_file_or_indirect and obs_union:
        callable_id_set = {cid for _, _, _, _, cid in callable_candidates}
        if len(obs_cite_lists) >= 2:
            shared_obs = obs_cite_lists[0].intersection(*obs_cite_lists[1:])
            shared_callables = [cid for cid in obs_union if cid in shared_obs and cid in callable_id_set]
            if len(shared_callables) == 1:
                chosen = shared_callables
            elif not shared_callables and len(shared_obs) == 1:
                chosen = [next(iter(shared_obs))]
        if not chosen:
            obs_callables = [cid for cid in obs_union if cid in callable_id_set]
            if len(obs_callables) == 1:
                chosen = obs_callables
            elif not obs_callables and len(obs_union) == 1:
                chosen = list(obs_union)

    if not chosen:
        return aff, cites, False

    labels.know(chosen)
    if can_replace_misbound_non_callable:
        new_cites = list(dict.fromkeys([*cites, *aff, *chosen]))
        return list(dict.fromkeys(chosen)), new_cites, True
    new_aff = list(dict.fromkeys([*chosen[:4], *aff]))
    new_cites = list(dict.fromkeys([*cites, *chosen[:4]]))
    return new_aff, new_cites, True


def _make_reconciliation_expander(
    schemas: ClubSchemaSet,
    *,
    raw_core: Any = None,
    area_source_paths: Sequence[str] = (),
    area_graph_scopes: Sequence[str] = (),
    reader_observations: Sequence[Mapping[str, Any]] = (),
    entity_meta_cache: dict[str, dict[str, Any]] | None = None,
    meta_lock: threading.RLock | threading.Lock | None = None,
    precomputed_area_constructs: tuple[str, ...] | None = None,
    tool_free: bool = False,
    cuts: dict[str, tuple[int, int]] | None = None,
) -> Callable[[Mapping[str, Any], LabelTable], Expansion]:
    """``cuts`` gets, by part of the answer, how much there was and how much of it was taken."""
    cut = {} if cuts is None else cuts

    def _expand(raw: Mapping[str, Any], labels: LabelTable) -> Expansion:
        cut.clear()
        exp = Expansion()
        if not isinstance(raw, Mapping):
            exp.errors.append("lead reconciliation must be a JSON object")
            return exp
        candidate = dict(raw)
        extra_prop_texts: dict[int, list[str]] = {}
        if isinstance(candidate.get("reconciliation_summary"), str) and len(candidate["reconciliation_summary"]) > 4000:
            cut["summary (characters)"] = len(candidate["reconciliation_summary"]), 4000
            candidate["reconciliation_summary"] = candidate["reconciliation_summary"][:4000].rstrip()
            exp.note("reconciliation_summary clamped to 4000 chars")
        if isinstance(candidate.get("propositions"), list):
            if len(candidate["propositions"]) > 16:
                cut["propositions"] = len(candidate["propositions"]), 16
                exp.note(f"propositions truncated from {len(candidate['propositions'])} to schema cap 16")
            norm_p_list: list[Any] = []
            for p_idx, p_item in enumerate(candidate["propositions"][:16]):
                if isinstance(p_item, Mapping):
                    p_copy = dict(p_item)
                    side_texts: list[str] = []
                    for extra_k in ("statement", "rationale"):
                        if extra_k in p_copy:
                            ev = p_copy.pop(extra_k)
                            if isinstance(ev, str) and ev.strip():
                                side_texts.append(ev.strip()[:2000])
                    if side_texts:
                        extra_prop_texts[p_idx] = side_texts
                    if isinstance(p_copy.get("neutral_predicate"), str) and len(p_copy["neutral_predicate"]) > 2000:
                        p_copy["neutral_predicate"] = p_copy["neutral_predicate"][:2000].rstrip()
                    if isinstance(p_copy.get("affected_entities"), list):
                        p_copy["affected_entities"] = _dedup_cap_tokens(p_copy["affected_entities"], 32)
                    if isinstance(p_copy.get("citations"), list):
                        p_copy["citations"] = _dedup_cap_tokens(p_copy["citations"], 64)
                    norm_p_list.append(p_copy)
                else:
                    norm_p_list.append(p_item)
            candidate["propositions"] = norm_p_list
            if norm_p_list and candidate.get("outcome") != "propositions_emitted":
                candidate["outcome"] = "propositions_emitted"
                exp.note("outcome normalized to propositions_emitted because propositions is non-empty")
        raw_fups = candidate.get("followup_requests")
        if isinstance(raw_fups, list):
            if len(raw_fups) > 8:
                cut["followup_requests"] = len(raw_fups), 8
                exp.note(f"followup_requests truncated from {len(raw_fups)} to schema cap 8")
            norm_fups: list[Any] = []
            for f_item in raw_fups[:8]:
                if isinstance(f_item, Mapping):
                    fc = dict(f_item)
                    for fk, fcap in (
                        ("subject_anchor", 256),
                        ("deciding_question", 1000),
                        ("missing_evidence_description", 1000),
                        ("appropriate_supplier", 256),
                    ):
                        if isinstance(fc.get(fk), str) and len(fc[fk]) > fcap:
                            fc[fk] = fc[fk][:fcap].rstrip()
                    if isinstance(fc.get("evidence_already_examined"), list):
                        fc["evidence_already_examined"] = _dedup_cap_tokens(fc["evidence_already_examined"], 32)
                    norm_fups.append(fc)
                else:
                    norm_fups.append(f_item)
            candidate["followup_requests"] = norm_fups
        raw_qs = candidate.get("cross_team_questions")
        if isinstance(raw_qs, list):
            if len(raw_qs) > 8:
                cut["cross_team_questions"] = len(raw_qs), 8
                exp.note(f"cross_team_questions truncated from {len(raw_qs)} to schema cap 8")
            norm_qs: list[Any] = []
            for q_item in raw_qs[:8]:
                if isinstance(q_item, Mapping):
                    qc = dict(q_item)
                    if isinstance(qc.get("target_area_id"), str):
                        qc["target_area_id"] = qc["target_area_id"][:256]
                    if isinstance(qc.get("boundary_question"), str):
                        qc["boundary_question"] = qc["boundary_question"][:1000]
                    if isinstance(qc.get("citations"), list):
                        qc["citations"] = _dedup_cap_tokens(qc["citations"], 16)
                    norm_qs.append(qc)
                else:
                    norm_qs.append(q_item)
            candidate["cross_team_questions"] = norm_qs
        errs = schemas.errors("lead-reconciliation", candidate)
        if errs:
            exp.errors.extend(errs)
            return exp
        outcome = str(candidate["outcome"])
        raw_props = candidate["propositions"]
        if outcome == "propositions_emitted" and not raw_props:
            exp.errors.append("outcome 'propositions_emitted' requires at least one proposition")
        if outcome != "propositions_emitted" and raw_props:
            exp.errors.append(f"outcome {outcome!r} must have empty propositions list")

        effective_area_constructs: tuple[str, ...] | None = precomputed_area_constructs
        local_meta_cache: dict[str, dict[str, Any]] = (
            entity_meta_cache if entity_meta_cache is not None else {}
        )
        clean_props: list[dict[str, Any]] = []
        for idx, prop in enumerate(raw_props):
            sec_pred = str(prop["security_predicate"]).strip()
            if sec_pred not in _CLOSED_SECURITY_PREDICATES:
                exp.errors.append(
                    f"propositions[{idx}].security_predicate {sec_pred!r} is not in closed SecurityPredicate set"
                )
                continue
            raw_cwe = prop["cwe_id"]
            norm_cwe: str | None = None
            if raw_cwe is not None:
                norm_cwe = normalize_cwe(str(raw_cwe))
                if norm_cwe is None:
                    exp.errors.append(f"propositions[{idx}].cwe_id {raw_cwe!r} is malformed")
                    continue
            aff = _resolve_club_citations(
                prop["affected_entities"],
                labels,
                exp,
                f"propositions[{idx}].affected_entities",
                require_non_empty=True,
                raw_core=raw_core,
                area_source_paths=area_source_paths,
                area_graph_scopes=area_graph_scopes,
            )
            cites = _resolve_club_citations(
                prop["citations"],
                labels,
                exp,
                f"propositions[{idx}].citations",
                require_non_empty=True,
                raw_core=raw_core,
                area_source_paths=area_source_paths,
                area_graph_scopes=area_graph_scopes,
            )
            if aff:
                if effective_area_constructs is None:
                    effective_area_constructs = (
                        lookup_sast_blind_area_constructs(raw_core, area_source_paths)
                        if raw_core is not None and area_source_paths
                        else ()
                    )
                aff, cites, did_enrich = _enrich_proposition_construct_entities(
                    aff=aff,
                    cites=cites,
                    prop_texts=(str(prop["neutral_predicate"]), *extra_prop_texts.get(idx, ())),
                    labels=labels,
                    raw_core=raw_core,
                    area_source_paths=area_source_paths,
                    reader_observations=reader_observations,
                    entity_meta_cache=local_meta_cache,
                    meta_lock=meta_lock,
                    precomputed_area_constructs=effective_area_constructs,
                )
                if did_enrich:
                    exp.note(f"propositions[{idx}].affected_entities enriched with grounded construct entity")
            if aff and all(eid.split(":", 2)[1] in _FILE_OR_INDIRECT_CONSTRUCT_KINDS for eid in aff if ":" in eid):
                label_construct_eids = _label_table_construct_entities(labels)
                has_available_construct = bool(label_construct_eids)
                if not has_available_construct and not tool_free and raw_core is not None and area_source_paths:
                    if effective_area_constructs is None:
                        effective_area_constructs = lookup_sast_blind_area_constructs(raw_core, area_source_paths)
                    has_available_construct = bool(effective_area_constructs)
                if has_available_construct and label_construct_eids and raw_core is not None:
                    aff_paths = [
                        str(m["path"])
                        for eid in aff
                        for m in ((local_meta_cache.get(eid) or {}),)
                        if isinstance(m.get("path"), str) and m["path"]
                    ]
                    if aff_paths and all(_is_declarative_config_path(p) for p in aff_paths):
                        aff_path_variants = {
                            vp for p in aff_paths for vp in _norm_area_path_variants(p)
                        }
                        if not any(
                            isinstance((local_meta_cache.get(ceid) or {}).get("path"), str)
                            and bool(
                                set(_norm_area_path_variants(local_meta_cache[ceid]["path"]))
                                & aff_path_variants
                            )
                            for ceid in label_construct_eids
                        ):
                            has_available_construct = False
                if has_available_construct:
                    exp.errors.append(
                        f"propositions[{idx}].affected_entities cites only file-level/indirect labels; "
                        "retrieve and cite at least one construct-level label (symbol, sink_site, ast_node, "
                        "source_span, call_site, build_action, or compile_unit)"
                    )
                    continue
            clean_props.append({
                "neutral_predicate": str(prop["neutral_predicate"]).strip(),
                "security_predicate": sec_pred,
                "cwe_id": norm_cwe,
                "affected_entities": aff,
                "citations": cites,
                "lead_position": str(prop["lead_position"]),
            })

        clean_questions: list[dict[str, Any]] = []
        for idx, q in enumerate(candidate["cross_team_questions"]):
            qcites = _resolve_club_citations(
                q["citations"],
                labels,
                exp,
                f"cross_team_questions[{idx}].citations",
                require_non_empty=False,
                raw_core=raw_core,
                area_source_paths=area_source_paths,
                area_graph_scopes=area_graph_scopes,
            )
            question = str(q["boundary_question"]).strip()
            if not question:
                exp.errors.append(f"cross_team_questions[{idx}].boundary_question must not be blank")
            clean_questions.append({
                "target_area_id": str(q["target_area_id"]).strip(),
                "boundary_question": question,
                "citations": qcites,
            })

        clean_followups: list[dict[str, Any]] = []
        for idx, req in enumerate(candidate["followup_requests"]):
            examined = _resolve_club_citations(
                req["evidence_already_examined"],
                labels,
                exp,
                f"followup_requests[{idx}].evidence_already_examined",
                require_non_empty=True,
            )
            raw_anchor = str(req["subject_anchor"]).strip()
            resolved_anchor = labels.resolve(raw_anchor)
            clean_followups.append({
                "subject_anchor": resolved_anchor if resolved_anchor is not None else raw_anchor,
                "deciding_question": str(req["deciding_question"]).strip(),
                "evidence_already_examined": examined,
                "missing_evidence_description": str(req["missing_evidence_description"]).strip(),
                "appropriate_supplier": str(req["appropriate_supplier"]).strip(),
            })

        if exp.errors:
            return exp
        exp.result = {
            "schema": LEAD_RECONCILIATION_OUTPUT_SCHEMA,
            "outcome": outcome,
            "reconciliation_summary": str(candidate["reconciliation_summary"]).strip(),
            "propositions": clean_props,
            "cross_team_questions": clean_questions,
            "followup_requests": clean_followups,
        }
        return exp

    return _expand


def _make_blue_expander(
    schemas: ClubSchemaSet,
    proposition_count: int,
    *,
    single_proposition_index: int | None = None,
    allowed_indices: Sequence[int] | None = None,
    proposition_ids_by_index: Mapping[int, str] | None = None,
) -> Callable[[Mapping[str, Any], LabelTable], Expansion]:
    effective_allowed: tuple[int, ...] | None = (
        tuple(int(idx) for idx in allowed_indices)
        if allowed_indices is not None
        else ((int(single_proposition_index),) if single_proposition_index is not None else None)
    )
    allowed_set: frozenset[int] | None = (
        frozenset(effective_allowed) if effective_allowed is not None else None
    )
    idx_by_prop_id: dict[str, int] = {
        str(pid): int(idx)
        for idx, pid in (proposition_ids_by_index or {}).items()
        if isinstance(pid, str) and pid
    }

    def _expand(raw: Mapping[str, Any], labels: LabelTable) -> Expansion:
        exp = Expansion()
        if not isinstance(raw, Mapping):
            exp.errors.append("blue challenge must be a JSON object")
            return exp
        candidate = dict(raw)
        if isinstance(candidate.get("challenges"), list):
            norm_ch: list[Any] = []
            raw_list = candidate["challenges"][:16]
            target_single = (
                single_proposition_index
                if single_proposition_index is not None
                else (effective_allowed[0] if effective_allowed is not None and len(effective_allowed) == 1 else None)
            )
            popped_pids: list[str | None] = []
            for ch_item in raw_list:
                if isinstance(ch_item, Mapping):
                    cc = dict(ch_item)
                    raw_pid = cc.pop("proposition_id", None)
                    popped_pids.append(raw_pid if isinstance(raw_pid, str) else None)
                    for ck in ("scope_critique", "alternative_explanation"):
                        if isinstance(cc.get(ck), str) and len(cc[ck]) > 2000:
                            cc[ck] = cc[ck][:2000].rstrip()
                    if isinstance(cc.get("citations"), list):
                        cc["citations"] = _dedup_cap_tokens(cc["citations"], 32)
                    norm_ch.append(cc)
                else:
                    popped_pids.append(None)
                    norm_ch.append(ch_item)
            if (
                effective_allowed is not None
                and allowed_set is not None
                and len(effective_allowed) > 1
                and effective_allowed[0] > 0
                and norm_ch
                and all(isinstance(item, Mapping) and type(item.get("proposition_index")) is int for item in norm_ch)
            ):
                local_indices = [int(item["proposition_index"]) for item in norm_ch]
                if (
                    not any(idx in allowed_set for idx in local_indices)
                    and len(set(local_indices)) == len(local_indices)
                    and all(0 <= idx < len(effective_allowed) for idx in local_indices)
                ):
                    for item in norm_ch:
                        item["proposition_index"] = effective_allowed[int(item["proposition_index"])]
            for item, raw_pid in zip(norm_ch, popped_pids, strict=True):
                if not isinstance(item, Mapping):
                    continue
                if raw_pid is not None and raw_pid in idx_by_prop_id:
                    mapped_idx = idx_by_prop_id[raw_pid]
                    if (
                        type(item.get("proposition_index")) is not int
                        or (allowed_set is not None and int(item["proposition_index"]) not in allowed_set)
                    ):
                        item["proposition_index"] = mapped_idx
                if (
                    target_single is not None
                    and len(norm_ch) == 1
                    and type(item.get("proposition_index")) is int
                    and int(item["proposition_index"]) in {0, target_single}
                ):
                    item["proposition_index"] = target_single
            candidate["challenges"] = norm_ch
        errs = schemas.errors("blue-challenge", candidate)
        raw = candidate
        if errs:
            exp.errors.extend(errs)
            return exp
        if single_proposition_index is not None and len(raw["challenges"]) > 1:
            exp.errors.append("single-proposition blue challenge may contain at most 1 challenge item")
            return exp
        if effective_allowed is not None and len(raw["challenges"]) > len(effective_allowed):
            exp.errors.append(
                f"blue challenge batch may contain at most {len(effective_allowed)} challenge items"
            )
            return exp
        clean_challenges: list[dict[str, Any]] = []
        seen_indices: set[int] = set()
        for idx, ch in enumerate(raw["challenges"]):
            pidx = int(ch["proposition_index"])
            if pidx < 0 or pidx >= proposition_count:
                exp.errors.append(
                    f"challenges[{idx}].proposition_index {pidx} out of range (0..{max(0, proposition_count - 1)})"
                )
                continue
            if single_proposition_index is not None and pidx != single_proposition_index:
                exp.errors.append(
                    f"challenges[{idx}].proposition_index {pidx} does not match expected index {single_proposition_index}"
                )
                continue
            if allowed_set is not None and pidx not in allowed_set:
                exp.errors.append(
                    f"challenges[{idx}].proposition_index {pidx} is not in batch indices {list(effective_allowed or ())}"
                )
                continue
            if pidx in seen_indices:
                exp.errors.append(f"duplicate challenge for proposition_index {pidx}")
                continue
            seen_indices.add(pidx)
            cites = _resolve_club_citations(
                ch["citations"], labels, exp, f"challenges[{idx}].citations", require_non_empty=True
            )
            clean_challenges.append({
                "proposition_index": pidx,
                "disposition": str(ch["disposition"]),
                "scope_critique": str(ch["scope_critique"]).strip(),
                "alternative_explanation": str(ch["alternative_explanation"]).strip(),
                "citations": cites,
            })
        if exp.errors:
            return exp
        exp.result = {
            "schema": BLUE_CHALLENGE_OUTPUT_SCHEMA,
            "challenges": clean_challenges,
        }
        return exp

    return _expand


def _read_seen_identities(receipt_path: Path, into: set[str]) -> None:
    with suppress_unless_machine_fault():
        doc = json.loads(receipt_path.read_text(encoding="utf-8"))
        for item in doc.get("seen_identities", ()) or ():
            if isinstance(item, str) and LOGICAL_ID_RE.fullmatch(item) and not item.startswith(TOOL_OBSERVATION_PREFIX):
                into.add(item)


@dataclass(frozen=True, slots=True)
class _AssignmentOutcome:
    lease: AssignmentLease
    succeeded: bool
    payload: Mapping[str, Any] | None
    cell_id: str | None
    actor_record: ActorRecord | None
    receipt_sha256: str | None
    seen_identities: frozenset[str]
    returned_before_cutoff: bool = False
    retryable_failure: bool = False
    failure_gap: dict[str, Any] | None = None
    # A model of the refusal fallback's provider refused and no other model answered.
    refused: bool = False
    # Which models refused before this answer, as ``run_cell`` reports it.
    refusal_fallback: Mapping[str, Any] | None = None


@dataclass(frozen=True, slots=True)
class _TeamDiscoveryTurn:
    team: TeamRegistration
    iteration: int
    empty_retries: int = 0


@dataclass(slots=True)
class _AreaChallengeState:
    team: TeamRegistration
    area: ComponentBoardItem
    area_started_ns: int
    sealed_pair: tuple[SealedObservation, SealedObservation]
    current_rec: dict[str, Any]
    props_list: list[dict[str, Any]]
    rec_extra_entities: tuple[str, ...]
    extra_source_paths: tuple[str, ...]
    followup_depth_used: int
    followup_results: list[dict[str, Any]]
    seen_followup_keys: set[tuple[str, str]]
    bounce_index: int = 0
    prior_digests: set[str] = field(default_factory=set)
    origin_outcomes: list[_AssignmentOutcome] = field(default_factory=list)
    narrative_summaries: list[str] = field(default_factory=list)
    all_blue_challenges: list[BlueChallengeRecord] = field(default_factory=list)
    latest_blue_by_idx: dict[int, BlueChallengeRecord] = field(default_factory=dict)
    reanalysis_ticket: ReanalysisTicket | None = None
    # Propositions that the issue gate doesn't let through: published with the reason, never challenged.
    set_aside: list[dict[str, Any]] = field(default_factory=list)
    issue_records: dict[tuple[Any, ...], IssueRecord] = field(default_factory=dict)
    # What the Lead's answers to a challenge don't claim any more, by proposition id.
    withdrawn: dict[str, dict[str, Any]] = field(default_factory=dict)
    # What those answers only say once more in other words, by proposition id.
    repeated: dict[str, dict[str, Any]] = field(default_factory=dict)
    # The claims that Embedded Blue really answered in any round, and those a model other than the author answered.
    challenged: set[tuple[str, str]] = field(default_factory=set)
    challenged_by_another: set[tuple[str, str]] = field(default_factory=set)
    # The claims that the Lead's further answers brought. They go through the challenge after the others, in calls of
    # their own, so the requests about the others don't depend on them. ``part`` marks their state.
    later: _AreaChallengeState | None = None
    part: str = ""
    # Claims that an answer to the challenge left out though Blue hadn't contradicted them, with Blue's word.
    left_out: dict[tuple[str, str], tuple[dict[str, Any], BlueChallengeRecord | None]] = field(default_factory=dict)

    @property
    def key_suffix(self) -> str:
        return f"|{self.part}" if self.part else ""

    def authors(self) -> tuple[str, ...]:
        """The models that wrote the area's propositions."""
        return tuple(dict.fromkeys(
            found.actor_record.model for found in self.origin_outcomes
            if found.actor_record is not None and "propositions" in (found.payload or {})))


def _claim_made(prop: NeutralVerifierProposition) -> tuple[Any, ...]:
    """What the proposition says and rests on, without its place in an answer."""
    return prop.claim_id, prop.neutral_predicate, prop.affected_entities, prop.admitted_evidence_ids


@dataclass(frozen=True, slots=True)
class ClubRunResult:
    """Deterministic in-memory result of ``ClubManager.run()`` ready for artifact publication."""

    run_id: str
    attempt_id: str
    target_snapshot: str
    manifest_sha256: str
    read_view_sha256: str
    board_document: Mapping[str, Any]
    sealed_observations: tuple[SealedObservation, ...]
    reconciliations: tuple[Mapping[str, Any], ...]
    blue_challenges: tuple[BlueChallengeRecord, ...]
    followup_records: tuple[AutonomousFollowupRecord, ...]
    verifier_propositions: tuple[NeutralVerifierProposition, ...]
    accounting: ClubCohortAccounting
    metrics_document: Mapping[str, Any]
    timeline_document: Mapping[str, Any]
    producer_gaps: tuple[dict[str, Any], ...]
    stage_transitions: tuple[StageTransitionEvent, ...] = ()
    issue_decisions: Mapping[str, Mapping[str, Any]] | None = None      # by proposition id; None: nothing was filtered


class ClubManager:
    """Deterministic Python coordinator driving SAST-blind Independent Review Club teams."""

    def __init__(
        self,
        *,
        run_root: Path,
        attempt_root: Path,
        repository_root: Path,
        run_id: str,
        attempt_id: str,
        settings: IndependentClubSettings,
        scope: DissectionBoardScope,
        core: Any,
        infer: Callable[..., ModelResult],
        store: ClubCoordinationStore | None = None,
        timeline: TimelineRecorder | None = None,
        unit_id: str = "club.run_teams",
        clock_ns: Callable[[], int] = time.monotonic_ns,
        retry_backoff_seconds: tuple[int, ...] = (2, 5),
        model_inflight_caps: Mapping[str, int] | None = None,
        response_remediation_attempts: int | None = None,
        issue_gate: Callable[[Sequence[NeutralVerifierProposition], Callable[[], bool]], Sequence[IssueRecord]] | None = None,
        check_ratings: Callable[[Sequence[tuple[str, Rating]]], str | None] | None = None,
        outage_ratio: float = 0.25,
    ) -> None:
        """``issue_gate`` decides all propositions of an area at once, before any is challenged. It gets a function that
        says whether to stop asking. ``None``: every proposition is challenged. ``check_ratings`` gets the area and the
        rating of every proposition at the end. It raises when the ratings can't be used, or returns the text of a gap.
        ``outage_ratio``: the largest share of the areas' questions that may stay without an answer from the provider."""
        if not settings.sast_blind:
            raise IntegrityError("Independent Review Club requires sast_blind=True")
        if scope.leaked_sast_fields:
            raise IntegrityError(
                f"DissectionBoardScope contains SAST leakage: {', '.join(scope.leaked_sast_fields[:5])}"
            )
        self._run_root = Path(run_root).resolve()
        self._attempt_root = Path(attempt_root).resolve()
        self._repository_root = Path(repository_root).resolve()
        self._run_id = run_id
        self._attempt_id = attempt_id
        self._settings = settings
        self._scope = scope
        self._first_areas_scope = scope.without_promoted_areas()
        self._promoted_area_ids = frozenset(
            item.area_id for item in scope.board_items[len(self._first_areas_scope.board_items):])
        self._core = core
        self._infer = infer
        self._unit_id = unit_id
        self._clock_ns = clock_ns
        self._retry_backoff_seconds = tuple(retry_backoff_seconds)
        self._response_remediation_attempts = response_remediation_attempts
        self._issue_gate = issue_gate
        self._check_ratings = check_ratings
        self._pipeline: CooperatingStagePipeline | None = None
        self._outages = OutageGate(
            outage_ratio, cancelled=lambda: self._pipeline is not None and self._pipeline.aborted,
            health=HealthCheck(infer, self._run_root, run_id, JOB_ID, attempt_id))

        self._registry = load_registry(self._repository_root)
        tax_root = self._repository_root / TAXONOMY_DIRECTORY
        self._vocabulary = load_vocabulary(
            tax_root / "vocabulary.json",
            file_sha256(tax_root / "vocabulary.json"),
        )
        self._crosswalk = load_crosswalk(
            tax_root / "crosswalk.json",
            file_sha256(tax_root / "crosswalk.json"),
            self._vocabulary,
        )
        self._schemas = ClubSchemaSet(self._repository_root / CLUB_SCHEMA_DIRECTORY)
        self._accepted_cwe_ids = self._load_accepted_cwe_ids()
        self._role_tools: dict[Role, tuple[str, ...]] = {
            role: tuple(self._registry["roles"][role.value]["tools"])
            for role in CLUB_ROLES
        }

        # With "auto" the shared dispatcher decides before each model call whether there is room.
        self._inflight_semaphore: threading.BoundedSemaphore | None = None
        derived_model_caps = dict(model_inflight_caps or {})
        if settings.max_concurrent_inflight_calls != AUTO:
            self._inflight_semaphore = threading.BoundedSemaphore(settings.max_concurrent_inflight_calls)
            derived_model_caps = derive_club_model_inflight_caps(
                max_concurrent_inflight_calls=settings.max_concurrent_inflight_calls,
                models=settings.models,
                explicit_caps=model_inflight_caps,
            )
        self._model_inflight_caps: Mapping[str, int] = MappingProxyType(derived_model_caps)
        self._model_sem_lock = threading.Lock()
        self._model_inflight_semaphores: dict[str, threading.BoundedSemaphore] = {
            m_name: threading.BoundedSemaphore(cap) for m_name, cap in derived_model_caps.items()
        }
        self._budget = ClubBudgetAndMetrics(settings, areas=len(scope.board_items))
        self._owns_store = store is None
        db_path = self._attempt_root / "coordination" / "club_board.sqlite3"
        self._store = store if store is not None else ClubCoordinationStore(
            db_path,
            run_id=run_id,
            attempt_id=attempt_id,
            club_deadline_seconds=settings.club_deadline_seconds,
            stage_stall_seconds=settings.stage_stall_seconds,
            worker_assignment_timeout_seconds=settings.worker_assignment_timeout_seconds,
            clock_ns=clock_ns,
        )
        self._timeline = timeline if timeline is not None else TimelineRecorder(clock_ns=clock_ns)
        self._receipts_root = self._attempt_root / "cells"
        self._lock = threading.RLock()
        self._bundles: dict[str, tuple[str, str]] = {}
        self._pinned_bundles: set[str] = set()
        self._symbol_cache: dict[str, str | None] = {}
        self._entity_meta_cache: dict[str, dict[str, Any]] = {}
        self._memo_key_locks: dict[tuple[Any, ...], threading.Lock] = {}
        self._bin_dissection_cache: dict[tuple[str, ...], tuple[Any, ...]] = {}
        self._area_constructs_cache: dict[str | tuple[str, ...], tuple[str, ...]] = {}
        self._area_source_spans_cache: dict[str | tuple[str, ...], tuple[str, ...]] = {}
        self._excerpts_cache = _ExcerptCache()
        self._dfd_context_cache: dict[tuple[tuple[str, ...], tuple[str, ...]], list[dict[str, Any]]] = {}
        self._doc_drift_cache: dict[tuple[Any, ...], tuple[Any, ...]] = {}
        self._owasp_gaps_cache: dict[tuple[Any, ...], tuple[Any, ...]] = {}
        self._caller_entities_cache: dict[Any, Any] = {}
        self._dfd_route_peers_cache: dict[str | tuple[str, ...], tuple[tuple[str, ...], tuple[dict[str, Any], ...]]] = {}
        # The areas that the quick look promoted are read in addition to the configured number.
        self._area_limit = (ALL if settings.max_areas_per_run == ALL else
                            int(settings.max_areas_per_run) + scope.promoted_areas)
        self._selection_blocks = _selection_blocks([item.area_id for item in scope.board_items], self._area_limit)
        self._busy_blocks: set[int] = set()
        self._block_free = threading.Condition(self._lock)
        self._cells_asked: Counter[str] = Counter()
        self._answering_message_ids: set[str] = set()
        self._stealable_runners: dict[str, tuple[str, Callable[[ExecutionToken, AssignmentLease], _AssignmentOutcome], Future[_AssignmentOutcome]]] = {}

        self._reconciliations_by_key: dict[tuple[str, str], dict[str, Any]] = {}
        self._blue_challenges: list[BlueChallengeRecord] = []
        self._followups: list[AutonomousFollowupRecord] = []
        self._propositions: list[NeutralVerifierProposition] = []
        self._issue_records: dict[str, IssueRecord] = {}
        self._gaps: list[dict[str, Any]] = list(scope.producer_gaps)

        self._zero_proposition_blue_skips = 0
        self._lead_blue_disagreements_preserved = 0
        self._propositions_emitted = 0
        self._propositions_disputed_by_blue = 0
        self._disputed_prop_ids: set[str] = set()
        self._blue_dispositions: Counter[str] = Counter()
        self._claimed_areas_count = 0
        self._team_questions_sent: Counter[tuple[str, str]] = Counter()
        self._area_failures: dict[str, str] = {}
        self._team_followups_used: Counter[tuple[str, str]] = Counter()
        self._team_claimed_areas: dict[str, list[ComponentBoardItem]] = {}
        self._spool: AtomicMaildirSpool | None = None
        self._stage_transitions: tuple[StageTransitionEvent, ...] = ()
        self._helper_pool: PublicationThreadPoolExecutor | None = None

        self._manager_token = self._store.register_manager()
        self._store.seed_board(scope.board_items)
        self._teams: tuple[TeamRegistration, ...] = ()
        self._participant_tokens: dict[str, ExecutionToken] = {}
        self._unstarted_teams: set[str] = set()
        areas = len(scope.board_items)
        first_teams = max(1, min(len(self._selection_blocks), model_slots(0, areas))) if settings.teams == AUTO else settings.teams
        for _ in range(first_teams):
            self._add_team()

    @property
    def settings(self) -> IndependentClubSettings:
        return self._settings

    @property
    def model_inflight_caps(self) -> Mapping[str, int]:
        return self._model_inflight_caps

    def _add_team(self) -> TeamRegistration:
        with self._lock:
            team = self._store.register_team(len(self._teams))
            self._participant_tokens.update((tok.participant_id, tok) for tok in team.tokens())
            self._teams = (*self._teams, team)
            return team

    def _next_team_turn(self) -> _TeamDiscoveryTurn | None:
        """First turn of an additional team while the board has areas nobody is about to take."""
        if self._store.is_expired() or not self._budget.can_reserve_turn()[0]:
            return None
        board = self._store.list_board()
        available = {str(entry["area_id"]) for entry in board if entry.get("state") == AreaState.AVAILABLE.value}
        with self._lock:
            free = sum(
                index not in self._busy_blocks and not available.isdisjoint(block)
                for index, block in enumerate(self._selection_blocks)
            )
            if (
                self._area_limit_reached()
                or free <= len(self._unstarted_teams)
                or len(self._teams) >= len(board)
            ):
                return None
            team = self._add_team()
            self._unstarted_teams.add(team.team_id)
        return _TeamDiscoveryTurn(team=team, iteration=0)

    def _semaphore_for_model(self, model_name: str) -> threading.BoundedSemaphore | None:
        sem = self._model_inflight_semaphores.get(model_name)
        if sem is not None or self._settings.max_concurrent_inflight_calls == AUTO:
            return sem
        with self._model_sem_lock:
            sem = self._model_inflight_semaphores.get(model_name)
            if sem is None:
                sem = threading.BoundedSemaphore(self._settings.max_concurrent_inflight_calls)
                self._model_inflight_semaphores[model_name] = sem
            return sem

    @contextlib.contextmanager
    def acquire_model_inflight_slot(self, model_name: str) -> Iterator[None]:
        """Acquire per-model semaphore before global club semaphore so slow models never starve fast lanes."""
        model_sem = self._semaphore_for_model(model_name)
        with model_sem or contextlib.nullcontext(), self._inflight_semaphore or contextlib.nullcontext():
            yield

    def _key_lock(self, key: tuple[Any, ...]) -> threading.Lock:
        with self._lock:
            lock = self._memo_key_locks.get(key)
            if lock is None:
                lock = threading.Lock()
                self._memo_key_locks[key] = lock
            return lock

    def _cached_bin_dissection(
        self, all_paths: tuple[str, ...], *, meta_out: dict[str, dict[str, Any]] | None = None,
    ) -> tuple[list[dict[str, Any]], tuple[str, ...]]:
        with self._lock:
            hit = self._bin_dissection_cache.get(all_paths)
        if hit is not None:
            return _context_copy(hit, meta_out)
        with self._key_lock(("bin_dissection", all_paths)):
            with self._lock:
                hit = self._bin_dissection_cache.get(all_paths)
            if hit is not None:
                return _context_copy(hit, meta_out)
            meta_found: dict[str, dict[str, Any]] = {}
            lookup_gaps: list[str] = []
            computed = build_inline_binary_dissection_context(
                self._core, all_paths, meta_out=meta_found, gaps_out=lookup_gaps
            )
            scope_id = all_paths[0] if all_paths else self._unit_id
            for text in lookup_gaps:
                self._add_gap(producer_gap(
                    GapCode.INPUT_UNAVAILABLE, f"{text} (files: {', '.join(all_paths)})"[:500],
                    unit_id=self._unit_id, scope_id=scope_id, retryable=False,
                ))
            held = (*computed, meta_found)
            with self._lock:
                self._bin_dissection_cache[all_paths] = held
            return _context_copy(held, meta_out)

    def _cached_module_excerpts(
        self,
        labelled_entities: Sequence[Mapping[str, Any]],
        *,
        max_file_chars: int | None = None,
        max_total_chars: int | None = None,
        area_paths: tuple[str, ...] | None = None,
        own_paths: tuple[str, ...] | None = None,
        source_ranges: tuple[SourceRange, ...] = (),
        extra_ranges: tuple[SourceRange, ...] = (),
    ) -> list[dict[str, Any]]:
        key = _excerpt_key(
            "module_excerpts",
            tuple((str(e.get("entity_id", "")), str(e.get("label", ""))) for e in labelled_entities),
            max_file_chars,
            max_total_chars,
            area_paths,
            own_paths,
            source_ranges,
            extra_ranges,
        )
        with self._lock:
            hit = self._excerpts_cache.get(key)
        if hit is not None:
            return [dict(item) for item in hit]
        with self._key_lock(("module_excerpts", key)):
            with self._lock:
                hit = self._excerpts_cache.get(key)
            if hit is not None:
                return [dict(item) for item in hit]
            kwargs: dict[str, Any] = {}
            if max_file_chars is not None:
                kwargs["max_file_chars"] = max_file_chars
            if max_total_chars is not None:
                kwargs["max_total_chars"] = max_total_chars
            if area_paths is not None:
                kwargs["area_paths"] = area_paths
            if own_paths is not None:
                kwargs["own_paths"] = own_paths
            if source_ranges:
                kwargs["source_ranges"] = source_ranges
            if extra_ranges:
                kwargs["extra_ranges"] = extra_ranges
            computed = build_inline_module_excerpts(self._core, labelled_entities, **kwargs)
            with self._lock:
                self._excerpts_cache.put(key, computed)
            return [dict(item) for item in computed]

    def _cached_seed_excerpts_for_paths(
        self,
        source_file_eids: tuple[str, ...],
        all_paths: tuple[str, ...],
        *,
        own_paths: tuple[str, ...] | None = None,
        source_ranges: tuple[SourceRange, ...] = (),
        extra_ranges: tuple[SourceRange, ...] = (),
    ) -> list[dict[str, Any]]:
        if not source_file_eids:
            return []
        key = _excerpt_key("seed_excerpts", source_file_eids, all_paths, own_paths, source_ranges, extra_ranges)
        with self._lock:
            hit = self._excerpts_cache.get(key)
        if hit is not None:
            return [dict(item) for item in hit]
        with self._key_lock(("seed_excerpts", key)):
            with self._lock:
                hit = self._excerpts_cache.get(key)
            if hit is not None:
                return [dict(item) for item in hit]
            seed_entities = [
                {"label": f"S{idx}", "entity_id": eid, "kind": "source_file"}
                for idx, eid in enumerate(source_file_eids, start=1)
            ]
            computed = build_inline_module_excerpts(
                self._core,
                seed_entities,
                area_paths=all_paths,
                own_paths=own_paths,
                source_ranges=source_ranges,
                extra_ranges=extra_ranges,
            )
            with self._lock:
                self._excerpts_cache.put(key, computed)
            return [dict(item) for item in computed]

    def _cached_contract_excerpts(
        self,
        all_paths: tuple[str, ...],
        component_id: str,
        area_name: str,
        excerpts: Sequence[Mapping[str, Any]],
        *,
        shown_ranges: tuple[SourceRange, ...] = (),
        meta_out: dict[str, dict[str, Any]] | None = None,
    ) -> tuple[list[dict[str, Any]], tuple[str, ...]]:
        cache_key = _excerpt_key(
            "contract_excerpts", all_paths, component_id, area_name, shown_ranges, [dict(item) for item in excerpts]
        )
        with self._lock:
            hit = self._excerpts_cache.get(cache_key)
        if hit is not None:
            return _context_copy(hit, meta_out)
        with self._key_lock(("contract_excerpts", cache_key)):
            with self._lock:
                hit = self._excerpts_cache.get(cache_key)
            if hit is not None:
                return _context_copy(hit, meta_out)
            meta_found: dict[str, dict[str, Any]] = {}
            records, eids = build_inline_contract_excerpts(
                self._core,
                all_paths,
                excerpts,
                component_id=component_id,
                area_name=area_name,
                meta_out=meta_found,
            )
            held = (records, eids, meta_found)
            with self._lock:
                self._excerpts_cache.put(cache_key, held)
            return _context_copy(held, meta_out)

    def _cached_dfd_context(
        self,
        all_paths: tuple[str, ...],
        shared_boundaries: Sequence[str],
    ) -> list[dict[str, Any]]:
        key = (all_paths, tuple(shared_boundaries))
        with self._lock:
            hit = self._dfd_context_cache.get(key)
        if hit is not None:
            return [dict(item) for item in hit]
        with self._key_lock(("dfd_context", key)):
            with self._lock:
                hit = self._dfd_context_cache.get(key)
            if hit is not None:
                return [dict(item) for item in hit]
            computed = build_inline_dfd_threat_context(self._core, all_paths, shared_boundaries)
            with self._lock:
                self._dfd_context_cache[key] = computed
            return [dict(item) for item in computed]

    def _cached_doc_drift_context(
        self,
        all_paths: tuple[str, ...],
        area_entities: Sequence[str],
        *,
        area_id: str = "",
        meta_out: dict[str, dict[str, Any]] | None = None,
    ) -> tuple[list[dict[str, Any]], tuple[str, ...]]:
        key = ("doc_drift", area_id, all_paths, tuple(sorted(set(area_entities))))
        with self._lock:
            hit = self._doc_drift_cache.get(key)
        if hit is not None:
            return _context_copy(hit, meta_out)
        with self._key_lock(("doc_drift_context", key)):
            with self._lock:
                hit = self._doc_drift_cache.get(key)
            if hit is not None:
                return _context_copy(hit, meta_out)
            meta_found: dict[str, dict[str, Any]] = {}
            records, eids = build_inline_doc_drift_context(
                self._core,
                all_paths,
                area_entities=area_entities,
                meta_out=meta_found,
            )
            held = (records, eids, meta_found)
            with self._lock:
                self._doc_drift_cache[key] = held
            return _context_copy(held, meta_out)

    def _cached_owasp_gaps_context(
        self,
        all_paths: tuple[str, ...],
        component_id: str,
        area_entities: Sequence[str],
        *,
        area_id: str = "",
        meta_out: dict[str, dict[str, Any]] | None = None,
    ) -> tuple[list[dict[str, Any]], tuple[str, ...], list[str]]:
        key = ("owasp_gaps", area_id, component_id, all_paths, tuple(sorted(set(area_entities))))
        with self._lock:
            hit = self._owasp_gaps_cache.get(key)
        if hit is not None:
            return (*_context_copy(hit[:3], meta_out), list(hit[3]))
        with self._key_lock(("owasp_gaps_context", key)):
            with self._lock:
                hit = self._owasp_gaps_cache.get(key)
            if hit is not None:
                return (*_context_copy(hit[:3], meta_out), list(hit[3]))
            meta_found: dict[str, dict[str, Any]] = {}
            left_out: list[str] = []
            records, eids = build_inline_owasp_gaps_context(
                self._core,
                all_paths,
                component_id=component_id,
                area_entities=area_entities,
                meta_out=meta_found,
                left_out=left_out,
            )
            held = (records, eids, meta_found, left_out)
            with self._lock:
                self._owasp_gaps_cache[key] = held
            return (*_context_copy(held[:3], meta_out), list(left_out))

    def _register_stealable_assignment(
        self,
        owner_token: ExecutionToken,
        *,
        logical_key: str,
        area_id: str,
        phase_name: str,
        runner: Callable[[ExecutionToken, AssignmentLease], _AssignmentOutcome],
    ) -> tuple[str, Future[_AssignmentOutcome]]:
        asg_id = self._store.create_planned_assignment(
            owner_token,
            logical_key=logical_key,
            area_id=area_id,
            phase_name=phase_name,
        )
        fut: Future[_AssignmentOutcome] = Future()
        with self._lock:
            existing = self._stealable_runners.get(asg_id)
            if existing is not None:
                return asg_id, existing[2]
            self._stealable_runners[asg_id] = (phase_name, runner, fut)
        return asg_id, fut

    def _claim_and_execute_one_stealable(
        self,
        team: TeamRegistration,
        *,
        allow_cross_team: bool = True,
    ) -> bool:
        if self._store.is_expired() or not self._budget.can_reserve_turn()[0]:
            return False
        with self._lock:
            if not self._stealable_runners:
                return False
            active_phases = tuple({entry[0] for entry in self._stealable_runners.values()})
        lease = self._store.claim_next_runnable_assignment(
            team,
            allow_cross_team=allow_cross_team,
            phase_names=active_phases,
        )
        if lease is None:
            return False
        with self._lock:
            entry = self._stealable_runners.pop(lease.assignment_id, None)
        if entry is None:
            return False
        _phase, runner, fut = entry
        claimant_token = self._participant_tokens.get(
            lease.participant_id,
            team.token_for_role(Role(lease.role)),
        )
        try:
            outcome = runner(claimant_token, lease)
        except BaseException as exc:
            if not fut.done():
                fut.set_exception(exc)
            raise
        if not fut.done():
            fut.set_result(outcome)
        return True

    def _drain_stealable_assignments_for_team(
        self,
        team: TeamRegistration,
        *,
        allow_cross_team: bool = True,
        max_claims: int = 32,
    ) -> int:
        claimed_total = 0
        for _ in range(max_claims):
            if not self._claim_and_execute_one_stealable(team, allow_cross_team=allow_cross_team):
                break
            claimed_total += 1
        return claimed_total

    def _cached_area_constructs(self, area: ComponentBoardItem) -> tuple[str, ...]:
        """The functions, entry points and sinks of an area.

        The board names all of them for a part of a split file; a lookup by path would find other parts' as well.
        """
        named = tuple(
            eid for eid in area.entity_ids
            if eid.startswith(("asr:symbol:", "asr:ast_node:", "asr:entry_point:", "asr:sink_site:"))
        )
        all_paths = area.whole_paths
        if not all_paths:
            return named
        cache_key = f"area:{area.area_id}"
        with self._lock:
            hit = self._area_constructs_cache.get(cache_key)
        if hit is not None:
            return hit
        with self._key_lock(("area_constructs", cache_key)):
            with self._lock:
                hit = self._area_constructs_cache.get(cache_key)
            if hit is not None:
                return hit
            computed = tuple(dict.fromkeys((
                *lookup_sast_blind_area_constructs(self._core, all_paths, area_id=area.area_id),
                *named,
            )))
            with self._lock:
                self._area_constructs_cache[cache_key] = computed
            return computed

    def _cached_area_source_spans(self, area: ComponentBoardItem) -> tuple[str, ...]:
        base_paths = area.source_paths
        if not base_paths:
            return ()
        cache_key: str = f"area:{area.area_id}"
        with self._lock:
            hit = self._area_source_spans_cache.get(cache_key)
        if hit is not None:
            return hit
        with self._key_lock(("area_source_spans", cache_key)):
            with self._lock:
                hit = self._area_source_spans_cache.get(cache_key)
            if hit is not None:
                return hit
            computed = lookup_sast_blind_area_source_spans(
                self._core,
                base_paths,
                area_id=area.area_id,
                source_ranges=area.source_ranges,
            )
            with self._lock:
                self._area_source_spans_cache[cache_key] = computed
            return computed

    def _cached_dfd_route_peers(
        self,
        all_paths: tuple[str, ...],
        excerpts: Sequence[Mapping[str, Any]],
        *,
        area_id: str | None = None,
    ) -> tuple[tuple[str, ...], list[dict[str, Any]]]:
        if not excerpts:
            return (), []
        cache_key: str | tuple[str, ...] = f"area:{area_id}" if area_id else all_paths
        with self._lock:
            hit = self._dfd_route_peers_cache.get(cache_key)
        if hit is not None:
            return hit[0], _clone_peer_summaries(hit[1])
        with self._key_lock(("dfd_route_peers", cache_key)):
            with self._lock:
                hit = self._dfd_route_peers_cache.get(cache_key)
            if hit is not None:
                return hit[0], _clone_peer_summaries(hit[1])
            peer_ids, summaries = lookup_sast_blind_dfd_peer_entities(
                self._core,
                all_paths,
                excerpts,
                scope=self._scope_for(area_id),
                area_id=area_id,
            )
            frozen_summaries = tuple(_clone_peer_summaries(summaries))
            with self._lock:
                self._dfd_route_peers_cache[cache_key] = (peer_ids, frozen_summaries)
            return peer_ids, _clone_peer_summaries(frozen_summaries)

    @property
    def store(self) -> ClubCoordinationStore:
        return self._store

    @property
    def timeline(self) -> TimelineRecorder:
        return self._timeline

    @property
    def stage_transitions(self) -> tuple[StageTransitionEvent, ...]:
        return self._stage_transitions

    @property
    def handoff_spool(self) -> AtomicMaildirSpool | None:
        return self._spool

    def _load_accepted_cwe_ids(self) -> frozenset[str] | None:
        try:
            ref = load_cwe_reference(self._run_root)
            ids = (
                getattr(ref, "accepted_ids", None)
                or getattr(ref, "cwe_ids", None)
                or (
                    (ref.get("accepted_ids") or ref.get("cwe_ids"))
                    if isinstance(ref, Mapping)
                    else None
                )
            )
            if ids:
                return frozenset(str(x) for x in ids)
        except Exception:
            return None
        return None

    def _refine_reconciliation_propositions(
        self,
        propositions: Sequence[Mapping[str, Any]],
    ) -> list[dict[str, Any]]:
        refined_list: list[dict[str, Any]] = []
        for prop in propositions:
            raw_cwe = prop.get("cwe_id")
            canon_cwe, canon_pred = refine_club_proposition_cwe(
                None if raw_cwe is None else str(raw_cwe),
                str(prop["security_predicate"]),
                str(prop["neutral_predicate"]),
                accepted_cwe_ids=self._accepted_cwe_ids,
            )
            refined_list.append(
                {
                    **dict(prop),
                    "security_predicate": canon_pred.value,
                    "cwe_id": canon_cwe,
                }
            )
        return refined_list

    def _claim(self, prop: Mapping[str, Any]) -> tuple[str, str]:
        """The identity of what the Lead claims, and the statement."""
        raw_cwe = prop.get("cwe_id")
        norm_cwe, sec_pred = refine_club_proposition_cwe(
            None if raw_cwe is None else str(raw_cwe),
            str(prop["security_predicate"]),
            str(prop["neutral_predicate"]),
            accepted_cwe_ids=self._accepted_cwe_ids,
        )
        claim_id = claim_identity(normalize_entities(prop["affected_entities"], self._enclosing_symbol), norm_cwe, sec_pred)
        return claim_id, statement_text(str(prop["neutral_predicate"]))

    def _proposition_ids(self, area: ComponentBoardItem, propositions: Sequence[Mapping[str, Any]]) -> list[str]:
        """An id for each proposition that doesn't depend on its place, so Blue's records keep pointing to their claim."""
        found: list[str] = []
        for claim in map(self._claim, propositions):
            body = {"run_id": self._run_id, "area_id": area.area_id, "claim_id": claim[0], "statement": claim[1]}
            copy = 0
            prop_id = _club_id("prp", {**body, "copy": copy})
            while prop_id in found:
                copy += 1
                prop_id = _club_id("prp", {**body, "copy": copy})
            found.append(prop_id)
        return found

    def _take_new_answer(
        self, state: _AreaChallengeState, new_rec: dict[str, Any], propositions: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """Put the Lead's answer to a challenge in place of the challenged one. Blue's records stay with their claims.

        Returns the claims that are taken: those of the answer without the ones that say a claim that stays once more.

        The same claim has the same identity and the same statement. Another statement about the same place is a new claim:
        the challenge wasn't about it, and Blue's word against the old one mustn't count against it. A record whose claim
        isn't there any more is dropped. If the Lead withdrew everything it said so. Otherwise it is open what became of
        the claim, and a gap has the number. Either way the claim is published as withdrawn, unless the Lead is asked for
        remaining claims: then one that Blue hadn't contradicted and that nothing takes the place of stays, and if the
        answer is as long as the Lead may make it, also one that Blue had.
        """
        full = len(propositions) >= CLAIMS_PER_ANSWER
        propositions = self._without_repeats(state, propositions)
        before, after = ([self._claim(prop) for prop in rows] for rows in (state.props_list, propositions))
        records: dict[tuple[str, str], BlueChallengeRecord] = {}
        for idx, record in state.latest_blue_by_idx.items():
            known = records.setdefault(before[idx], record)
            if BLUE_DISPOSITION_RANK[record.disposition] > BLUE_DISPOSITION_RANK[known.disposition]:
                records[before[idx]] = record
        gone = [idx for idx, claim in enumerate(before) if claim not in after]
        self._keep_withdrawn(state, gone, new_rec)
        if gone and after and self._settings.remaining_claim_rounds:
            new = [self._placed(prop) for prop, claim in zip(propositions, after, strict=True) if claim not in before]
            for place in without_successor([self._placed(state.props_list[idx]) for idx in gone], new):
                challenge = state.latest_blue_by_idx.get(gone[place])
                if (challenge is None or challenge.disposition is not BlueChallengeDisposition.CONTRADICTS
                        or full):
                    state.left_out[before[gone[place]]] = state.props_list[gone[place]], challenge
        lost = sum(before[idx] not in after and before[idx] not in state.left_out for idx in state.latest_blue_by_idx)
        if lost and after:
            self._add_gap(producer_gap(
                GapCode.PRODUCER_REPORTED_GAP,
                f"club_blue_challenge_without_claim: {lost} of {len(state.latest_blue_by_idx)} challenges on "
                f"{state.area.area_id} are about a claim that the Lead's answer to them doesn't have (round {state.bounce_index}"
                f"{', remaining claims' if state.part else ''})",
                unit_id=self._unit_id,
                scope_id=state.area.area_id,
                retryable=False,
            ))
        state.latest_blue_by_idx = {idx: records[claim] for idx, claim in enumerate(after) if claim in records}
        state.current_rec = new_rec
        state.props_list = propositions
        return propositions

    def _without_repeats(
        self, state: _AreaChallengeState, propositions: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """The answer without its new claims that only say in other words what a claim says that it has unchanged.

        If Blue contradicted that claim, the new one may be the Lead's correction, so it stays.
        """
        earlier = {self._claim(prop): state.latest_blue_by_idx.get(idx) for idx, prop in enumerate(state.props_list)}
        claims = [self._claim(prop) for prop in propositions]
        staying = [idx for idx, claim in enumerate(claims) if claim in earlier and (
            (challenge := earlier[claim]) is None or challenge.disposition is not BlueChallengeDisposition.CONTRADICTS)]
        known = [self._placed(propositions[idx]) for idx in staying]
        joined = {idx: staying[found] for idx, claim in enumerate(claims) if claim not in earlier
                  and (found := said_by(self._placed(propositions[idx]), known)) is not None}
        if not joined:
            return propositions
        ids = self._proposition_ids(state.area, propositions)
        for idx, other in joined.items():
            state.repeated[ids[idx]] = {
                "proposition_id": ids[idx],
                **self._claim_fields(propositions[idx]),
                "represented_by": ids[other],
                "bounce_index": state.bounce_index,
                "reason": "The answer to the challenge has this claim in other words, and the other one was there before.",
            }
        return [prop for idx, prop in enumerate(propositions) if idx not in joined]

    def _claim_fields(self, row: Mapping[str, Any]) -> dict[str, Any]:
        return {"claim_id": self._claim(row)[0], **{
            key: row[key] for key in ("neutral_predicate", "security_predicate", "cwe_id", "affected_entities", "citations")}}

    def _keep_withdrawn(self, state: _AreaChallengeState, gone: Sequence[int], answer: Mapping[str, Any]) -> None:
        """Keep the claims at the places ``gone``, which ``answer`` to a challenge doesn't have any more.

        Without them an area whose Lead gave in would read like one where nothing was found.
        """
        ids = self._proposition_ids(state.area, state.props_list) if gone else []
        for idx in gone:
            state.withdrawn[ids[idx]] = self._withdrawn_row(
                ids[idx], state.props_list[idx], challenge=state.latest_blue_by_idx.get(idx), bounce_index=state.bounce_index,
                outcome=str(answer["outcome"]), reason=str(answer["reconciliation_summary"]))

    def _withdrawn_row(
        self, proposition_id: str, row: Mapping[str, Any], *, outcome: str, reason: str, bounce_index: int = 0,
        challenge: BlueChallengeRecord | None = None,
    ) -> dict[str, Any]:
        return {
            "proposition_id": proposition_id,
            **self._claim_fields(row),
            "blue_disposition": None if challenge is None else challenge.disposition.value,
            "blue_critique": None if challenge is None else challenge.scope_critique,
            "bounce_index": bounce_index,
            "answer_outcome": outcome,
            "reason": reason,
        }

    def _placed(self, prop: Mapping[str, Any]) -> PlacedClaim:
        refined = self._refine_reconciliation_propositions([prop])[0]
        return PlacedClaim(
            self._claim(refined), refined["security_predicate"],
            frozenset(normalize_entities(refined["affected_entities"], self._enclosing_symbol)))

    def _add_claim_gap(self, area: ComponentBoardItem, reason: str, *, retryable: bool = False,
                       code: GapCode = GapCode.TRUNCATED) -> None:
        self._add_gap(producer_gap(
            code, f"{area.area_id}: {reason}", unit_id=self._unit_id, scope_id=area.area_id, retryable=retryable))

    def _report_cuts(self, area: ComponentBoardItem, phase_name: str, cuts: Mapping[str, tuple[int, int]]) -> None:
        if cuts:
            named = ", ".join(f"{taken} of {received} {part}" for part, (received, taken) in sorted(cuts.items()))
            self._add_claim_gap(area, f"club_answer_cut: of the answer in {phase_name} only {named} were taken")

    def _report_refused_followups(self, area: ComponentBoardItem, phase_name: str, refused: Counter[str]) -> None:
        if refused:
            named = ", ".join(f"{count} {name}" for name, count in sorted(refused.items()))
            self._add_claim_gap(area, (
                f"club_followups_refused: {refused.total()} of the lead's follow-ups in {phase_name} weren't looked up "
                f"({named}); the follow-up ledger has their questions"))

    def _name_missing_evidence(self, team: TeamRegistration, area: ComponentBoardItem, answer: Mapping[str, Any]) -> None:
        if answer["outcome"] == "unresolved_missing_evidence":
            self._add_gap(producer_gap(
                GapCode.PRODUCER_REPORTED_GAP,
                f"team {team.team_id} reported unresolved_missing_evidence on {area.area_id}: {answer['reconciliation_summary'][:200]}",
                unit_id=self._unit_id,
                scope_id=area.area_id,
                retryable=False,
            ))

    def _reviewer_personas(self, area: ComponentBoardItem) -> tuple[str, str]:
        return "generalist", select_club_specialist_persona(area, _area_number(area))

    def _blue_persona(self, area: ComponentBoardItem) -> str:
        return _BLUE_PERSONAS[_area_number(area) % len(_BLUE_PERSONAS)]

    def _add_gap(self, gap: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            if not any(existing.get("gap_id") == gap.get("gap_id") for existing in self._gaps):
                self._gaps.append(gap)
        return gap

    def _has_binary_evidence(self) -> bool:
        cached = getattr(self, "_binary_evidence_cached", None)
        if isinstance(cached, bool):
            return cached
        present = bool(self._scope.binary_evidence_present)
        if not present and self._core is not None:
            indexes = getattr(self._core, "indexes", None) or {}
            if "binary" in indexes:
                present = True
            elif "build_security" in indexes:
                with retrieval_caller(job_id=JOB_ID, caller_kind="admission_population", if_unset=True):
                    try:
                        resp = self._core.find(kind="binary_function", indexes=("build_security",), limit=1)
                        present = bool((resp or {}).get("results"))
                    except Exception as exc:
                        raise_machine_fault(exc)
                        present = False
        with self._lock:
            self._binary_evidence_cached = present
        return present

    def _compose_and_pin_bundle(
        self,
        *,
        role: Role,
        persona: str,
        stack: str,
        task: str,
        capability: CellCapability,
    ) -> tuple[str, str]:
        receipt = {
            "granted_tools": sorted(name for name in capability.tools if name != EXPAND_TOOL),
            "max_queries": capability.max_queries,
            "max_turns": capability.max_turns,
            "page_size": capability.page_size,
        }
        binary_ev = self._has_binary_evidence()
        cache_key = sha256_hex({
            "role": role.value,
            "persona": persona,
            "stack": stack,
            "task": task,
            "receipt": receipt,
            "binary_evidence": binary_ev,
        })
        with self._lock:
            cached = self._bundles.get(cache_key)
        if cached is not None:
            return cached
        bundle = compose_bundle(
            self._repository_root,
            role=role.value,
            persona=persona,
            stack=stack,
            task=task,
            task_input={"cohort": COHORT_ID},
            capability=receipt,
            vocabulary=self._vocabulary,
            crosswalk=self._crosswalk,
            job=GUIDANCE_JOB,
            binary_evidence=binary_ev,
        )
        text = render_prompt(bundle)
        bsha = str(bundle["sha256"])
        with self._lock:
            need_pin = bsha not in self._pinned_bundles
        if need_pin:
            pin_bundle(self._run_root, bundle)
        with self._lock:
            self._bundles[cache_key] = (bsha, text)
            self._pinned_bundles.add(bsha)
        return bsha, text

    def _enclosing_symbol(self, identity: str) -> str | None:
        with self._lock:
            if identity in self._symbol_cache:
                return self._symbol_cache[identity]
        blind = bind_cell_core(self._core, scanner_blind=True)
        sym: str | None = None
        try:
            with retrieval_caller(job_id=JOB_ID, caller_kind="club_symbol_fold", if_unset=True):
                rows = blind.find(identity=identity, limit=1).get("results", ())
            if rows:
                row = rows[0]
                payload = row.get("payload") if isinstance(row.get("payload"), Mapping) else {}
                res = payload.get("result") if isinstance(payload.get("result"), Mapping) else {}
                for key in ("enclosing_function", "caller"):
                    fn = res.get(key) if isinstance(res.get(key), Mapping) else {}
                    cand = fn.get("symbol")
                    if isinstance(cand, str) and cand.startswith("asr:symbol:") and LOGICAL_ID_RE.fullmatch(cand):
                        sym = cand
                        break
                if sym is None:
                    loc = row.get("location") if isinstance(row.get("location"), Mapping) else {}
                    path, line = loc.get("path"), loc.get("start_line")
                    if isinstance(path, str) and isinstance(line, int):
                        raw_max = getattr(getattr(self._core, "limits", None), "max_results", 25)
                        sym_lim = min(50, int(raw_max)) if isinstance(raw_max, int) and not isinstance(raw_max, bool) and raw_max >= 1 else 25
                        srows_list: list[Any] = []
                        cur_tok: str | None = None
                        for _ in range(4):
                            with retrieval_caller(job_id=JOB_ID, caller_kind="club_symbol_fold", if_unset=True):
                                sresp = blind.find(kind=EntityKind.SYMBOL.value, path=path, limit=sym_lim, cursor=cur_tok)
                            srows_list.extend(sresp.get("results", ()) or ())
                            nxt_tok = sresp.get("next_cursor")
                            if not sresp.get("has_more") or not isinstance(nxt_tok, str) or not nxt_tok:
                                break
                            cur_tok = nxt_tok
                        srows = srows_list
                        best: tuple[int, str] | None = None
                        for srow in srows:
                            sloc = srow.get("location") if isinstance(srow.get("location"), Mapping) else {}
                            st, en = sloc.get("start_line"), sloc.get("end_line")
                            sid = str(srow.get("identity") or "")
                            if isinstance(st, int) and isinstance(en, int) and st <= line <= en and sid.startswith("asr:symbol:"):
                                cand_pair = (en - st, sid)
                                if best is None or cand_pair < best:
                                    best = cand_pair
                        if best is not None:
                            sym = best[1]
        except Exception as exc:
            raise_machine_fault(exc)
            sym = None
        with self._lock:
            self._symbol_cache[identity] = sym
        return sym

    def _model_for_assignment(
        self,
        *,
        role: Role,
        task: str,
        model_role_override: Role | None = None,
        model_profile_override: str | None = None,
    ) -> IndependentClubModelSettings:
        if model_profile_override is not None:
            return self._settings.models[model_profile_override]
        if model_role_override is not None:
            return self._settings.model_for_role(model_role_override)
        lead_cfg = self._settings.model_for_role(role)
        if role is Role.CLUB_TEAM_LEAD and task == TASK_SELECT_AREA:
            if "astra" in self._settings.models:
                return self._settings.models["astra"]
            outside_cfg = self._settings.model_for_role(Role.CLUB_OUTSIDE_IN_REVIEWER)
            if (
                str(lead_cfg.model).startswith("gemini-")
                and outside_cfg.model != lead_cfg.model
                and (
                    str(outside_cfg.model).startswith("gpt-")
                    or "astra" in str(outside_cfg.model).lower()
                )
            ):
                return outside_cfg
        return lead_cfg

    def _issue_capability(
        self,
        area: ComponentBoardItem,
        *,
        role: Role,
        round_num: int,
        model_cfg: IndependentClubModelSettings,
        extra_entities: Sequence[str] = (),
        extra_graph_scopes: Sequence[str] = (),
        package_id: str | None = None,
        package_sha256: str | None = None,
        max_turns_override: int | None = None,
        max_queries_override: int | None = None,
        tools_override: Sequence[str] | None = None,
    ) -> CellCapability:
        rem_queries = self._budget.remaining_query_budget()
        q_cap = model_cfg.max_queries if max_queries_override is None else min(model_cfg.max_queries, max_queries_override)
        t_cap = model_cfg.max_turns if max_turns_override is None else min(model_cfg.max_turns, max_turns_override)
        eff_queries = min(q_cap, rem_queries)
        allowed_tools: Sequence[str] = (
            tuple(tools_override)
            if tools_override is not None
            else self._role_tools[role]
        )
        return issue_area_capability(
            self._scope,
            area,
            role=role,
            round_num=round_num,
            max_queries=eff_queries,
            max_turns=max(1, t_cap),
            page_size=self._settings.budgets.page_size,
            max_depth=self._settings.budgets.max_depth,
            max_result_bytes=self._settings.budgets.max_result_bytes,
            extra_entities=extra_entities,
            extra_graph_scopes=extra_graph_scopes,
            role_allowed_tools=allowed_tools,
            package_id=package_id,
            package_sha256=package_sha256,
        )

    def _scope_for(self, area_id: str | None) -> DissectionBoardScope:
        """The board that the requests about an area may depend on.

        The areas before the limit don't see the ones that the quick look added. So their requests stay the same when a
        run that stopped without the quick look goes on with it, and their paid answers count again.
        """
        return self._scope if area_id in self._promoted_area_ids else self._first_areas_scope

    def _extra_source_ranges(
        self,
        area: ComponentBoardItem,
        extra_source_paths: Sequence[str],
        extra_entities: Sequence[str],
    ) -> tuple[SourceRange, ...]:
        """The parts of split files outside ``area`` that the extra entities lie in."""
        if self._core is None:
            return ()
        wanted = set(extra_source_paths)
        parts = [
            part
            for item in self._scope_for(area.area_id).board_items
            for part in item.source_ranges
            if part.path in wanted and part not in area.source_ranges
        ]
        if not parts:
            return ()
        meta = lookup_sast_blind_entity_meta(
            self._core, extra_entities, cache=self._entity_meta_cache, lock=self._lock
        )
        return ranges_holding(parts, meta, extra_entities)

    def _record_unshown_source(self, area: ComponentBoardItem, phase_name: str, missing: Sequence[str]) -> None:
        """An area whose source a turn did not show in full stays open and is reported as a gap."""
        if not missing:
            return
        with self._lock:
            if self._area_failures.get(area.area_id) == _UNSHOWN_SOURCE_REASON:
                return
            self._area_failures[area.area_id] = _UNSHOWN_SOURCE_REASON
        named = ", ".join(missing[:8]) + (f" and {len(missing) - 8} more" if len(missing) > 8 else "")
        self._add_gap(producer_gap(
            GapCode.TRUNCATED,
            f"{phase_name} on {area.area_id} did not show all of the area's source, so the area is not "
            f"reported as reviewed: {named}",
            unit_id=self._unit_id,
            scope_id=area.area_id,
            retryable=False,
        ))

    def _close_reviewed_area(self, lead: ExecutionToken, area_id: str) -> bool:
        """Close an area unless a turn missed part of its source."""
        with self._lock:
            if self._area_failures.get(area_id) == _UNSHOWN_SOURCE_REASON:
                return False
        self._store.close_area(lead, area_id)
        return True

    def _execute_assignment(
        self,
        *,
        token: ExecutionToken,
        team_id: str,
        role: Role,
        persona: str,
        area: ComponentBoardItem,
        logical_key: str,
        phase_name: str,
        task: str,
        round_num: int,
        task_input: Mapping[str, Any],
        output_schema: str,
        expander: Callable[[Mapping[str, Any], LabelTable], Expansion],
        extra_entities: Sequence[str] = (),
        extra_source_paths: Sequence[str] = (),
        package_id: str | None = None,
        package_sha256: str | None = None,
        auto_finalize_lifecycle: AssignmentLifecycle | None = None,
        max_turns_override: int | None = None,
        max_queries_override: int | None = None,
        tools_override: Sequence[str] | None = None,
        model_role_override: Role | None = None,
        model_profile_override: str | None = None,
        model_cfg_override: IndependentClubModelSettings | None = None,
        reasoning_override: str | None = None,
        on_lease_acquired: Callable[[], None] | None = None,
        record_failure_gap: bool = True,
        rescue_follows: bool = False,
        rescue_for: str | None = None,
        preclaimed_lease: AssignmentLease | None = None,
        authors: Sequence[str] = (),
    ) -> _AssignmentOutcome:
        model_cfg = (
            model_cfg_override
            if model_cfg_override is not None
            else self._model_for_assignment(
                role=role,
                task=task,
                model_role_override=model_role_override,
                model_profile_override=model_profile_override,
            )
        )
        with self.acquire_model_inflight_slot(model_cfg.model):
            try:
                lease = (
                    preclaimed_lease
                    if preclaimed_lease is not None
                    else self._store.begin_assignment(
                        token,
                        logical_key=logical_key,
                        area_id=area.area_id,
                        phase_name=phase_name,
                    )
                )
            finally:
                if on_lease_acquired is not None:
                    on_lease_acquired()
            if not lease.allowed:
                if lease.deduplicated and lease.cached_payload is not None:
                    if rescue_for is not None:
                        self._outages.settle(rescue_for, group=area.area_id)
                    return _AssignmentOutcome(
                        lease=lease,
                        succeeded=True,
                        payload=lease.cached_payload,
                        cell_id=None,
                        actor_record=None,
                        receipt_sha256=None,
                        seen_identities=frozenset(),
                    )
                self._timeline.record_cited_or_finished(
                    detail_code="expired_no_dispatch",
                    team_id=team_id,
                    participant_id=token.participant_id,
                    role=role,
                    assignment_id=lease.assignment_id,
                    attempt_id=lease.attempt_id,
                    area_id=area.area_id,
                    limits={"remaining_club_seconds": lease.remaining_club_seconds, "timeout_seconds": 0},
                    metadata={"lifecycle": lease.lifecycle.value, "failure_layer": lease.failure_layer.value},
                )
                expired_gap = producer_gap(
                    GapCode.PRODUCER_REPORTED_GAP,
                    f"club deadline expired before dispatching {phase_name} on {area.area_id}",
                    unit_id=self._unit_id,
                    scope_id=area.area_id,
                    retryable=False,
                )
                if record_failure_gap:
                    self._add_gap(expired_gap)
                return _AssignmentOutcome(
                    lease=lease,
                    succeeded=False,
                    payload=None,
                    cell_id=None,
                    actor_record=None,
                    receipt_sha256=None,
                    seen_identities=frozenset(),
                    failure_gap=expired_gap,
                )

            assert lease.attempt_id is not None
            # Part of the cell identity, so it can't shrink with the time left; `_club_infer` cuts each call to that.
            eff_timeout = max(1, min(model_cfg.timeout_seconds, self._settings.worker_assignment_timeout_seconds))
            all_paths = tuple(sorted(set((*area.source_paths, *extra_source_paths))))
            base_area_paths = tuple(sorted(set(area.source_paths)))
            extra_ranges = self._extra_source_ranges(area, extra_source_paths, extra_entities)
            area_construct_ids = (
                self._cached_area_constructs(area)
                if phase_name != "select_and_frame_area"
                else ()
            )
            found_meta: dict[str, dict[str, Any]] = {}
            raw_bin_dissection, bin_entity_ids = (
                self._cached_bin_dissection(all_paths, meta_out=found_meta)
                if task in {TASK_INSIDE_OUT, TASK_BLUE_CHALLENGE, *_LEAD_ANSWER_TASKS}
                else ([], ())
            )
            if phase_name != "select_and_frame_area":
                base_area_src_eids = tuple(sorted({
                    eid for eid in area.entity_ids
                    if isinstance(eid, str)
                    and eid.startswith("asr:source_file:")
                    and LOGICAL_ID_RE.fullmatch(eid)
                    and not eid.startswith(TOOL_OBSERVATION_PREFIX)
                }))
                base_seed_excerpts = self._cached_seed_excerpts_for_paths(
                    base_area_src_eids,
                    base_area_paths,
                    own_paths=base_area_paths,
                    source_ranges=area.source_ranges,
                )
                area_src_eids = tuple(sorted({
                    *base_area_src_eids,
                    *(
                        eid for eid in extra_entities
                        if isinstance(eid, str)
                        and eid.startswith("asr:source_file:")
                        and LOGICAL_ID_RE.fullmatch(eid)
                        and not eid.startswith(TOOL_OBSERVATION_PREFIX)
                    ),
                }))
                seed_excerpts = (
                    base_seed_excerpts
                    if area_src_eids == base_area_src_eids and all_paths == base_area_paths and not extra_ranges
                    else self._cached_seed_excerpts_for_paths(
                        area_src_eids,
                        all_paths,
                        own_paths=base_area_paths,
                        source_ranges=area.source_ranges,
                        extra_ranges=extra_ranges,
                    )
                )
                raw_contract_excerpts, contract_entity_ids = self._cached_contract_excerpts(
                    all_paths,
                    area.component_id,
                    area.name,
                    seed_excerpts,
                    shown_ranges=(*area.source_ranges, *extra_ranges),
                    meta_out=found_meta,
                )
                peer_entity_ids, raw_dfd_route_peers = self._cached_dfd_route_peers(
                    base_area_paths,
                    base_seed_excerpts,
                    area_id=area.area_id,
                )
                raw_doc_drift, doc_drift_eids = self._cached_doc_drift_context(
                    all_paths,
                    (*area.entity_ids, *extra_entities),
                    area_id=area.area_id,
                    meta_out=found_meta,
                )
                raw_owasp_gaps, owasp_gap_eids, owasp_gaps_left_out = self._cached_owasp_gaps_context(
                    all_paths,
                    area.component_id,
                    (*area.entity_ids, *extra_entities),
                    area_id=area.area_id,
                    meta_out=found_meta,
                )
            else:
                raw_contract_excerpts, contract_entity_ids = [], ()
                peer_entity_ids, raw_dfd_route_peers = (), []
                raw_doc_drift, doc_drift_eids = [], ()
                raw_owasp_gaps, owasp_gap_eids, owasp_gaps_left_out = [], (), []
            eff_extra_entities = (
                tuple(sorted({
                    *extra_entities,
                    *area_construct_ids,
                    *bin_entity_ids,
                    *contract_entity_ids,
                    *peer_entity_ids,
                    *doc_drift_eids,
                    *owasp_gap_eids,
                }))
                if (
                    area_construct_ids
                    or bin_entity_ids
                    or contract_entity_ids
                    or peer_entity_ids
                    or doc_drift_eids
                    or owasp_gap_eids
                )
                else extra_entities
            )
            eff_max_turns_override = (
                1 if task in _LEAD_ANSWER_TASKS and max_turns_override is None else max_turns_override
            )
            eff_max_queries_override = (
                0 if task in _LEAD_ANSWER_TASKS and max_queries_override is None else max_queries_override
            )
            eff_tools_override: Sequence[str] | None = (
                ()
                if tools_override is None
                and (eff_max_queries_override == 0 or model_cfg.max_queries == 0)
                else tools_override
            )
            capability = self._issue_capability(
                area,
                role=role,
                round_num=round_num,
                model_cfg=model_cfg,
                extra_entities=eff_extra_entities,
                package_id=package_id,
                package_sha256=package_sha256,
                max_turns_override=eff_max_turns_override,
                max_queries_override=eff_max_queries_override,
                tools_override=eff_tools_override,
            )
            limits_view = {
                "timeout_seconds": eff_timeout,
                "max_queries": capability.max_queries,
                "max_turns": capability.max_turns,
                "remaining_club_seconds": lease.remaining_club_seconds,
                "page_size": capability.page_size,
                "max_depth": capability.max_depth,
                "max_result_bytes": capability.max_result_bytes,
                "max_input_tokens": model_cfg.max_input_tokens,
                "max_output_tokens": model_cfg.max_output_tokens,
            }
            self._timeline.record_assigned(
                team_id=team_id,
                participant_id=token.participant_id,
                role=role,
                assignment_id=lease.assignment_id,
                attempt_id=lease.attempt_id,
                area_id=area.area_id,
                limits=limits_view,
                metadata={"phase_name": phase_name, "attempt_number": lease.attempt_number},
            )

            all_entities = _ordered_area_entities(area.entity_ids, eff_extra_entities)
            meta_map = lookup_sast_blind_entity_meta(
                self._core,
                all_entities,
                cache=self._entity_meta_cache,
                lock=self._lock,
            )
            meta_map.update({eid: found_meta[eid] for eid in all_entities if eid in found_meta})
            area_view, labelled_entities = _build_area_view(all_entities, all_paths, entity_meta=meta_map)
            stack = _infer_stack_profile(all_paths)
            bundle_sha, prompt_text = self._compose_and_pin_bundle(
                role=role,
                persona=persona,
                stack=stack,
                task=task,
                capability=capability,
            )

            if phase_name == "select_and_frame_area":
                inline_excerpts = []
            else:
                inline_excerpts = self._cached_module_excerpts(
                    labelled_entities,
                    max_file_chars=_RECONCILE_EXCERPT_MAX_FILE_CHARS if task in _LEAD_ANSWER_TASKS else None,
                    max_total_chars=_RECONCILE_EXCERPT_MAX_TOTAL_CHARS if task in _LEAD_ANSWER_TASKS else None,
                    area_paths=all_paths,
                    own_paths=base_area_paths,
                    source_ranges=area.source_ranges,
                    extra_ranges=extra_ranges,
                )
                self._record_unshown_source(area, phase_name, unshown_source(
                    self._core, area, labelled_entities, inline_excerpts,
                    recorded={str(gap["scope_id"]) for gap in self._scope.producer_gaps
                              if gap["code"] == GapCode.INPUT_UNAVAILABLE},
                ))
            dfd_context = (
                self._cached_dfd_context(all_paths, area.shared_boundaries)
                if phase_name != "select_and_frame_area"
                else []
            )
            asvs_crosswalk = (
                build_inline_asvs_mitre_crosswalk(
                    self._repository_root,
                    select_club_specialist_persona(area, 0) if persona == "generalist" else persona,
                )
                if task in _LEAD_ANSWER_TASKS or phase_name == "inside_out_reading"
                else []
            )
            label_by_eid = {str(ent["entity_id"]): str(ent["label"]) for ent in labelled_entities if "entity_id" in ent}
            bin_dissection = [
                {**rec, "label": label_by_eid.get(eid, rec["label"])}
                for eid, rec in zip(bin_entity_ids, raw_bin_dissection, strict=True)
            ]
            compiled_debug_layouts = [
                rec for rec in bin_dissection if rec.get("record_source") == "dwarf_debug_symbols"
            ]
            contract_excerpts = [
                {**rec, "label": label_by_eid.get(eid, rec["label"])}
                for eid, rec in zip(contract_entity_ids, raw_contract_excerpts, strict=True)
            ]
            doc_drift_facts = [
                {**rec, "label": label_by_eid.get(eid, rec["label"])}
                for eid, rec in zip(doc_drift_eids, raw_doc_drift, strict=True)
            ]
            owasp_control_gaps = [
                {**rec, "label": label_by_eid.get(eid, rec["label"])}
                for eid, rec in zip(owasp_gap_eids, raw_owasp_gaps, strict=True)
            ]
            dfd_route_peers: list[dict[str, Any]] = []
            for peer_rec in relabel_for_model(raw_dfd_route_peers, label_by_eid):
                clean_peer = {k: v for k, v in peer_rec.items() if not (isinstance(v, str) and v.startswith("asr:"))}
                if isinstance(clean_peer.get("peer_entity_labels"), list):
                    clean_peer["peer_entity_labels"] = [
                        lbl for lbl in clean_peer["peer_entity_labels"]
                        if isinstance(lbl, str) and not lbl.startswith("asr:")
                    ]
                    if not clean_peer["peer_entity_labels"]:
                        clean_peer.pop("peer_entity_labels", None)
                dfd_route_peers.append(clean_peer)
            relabeled_task_input = (
                relabel_for_model(_request_view(task_input), label_by_eid)
                if phase_name != "select_and_frame_area"
                else _request_view(task_input)
            )
            enriched_input = {
                **relabeled_task_input,
                "area_entities": model_facing_area_entities(labelled_entities),
                "locator_paths": list(all_paths[:64]),
                **({"module_dfd_threat_boundaries": dfd_context} if dfd_context else {}),
                **({"module_dfd_route_peers": dfd_route_peers} if dfd_route_peers else {}),
                **({"module_contract_excerpts": contract_excerpts} if contract_excerpts else {}),
                **({"module_doc_drift_facts": doc_drift_facts} if doc_drift_facts else {}),
                **({"module_owasp_control_gaps": owasp_control_gaps} if owasp_control_gaps else {}),
                **({"module_owasp_control_gaps_left_out": owasp_gaps_left_out} if owasp_gaps_left_out else {}),
                **({"asvs_mitre_crosswalk": asvs_crosswalk} if asvs_crosswalk else {}),
                **({"module_binary_dissection": bin_dissection} if bin_dissection else {}),
                **({"compiled_debug_layouts": compiled_debug_layouts} if compiled_debug_layouts else {}),
                **({"module_source_excerpts": inline_excerpts} if inline_excerpts else {}),
            }
            spec = CellSpec(
                manifest_sha256=self._scope.manifest_sha256,
                lane=Lane.HUNT,
                package_id=capability.package_id,
                package_sha256=capability.package_sha256,
                claim_id=None,
                role=role,
                persona=persona,
                stack_profile=stack,
                strategy=phase_name,
                task=task,
                task_input=enriched_input,
                round=round_num,
                round_delta_sha256=sha256_hex({"phase": phase_name}),
                evidence_set=all_entities,
                guidance_bundle_sha256=bundle_sha,
                guidance_text=prompt_text,
                provider=model_cfg.provider,
                model=model_cfg.model,
                reasoning=(
                    reasoning_override
                    if reasoning_override is not None
                    else (
                        "medium"
                        if task in _LEAD_ANSWER_TASKS
                        and str(model_cfg.model).startswith("gemini-")
                        and model_cfg.reasoning in _GEMINI_HIGH_REASONING_LEVELS
                        else model_cfg.reasoning
                    )
                ),
                max_input_tokens=model_cfg.max_input_tokens,
                max_output_tokens=model_cfg.max_output_tokens,
                timeout_seconds=eff_timeout,
                output_schema=output_schema,
                validator_version=CLUB_VALIDATOR_VERSION,
                view=area_view,
                expand=expander,
            )
            cid = cell_fingerprint(spec, capability)
            # The team is not part of the request, so a restart in which another team takes the area asks the
            # same question. Equal questions within one attempt still get a cell each.
            with self._lock:
                self._cells_asked[cid] += 1
                asked = self._cells_asked[cid]
            if asked > 1:
                spec = replace(spec, round_delta_sha256=sha256_hex({"phase": phase_name, "repeat": asked}))
                cid = cell_fingerprint(spec, capability)

            pending_returned_refs: list[str] = []
            last_exc: list[BaseException] = []
            turn_counter = [0]
            cell_attempt = [0]

            def _on_tool(tool_name: str, params: Mapping[str, Any], resp: Any) -> None:
                refs = _extract_response_identities(resp)
                pending_returned_refs.extend(refs)
                self._timeline.record_request_allowed(
                    team_id=team_id,
                    participant_id=token.participant_id,
                    role=role,
                    assignment_id=lease.assignment_id,
                    attempt_id=lease.attempt_id,
                    area_id=area.area_id,
                    request={"tool": tool_name, "parameters": dict(params)},
                    evidence_refs=refs,
                    limits=limits_view,
                    capability=capability,
                    metadata={"tool": tool_name, "turn": max(1, turn_counter[0])},
                )
                self._timeline.record_results_returned(
                    team_id=team_id,
                    participant_id=token.participant_id,
                    role=role,
                    assignment_id=lease.assignment_id,
                    attempt_id=lease.attempt_id,
                    area_id=area.area_id,
                    evidence_refs=refs,
                    limits=limits_view,
                    metadata={"tool": tool_name, "result_count": len(refs), "turn": max(1, turn_counter[0])},
                )

            cell_core = _ClubCellCore(
                self._core,
                scope=self._scope,
                capability=capability,
                on_tool_result=_on_tool,
            )

            def _club_infer(request: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
                if self._store.is_expired() or self._store.effective_worker_timeout() <= 0:
                    raise CellBudgetExceeded("club_deadline_expired")
                logical_turn = (len(request.transcript) // 2) + 1
                is_in_place_retry = bool(request.remediation_attempt or request.repair_errors)
                if not request.transcript:
                    if not is_in_place_retry or cell_attempt[0] == 0:
                        turn_counter[0] = 1
                        pending_returned_refs.clear()
                        cell_attempt[0] += 1
                        shown_meta: dict[str, Any] = {"turn": 1, "sast_blind": True}
                        if cell_attempt[0] > 1:
                            shown_meta["cell_attempt"] = cell_attempt[0]
                        self._timeline.record_evidence_shown(
                            team_id=team_id,
                            participant_id=token.participant_id,
                            role=role,
                            assignment_id=lease.assignment_id,
                            attempt_id=lease.attempt_id,
                            area_id=area.area_id,
                            evidence_refs=all_entities,
                            limits=limits_view,
                            metadata=shown_meta,
                        )
                    else:
                        turn_counter[0] = 1
                elif logical_turn > turn_counter[0]:
                    turn_counter[0] = logical_turn
                    tnum = turn_counter[0]
                    last_app = request.transcript[-1]
                    if isinstance(last_app, Mapping):
                        for resp_item in last_app.get("responses", ()) or ():
                            if isinstance(resp_item, Mapping) and resp_item.get("status") == "denied":
                                self._timeline.record_request_denied(
                                    team_id=team_id,
                                    participant_id=token.participant_id,
                                    role=role,
                                    assignment_id=lease.assignment_id,
                                    attempt_id=lease.attempt_id,
                                    area_id=area.area_id,
                                    limits=limits_view,
                                    capability=capability,
                                    metadata={
                                        "denial_code": str(resp_item.get("code") or "denied"),
                                        "turn": tnum - 1,
                                    },
                                )
                    self._timeline.record_included_in_next_dispatch(
                        team_id=team_id,
                        participant_id=token.participant_id,
                        role=role,
                        assignment_id=lease.assignment_id,
                        attempt_id=lease.attempt_id,
                        area_id=area.area_id,
                        evidence_refs=tuple(pending_returned_refs),
                        limits=limits_view,
                        metadata={"included_in_turn": tnum},
                    )
                    pending_returned_refs.clear()

                reservation_id = self._budget.reserve_call(
                    max_input_tokens=request.max_input_tokens,
                    max_output_tokens=request.max_output_tokens,
                )
                clipped = max(1, min(int(timeout_seconds), self._store.effective_worker_timeout()))
                t0 = self._clock_ns()
                usage = Usage.from_result(None)
                dispatched = False
                call_status = "failed"
                self._budget.enter_inflight(request.model)
                try:
                    dispatched = True
                    res = self._infer(request, timeout_seconds=clipped)
                    usage = Usage.from_result(res)
                    call_status = "succeeded"
                    self._store.record_progress()
                    return usage.normalize(res)
                except (TimeoutError, subprocess.TimeoutExpired, CellBudgetExceeded, ExecutionLimit) as exc:
                    call_status = "timed_out"
                    if isinstance(exc, (TimeoutError, subprocess.TimeoutExpired)) and (
                        self._store.is_expired() or self._store.effective_worker_timeout() <= 0
                    ):
                        deadline_exc = CellBudgetExceeded("club_deadline_expired")
                        last_exc.append(deadline_exc)
                        raise deadline_exc from exc
                    last_exc.append(exc)
                    raise
                except BaseException as exc:
                    last_exc.append(exc)
                    raise
                finally:
                    self._budget.exit_inflight(request.model)
                    dur_ms = max(0, (self._clock_ns() - t0) // 1_000_000)
                    self._budget.settle_call(reservation_id, usage=usage, dispatched=dispatched)
                    if dispatched:
                        self._budget.record_model_call(
                            role=role,
                            team_id=team_id,
                            status=call_status,
                            duration_ms=dur_ms,
                            input_tokens=int(usage.input_tokens or 0),
                            output_tokens=int(usage.output_tokens or 0),
                        )

            eff_remediation = resolve_response_remediation_attempts(
                self._response_remediation_attempts,
                settings=self._settings,
                run_root=self._run_root,
            )
            outcome: CellOutcome | None = None
            caught_exc: BaseException | None = None

            def _ask() -> CellOutcome:
                last_exc.clear()
                return run_cell(
                    spec,
                    infer=_club_infer,
                    core=cell_core,
                    capability=capability,
                    receipts_root=self._receipts_root,
                    validate_final=lambda _final: (),
                    max_attempts=3,
                    retry_on_timeout=True,
                    retry_on_provider_error=True,
                    retry_on_invalid_output=True,
                    backoff_seconds=self._retry_backoff_seconds,
                    response_remediation_attempts=eff_remediation,
                    launch_allowed=lambda: (
                        not self._store.is_expired() and self._store.effective_worker_timeout() > 0
                    ),
                    refused_reply=_is_refused_reconcile_turn if task in _LEAD_ANSWER_TASKS else None,
                    refusal_models=independent_first(
                        resolve_refusal_fallback_models(run_root=self._run_root), authors) if authors else None,
                    execution_context=CallContext(
                        self._run_root,
                        self._run_id,
                        JOB_ID,
                        self._attempt_id,
                        "club",
                        "run_teams",
                        package_id=capability.package_id,
                    ),
                )

            try:
                # Without an answer to the selection the board's order decides, so nothing stays unchecked.
                outcome = _ask() if task == TASK_SELECT_AREA else self._outages.ask(
                    cid, _ask, cell_reply, group=area.area_id, models=models_of(spec),
                    fallback_follows=rescue_follows, fallback_for=rescue_for)
            except (IntegrityError, ReviewStopped, KeyboardInterrupt, SystemExit):
                raise
            except Exception as exc:
                if is_system_fault(exc):
                    raise
                caught_exc = exc

            if outcome is not None:
                q_total = int(outcome.counts.get("queries") or 0)
                q_denied = int(outcome.counts.get("denials") or 0)
                q_allowed = max(0, q_total - q_denied)
                if q_total > 0 or q_denied > 0:
                    self._budget.charge_queries(q_allowed, q_denied, role=role, team_id=team_id)
                if outcome.receipt_paths:
                    with contextlib.suppress(OSError, ValueError):
                        rec_doc = json.loads(outcome.receipt_paths[-1].read_text(encoding="utf-8"))
                        turns_list = rec_doc.get("turns", ())
                        if turns_list:
                            for rcall in turns_list[-1].get("retrievals", ()) or ():
                                if isinstance(rcall, Mapping) and rcall.get("status") == "denied":
                                    self._timeline.record_request_denied(
                                        team_id=team_id,
                                        participant_id=token.participant_id,
                                        role=role,
                                        assignment_id=lease.assignment_id,
                                        attempt_id=lease.attempt_id,
                                        area_id=area.area_id,
                                        limits=limits_view,
                                        capability=capability,
                                        metadata={
                                            "denial_code": str(rcall.get("denial_code") or "denied"),
                                            "tool": str(rcall.get("tool") or "unknown"),
                                        },
                                    )

            if (
                caught_exc is None
                and outcome is not None
                and outcome.record.status is CellStatus.SUCCEEDED
                and outcome.result is not None
            ):
                receipt_sha = outcome.record.receipt_sha256
                seen_ids: set[str] = set(all_entities)
                if outcome.receipt_paths:
                    _read_seen_identities(outcome.receipt_paths[-1], seen_ids)
                self._store.record_assignment_return(
                    token,
                    lease.assignment_id,
                    lease.attempt_id,
                    payload=outcome.result,
                    receipt_sha256=receipt_sha,
                )
                actor = ActorRecord(
                    actor_id=make_id("actor", 1, {"cell_id": cid, "participant_id": token.participant_id}),
                    provider=model_cfg.provider,
                    model=outcome.answered_model or model_cfg.model,
                    conversation_id=f"{cid}:{lease.attempt_id}",
                )
                if self._store.is_expired():
                    self._timeline.record_cited_or_finished(
                        detail_code="returned_not_included_at_cutoff",
                        team_id=team_id,
                        participant_id=token.participant_id,
                        role=role,
                        assignment_id=lease.assignment_id,
                        attempt_id=lease.attempt_id,
                        area_id=area.area_id,
                        evidence_refs=_extract_response_identities(outcome.result),
                        limits=limits_view,
                        receipt_sha256=receipt_sha,
                        metadata={"lifecycle": AssignmentLifecycle.RETURNED_NOT_INCLUDED.value},
                    )
                    return _AssignmentOutcome(
                        lease=lease,
                        succeeded=True,
                        payload=outcome.result,
                        cell_id=cid,
                        actor_record=actor,
                        receipt_sha256=receipt_sha,
                        seen_identities=frozenset(seen_ids),
                        returned_before_cutoff=True,
                        refusal_fallback=refusal_fallback_of(outcome),
                    )

                if auto_finalize_lifecycle is not None:
                    self._store.finalize_assignment(
                        token,
                        lease.assignment_id,
                        lease.attempt_id,
                        lifecycle=auto_finalize_lifecycle,
                        payload=outcome.result,
                    )
                    self._timeline.record_cited_or_finished(
                        detail_code="assignment_finished",
                        team_id=team_id,
                        participant_id=token.participant_id,
                        role=role,
                        assignment_id=lease.assignment_id,
                        attempt_id=lease.attempt_id,
                        area_id=area.area_id,
                        evidence_refs=_extract_response_identities(outcome.result),
                        limits=limits_view,
                        receipt_sha256=receipt_sha,
                        metadata={"lifecycle": auto_finalize_lifecycle.value},
                    )

                return _AssignmentOutcome(
                    lease=lease,
                    succeeded=True,
                    payload=outcome.result,
                    cell_id=cid,
                    actor_record=actor,
                    receipt_sha256=receipt_sha,
                    seen_identities=frozenset(seen_ids),
                    returned_before_cutoff=False,
                    refusal_fallback=refusal_fallback_of(outcome),
                )

            root_exc = caught_exc if caught_exc is not None else (last_exc[-1] if last_exc else None)
            nobody_answered = caught_exc is None and unanswered_refusal(outcome)
            # After a refusal the last error can be a fallback model's; the outcome names all of them.
            fail_lifecycle, fail_layer, err_detail = _classify_failure(
                None if nobody_answered else root_exc, outcome)
            self._store.finalize_assignment(
                token,
                lease.assignment_id,
                lease.attempt_id,
                lifecycle=fail_lifecycle,
                failure_layer=fail_layer,
                error_detail=err_detail,
            )
            receipt_sha = outcome.record.receipt_sha256 if outcome is not None else None
            self._timeline.record_cited_or_finished(
                detail_code=f"assignment_failed.{fail_layer.value}",
                team_id=team_id,
                participant_id=token.participant_id,
                role=role,
                assignment_id=lease.assignment_id,
                attempt_id=lease.attempt_id,
                area_id=area.area_id,
                limits=limits_view,
                receipt_sha256=receipt_sha,
                metadata={"lifecycle": fail_lifecycle.value, "failure_layer": fail_layer.value},
            )
            is_retryable = not nobody_answered and _is_retryable_assignment_failure(root_exc, fail_layer)
            fail_gap = producer_gap(
                GapCode.PRODUCER_FAILED,
                f"club worker {role.value} failed in {phase_name} on {area.area_id} ({fail_layer.value}): {err_detail}",
                unit_id=self._unit_id,
                scope_id=area.area_id,
                retryable=is_retryable,
            )
            if record_failure_gap:
                self._add_gap(fail_gap)
            return _AssignmentOutcome(
                lease=lease,
                succeeded=False,
                payload=None,
                cell_id=cid,
                actor_record=None,
                receipt_sha256=receipt_sha,
                seen_identities=frozenset(),
                retryable_failure=is_retryable,
                failure_gap=fail_gap,
                refused=nobody_answered or (
                    model_cfg.provider == FALLBACK_PROVIDER and root_exc is not None
                    and is_cyber_refusal_exception(root_exc)),
            )

    def _area_limit_reached(self) -> bool:
        """Whether an explicitly configured area count is used up. Call with ``self._lock`` held."""
        return self._area_limit != ALL and self._claimed_areas_count >= self._area_limit

    def _claim_area(self, team: TeamRegistration, area_id: str, reason: str) -> bool | None:
        """Claim one area for a team; ``None`` means the configured area count is used up."""
        with self._lock:
            if self._area_limit_reached():
                return None
            self._claimed_areas_count += 1
        claimed = False
        try:
            claimed, _state = self._store.claim_primary_area(team.lead, area_id, reason)
        finally:
            if not claimed:
                with self._lock:
                    self._claimed_areas_count = max(0, self._claimed_areas_count - 1)
        if claimed:
            claimed_item = self._store.get_board_item(area_id)
            if claimed_item is not None:
                with self._lock:
                    self._team_claimed_areas.setdefault(team.team_id, []).append(claimed_item)
        return claimed

    def _reserve_block(self, skip: Collection[int] = ()) -> tuple[int, list[dict[str, Any]]] | None:
        """Take a block with open areas for one choice, waiting while other teams hold all of them.

        Untouched blocks come first. Only the holder of a block claims areas in it, so what a choice
        offers depends on earlier choices in the same block and not on the number of teams.
        """
        while not self._store.is_expired() and self._budget.can_reserve_turn()[0]:
            open_ids = set(self._store.available_area_ids())
            with self._lock:
                if self._area_limit_reached():
                    return None
                wanted = [
                    (len(block) - len(open_ids.intersection(block)), index)
                    for index, block in enumerate(self._selection_blocks)
                    if index not in skip and not open_ids.isdisjoint(block)
                ]
                if not wanted:
                    return None
                free = [entry for entry in wanted if entry[1] not in self._busy_blocks]
                if not free:
                    self._block_free.wait(0.5)
                    continue
                index = min(free)[1]
                self._busy_blocks.add(index)
            entries: list[dict[str, Any]] = []
            try:
                entries = [
                    entry for entry in self._store.list_board(self._selection_blocks[index])
                    if entry.get("state") == AreaState.AVAILABLE.value
                ]
            finally:
                if not entries:
                    self._release_block(index)
            if entries:
                return index, entries
        return None

    def _release_block(self, index: int) -> None:
        with self._block_free:
            self._busy_blocks.discard(index)
            self._block_free.notify_all()

    def _claim_next_free_area(
        self, team: TeamRegistration,
    ) -> tuple[ComponentBoardItem | None, Mapping[str, Any] | None]:
        """Claim the next open area in board order, without asking the model which one to take."""
        tried: set[int] = set()
        while (held := self._reserve_block(tried)) is not None:
            index, entries = held
            tried.add(index)
            try:
                for entry in entries:
                    area_id = str(entry["area_id"])
                    item = self._store.get_board_item(area_id)
                    if item is None:
                        continue
                    payload = _deterministic_area_selection_payload(item)
                    claimed = self._claim_area(team, area_id, str(payload["selection_reason"]))
                    if claimed is None:
                        return None, None
                    if claimed:
                        return self._store.get_board_item(area_id) or item, payload
            finally:
                self._release_block(index)
        return None, None

    def _select_and_claim_area(
        self,
        team: TeamRegistration,
        iteration: int,
    ) -> tuple[ComponentBoardItem | None, Mapping[str, Any] | None, _AssignmentOutcome | None]:
        # Every attempt is a paid selection; the caller takes the next free area when all of them collide.
        max_claim_attempts = 3 if self._settings.teams == AUTO else max(2, self._settings.teams + 1)
        for attempt_idx in range(max_claim_attempts):
            held = self._reserve_block()
            if held is None:
                return None, None, None
            index, candidate_entries = held
            try:
                chosen = self._choose_and_claim(
                    team, f"select|{team.team_id}|{iteration}|{attempt_idx}", candidate_entries
                )
            finally:
                self._release_block(index)
            if chosen is not None:
                return chosen
        return None, None, None

    def _choose_and_claim(
        self,
        team: TeamRegistration,
        logical_key: str,
        candidate_entries: Sequence[Mapping[str, Any]],
    ) -> tuple[ComponentBoardItem | None, Mapping[str, Any] | None, _AssignmentOutcome | None] | None:
        """One choice among the open areas of a block; ``None`` when the chosen area was already taken."""
        first_area = self._store.get_board_item(str(candidate_entries[0]["area_id"]))
        if first_area is None:
            return None, None, None
        union_entities: list[str] = []
        union_paths: list[str] = []
        compact_candidates: list[dict[str, Any]] = []
        for entry in candidate_entries:
            for eid in entry.get("entity_ids", ())[:48]:
                if len(union_entities) < 128:
                    union_entities.append(str(eid))
            for sp in entry.get("source_paths", ()):
                if len(union_paths) < 128:
                    union_paths.append(str(sp))
            compact_candidates.append({
                "area_id": entry["area_id"],
                "component_id": entry["component_id"],
                "name": entry["name"],
                "ownership": entry["ownership"],
                "untagged_first_party": entry["untagged_first_party"],
                "selection_provenance": entry["selection_provenance"],
                "source_paths": entry.get("source_paths", ()),
                "behavior_tags": entry.get("behavior_tags", ())[:32],
                "available_sources": entry.get("available_sources", ()),
                "missing_sources": entry.get("missing_sources", ()),
                **_shown_shared_boundaries(entry.get("shared_boundaries", ())),
                "entity_count": len(entry.get("entity_ids", ())),
                **{key: entry[key] for key in ("outside_input", "same_source") if entry.get(key)},
            })

        sel_pkg_sha = canonical_digest({"run_id": self._run_id, "board": compact_candidates})
        sel_pkg_id = f"board:{first_area.area_id}"[:240] + f":{sel_pkg_sha[:12]}"
        sel_outcome = self._execute_assignment(
            token=team.lead,
            team_id=team.team_id,
            role=Role.CLUB_TEAM_LEAD,
            persona="generalist",
            area=first_area,
            logical_key=logical_key,
            phase_name="select_and_frame_area",
            task=TASK_SELECT_AREA,
            round_num=0,
            task_input={
                "available_areas": compact_candidates,
                "behavior_tag_cloud": dict(self._scope.behavior_tag_cloud),
                "available_dissection_sources": list(self._scope.available_sources),
            },
            output_schema=LEAD_SELECTION_OUTPUT_SCHEMA,
            expander=_make_selection_expander(
                self._schemas,
                allowed_area_ids=[str(entry["area_id"]) for entry in candidate_entries],
            ),
            extra_entities=union_entities,
            extra_source_paths=union_paths,
            package_id=sel_pkg_id,
            package_sha256=sel_pkg_sha,
            auto_finalize_lifecycle=AssignmentLifecycle.SIGNED_OFF_FINAL,
            max_turns_override=1,
            max_queries_override=0,
        )

        if sel_outcome.returned_before_cutoff or self._store.is_expired() or not self._budget.can_reserve_turn()[0]:
            return None, None, sel_outcome

        effective_payload: Mapping[str, Any] | None = sel_outcome.payload if sel_outcome.succeeded else None
        target_item: ComponentBoardItem | None = None
        if effective_payload is not None:
            chosen_area_id = str(effective_payload["area_id"])
            target_item = self._store.get_board_item(chosen_area_id)
            if target_item is None:
                self._add_gap(producer_gap(
                    GapCode.PRODUCER_FAILED,
                    f"team {team.team_id} lead selected unknown board area_id {chosen_area_id!r}; falling back to {first_area.area_id}",
                    unit_id=self._unit_id,
                    scope_id=chosen_area_id,
                    retryable=False,
                ))
                effective_payload = None

        if effective_payload is None or target_item is None:
            fallback_item = self._store.get_board_item(first_area.area_id) or first_area
            effective_payload = _deterministic_area_selection_payload(fallback_item)
            chosen_area_id = fallback_item.area_id
            target_item = fallback_item

        claimed = self._claim_area(team, chosen_area_id, str(effective_payload["selection_reason"]))
        if claimed is None:
            return None, None, sel_outcome
        if claimed:
            claimed_item = self._store.get_board_item(chosen_area_id) or target_item
            for boundary in effective_payload.get("shared_boundaries_noted", ()):
                b_str = str(boundary).strip()
                if b_str and b_str != chosen_area_id:
                    self._store.record_cross_team_collaboration(
                        team.lead,
                        chosen_area_id,
                        b_str,
                        str(effective_payload["selection_reason"]),
                    )
            return claimed_item, effective_payload, (sel_outcome if sel_outcome.succeeded else None)
        return None

    def _target_area_owned_citations(
        self,
        target_area: ComponentBoardItem,
        candidate_citations: Iterable[str],
    ) -> tuple[str, ...]:
        """Return SAST-blind candidate citations verified in accepted shards to belong to ``target_area``."""
        owned_eids = set(target_area.entity_ids)
        verified: list[str] = []
        remaining: list[str] = []
        for raw_cid in candidate_citations:
            cid = str(raw_cid or "").strip()
            if not LOGICAL_ID_RE.fullmatch(cid) or cid.startswith(TOOL_OBSERVATION_PREFIX):
                continue
            if cid in owned_eids:
                verified.append(cid)
            else:
                remaining.append(cid)
        if remaining:
            verified.extend(
                _verify_area_sast_blind_identities(
                    self._core,
                    remaining,
                    target_area.source_paths,
                    target_area.graph_scopes,
                )
            )
        return tuple(sorted(set(verified)))

    def _resolve_board_target_area(
        self,
        raw_target_area_id: str,
        *,
        scope: DissectionBoardScope,
        sender_team_id: str | None = None,
    ) -> ComponentBoardItem | None:
        raw = str(raw_target_area_id or "").strip()
        if not raw or raw.startswith(TOOL_OBSERVATION_PREFIX):
            return None
        candidates = [raw]
        if raw.startswith("dfd:"):
            stripped = raw[4:].strip()
            if stripped:
                candidates.append(stripped)
        for base_cand in list(candidates):
            if not base_cand.startswith("area:"):
                candidates.append(f"area:{base_cand}")

        live_items: list[ComponentBoardItem] = []
        seen_aids: set[str] = set()
        for scope_item in scope.board_items:
            live = self._store.get_board_item(scope_item.area_id) or scope_item
            if live.area_id not in seen_aids:
                seen_aids.add(live.area_id)
                live_items.append(live)

        by_area_id = {item.area_id: item for item in live_items}
        for cand in candidates:
            if cand in by_area_id:
                return by_area_id[cand]
        for cand in candidates:
            for item in live_items:
                if item.component_id == cand:
                    return item

        for cand in candidates:
            prefix = f"{cand}:"
            prefix_matches = [
                item
                for item in live_items
                if item.area_id.startswith(prefix) or item.component_id.startswith(prefix)
            ]
            if prefix_matches:
                if sender_team_id:
                    other_claimed = [
                        item
                        for item in prefix_matches
                        if item.claimed_by_team is not None and item.claimed_by_team != sender_team_id
                    ]
                    if other_claimed:
                        return other_claimed[0]
                    unclaimed = [item for item in prefix_matches if item.claimed_by_team is None]
                    if unclaimed:
                        return unclaimed[0]
                else:
                    claimed = [item for item in prefix_matches if item.claimed_by_team is not None]
                    if claimed:
                        return claimed[0]
                return prefix_matches[0]

        for cand in candidates:
            resolved = resolve_followup_anchor(scope, cand)
            if resolved is not None:
                return by_area_id.get(resolved.area_id, resolved)
        return None

    def _try_recover_truncated_in_origin_followup(
        self,
        *,
        team: TeamRegistration,
        origin_area: ComponentBoardItem,
        followup_id: str,
        anchor: str,
        norm_anchor_path: str | None,
        question: str,
        examined: tuple[str, ...],
        missing_desc: str,
        supplier: str,
        matched_ids: Sequence[str],
        reconcile_extra_entities: Sequence[str],
    ) -> tuple[AutonomousFollowupRecord, list[dict[str, Any]]] | None:
        """When an in-origin follow-up targets a file/entity truncated in TASK_RECONCILE, recover missing lines."""
        if self._core is None:
            return None
        origin_eids = frozenset(origin_area.entity_ids)
        referenced_eids = tuple(dict.fromkeys(
            eid
            for eid in (anchor, *matched_ids, *examined)
            if LOGICAL_ID_RE.fullmatch(eid) and not eid.startswith(TOOL_OBSERVATION_PREFIX)
        ))
        all_origin_entities = _ordered_area_entities(
            origin_area.entity_ids,
            reconcile_extra_entities,
        )
        meta_map = lookup_sast_blind_entity_meta(
            self._core,
            (*all_origin_entities, *referenced_eids),
            cache=self._entity_meta_cache,
            lock=self._lock,
        )
        src_eid_by_path: dict[str, str] = {}
        for eid in origin_area.entity_ids:
            if not eid.startswith("asr:source_file:"):
                continue
            p_norm = _normalize_rel_path(meta_map.get(eid, {}).get("path"))
            if p_norm and p_norm != "." and not _is_excluded_guidance_or_eval_path(p_norm):
                src_eid_by_path[p_norm] = eid
        if not src_eid_by_path:
            return None

        _, origin_labelled = _build_area_view(
            all_origin_entities,
            origin_area.source_paths,
            entity_meta=meta_map,
        )
        reconcile_excerpts = self._cached_module_excerpts(
            origin_labelled,
            max_file_chars=_RECONCILE_EXCERPT_MAX_FILE_CHARS,
            max_total_chars=_RECONCILE_EXCERPT_MAX_TOTAL_CHARS,
            area_paths=tuple(origin_area.source_paths),
            own_paths=tuple(sorted(set(origin_area.source_paths))),
            source_ranges=origin_area.source_ranges,
        )
        rec_by_path: dict[str, Mapping[str, Any]] = {}
        for ex in reconcile_excerpts:
            ex_p = _normalize_rel_path(ex.get("path"))
            if ex_p and ex_p != ".":
                rec_by_path[ex_p] = ex

        explicit_paths: list[str] = []
        if norm_anchor_path is not None:
            for pv in _norm_area_path_variants(norm_anchor_path):
                if pv in src_eid_by_path and pv not in explicit_paths:
                    explicit_paths.append(pv)
        for cand_eid in (anchor, *matched_ids):
            if LOGICAL_ID_RE.fullmatch(cand_eid) and cand_eid in meta_map:
                cp = _normalize_rel_path(meta_map[cand_eid].get("path"))
                if cp and cp in src_eid_by_path and cp not in explicit_paths:
                    explicit_paths.append(cp)
        if not explicit_paths:
            q_hay = f"{question} {missing_desc}".lower()
            for sp in src_eid_by_path:
                if sp.lower() in q_hay or PurePosixPath(sp).name.lower() in q_hay:
                    explicit_paths.append(sp)

        requested_ranges = _requested_line_ranges(question, missing_desc)

        candidate_paths = list(explicit_paths) if explicit_paths else list(src_eid_by_path)
        for ref_eid in referenced_eids:
            if ref_eid in origin_eids and not ref_eid.startswith("asr:source_file:"):
                rp = _normalize_rel_path(meta_map.get(ref_eid, {}).get("path"))
                if rp and rp in src_eid_by_path and rp not in candidate_paths:
                    candidate_paths.append(rp)

        blind_lookup = bind_cell_core(self._core, scanner_blind=True)
        truncated_targets: list[tuple[str, str, list[str], list[tuple[int, int]]]] = []
        for cp in candidate_paths:
            own_parts = origin_area.ranges_for(cp)
            if own_parts:
                full_text = _read_blind_source_text(
                    blind_lookup, src_eid_by_path[cp], path_hint=cp, caller_kind="club_depth1_followup",
                )[0]
                if not full_text or TOOL_OBSERVATION_PREFIX in full_text:
                    continue
                part_lines = full_text.split("\n")
                asked = cp in explicit_paths
                spans = [(r_s - 15, r_e + 15) for r_s, r_e in requested_ranges] if asked else []
                for ref_eid in referenced_eids:
                    ref_meta = meta_map.get(ref_eid, {})
                    if ref_eid.startswith("asr:source_file:") or _normalize_rel_path(ref_meta.get("path")) != cp:
                        continue
                    span = _extract_entity_line_span(ref_meta)
                    if span is not None:
                        spans.append(span)
                wanted = _wanted_outside_parts(
                    part_lines, own_parts, spans, f"{question} {missing_desc}", search=asked,
                )
                if wanted:
                    truncated_targets.append((src_eid_by_path[cp], cp, part_lines, wanted))
                continue
            rec_ex = rec_by_path.get(cp)
            if rec_ex is not None and not bool(rec_ex.get("truncated")):
                continue
            src_eid = src_eid_by_path[cp]
            full_text, _was_cap, _res_p, _lc = _read_blind_source_text(
                blind_lookup,
                src_eid,
                path_hint=cp,
                caller_kind="club_depth1_followup",
            )
            if not full_text or TOOL_OBSERVATION_PREFIX in full_text:
                continue
            full_lines = full_text.splitlines()
            shown_text = str(rec_ex.get("excerpt") or "") if rec_ex is not None else ""
            omitted = _compute_omitted_line_intervals(
                shown_text,
                full_lines,
                was_truncated=True if rec_ex is None else bool(rec_ex.get("truncated")),
            )
            if not omitted:
                continue
            is_direct_target = (not explicit_paths) or (cp in explicit_paths)
            has_omitted_entity = False
            for ref_eid in referenced_eids:
                if ref_eid not in origin_eids or ref_eid.startswith("asr:source_file:"):
                    continue
                ref_meta = meta_map.get(ref_eid, {})
                if _normalize_rel_path(ref_meta.get("path")) != cp:
                    continue
                span = _extract_entity_line_span(ref_meta)
                if span is not None and any(span[0] <= om_e and span[1] >= om_s for om_s, om_e in omitted):
                    has_omitted_entity = True
                    break
            if is_direct_target or has_omitted_entity:
                truncated_targets.append((src_eid, cp, full_lines, omitted))

        if not truncated_targets:
            return None

        quota_key = (team.team_id, origin_area.area_id)
        quota_diag = (
            f"{missing_desc} [quota_exhausted: max_autonomous_followups_per_team="
            f"{self._settings.max_autonomous_followups_per_team} on {origin_area.area_id}]"
        )[:1000]
        with self._lock:
            if self._team_followups_used[quota_key] >= self._settings.max_autonomous_followups_per_team:
                return (
                    AutonomousFollowupRecord(
                        followup_id=followup_id,
                        team_id=team.team_id,
                        origin_area_id=origin_area.area_id,
                        origin_participant_id=team.lead.participant_id,
                        subject_anchor=anchor,
                        deciding_question=question,
                        evidence_already_examined=examined,
                        missing_evidence_description=quota_diag,
                        appropriate_supplier=supplier,
                        depth=1,
                        resolution=FollowupResolution.DENIED_OUT_OF_SCOPE,
                        resolved_citations=(),
                        gap_id=None,
                    ),
                    [],
                )

        lead_cfg = self._settings.model_for_role(Role.CLUB_TEAM_LEAD)
        extra_grant = tuple(dict.fromkeys([
            *matched_ids,
            *referenced_eids,
            *(t_eid for t_eid, _p, _fl, _om in truncated_targets),
        ]))
        depth1_cap = self._issue_capability(
            origin_area,
            role=Role.CLUB_TEAM_LEAD,
            round_num=1,
            model_cfg=lead_cfg,
            extra_entities=extra_grant,
            package_id=f"followup:{followup_id}",
            package_sha256=canonical_digest({"followup_id": followup_id, "target_area": origin_area.area_id}),
        )
        scoped_core = _ClubCellCore(self._core, scope=self._scope, capability=depth1_cap)

        retrieved_rows: list[dict[str, Any]] = []
        char_budget_left = 48_000

        def _append_segment_row(
            src_eid: str,
            rel_path: str,
            v_lines: Sequence[str],
            seg_s: int,
            seg_e: int,
        ) -> None:
            nonlocal char_budget_left
            if char_budget_left <= 0 or seg_s > seg_e:
                return
            seg_lines = v_lines[seg_s - 1 : seg_e]
            seg_text = "\n".join(seg_lines)
            if not seg_text or TOOL_OBSERVATION_PREFIX in seg_text:
                return
            if len(seg_text) <= char_budget_left:
                char_budget_left -= len(seg_text)
                retrieved_rows.append({
                    "identity": src_eid,
                    "kind": "source_file",
                    "index": "source",
                    "name": rel_path,
                    "location": {"path": rel_path, "start_line": seg_s, "end_line": seg_e},
                    "excerpt": seg_text,
                    "excerpt_start_line": seg_s,
                    "excerpt_end_line": seg_e,
                    "excerpt_truncated": False,
                })
                return
            half_budget = max(1, char_budget_left // 2)
            head_cnt = 0
            head_chars = 0
            for ln in seg_lines:
                add_c = len(ln) if head_cnt == 0 else len(ln) + 1
                if head_chars + add_c > half_budget:
                    break
                head_chars += add_c
                head_cnt += 1
            tail_cnt = 0
            tail_chars = 0
            for ln in reversed(seg_lines[head_cnt:]):
                add_c = len(ln) if tail_cnt == 0 else len(ln) + 1
                if tail_chars + add_c > (char_budget_left - head_chars):
                    break
                tail_chars += add_c
                tail_cnt += 1
            if head_cnt > 0:
                h_end = seg_s + head_cnt - 1
                h_txt = "\n".join(v_lines[seg_s - 1 : h_end])
                char_budget_left -= len(h_txt)
                retrieved_rows.append({
                    "identity": src_eid,
                    "kind": "source_file",
                    "index": "source",
                    "name": rel_path,
                    "location": {"path": rel_path, "start_line": seg_s, "end_line": h_end},
                    "excerpt": h_txt,
                    "excerpt_start_line": seg_s,
                    "excerpt_end_line": h_end,
                    "excerpt_truncated": True,
                })
            if tail_cnt > 0 and char_budget_left > 0:
                t_start = seg_e - tail_cnt + 1
                t_txt = "\n".join(v_lines[t_start - 1 : seg_e])[:char_budget_left]
                char_budget_left -= len(t_txt)
                retrieved_rows.append({
                    "identity": src_eid,
                    "kind": "source_file",
                    "index": "source",
                    "name": rel_path,
                    "location": {"path": rel_path, "start_line": t_start, "end_line": seg_e},
                    "excerpt": t_txt,
                    "excerpt_start_line": t_start,
                    "excerpt_end_line": seg_e,
                    "excerpt_truncated": (head_cnt + tail_cnt) < len(seg_lines),
                })

        with retrieval_caller(job_id=JOB_ID, caller_kind="club_depth1_followup", if_unset=True):
            for src_eid, rel_path, fallback_lines, omitted in truncated_targets:
                if char_budget_left <= 0:
                    break
                verified_lines = fallback_lines
                with suppress_unless_machine_fault():
                    if hasattr(scoped_core, "read_source_lines"):
                        located, err = scoped_core.read_source_lines(identity=src_eid)
                        if err is None and isinstance(located, Mapping) and isinstance(located.get("lines"), Sequence):
                            loc_p = (located.get("location") or {}).get("path") if isinstance(located.get("location"), Mapping) else None
                            if loc_p and _is_excluded_guidance_or_eval_path(loc_p):
                                continue
                            verified_lines = [str(ln) for ln in located["lines"]]
                total_n = len(verified_lines)
                if total_n == 0:
                    continue
                priority_req_spans: list[tuple[int, int]] = []
                for r_s, r_e in sorted(requested_ranges):
                    if r_s <= total_n:
                        c_s, c_e = max(1, r_s - 15), min(total_n, r_e + 15)
                        if priority_req_spans and c_s <= priority_req_spans[-1][1] + 2:
                            priority_req_spans[-1] = (priority_req_spans[-1][0], max(priority_req_spans[-1][1], c_e))
                        else:
                            priority_req_spans.append((c_s, c_e))
                for p_s, p_e in priority_req_spans:
                    _append_segment_row(src_eid, rel_path, verified_lines, p_s, p_e)

                omitted_spans: list[tuple[int, int]] = []
                for om_s, om_e in sorted(omitted):
                    c_s, c_e = max(1, om_s - 3), min(total_n, om_e)
                    if any(p_s <= c_s and p_e >= c_e for p_s, p_e in priority_req_spans):
                        continue
                    if omitted_spans and c_s <= omitted_spans[-1][1] + 2:
                        omitted_spans[-1] = (omitted_spans[-1][0], max(omitted_spans[-1][1], c_e))
                    else:
                        omitted_spans.append((c_s, c_e))
                for seg_s, seg_e in omitted_spans:
                    _append_segment_row(src_eid, rel_path, verified_lines, seg_s, seg_e)

            for ref_eid in referenced_eids[:6]:
                if ref_eid.startswith("asr:source_file:") or ref_eid not in origin_eids:
                    continue
                with suppress_unless_machine_fault():
                    r_exc = scoped_core.read_excerpt(identity=ref_eid, context_lines=20)
                    for row in r_exc.get("results", ()) or ():
                        if isinstance(row, Mapping) and not _row_has_sast_marker(row):
                            retrieved_rows.append(dict(row))

        retrieved_rows = [r for r in retrieved_rows if not _row_has_sast_marker(r)]
        if not retrieved_rows:
            return None

        resolved_cites = tuple(dict.fromkeys([
            *_extract_response_identities(retrieved_rows),
            *(t_eid for t_eid, _p, _fl, _om in truncated_targets),
        ]))
        if not resolved_cites:
            return None

        with self._lock:
            if self._team_followups_used[quota_key] >= self._settings.max_autonomous_followups_per_team:
                return (
                    AutonomousFollowupRecord(
                        followup_id=followup_id,
                        team_id=team.team_id,
                        origin_area_id=origin_area.area_id,
                        origin_participant_id=team.lead.participant_id,
                        subject_anchor=anchor,
                        deciding_question=question,
                        evidence_already_examined=examined,
                        missing_evidence_description=quota_diag,
                        appropriate_supplier=supplier,
                        depth=1,
                        resolution=FollowupResolution.DENIED_OUT_OF_SCOPE,
                        resolved_citations=(),
                        gap_id=None,
                    ),
                    [],
                )
            self._team_followups_used[quota_key] += 1

        self._budget.charge_queries(1, 0, role=Role.CLUB_TEAM_LEAD, team_id=team.team_id)
        return (
            AutonomousFollowupRecord(
                followup_id=followup_id,
                team_id=team.team_id,
                origin_area_id=origin_area.area_id,
                origin_participant_id=team.lead.participant_id,
                subject_anchor=anchor,
                deciding_question=question,
                evidence_already_examined=examined,
                missing_evidence_description=missing_desc,
                appropriate_supplier=supplier,
                depth=1,
                resolution=FollowupResolution.DISPATCHED_DEPTH1,
                resolved_citations=resolved_cites,
                gap_id=None,
            ),
            retrieved_rows[:24],
        )

    def _resolve_depth1_followup(
        self,
        *,
        team: TeamRegistration,
        origin_area: ComponentBoardItem,
        req: Mapping[str, Any],
        current_depth: int,
        seq_idx: int,
        reconcile_extra_entities: Sequence[str] = (),
    ) -> tuple[AutonomousFollowupRecord, list[dict[str, Any]]]:
        anchor = str(req["subject_anchor"]).strip()
        question = str(req["deciding_question"]).strip()
        examined = tuple(str(x) for x in req["evidence_already_examined"])
        missing_desc = str(req["missing_evidence_description"]).strip()
        supplier = str(req["appropriate_supplier"]).strip()
        followup_id = _club_id(
            "fup",
            {
                "run_id": self._run_id,
                "origin_area_id": origin_area.area_id,
                "subject_anchor": anchor,
                "seq": seq_idx,
                "depth": current_depth + 1,
            },
        )

        def _rec(
            res: FollowupResolution,
            *,
            depth: int = 1,
            cites: tuple[str, ...] = (),
            gid: str | None = None,
            desc: str | None = None,
        ) -> AutonomousFollowupRecord:
            return AutonomousFollowupRecord(
                followup_id=followup_id,
                team_id=team.team_id,
                origin_area_id=origin_area.area_id,
                origin_participant_id=team.lead.participant_id,
                subject_anchor=anchor,
                deciding_question=question,
                evidence_already_examined=examined,
                missing_evidence_description=missing_desc if desc is None else desc,
                appropriate_supplier=supplier,
                depth=depth,
                resolution=res,
                resolved_citations=cites,
                gap_id=gid,
            )

        if current_depth >= self._settings.max_followup_depth:
            return _rec(FollowupResolution.DENIED_DEPTH_LIMIT, depth=current_depth + 1), []

        if self._store.is_expired() or self._store.effective_worker_timeout() <= 0:
            return _rec(FollowupResolution.DENIED_EXPIRED), []

        if not anchor or anchor.startswith(TOOL_OBSERVATION_PREFIX):
            return _rec(FollowupResolution.DENIED_OUT_OF_SCOPE), []

        required_family = _SUPPLIER_TO_DISSECTION_FAMILY.get(supplier)
        if required_family is not None and required_family not in self._scope.available_sources:
            gap = self._add_gap(producer_gap(
                GapCode.INPUT_UNAVAILABLE,
                f"missing deciding evidence for {anchor} on {origin_area.area_id}: {missing_desc} (supplier: {supplier})",
                unit_id=self._unit_id,
                scope_id=origin_area.area_id,
                retryable=False,
            ))
            return _rec(FollowupResolution.UNRESOLVED_MISSING_EVIDENCE, gid=str(gap["gap_id"])), []

        origin_eids = frozenset(origin_area.entity_ids)
        origin_paths = frozenset(origin_area.source_paths)
        norm_anchor_path = (
            PurePosixPath(anchor.replace("\\", "/")).as_posix().lstrip("./")
            if not anchor.startswith("asr:")
            else None
        )
        default_origin_cites = tuple(
            eid
            for eid in origin_area.entity_ids[:8]
            if LOGICAL_ID_RE.fullmatch(eid) and not eid.startswith(TOOL_OBSERVATION_PREFIX)
        )
        direct_in_origin = (
            anchor == origin_area.area_id
            or anchor == origin_area.component_id
            or anchor in origin_eids
            or (norm_anchor_path is not None and norm_anchor_path in origin_paths)
        )
        origin_scope = self._scope_for(origin_area.area_id)
        requested_ranges = _requested_line_ranges(question, missing_desc)
        first_line = requested_ranges[0][0] if requested_ranges else None
        target_area: ComponentBoardItem | None = None
        if not direct_in_origin:
            target_area = resolve_followup_anchor(origin_scope, anchor, first_line)
            if target_area is not None and target_area.area_id == origin_area.area_id:
                direct_in_origin = True

        if direct_in_origin:
            recovered = self._try_recover_truncated_in_origin_followup(
                team=team,
                origin_area=origin_area,
                followup_id=followup_id,
                anchor=anchor,
                norm_anchor_path=norm_anchor_path,
                question=question,
                examined=examined,
                missing_desc=missing_desc,
                supplier=supplier,
                matched_ids=(),
                reconcile_extra_entities=reconcile_extra_entities,
            )
            if recovered is not None:
                return recovered
            in_area_cites = (
                (anchor,)
                if LOGICAL_ID_RE.fullmatch(anchor) and not anchor.startswith(TOOL_OBSERVATION_PREFIX)
                else default_origin_cites
            )
            return _rec(FollowupResolution.SETTLED, cites=in_area_cites), []

        matched_rows: list[dict[str, Any]] = []
        matched_ids: list[str] = []
        blind_lookup = bind_cell_core(self._core, scanner_blind=True)

        if target_area is None:
            with retrieval_caller(job_id=JOB_ID, caller_kind="club_depth1_followup", if_unset=True):
                if LOGICAL_ID_RE.fullmatch(anchor):
                    found_resp = blind_lookup.find(identity=anchor, limit=10)
                    for row in found_resp.get("results", ()) or ():
                        if isinstance(row, Mapping):
                            matched_rows.append(dict(row))
                else:
                    found_resp = blind_lookup.find(name=anchor, limit=10)
                    for row in found_resp.get("results", ()) or ():
                        if isinstance(row, Mapping):
                            matched_rows.append(dict(row))
                    if (
                        not matched_rows
                        and "debug_symbols" in self._scope.available_sources
                        and isinstance(anchor, str)
                        and anchor
                        and not anchor.startswith(TOOL_OBSERVATION_PREFIX)
                    ):
                        dbg_max = getattr(getattr(self._core, "limits", None), "max_results", None)
                        dbg_limit = (
                            min(10, dbg_max)
                            if isinstance(dbg_max, int) and not isinstance(dbg_max, bool) and dbg_max > 0
                            else 10
                        )
                        for dbg_mode in ("symbol", "type_layout"):
                            if matched_rows:
                                break
                            try:
                                dbg_resp = blind_lookup.query_debug_symbols(
                                    mode=dbg_mode,
                                    subject=anchor,
                                    limit=dbg_limit,
                                )
                            except _DEBUG_SYMBOL_LOOKUP_ERRORS as exc:
                                raise_machine_fault(exc)
                                dbg_resp = None
                            if isinstance(dbg_resp, Mapping) and not isinstance(dbg_resp, AuthorityDenied):
                                for row in dbg_resp.get("results", ()) or ():
                                    if isinstance(row, Mapping):
                                        matched_rows.append(dict(row))
            for row in matched_rows:
                rid = row.get("identity")
                if isinstance(rid, str) and LOGICAL_ID_RE.fullmatch(rid) and not rid.startswith(TOOL_OBSERVATION_PREFIX):
                    matched_ids.append(rid)
                    if target_area is None:
                        target_area = resolve_followup_anchor(origin_scope, rid)
                loc = row.get("location") if isinstance(row.get("location"), Mapping) else {}
                rpayload = row.get("payload") if isinstance(row.get("payload"), Mapping) else {}
                lpath = loc.get("path") or rpayload.get("source_path")
                if target_area is None and isinstance(lpath, str):
                    for cand_p in _norm_area_path_variants(lpath):
                        target_area = resolve_followup_anchor(origin_scope, cand_p)
                        if target_area is not None:
                            break
                src_ident = rpayload.get("source_identity")
                if target_area is None and isinstance(src_ident, str):
                    target_area = resolve_followup_anchor(origin_scope, src_ident)
            if (
                matched_ids
                and all(mid in origin_eids for mid in matched_ids)
                and (target_area is None or target_area.area_id == origin_area.area_id)
            ):
                recovered = self._try_recover_truncated_in_origin_followup(
                    team=team,
                    origin_area=origin_area,
                    followup_id=followup_id,
                    anchor=anchor,
                    norm_anchor_path=norm_anchor_path,
                    question=question,
                    examined=examined,
                    missing_desc=missing_desc,
                    supplier=supplier,
                    matched_ids=matched_ids,
                    reconcile_extra_entities=reconcile_extra_entities,
                )
                if recovered is not None:
                    return recovered
                cites = tuple(dict.fromkeys(matched_ids[:8])) or default_origin_cites
                return _rec(FollowupResolution.SETTLED, cites=cites), []
            if target_area is None and matched_ids:
                target_area = origin_area

        if target_area is None:
            gap = self._add_gap(producer_gap(
                GapCode.INPUT_UNAVAILABLE,
                f"unresolved follow-up anchor {anchor!r} on {origin_area.area_id}: {missing_desc} (supplier: {supplier})",
                unit_id=self._unit_id,
                scope_id=origin_area.area_id,
                retryable=False,
            ))
            return _rec(FollowupResolution.UNRESOLVED_MISSING_EVIDENCE, gid=str(gap["gap_id"])), []

        quota_key = (team.team_id, origin_area.area_id)
        quota_diag = (
            f"{missing_desc} [quota_exhausted: max_autonomous_followups_per_team="
            f"{self._settings.max_autonomous_followups_per_team} on {origin_area.area_id}]"
        )[:1000]
        with self._lock:
            if self._team_followups_used[quota_key] >= self._settings.max_autonomous_followups_per_team:
                return _rec(FollowupResolution.DENIED_OUT_OF_SCOPE, desc=quota_diag), []

        lead_cfg = self._settings.model_for_role(Role.CLUB_TEAM_LEAD)
        depth1_cap = self._issue_capability(
            target_area,
            role=Role.CLUB_TEAM_LEAD,
            round_num=1,
            model_cfg=lead_cfg,
            extra_entities=matched_ids,
            package_id=f"followup:{followup_id}",
            package_sha256=canonical_digest({"followup_id": followup_id, "target_area": target_area.area_id}),
        )
        scoped_core = _ClubCellCore(self._core, scope=self._scope, capability=depth1_cap)

        retrieved_rows: list[dict[str, Any]] = list(matched_rows)
        with retrieval_caller(job_id=JOB_ID, caller_kind="club_depth1_followup", if_unset=True):
            if requested_ranges and norm_anchor_path in target_area.source_paths:
                retrieved_rows.extend(
                    self._requested_line_rows(scoped_core, target_area, norm_anchor_path, requested_ranges)
                )
            if LOGICAL_ID_RE.fullmatch(anchor):
                with suppress_unless_machine_fault():
                    r_find = scoped_core.find(identity=anchor, limit=10)
                    retrieved_rows.extend(dict(r) for r in r_find.get("results", ()) or () if isinstance(r, Mapping))
                with suppress_unless_machine_fault():
                    r_exc = scoped_core.read_excerpt(identity=anchor, context_lines=8)
                    retrieved_rows.extend(dict(r) for r in r_exc.get("results", ()) or () if isinstance(r, Mapping))
            else:
                for eid in (*matched_ids[:8], *target_area.entity_ids[:8]):
                    with suppress_unless_machine_fault():
                        r_find = scoped_core.find(identity=eid, limit=5)
                        retrieved_rows.extend(dict(r) for r in r_find.get("results", ()) or () if isinstance(r, Mapping))
                    with suppress_unless_machine_fault():
                        r_exc = scoped_core.read_excerpt(identity=eid, context_lines=6)
                        retrieved_rows.extend(dict(r) for r in r_exc.get("results", ()) or () if isinstance(r, Mapping))

        resolved_cites = _extract_response_identities(retrieved_rows)
        if target_area.entity_ids and not LOGICAL_ID_RE.fullmatch(anchor):
            area_admitted = tuple(
                eid
                for eid in target_area.entity_ids[:12]
                if LOGICAL_ID_RE.fullmatch(eid) and not eid.startswith(TOOL_OBSERVATION_PREFIX)
            )
            resolved_cites = tuple(dict.fromkeys([*resolved_cites, *area_admitted]))
        if not resolved_cites and target_area.entity_ids:
            resolved_cites = tuple(
                eid for eid in target_area.entity_ids[:8]
                if LOGICAL_ID_RE.fullmatch(eid) and not eid.startswith(TOOL_OBSERVATION_PREFIX)
            )

        if not resolved_cites:
            gap = self._add_gap(producer_gap(
                GapCode.INPUT_UNAVAILABLE,
                f"depth-1 follow-up returned zero resolving entities for {anchor!r}: {missing_desc} (supplier: {supplier})",
                unit_id=self._unit_id,
                scope_id=origin_area.area_id,
                retryable=False,
            ))
            return _rec(FollowupResolution.UNRESOLVED_MISSING_EVIDENCE, gid=str(gap["gap_id"])), []

        with self._lock:
            if self._team_followups_used[quota_key] >= self._settings.max_autonomous_followups_per_team:
                return _rec(FollowupResolution.DENIED_OUT_OF_SCOPE, desc=quota_diag), []
            self._team_followups_used[quota_key] += 1

        self._budget.charge_queries(1, 0, role=Role.CLUB_TEAM_LEAD, team_id=team.team_id)
        return _rec(FollowupResolution.DISPATCHED_DEPTH1, cites=resolved_cites), retrieved_rows[:24]

    def _requested_line_rows(
        self, core: Any, area: ComponentBoardItem, path: str, ranges: Sequence[tuple[int, int]],
    ) -> list[dict[str, Any]]:
        """The requested lines of a file of another area, in the size of one file excerpt."""
        meta = lookup_sast_blind_entity_meta(
            self._core,
            [eid for eid in area.entity_ids if eid.startswith("asr:source_file:")],
            cache=self._entity_meta_cache,
            lock=self._lock,
        )
        eid = next((eid for eid, row in meta.items() if _normalize_rel_path(row.get("path")) == path), None)
        if eid is None:
            return []
        lines = _read_blind_source_text(core, eid, path_hint=path, caller_kind="club_depth1_followup")[0].split("\n")
        rows: list[dict[str, Any]] = []
        left = _RECONCILE_EXCERPT_MAX_FILE_CHARS
        for first, last in ranges:
            first, last = max(1, first - 15), min(len(lines), last + 15)
            if first > last or left <= 0:
                continue
            text = "\n".join(lines[first - 1:last])
            shown = text if len(text) <= left else text[:left].rpartition("\n")[0]
            if not shown:
                continue
            left -= len(shown)
            end = first + shown.count("\n")
            rows.append({
                "identity": eid,
                "kind": "source_file",
                "index": "source",
                "name": path,
                "location": {"path": path, "start_line": first, "end_line": end},
                "excerpt": shown,
                "excerpt_start_line": first,
                "excerpt_end_line": end,
                "excerpt_truncated": end < last,
            })
        return rows

    def _followup_source_area(
        self, origin_area: ComponentBoardItem, record: AutonomousFollowupRecord,
    ) -> ComponentBoardItem | None:
        """The area whose files a dispatched follow-up adds: of a split file, the part it asks about."""
        ranges = _requested_line_ranges(record.deciding_question, record.missing_evidence_description)
        if not ranges and _normalize_rel_path(record.subject_anchor) in origin_area.source_paths:
            return origin_area
        return resolve_followup_anchor(
            self._scope_for(origin_area.area_id), record.subject_anchor, ranges[0][0] if ranges else None)

    def _normalize_verifier_propositions(
        self,
        *,
        team: TeamRegistration,
        area: ComponentBoardItem,
        reconciliation: Mapping[str, Any],
        proposition_ids: Sequence[str],
        sealed_pair: tuple[SealedObservation, SealedObservation],
        blue_by_index: Mapping[int, BlueChallengeRecord],
        actors: Sequence[ActorRecord],
        extra_markers: Sequence[str],
        extra_narratives: Sequence[str] = (),
    ) -> list[NeutralVerifierProposition]:
        emitted: list[NeutralVerifierProposition] = []
        actor_dicts = tuple(
            {
                "actor_id": act.actor_id,
                "provider": act.provider,
                "model": act.model,
                "conversation_id": act.conversation_id,
                "prior_response_sha256": act.prior_response_sha256,
                "cache_key": act.cache_key,
            }
            for act in actors
        )

        identity_markers: set[str] = {
            team.team_id,
            team.lead.participant_id,
            team.outside_in.participant_id,
            team.inside_out.participant_id,
            team.blue.participant_id,
            self._manager_token.participant_id,
            *(role.value for role in CLUB_ROLES),
            "disagrees_proceed",
            "agrees_narrowed",
            "unresolved_preserved",
            "disputed_by_embedded_blue",
            *(act.actor_id for act in actors),
            *(m for m in extra_markers if m),
        }
        narrative_candidates: list[str] = [
            str(reconciliation.get("reconciliation_summary") or ""),
            sealed_pair[0].prediction,
            sealed_pair[0].observation_summary,
            sealed_pair[0].strongest_counterevidence,
            sealed_pair[1].prediction,
            sealed_pair[1].observation_summary,
            sealed_pair[1].strongest_counterevidence,
            *(str(item) for item in extra_narratives if str(item).strip()),
        ]
        for bch in blue_by_index.values():
            narrative_candidates.append(bch.scope_critique)
            narrative_candidates.append(bch.alternative_explanation)

        rows = reconciliation.get("propositions", ())
        for idx, (prop, prop_id) in enumerate(zip(rows, proposition_ids, strict=True)):
            raw_cwe = prop.get("cwe_id")
            norm_cwe, sec_pred = refine_club_proposition_cwe(
                None if raw_cwe is None else str(raw_cwe),
                str(prop["security_predicate"]),
                str(prop["neutral_predicate"]),
                accepted_cwe_ids=self._accepted_cwe_ids,
            )
            norm_entities = normalize_entities(prop["affected_entities"], self._enclosing_symbol)
            cid = claim_identity(norm_entities, norm_cwe, sec_pred)
            req_preds = tuple(
                sorted(
                    obligations.required_predicates(
                        (),
                        security_predicate=sec_pred,
                        weakness_cwe=norm_cwe,
                        affected_entities=norm_entities,
                    ),
                    key=lambda p: p.value,
                )
            )
            admitted_ev = tuple(sorted({
                str(c) for c in (*prop["citations"], *norm_entities)
                if LOGICAL_ID_RE.fullmatch(str(c)) and not str(c).startswith(TOOL_OBSERVATION_PREFIX)
            }))

            bch = blue_by_index.get(idx)
            blue_disp = bch.disposition if bch is not None else None
            disputed = blue_disp in {BlueChallengeDisposition.CONTRADICTS, BlueChallengeDisposition.NARROWS}
            lead_pos = str(prop["lead_position"])
            if disputed and lead_pos == "disagrees_proceed":
                with self._lock:
                    self._lead_blue_disagreements_preserved += 1

            neutral_text = redact_address_passwords(str(prop["neutral_predicate"]).strip())
            # Ensure no opaque club identifier leaked into neutral_predicate itself.
            for id_marker in identity_markers:
                if id_marker in neutral_text:
                    neutral_text = neutral_text.replace(id_marker, "[redacted]")

            preview_view_json = json.dumps(
                {
                    "proposition_id": prop_id,
                    "claim_id": cid,
                    "area_id": area.area_id,
                    "component_id": area.component_id,
                    "neutral_predicate": neutral_text,
                    "security_predicate": sec_pred.value,
                    "cwe_id": norm_cwe,
                    "required_predicates": [p.value for p in req_preds],
                    "affected_entities": list(norm_entities),
                    "admitted_evidence_ids": list(admitted_ev),
                    "graph_scopes": list(area.graph_scopes),
                },
                sort_keys=True,
            )
            prop_markers: set[str] = set(identity_markers)
            for snippet in narrative_candidates:
                clean_snip = redact_address_passwords(" ".join(snippet.split()).strip())
                if len(clean_snip) >= _MIN_MARKER_CHARS and clean_snip not in preview_view_json:
                    prop_markers.add(clean_snip[:240])

            emitted.append(
                NeutralVerifierProposition(
                    proposition_id=prop_id,
                    claim_id=cid,
                    area_id=area.area_id,
                    component_id=area.component_id,
                    neutral_predicate=neutral_text,
                    security_predicate=sec_pred,
                    cwe_id=norm_cwe,
                    required_predicates=req_preds,
                    affected_entities=norm_entities,
                    admitted_evidence_ids=admitted_ev,
                    graph_scopes=area.graph_scopes,
                    disputed_by_embedded_blue=disputed,
                    blue_disposition=blue_disp,
                    forbidden_markers=tuple(sorted(m for m in prop_markers if m)),
                    origin_actor_records=actor_dicts,
                )
            )
        return emitted

    def _resolve_reconcile_rescue_target(
        self,
        primary_cfg: IndependentClubModelSettings,
    ) -> tuple[str, IndependentClubModelSettings] | None:
        if (
            self._store.is_expired()
            or self._store.effective_worker_timeout() <= 0
            or not self._budget.can_reserve_turn()[0]
        ):
            return None
        if primary_cfg.provider == "copilot-sdk" and str(primary_cfg.model).startswith("gemini-"):
            if primary_cfg.model == _HYDROGEN_RESCUE_MODEL:
                return None
            return (
                "hydrogen",
                replace(primary_cfg, model=_HYDROGEN_RESCUE_MODEL, reasoning="high"),
            )
        if "astra" not in self._settings.models:
            return None
        primary_profile = self._settings.role_models.get(Role.CLUB_TEAM_LEAD, "default")
        if primary_profile == "astra":
            return None
        astra_cfg = self._settings.models["astra"]
        if (astra_cfg.provider, astra_cfg.model) == (primary_cfg.provider, primary_cfg.model):
            return None
        return ("astra", astra_cfg)

    def _can_rescue_reconcile_with_astra(self, primary_cfg: IndependentClubModelSettings) -> bool:
        return self._resolve_reconcile_rescue_target(primary_cfg) is not None

    def _execute_reconcile_with_rescue(
        self,
        *,
        team: TeamRegistration,
        area: ComponentBoardItem,
        logical_key: str,
        phase_name: str,
        round_num: int,
        task_input: Mapping[str, Any],
        extra_entities: Sequence[str],
        extra_source_paths: Sequence[str] = (),
        lead_outcomes: list[_AssignmentOutcome],
        auto_finalize_lifecycle: AssignmentLifecycle | None = None,
        task: str = TASK_RECONCILE,
    ) -> _AssignmentOutcome:
        cuts: dict[str, tuple[int, int]] = {}
        outcome = self._ask_lead(
            team=team, area=area, logical_key=logical_key, phase_name=phase_name, round_num=round_num, task_input=task_input,
            extra_entities=extra_entities, extra_source_paths=extra_source_paths, lead_outcomes=lead_outcomes,
            auto_finalize_lifecycle=auto_finalize_lifecycle, task=task, cuts=cuts)
        if outcome.succeeded and outcome.payload is not None:
            self._report_cuts(area, phase_name, cuts)
            questions = len(outcome.payload.get("cross_team_questions", ()))
            if questions and phase_name != "reconcile_readings":
                self._add_claim_gap(area, (
                    f"club_questions_not_sent: {questions} questions to other teams in {phase_name}; only the first answer's "
                    "are sent"))
            # A first answer is asked about or reported where it is taken. Here only one that grew up to the limit may lack some:
            # claims that it had before and hasn't any more are recorded one by one.
            count = len(outcome.payload.get("propositions", ()))
            if "prior_propositions" in task_input and count >= CLAIMS_PER_ANSWER and count > len(task_input["prior_propositions"]):
                self._add_claim_gap(area, (
                    f"club_claims_left_out: the lead's answer in {phase_name} reached the limit of {CLAIMS_PER_ANSWER} "
                    "claims, so it may have had more"))
        return outcome

    def _ask_lead(
        self,
        *,
        team: TeamRegistration,
        area: ComponentBoardItem,
        logical_key: str,
        phase_name: str,
        round_num: int,
        task_input: Mapping[str, Any],
        extra_entities: Sequence[str],
        extra_source_paths: Sequence[str],
        lead_outcomes: list[_AssignmentOutcome],
        auto_finalize_lifecycle: AssignmentLifecycle | None,
        task: str,
        cuts: dict[str, tuple[int, int]],
    ) -> _AssignmentOutcome:
        rec_paths = tuple(sorted(set((*area.source_paths, *extra_source_paths))))
        rec_reader_obs = tuple(
            obs
            for obs_k in ("outside_in_observation", "inside_out_observation")
            for obs in (task_input.get(obs_k),)
            if isinstance(obs, Mapping)
        )
        precomputed_constructs = self._cached_area_constructs(area)
        rec_expander = _make_reconciliation_expander(
            self._schemas,
            raw_core=self._core,
            area_source_paths=rec_paths,
            area_graph_scopes=area.graph_scopes,
            reader_observations=rec_reader_obs,
            entity_meta_cache=self._entity_meta_cache,
            meta_lock=self._lock,
            precomputed_area_constructs=precomputed_constructs,
            tool_free=True,
            cuts=cuts,
        )
        output_schema = LEAD_RECONCILIATION_OUTPUT_SCHEMA
        if task == TASK_RECONCILE_MORE:
            rec_expander = remaining_claims_expander(self._schemas, rec_expander)
            output_schema = LEAD_REMAINING_CLAIMS_OUTPUT_SCHEMA
        primary_cfg = self._model_for_assignment(role=Role.CLUB_TEAM_LEAD, task=task)
        rescue_target = self._resolve_reconcile_rescue_target(primary_cfg)
        primary_outcome = self._execute_assignment(
            token=team.lead,
            team_id=team.team_id,
            role=Role.CLUB_TEAM_LEAD,
            persona="generalist",
            area=area,
            logical_key=logical_key,
            phase_name=phase_name,
            task=task,
            round_num=round_num,
            task_input=task_input,
            output_schema=output_schema,
            expander=rec_expander,
            extra_entities=extra_entities,
            extra_source_paths=extra_source_paths,
            auto_finalize_lifecycle=auto_finalize_lifecycle,
            max_turns_override=1,
            max_queries_override=0,
            tools_override=(),
            record_failure_gap=False,
            rescue_follows=rescue_target is not None,
        )
        lead_outcomes.append(primary_outcome)
        primary_refused = (
            primary_outcome.succeeded
            and primary_outcome.payload is not None
            and not primary_outcome.returned_before_cutoff
            and _is_reconcile_cyber_refusal(primary_outcome.payload)
        )
        if primary_outcome.succeeded and primary_outcome.payload is not None and not primary_refused:
            return primary_outcome
        if primary_outcome.returned_before_cutoff:
            if primary_outcome.failure_gap is not None:
                self._add_gap(primary_outcome.failure_gap)
            return primary_outcome
        # A refused Copilot request has already been to every model of the refusal fallback, or the
        # fallback is switched off. The rescue is for timeouts and other errors.
        if (primary_outcome.refused or (primary_refused and primary_cfg.provider == FALLBACK_PROVIDER)
                or self._resolve_reconcile_rescue_target(primary_cfg) is None):
            rescue_target = None
        if rescue_target is None:
            if primary_outcome.failure_gap is not None:
                self._add_gap(primary_outcome.failure_gap)
            return primary_outcome
        rescue_tag, rescue_cfg = rescue_target

        pending_primary_gap: dict[str, Any] | None = primary_outcome.failure_gap
        if primary_refused:
            if auto_finalize_lifecycle is None and primary_outcome.lease.attempt_id is not None:
                self._store.finalize_assignment(
                    team.lead,
                    primary_outcome.lease.assignment_id,
                    primary_outcome.lease.attempt_id,
                    lifecycle=AssignmentLifecycle.MODEL_FAILED,
                    error_detail="cyber_policy_refusal_in_reconciliation_summary",
                )
                self._timeline.record_cited_or_finished(
                    detail_code=f"assignment_failed.{FailureLayer.MODEL.value}",
                    team_id=team.team_id,
                    participant_id=team.lead.participant_id,
                    role=Role.CLUB_TEAM_LEAD,
                    assignment_id=primary_outcome.lease.assignment_id,
                    attempt_id=primary_outcome.lease.attempt_id,
                    area_id=area.area_id,
                    receipt_sha256=primary_outcome.receipt_sha256,
                    metadata={
                        "lifecycle": AssignmentLifecycle.MODEL_FAILED.value,
                        "failure_layer": FailureLayer.MODEL.value,
                    },
                )
            pending_primary_gap = producer_gap(
                GapCode.PRODUCER_FAILED,
                f"club worker {Role.CLUB_TEAM_LEAD.value} returned safety refusal in {phase_name} on {area.area_id}",
                unit_id=self._unit_id,
                scope_id=area.area_id,
                retryable=True,
            )

        rescue_round = f"r{round_num}" if task == TASK_RECONCILE else phase_name
        rescue_pkg_id = f"rescue:{area.area_id}:{rescue_round}"[:256]
        rescue_pkg_sha = canonical_digest({
            "area": area.definition(),
            "rescue_profile": rescue_tag,
            "round": round_num,
            "phase": phase_name,
        })
        rescue_outcome = self._execute_assignment(
            token=team.lead,
            team_id=team.team_id,
            role=Role.CLUB_TEAM_LEAD,
            persona="generalist",
            area=area,
            logical_key=f"{logical_key}|rescue:{rescue_tag}",
            phase_name=f"{phase_name}_rescue",
            task=task,
            round_num=round_num,
            task_input=task_input,
            output_schema=output_schema,
            expander=rec_expander,
            extra_entities=extra_entities,
            extra_source_paths=extra_source_paths,
            package_id=rescue_pkg_id,
            package_sha256=rescue_pkg_sha,
            auto_finalize_lifecycle=auto_finalize_lifecycle,
            max_turns_override=1,
            max_queries_override=0,
            tools_override=(),
            model_cfg_override=rescue_cfg,
            reasoning_override=rescue_cfg.reasoning,
            rescue_for=primary_outcome.cell_id,
        )
        lead_outcomes.append(rescue_outcome)
        rescue_succeeded = (
            rescue_outcome.succeeded
            and rescue_outcome.payload is not None
            and not rescue_outcome.returned_before_cutoff
            and not _is_reconcile_cyber_refusal(rescue_outcome.payload)
        )
        if pending_primary_gap is not None:
            if rescue_succeeded:
                self._add_gap(producer_gap(
                    pending_primary_gap["code"],
                    pending_primary_gap["reason"],
                    unit_id=pending_primary_gap["unit_id"],
                    scope_id=pending_primary_gap["scope_id"],
                    retryable=False,
                ))
            else:
                self._add_gap(pending_primary_gap)
        return rescue_outcome

    def _process_claimed_area(
        self,
        team: TeamRegistration,
        area: ComponentBoardItem,
        selection_payload: Mapping[str, Any],
        selection_outcome: _AssignmentOutcome | None,
    ) -> _AreaChallengeState | None:
        area_started_ns = self._clock_ns()
        outside_persona, inside_persona = self._reviewer_personas(area)
        outside_cuts: dict[str, tuple[int, int]] = {}
        inside_cuts: dict[str, tuple[int, int]] = {}

        # 1. Parallel isolated outside_in and inside_out initial readings (neither sees the other).
        outside_lease_ready = threading.Event()

        def _run_outside() -> _AssignmentOutcome:
            try:
                return self._execute_assignment(
                    token=team.outside_in,
                    team_id=team.team_id,
                    role=Role.CLUB_OUTSIDE_IN_REVIEWER,
                    persona=outside_persona,
                    area=area,
                    logical_key=f"outside_in|{team.team_id}|{area.area_id}",
                    phase_name="outside_in_reading",
                    task=TASK_OUTSIDE_IN,
                    round_num=0,
                    task_input={
                        "area": _shown_area(area),
                        "outside_in_question": str(selection_payload["outside_in_question"]),
                        "direction": ReadingDirection.OUTSIDE_IN.value,
                    },
                    output_schema=REVIEWER_OBSERVATION_OUTPUT_SCHEMA,
                    expander=_make_observation_expander(
                        self._schemas,
                        ReadingDirection.OUTSIDE_IN,
                        raw_core=self._core,
                        area_source_paths=area.source_paths,
                        area_graph_scopes=area.graph_scopes,
                        cuts=outside_cuts,
                    ),
                    max_turns_override=1,
                    max_queries_override=0,
                    on_lease_acquired=outside_lease_ready.set,
                )
            finally:
                outside_lease_ready.set()

        inside_logical_key = f"inside_out|{team.team_id}|{area.area_id}"

        def _exec_inside_claimed(
            claimant_tok: ExecutionToken,
            claimed_lease: AssignmentLease | None = None,
        ) -> _AssignmentOutcome:
            return self._execute_assignment(
                token=claimant_tok,
                team_id=claimant_tok.team_id or team.team_id,
                role=Role.CLUB_INSIDE_OUT_REVIEWER,
                persona=inside_persona,
                area=area,
                logical_key=inside_logical_key,
                phase_name="inside_out_reading",
                task=TASK_INSIDE_OUT,
                round_num=0,
                task_input={
                    "area": _shown_area(area),
                    "inside_out_question": str(selection_payload["inside_out_question"]),
                    "direction": ReadingDirection.INSIDE_OUT.value,
                },
                output_schema=REVIEWER_OBSERVATION_OUTPUT_SCHEMA,
                expander=_make_observation_expander(
                    self._schemas,
                    ReadingDirection.INSIDE_OUT,
                    raw_core=self._core,
                    area_source_paths=area.source_paths,
                    area_graph_scopes=area.graph_scopes,
                    cuts=inside_cuts,
                ),
                max_turns_override=1,
                max_queries_override=0,
                preclaimed_lease=claimed_lease,
            )

        inside_asg_id, inside_fut = self._register_stealable_assignment(
            team.inside_out,
            logical_key=inside_logical_key,
            area_id=area.area_id,
            phase_name="inside_out_reading",
            runner=_exec_inside_claimed,
        )

        def _run_inside() -> _AssignmentOutcome:
            outside_lease_ready.wait()
            if not inside_fut.done():
                self._claim_and_execute_one_stealable(team, allow_cross_team=False)
            if not inside_fut.done():
                with self._lock:
                    popped = self._stealable_runners.pop(inside_asg_id, None)
                if popped is not None:
                    _ph, runner_fn, f_obj = popped
                    direct_lease = self._store.begin_assignment(
                        team.inside_out,
                        logical_key=inside_logical_key,
                        area_id=area.area_id,
                        phase_name="inside_out_reading",
                    )
                    res_direct = runner_fn(team.inside_out, direct_lease)
                    if not f_obj.done():
                        f_obj.set_result(res_direct)
            return inside_fut.result()

        if self._helper_pool is not None:
            f_in = self._helper_pool.submit(_run_inside)
            out_res = _run_outside()
            in_res = f_in.result()
        else:
            with PublicationThreadPoolExecutor(max_workers=1, thread_name_prefix=f"club-{team.team_index}") as pool:
                f_in = pool.submit(_run_inside)
                out_res = _run_outside()
                in_res = f_in.result()

        out_exec_token = self._participant_tokens.get(out_res.lease.participant_id, team.outside_in)
        in_exec_token = self._participant_tokens.get(in_res.lease.participant_id, team.inside_out)

        # Seal each valid directional observation immediately before any peer exchange!
        for rev_token, rev_res, rev_persona, rev_dir in (
            (out_exec_token, out_res, outside_persona, ReadingDirection.OUTSIDE_IN),
            (in_exec_token, in_res, inside_persona, ReadingDirection.INSIDE_OUT),
        ):
            if rev_res.succeeded and rev_res.payload is not None and rev_res.lease.attempt_id is not None:
                raw_obs = rev_res.payload
                self._store.seal_reviewer_observation(
                    rev_token,
                    SealedObservation(
                        observation_id="",
                        team_id=team.team_id,
                        area_id=area.area_id,
                        participant_id=rev_token.participant_id,
                        assignment_id=rev_res.lease.assignment_id,
                        attempt_id=rev_res.lease.attempt_id,
                        direction=rev_dir,
                        persona=rev_persona,
                        prediction=str(raw_obs["prediction"]),
                        observation_summary=str(raw_obs["observation_summary"]),
                        citations=tuple(raw_obs["citations"]),
                        strongest_counterevidence=str(raw_obs["strongest_counterevidence"]),
                        counterevidence_citations=tuple(raw_obs["counterevidence_citations"]),
                        uncertainty_and_limits=str(raw_obs["uncertainty_and_limits"]),
                        missing_fact=raw_obs["missing_fact"],
                        missing_supplier=raw_obs["missing_supplier"],
                        fact_origin=FactOrigin.INDEPENDENT,
                    ),
                )

        # If club clock expired before Lead can consume returned readings, preserve RETURNED_NOT_INCLUDED!
        if self._store.is_expired():
            dur_ms = max(0, (self._clock_ns() - area_started_ns) // 1_000_000)
            self._budget.record_area_turnaround(
                team_id=team.team_id,
                area_id=area.area_id,
                duration_ms=dur_ms,
                closed=False,
            )
            return None

        if not self._store.are_both_observations_sealed(team.team_id, area.area_id):
            # One or both directional readers failed; never turn reader failure into NO_CLAIM!
            for rev_token, rev_res in ((out_exec_token, out_res), (in_exec_token, in_res)):
                if rev_res.succeeded and rev_res.lease.attempt_id is not None and not rev_res.returned_before_cutoff:
                    self._store.finalize_assignment(
                        rev_token,
                        rev_res.lease.assignment_id,
                        rev_res.lease.attempt_id,
                        lifecycle=AssignmentLifecycle.SIGNED_OFF_FINAL,
                        payload=rev_res.payload,
                    )
            cascade_retryable = any((not r.succeeded) and r.retryable_failure for r in (out_res, in_res))
            self._add_gap(producer_gap(
                GapCode.PRODUCER_FAILED,
                f"area {area.area_id} could not proceed to reconciliation because both directional observations were not sealed",
                unit_id=self._unit_id,
                scope_id=area.area_id,
                retryable=cascade_retryable,
            ))
            with self._lock:
                self._area_failures[area.area_id] = "a directional reading failed"
            dur_ms = max(0, (self._clock_ns() - area_started_ns) // 1_000_000)
            self._budget.record_area_turnaround(
                team_id=team.team_id,
                area_id=area.area_id,
                duration_ms=dur_ms,
                closed=False,
            )
            return None

        sealed_pair = self._store.read_sealed_observations_for_collaboration(
            team.lead,
            team.team_id,
            area.area_id,
        )
        reader_citations = tuple(sorted({
            *sealed_pair[0].citations,
            *sealed_pair[0].counterevidence_citations,
            *sealed_pair[1].citations,
            *sealed_pair[1].counterevidence_citations,
        }))

        # Mark both reviewer returns included in Lead's reconciliation dispatch and finalize them.
        for rev_token, rev_res in ((out_exec_token, out_res), (in_exec_token, in_res)):
            if rev_res.lease.attempt_id is not None:
                self._store.mark_included_in_dispatch(
                    team.lead,
                    rev_res.lease.assignment_id,
                    rev_res.lease.attempt_id,
                )
                self._store.finalize_assignment(
                    rev_token,
                    rev_res.lease.assignment_id,
                    rev_res.lease.attempt_id,
                    lifecycle=AssignmentLifecycle.SIGNED_OFF_FINAL,
                    payload=rev_res.payload,
                )
                self._timeline.record_cited_or_finished(
                    detail_code="sealed_observation_included",
                    team_id=team.team_id,
                    participant_id=rev_token.participant_id,
                    role=rev_token.role,
                    assignment_id=rev_res.lease.assignment_id,
                    attempt_id=rev_res.lease.attempt_id,
                    area_id=area.area_id,
                    evidence_refs=reader_citations,
                    receipt_sha256=rev_res.receipt_sha256,
                    metadata={"lifecycle": AssignmentLifecycle.SIGNED_OFF_FINAL.value},
                )

        self._report_cuts(area, "outside_in_reading", outside_cuts)
        self._report_cuts(area, "inside_out_reading", inside_cuts)

        # Questions from other teams get their own answer turn: which of them are there by now depends on timing.
        # 2. Lead initial reconciliation (round 0) with cross-model 'astra' rescue fallback.
        lead_rec_outcomes: list[_AssignmentOutcome] = []
        reviewer_span_citations = self._target_area_owned_citations(
            area,
            (
                eid
                for eid in (*out_res.seen_identities, *in_res.seen_identities)
                if isinstance(eid, str) and eid.startswith("asr:source_span:")
            ),
        )
        area_span_entities = self._cached_area_source_spans(area)
        rec_extra_entities = tuple(sorted({
            *reader_citations,
            *reviewer_span_citations,
            *area_span_entities,
        }))
        lead_input: dict[str, Any] = {
            "area": _shown_area(area),
            "outside_in_observation": sealed_pair[0].to_dict(),
            "inside_out_observation": sealed_pair[1].to_dict(),
            "delivered_inbox_messages": [],
            "followup_depth": 0,
            "followup_results": [],
        }
        rec_outcome = self._execute_reconcile_with_rescue(
            team=team,
            area=area,
            logical_key=f"reconcile|{team.team_id}|{area.area_id}|r0",
            phase_name="reconcile_readings",
            round_num=0,
            task_input=lead_input,
            extra_entities=rec_extra_entities,
            lead_outcomes=lead_rec_outcomes,
        )
        if not rec_outcome.succeeded or rec_outcome.payload is None or rec_outcome.returned_before_cutoff:
            if not rec_outcome.returned_before_cutoff:
                with self._lock:
                    self._area_failures[area.area_id] = "the team lead's reconciliation failed"
            dur_ms = max(0, (self._clock_ns() - area_started_ns) // 1_000_000)
            self._budget.record_area_turnaround(
                team_id=team.team_id,
                area_id=area.area_id,
                duration_ms=dur_ms,
                closed=False,
            )
            return None

        r0_summary = str(rec_outcome.payload.get("reconciliation_summary") or "").strip()

        current_rec = dict(rec_outcome.payload)
        final_rec_outcome = rec_outcome
        lead_answers = [list(current_rec.get("propositions", ()))]

        narrative_summaries: list[str] = [r0_summary] if r0_summary else []
        seen_followup_keys: set[tuple[str, str]] = set()

        # Enqueue non-blocking cross_team_questions; the cap applies to each area a team reviews.
        enqueued_question_ids: list[str] = []
        unsent = 0
        for q_idx, q_item in enumerate(current_rec.get("cross_team_questions", ())):
            raw_target_aid = str(q_item["target_area_id"]).strip()
            if not raw_target_aid or raw_target_aid == area.area_id:
                continue
            target_board = self._resolve_board_target_area(
                raw_target_aid, scope=self._scope_for(area.area_id), sender_team_id=team.team_id)
            if target_board is None or target_board.area_id == area.area_id:
                continue
            if target_board.claimed_by_team == team.team_id:
                continue
            target_aid = target_board.area_id
            with self._lock:
                sent_cnt = self._team_questions_sent[(team.team_id, area.area_id)]
                if sent_cnt >= self._settings.max_cross_team_questions_per_team:
                    unsent += 1
                    continue
                self._team_questions_sent[(team.team_id, area.area_id)] = sent_cnt + 1
            with contextlib.suppress(IntegrityError):
                q_msg_id, _dedup = self._store.enqueue_cross_team_question(
                    team.lead,
                    target_area_id=target_aid,
                    logical_key=f"xteam|{team.team_id}|{area.area_id}|{q_idx}|{target_aid}",
                    boundary_question=str(q_item["boundary_question"]),
                    citations=tuple(q_item.get("citations", ())),
                )
                enqueued_question_ids.append(q_msg_id)
        if unsent:
            self._add_claim_gap(area, (
                f"club_questions_not_sent: {unsent} questions to other teams were over the configured limit of "
                f"{self._settings.max_cross_team_questions_per_team} per area"))

        # 3. Autonomous depth-1 cross-scope follow-up resolution.
        raw_followups = list(current_rec.get("followup_requests", ()))
        dispatched_fups: list[tuple[int, AutonomousFollowupRecord, list[dict[str, Any]]]] = []
        refused_fups: Counter[str] = Counter()
        followup_citations: list[str] = []
        followup_source_paths: list[str] = []
        for f_idx, f_req in enumerate(raw_followups):
            f_key = (
                str(f_req.get("subject_anchor") or "").strip(),
                str(f_req.get("deciding_question") or "").strip(),
            )
            seen_followup_keys.add(f_key)
            f_rec, f_rows = self._resolve_depth1_followup(
                team=team,
                origin_area=area,
                req=f_req,
                current_depth=0,
                seq_idx=f_idx,
                reconcile_extra_entities=rec_extra_entities,
            )
            with self._lock:
                self._followups.append(f_rec)
                rec_pos = len(self._followups) - 1
            if f_rec.resolution in _REFUSED_FOLLOWUPS:
                refused_fups[f_rec.resolution.value] += 1
            if f_rec.resolution is FollowupResolution.DISPATCHED_DEPTH1:
                dispatched_fups.append((rec_pos, f_rec, f_rows))
                followup_citations.extend(f_rec.resolved_citations)
                resolved_target = self._followup_source_area(area, f_rec)
                if resolved_target is not None:
                    followup_source_paths.extend(resolved_target.source_paths)
                for frow in f_rows:
                    floc = frow.get("location") if isinstance(frow.get("location"), Mapping) else {}
                    fpath = floc.get("path")
                    if isinstance(fpath, str) and fpath:
                        followup_source_paths.append(fpath)

        followup_depth_used = 0
        followup_results_payload: list[dict[str, Any]] = []
        effective_extra_entities: tuple[str, ...] = rec_extra_entities
        effective_extra_paths: tuple[str, ...] = ()

        if dispatched_fups and not self._store.is_expired():
            followup_depth_used = 1
            followup_results_payload = [
                {
                    "followup_id": frec.followup_id,
                    "subject_anchor": frec.subject_anchor,
                    "deciding_question": frec.deciding_question,
                    "resolved_citations": list(frec.resolved_citations),
                    "rows": frows,
                }
                for _pos, frec, frows in dispatched_fups
            ]
            if enqueued_question_ids:
                self._settle_pending_cross_team_inbox(message_ids=enqueued_question_ids)

            answered_xteam_msgs: list[dict[str, Any]] = []
            answered_xteam_cites: list[str] = []
            for q_mid in enqueued_question_ids:
                q_row = self._store.get_inbox_message(q_mid)
                if q_row is None or q_row.get("delivery_state") != InboxDeliveryState.ANSWERED.value:
                    continue
                ans_cites = [
                    str(ac)
                    for ac in (q_row.get("answer_citations") or ())
                    if LOGICAL_ID_RE.fullmatch(str(ac)) and not str(ac).startswith(TOOL_OBSERVATION_PREFIX)
                ]
                for acit in ans_cites:
                    answered_xteam_cites.append(acit)
                    self._store.record_collaborative_fact(
                        team.lead,
                        team_id=team.team_id,
                        area_id=area.area_id,
                        citation_id=acit,
                        learned_from_message_id=q_mid,
                    )
                answered_xteam_msgs.append({
                    "message_id": str(q_row["message_id"]),
                    "inbox_kind": str(q_row["inbox_kind"]),
                    "delivery_state": str(q_row["delivery_state"]),
                    "target_area_id": q_row.get("target_area_id"),
                    "subject": str(q_row.get("subject") or ""),
                    "body": str(q_row.get("body") or ""),
                    "answer_body": q_row.get("answer_body"),
                    "citations": ans_cites,
                })

            # Finalize round-0 reconciliation before running depth-1 final reconciliation.
            if rec_outcome.lease.attempt_id is not None:
                self._store.finalize_assignment(
                    team.lead,
                    rec_outcome.lease.assignment_id,
                    rec_outcome.lease.attempt_id,
                    lifecycle=AssignmentLifecycle.SIGNED_OFF_FINAL,
                    payload=current_rec,
                )
            d1_entities = tuple(sorted({*rec_extra_entities, *followup_citations, *answered_xteam_cites}))
            d1_paths = tuple(sorted(set(followup_source_paths)))
            effective_extra_entities = d1_entities
            effective_extra_paths = d1_paths
            d1_input = {
                **lead_input,
                "delivered_inbox_messages": answered_xteam_msgs,
                "followup_depth": 1,
                "followup_results": followup_results_payload,
            }
            d1_outcome = self._execute_reconcile_with_rescue(
                team=team,
                area=area,
                logical_key=f"reconcile|{team.team_id}|{area.area_id}|r1",
                phase_name="reconcile_readings_depth1",
                round_num=1,
                task_input=d1_input,
                extra_entities=d1_entities,
                extra_source_paths=d1_paths,
                lead_outcomes=lead_rec_outcomes,
            )
            if d1_outcome.succeeded and d1_outcome.payload is not None and not d1_outcome.returned_before_cutoff:
                current_rec = dict(d1_outcome.payload)
                final_rec_outcome = d1_outcome
                lead_input = d1_input
                lead_answers.append(list(current_rec.get("propositions", ())))
                d1_summary = str(current_rec.get("reconciliation_summary") or "").strip()
                if d1_summary:
                    narrative_summaries.append(d1_summary)
                # Any further follow-up requests at depth 1 are deterministically refused (DENIED_DEPTH_LIMIT).
                for f2_idx, f2_req in enumerate(current_rec.get("followup_requests", ())):
                    seen_followup_keys.add((
                        str(f2_req.get("subject_anchor") or "").strip(),
                        str(f2_req.get("deciding_question") or "").strip(),
                    ))
                    denied_rec, _ = self._resolve_depth1_followup(
                        team=team,
                        origin_area=area,
                        req=f2_req,
                        current_depth=1,
                        seq_idx=100 + f2_idx,
                    )
                    with self._lock:
                        self._followups.append(denied_rec)
                    refused_fups[denied_rec.resolution.value] += 1

        self._report_refused_followups(area, "reconcile_readings", refused_fups)

        rec_outcome_kind = str(current_rec["outcome"])
        props_list = list(current_rec.get("propositions", ()))
        target_lead_lifecycle = (
            AssignmentLifecycle.NO_CLAIM
            if rec_outcome_kind == "no_claim" and not props_list
            else AssignmentLifecycle.SIGNED_OFF_FINAL
        )
        if final_rec_outcome.lease.attempt_id is not None and not final_rec_outcome.returned_before_cutoff:
            self._store.finalize_assignment(
                team.lead,
                final_rec_outcome.lease.assignment_id,
                final_rec_outcome.lease.attempt_id,
                lifecycle=target_lead_lifecycle,
                payload=current_rec,
            )
            self._timeline.record_cited_or_finished(
                detail_code=f"reconciliation.{rec_outcome_kind}",
                team_id=team.team_id,
                participant_id=team.lead.participant_id,
                role=Role.CLUB_TEAM_LEAD,
                assignment_id=final_rec_outcome.lease.assignment_id,
                attempt_id=final_rec_outcome.lease.attempt_id,
                area_id=area.area_id,
                evidence_refs=_extract_response_identities(current_rec),
                receipt_sha256=final_rec_outcome.receipt_sha256,
                metadata={"lifecycle": target_lead_lifecycle.value, "outcome": rec_outcome_kind},
            )

        self._name_missing_evidence(team, area, current_rec)

        if props_list:
            props_list = self._refine_reconciliation_propositions(props_list)
            current_rec = {**current_rec, "propositions": props_list}

        reconciliation_doc = {
            "schema": RECONCILIATION_SCHEMA,
            "reconciliation_id": _club_id(
                "rec",
                {"run_id": self._run_id, "area_id": area.area_id},
            ),
            "team_id": team.team_id,
            "area_id": area.area_id,
            "lead_participant_id": team.lead.participant_id,
            "assignment_id": final_rec_outcome.lease.assignment_id,
            "attempt_id": final_rec_outcome.lease.attempt_id,
            "outcome": rec_outcome_kind,
            "reconciliation_summary": current_rec["reconciliation_summary"],
            "propositions": props_list,
            "cross_team_questions": list(current_rec.get("cross_team_questions", ())),
            "followup_requests": list(current_rec.get("followup_requests", ())),
        }
        with self._lock:
            self._reconciliations_by_key[(team.team_id, area.area_id)] = reconciliation_doc

        if rec_outcome_kind != "propositions_emitted":
            props_list = []
        origin_outcomes: list[_AssignmentOutcome] = [
            o
            for o in (selection_outcome, out_res, in_res, *lead_rec_outcomes)
            if o is not None
        ]
        more = self._ask_for_remaining_claims(
            team=team, area=area, lead_input=lead_input, lead_answers=lead_answers, props_list=props_list,
            extra_entities=effective_extra_entities, extra_source_paths=effective_extra_paths)
        if more.rounds:
            withdrawn_ids = self._proposition_ids(area, [claim for claim, _reason in more.withdrawn])
            reconciliation_doc = {
                **reconciliation_doc,
                "remaining_claims": more.record(),
                **({"withdrawn_propositions": [
                    self._withdrawn_row(prop_id, claim, outcome="withdrawn_by_lead", reason=reason)
                    for prop_id, (claim, reason) in zip(withdrawn_ids, more.withdrawn, strict=True)
                ]} if more.withdrawn else {}),
            }
            with self._lock:
                self._reconciliations_by_key[(team.team_id, area.area_id)] = reconciliation_doc
        later: _AreaChallengeState | None = None
        if more.propositions:
            later = _AreaChallengeState(
                team=team,
                area=area,
                area_started_ns=area_started_ns,
                sealed_pair=sealed_pair,
                current_rec={
                    "schema": LEAD_RECONCILIATION_OUTPUT_SCHEMA,
                    "outcome": "propositions_emitted",
                    "reconciliation_summary": (more.summaries or [current_rec["reconciliation_summary"]])[-1],
                    "propositions": more.propositions,
                    "cross_team_questions": [],
                    "followup_requests": [],
                },
                props_list=more.propositions,
                rec_extra_entities=effective_extra_entities,
                extra_source_paths=effective_extra_paths,
                followup_depth_used=followup_depth_used,
                followup_results=list(followup_results_payload),
                seen_followup_keys=set(seen_followup_keys),
                bounce_index=0,
                origin_outcomes=[*origin_outcomes, *more.outcomes],
                narrative_summaries=[*narrative_summaries, *more.summaries],
                part="more",
            )
            if not props_list:
                return later

        if not props_list:
            with self._lock:
                self._zero_proposition_blue_skips += 1
            closed = self._close_reviewed_area(team.lead, area.area_id)
            dur_ms = max(0, (self._clock_ns() - area_started_ns) // 1_000_000)
            self._budget.record_area_turnaround(
                team_id=team.team_id,
                area_id=area.area_id,
                duration_ms=dur_ms,
                closed=closed,
            )
            self._record_settled_spool({
                "area_id": area.area_id,
                "team_id": team.team_id,
                "outcome": rec_outcome_kind,
                "propositions_count": 0,
                "bounce_index": 0,
                "detail": rec_outcome_kind,
            })
            return None

        return _AreaChallengeState(
            team=team,
            area=area,
            area_started_ns=area_started_ns,
            sealed_pair=sealed_pair,
            current_rec=current_rec,
            props_list=props_list,
            rec_extra_entities=effective_extra_entities,
            extra_source_paths=effective_extra_paths,
            followup_depth_used=followup_depth_used,
            followup_results=followup_results_payload,
            seen_followup_keys=seen_followup_keys,
            bounce_index=0,
            origin_outcomes=origin_outcomes,
            narrative_summaries=narrative_summaries,
            later=later,
        )

    def _ask_for_remaining_claims(
        self,
        *,
        team: TeamRegistration,
        area: ComponentBoardItem,
        lead_input: Mapping[str, Any],
        lead_answers: Sequence[Sequence[Mapping[str, Any]]],
        props_list: Sequence[dict[str, Any]],
        extra_entities: Sequence[str],
        extra_source_paths: Sequence[str],
    ) -> RemainingClaims:
        """Ask the Lead for what its answers left out, and about the claims of its first one that the second doesn't have.

        ``props_list`` has the claims that go on as they are. Nothing here changes them.
        """
        more = RemainingClaims()
        first = self._refine_reconciliation_propositions(lead_answers[0]) if len(lead_answers) > 1 else []
        unsettled = [first[idx] for idx in missing_claims(
            [self._placed(claim) for claim in first], [self._placed(claim) for claim in props_list])]
        at_limit = any(len(answer) >= CLAIMS_PER_ANSWER for answer in lead_answers)
        rounds = self._settings.remaining_claim_rounds
        if not rounds and unsettled:
            self._add_claim_gap(area, (
                f"club_claims_dropped: {len(unsettled)} of the {len(first)} claims in the lead's first answer aren't in its "
                "second one, without a reason"), code=GapCode.PRODUCER_REPORTED_GAP)
        while (at_limit or unsettled) and more.rounds < rounds:
            more.rounds += 1
            made = [*props_list, *more.propositions]
            claim_entities = {
                str(entity) for claim in (*made, *unsettled) for entity in (*claim["affected_entities"], *claim["citations"])
                if LOGICAL_ID_RE.fullmatch(str(entity)) and not str(entity).startswith(TOOL_OBSERVATION_PREFIX)}
            outcome = self._execute_reconcile_with_rescue(
                team=team,
                area=area,
                logical_key=f"reconcile_more|{team.team_id}|{area.area_id}|{more.rounds}",
                phase_name=f"{TASK_RECONCILE_MORE}_r{more.rounds}",
                round_num=1 + more.rounds,
                task_input={
                    **lead_input,
                    "claims_already_made": claims_shown(made),
                    "earlier_claims_to_settle": claims_shown(unsettled),
                },
                extra_entities=tuple(sorted({*extra_entities, *claim_entities})),
                extra_source_paths=extra_source_paths,
                lead_outcomes=more.outcomes,
                auto_finalize_lifecycle=AssignmentLifecycle.SIGNED_OFF_FINAL,
                task=TASK_RECONCILE_MORE,
            )
            if not outcome.succeeded or outcome.payload is None or outcome.returned_before_cutoff:
                more.kept.extend(unsettled)
                self._add_claim_gap(area, (
                    f"club_remaining_claims_failed: follow-up {more.rounds} to the lead brought no usable answer; "
                    f"{len(made)} claims were there before it, {len(unsettled)} that it was asked about stay"
                    f"{', and an answer had reached the limit, so there may be more' if at_limit else ''}"),
                    code=GapCode.PRODUCER_FAILED, retryable=outcome.returned_before_cutoff or outcome.retryable_failure)
                return more
            more.summaries.append(str(outcome.payload["summary"]))
            more.settle(unsettled, outcome.payload["earlier_claims"], made)
            unsettled = []
            known = [self._placed(claim) for claim in (*props_list, *more.propositions)]
            answered = self._refine_reconciliation_propositions(outcome.payload["propositions"])
            new: dict[tuple[str, str], dict[str, Any]] = {}
            for claim in answered:
                placed = self._placed(claim)
                if placed.key in new or is_repeated(placed, known):
                    more.repeated.append(claim)
                else:
                    new[placed.key] = claim
            more.added.extend(new.values())
            at_limit = len(answered) >= CLAIMS_PER_ANSWER and bool(new)
        if at_limit:
            self._add_claim_gap(area, (
                f"club_claims_left_out: the lead's last answer reached the limit of {CLAIMS_PER_ANSWER} claims after "
                f"{more.rounds} of {rounds} configured follow-ups, with {len(props_list) + len(more.propositions)} claims so "
                "far; it may have had more"))
        return more

    def _record_settled_spool(self, payload: Mapping[str, Any]) -> None:
        if self._spool is None:
            return
        ref = self._spool.publish("settled", payload, priority=0)
        claimed = self._spool.claim_by_ref(ref, worker_id="settled")
        if claimed is not None:
            self._spool.complete(claimed)

    def _enqueue_next_discovery_if_eligible(
        self,
        team: TeamRegistration,
        next_iteration: int,
        handle: PipelineHandle,
        *,
        empty_retries: int = 0,
    ) -> None:
        if self._store.is_expired() or not self._budget.can_reserve_turn()[0]:
            return
        can_claim_more = True
        with self._lock:
            if self._area_limit_reached():
                can_claim_more = False
        if can_claim_more:
            if self._store.available_area_ids():
                handle.submit_discovery(
                    _TeamDiscoveryTurn(team=team, iteration=next_iteration, empty_retries=empty_retries),
                    spool_payload={
                        "kind": "discovery",
                        "team_id": team.team_id,
                        "iteration": next_iteration,
                    },
                )
                return
        self._drain_stealable_assignments_for_team(team, allow_cross_team=True)

    def _compute_area_propositions_digest(self, props_list: Sequence[Mapping[str, Any]]) -> str:
        """Compute prose-invariant canonical structural digest of propositions (claim_id, affected, citations)."""
        per_prop: list[str] = []
        for prop in props_list:
            raw_cwe = prop.get("cwe_id")
            norm_cwe, sec_pred = refine_club_proposition_cwe(
                None if raw_cwe is None else str(raw_cwe),
                str(prop["security_predicate"]),
                str(prop["neutral_predicate"]),
                accepted_cwe_ids=self._accepted_cwe_ids,
            )
            norm_entities = normalize_entities(prop["affected_entities"], self._enclosing_symbol)
            cid = claim_identity(norm_entities, norm_cwe, sec_pred)
            clean_cites = sorted({
                str(c)
                for c in prop.get("citations", ())
                if LOGICAL_ID_RE.fullmatch(str(c)) and not str(c).startswith(TOOL_OBSERVATION_PREFIX)
            })
            per_prop.append(
                compute_proposition_digest(
                    claim_id=cid,
                    neutral_predicate="",
                    affected_entities=norm_entities,
                    citations=clean_cites,
                    lead_position="",
                )
            )
        return sha256_hex(sorted(per_prop))

    def _process_new_reanalysis_followups(
        self,
        state: _AreaChallengeState,
        requests: Sequence[Mapping[str, Any]],
        *,
        seq_base: int,
    ) -> None:
        if not requests or self._store.is_expired():
            return
        new_cites: list[str] = []
        new_paths: list[str] = []
        dispatched_any = False
        refused: Counter[str] = Counter()
        for idx, raw_req in enumerate(requests):
            if not isinstance(raw_req, Mapping):
                continue
            anchor = str(raw_req.get("subject_anchor") or "").strip()
            question = str(raw_req.get("deciding_question") or "").strip()
            if not anchor or not question:
                continue
            fkey = (anchor, question)
            if fkey in state.seen_followup_keys:
                continue
            state.seen_followup_keys.add(fkey)
            req_doc = {
                "subject_anchor": anchor,
                "deciding_question": question,
                "evidence_already_examined": [
                    str(x)
                    for x in (raw_req.get("evidence_already_examined") or ())
                    if LOGICAL_ID_RE.fullmatch(str(x)) and not str(x).startswith(TOOL_OBSERVATION_PREFIX)
                ],
                "missing_evidence_description": str(
                    raw_req.get("missing_evidence_description") or "Cross-scope follow-up evidence"
                )[:1000],
                "appropriate_supplier": str(raw_req.get("appropriate_supplier") or "job_code_graph_index")[:256],
            }
            f_rec, f_rows = self._resolve_depth1_followup(
                team=state.team,
                origin_area=state.area,
                req=req_doc,
                current_depth=state.followup_depth_used,
                seq_idx=seq_base + idx,
                reconcile_extra_entities=state.rec_extra_entities,
            )
            with self._lock:
                self._followups.append(f_rec)
            if f_rec.resolution in _REFUSED_FOLLOWUPS:
                refused[f_rec.resolution.value] += 1
            if f_rec.resolution is FollowupResolution.DISPATCHED_DEPTH1:
                dispatched_any = True
                new_cites.extend(f_rec.resolved_citations)
                state.followup_results.append({
                    "followup_id": f_rec.followup_id,
                    "subject_anchor": f_rec.subject_anchor,
                    "deciding_question": f_rec.deciding_question,
                    "resolved_citations": list(f_rec.resolved_citations),
                    "rows": f_rows,
                })
                resolved_target = self._followup_source_area(state.area, f_rec)
                if resolved_target is not None:
                    new_paths.extend(resolved_target.source_paths)
                for frow in f_rows:
                    floc = frow.get("location") if isinstance(frow.get("location"), Mapping) else {}
                    fpath = floc.get("path")
                    if isinstance(fpath, str) and fpath:
                        new_paths.append(fpath)
        self._report_refused_followups(state.area, "a rework answer", refused)
        if dispatched_any:
            state.followup_depth_used = max(1, state.followup_depth_used)
        if new_cites:
            state.rec_extra_entities = tuple(sorted({*state.rec_extra_entities, *new_cites}))
        if new_paths:
            state.extra_source_paths = tuple(sorted({*state.extra_source_paths, *new_paths}))

    def _issue_decisions(
        self, state: _AreaChallengeState, propositions: Sequence[NeutralVerifierProposition],
    ) -> tuple[IssueRecord, ...]:
        """The gate's record of each proposition. The gate is asked about the whole area, and only if a claim is new."""
        assert self._issue_gate is not None
        if any(_claim_made(prop) not in state.issue_records for prop in propositions):
            records = self._issue_gate(propositions, self._store.is_expired)
            state.issue_records = dict(zip(map(_claim_made, propositions), records, strict=True))
        return tuple(state.issue_records[_claim_made(prop)] for prop in propositions)

    def _set_aside_unvetted(self, state: _AreaChallengeState) -> None:
        """Leave only the propositions in ``props_list`` that the issue gate lets through.

        The Lead may repeat one that was set aside in its answer to the challenge. That is still one proposition.
        """
        if self._issue_gate is None:
            return
        rows = [*state.props_list, *state.set_aside]
        propositions = self._normalize_verifier_propositions(
            team=state.team, area=state.area, reconciliation={**state.current_rec, "propositions": rows},
            proposition_ids=self._proposition_ids(state.area, rows), sealed_pair=state.sealed_pair, blue_by_index={}, actors=(),
            extra_markers=())
        records = self._issue_decisions(state, propositions)
        admitted = [idx for idx, record in enumerate(records) if record.goes_on]
        state.props_list = [rows[idx] for idx in admitted]
        set_aside: dict[tuple[Any, ...], dict[str, Any]] = {}
        for row, prop, record in zip(rows, propositions, records, strict=True):
            if not record.goes_on:
                set_aside.setdefault(_claim_made(prop), row)
        state.set_aside = list(set_aside.values())
        state.current_rec = {**state.current_rec, "propositions": state.props_list}
        state.latest_blue_by_idx = {
            new: state.latest_blue_by_idx[old] for new, old in enumerate(admitted) if old in state.latest_blue_by_idx}

    def _name_unchallenged(self, state: _AreaChallengeState, propositions: Sequence[Mapping[str, Any]]) -> None:
        """A gap for the published claims that Embedded Blue never answered, and one for those only their author's model did."""
        rows = list(zip(self._proposition_ids(state.area, propositions), map(self._claim, propositions)))
        unanswered = [prop_id for prop_id, claim in rows if claim not in state.challenged]
        own = [prop_id for prop_id, claim in rows if claim in state.challenged - state.challenged_by_another]
        area_id = state.area.area_id
        for name, found, text in (
            ("club_claims_not_challenged", unanswered, "have no real answer from Embedded Blue in any round"),
            ("club_challenge_not_independent", own, "were only challenged by the model that wrote them, after a refusal"),
        ):
            if found:
                self._add_gap(producer_gap(
                    GapCode.PRODUCER_REPORTED_GAP,
                    f"{name}: {len(found)} of {len(rows)} claims on {area_id} {text}: {', '.join(found)}",
                    unit_id=self._unit_id,
                    scope_id=area_id,
                    retryable=False,
                ))

    def _finalize_area_settlement(
        self,
        state: _AreaChallengeState,
        handle: PipelineHandle,
        *,
        detail: str,
    ) -> None:
        team = state.team
        area = state.area
        challenged = state.props_list
        rec_outcome_kind = str(state.current_rec["outcome"])
        if rec_outcome_kind != "propositions_emitted":
            # The team withdrew what was challenged. The ones that the issue gate set aside were never up for that.
            self._keep_withdrawn(state, range(len(challenged)), state.current_rec)
            rec_outcome_kind, challenged = "propositions_emitted" if state.set_aside else rec_outcome_kind, []
        key = (team.team_id, area.area_id)
        with self._lock:
            existing_doc = self._reconciliations_by_key.get(key)
        blue_by_idx = state.latest_blue_by_idx
        if state.left_out:
            there_now = {self._claim(row) for row in (*challenged, *state.set_aside)}
            blue_by_idx, challenged = dict(blue_by_idx) if challenged else {}, list(challenged)
            for claim, (row, challenge) in state.left_out.items():
                if claim not in there_now:
                    if challenge is not None:
                        blue_by_idx[len(challenged)] = challenge
                    challenged.append(row)
            if challenged:
                rec_outcome_kind = "propositions_emitted"
        before: list[dict[str, Any]] = []
        if state.part and existing_doc is not None:
            before = list(existing_doc["propositions"])
            there = set(self._proposition_ids(area, before))
            fresh = [idx for idx, prop_id in enumerate(self._proposition_ids(area, challenged)) if prop_id not in there]
            blue_by_idx = {new: blue_by_idx[old] for new, old in enumerate(fresh) if old in blue_by_idx}
            challenged = [challenged[idx] for idx in fresh]
            state.set_aside = [
                row for row, prop_id in zip(state.set_aside, self._proposition_ids(area, state.set_aside), strict=True)
                if prop_id not in there]
        props_list = [*challenged, *state.set_aside]
        withdrawn_by_id = {
            **{row["proposition_id"]: row for row in (existing_doc or {}).get("withdrawn_propositions", ())}, **state.withdrawn}
        repeated_by_id = {
            **{row["proposition_id"]: row for row in (existing_doc or {}).get("repeated_propositions", ())}, **state.repeated}
        published = set(
            self._proposition_ids(area, [*before, *props_list])) if withdrawn_by_id or repeated_by_id else set()
        # A later answer may claim it again.
        withdrawn, repeated = ([row for prop_id, row in rows.items() if prop_id not in published]
                               for rows in (withdrawn_by_id, repeated_by_id))
        # The area's first claims, if any are left, speak for it. Claims that came later only add to them.
        own = not state.part or (bool(props_list) and not before)
        with self._lock:
            if existing_doc is not None:
                self._reconciliations_by_key[key] = {
                    **{name: value for name, value in existing_doc.items()
                       if name not in ("withdrawn_propositions", "repeated_propositions")},
                    **({"outcome": rec_outcome_kind,
                        "reconciliation_summary": state.current_rec["reconciliation_summary"]} if own else {}),
                    "propositions": [*before, *props_list],
                    **({"withdrawn_propositions": withdrawn} if withdrawn else {}),
                    **({"repeated_propositions": repeated} if repeated else {}),
                }

        if rec_outcome_kind == "propositions_emitted" and props_list:
            origin_actors: list[ActorRecord] = []
            seen_actor_ids: set[str] = set()
            for out_item in state.origin_outcomes:
                act = out_item.actor_record
                if act is not None and act.actor_id not in seen_actor_ids:
                    seen_actor_ids.add(act.actor_id)
                    origin_actors.append(act)

            extra_id_markers: list[str] = []
            for out_item in state.origin_outcomes:
                if out_item.cell_id is not None:
                    extra_id_markers.append(out_item.cell_id)
                extra_id_markers.append(out_item.lease.assignment_id)
                if out_item.lease.attempt_id is not None:
                    extra_id_markers.append(out_item.lease.attempt_id)
            for ch_rec in state.all_blue_challenges:
                extra_id_markers.append(ch_rec.challenge_id)
                extra_id_markers.append(ch_rec.assignment_id)
                extra_id_markers.append(ch_rec.attempt_id)
                extra_id_markers.append(ch_rec.participant_id)
                extra_id_markers.append(ch_rec.team_id)
            if state.reanalysis_ticket is not None:
                extra_id_markers.append(state.reanalysis_ticket.ticket_id)

            all_narratives: list[str] = list(state.narrative_summaries)
            for ch_rec in state.all_blue_challenges:
                all_narratives.append(ch_rec.scope_critique)
                all_narratives.append(ch_rec.alternative_explanation)

            remapped_blue = {idx: blue_by_idx[idx] for idx in range(len(challenged)) if idx in blue_by_idx}
            normalized_props = self._normalize_verifier_propositions(
                team=team,
                area=area,
                reconciliation={**state.current_rec, "propositions": props_list},
                proposition_ids=self._proposition_ids(state.area, props_list),
                sealed_pair=state.sealed_pair,
                blue_by_index=remapped_blue,
                actors=origin_actors,
                extra_markers=extra_id_markers,
                extra_narratives=all_narratives,
            )
            records = self._issue_decisions(state, normalized_props) if self._issue_gate is not None else ()
            with self._lock:
                self._propositions_emitted += len(normalized_props)
                self._propositions.extend(normalized_props)
                self._issue_records.update(
                    (prop.proposition_id, record) for prop, record in zip(normalized_props, records))

        self._name_unchallenged(state, challenged)
        if state.later is not None:
            self._submit_challenge(state.later, handle)
            return
        if before:
            rec_outcome_kind, props_list = str(self._reconciliations_by_key[key]["outcome"]), [*before, *props_list]
        closed = self._close_reviewed_area(team.lead, area.area_id)
        dur_ms = max(0, (self._clock_ns() - state.area_started_ns) // 1_000_000)
        self._budget.record_area_turnaround(
            team_id=team.team_id,
            area_id=area.area_id,
            duration_ms=dur_ms,
            closed=closed,
        )
        self._record_settled_spool({
            "area_id": area.area_id,
            "team_id": team.team_id,
            "outcome": rec_outcome_kind,
            "propositions_count": len(props_list) if rec_outcome_kind == "propositions_emitted" else 0,
            "propositions_withdrawn": len(withdrawn),
            "bounce_index": state.bounce_index,
            "detail": detail,
        })
        handle.record_transition(
            "claim_settled",
            area.area_id,
            package_id=team.team_id,
            bounce_index=state.bounce_index,
            detail=detail,
        )

    def _on_discovery_turn(self, turn: _TeamDiscoveryTurn, handle: PipelineHandle) -> None:
        team = turn.team
        iteration = turn.iteration
        with self._lock:
            self._unstarted_teams.discard(team.team_id)
        if self._store.is_expired() or not self._budget.can_reserve_turn()[0]:
            return
        can_claim_more = True
        with self._lock:
            if self._area_limit_reached():
                can_claim_more = False
        if not can_claim_more:
            self._drain_stealable_assignments_for_team(team, allow_cross_team=True)
            return
        if not self._store.available_area_ids():
            self._drain_stealable_assignments_for_team(team, allow_cross_team=True)
            return
        claimed_area, sel_payload, sel_outcome = self._select_and_claim_area(team, iteration)
        if claimed_area is None or sel_payload is None:
            if turn.empty_retries < 2:
                self._enqueue_next_discovery_if_eligible(
                    team,
                    iteration + 1,
                    handle,
                    empty_retries=turn.empty_retries + 1,
                )
                return
            sel_outcome = None
            if not self._store.is_expired() and self._budget.can_reserve_turn()[0]:
                claimed_area, sel_payload = self._claim_next_free_area(team)
            if claimed_area is None or sel_payload is None:
                self._drain_stealable_assignments_for_team(team, allow_cross_team=True)
                return

        handle.record_transition(
            "discovery_started",
            claimed_area.area_id,
            package_id=team.team_id,
            bounce_index=0,
            detail=f"iteration={iteration}",
        )
        challenge_state = self._process_claimed_area(team, claimed_area, sel_payload, sel_outcome)
        if challenge_state is None:
            rec_doc = self._reconciliations_by_key.get((team.team_id, claimed_area.area_id))
            if rec_doc is not None:
                handle.record_transition(
                    "claim_settled",
                    claimed_area.area_id,
                    package_id=team.team_id,
                    bounce_index=0,
                    detail=str(rec_doc["outcome"]),
                )
            self._enqueue_next_discovery_if_eligible(team, iteration + 1, handle)
            return

        handle.record_transition(
            "discovery_emitted",
            claimed_area.area_id,
            package_id=team.team_id,
            bounce_index=0,
            detail=f"propositions={len(challenge_state.props_list)}",
        )
        self._submit_challenge(challenge_state, handle)
        self._enqueue_next_discovery_if_eligible(team, iteration + 1, handle)

    def _submit_challenge(self, state: _AreaChallengeState, handle: PipelineHandle) -> None:
        handle.submit_verify_refute(
            state,
            bounce_index=0,
            spool_payload={
                "kind": "verify_refute",
                "team_id": state.team.team_id,
                "area_id": state.area.area_id,
                "bounce_index": 0,
                "propositions_count": len(state.props_list),
                **({"part": state.part} if state.part else {}),
            },
        )

    def _on_verify_refute_turn(self, state: _AreaChallengeState, handle: PipelineHandle) -> None:
        self._set_aside_unvetted(state)
        if state.set_aside and not state.props_list:
            self._finalize_area_settlement(state, handle, detail="all_set_aside_by_issue_gate")
            return
        team = state.team
        area = state.area
        props_list = state.props_list
        bounce_index = state.bounce_index
        blue_persona = self._blue_persona(area)

        prop_cites = tuple(sorted({
            str(c)
            for p in props_list
            for c in (*p.get("affected_entities", ()), *p.get("citations", ()))
            if LOGICAL_ID_RE.fullmatch(str(c)) and not str(c).startswith(TOOL_OBSERVATION_PREFIX)
        }))
        blue_logical_key = (
            f"blue|{team.team_id}|{area.area_id}"
            if bounce_index == 0
            else f"blue|{team.team_id}|{area.area_id}|b{bounce_index}"
        )
        blue_logical_key += state.key_suffix
        blue_phase_name = (
            "embedded_blue_challenge"
            if bounce_index == 0
            else f"embedded_blue_challenge_b{bounce_index}"
        )
        def _prop_cites_for(prop_entry: Mapping[str, Any]) -> tuple[str, ...]:
            return tuple(sorted({
                str(c)
                for c in (*prop_entry.get("affected_entities", ()), *prop_entry.get("citations", ()))
                if LOGICAL_ID_RE.fullmatch(str(c)) and not str(c).startswith(TOOL_OBSERVATION_PREFIX)
            }))

        prop_ids = self._proposition_ids(state.area, props_list)
        authors = state.authors()
        blue_schema_doc = self._schemas.documents.get("blue-challenge.schema.json", {})
        schema_max_items = int(
            ((blue_schema_doc.get("properties") or {}).get("challenges") or {}).get("maxItems") or 16
        )
        batch_size = max(1, min(schema_max_items, _BLUE_CHALLENGE_MAX_BATCH_SIZE))
        batches: list[tuple[int, ...]] = [
            tuple(range(start, min(len(props_list), start + batch_size)))
            for start in range(0, len(props_list), batch_size)
        ]

        def _build_blue_batch_input(batch_indices: tuple[int, ...]) -> dict[str, Any]:
            batch_props = [
                {
                    "proposition_index": pidx,
                    "proposition_id": prop_ids[pidx],
                    "neutral_predicate": props_list[pidx]["neutral_predicate"],
                    "security_predicate": props_list[pidx]["security_predicate"],
                    "cwe_id": props_list[pidx]["cwe_id"],
                    "affected_entities": props_list[pidx]["affected_entities"],
                    "citations": props_list[pidx]["citations"],
                }
                for pidx in batch_indices
            ]
            return {
                "area": _shown_area(area),
                "propositions": batch_props,
                "proposition": batch_props[0],
            }

        def _ask_blue(indices: tuple[int, ...], logical_key: str) -> _AssignmentOutcome:
            return self._execute_assignment(
                token=team.blue,
                team_id=team.team_id,
                role=Role.CLUB_BLUE_CHALLENGER,
                persona=blue_persona,
                area=area,
                logical_key=logical_key,
                phase_name=blue_phase_name,
                task=TASK_BLUE_CHALLENGE,
                round_num=bounce_index,
                task_input=_build_blue_batch_input(indices),
                output_schema=BLUE_CHALLENGE_OUTPUT_SCHEMA,
                expander=_make_blue_expander(
                    self._schemas,
                    len(props_list),
                    single_proposition_index=indices[0] if len(indices) == 1 else None,
                    allowed_indices=indices,
                    proposition_ids_by_index={pidx: prop_ids[pidx] for pidx in indices},
                ),
                extra_entities=tuple(sorted({
                    *state.rec_extra_entities,
                    *(c for pidx in indices for c in _prop_cites_for(props_list[pidx])),
                })),
                extra_source_paths=state.extra_source_paths,
                auto_finalize_lifecycle=AssignmentLifecycle.SIGNED_OFF_FINAL,
                max_turns_override=1,
                max_queries_override=0,
                authors=authors,
            )

        blue_outcomes: list[_AssignmentOutcome] = []
        if len(batches) == 1:
            blue_outcomes.append(_ask_blue(batches[0], blue_logical_key))
        else:
            batch_specs: list[tuple[str, str, Future[_AssignmentOutcome]]] = []
            for batch_idx in range(len(batches)):
                b_key = f"{blue_logical_key}|batch{batch_idx}"

                def _make_batch_runner(b_idx: int, l_key: str) -> Callable[[ExecutionToken, AssignmentLease], _AssignmentOutcome]:
                    b_indices = batches[b_idx]
                    b_prop_ids = {pidx: prop_ids[pidx] for pidx in b_indices}

                    def _exec_batch(claimant_tok: ExecutionToken, claimed_lease: AssignmentLease) -> _AssignmentOutcome:
                        return self._execute_assignment(
                            token=claimant_tok,
                            team_id=claimant_tok.team_id or team.team_id,
                            role=Role.CLUB_BLUE_CHALLENGER,
                            persona=blue_persona,
                            area=area,
                            logical_key=l_key,
                            phase_name=blue_phase_name,
                            task=TASK_BLUE_CHALLENGE,
                            round_num=bounce_index,
                            task_input=_build_blue_batch_input(b_indices),
                            output_schema=BLUE_CHALLENGE_OUTPUT_SCHEMA,
                            expander=_make_blue_expander(
                                self._schemas,
                                len(props_list),
                                single_proposition_index=b_indices[0] if len(b_indices) == 1 else None,
                                allowed_indices=b_indices,
                                proposition_ids_by_index=b_prop_ids,
                            ),
                            extra_entities=tuple(sorted({
                                *state.rec_extra_entities,
                                *(c for pidx in b_indices for c in _prop_cites_for(props_list[pidx])),
                            })),
                            extra_source_paths=state.extra_source_paths,
                            auto_finalize_lifecycle=AssignmentLifecycle.SIGNED_OFF_FINAL,
                            max_turns_override=1,
                            max_queries_override=0,
                            preclaimed_lease=claimed_lease,
                            authors=authors,
                        )

                    return _exec_batch

                asg_id_b, fut_b = self._register_stealable_assignment(
                    team.blue,
                    logical_key=b_key,
                    area_id=area.area_id,
                    phase_name=blue_phase_name,
                    runner=_make_batch_runner(batch_idx, b_key),
                )
                batch_specs.append((asg_id_b, b_key, fut_b))

            stealer_teams = [*[t for t in self._teams if t.team_id != team.team_id], team]

            def _steal_worker(worker_slot: int) -> None:
                cand_team = stealer_teams[worker_slot % len(stealer_teams)]
                self._drain_stealable_assignments_for_team(cand_team, allow_cross_team=True)

            if self._helper_pool is not None:
                helper_futs = [
                    self._helper_pool.submit(_steal_worker, idx)
                    for idx in range(min(len(batches) - 1, max(1, len(self._teams))))
                ]
                self._drain_stealable_assignments_for_team(team, allow_cross_team=True)
                for h_fut in helper_futs:
                    h_fut.result()
            else:
                with PublicationThreadPoolExecutor(
                    max_workers=max(1, min(len(batches) - 1, max(3, len(self._teams)))),
                    thread_name_prefix=f"club-blue-{team.team_index}",
                ) as blue_pool:
                    helper_futs = [blue_pool.submit(_steal_worker, idx) for idx in range(len(batches) - 1)]
                    self._drain_stealable_assignments_for_team(team, allow_cross_team=True)
                    for h_fut in helper_futs:
                        h_fut.result()

            for asg_id_b, b_key, fut_b in batch_specs:
                if not fut_b.done():
                    with self._lock:
                        rem_entry = self._stealable_runners.pop(asg_id_b, None)
                    if rem_entry is not None:
                        _ph, runner_fn, f_obj = rem_entry
                        direct_lease = self._store.begin_assignment(
                            team.blue,
                            logical_key=b_key,
                            area_id=area.area_id,
                            phase_name=blue_phase_name,
                        )
                        res_b = runner_fn(team.blue, direct_lease)
                        if not f_obj.done():
                            f_obj.set_result(res_b)
            blue_outcomes = [fut_b.result() for _asg, _k, fut_b in batch_specs]

        # An answer can decline some claims and challenge others. Those it declined are asked about once more, on their own.
        declined = [
            int(ch["proposition_index"]) for found in blue_outcomes
            if found.succeeded and not found.returned_before_cutoff
            for ch in (found.payload or {}).get("challenges", ()) if only_declines(ch)
        ]
        if declined:
            batches = [tuple(pidx for pidx in batch if pidx not in declined) for batch in batches]
            for start in range(0, len(declined), batch_size):
                again = tuple(declined[start:start + batch_size])
                batches.append(again)
                blue_outcomes.append(_ask_blue(again, f"{blue_logical_key}|declined{start // batch_size}"))

        state.origin_outcomes.extend(blue_outcomes)

        def _record_blue_challenge(
            pidx: int,
            *,
            disp: BlueChallengeDisposition,
            scope_critique: str,
            alternative_explanation: str,
            citations: tuple[str, ...],
            assignment_id: str,
            attempt_id: str,
            exec_participant_id: str = team.blue.participant_id,
        ) -> None:
            prop_id = prop_ids[pidx]
            lead_pos = str(props_list[pidx]["lead_position"])
            chl_body: dict[str, Any] = {
                "area_id": area.area_id,
                "proposition_id": prop_id,
                **({"bounce_index": bounce_index} if bounce_index > 0 else {}),
                **({"part": state.part} if state.part else {}),
            }
            ch_rec = BlueChallengeRecord(
                challenge_id=_club_id("chl", chl_body),
                proposition_id=prop_id,
                team_id=team.team_id,
                area_id=area.area_id,
                participant_id=exec_participant_id,
                assignment_id=assignment_id,
                attempt_id=attempt_id,
                disposition=disp,
                scope_critique=scope_critique,
                alternative_explanation=alternative_explanation,
                citations=citations,
                lead_response_position=lead_pos,
            )
            blue_by_idx[pidx] = ch_rec
            state.all_blue_challenges.append(ch_rec)
            with self._lock:
                self._blue_challenges.append(ch_rec)
                self._blue_dispositions[disp.value] += 1
                if (
                    disp in {BlueChallengeDisposition.CONTRADICTS, BlueChallengeDisposition.NARROWS}
                    and prop_id not in self._disputed_prop_ids
                ):
                    self._disputed_prop_ids.add(prop_id)
                    self._propositions_disputed_by_blue += 1

        blue_by_idx: dict[int, BlueChallengeRecord] = {}
        for batch_indices, blue_outcome in zip(batches, blue_outcomes, strict=True):
            if blue_outcome.lease.attempt_id is None or blue_outcome.returned_before_cutoff:
                continue
            if blue_outcome.succeeded and blue_outcome.payload is not None:
                for ch in blue_outcome.payload.get("challenges", ()):
                    pidx = int(ch["proposition_index"])
                    if only_declines(ch):
                        continue
                    claim = self._claim(props_list[pidx])
                    state.challenged.add(claim)
                    if answered_by_author(blue_outcome, authors) is None:
                        state.challenged_by_another.add(claim)
                    _record_blue_challenge(
                        pidx,
                        disp=BlueChallengeDisposition(str(ch["disposition"])),
                        scope_critique=str(ch["scope_critique"]),
                        alternative_explanation=str(ch["alternative_explanation"]),
                        citations=tuple(ch["citations"]),
                        assignment_id=blue_outcome.lease.assignment_id,
                        attempt_id=blue_outcome.lease.attempt_id,
                        exec_participant_id=blue_outcome.lease.participant_id,
                    )
            for pidx in batch_indices:
                if pidx in blue_by_idx:
                    continue
                fallback_cites = _prop_cites_for(props_list[pidx])[:2]
                if not fallback_cites:
                    continue
                _record_blue_challenge(
                    pidx,
                    disp=BlueChallengeDisposition.UNRESOLVED,
                    scope_critique=(
                        "Embedded Blue batch expansion failed; proposition preserved as unresolved for independent verification."
                        if not blue_outcome.succeeded
                        else "Embedded Blue batch omitted explicit challenge item for this proposition; preserved as unresolved."
                    ),
                    alternative_explanation=NO_BLUE_ANSWER,
                    citations=fallback_cites,
                    assignment_id=blue_outcome.lease.assignment_id,
                    attempt_id=blue_outcome.lease.attempt_id,
                    exec_participant_id=blue_outcome.lease.participant_id,
                )

        state.latest_blue_by_idx = dict(blue_by_idx)
        handle.record_transition(
            "verify_completed",
            area.area_id,
            package_id=team.team_id,
            bounce_index=bounce_index,
            detail=f"challenges={len(blue_by_idx)}",
        )

        # Default (max_reanalysis_bounces == 0): preserve exact H5 single-pass post-Blue behavior.
        if self._settings.max_reanalysis_bounces == 0:
            has_blue_contradiction = any(
                ch.disposition is BlueChallengeDisposition.CONTRADICTS for ch in blue_by_idx.values()
            )
            if has_blue_contradiction and not self._store.is_expired():
                blue_cites_all = tuple(sorted({
                    str(c)
                    for ch in blue_by_idx.values()
                    for c in ch.citations
                    if LOGICAL_ID_RE.fullmatch(str(c)) and not str(c).startswith(TOOL_OBSERVATION_PREFIX)
                }))
                pb_entities = tuple(sorted({*state.rec_extra_entities, *prop_cites, *blue_cites_all}))
                pb_outcomes: list[_AssignmentOutcome] = []
                post_blue_outcome = self._execute_reconcile_with_rescue(
                    team=team,
                    area=area,
                    logical_key=f"reconcile_post_blue|{team.team_id}|{area.area_id}{state.key_suffix}",
                    phase_name="reconcile_post_blue",
                    round_num=2,
                    task_input={
                        "area": _shown_area(area),
                        "outside_in_observation": state.sealed_pair[0].to_dict(),
                        "inside_out_observation": state.sealed_pair[1].to_dict(),
                        "prior_propositions": props_list,
                        "embedded_blue_challenges": [
                            {
                                "proposition_index": pidx,
                                "disposition": ch.disposition.value,
                                "scope_critique": ch.scope_critique,
                                "alternative_explanation": ch.alternative_explanation,
                                "citations": list(ch.citations),
                            }
                            for pidx, ch in sorted(blue_by_idx.items())
                        ],
                    },
                    extra_entities=pb_entities,
                    extra_source_paths=state.extra_source_paths,
                    lead_outcomes=pb_outcomes,
                    auto_finalize_lifecycle=AssignmentLifecycle.SIGNED_OFF_FINAL,
                )
                state.origin_outcomes.extend(pb_outcomes)
                if (
                    post_blue_outcome.succeeded
                    and post_blue_outcome.payload is not None
                    and not post_blue_outcome.returned_before_cutoff
                ):
                    pb_rec = dict(post_blue_outcome.payload)
                    pb_props = self._refine_reconciliation_propositions(pb_rec.get("propositions", ()))
                    pb_rec["propositions"] = pb_props
                    pb_props = self._take_new_answer(state, pb_rec, pb_props)
                    self._name_missing_evidence(team, area, pb_rec)
                    pb_summary = str(pb_rec.get("reconciliation_summary") or "").strip()
                    if pb_summary:
                        state.narrative_summaries.append(pb_summary)
                    self._set_aside_unvetted(state)
                    with self._lock:
                        existing_doc = self._reconciliations_by_key.get((team.team_id, area.area_id))
                        if existing_doc is not None and not state.part:
                            self._reconciliations_by_key[(team.team_id, area.area_id)] = {
                                **existing_doc,
                                "assignment_id": post_blue_outcome.lease.assignment_id,
                                "attempt_id": post_blue_outcome.lease.attempt_id,
                                "outcome": str(pb_rec["outcome"]),
                                "reconciliation_summary": pb_rec["reconciliation_summary"],
                                "propositions": pb_props,
                            }
            self._finalize_area_settlement(
                state,
                handle,
                detail="settled_post_blue" if has_blue_contradiction else "settled_after_blue",
            )
            return

        # Enabled (max_reanalysis_bounces >= 1): cooperating bounded re-push loop.
        current_digest = self._compute_area_propositions_digest(props_list)

        def _is_actionable_blue_challenge(pidx: int, ch: BlueChallengeRecord) -> bool:
            if ch.disposition in {BlueChallengeDisposition.CONTRADICTS, BlueChallengeDisposition.NARROWS}:
                return True
            if ch.disposition is not BlueChallengeDisposition.UNRESOLVED:
                return False
            if not (ch.scope_critique.strip() or ch.alternative_explanation.strip()):
                return False
            prop_item = props_list[pidx] if 0 <= pidx < len(props_list) else {}
            prop_known_cites = {
                str(eid)
                for eid in (
                    *prop_item.get("affected_entities", ()),
                    *prop_item.get("citations", ()),
                )
                if LOGICAL_ID_RE.fullmatch(str(eid)) and not str(eid).startswith(TOOL_OBSERVATION_PREFIX)
            }
            blue_novel_cites = {
                str(bc)
                for bc in ch.citations
                if LOGICAL_ID_RE.fullmatch(str(bc))
                and not str(bc).startswith(TOOL_OBSERVATION_PREFIX)
                and str(bc) not in prop_known_cites
            }
            return bool(blue_novel_cites)

        actionable_challenges = [
            (pidx, ch)
            for pidx, ch in sorted(blue_by_idx.items())
            if _is_actionable_blue_challenge(pidx, ch)
        ]
        if not actionable_challenges:
            self._finalize_area_settlement(state, handle, detail="no_actionable_blue_challenge")
            return
        if bounce_index >= self._settings.max_reanalysis_bounces:
            self._finalize_area_settlement(state, handle, detail="max_bounces_reached")
            return
        if current_digest in state.prior_digests:
            self._finalize_area_settlement(state, handle, detail="unchanged_proposition_digest")
            return
        if self._store.is_expired() or not self._budget.can_reserve_turn()[0]:
            self._finalize_area_settlement(state, handle, detail="deadline_or_budget_cutoff")
            return

        state.prior_digests.add(current_digest)
        next_bounce = bounce_index + 1
        raw_questions = [
            f"{ch.disposition.value}: {ch.scope_critique} ({ch.alternative_explanation})"
            for _, ch in actionable_challenges
        ]
        extra_scrub_markers = (
            team.team_id,
            team.lead.participant_id,
            team.outside_in.participant_id,
            team.inside_out.participant_id,
            team.blue.participant_id,
            self._manager_token.participant_id,
            *(
                out_item.actor_record.actor_id
                for out_item in state.origin_outcomes
                if out_item.actor_record is not None
            ),
            *(out_item.cell_id for out_item in state.origin_outcomes if out_item.cell_id is not None),
            *(out_item.lease.assignment_id for out_item in state.origin_outcomes),
        )
        sanitized_qs = sanitize_reanalysis_questions(
            raw_questions,
            scanner_blind=True,
            extra_markers=extra_scrub_markers,
        )
        target_entities = tuple(
            eid
            for eid in dict.fromkeys([
                *(
                    str(ae)
                    for p in props_list
                    for ae in p.get("affected_entities", ())
                ),
                *(
                    str(bc)
                    for _, ch in actionable_challenges
                    for bc in ch.citations
                ),
            ])
            if LOGICAL_ID_RE.fullmatch(eid) and not eid.startswith(TOOL_OBSERVATION_PREFIX)
        )
        first_p = props_list[0]
        f_cwe, f_pred = refine_club_proposition_cwe(
            None if first_p.get("cwe_id") is None else str(first_p["cwe_id"]),
            str(first_p["security_predicate"]),
            str(first_p["neutral_predicate"]),
            accepted_cwe_ids=self._accepted_cwe_ids,
        )
        primary_cid = claim_identity(
            normalize_entities(first_p["affected_entities"], self._enclosing_symbol),
            f_cwe,
            f_pred,
        )
        ticket = ReanalysisTicket.build(
            package_id=area.area_id,
            claim_id=primary_cid,
            bounce_index=next_bounce,
            trigger_reasons=(ReanalysisTriggerReason.BLUE_SCOPE_CRITIQUE,),
            missing_predicates=(),
            target_entities=target_entities,
            prior_evidence_digest=current_digest,
            sanitized_questions=sanitized_qs,
            scanner_blind=True,
        )
        state.bounce_index = next_bounce
        state.reanalysis_ticket = ticket
        handle.record_transition(
            "reanalysis_bounced",
            area.area_id,
            package_id=team.team_id,
            bounce_index=next_bounce,
            detail=f"triggers={','.join(r.value for r in ticket.trigger_reasons)}",
        )
        handle.submit_reanalysis(
            state,
            bounce_index=next_bounce,
            spool_payload=ticket.to_json(),
        )

    def _on_reanalysis_turn(self, state: _AreaChallengeState, handle: PipelineHandle) -> None:
        team = state.team
        area = state.area
        bounce_index = state.bounce_index
        ticket = state.reanalysis_ticket
        if ticket is None or self._store.is_expired() or not self._budget.can_reserve_turn()[0]:
            self._finalize_area_settlement(state, handle, detail="deadline_or_budget_cutoff")
            return

        prioritized_targets = tuple(
            eid
            for eid in dict.fromkeys([
                *(
                    str(ae)
                    for p in state.props_list
                    for ae in p.get("affected_entities", ())
                ),
                *ticket.target_entities,
            ])
            if LOGICAL_ID_RE.fullmatch(eid) and not eid.startswith(TOOL_OBSERVATION_PREFIX)
        )
        caller_ids, caller_edges = lookup_sast_blind_caller_entities(
            self._core,
            prioritized_targets,
            proposition_texts=tuple(str(p.get("neutral_predicate") or "") for p in state.props_list[:4]),
            cache=self._caller_entities_cache,
            lock=self._lock,
        )
        self._process_new_reanalysis_followups(
            state,
            ticket.pending_requests,
            seq_base=200 * bounce_index,
        )

        blue_cites = tuple(sorted({
            str(c)
            for ch in state.all_blue_challenges
            for c in ch.citations
            if LOGICAL_ID_RE.fullmatch(str(c)) and not str(c).startswith(TOOL_OBSERVATION_PREFIX)
        }))
        prop_cites = tuple(sorted({
            str(c)
            for p in state.props_list
            for c in (*p.get("affected_entities", ()), *p.get("citations", ()))
            if LOGICAL_ID_RE.fullmatch(str(c)) and not str(c).startswith(TOOL_OBSERVATION_PREFIX)
        }))
        extra_meta = lookup_sast_blind_entity_meta(
            self._core,
            (*caller_ids, *blue_cites),
            cache=self._entity_meta_cache,
            lock=self._lock,
        )
        extra_src_eids: list[str] = []
        extra_src_paths: list[str] = list(state.extra_source_paths)
        for m in extra_meta.values():
            mpath = m.get("path")
            if isinstance(mpath, str) and mpath:
                if mpath not in extra_src_paths:
                    extra_src_paths.append(mpath)
                resolved_board = resolve_followup_anchor(self._scope_for(state.area.area_id), mpath)
                if resolved_board is not None:
                    for beid in resolved_board.entity_ids:
                        if beid.startswith("asr:source_file:") and not beid.startswith(TOOL_OBSERVATION_PREFIX):
                            extra_src_eids.append(beid)

        widened_entities = tuple(sorted({
            *state.rec_extra_entities,
            *prop_cites,
            *blue_cites,
            *caller_ids,
            *extra_src_eids,
        }))
        widened_paths = tuple(sorted(set(extra_src_paths)))
        state.rec_extra_entities = widened_entities
        state.extra_source_paths = widened_paths

        reanalysis_outcomes: list[_AssignmentOutcome] = []
        reanalysis_outcome = self._execute_reconcile_with_rescue(
            team=team,
            area=area,
            logical_key=f"reconcile_reanalysis|{team.team_id}|{area.area_id}|b{bounce_index}{state.key_suffix}",
            phase_name=f"reconcile_reanalysis_b{bounce_index}",
            round_num=1 + bounce_index,
            task_input={
                "phase_name": f"reconcile_reanalysis_b{bounce_index}",
                "bounce_index": bounce_index,
                "area": _shown_area(area),
                "outside_in_observation": state.sealed_pair[0].to_dict(),
                "inside_out_observation": state.sealed_pair[1].to_dict(),
                "prior_propositions": state.props_list,
                "embedded_blue_challenges": [
                    {
                        "proposition_index": pidx,
                        "disposition": ch.disposition.value,
                        "scope_critique": ch.scope_critique,
                        "alternative_explanation": ch.alternative_explanation,
                        "citations": list(ch.citations),
                    }
                    for pidx, ch in sorted(state.latest_blue_by_idx.items())
                ],
                "reanalysis_ticket": {
                    "ticket_id": ticket.ticket_id,
                    "bounce_index": ticket.bounce_index,
                    "trigger_reasons": [r.value for r in ticket.trigger_reasons],
                    "target_entities": list(ticket.target_entities),
                    "sanitized_questions": list(ticket.sanitized_questions),
                },
                "caller_reachability": {
                    "caller_entities": list(caller_ids),
                    "caller_edges": caller_edges,
                },
                "followup_depth": state.followup_depth_used,
                "followup_results": list(state.followup_results),
            },
            extra_entities=widened_entities,
            extra_source_paths=widened_paths,
            lead_outcomes=reanalysis_outcomes,
        )
        state.origin_outcomes.extend(reanalysis_outcomes)

        if (
            not reanalysis_outcome.succeeded
            or reanalysis_outcome.payload is None
            or reanalysis_outcome.returned_before_cutoff
        ):
            self._finalize_area_settlement(state, handle, detail="reanalysis_failed_preserved_prior")
            return

        new_rec = dict(reanalysis_outcome.payload)
        rec_outcome_kind = str(new_rec["outcome"])
        raw_new_props = list(new_rec.get("propositions", ()))
        target_lifecycle = (
            AssignmentLifecycle.NO_CLAIM
            if rec_outcome_kind == "no_claim" and not raw_new_props
            else AssignmentLifecycle.SIGNED_OFF_FINAL
        )
        if reanalysis_outcome.lease.attempt_id is not None:
            self._store.finalize_assignment(
                team.lead,
                reanalysis_outcome.lease.assignment_id,
                reanalysis_outcome.lease.attempt_id,
                lifecycle=target_lifecycle,
                payload=new_rec,
            )
            self._timeline.record_cited_or_finished(
                detail_code=f"reconciliation_reanalysis.{rec_outcome_kind}",
                team_id=team.team_id,
                participant_id=team.lead.participant_id,
                role=Role.CLUB_TEAM_LEAD,
                assignment_id=reanalysis_outcome.lease.assignment_id,
                attempt_id=reanalysis_outcome.lease.attempt_id,
                area_id=area.area_id,
                evidence_refs=_extract_response_identities(new_rec),
                receipt_sha256=reanalysis_outcome.receipt_sha256,
                metadata={
                    "lifecycle": target_lifecycle.value,
                    "outcome": rec_outcome_kind,
                    "bounce_index": bounce_index,
                },
            )

        re_summary = str(new_rec.get("reconciliation_summary") or "").strip()
        if re_summary:
            state.narrative_summaries.append(re_summary)

        handle.record_transition(
            "reanalysis_completed",
            area.area_id,
            package_id=team.team_id,
            bounce_index=bounce_index,
            detail=rec_outcome_kind,
        )

        if rec_outcome_kind != "propositions_emitted" or not raw_new_props:
            self._name_missing_evidence(team, area, new_rec)
            self._keep_withdrawn(state, range(len(state.props_list)), new_rec)
            state.current_rec = {**new_rec, "propositions": []}
            state.props_list = []
            with self._lock:
                existing_doc = self._reconciliations_by_key.get((team.team_id, area.area_id))
                if existing_doc is not None and not state.part:
                    self._reconciliations_by_key[(team.team_id, area.area_id)] = {
                        **existing_doc,
                        "assignment_id": reanalysis_outcome.lease.assignment_id,
                        "attempt_id": reanalysis_outcome.lease.attempt_id,
                        "outcome": rec_outcome_kind,
                        "reconciliation_summary": new_rec["reconciliation_summary"],
                        "propositions": [],
                    }
            self._finalize_area_settlement(state, handle, detail="withdrawn_on_reanalysis")
            return

        new_props_list = self._refine_reconciliation_propositions(raw_new_props)
        new_rec = {**new_rec, "propositions": new_props_list}
        new_props_list = self._take_new_answer(state, new_rec, new_props_list)
        self._set_aside_unvetted(state)
        with self._lock:
            existing_doc = self._reconciliations_by_key.get((team.team_id, area.area_id))
            if existing_doc is not None and not state.part:
                self._reconciliations_by_key[(team.team_id, area.area_id)] = {
                    **existing_doc,
                    "assignment_id": reanalysis_outcome.lease.assignment_id,
                    "attempt_id": reanalysis_outcome.lease.attempt_id,
                    "outcome": rec_outcome_kind,
                    "reconciliation_summary": new_rec["reconciliation_summary"],
                    "propositions": new_props_list,
                }

        new_digest = self._compute_area_propositions_digest(state.props_list)
        if new_digest in state.prior_digests:
            self._finalize_area_settlement(state, handle, detail="unchanged_proposition_digest")
            return

        self._process_new_reanalysis_followups(
            state,
            new_rec.get("followup_requests", ()),
            seq_base=200 * bounce_index + 50,
        )

        if (
            bounce_index < self._settings.max_reanalysis_bounces
            and not self._store.is_expired()
            and self._budget.can_reserve_turn()[0]
        ):
            handle.submit_verify_refute(
                state,
                bounce_index=bounce_index,
                spool_payload={
                    "kind": "verify_refute",
                    "team_id": team.team_id,
                    "area_id": area.area_id,
                    "bounce_index": bounce_index,
                    "propositions_count": len(state.props_list),
                },
            )
            return

        self._finalize_area_settlement(state, handle, detail="max_bounces_reached")

    def _settle_pending_cross_team_inbox(
        self,
        *,
        message_ids: Sequence[str] | None = None,
    ) -> None:
        """Dispatch fast bounded SAST-blind answer turns per exact target area for pending cross-team questions."""
        if self._store.is_expired() or not self._budget.can_reserve_turn()[0]:
            return

        msg_filter = (
            frozenset(str(mid) for mid in message_ids if str(mid))
            if message_ids is not None
            else None
        )
        if msg_filter is not None and not msg_filter:
            return

        pending_states = {
            InboxDeliveryState.QUEUED.value,
            InboxDeliveryState.INCLUDED_IN_DISPATCHED_TURN.value,
        }
        raw_pending = [
            msg
            for msg in self._store.list_inbox_messages(inbox_kind=InboxKind.CROSS_TEAM)
            if msg.get("delivery_state") in pending_states
            and (msg_filter is None or str(msg.get("message_id")) in msg_filter)
        ]
        if not raw_pending:
            return

        claimed_msg_ids: list[str] = []
        pending: list[dict[str, Any]] = []
        with self._lock:
            for msg in raw_pending:
                mid = str(msg.get("message_id") or "")
                if mid and mid not in self._answering_message_ids:
                    self._answering_message_ids.add(mid)
                    claimed_msg_ids.append(mid)
                    pending.append(msg)
        if not claimed_msg_ids:
            return

        try:
            if self._store.is_expired() or not self._budget.can_reserve_turn()[0]:
                return

            team_by_id: dict[str, TeamRegistration] = {t.team_id: t for t in self._teams}
            area_by_id: dict[str, ComponentBoardItem] = {}
            for scope_item in self._scope.board_items:
                live = self._store.get_board_item(scope_item.area_id) or scope_item
                area_by_id[live.area_id] = live
            with self._lock:
                claimed_snapshot = [
                    (tid, list(claimed_items))
                    for tid, claimed_items in self._team_claimed_areas.items()
                ]
            for tid, claimed_items in claimed_snapshot:
                for c_item in claimed_items:
                    live_c = self._store.get_board_item(c_item.area_id) or c_item
                    if live_c.claimed_by_team is None and tid in team_by_id:
                        live_c = replace(live_c, claimed_by_team=tid)
                    area_by_id[live_c.area_id] = live_c

            grouped: dict[tuple[str, str], tuple[TeamRegistration, ComponentBoardItem, list[dict[str, Any]]]] = {}
            for msg in pending:
                raw_target_aid = str(msg.get("target_area_id") or "").strip()
                target_area = area_by_id.get(raw_target_aid)
                if target_area is None:
                    resolved = self._resolve_board_target_area(
                        raw_target_aid,
                        scope=self._scope,
                        sender_team_id=str(msg.get("sender_team_id") or ""),
                    )
                    if resolved is not None:
                        target_area = area_by_id.get(resolved.area_id, resolved)
                if target_area is None:
                    continue

                owner_tid = (
                    str(msg["recipient_team_id"])
                    if msg.get("recipient_team_id") in team_by_id
                    else (target_area.claimed_by_team if target_area.claimed_by_team in team_by_id else None)
                )
                if owner_tid is None:
                    continue
                responder_team = team_by_id[owner_tid]
                key = (responder_team.team_id, target_area.area_id)
                if key not in grouped:
                    grouped[key] = (responder_team, target_area, [])
                grouped[key][2].append(msg)

            if not grouped:
                return

            preferred_profile = (
                "astra"
                if "astra" in self._settings.models
                else ("default" if "default" in self._settings.models else None)
            )
            answer_model_cfg = (
                self._settings.models[preferred_profile]
                if preferred_profile is not None
                else self._settings.model_for_role(Role.CLUB_TEAM_LEAD)
            )

            ordered_groups = sorted(
                grouped.values(),
                key=lambda item: (item[0].team_index, item[1].area_id),
            )

            def _settle_one_group(
                group_item: tuple[TeamRegistration, ComponentBoardItem, list[dict[str, Any]]],
            ) -> None:
                responder_team, target_area, group_msgs = group_item
                if self._store.is_expired() or not self._budget.can_reserve_turn()[0]:
                    return
                queued_ids: list[str] = []
                stranded_dispatched: list[dict[str, Any]] = []
                for gmsg in group_msgs:
                    mid = str(gmsg["message_id"])
                    if gmsg.get("delivery_state") == InboxDeliveryState.QUEUED.value:
                        if (
                            gmsg.get("target_area_id") != target_area.area_id
                            or gmsg.get("recipient_participant_id") is None
                        ):
                            with contextlib.suppress(IntegrityError):
                                self._store.bind_cross_team_question_target(
                                    responder_team.lead,
                                    mid,
                                    target_area.area_id,
                                )
                        queued_ids.append(mid)
                    elif (
                        gmsg.get("delivery_state") == InboxDeliveryState.INCLUDED_IN_DISPATCHED_TURN.value
                        and gmsg.get("recipient_participant_id") == responder_team.lead.participant_id
                    ):
                        stranded_dispatched.append({
                            "message_id": mid,
                            "inbox_kind": str(gmsg["inbox_kind"]),
                            "delivery_state": InboxDeliveryState.INCLUDED_IN_DISPATCHED_TURN.value,
                            "target_area_id": target_area.area_id,
                            "subject": str(gmsg.get("subject") or ""),
                            "body": str(gmsg.get("body") or ""),
                            "citations": list(gmsg.get("allowed_citations") or ()),
                        })

                sealed_pair: tuple[SealedObservation, SealedObservation] | None = None
                target_reader_citations: tuple[str, ...] = ()
                if self._store.are_both_observations_sealed(responder_team.team_id, target_area.area_id):
                    with contextlib.suppress(IntegrityError):
                        sealed_pair = self._store.read_sealed_observations_for_collaboration(
                            responder_team.lead,
                            responder_team.team_id,
                            target_area.area_id,
                        )
                        target_reader_citations = tuple(sorted({
                            *sealed_pair[0].citations,
                            *sealed_pair[0].counterevidence_citations,
                            *sealed_pair[1].citations,
                            *sealed_pair[1].counterevidence_citations,
                        }))

                target_owned_msg_cites = self._target_area_owned_citations(
                    target_area,
                    (mc for gm in group_msgs for mc in (gm.get("citations") or ())),
                )
                cap = self._issue_capability(
                    target_area,
                    role=Role.CLUB_TEAM_LEAD,
                    round_num=0,
                    model_cfg=answer_model_cfg,
                    extra_entities=tuple(sorted({*target_reader_citations, *target_owned_msg_cites})),
                    max_turns_override=1,
                    max_queries_override=0,
                    tools_override=(),
                )
                delivered = (
                    self._store.deliver_turn_boundary_messages(
                        responder_team.lead,
                        cap,
                        target_area_id=target_area.area_id,
                        message_ids=queued_ids,
                    )
                    if queued_ids
                    else []
                )
                batch_msgs = [*delivered, *stranded_dispatched]
                if not batch_msgs:
                    return

                allowed_msg_citations: list[str] = []
                for msg in batch_msgs:
                    for mcit in msg.get("citations", ()):
                        mcit_s = str(mcit)
                        if LOGICAL_ID_RE.fullmatch(mcit_s) and not mcit_s.startswith(TOOL_OBSERVATION_PREFIX):
                            allowed_msg_citations.append(mcit_s)
                            self._store.record_collaborative_fact(
                                responder_team.lead,
                                team_id=responder_team.team_id,
                                area_id=target_area.area_id,
                                citation_id=mcit_s,
                                learned_from_message_id=str(msg["message_id"]),
                            )

                if self._store.is_expired() or not self._budget.can_reserve_turn()[0]:
                    return

                batch_ids = sorted(
                    canonical_digest({"body": m.get("body"), "citations": list(m.get("citations") or ())})
                    for m in batch_msgs
                )
                batch_digest = canonical_digest({"messages": batch_ids, "area_id": target_area.area_id})[:16]
                ans_task_input: dict[str, Any] = {
                    "phase_name": "answer_cross_team_inbox",
                    "area": _shown_area(target_area),
                    "delivered_inbox_messages": batch_msgs,
                    "followup_depth": 0,
                    "followup_results": [],
                }
                if sealed_pair is not None:
                    ans_task_input["outside_in_observation"] = sealed_pair[0].to_dict()
                    ans_task_input["inside_out_observation"] = sealed_pair[1].to_dict()

                target_span_entities = self._cached_area_source_spans(target_area)
                ans_extra_entities = tuple(sorted({
                    *target_reader_citations,
                    *allowed_msg_citations,
                    *target_span_entities,
                }))
                ans_pkg_id = f"inbox_answer:{target_area.area_id}:{batch_digest}"[:256]
                ans_pkg_sha = canonical_digest({
                    "area_id": target_area.area_id,
                    "messages": batch_ids,
                })
                ans_reader_obs = (
                    (sealed_pair[0].to_dict(), sealed_pair[1].to_dict())
                    if sealed_pair is not None
                    else ()
                )
                ans_expander = _make_reconciliation_expander(
                    self._schemas,
                    raw_core=self._core,
                    area_source_paths=target_area.source_paths,
                    area_graph_scopes=target_area.graph_scopes,
                    reader_observations=ans_reader_obs,
                    entity_meta_cache=self._entity_meta_cache,
                    meta_lock=self._lock,
                    precomputed_area_constructs=self._cached_area_constructs(target_area),
                    tool_free=True,
                )
                answer_rescue = (
                    preferred_profile == "astra"
                    and "default" in self._settings.models
                    and (
                        self._settings.models["default"].provider,
                        self._settings.models["default"].model,
                    ) != (answer_model_cfg.provider, answer_model_cfg.model)
                )
                primary_ans_outcome = self._execute_assignment(
                    token=responder_team.lead,
                    team_id=responder_team.team_id,
                    role=Role.CLUB_TEAM_LEAD,
                    persona="generalist",
                    area=target_area,
                    logical_key=f"inbox_answer|{responder_team.team_id}|{target_area.area_id}|{batch_digest}",
                    phase_name="answer_cross_team_inbox",
                    task=TASK_RECONCILE,
                    round_num=1,
                    task_input=ans_task_input,
                    output_schema=LEAD_RECONCILIATION_OUTPUT_SCHEMA,
                    expander=ans_expander,
                    extra_entities=ans_extra_entities,
                    package_id=ans_pkg_id,
                    package_sha256=ans_pkg_sha,
                    auto_finalize_lifecycle=AssignmentLifecycle.SIGNED_OFF_FINAL,
                    max_turns_override=1,
                    max_queries_override=0,
                    tools_override=(),
                    model_profile_override=preferred_profile,
                    reasoning_override="medium",
                    record_failure_gap=False,
                    rescue_follows=answer_rescue,
                )
                ans_outcome = primary_ans_outcome
                if (
                    (
                        not primary_ans_outcome.succeeded
                        or primary_ans_outcome.payload is None
                        or _is_reconcile_cyber_refusal(primary_ans_outcome.payload)
                    )
                    and answer_rescue
                    and not (
                        answer_model_cfg.provider == FALLBACK_PROVIDER
                        and (
                            primary_ans_outcome.refused
                            or _is_reconcile_cyber_refusal(primary_ans_outcome.payload)
                        )
                    )
                    and not self._store.is_expired()
                    and self._budget.can_reserve_turn()[0]
                ):
                    rescue_pkg_sha = canonical_digest({
                        "area_id": target_area.area_id,
                        "messages": batch_ids,
                        "rescue": "default",
                    })
                    ans_outcome = self._execute_assignment(
                        token=responder_team.lead,
                        team_id=responder_team.team_id,
                        role=Role.CLUB_TEAM_LEAD,
                        persona="generalist",
                        area=target_area,
                        logical_key=f"inbox_answer|{responder_team.team_id}|{target_area.area_id}|{batch_digest}|rescue:default",
                        phase_name="answer_cross_team_inbox_rescue",
                        task=TASK_RECONCILE,
                        round_num=1,
                        task_input=ans_task_input,
                        output_schema=LEAD_RECONCILIATION_OUTPUT_SCHEMA,
                        expander=ans_expander,
                        extra_entities=ans_extra_entities,
                        package_id=f"{ans_pkg_id}:rescue"[:256],
                        package_sha256=rescue_pkg_sha,
                        auto_finalize_lifecycle=AssignmentLifecycle.SIGNED_OFF_FINAL,
                        max_turns_override=1,
                        max_queries_override=0,
                        tools_override=(),
                        model_profile_override="default",
                        reasoning_override="medium",
                        rescue_for=primary_ans_outcome.cell_id,
                    )
                    if primary_ans_outcome.failure_gap is not None:
                        ans_rescued = (
                            ans_outcome.succeeded
                            and ans_outcome.payload is not None
                            and not ans_outcome.returned_before_cutoff
                            and not _is_reconcile_cyber_refusal(ans_outcome.payload)
                        )
                        if ans_rescued:
                            self._add_gap(producer_gap(
                                primary_ans_outcome.failure_gap["code"],
                                primary_ans_outcome.failure_gap["reason"],
                                unit_id=primary_ans_outcome.failure_gap["unit_id"],
                                scope_id=primary_ans_outcome.failure_gap["scope_id"],
                                retryable=False,
                            ))
                        else:
                            self._add_gap(primary_ans_outcome.failure_gap)
                elif primary_ans_outcome.failure_gap is not None:
                    self._add_gap(primary_ans_outcome.failure_gap)

                if (
                    ans_outcome.succeeded
                    and ans_outcome.payload is not None
                    and not ans_outcome.returned_before_cutoff
                    and not self._store.is_expired()
                ):
                    ans_summary = str(ans_outcome.payload.get("reconciliation_summary") or "").strip()
                    payload_cites = tuple(
                        c
                        for c in _extract_response_identities(ans_outcome.payload)
                        if LOGICAL_ID_RE.fullmatch(c) and not c.startswith(TOOL_OBSERVATION_PREFIX)
                    )
                    default_target_cites = tuple(
                        eid
                        for eid in target_area.entity_ids[:4]
                        if LOGICAL_ID_RE.fullmatch(eid) and not eid.startswith(TOOL_OBSERVATION_PREFIX)
                    )
                    ans_cites = payload_cites or tuple(dict.fromkeys(allowed_msg_citations)) or default_target_cites
                    for msg in batch_msgs:
                        with contextlib.suppress(IntegrityError):
                            self._store.record_message_answered(
                                responder_team.lead,
                                str(msg["message_id"]),
                                answer_body=ans_summary,
                                answer_citations=ans_cites,
                            )
            if len(ordered_groups) <= 1:
                for grp in ordered_groups:
                    _settle_one_group(grp)
            elif self._helper_pool is not None:
                futs = [self._helper_pool.submit(_settle_one_group, grp) for grp in ordered_groups]
                for fut in futs:
                    fut.result()
            else:
                with PublicationThreadPoolExecutor(
                    max_workers=min(len(ordered_groups), max(1, len(self._teams))),
                    thread_name_prefix="irc-inbox",
                ) as inbox_pool:
                    futs = [inbox_pool.submit(_settle_one_group, grp) for grp in ordered_groups]
                    for fut in futs:
                        fut.result()
        finally:
            with self._lock:
                self._answering_message_ids.difference_update(claimed_msg_ids)

    def _deadline_reason(self) -> str:
        if self._store.stage_stall_seconds and not self._store.total_limit_reached():
            return f"nothing finished in the club for {self._store.stage_stall_seconds} seconds"
        return "club deadline reached"

    def _work_record(self, board: Sequence[Mapping[str, Any]], *, deadline_expired: bool) -> dict[str, Any]:
        """Account for every board area as closed, started but not closed, or never started."""
        budget = self._budget.exhausted_budget()
        with self._lock:
            limit_reached = self._area_limit_reached()
            failures = dict(self._area_failures)
        reason = (
            self._deadline_reason() if deadline_expired
            else f"club budget {budget} used up" if budget
            else "configured area count reached" if limit_reached
            else "the club ended before the area was finished"
        )
        by_state: dict[str, list[str]] = {}
        for entry in board:
            by_state.setdefault(str(entry["state"]), []).append(str(entry["area_id"]))
        done = by_state.pop(AreaState.CLOSED.value, [])
        waiting = by_state.pop(AreaState.AVAILABLE.value, [])
        return account(
            "independent_review_club",
            [str(entry["area_id"]) for entry in board],
            done=done,
            failed={area_id: failures.get(area_id, reason) for ids in by_state.values() for area_id in ids},
            waiting={area_id: reason for area_id in waiting},
        )

    def run(self) -> ClubRunResult:
        """Execute cooperating discovery, challenge, and bounded re-analysis pools over the SAST-blind board."""
        try:
            if self._scope.board_items and not self._store.is_expired():
                self._spool = AtomicMaildirSpool(
                    self._attempt_root / "handoff_spool",
                    stages=("analysis", "judging", "settled"),
                    fsync=False,
                )
                worker_count = len(self._teams)
                workers: dict[str, Any] = {"analysis_workers": worker_count, "judging_workers": worker_count}
                helpers: PublicationThreadPoolExecutor
                if self._settings.teams == AUTO:
                    workers = {"slots": model_slots, "more_discovery": self._next_team_turn}
                    helpers = CapacityExecutor(thread_name_prefix="irc-helper")
                else:
                    helpers = PublicationThreadPoolExecutor(
                        max_workers=max(4, worker_count * 2), thread_name_prefix="irc-helper",
                    )
                pipeline = CooperatingStagePipeline(
                    **workers,
                    on_discovery=self._on_discovery_turn,
                    on_verify_refute=self._on_verify_refute_turn,
                    on_reanalysis=self._on_reanalysis_turn,
                    spool=self._spool,
                    name_prefix="irc-coop",
                )
                self._pipeline = pipeline
                initial_turns = [
                    _TeamDiscoveryTurn(team=team, iteration=0)
                    for team in self._teams
                ]
                with helpers as helper_pool:
                    self._helper_pool = helper_pool
                    try:
                        self._stage_transitions = pipeline.run(
                            initial_turns,
                            spool_serializer=lambda turn: {
                                "kind": "discovery",
                                "team_id": turn.team.team_id,
                                "iteration": turn.iteration,
                            },
                        )
                        self._settle_pending_cross_team_inbox()
                    finally:
                        self._helper_pool = None
            for area_id in self._outages.finish(
                    stalled=bool(self._settings.stage_stall_seconds and self._store.is_expired()
                                 and not self._store.total_limit_reached()),
                    never_asked=[entry["area_id"] for entry in self._store.list_board() if entry["uncovered"]]):
                self._add_gap(producer_gap(
                    GapCode.OUTPUT_MISSING, not_checked(self._unit_id), unit_id=self._unit_id, scope_id=area_id,
                    retryable=True,
                ))

            summary = self._store.close_session()
            for uncov_area_id in summary.get("uncovered_area_ids", ()):
                self._add_gap(producer_gap(
                    GapCode.PRODUCER_REPORTED_GAP,
                    f"component board area {uncov_area_id} remained uncovered at club session close",
                    unit_id=self._unit_id,
                    scope_id=str(uncov_area_id),
                    retryable=False,
                ))

            final_board_entries = self._store.list_board()
            work = self._work_record(final_board_entries, deadline_expired=bool(summary["deadline_expired"]))
            unfinished = unfinished_gap(work)
            if unfinished is not None:
                self._add_gap(producer_gap(
                    GapCode.TRUNCATED,
                    unfinished,
                    unit_id=self._unit_id,
                    scope_id="component_board",
                    retryable=False,
                ))
            for entry in work["unfinished"]:
                if entry["state"] == "failed":
                    self._add_gap(producer_gap(
                        GapCode.PRODUCER_REPORTED_GAP,
                        f"component board area {entry['id']} was started but not finished: {entry['reason']}",
                        unit_id=self._unit_id,
                        scope_id=str(entry["id"]),
                        retryable=False,
                    ))
            sealed_obs = tuple(
                sorted(
                    self._store.list_sealed_observations(),
                    key=lambda obs: (obs.area_id, obs.direction.value, obs.observation_id),
                )
            )

            sorted_raw_props = sorted(
                self._propositions,
                key=lambda p: (p.area_id, p.claim_id, p.proposition_id),
            )
            # Every record is counted, also that of a copy that the deduplication drops.
            issue_records = {
                prop.proposition_id: self._issue_records[prop.proposition_id]
                for prop in sorted_raw_props if self._issue_gate is not None
            }
            ordered_props = deduplicate_verifier_propositions(
                sorted_raw_props,
                accepted_cwe_ids=self._accepted_cwe_ids,
                order={found: COPY_ORDER[record.outcome] for found, record in issue_records.items()},
            )
            propositions_deduplicated = max(0, len(sorted_raw_props) - len(ordered_props))
            unrated = self._check_ratings([
                (prop.area_id, issue_records[prop.proposition_id].rating) for prop in sorted_raw_props
            ]) if self._check_ratings is not None else None
            if unrated is not None:
                self._add_gap(producer_gap(
                    GapCode.PRODUCER_REPORTED_GAP, unrated, unit_id=self._unit_id, scope_id=SCORING_STAGE, retryable=False,
                ))
            scoring = budget_end(
                SCORING_STAGE,
                {found: record.rating.missing_because for found, record in issue_records.items()},
                ends=("budget", "stopped"),
            )
            if scoring is not None:
                self._add_gap(producer_gap(
                    GapCode.TRUNCATED, unfinished_gap(scoring), unit_id=self._unit_id, scope_id=SCORING_STAGE,
                    retryable=False,
                ))

            followup_counts = {res.value: 0 for res in FollowupResolution}
            for frec in self._followups:
                followup_counts[frec.resolution.value] += 1

            blue_counts = {disp.value: int(self._blue_dispositions.get(disp.value, 0)) for disp in BlueChallengeDisposition}
            failures_all = {layer.value: 0 for layer in FailureLayer}
            for k, v in summary["failures_by_layer"].items():
                failures_all[str(k)] = int(v)
            none_cnt = sum(
                1
                for att in self._store.list_assignment_attempts()
                if att.get("failure_layer") == FailureLayer.NONE.value
            )
            failures_all[FailureLayer.NONE.value] = none_cnt

            peak_observed = max(
                int(summary["max_concurrent_inflight_observed"]),
                self._budget.peak_inflight_calls,
            )
            if self._settings.max_concurrent_inflight_calls != AUTO:
                peak_observed = min(peak_observed, self._settings.max_concurrent_inflight_calls)
            elif (dispatched := snapshot()) and dispatched["peak_calls"]:
                # The club's own count includes calls that were still waiting for the dispatcher.
                peak_observed = min(peak_observed, dispatched["peak_calls"])

            accounting = ClubCohortAccounting(
                run_id=self._run_id,
                attempt_id=self._attempt_id,
                target_snapshot=self._scope.target_snapshot,
                manifest_sha256=self._scope.manifest_sha256,
                read_view_sha256=self._scope.read_view_sha256,
                cohort=COHORT_ID,
                sast_blind=True,
                leaked_sast_fields=self._scope.leaked_sast_fields,
                teams_configured=len(self._teams),
                logical_participants_total=self._settings.participants_for(len(self._teams)),
                max_concurrent_inflight_observed=peak_observed,
                club_deadline_seconds=self._settings.club_deadline_seconds,
                stage_stall_seconds=self._settings.stage_stall_seconds,
                club_elapsed_ms=int(summary["club_elapsed_ms"]),
                deadline_expired=bool(summary["deadline_expired"]),
                eligible_components_total=int(summary["eligible_components_total"]),
                untagged_first_party_components_total=int(summary["untagged_first_party_components_total"]),
                withheld_non_blind_components=len(self._scope.withheld_items),
                areas_available=len(final_board_entries),
                areas_claimed=int(summary["areas_claimed"]),
                areas_closed=int(summary["areas_closed"]),
                areas_uncovered=int(summary["areas_uncovered"]),
                area_claim_collisions=int(summary["area_claim_collisions"]),
                assignments_by_lifecycle=summary["assignments_by_lifecycle"],
                failures_by_layer=failures_all,
                deduplicated_resubmissions=int(summary["deduplicated_resubmissions"]),
                expired_post_deadline_skips=int(summary["expired_post_deadline_skips"]),
                no_claim_teams=int(summary["no_claim_teams"]),
                sealed_outside_in_count=int(summary["sealed_outside_in_count"]),
                sealed_inside_out_count=int(summary["sealed_inside_out_count"]),
                independent_facts_count=int(summary["independent_facts_count"]),
                collaborative_facts_count=int(summary["collaborative_facts_count"]),
                team_inbox_counts=summary["team_inbox_counts"],
                cross_team_inbox_counts=summary["cross_team_inbox_counts"],
                recipient_access_denials=int(summary["recipient_access_denials"]),
                propositions_emitted=self._propositions_emitted,
                propositions_deduplicated=propositions_deduplicated,
                propositions_set_aside=dict(sorted(Counter(
                    record.outcome.value for record in issue_records.values() if not record.goes_on).items())),
                propositions_withdrawn=sum(
                    len(doc.get("withdrawn_propositions", ())) for doc in self._reconciliations_by_key.values()),
                propositions_disputed_by_blue=self._propositions_disputed_by_blue,
                blue_dispositions=blue_counts,
                zero_proposition_blue_skips=self._zero_proposition_blue_skips,
                lead_blue_disagreements_preserved=self._lead_blue_disagreements_preserved,
                autonomous_followups_by_resolution=followup_counts,
                verifier_handoffs_emitted=len(ordered_props),
                verifier_handoff_places=count_places((prop.proposition_id, prop.same_place_as) for prop in ordered_props),
                missing_sources_by_kind=dict(self._scope.missing_sources_by_kind),
                areas_unfinished=int(work["failed"]) + int(work["waiting"]),
                areas_over_limit=len(self._scope.omitted_areas) - self._scope.areas_repeated_over_limit,
                areas_repeated_over_limit=self._scope.areas_repeated_over_limit,
                work_complete=bool(work["complete"]),
            )

            board_doc = {
                **self._scope.to_dict(),
                "board_items": final_board_entries,
                "cross_team_collaborations": self._store.list_cross_team_collaborations(),
                "areas_available": len(final_board_entries),
                "areas_claimed": int(summary["areas_claimed"]),
                "areas_closed": int(summary["areas_closed"]),
                "areas_uncovered": int(summary["areas_uncovered"]),
                "uncovered_area_ids": list(summary["uncovered_area_ids"]),
                "work_accounting": work,
            }
            metrics_doc = self._budget.to_metrics_document(
                run_id=self._run_id,
                attempt_id=self._attempt_id,
                target_snapshot=self._scope.target_snapshot,
                manifest_sha256=self._scope.manifest_sha256,
                settings=self._settings,
                teams=len(self._teams),
                propositions_deduplicated=propositions_deduplicated,
            )
            timeline_doc = self._timeline.to_document(
                self._run_id,
                self._attempt_id,
                self._scope.target_snapshot,
                self._scope.manifest_sha256,
            )
            ordered_reconciliations = tuple(
                sorted(
                    self._reconciliations_by_key.values(),
                    key=lambda doc: (
                        str(doc["area_id"]),
                        str(doc["team_id"]),
                        str(doc["reconciliation_id"]),
                    ),
                )
            )
            ordered_challenges = tuple(
                sorted(
                    self._blue_challenges,
                    key=lambda ch: (ch.area_id, ch.proposition_id, ch.challenge_id),
                )
            )
            ordered_followups = tuple(
                sorted(
                    self._followups,
                    key=lambda f: (f.origin_area_id, f.followup_id),
                )
            )
            ordered_gaps = tuple(sorted(self._gaps, key=lambda g: str(g["gap_id"])))

            return ClubRunResult(
                run_id=self._run_id,
                attempt_id=self._attempt_id,
                target_snapshot=self._scope.target_snapshot,
                manifest_sha256=self._scope.manifest_sha256,
                read_view_sha256=self._scope.read_view_sha256,
                board_document=board_doc,
                sealed_observations=sealed_obs,
                reconciliations=ordered_reconciliations,
                blue_challenges=ordered_challenges,
                followup_records=ordered_followups,
                verifier_propositions=ordered_props,
                accounting=accounting,
                metrics_document=metrics_doc,
                timeline_document=timeline_doc,
                producer_gaps=ordered_gaps,
                stage_transitions=self._stage_transitions,
                issue_decisions=None if self._issue_gate is None else {
                    prop.proposition_id: decision(issue_records[prop.proposition_id]) for prop in ordered_props},
            )
        finally:
            try:
                if self._owns_store:
                    self._store.close()
            finally:
                _shutdown_copilot_worker_pool()


__all__ = [
    "CLUB_SCHEMA_DIRECTORY",
    "CLUB_VALIDATOR_VERSION",
    "ClubBudgetAndMetrics",
    "ClubManager",
    "ClubRunResult",
    "ClubSchemaSet",
    "audit_sast_blind_read_view",
    "build_area_read_view",
    "build_inline_binary_dissection_context",
    "build_inline_contract_excerpts",
    "build_inline_doc_drift_context",
    "build_inline_module_excerpts",
    "build_inline_owasp_gaps_context",
    "lookup_sast_blind_area_constructs",
    "lookup_sast_blind_area_source_spans",
    "lookup_sast_blind_caller_entities",
    "lookup_sast_blind_dfd_peer_entities",
    "shutdown_copilot_worker_pool",
]
