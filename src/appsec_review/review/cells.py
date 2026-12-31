"""Bounded, application-mediated review cell executor (design R1, R2).

A cell is one role's bounded question about one package. The model is granted no tools: every
turn it returns exactly one closed object, either

    {"action": "retrieve", "requests": [{"tool": ..., "parameters": {...}}, ...]}
    {"action": "final", "result": {...}}

(transports also carry `"schema": TURN_SCHEMA`). The application authorizes each request against
the cell's `CellCapability`, runs it in-process on `RetrievalCore`, and returns bounded rows with
their identities in the next turn. A final result may cite only identities from this cell's own
retrieval transcript or its package.

Every attempt writes one receipt, atomically, at `<receipts_root>/<cell_id>/attempt-<n>.json`. It
holds request, transcript, and response hashes, never raw prompts or retrieved text. Ordinary
failures end in exactly one terminal `CellStatus` with a typed gap; only a framework-integrity
failure raises.
"""
from __future__ import annotations

from contextlib import nullcontext
from copy import deepcopy
from dataclasses import asdict, dataclass, field, replace
import itertools
import json
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import time
import traceback
from typing import Any, Callable, Iterator, Mapping, Sequence

from appsec_review import private_index
from appsec_review.guidance.cards import REPORTED_ISSUE_TASKS, REVIEWER_DIRECTORY, GrantPopulationLookup
from appsec_review.inference import ModelOutputError, ModelResult, ReviewModelRequest, worker_scope
from appsec_review.inference.cyber_filter import is_cyber_refusal_exception, is_json_embedded_cyber_refusal
from appsec_review.inference.errors import (
    CopilotRoutingError, ExecutionLimit, FailureCategory, ModelTokenCapExceeded, ProviderError, failure_category,
    is_provider_outage, is_system_fault, shows_machine_fault,
)
from appsec_review.inference.execution import CallAccounting, CallContext, Execution, RetryPolicy
from appsec_review.inference.recording import answer_rejected, conversation_ended, conversation_started
from appsec_review.inference.refusal_fallback import unanswered_refusal, with_refusals
from appsec_review.inference.response_remediation import (
    emit_remediation_exhausted,
    emit_remediation_started,
    emit_remediation_succeeded,
    extract_output_fault_diagnostics,
    is_remediable_output_failure,
    resolve_response_remediation_attempts,
)
from appsec_review.inference.usage import Usage
from appsec_review.machine_faults import raise_machine_fault
from appsec_review.runtime import execution_safety as safety
from appsec_review.retrieval.by_name import lookup
from appsec_review.retrieval._query_work import CursorError, RequestError
from appsec_review.retrieval.core import _CALLER, RetrievalGap, RetrievalIntegrityError, retrieval_caller
from appsec_review.graph.contract import GRAPH_INDEX, QUERY_CODE_GRAPH
from appsec_review.retrieval import short_rows
from appsec_review.retrieval.neighborhood import QUERY_CODEQL_NEIGHBORHOOD
from appsec_review.retrieval.short_rows import SHORT_MODES
from appsec_review.review.asked_source import places_read
from appsec_review.review.capability import (
    EXPAND_SCHEMA, EXPAND_TOOL, GRAPH_ROW_KINDS, LOCATOR_TOOLS, READ_SOURCE_TOOL, TOOL_OBSERVATION_PREFIX,
    AuthorityDenied, CellCapability, TOOL_SCHEMAS, normalize_request,
)
from appsec_review.review.cell_retrieval import (
    adapt_graph_request, corrected_shape, expand_plan, related_identities, sanitize_retrieval_response,
)
from appsec_review.review import hunter_activity
from appsec_review.review.cell_outcome import CellBudgetExceeded, CellNotLaunched, CellOutcome
from appsec_review.review.compact import add_answers
from appsec_review.review.fact_summary import summarize_fact
from appsec_review.review.identity import make_id, sha256_hex
from appsec_review.review.labels import LABEL, LabelTable
from appsec_review.review.package_view import (
    PROTOCOL, context_lines_of, context_page, context_record, is_context_group, page_of_rows,
)
from appsec_review.review.tool_paths import bounded_evidence_rows
from appsec_review.review.models import (
    CellRecord, CellStatus, Gap, GapClass, IntegrityError, Lane, Role,
)
from appsec_review.storage import atomic_json, file_sha256

TURN_SCHEMA = "appsec-review/worker-turn/1"
RECEIPT_SCHEMA = "appsec-review/cell-attempt-receipt/1"
_SUPERSEDED_FIELDS = ("turn", "request_sha256", "usage_source", "usage_unavailable_reason", "input_tokens",
                      "output_tokens", "cache_tokens", "cache_write_tokens", "execution", "refusal_fallback")
EXECUTOR_VERSION = "review-cell-executor/5"
MIN_REQUESTS_PER_TURN = 1
MAX_REQUESTS_PER_TURN = 32
DEFAULT_MAX_WINDOW_LINES = 240
MAX_REPAIR_ERRORS = 20
MAX_IDENTICAL_DENIALS = 2        # the second identical denial in a cell ends it (review-protocol-v2.md section 5.5)
_BYTES_PER_TOKEN_ESTIMATE = 4
_SAFE_TRANSCRIPT_HEADROOM_RATIO = 0.60
_HARD_TRANSCRIPT_HEADROOM_RATIO = 0.80
_TRANSCRIPT_ENVELOPE_OVERHEAD_BYTES = 256
_TRANSCRIPT_STUB_RESERVE_BYTES = 256
LARGE_CONTEXT_MIN_INPUT_TOKENS = 128_000
DEFAULT_LARGE_CONTEXT_TRANSCRIPT_BYTES = 256 * 1024
GREEDY_DISCOVERY_TOOLS = frozenset({"expand", "find", "search"})
GREEDY_TOOL_MAX_RESPONSE_BYTES = 20 * 1024
DEFAULT_BATCH_TOOL_MAX_RESPONSE_BYTES = 32 * 1024
SPECIALIST_FAIR_SHARE_RESERVE_BYTES = 16 * 1024
MAX_ECHOED_COVERAGE_GAPS = 6
MAX_ECHOED_COVERAGE_GAP_CHARS = 200
SPECIALIST_HIGH_SIGNAL_TOOLS = frozenset({
    "query_owasp_gaps",
    "query_sca_reachability",
    "query_debug_symbols",
    "query_input_routes",
    "query_doc_drift",
    "query_build_security",
    "query_cpg_slice",
    "query_call_paths",
    "query_guard_dominators",
    "query_threat_boundaries",
    "query_artifacts",
    "query_codeql",
    "read_excerpt",
    READ_SOURCE_TOOL,
})
_UNTRUSTED_SNIPPET_KEYS = frozenset({
    "text", "excerpt", "code", "line_text", "raw_line", "decompiled_pseudo_c",
    "pseudo_c", "asm", "disassembly", "untrusted_comment",
})
_ANCHOR_IDENTITY_KEYS = frozenset({
    "identity", "ref", "entity_id", "logical_id", "source_identity", "ast_identity",
    "symbol_identity", "subject_identity", "artifact_identity", "component_identity",
    "observation_identity", "source_id", "target_id", "producing_build_action",
    "graph_identity", "symbol", "callee_identity", "caller_identity", "function_identity",
})
_PRESERVED_ROW_KEYS = _ANCHOR_IDENTITY_KEYS | frozenset({
    "kind", "index", "shard_id", "name", "label", "location", "record_type",
})
TRANSCRIPT_BUDGET_NOTE = "transcript_budget_reached: submit final answer using collected evidence"
TRANSCRIPT_ROOM_NOTE = ("no room was left in this turn; list pages you have read are shortened before the next answers, "
                        "so ask again if you still need this")
PAGING_RULE = (
    "A list has been read to its end only when its answer says list_complete: true. Until then copy next_cursor into "
    "cursor (or next_offset into offset, or send one request of continue_with as it stands) with the same tool and "
    "filters. The application fills each page with as many rows as fit; no row is repeated or skipped. Rows given as "
    "one line are explained by columns; expand with the label of such a line gives the full row, once per line without "
    "using a query. totals counts the rows of the whole list by depth: nearest first, so decide from it whether you "
    "need the rest. A continuation uses no query either, and a turn of only continuations and such expands uses no "
    "turn, so read on for as long as the list matters to your answer. After the last query or turn continuations_only "
    "is true: then send only those, or answer. list_complete: false without any "
    "continuation means that the tool itself stopped: narrow the request, or name the gap. list_complete: true together "
    "with truncated: true means that every call site within the depth you asked for was listed and deeper ones exist. "
    "withheld_out_of_scope counts rows of that page about code outside your package.")
# These tools list every row within the depth asked for. Without a cursor, their ``truncated`` only says that the
# call graph goes on below that depth.
_DEPTH_BOUNDED_TOOLS = frozenset({QUERY_CODE_GRAPH, QUERY_CODEQL_NEIGHBORHOOD})
# These answer with rows that have a place. One in a file the package names is about code the cell reviews.
_PLACE_ROW_TOOLS = frozenset({"find", "search", "query_codeql", "query_observations", "query_input_routes",
                              READ_SOURCE_TOOL})
_CURSOR_RESERVE_BYTES = 704  # A cursor names the last row it showed, about 320 bytes; the rest is for row labels.
_CONTINUE_RESERVE_BYTES = 640
# What a page of one-line rows holds besides its rows: the envelope, its gaps, the totals, the columns and the cursor.
_LIST_ENVELOPE_BYTES = 4096
_ROW_LABEL_BYTES = len('"label": "Q12345", ')
# How to get the part of a row that an answer had to leave out.
_ROW_WHOLE_NEXT = "send the same request again as the only request of your next turn: this row then comes whole"
_ROW_NOT_WHOLE = ("this conversation has no room for the whole row: the part left out is unread, so do not treat it as "
                  "absent")
_LOGICAL_ID = re.compile(r"^asr:[a-z][a-z0-9_]*:[0-9a-f]{64}$")
_SUMMARIZED_KINDS = frozenset({"sink_site", "range_fact", "guard_fact", "call_site", "entry_point", "dataflow_path",
                               "flow_summary"})
_ATTEMPT_FILE = re.compile(r"^attempt-([1-9][0-9]{0,5})\.json$")
# Response fields that vary with wall-clock time; they never enter a receipt hash.
_VOLATILE_RESPONSE_FIELDS = frozenset({"duration_ms"})

Infer = Callable[..., ModelResult]
ValidateFinal = Callable[[Mapping[str, Any]], Sequence[str]]


@dataclass(frozen=True, slots=True)
class CellSpec:
    """Everything semantic about one cell. Capacity settings (workers, teams, pools) are absent."""

    manifest_sha256: str
    lane: Lane
    package_id: str
    package_sha256: str
    claim_id: str | None
    role: Role
    persona: str                         # "" when the cell has no persona
    stack_profile: str
    strategy: str | None
    task: str
    task_input: Mapping[str, Any]
    round: int
    round_delta_sha256: str | None
    evidence_set: tuple[str, ...]        # package-supplied identities the cell may cite
    guidance_bundle_sha256: str
    guidance_text: str
    provider: str
    model: str
    reasoning: str
    max_input_tokens: int
    max_output_tokens: int
    timeout_seconds: int
    output_schema: str
    validator_version: str
    # When set, replaces the whole-manifest and package identities in the fingerprint with the
    # hash of the accepted shards and package content this cell can read (selective invalidation).
    reuse_basis: str | None = None
    # The cell's model-facing package view (``review.package_view.PackageView``). It is already part of
    # ``task_input`` (hashed into the fingerprint); the view object supplies the label table and the files.
    view: Any = field(default=None, compare=False, repr=False)
    # Expands the compact answer into the role\'s result document (``review.compact``); ``None`` accepts a
    # final result as is. Not part of the fingerprint: the output schema and validator version are.
    expand: Any = field(default=None, compare=False, repr=False)
    # Observed grant and bundle selection, for receipts only (not a request or fingerprint input).
    admission: Mapping[str, Any] | None = field(default=None, compare=False, repr=False)

    def uses_reviewer_directory(self, capability: CellCapability) -> bool:
        return (self.lane == Lane.LEAD and bool(self.claim_id) and not capability.scanner_blind
                and (self.role, self.task) in REPORTED_ISSUE_TASKS)

    def task_identity(self, task_input: Mapping[str, Any], capability: CellCapability) -> dict[str, Any]:
        identity = {"id": self.task, "input_sha256": sha256_hex(task_input)}
        if self.uses_reviewer_directory(capability):
            identity["reviewer_directory"] = REVIEWER_DIRECTORY
            identity["directory_view_sha256"] = capability.read_view_sha256 or capability.manifest_sha256
        return identity


def cell_fingerprint(spec: CellSpec, capability: CellCapability) -> str:
    """The `cell/v1` identity. Retry and concurrency settings are deliberately not inputs."""
    semantic = capability.semantic_body()
    inputs: dict[str, Any] = ({"run_input_manifest": spec.manifest_sha256,
                               "package": {"id": spec.package_id, "sha256": spec.package_sha256}}
                              if spec.reuse_basis is None else {"reuse_basis": spec.reuse_basis})
    return make_id("cell", 1, {
        "schema": "cell/v1",
        **inputs,
        "lane": Lane(spec.lane).value,
        "claim": spec.claim_id,
        "role": Role(spec.role).value,
        "persona": spec.persona,
        "stack_profile": spec.stack_profile,
        "strategy": spec.strategy,
        "task": spec.task_identity(_plain(spec.task_input), capability),
        "round": spec.round,
        "round_delta": spec.round_delta_sha256,
        "readable_evidence_set": sorted(set(spec.evidence_set)),
        "guidance_bundle": spec.guidance_bundle_sha256,
        "model": {"provider": spec.provider, "model": spec.model, "reasoning": spec.reasoning},
        "tool_capabilities": {key: semantic[key] for key in ("tools", "indexes", "entities",
                                                              "entity_prefixes", "graph_scopes", "read_view_sha256")
                              if key in semantic},
        "budgets": {**{key: semantic[key] for key in ("max_queries", "max_turns", "page_size",
                                                       "max_depth", "max_result_bytes")},
                    "max_input_tokens": spec.max_input_tokens,
                    "max_output_tokens": spec.max_output_tokens,
                    "timeout_seconds": spec.timeout_seconds},
        "output_schema": spec.output_schema,
        "validator_version": {"executor": EXECUTOR_VERSION, "result": spec.validator_version},
    })


@dataclass(slots=True)
class _Attempt:
    number: int
    status: CellStatus = CellStatus.SUCCEEDED
    gap_class: GapClass | None = None
    reason: str = ""
    result: Mapping[str, Any] | None = None
    repair_errors: tuple[str, ...] = ()
    turns: list[dict[str, Any]] = field(default_factory=list)
    superseded_turns: list[dict[str, Any]] = field(default_factory=list)   # asked again in place, but paid for
    gaps: list[Gap] = field(default_factory=list)
    security_events: list[dict[str, Any]] = field(default_factory=list)
    seen: set[str] = field(default_factory=set)
    queries: int = 0
    denials: int = 0
    denied: dict[tuple[str, str], int] = field(default_factory=dict)
    repeated: str | None = None
    compact: Mapping[str, Any] | None = None
    verifier_metrics: Mapping[str, int | bool] | None = None
    feedback: list[str] = field(default_factory=list)
    labels: LabelTable = field(default_factory=lambda: LabelTable({}))
    input_tokens: int | None = 0
    output_tokens: int | None = 0
    retry_error: BaseException | FailureCategory = FailureCategory.SCHEMA
    previous_receipt: dict[str, Any] | None = None
    reasoning: str | None = None
    effective_model: str | None = None
    refusal_fallback: dict[str, Any] | None = None
    failure_code: str | None = None
    seen_coverage_gaps: set[str] = field(default_factory=set)
    remediation_exhausted: bool = False
    no_answer: bool = False
    first_answer: _FirstAnswer | None = None
    # Places at which an answered list goes on, with the list's name. Reading on from one is free once, so paging is
    # bounded by the list and not by the query and turn caps.
    open_pages: dict[str, str] = field(default_factory=dict)
    used_pages: set[str] = field(default_factory=set)
    short_rows: set[str] = field(default_factory=set)   # rows shown as one line whose full row was not asked for yet
    free_turns: int = 0
    paging_closed: bool = False

    def end(self, status: CellStatus, gap_class: GapClass, reason: str) -> None:
        self.status, self.gap_class, self.reason = status, gap_class, reason[:256]
        if status is CellStatus.INVALID:
            answer_rejected()

    def keep_first_answer(self) -> None:
        """A failed follow-up about left-out leads never costs the cell the valid answer it already had."""
        if (self.first_answer is None or self.status is CellStatus.SUCCEEDED
                or self.gap_class is GapClass.AUTHORITY_ERROR):
            return
        self.feedback.append(f"the follow-up about left-out leads ended as {self.reason}; the first answer is kept"[:256])
        self.compact, self.result = self.first_answer.compact, self.first_answer.result
        self.status, self.gap_class, self.reason = CellStatus.SUCCEEDED, None, ""
        self.repair_errors, self.failure_code, self.remediation_exhausted = (), None, False
        self.retry_error = FailureCategory.SCHEMA


@dataclass(frozen=True, slots=True)
class _FirstAnswer:
    """A valid answer that left out package leads, held while the cell is asked about them once."""

    compact: Mapping[str, Any]
    result: Mapping[str, Any]
    unanswered: tuple[str, ...]


_GEMINI_HIGH_REASONING = frozenset({"high", "xhigh", "max"})
_GEMINI_FAILOVER_SOURCES = frozenset({"gemini-4-neon", "gemini-4-carbon"})
_GEMINI_FAILOVER_MODEL = "gemini-4-hydrogen"
_CYBER_REFUSAL_CODES = frozenset({"content_filter", "content_filter_json"})


def _step_down_reasoning(reasoning: str, steps: int) -> str:
    if steps <= 0:
        return reasoning
    norm = str(reasoning).strip().lower()
    if norm in _GEMINI_HIGH_REASONING:
        return "medium" if steps == 1 else "low"
    if norm == "medium":
        return "low"
    return reasoning


def _is_gemini_deliberation_failure(prior: _Attempt) -> bool:
    if prior.gap_class is GapClass.BUDGET_GAP:
        return False
    err = prior.retry_error
    if (
        isinstance(err, (TimeoutError, subprocess.TimeoutExpired))
        or prior.reason in {"provider_timeout", "retrieval_admission_timeout"}
        or prior.status is CellStatus.TIMED_OUT
    ):
        return True
    if isinstance(err, ProviderError) and err.retryable:
        code = str(err.code or "").strip().lower()
        if code in {"session_error", "provider_failure"}:
            return True
        detail_text = json.dumps(err.provider_detail or {}, sort_keys=True, default=str).lower()
        combined = f"{code} {err} {detail_text}".lower()
        if any(
            marker in combined
            for marker in ("session_error", "query", "timeout", "timed out", "jsonrpc_error", "network")
        ):
            return True
    return False


def _effective_attempt_model_and_reasoning(
    spec: CellSpec,
    retry_index: int,
    prior_attempts: Sequence[_Attempt],
    *,
    fallback_model: str | None = None,
) -> tuple[str, str]:
    provider = str(spec.provider).strip().lower()
    model = str(spec.model).strip()
    model_lower = model.lower()
    target_fallback = str(fallback_model or _GEMINI_FAILOVER_MODEL).strip()
    target_fallback_lower = target_fallback.lower()
    can_failover = (
        provider == "copilot-sdk"
        and bool(target_fallback)
        and model_lower != target_fallback_lower
        and (fallback_model is not None or model_lower in _GEMINI_FAILOVER_SOURCES)
    )
    taken_over = next((prior for prior in reversed(prior_attempts) if prior.refusal_fallback is not None), None)
    if taken_over is not None:
        # The model that took the cell over from one that refused keeps it.
        kept = str(taken_over.effective_model or model)
        slower = kept.lower().startswith("gemini-") and _is_gemini_deliberation_failure(taken_over)
        return (kept, _step_down_reasoning(taken_over.reasoning or spec.reasoning, int(slower)))
    already_failed_over = any(
        str(prior.effective_model or model).strip().lower() == target_fallback_lower
        for prior in prior_attempts
    )
    delib_failures = sum(1 for prior in prior_attempts if _is_gemini_deliberation_failure(prior))
    if can_failover and ((retry_index >= 2 and delib_failures >= 2) or (retry_index >= 1 and already_failed_over)):
        fb_delib = sum(
            1
            for prior in prior_attempts
            if str(prior.effective_model or model).strip().lower() == target_fallback_lower
            and _is_gemini_deliberation_failure(prior)
        )
        return (target_fallback, _step_down_reasoning("high", fb_delib))
    if retry_index >= 1 and delib_failures >= 1 and model_lower.startswith("gemini-"):
        return (model, _step_down_reasoning(spec.reasoning, delib_failures))
    return (spec.model, spec.reasoning)


@dataclass(slots=True)
class _TurnCheckpoint:
    transcript: list[dict[str, Any]]
    turns: list[dict[str, Any]]
    gaps: list[Gap]
    security_events: list[dict[str, Any]]
    seen: set[str]
    queries: int
    denials: int
    denied: dict[tuple[str, str], int]
    repeated: str | None
    compact: Mapping[str, Any] | None
    verifier_metrics: Mapping[str, int | bool] | None
    feedback: list[str]
    labels: LabelTable
    seen_coverage_gaps: set[str]
    open_pages: dict[str, str]
    used_pages: set[str]
    short_rows: set[str]
    free_turns: int
    paging_closed: bool
    previous_catalog_sha256: str | None
    previous_given: dict[str, Any] | None
    deferred_zero_query_final: bool


def _capture_turn_checkpoint(
    attempt: _Attempt,
    *,
    transcript: list[dict[str, Any]],
    previous_catalog_sha256: str | None,
    previous_given: dict[str, Any] | None,
    deferred_zero_query_final: bool,
) -> _TurnCheckpoint:
    return _TurnCheckpoint(
        transcript=deepcopy(transcript),
        turns=deepcopy(attempt.turns),
        gaps=list(attempt.gaps),
        security_events=list(attempt.security_events),
        seen=set(attempt.seen),
        queries=attempt.queries,
        denials=attempt.denials,
        denied=dict(attempt.denied),
        repeated=attempt.repeated,
        compact=deepcopy(attempt.compact),
        verifier_metrics=deepcopy(attempt.verifier_metrics),
        feedback=list(attempt.feedback),
        labels=deepcopy(attempt.labels),
        seen_coverage_gaps=set(attempt.seen_coverage_gaps),
        open_pages=dict(attempt.open_pages),
        used_pages=set(attempt.used_pages),
        short_rows=set(attempt.short_rows),
        free_turns=attempt.free_turns,
        paging_closed=attempt.paging_closed,
        previous_catalog_sha256=previous_catalog_sha256,
        previous_given=deepcopy(previous_given),
        deferred_zero_query_final=deferred_zero_query_final,
    )


def _restore_turn_checkpoint(
    checkpoint: _TurnCheckpoint,
    attempt: _Attempt,
) -> tuple[list[dict[str, Any]], str | None, dict[str, Any] | None, bool]:
    attempt.superseded_turns += attempt.turns[len(checkpoint.turns):]
    attempt.turns = deepcopy(checkpoint.turns)
    attempt.gaps = list(checkpoint.gaps)
    attempt.security_events = list(checkpoint.security_events)
    attempt.seen = set(checkpoint.seen)
    attempt.queries = checkpoint.queries
    attempt.denials = checkpoint.denials
    attempt.denied = dict(checkpoint.denied)
    attempt.repeated = checkpoint.repeated
    attempt.compact = deepcopy(checkpoint.compact)
    attempt.verifier_metrics = deepcopy(checkpoint.verifier_metrics)
    attempt.feedback = list(checkpoint.feedback)
    attempt.labels = deepcopy(checkpoint.labels)
    attempt.seen_coverage_gaps = set(checkpoint.seen_coverage_gaps)
    attempt.open_pages = dict(checkpoint.open_pages)
    attempt.used_pages = set(checkpoint.used_pages)
    attempt.short_rows = set(checkpoint.short_rows)
    attempt.free_turns = checkpoint.free_turns
    attempt.paging_closed = checkpoint.paging_closed
    attempt.status = CellStatus.SUCCEEDED
    attempt.gap_class = None
    attempt.reason = ""
    attempt.result = None
    attempt.repair_errors = ()
    attempt.failure_code = None
    attempt.no_answer = False
    attempt.retry_error = FailureCategory.SCHEMA
    return (
        deepcopy(checkpoint.transcript),
        checkpoint.previous_catalog_sha256,
        deepcopy(checkpoint.previous_given),
        checkpoint.deferred_zero_query_final,
    )


def _is_turn_cyber_refusal(err: BaseException | FailureCategory) -> bool:
    if isinstance(err, FailureCategory):
        return False
    if is_cyber_refusal_exception(err):
        return True
    return (
        isinstance(err, ProviderError)
        and str(err.code or "").strip().lower() in _CYBER_REFUSAL_CODES
    )


def _is_turn_deliberation_failure(err: BaseException | FailureCategory) -> bool:
    if isinstance(err, FailureCategory):
        return err is FailureCategory.TIMEOUT
    if isinstance(err, (TimeoutError, subprocess.TimeoutExpired)):
        return True
    if isinstance(err, ProviderError) and err.retryable:
        code = str(err.code or "").strip().lower()
        if code in {"session_error", "provider_failure"}:
            return True
        detail_text = json.dumps(err.provider_detail or {}, sort_keys=True, default=str).lower()
        combined = f"{code} {err} {detail_text}".lower()
        if any(
            marker in combined
            for marker in ("session_error", "query", "timeout", "timed out", "jsonrpc_error", "network")
        ):
            return True
    return False


def _is_turn_output_token_cap(err: BaseException | FailureCategory) -> bool:
    return isinstance(err, ModelTokenCapExceeded) and err.dimension == "output"


def _is_turn_remediable_schema_failure(err: BaseException | FailureCategory) -> bool:
    if err is FailureCategory.SCHEMA:
        return True
    return isinstance(err, ModelOutputError) and is_remediable_output_failure(err)


def _effective_turn_model_and_reasoning(
    spec: CellSpec,
    turn_retry_index: int,
    turn_failures: Sequence[tuple[BaseException | FailureCategory, str]],
    *,
    base_model: str,
    base_reasoning: str,
    fallback_model: str | None = None,
    spec_refused: bool = False,
) -> tuple[str, str, bool]:
    if turn_retry_index < 1 or not turn_failures:
        return (base_model, base_reasoning, False)
    provider = str(spec.provider).strip().lower()
    current_model = str(base_model).strip()
    current_model_lower = current_model.lower()
    spec_model = str(spec.model).strip()
    spec_model_lower = spec_model.lower()
    target_fallback = str(fallback_model or _GEMINI_FAILOVER_MODEL).strip()
    target_fallback_lower = target_fallback.lower()

    if current_model_lower == target_fallback_lower:
        fb_delib = sum(
            1
            for err, m in turn_failures
            if m == target_fallback_lower and _is_turn_deliberation_failure(err)
        )
        fb_out_cap = sum(
            1
            for err, m in turn_failures
            if m == target_fallback_lower and _is_turn_output_token_cap(err)
        )
        failed_at_low = (
            fb_delib >= 1
            and _step_down_reasoning(base_reasoning, fb_delib - 1).strip().lower() == "low"
        )
        if (
            not spec_refused
            and provider == "copilot-sdk"
            and bool(spec_model)
            and spec_model_lower != target_fallback_lower
            and (failed_at_low or fb_delib >= 2)
        ):
            spec_steps = sum(
                1
                for err, m in turn_failures
                if m == spec_model_lower
                and (_is_turn_deliberation_failure(err) or _is_turn_output_token_cap(err))
            )
            cross_base = (
                "medium"
                if spec_model_lower.startswith("gemini-")
                and str(spec.reasoning).strip().lower() in _GEMINI_HIGH_REASONING
                else spec.reasoning
            )
            cross_reasoning = (
                _step_down_reasoning(cross_base, spec_steps)
                if spec_model_lower.startswith("gemini-") or spec_steps > 0
                else spec.reasoning
            )
            return (spec_model, cross_reasoning, False)
        fb_steps = fb_delib + fb_out_cap
        if target_fallback_lower.startswith("gemini-") or fb_out_cap > 0:
            return (current_model, _step_down_reasoning(base_reasoning, fb_steps), False)
        return (current_model, base_reasoning, False)

    can_failover = (
        provider == "copilot-sdk"
        and bool(target_fallback)
        and current_model_lower != target_fallback_lower
        and (fallback_model is not None or current_model_lower in _GEMINI_FAILOVER_SOURCES)
    )
    # A refusal isn't answered here: `inference.refusal_fallback` has already asked the other models.
    non_cap_failures = sum(
        1
        for err, _ in turn_failures
        if not _is_turn_output_token_cap(err) and not _is_turn_remediable_schema_failure(err)
        and not _is_turn_cyber_refusal(err)
    )
    if turn_retry_index >= 2 and non_cap_failures >= 2 and can_failover:
        fb_steps = sum(
            1
            for err, m in turn_failures
            if m == target_fallback_lower
            and (_is_turn_deliberation_failure(err) or _is_turn_output_token_cap(err))
        )
        fb_start_reasoning = (
            "medium"
            if str(base_reasoning).strip().lower() in _GEMINI_HIGH_REASONING
            else base_reasoning
        )
        fb_reasoning = (
            _step_down_reasoning(fb_start_reasoning, fb_steps)
            if target_fallback_lower.startswith("gemini-")
            else fb_start_reasoning
        )
        return (target_fallback, fb_reasoning, True)

    delib_steps = sum(
        1
        for err, m in turn_failures
        if m == current_model_lower and _is_turn_deliberation_failure(err)
    )
    out_cap_steps = sum(
        1
        for err, m in turn_failures
        if m == current_model_lower and _is_turn_output_token_cap(err)
    )
    if out_cap_steps >= 1 or (delib_steps >= 1 and current_model_lower.startswith("gemini-")):
        total_steps = (
            delib_steps + out_cap_steps
            if current_model_lower.startswith("gemini-")
            else out_cap_steps
        )
        return (current_model, _step_down_reasoning(base_reasoning, total_steps), False)
    return (current_model, base_reasoning, False)


def _effective_attempt_reasoning(
    spec: CellSpec,
    retry_index: int,
    prior_attempts: Sequence[_Attempt],
    *,
    fallback_model: str | None = None,
) -> str:
    return _effective_attempt_model_and_reasoning(
        spec, retry_index, prior_attempts, fallback_model=fallback_model
    )[1]


def _validate_turn_limits(min_requests_per_turn: int, max_requests_per_turn: int,
                          max_window_lines: int, max_transcript_bytes: int | None = None) -> None:
    if type(min_requests_per_turn) is not int or not 1 <= min_requests_per_turn <= 128:
        raise ValueError("min_requests_per_turn must be an integer between 1 and 128")
    if type(max_requests_per_turn) is not int or not 1 <= max_requests_per_turn <= 128:
        raise ValueError("max_requests_per_turn must be an integer between 1 and 128")
    if min_requests_per_turn > max_requests_per_turn:
        raise ValueError("min_requests_per_turn must not exceed max_requests_per_turn")
    if type(max_window_lines) is not int or not 1 <= max_window_lines <= 2000:
        raise ValueError("max_window_lines must be an integer between 1 and 2000")
    if max_transcript_bytes is not None and (
        type(max_transcript_bytes) is not int or not 512 <= max_transcript_bytes <= 16 * 1024 * 1024
    ):
        raise ValueError("max_transcript_bytes must be an integer between 512 and 16777216")


def _allowed_identity(identity: Any, capability: CellCapability) -> bool:
    if not isinstance(identity, str) or not _LOGICAL_ID.fullmatch(identity):
        return False
    if capability.scanner_blind and identity.startswith(TOOL_OBSERVATION_PREFIX):
        return False
    return True


_HANDOFF_INPUT_CONTAINERS = frozenset({
    "claim", "claims", "known_claims", "proposition", "propositions", "package",
    "evidence", "evidence_refs", "evidence_set", "fulfilled_evidence", "evidence_requests",
    "anchors", "variant_seeds", "lead", "leads", "entities", "affected_entities",
    "subject", "hops", "edges", "area", "challenges", "findings", "citations",
    "supporting", "contradictory", "obligations", "proof_obligations",
})


def _task_input_tokens_and_identities(
    value: Any,
    capability: CellCapability,
    *,
    view_labels: Mapping[str, str] | None = None,
) -> set[str]:
    found: set[str] = set()

    def admit(ident: str, in_handoff: bool) -> None:
        if not _allowed_identity(ident, capability):
            return
        if (
            in_handoff
            or capability.read_view_sha256 is not None
            or capability.entity_in_scope(ident)
        ):
            found.add(ident)

    def walk(node: Any, in_handoff: bool) -> None:
        if isinstance(node, str):
            if _LOGICAL_ID.fullmatch(node):
                admit(node, in_handoff)
            elif view_labels and LABEL.fullmatch(node):
                resolved = view_labels.get(node)
                if isinstance(resolved, str):
                    admit(resolved, True)
        elif isinstance(node, Mapping):
            for key, child in node.items():
                key_str = str(key)
                child_handoff = in_handoff or key_str in _HANDOFF_INPUT_CONTAINERS
                if _LOGICAL_ID.fullmatch(key_str):
                    admit(key_str, child_handoff)
                if key_str in _UNTRUSTED_SNIPPET_KEYS:
                    continue
                walk(child, child_handoff)
        elif isinstance(node, (list, tuple)):
            for child in node:
                walk(child, in_handoff)

    walk(value, False)
    return found


def _citable_package_identities(spec: CellSpec, capability: CellCapability) -> set[str]:
    """Return every package / task_input logical identity legitimately visible to this cell."""
    citable = {ident for ident in spec.evidence_set if _allowed_identity(ident, capability)}
    view = spec.view
    view_labels = getattr(view, "labels", None) if view is not None else None
    if isinstance(view_labels, Mapping):
        for ident in view_labels.values():
            if _allowed_identity(ident, capability):
                citable.add(ident)
    citable.update(
        _task_input_tokens_and_identities(
            spec.task_input,
            capability,
            view_labels=view_labels if isinstance(view_labels, Mapping) else None,
        )
    )
    return citable


def _reuse_own_receipt(
    cell_root: Path,
    spec: CellSpec,
    capability: CellCapability,
    *,
    cell_id: str,
    validate_final: ValidateFinal,
    request_check: str | None = None,
) -> CellOutcome | None:
    """Reuse an integrity-verified ``SUCCEEDED`` receipt in ``cell_root`` across subprocess retries for any role."""
    from appsec_review.review.result_cache import find_reusable_receipt

    citable_package = _citable_package_identities(spec, capability)
    matched = find_reusable_receipt(
        cell_root,
        spec,
        capability,
        cell_id=cell_id,
        citable_package=citable_package,
        validate_final=validate_final,
        request_check=request_check,
    )
    if matched is None:
        return None
    number, path, receipt = matched
    result = receipt["result"]
    gaps = tuple(
        Gap(item["gap_id"], GapClass(item["gap_class"]), cell_id, item["reason"], round=spec.round)
        for item in receipt["gaps"]
    )
    from appsec_review.storage.shared import consume_named, current

    owner = current()
    if owner is not None:
        consume_named(owner.run_root, path, namespace="review-cell")
    return CellOutcome(
        record=_record(spec, cell_id, CellStatus.SUCCEEDED, number, gaps, path),
        result=result,
        gaps=gaps,
        security_events=tuple(receipt["security_events"]),
        receipt_paths=(path,),
        reused=True,
        counts={**receipt["counts"], "attempts": 0},
        reuse_source="receipt",
        answered_model=receipt.get("effective_model") or receipt["model"],
        refusal_fallback=receipt.get("refusal_fallback"),
    )


@worker_scope()
def run_cell(spec: CellSpec, *, infer: Infer, core: Any, capability: CellCapability,
             receipts_root: Path, validate_final: ValidateFinal, max_attempts: int = 1,
             retry_on_timeout: bool = True, retry_on_provider_error: bool = True,
             retry_on_invalid_output: bool = False, backoff_seconds: tuple[int, ...] = (),
             min_requests_per_turn: int = MIN_REQUESTS_PER_TURN,
             max_requests_per_turn: int = MAX_REQUESTS_PER_TURN,
             max_window_lines: int = DEFAULT_MAX_WINDOW_LINES,
             max_transcript_bytes: int | None = None,
             fallback_model: str | None = None,
             response_remediation_attempts: int | None = None,
             grant_population: GrantPopulationLookup | None = None,
             execution_context: CallContext | None = None,
             accounting: CallAccounting | None = None,
             launch_allowed: Callable[[], bool] | None = None,
             refused_reply: Callable[[Any], bool] | None = None,
             refusal_models: Sequence[str] | None = None,
             request_check: str | None = None,
             clock: Callable[[], float] | None = None, sleep: Callable[[float], None] | None = None) -> CellOutcome:
    """Run one cell to exactly one terminal status, retrying per policy without widening it.

    With ``request_check`` an earlier answer of this cell is only reused with its blindness check beside it
    (``review.result_cache.find_reusable_receipt``). ``refusal_models`` replaces the run's list of models that
    may answer when the asked one refuses.
    """
    _validate_turn_limits(min_requests_per_turn, max_requests_per_turn, max_window_lines, max_transcript_bytes)
    safety.check_running()
    cell_id = _bind(spec, capability, core)
    cell_root = Path(receipts_root) / cell_id
    reused_own = _reuse_own_receipt(
        cell_root,
        spec,
        capability,
        cell_id=cell_id,
        validate_final=validate_final,
        request_check=request_check,
    )
    if reused_own is not None:
        return reused_own
    if launch_allowed is not None and not launch_allowed():
        raise CellNotLaunched("new_cell_not_admitted")
    conversation_started()
    attempts: list[_Attempt] = []
    paths: list[Path] = []
    repair: tuple[str, ...] = ()
    policy = RetryPolicy(max_attempts, retry_on_timeout, retry_on_provider_error,
                         retry_on_invalid_output, backoff_seconds)
    deadline_calls = max(1, capability.max_turns * policy.attempts)
    max_calls = (
        deadline_calls * policy.attempts
        if capability.max_turns > 1 and policy.attempts > 1
        else deadline_calls
    )
    execution = Execution(timeout_seconds=deadline_calls * spec.timeout_seconds,
                          max_calls=max_calls,
                          context=execution_context, accounting=accounting, refused_reply=refused_reply,
                          refusal_models=refusal_models,
                          clock=clock or time.monotonic, sleep=sleep or time.sleep)
    for retry_index in range(policy.attempts):
        safety.check_running()
        number = _reserve_number(cell_root)
        attempt = _Attempt(number)
        if paths and spec.role == Role.HYPOTHESIS_HUNTER:
            attempt.previous_receipt = {"attempt": attempts[-1].number, "sha256": file_sha256(paths[-1])}
        effective_model, effective_reasoning = _effective_attempt_model_and_reasoning(
            spec, retry_index, attempts, fallback_model=fallback_model
        )
        attempt.effective_model = effective_model
        attempt.reasoning = effective_reasoning
        try:
            attempt = _run_attempt(spec, cell_id, number, infer=infer, core=core, capability=capability,
                                   grant_population=grant_population,
                                   validate_final=validate_final, repair_errors=repair, attempt=attempt,
                                   execution=execution, policy=policy, launch_allowed=launch_allowed, retry_index=retry_index,
                                   retry_reason=(failure_category(attempts[-1].retry_error).value
                                                 if attempts and isinstance(attempts[-1].retry_error, BaseException)
                                                 else attempts[-1].retry_error.value if attempts else None),
                                   model_override=effective_model,
                                   reasoning_override=effective_reasoning,
                                   fallback_model=fallback_model,
                                   response_remediation_attempts=response_remediation_attempts,
                                   min_requests_per_turn=min_requests_per_turn,
                                   max_requests_per_turn=max_requests_per_turn,
                                   max_window_lines=max_window_lines,
                                   max_transcript_bytes=max_transcript_bytes)
        except BaseException as exc:
            routing = CopilotRoutingError.observed(exc)
            if (failure_category(exc) is FailureCategory.CANCELLED or shows_machine_fault(exc)
                    or isinstance(exc, (OSError, sqlite3.Error))):
                conversation_ended(None, cell_id)  # The answers so far are good: a restart goes on from them.
            else:
                answer_rejected()  # A restart must not meet this error with the same answer again.
                conversation_ended(False, cell_id)
            attempt.end(CellStatus.FAILED, GapClass.WORKER_GAP,
                        "run_stopped" if failure_category(exc) is FailureCategory.CANCELLED
                        else routing.code if routing is not None
                        else f"execution_contract_error:{type(exc).__name__}")
            if routing is not None and routing is not exc:
                attempt.gaps.append(_gap(cell_id, spec, number, "dispatch", GapClass.WORKER_GAP, routing.code))
            try:
                path = _write_receipt(cell_root, spec, cell_id, capability, attempt)
                if routing is not None:
                    _record_routing_gap(execution.context, cell_id, routing.code, path, failed=True)
            except Exception as publication_error:
                if not isinstance(exc, safety.ReviewStopped):
                    raise
                exc.add_note(f"cell failure publication failed: {type(publication_error).__name__}")
                raise exc from publication_error
            raise
        attempt.keep_first_answer()
        if attempt.failure_code == "execution_deadline" and len(attempt.turns) == 1 and attempts:
            attempt.no_answer = attempt.no_answer or attempts[-1].no_answer
        attempts.append(attempt)
        paths.append(_write_receipt(cell_root, spec, cell_id, capability, attempt))
        if isinstance(attempt.retry_error, CopilotRoutingError):
            _record_routing_gap(execution.context, cell_id, attempt.retry_error.code, paths[-1], failed=False)
        if attempt.status is not CellStatus.SUCCEEDED and attempt.gap_class not in {
                GapClass.AUTHORITY_ERROR, GapClass.BUDGET_GAP}:
            safety.fail(attempt.reason, action="review.cell")
        if (attempt.status is CellStatus.SUCCEEDED or attempt.gap_class is GapClass.AUTHORITY_ERROR
                or attempt.reason.startswith("cell_budget_exceeded:") or attempt.remediation_exhausted):
            break
        if launch_allowed is not None and not launch_allowed():
            break
        try:
            retry = execution.retry(retry_index + 1, attempt.retry_error, policy)
        except BaseException as exc:
            waiting = _Attempt(_reserve_number(cell_root))
            if spec.role == Role.HYPOTHESIS_HUNTER:
                waiting.previous_receipt = {"attempt": attempt.number, "sha256": file_sha256(paths[-1])}
            if isinstance(exc, ExecutionLimit):
                waiting.end(CellStatus.TIMED_OUT, GapClass.BUDGET_GAP, "cell_budget_exceeded:cell_deadline")
                waiting.no_answer = attempt.no_answer        # The time went by while the provider did not answer.
            else:
                waiting.end(CellStatus.FAILED, GapClass.WORKER_GAP, "run_stopped")
            attempts.append(waiting)
            paths.append(_write_receipt(cell_root, spec, cell_id, capability, waiting))
            if not isinstance(exc, ExecutionLimit):
                raise
            break
        if not retry:
            break
        if launch_allowed is not None and not launch_allowed():
            break
        repair = attempt.repair_errors
    final = attempts[-1]
    conversation_ended(final.status is CellStatus.SUCCEEDED, cell_id)
    gaps = [gap for attempt in attempts for gap in attempt.gaps
            if gap.gap_class is GapClass.AUTHORITY_ERROR or attempt is final]
    if final.status is not CellStatus.SUCCEEDED:
        gaps.append(_gap(cell_id, spec, final.number, "terminal", final.gap_class, final.reason))
    gaps = list({gap.gap_id: gap for gap in gaps}.values())
    counts = {"attempts": len(attempts),
              "turns": sum(len(item.turns) for item in attempts),
              "queries": sum(item.queries for item in attempts),
              "denials": sum(item.denials for item in attempts),
              "input_tokens": _total(
                  item.input_tokens for item in attempts if item.turns or len(attempts) == 1 or item.input_tokens
              ),
              "output_tokens": _total(
                  item.output_tokens for item in attempts if item.turns or len(attempts) == 1 or item.output_tokens
              )}
    return CellOutcome(
        record=_record(spec, cell_id, final.status, final.number, gaps, paths[-1]),
        result=final.result if final.status is CellStatus.SUCCEEDED else None,
        gaps=tuple(gaps),
        security_events=tuple(event for attempt in attempts for event in attempt.security_events),
        receipt_paths=tuple(paths), reused=False, counts=counts,
        answered_model=final.effective_model or spec.model, refusal_fallback=final.refusal_fallback,
        refused=final.status is not CellStatus.SUCCEEDED and _is_turn_cyber_refusal(final.retry_error),
        no_answer=final.status is not CellStatus.SUCCEEDED and final.no_answer)


def reuse_or_run(spec: CellSpec, *, infer: Infer, core: Any, capability: CellCapability,
                 receipts_root: Path, validate_final: ValidateFinal, memo: Any = None,
                 min_requests_per_turn: int = MIN_REQUESTS_PER_TURN,
                 max_requests_per_turn: int = MAX_REQUESTS_PER_TURN,
                 max_window_lines: int = DEFAULT_MAX_WINDOW_LINES,
                 max_transcript_bytes: int | None = None,
                 fallback_model: str | None = None,
                 response_remediation_attempts: int | None = None,
                 request_check: str | None = None,
                 **retry: Any) -> CellOutcome:
    """Reuse a succeeded, revalidated receipt with this fingerprint; otherwise run the cell.

    With ``memo`` (``review.result_cache.Memo``) and a claim-bound cell, a cell with no reusable receipt
    of its own next looks up the run's memo: a pointer to another cell's succeeded receipt for the same
    round-free request is revalidated against this cell's evidence set and, on success, reused through a
    receipt of this cell's own (``reused_from``). Any memo failure is a miss; the cell then runs and a
    succeeded fresh result is offered to the memo.
    """
    _validate_turn_limits(min_requests_per_turn, max_requests_per_turn, max_window_lines, max_transcript_bytes)
    cell_id = _bind(spec, capability, core)
    cell_root = Path(receipts_root) / cell_id
    reused_own = _reuse_own_receipt(
        cell_root,
        spec,
        capability,
        cell_id=cell_id,
        validate_final=validate_final,
        request_check=request_check,
    )
    if reused_own is not None:
        return reused_own
    if memo is None or not spec.claim_id:
        return run_cell(spec, infer=infer, core=core, capability=capability, receipts_root=receipts_root,
                        validate_final=validate_final,
                        min_requests_per_turn=min_requests_per_turn,
                        max_requests_per_turn=max_requests_per_turn,
                        max_window_lines=max_window_lines,
                        max_transcript_bytes=max_transcript_bytes,
                        fallback_model=fallback_model,
                        response_remediation_attempts=response_remediation_attempts,
                        request_check=request_check,
                        **retry)
    from appsec_review.review.result_cache import MemoPointer, memo_key
    key = memo_key(spec, capability, memo.run_id)
    pointer = memo.cache.get(key)
    if pointer is not None:
        reused = _memo_reuse(spec, cell_id, capability, Path(receipts_root), pointer, key, validate_final)
        if reused is not None:
            return reused
    outcome = run_cell(spec, infer=infer, core=core, capability=capability, receipts_root=receipts_root,
                       validate_final=validate_final,
                       min_requests_per_turn=min_requests_per_turn,
                       max_requests_per_turn=max_requests_per_turn,
                       max_window_lines=max_window_lines,
                       max_transcript_bytes=max_transcript_bytes,
                       fallback_model=fallback_model,
                       response_remediation_attempts=response_remediation_attempts,
                       request_check=request_check,
                       **retry)
    if outcome.record.status is CellStatus.SUCCEEDED and outcome.record.receipt_sha256:
        memo.cache.put_if_absent(key, MemoPointer(cell_id, outcome.record.attempts, outcome.record.receipt_sha256))
    return replace(outcome, memo_status="miss" if memo.cache.available else "unavailable")


def _memo_reuse(spec: CellSpec, cell_id: str, capability: CellCapability, receipts_root: Path, pointer: Any,
                key: str, validate_final: ValidateFinal) -> CellOutcome | None:
    """Reuse the memoized receipt ``pointer`` names, or ``None`` (a miss) when it cannot be trusted here.

    A pointer is untrusted data from the external store: it must name another cell's receipt in this
    run's receipts root whose bytes hash to the pointer. Only once the bytes match is the receipt loaded,
    so a receipt this run published that then fails to load is an integrity error, as in own-cell reuse;
    a forged, stale or mismatched pointer is only a miss. The source must be a fresh (not itself
    memoized) succeeded result of the same executor, validator, guidance and model, and its result must
    revalidate against this cell's evidence set before it is used.
    """
    if pointer.cell_id == cell_id:
        return None
    source = receipts_root / pointer.cell_id / f"attempt-{pointer.attempt}.json"
    _attempt_numbers(source.parent)                      # confines the path to the run, like own reuse
    if not source.is_file() or file_sha256(source) != pointer.receipt_sha256:
        return None
    receipt = _load_receipt(source, pointer.cell_id, pointer.attempt)
    if (receipt["status"] != CellStatus.SUCCEEDED.value or "reused_from" in receipt
            or (receipt["executor_version"], receipt["validator_version"]) != (EXECUTOR_VERSION,
                                                                               spec.validator_version)
            or (receipt["guidance_bundle_sha256"], receipt["provider"], receipt["model"]) != (
                spec.guidance_bundle_sha256, spec.provider, spec.model)):
        return None
    result = receipt["result"]
    citable = set(receipt["seen_identities"]) | _citable_package_identities(spec, capability)
    if _citation_errors(result, citable) or list(validate_final(result)):
        return None
    from appsec_review.storage.shared import current, consume_named
    owner = current()
    if owner is not None:
        consume_named(owner.run_root, source, namespace="review-cell", expected_sha256=pointer.receipt_sha256)
    cell_root = receipts_root / cell_id
    number = _reserve_number(cell_root)
    attempt = _Attempt(number, result=result, compact=receipt["compact_result"],
                       seen=set(receipt["seen_identities"]),
                       labels=LabelTable(dict(receipt["label_table"].get("retrieved", {}))),
                       effective_model=receipt.get("effective_model"), reasoning=receipt.get("reasoning"),
                       refusal_fallback=receipt.get("refusal_fallback"))
    reused_from = {"cell_id": pointer.cell_id, "attempt": pointer.attempt,
                   "receipt_sha256": pointer.receipt_sha256, "memo_key": key}
    path = _write_receipt(cell_root, spec, cell_id, capability, attempt, reused_from=reused_from)
    counts = {"attempts": 0, "turns": 0, "queries": 0, "denials": 0, "input_tokens": 0, "output_tokens": 0}
    return CellOutcome(record=_record(spec, cell_id, CellStatus.SUCCEEDED, number, (), path), result=result,
                       gaps=(), security_events=(), receipt_paths=(path,), reused=True, counts=counts,
                       reuse_source="memo", memo_status="hit",
                       answered_model=receipt.get("effective_model") or receipt["model"],
                       refusal_fallback=receipt.get("refusal_fallback"))


def _tool_catalog(capability: CellCapability) -> list[dict[str, Any]]:
    """The granted tools with their exact parameter schemas, so a worker never has to guess a parameter name."""
    from appsec_review.guidance.cards import review_tool_catalog
    return review_tool_catalog(capability.tools)


def _request_example(capability: CellCapability) -> dict[str, Any]:
    """One well-formed request for the first granted tool, with placeholders for its required parameters."""

    if EXPAND_TOOL in capability.tools:
        return {"tool": EXPAND_TOOL, "parameters": {"label": "K1"}}
    catalog = _tool_catalog(capability)
    if not catalog:
        return {"tool": "<a tool from tool_catalog>", "parameters": {}}
    first = catalog[0]
    required = first["parameters"].get("required", [])
    return {"tool": first["name"], "parameters": {name: f"<{name}>" for name in required}}


def _bind(spec: CellSpec, capability: CellCapability, core: Any) -> str:
    """The application must have issued this exact capability for this exact cell."""
    capability.verify()
    expected = (spec.manifest_sha256, spec.package_id, spec.package_sha256, Role(spec.role), spec.round)
    actual = (capability.manifest_sha256, capability.package_id, capability.package_sha256,
              capability.role, capability.round)
    if expected != actual:
        raise IntegrityError("cell capability is not bound to this cell's manifest, package, role, or round")
    if getattr(core, "manifest_sha256", None) != capability.manifest_sha256:
        raise IntegrityError("retrieval core is pinned to a different accepted manifest")
    if capability.read_view_sha256 is not None and (
        getattr(core, "run_id", None) != capability.run_id
        or getattr(core, "read_view_sha256", None) != capability.read_view_sha256
    ):
        raise IntegrityError("cell is bound to a different accepted run or read view")
    return cell_fingerprint(spec, capability)


def _run_attempt(spec: CellSpec, cell_id: str, number: int, *, infer: Infer, core: Any,
                 capability: CellCapability, validate_final: ValidateFinal,
                 repair_errors: tuple[str, ...], execution: Execution,
                 policy: RetryPolicy | None = None,
                 launch_allowed: Callable[[], bool] | None = None,
                 retry_index: int = 0,
                 retry_reason: str | None = None, model_override: str | None = None,
                 reasoning_override: str | None = None,
                 fallback_model: str | None = None,
                 response_remediation_attempts: int | None = None,
                 attempt: _Attempt | None = None,
                 grant_population: GrantPopulationLookup | None = None,
                 min_requests_per_turn: int = MIN_REQUESTS_PER_TURN,
                 max_requests_per_turn: int = MAX_REQUESTS_PER_TURN,
                 max_window_lines: int = DEFAULT_MAX_WINDOW_LINES,
                 max_transcript_bytes: int | None = None) -> _Attempt:
    attempt = attempt if attempt is not None else _Attempt(number)
    ctx_run_root = execution.context.run_root if execution.context is not None else None
    if safety.active():
        eff_remediation_attempts = 0
    elif response_remediation_attempts is not None:
        eff_remediation_attempts = resolve_response_remediation_attempts(
            response_remediation_attempts, run_root=ctx_run_root
        )
    elif policy is not None and policy.on_invalid_output and policy.max_attempts > 1:
        eff_remediation_attempts = resolve_response_remediation_attempts(
            None, run_root=ctx_run_root
        )
    else:
        eff_remediation_attempts = 0
    remediation_schema = spec.output_schema or TURN_SCHEMA
    effective_model = model_override if model_override is not None else spec.model
    effective_reasoning = reasoning_override if reasoning_override is not None else spec.reasoning
    attempt.effective_model = effective_model
    attempt.reasoning = effective_reasoning
    transcript: list[dict[str, Any]] = []
    citable_package = _citable_package_identities(spec, capability)
    view = spec.view
    attempt.labels = (view.table(citable_package) if view is not None else LabelTable({}, known=citable_package))
    from appsec_review.guidance.cards import review_admission, review_tool_catalog
    from appsec_review.retrieval.core import RetrievalGap
    caller_job_id = _effective_job_id(execution)
    try:
        admission = review_admission(core, capability, job_id=caller_job_id,
                                     reviewer_directory=spec.uses_reviewer_directory(capability),
                                     grant_population=grant_population)
    except RetrievalGap as exc:
        timed_out = "budget exceeded" in str(exc)
        attempt.retry_error = TimeoutError(str(exc)) if timed_out else exc
        attempt.end(
            CellStatus.TIMED_OUT if timed_out else CellStatus.FAILED,
            GapClass.WORKER_GAP,
            "retrieval_admission_timeout" if timed_out else "retrieval_admission_gap",
        )
        return attempt
    grant = capability.public_view()
    task_input = {
        "protocol": PROTOCOL, "task": spec.task, "round": spec.round, "input": _plain(spec.task_input),
        "output_schema": spec.output_schema,
        "capability": grant, "artifact_admission": admission,
        "capability_limits": {
            "min_requests_per_turn": min_requests_per_turn,
            "max_requests_per_turn": max_requests_per_turn,
            "max_window_lines": max_window_lines,
        },
        "turn_protocol": {"schema": TURN_SCHEMA, "actions": ["retrieve", "final"],
                          "min_requests_per_turn": min_requests_per_turn,
                          "max_requests_per_turn": max_requests_per_turn,
                          "max_window_lines": max_window_lines,
                          "retrieve_shape": {"action": "retrieve", "requests": [_request_example(capability)]},
                          "request_rule": "each request is exactly {tool, parameters}; use only the parameter names "
                                          "listed for that tool in tool_catalog",
                          **({"paging_rule": PAGING_RULE} if capability.max_queries and capability.max_turns > 1
                             else {}),
                          "tool_catalog": review_tool_catalog(capability.tools, capability=grant,
                                                              lookup_page_size=admission.get("lookup_page_size"))},
    }
    if view is not None:
        task_input["artifact_admission"]["material_gap_count"] = len(view.document.get("material_gaps", ()))
        task_input["artifact_admission"]["view_omitted"] = dict(view.document.get("omitted", {}))
    previous_catalog_sha256 = None
    previous_given = None
    deferred_zero_query_final = False
    sticky_model = effective_model
    sticky_reasoning = effective_reasoning
    checkpoint: _TurnCheckpoint | None = _capture_turn_checkpoint(
        attempt,
        transcript=transcript,
        previous_catalog_sha256=previous_catalog_sha256,
        previous_given=previous_given,
        deferred_zero_query_final=deferred_zero_query_final,
    )
    for turn_number in itertools.count(1):
        # Turns that only read on in open lists don't count towards the turn cap.
        counted_turn = turn_number - attempt.free_turns
        turn_retry_count = 0
        turn_retry_reason: str | None = None
        turn_repair_errors: tuple[str, ...] = ()
        turn_rejected_output: str | None = None
        turn_remediation_used = 0
        turn_last_fault_cause: str = ""
        turn_failures: list[tuple[BaseException | FailureCategory, str]] = []

        def _can_retry_turn_in_place(
            retry_err: BaseException | FailureCategory,
            *,
            allow_invalid_output: bool = False,
            allow_turn1: bool = False,
        ) -> bool:
            if (turn_number < 2 and not allow_turn1) or checkpoint is None or policy is None:
                return False
            if launch_allowed is not None and not launch_allowed():
                return False
            effective_policy = (
                replace(policy, on_invalid_output=True)
                if allow_invalid_output and (policy.on_invalid_output or policy.on_provider_error or policy.on_timeout)
                else policy
            )
            try:
                allowed = execution.retry(turn_retry_count + 1, retry_err, effective_policy)
            except ExecutionLimit as limit_exc:
                attempt.failure_code = "execution_deadline"
                attempt.end(CellStatus.TIMED_OUT, GapClass.BUDGET_GAP, "cell_budget_exceeded:cell_deadline")
                attempt.retry_error = limit_exc
                return False
            if not allowed:
                return False
            if launch_allowed is not None and not launch_allowed():
                return False
            return True

        def _remediate_turn_output(
            error_or_errors: BaseException | Sequence[str] | str,
            *,
            raw_output: str | None = None,
            parsed_proposal: Any = None,
            active_model: str,
        ) -> bool:
            nonlocal turn_remediation_used, turn_last_fault_cause, turn_repair_errors
            nonlocal turn_rejected_output, turn_retry_count, turn_retry_reason
            if eff_remediation_attempts <= 0 or checkpoint is None or safety.active():
                return False
            diag = extract_output_fault_diagnostics(
                error_or_errors,
                raw_output=raw_output,
                parsed_proposal=parsed_proposal,
                expected_schema=TURN_SCHEMA,
            )
            if turn_remediation_used >= eff_remediation_attempts:
                emit_remediation_exhausted(
                    attempts_tried=turn_remediation_used,
                    last_fault_cause=diag.fault_cause,
                    schema=remediation_schema,
                    role=Role(spec.role).value,
                    cell_id=cell_id,
                    provider=spec.provider,
                    model=active_model,
                    context=execution.context,
                )
                attempt.remediation_exhausted = True
                return False
            if launch_allowed is not None and not launch_allowed():
                return False
            execution.extend_for_remediation(
                extra_calls=1,
                extra_timeout_seconds=spec.timeout_seconds,
            )
            try:
                execution.deadline.remaining()
            except ExecutionLimit as limit_exc:
                attempt.failure_code = "execution_deadline"
                attempt.end(CellStatus.TIMED_OUT, GapClass.BUDGET_GAP, "cell_budget_exceeded:cell_deadline")
                attempt.retry_error = limit_exc
                return False
            if launch_allowed is not None and not launch_allowed():
                return False
            turn_remediation_used += 1
            turn_last_fault_cause = diag.fault_cause
            turn_repair_errors = diag.fault_reasons
            turn_rejected_output = diag.previous_response
            emit_remediation_started(
                attempt=turn_remediation_used,
                max_attempts=eff_remediation_attempts,
                fault_cause=diag.fault_cause,
                error_count=len(diag.fault_reasons),
                schema=remediation_schema,
                role=Role(spec.role).value,
                cell_id=cell_id,
                provider=spec.provider,
                model=active_model,
                context=execution.context,
            )
            failure_marker: BaseException | FailureCategory = (
                error_or_errors if isinstance(error_or_errors, BaseException) else FailureCategory.SCHEMA
            )
            turn_failures.append((failure_marker, active_model.strip().lower()))
            turn_retry_count += 1
            turn_retry_reason = FailureCategory.SCHEMA.value
            return True

        def _note_turn_remediation_succeeded(active_model: str) -> None:
            if turn_remediation_used > 0:
                emit_remediation_succeeded(
                    attempt=turn_remediation_used,
                    max_attempts=eff_remediation_attempts,
                    fault_cause_resolved=turn_last_fault_cause,
                    schema=remediation_schema,
                    role=Role(spec.role).value,
                    cell_id=cell_id,
                    provider=spec.provider,
                    model=active_model,
                    context=execution.context,
                )

        while True:
            if turn_retry_count > 0 and checkpoint is not None:
                (
                    transcript,
                    previous_catalog_sha256,
                    previous_given,
                    deferred_zero_query_final,
                ) = _restore_turn_checkpoint(checkpoint, attempt)

            if turn_number == 1 and turn_retry_count == 0 and turn_remediation_used == 0:
                turn_model = effective_model
                turn_reasoning = effective_reasoning
                call_retry_count = retry_index
                call_retry_reason = retry_reason
                call_repair_errors = repair_errors
                call_rejected_output: str | None = None
                call_remediation_attempt = 0
            else:
                turn_model, turn_reasoning, promote_sticky = _effective_turn_model_and_reasoning(
                    spec,
                    turn_retry_count,
                    turn_failures,
                    base_model=sticky_model,
                    base_reasoning=sticky_reasoning,
                    fallback_model=fallback_model,
                    spec_refused=execution.refusals.has_refused(spec.model),
                )
                if promote_sticky:
                    sticky_model = turn_model
                    sticky_reasoning = (
                        turn_reasoning
                        if turn_model.strip().lower().startswith("gemini-")
                        else sticky_reasoning
                    )
                call_retry_count = turn_retry_count
                call_retry_reason = turn_retry_reason
                call_repair_errors = turn_repair_errors
                call_rejected_output = turn_rejected_output
                call_remediation_attempt = (
                    turn_remediation_used
                    if (turn_repair_errors or turn_rejected_output is not None)
                    else 0
                )

            attempt.effective_model = turn_model
            attempt.reasoning = turn_reasoning
            capped = counted_turn >= capability.max_turns or attempt.queries >= capability.max_queries
            final_required = (
                (capped and not _free_requests(attempt))
                or bool(transcript and transcript[-1].get("final_required"))
            )
            pages_only = capped and not final_required
            request = ReviewModelRequest(
                schema=TURN_SCHEMA, role=Role(spec.role).value, persona=spec.persona,
                stack_profile=spec.stack_profile, guidance_bundle_sha256=spec.guidance_bundle_sha256,
                guidance_text=spec.guidance_text, task_input={**task_input, "artifact_admission": {
                    **task_input["artifact_admission"], "previous_catalog_sha256": previous_catalog_sha256}},
                transcript=tuple(transcript),
                provider=spec.provider, model=turn_model, reasoning=turn_reasoning,
                max_input_tokens=spec.max_input_tokens, max_output_tokens=spec.max_output_tokens,
                repair_errors=call_repair_errors, cell_id=cell_id,
                rejected_output=call_rejected_output,
                remediation_attempt=call_remediation_attempt)
            previous_catalog_sha256 = request.capability_artifact_card.get("catalog_sha256")
            entry: dict[str, Any] = {"turn": turn_number, "request_sha256": sha256_hex(asdict(request)),
                                     "transcript_sha256": sha256_hex(transcript),
                                     "final_required": final_required, "action": None,
                                     "response_sha256": None, "input_tokens": None, "output_tokens": None,
                                     "retrievals": []}
            attempt.turns.append(entry)
            recorded_before = len(execution.receipts)
            over_cap: ModelTokenCapExceeded | None = None
            try:
                try:
                    response = execution.call(infer, request, timeout_seconds=spec.timeout_seconds,
                                              retry_count=call_retry_count, retry_reason=call_retry_reason,
                                              step_down_on_timeout=False)
                finally:
                    fallback = execution.last_call_fallback
                    if fallback is not None and execution.last_request is not None:
                        # The model that took over keeps this conversation.
                        turn_model = sticky_model = execution.last_request.model
                        turn_reasoning = sticky_reasoning = execution.last_request.reasoning
                        attempt.effective_model, attempt.reasoning = turn_model, turn_reasoning
                        entry["refusal_fallback"] = fallback
                        attempt.refusal_fallback = {key: value for key, value in fallback.items()
                                                    if key != "earlier_calls"}
            except IntegrityError:
                raise
            except CellBudgetExceeded as exc:
                attempt.end(CellStatus.TIMED_OUT, GapClass.BUDGET_GAP, f"cell_budget_exceeded:{exc.reason}")
                attempt.retry_error = FailureCategory.BUDGET
                return attempt
            except ModelTokenCapExceeded as exc:
                # The reply exists; check peak single-subcall tokens before recording a cell budget gap
                # while keeping summed output_tokens for billing and JobBudget accounting.
                cap_usage = Usage.from_result(exc.result)
                if exc.dimension == "output":
                    effective_out = (
                        cap_usage.peak_output_tokens
                        if cap_usage.peak_output_tokens is not None
                        else cap_usage.output_tokens
                    )
                    over_cap = (
                        ModelTokenCapExceeded(
                            exc.result,
                            tokens=int(effective_out),
                            cap=int(spec.max_output_tokens),
                            dimension="output",
                        )
                        if effective_out is not None and effective_out > spec.max_output_tokens
                        else exc if effective_out is None else None
                    )
                elif exc.dimension == "input":
                    effective_in = (
                        cap_usage.peak_input_tokens
                        if cap_usage.peak_input_tokens is not None
                        else cap_usage.input_tokens
                    )
                    over_cap = (
                        ModelTokenCapExceeded(
                            exc.result,
                            tokens=int(effective_in),
                            cap=int(spec.max_input_tokens),
                            dimension="input",
                        )
                        if effective_in is not None and effective_in > spec.max_input_tokens
                        else exc if effective_in is None else None
                    )
                else:
                    over_cap = exc
                response = exc.result
            except ExecutionLimit as exc:
                if exc.code == "execution_deadline":
                    attempt.failure_code = "execution_deadline"
                    attempt.end(CellStatus.TIMED_OUT, GapClass.BUDGET_GAP, "cell_budget_exceeded:cell_deadline")
                    attempt.no_answer = bool(turn_failures) and is_provider_outage(turn_failures[-1][0])
                else:
                    code = str(exc.code or "model_token_cap")
                    attempt.failure_code = code
                    attempt.end(CellStatus.FAILED, GapClass.BUDGET_GAP, f"cell_budget_exceeded:{code}")
                attempt.retry_error = exc
                return attempt
            except ModelOutputError as exc:
                attempt.end(CellStatus.INVALID, GapClass.SCHEMA_ERROR, "model_output_unparseable")
                attempt.repair_errors = (f"the reply was not exactly one {TURN_SCHEMA} object",)
                attempt.retry_error = exc
                if is_remediable_output_failure(exc) and eff_remediation_attempts > 0:
                    if _remediate_turn_output(exc, active_model=turn_model):
                        continue
                    return attempt
                if _can_retry_turn_in_place(exc, allow_invalid_output=True):
                    is_cyber = is_cyber_refusal_exception(exc)
                    turn_failures.append((exc, turn_model.strip().lower()))
                    turn_retry_count += 1
                    turn_retry_reason = FailureCategory.PROVIDER.value if is_cyber else FailureCategory.SCHEMA.value
                    turn_repair_errors = () if is_cyber else attempt.repair_errors
                    turn_rejected_output = None
                    continue
                return attempt
            except (TimeoutError, subprocess.TimeoutExpired) as exc:
                if is_system_fault(exc):
                    raise
                attempt.no_answer = is_provider_outage(exc)
                attempt.failure_code = str(getattr(exc, "code", None) or "provider_timeout")
                attempt.end(CellStatus.TIMED_OUT, GapClass.WORKER_GAP, "provider_timeout")
                attempt.retry_error = exc
                if _can_retry_turn_in_place(exc):
                    turn_failures.append((exc, turn_model.strip().lower()))
                    turn_retry_count += 1
                    turn_retry_reason = FailureCategory.TIMEOUT.value
                    turn_repair_errors = ()
                    turn_rejected_output = None
                    continue
                return attempt
            except CopilotRoutingError as exc:
                if safety.active() or exc.__cause__ is not None:
                    raise
                attempt.end(CellStatus.FAILED, GapClass.WORKER_GAP, exc.code)
                attempt.retry_error = exc
                return attempt
            except ProviderError as exc:
                if is_system_fault(exc):
                    raise
                attempt.no_answer = is_provider_outage(exc)
                norm_code = str(exc.code or "").strip().lower()
                is_content_filter = norm_code in _CYBER_REFUSAL_CODES or unanswered_refusal(exc)
                if is_content_filter:
                    attempt.failure_code = norm_code if norm_code in _CYBER_REFUSAL_CODES else "content_filter"
                attempt.end(
                    CellStatus.FAILED,
                    GapClass.WORKER_GAP,
                    with_refusals("content_filter", exc) if is_content_filter
                    else f"provider_error:{type(exc).__name__}",
                )
                attempt.retry_error = exc
                if _can_retry_turn_in_place(attempt.retry_error):
                    turn_failures.append((attempt.retry_error, turn_model.strip().lower()))
                    turn_retry_count += 1
                    turn_retry_reason = FailureCategory.PROVIDER.value
                    turn_repair_errors = ()
                    turn_rejected_output = None
                    continue
                return attempt
            finally:
                if len(execution.receipts) > recorded_before:
                    receipt = execution.receipts[-1]
                    if spec.role == Role.HYPOTHESIS_HUNTER:
                        dispatch = hunter_activity.dispatch(receipt, request)
                        entry["hunter_dispatch"] = dispatch
                        if dispatch["state"] == "dispatched":
                            observed = hunter_activity.given(request, attempt.labels)
                            if observed != previous_given:
                                entry["given"] = observed
                            previous_given = observed
                    _usage(attempt, entry, receipt.usage, dispatched=receipt.dispatched)
                    entry.update(receipt.prompt_metrics, client_reused=receipt.client_reused,
                                 client_cold_start_ms=receipt.client_cold_start_ms)
                    exec_meta: dict[str, Any] = {
                        "version": receipt.execution_version,
                        "failure_category": receipt.category,
                        "invocation_id": receipt.invocation_id,
                        "requested_model": receipt.requested_model,
                        "served_model": receipt.served_model,
                        "failure_code": receipt.failure_code,
                        "retry_count": receipt.retry_count,
                        "retry_reason": receipt.retry_reason,
                    }
                    if fallback is not None:
                        entry["request_sha256"] = receipt.request_sha256
                    if turn_reasoning != spec.reasoning:
                        exec_meta["requested_reasoning"] = turn_reasoning
                    entry["execution"] = exec_meta
            turn_usage = (
                execution.receipts[-1].usage
                if len(execution.receipts) > recorded_before
                else Usage.from_result(response)
            )
            effective_out = (
                turn_usage.peak_output_tokens
                if turn_usage.peak_output_tokens is not None
                else turn_usage.output_tokens
            )
            if over_cap is None and effective_out is not None and effective_out > spec.max_output_tokens:
                over_cap = ModelTokenCapExceeded(
                    response,
                    tokens=int(effective_out),
                    cap=int(spec.max_output_tokens),
                    dimension="output",
                )
            entry["response_sha256"] = sha256_hex(response.raw_response if response.raw_response is not None
                                                  else _plain(response.proposal))
            remaining_queries_before = max(0, capability.max_queries - attempt.queries)
            effective_max = min(max_requests_per_turn, remaining_queries_before + _free_requests(attempt))
            effective_min = min(min_requests_per_turn, max(1, effective_max))
            turn, error = _parse_turn(
                response.proposal,
                min_requests=effective_min,
                max_requests=max_requests_per_turn,
            )
            if over_cap is not None:
                kept = not error and turn["action"] == "final"
                effective_in = (
                    turn_usage.peak_input_tokens
                    if turn_usage.peak_input_tokens is not None
                    else turn_usage.input_tokens
                )
                input_within_cap = effective_in is None or effective_in <= spec.max_input_tokens
                can_step_down_output_cap = (
                    not kept
                    and over_cap.dimension == "output"
                    and input_within_cap
                    and str(turn_reasoning).strip().lower() in {"high", "xhigh", "max", "medium"}
                    and _step_down_reasoning(turn_reasoning, 1) != turn_reasoning
                )
                if can_step_down_output_cap and _can_retry_turn_in_place(
                    FailureCategory.SCHEMA,
                    allow_invalid_output=True,
                    allow_turn1=True,
                ):
                    turn_failures.append((over_cap, turn_model.strip().lower()))
                    turn_retry_count += 1
                    turn_retry_reason = FailureCategory.BUDGET.value
                    turn_repair_errors = ()
                    turn_rejected_output = None
                    continue
                attempt.gaps.append(_gap(cell_id, spec, attempt.number, f"turn-{turn_number}", GapClass.BUDGET_GAP,
                                         f"model_token_cap: {'final' if kept else 'retrieve'} turn used {over_cap.tokens} "
                                         f"of {over_cap.cap} {over_cap.dimension} tokens"))
                if not kept:
                    # Only a final answer is worth keeping over the cap: the cell cannot continue after this turn.
                    if not error and spec.role == Role.HYPOTHESIS_HUNTER:
                        entry["hunter_not_executed"] = hunter_activity.not_executed(
                            turn["requests"], capability, attempt.labels, attempt.seen)
                    if attempt.reason != "cell_budget_exceeded:cell_deadline":
                        attempt.end(CellStatus.TIMED_OUT, GapClass.BUDGET_GAP, "cell_budget_exceeded:cell_token_cap")
                        attempt.retry_error = over_cap
                    return attempt
            if error:
                attempt.end(CellStatus.INVALID, GapClass.SCHEMA_ERROR, "malformed_turn")
                attempt.repair_errors = (error,)
                if eff_remediation_attempts > 0:
                    if _remediate_turn_output(
                        attempt.repair_errors,
                        raw_output=response.raw_response,
                        parsed_proposal=response.proposal,
                        active_model=turn_model,
                    ):
                        continue
                    return attempt
                if policy is not None and policy.on_invalid_output and _can_retry_turn_in_place(FailureCategory.SCHEMA):
                    turn_failures.append((FailureCategory.SCHEMA, turn_model.strip().lower()))
                    turn_retry_count += 1
                    turn_retry_reason = FailureCategory.SCHEMA.value
                    turn_repair_errors = attempt.repair_errors
                    turn_rejected_output = None
                    continue
                return attempt
            entry["action"] = turn["action"]
            if turn["action"] == "final":
                final = turn["result"]
                if is_json_embedded_cyber_refusal(final):
                    attempt.compact = final
                    attempt.failure_code = "content_filter_json"
                    attempt.end(CellStatus.INVALID, GapClass.WORKER_GAP, "cyber_policy_refusal")
                    attempt.retry_error = ProviderError(
                        "Model emitted JSON-embedded cyber policy refusal",
                        retryable=False,
                        code="content_filter_json",
                    )
                    return attempt
                unanswered: tuple[str, ...] = ()
                if spec.expand is not None:
                    if attempt.first_answer is not None:
                        final = add_answers(attempt.first_answer.compact, final, attempt.labels,
                                            attempt.first_answer.unanswered)
                    # The compact document the model sent is retained whether or not it expands (T-5036; run
                    # 2026-11-16-0005 kept nothing of eight rejected lane A answers), so a rejection can be diagnosed
                    # after the run. It is already bounded by the execution response byte bound.
                    attempt.compact = final
                    expansion = spec.expand(final, attempt.labels)
                    attempt.feedback.extend(expansion.feedback)
                    attempt.verifier_metrics = expansion.verifier_metrics
                    unanswered = expansion.unanswered
                    if expansion.errors or expansion.result is None:
                        attempt.end(CellStatus.INVALID, GapClass.SCHEMA_ERROR, "final_result_rejected")
                        attempt.repair_errors = tuple(expansion.errors[:MAX_REPAIR_ERRORS]) or (
                            "the compact answer could not be expanded",)
                        if attempt.first_answer is not None:
                            return attempt
                        if eff_remediation_attempts > 0 and (over_cap is None or over_cap.dimension == "output"):
                            if _remediate_turn_output(
                                attempt.repair_errors,
                                raw_output=response.raw_response,
                                parsed_proposal=response.proposal,
                                active_model=turn_model,
                            ):
                                continue
                            return attempt
                        if policy is not None and policy.on_invalid_output and _can_retry_turn_in_place(FailureCategory.SCHEMA):
                            turn_failures.append((FailureCategory.SCHEMA, turn_model.strip().lower()))
                            turn_retry_count += 1
                            turn_retry_reason = FailureCategory.SCHEMA.value
                            turn_repair_errors = attempt.repair_errors
                            turn_rejected_output = None
                            continue
                        return attempt
                    final = _plain(expansion.result)
                errors = _citation_errors(final, attempt.seen | citable_package)
                errors.extend(str(item)[:256] for item in validate_final(final))
                if errors:
                    if attempt.compact is None:
                        attempt.compact = final               # a rejected direct answer is retained the same way
                    attempt.end(CellStatus.INVALID, GapClass.SCHEMA_ERROR, "final_result_rejected")
                    attempt.repair_errors = tuple(errors[:MAX_REPAIR_ERRORS])
                    if attempt.first_answer is not None:
                        return attempt
                    if eff_remediation_attempts > 0 and (over_cap is None or over_cap.dimension == "output"):
                        if _remediate_turn_output(
                            attempt.repair_errors,
                            raw_output=response.raw_response,
                            parsed_proposal=response.proposal,
                            active_model=turn_model,
                        ):
                            continue
                        return attempt
                    if policy is not None and policy.on_invalid_output and _can_retry_turn_in_place(FailureCategory.SCHEMA):
                        turn_failures.append((FailureCategory.SCHEMA, turn_model.strip().lower()))
                        turn_retry_count += 1
                        turn_retry_reason = FailureCategory.SCHEMA.value
                        turn_repair_errors = attempt.repair_errors
                        turn_rejected_output = None
                        continue
                    return attempt
                if (
                    unanswered
                    and attempt.first_answer is None
                    and over_cap is None
                    and counted_turn < capability.max_turns
                    and (launch_allowed is None or launch_allowed())
                ):
                    attempt.first_answer = _FirstAnswer(attempt.compact, final, unanswered)
                    attempt.feedback.append(f"turn {turn_number}: asked again about {', '.join(unanswered)}"[:256])
                    next_final_required = (
                        counted_turn + 1 >= capability.max_turns or attempt.queries >= capability.max_queries
                    )
                    rem_queries = max(0, capability.max_queries - attempt.queries)
                    transcript.append({"turn": turn_number, "from": "worker", "content": turn})
                    transcript.append(
                        {
                            "turn": turn_number,
                            "from": "application",
                            "responses": [],
                            "feedback": (
                                f"Your answer left out these package leads: {', '.join(unanswered)}. Answer for each "
                                "of them now: a claim, a no_claim entry with what you checked, or a blocked entry "
                                "naming the gap that stopped you. Your first answer is kept as it is, so send only "
                                "these leads."
                                + ("" if next_final_required else " You may retrieve evidence about them first.")
                            ),
                            "remaining_queries": rem_queries,
                            "remaining_turns": capability.max_turns - counted_turn,
                            "min_requests_this_turn": 0,
                            "max_requests_this_turn": (
                                0 if next_final_required else min(max_requests_per_turn, rem_queries)
                            ),
                            "final_required": next_final_required,
                        }
                    )
                    _note_turn_remediation_succeeded(turn_model)
                    checkpoint = _capture_turn_checkpoint(
                        attempt,
                        transcript=transcript,
                        previous_catalog_sha256=previous_catalog_sha256,
                        previous_given=previous_given,
                        deferred_zero_query_final=deferred_zero_query_final,
                    )
                    break
                has_evidence_requests = isinstance(final, Mapping) and bool(final.get("evidence_requests"))
                citationless_insufficient = isinstance(final, Mapping) and not _verifier_final_has_citations(final)
                if (
                    not deferred_zero_query_final
                    and capability.role is Role.INDEPENDENT_VERIFIER
                    and attempt.queries == 0
                    and not final_required
                    and over_cap is None
                    and capability.max_turns > 1
                    and capability.max_queries > 0
                    and isinstance(final, Mapping)
                    and final.get("proposed_disposition") == "insufficient_evidence"
                    and (has_evidence_requests or citationless_insufficient)
                ):
                    deferred_zero_query_final = True
                    attempt.compact = None
                    attempt.verifier_metrics = None
                    defer_msg = (
                        "You returned insufficient_evidence with evidence_requests before issuing any retrieval query "
                        "(queries=0). Issue an action='retrieve' turn using your granted tools (query_code_graph, "
                        "trace, search, find, read_excerpt) to check those questions directly before finalizing."
                        if has_evidence_requests
                        else "You returned citationless insufficient_evidence before issuing any retrieval query "
                        "(queries=0). Issue an action='retrieve' turn using your granted tools (query_code_graph, "
                        "trace, search, find, read_excerpt) to inspect the target code and paths before finalizing."
                    )
                    attempt.feedback.append(f"turn {turn_number}: {defer_msg}")
                    rem_queries = max(0, capability.max_queries - attempt.queries)
                    next_final_required = (
                        counted_turn + 1 >= capability.max_turns
                        or attempt.queries >= capability.max_queries
                    )
                    next_effective_max = 0 if next_final_required else min(max_requests_per_turn, rem_queries)
                    next_effective_min = (
                        0 if next_final_required else min(min_requests_per_turn, max(1, next_effective_max))
                    )
                    transcript.append({"turn": turn_number, "from": "worker", "content": turn})
                    transcript.append(
                        {
                            "turn": turn_number,
                            "from": "application",
                            "responses": [],
                            "feedback": defer_msg,
                            "remaining_queries": rem_queries,
                            "remaining_turns": capability.max_turns - counted_turn,
                            "min_requests_this_turn": next_effective_min,
                            "max_requests_this_turn": next_effective_max,
                            "final_required": next_final_required,
                        }
                    )
                    _note_turn_remediation_succeeded(turn_model)
                    checkpoint = _capture_turn_checkpoint(
                        attempt,
                        transcript=transcript,
                        previous_catalog_sha256=previous_catalog_sha256,
                        previous_given=previous_given,
                        deferred_zero_query_final=deferred_zero_query_final,
                    )
                    break
                _note_turn_remediation_succeeded(turn_model)
                attempt.result = final
                return attempt
            if final_required:
                if spec.role == Role.HYPOTHESIS_HUNTER:
                    entry["hunter_not_executed"] = hunter_activity.not_executed(
                        turn["requests"], capability, attempt.labels, attempt.seen)
                attempt.end(CellStatus.TIMED_OUT, GapClass.BUDGET_GAP, "cap_reached_without_final")
                attempt.repair_errors = ("the cell's query or turn cap was reached; the next turn must be final",)
                return attempt
            separators = (",", ":") if spec.provider == "copilot-sdk" else (", ", ": ")

            def transcript_budgets(prior_bytes: int, freed_bytes: int = 0) -> tuple[int, int]:
                reported = turn_usage.effective_input_tokens
                return _next_turn_transcript_budgets(
                    spec,
                    cell_id=cell_id,
                    task_input=task_input,
                    previous_catalog_sha256=previous_catalog_sha256,
                    effective_reasoning=turn_reasoning,
                    turn_number=counted_turn,
                    max_turns=capability.max_turns,
                    turn_prompt_bytes=int(entry.get("prompt_bytes") or 0),
                    prior_transcript_bytes=prior_bytes,
                    reported_input_tokens=(
                        max(1, reported - freed_bytes // _BYTES_PER_TOKEN_ESTIMATE)
                        if freed_bytes and type(reported) is int else reported
                    ),
                    max_transcript_bytes=max_transcript_bytes,
                )

            prior_transcript_bytes = _json_bytes(transcript, separators) if transcript else 2
            worker_turn_entry = {"turn": turn_number, "from": "worker", "content": turn}
            worker_turn_bytes = len(
                json.dumps(worker_turn_entry, separators=separators, sort_keys=True, default=str).encode("utf-8")
            )
            soft_turn_budget, hard_turn_budget = transcript_budgets(prior_transcript_bytes)
            if transcript and (attempt.open_pages or attempt.free_turns):
                soft_total = max(0, soft_turn_budget + prior_transcript_bytes)
                if soft_turn_budget - worker_turn_bytes < _page_room(soft_total):
                    transcript, freed = _shorten_read_lists(
                        transcript, prior_transcript_bytes + worker_turn_bytes - soft_total // 2, separators)
                    if freed > 0:
                        entry["transcript_bytes_shortened"] = freed
                        prior_transcript_bytes = _json_bytes(transcript, separators)
                        soft_turn_budget, hard_turn_budget = transcript_budgets(prior_transcript_bytes, freed)
            requests_batch = turn["requests"]
            total_requests = len(requests_batch)
            lone_first_request = total_requests == 1 and not transcript
            one_line_list = lone_first_request and _is_one_line_list(core, spec.view, requests_batch[0])
            single_initial_request = lone_first_request and (
                one_line_list or not _brings_a_page_of_full_rows(capability, requests_batch[0]))
            soft_total = max(0, soft_turn_budget + prior_transcript_bytes)
            input_tokens_left = int(spec.max_input_tokens * 0.85) - (turn_usage.effective_input_tokens or 0)
            next_is_last = input_tokens_left <= 0 or (not _free_requests(attempt) and (
                counted_turn + 1 >= capability.max_turns or attempt.queries + total_requests >= capability.max_queries))
            row_budget = soft_turn_budget if next_is_last else _row_budget(
                soft_turn_budget, soft_total, input_tokens_left,
                _shorten_read_lists([*transcript, worker_turn_entry], prior_transcript_bytes + worker_turn_bytes,
                                    separators)[1] if transcript and (attempt.open_pages or attempt.free_turns) else 0)
            execution_order, distinct_specialist_indices, deferred_specialist_indices = _schedule_turn_requests(
                requests_batch,
                capability=capability,
                core=core,
                view=view,
                attempt=attempt,
                citable_package=citable_package,
                remaining_queries=remaining_queries_before,
            )
            calls_by_index: list[dict[str, Any] | None] = [None] * total_requests
            responses_by_index: list[dict[str, Any] | None] = [None] * total_requests
            turn_used_bytes = worker_turn_bytes + _TRANSCRIPT_ENVELOPE_OVERHEAD_BYTES
            greedy_budget_full = False
            specialist_budget_full = False
            skipped_for_budget = 0
            pending_specialists = set(distinct_specialist_indices)
            pending_deferred = set(deferred_specialist_indices)
            with retrieval_caller(job_id=caller_job_id, cell_id=cell_id,
                                  role=spec.role.value, turn=turn_number, caller_kind="review_cell"):
                for step_idx, index in enumerate(execution_order):
                    item = requests_batch[index]
                    tool_name = _request_tool_name(item)
                    is_distinct_specialist = index in distinct_specialist_indices
                    pending_specialists.discard(index)
                    pending_deferred.discard(index)
                    remaining_after = max(0, total_requests - step_idx - 1)
                    stub_reserve = remaining_after * _TRANSCRIPT_STUB_RESERVE_BYTES
                    remaining_soft = soft_turn_budget - turn_used_bytes - stub_reserve
                    remaining_hard = hard_turn_budget - turn_used_bytes - stub_reserve
                    allow_first_request = (
                        step_idx == 0 and not transcript and soft_turn_budget > turn_used_bytes
                    )
                    # A row larger than its page may take an equal share of what this turn can give away.
                    whole_row_bytes = None if capability.max_result_bytes is not None else max(0, min(
                        (row_budget - turn_used_bytes - stub_reserve) // (remaining_after + 1), remaining_hard))
                    single_answer_bytes = None if one_line_list or whole_row_bytes is None else max(
                        whole_row_bytes, DEFAULT_BATCH_TOOL_MAX_RESPONSE_BYTES)
                    call_sink: dict[str, Any] = {"retrievals": []}
                    if is_distinct_specialist:
                        must_skip = specialist_budget_full or (
                            remaining_soft <= 0 and not allow_first_request
                        )
                        if must_skip:
                            specialist_budget_full = True
                            greedy_budget_full = True
                            skipped_for_budget += 1
                            response_item = _skip_for_transcript_budget(capability, attempt, index, item, call_sink)
                            _asks_for_private_index(core, capability, attempt, cell_id, turn_number, item)
                        else:
                            peers_after = len(pending_specialists)
                            fair_share_cap: int | None = None
                            if peers_after > 0 and not single_initial_request:
                                avail_soft = max(0, remaining_soft)
                                reserve_for_peers = min(
                                    peers_after * SPECIALIST_FAIR_SHARE_RESERVE_BYTES,
                                    (avail_soft * peers_after) // (peers_after + 1),
                                )
                                fair_share_cap = max(2048, avail_soft - reserve_for_peers)
                            max_resp_bytes = _per_call_max_response_bytes(
                                tool_name,
                                capability,
                                single_initial_request=single_initial_request,
                                single_answer_bytes=single_answer_bytes,
                                remaining_hard=remaining_hard,
                                fair_share_cap=fair_share_cap,
                            )
                            response_item = _retrieve(
                                spec,
                                cell_id,
                                attempt,
                                capability,
                                core,
                                turn_number,
                                index,
                                item,
                                call_sink,
                                citable_package=citable_package,
                                max_window_lines=max_window_lines,
                                max_response_bytes=max_resp_bytes,
                                pages_only=pages_only,
                                whole_row_bytes=whole_row_bytes,
                            )
                    else:
                        deferred_reserve = len(pending_deferred) * SPECIALIST_FAIR_SHARE_RESERVE_BYTES
                        effective_soft = remaining_soft - deferred_reserve
                        must_skip = greedy_budget_full or (
                            effective_soft <= 0
                            and not (allow_first_request and not distinct_specialist_indices)
                        )
                        if must_skip:
                            greedy_budget_full = True
                            skipped_for_budget += 1
                            response_item = _skip_for_transcript_budget(capability, attempt, index, item, call_sink)
                            _asks_for_private_index(core, capability, attempt, cell_id, turn_number, item)
                        else:
                            max_resp_bytes = _per_call_max_response_bytes(
                                tool_name,
                                capability,
                                single_initial_request=single_initial_request,
                                single_answer_bytes=single_answer_bytes,
                                remaining_hard=max(512, remaining_hard - deferred_reserve),
                            )
                            if (max_resp_bytes is not None and _is_open_page(attempt, _page_key(item))
                                    and _is_one_line_list(core, spec.view, item)):
                                # The model chose to read on, so the page is what this turn has room for.
                                share = (effective_soft - _LIST_ENVELOPE_BYTES // 2) // (remaining_after + 1)
                                max_resp_bytes = max(max_resp_bytes, min(share, remaining_hard - deferred_reserve))
                            response_item = _retrieve(
                                spec,
                                cell_id,
                                attempt,
                                capability,
                                core,
                                turn_number,
                                index,
                                item,
                                call_sink,
                                citable_package=citable_package,
                                max_window_lines=max_window_lines,
                                max_response_bytes=max_resp_bytes,
                                pages_only=pages_only,
                                whole_row_bytes=whole_row_bytes,
                            )
                    resp_bytes = (
                        len(json.dumps(response_item, separators=separators, sort_keys=True, default=str).encode("utf-8"))
                        + 2
                    )
                    turn_used_bytes += resp_bytes
                    if turn_used_bytes + stub_reserve + len(pending_deferred) * SPECIALIST_FAIR_SHARE_RESERVE_BYTES >= soft_turn_budget:
                        greedy_budget_full = True
                    if turn_used_bytes + stub_reserve >= soft_turn_budget and not pending_specialists:
                        specialist_budget_full = True
                    calls_by_index[index] = call_sink["retrievals"][0]
                    responses_by_index[index] = response_item
            entry["retrievals"].extend(call for call in calls_by_index if call is not None)
            responses = [resp for resp in responses_by_index if resp is not None]
            transcript_full = skipped_for_budget > 0 or turn_used_bytes >= soft_turn_budget
            read_on = [call for call in entry["retrievals"] if call.get("continuation")]
            if read_on and all(call.get("continuation") or call["status"] == "skipped" for call in entry["retrievals"]):
                attempt.free_turns += 1
                execution.allow_page_turn(timeout_seconds=spec.timeout_seconds)
            elif pages_only:
                attempt.paging_closed = True
                execution.allow_page_turn(timeout_seconds=spec.timeout_seconds)
            next_counted_turn = turn_number + 1 - attempt.free_turns
            next_capped = next_counted_turn >= capability.max_turns or attempt.queries >= capability.max_queries
            next_pages = 0 if attempt.paging_closed else len(attempt.open_pages)
            next_free = _free_requests(attempt)
            if spec.role == Role.HYPOTHESIS_HUNTER:
                for call, response in zip(entry["retrievals"], responses, strict=True):
                    call["activity"]["return_sha256"] = sha256_hex(response)
            if attempt.repeated is not None:
                attempt.end(CellStatus.INVALID, GapClass.AUTHORITY_ERROR, attempt.repeated)
                attempt.repair_errors = ("the same request was denied twice; the cell ended without a usable result",)
                return attempt
            added_bytes = len(
                json.dumps(
                    {"turn": turn, "responses": responses},
                    ensure_ascii=False,
                    separators=(",", ":"),
                    default=str,
                ).encode("utf-8")
            )
            added_tokens = (added_bytes + 1) // 2
            # Not the entry's count: that is 0 for a reused answer, which would change the next request.
            reported_input_tokens = turn_usage.effective_input_tokens
            projected_input_tokens = (
                reported_input_tokens + added_tokens
                if type(reported_input_tokens) is int
                else added_tokens
            )
            input_near_cap = (
                (type(reported_input_tokens) is int or added_tokens >= int(spec.max_input_tokens * 0.85))
                and projected_input_tokens >= int(spec.max_input_tokens * 0.85)
            )
            rem_queries = max(0, capability.max_queries - attempt.queries)
            out_of_room = input_near_cap or transcript_full
            if out_of_room and (next_free or attempt.free_turns):
                # The next turn can go on when shortening what the model has read by then makes room for a page.
                soft_total = max(0, soft_turn_budget + prior_transcript_bytes)
                _, freeable = _shorten_read_lists(
                    [*transcript, worker_turn_entry, {"turn": turn_number, "from": "application", "responses": responses}],
                    prior_transcript_bytes + turn_used_bytes, separators)
                out_of_room = (
                    soft_turn_budget - turn_used_bytes + freeable < _page_room(soft_total)
                    or (input_near_cap and projected_input_tokens - freeable // _BYTES_PER_TOKEN_ESTIMATE
                        >= int(spec.max_input_tokens * 0.85))
                )
                if out_of_room and next_pages:
                    attempt.gaps.append(_gap(
                        cell_id, spec, attempt.number, f"turn-{turn_number}", GapClass.BUDGET_GAP,
                        f"lists_not_read_to_the_end: the model's context is full; {next_pages} have more rows: "
                        f"{', '.join(sorted(set(attempt.open_pages.values())))}"[:1024]))
            budget_note = (TRANSCRIPT_BUDGET_NOTE if out_of_room or not (next_free or attempt.free_turns)
                           else TRANSCRIPT_ROOM_NOTE)
            if skipped_for_budget > 0:
                entry["transcript_budget_skipped"] = skipped_for_budget
                attempt.feedback.append(
                    f"turn {turn_number}: skipped {skipped_for_budget} of {total_requests} "
                    f"requests ({budget_note})"
                )
                for call, response_item in zip(entry["retrievals"], responses, strict=True):
                    if response_item.get("code") == "transcript_budget_reached":
                        response_item["reason"] = budget_note
                        if "return_sha256" in call.get("activity", {}):
                            call["activity"]["return_sha256"] = sha256_hex(response_item)
            if skipped_for_budget > 0 and budget_note is TRANSCRIPT_BUDGET_NOTE:
                attempt.gaps.append(
                    _gap(
                        cell_id,
                        spec,
                        attempt.number,
                        f"turn-{turn_number}",
                        GapClass.BUDGET_GAP,
                        f"transcript_budget_reached: skipped {skipped_for_budget} of {total_requests} requests",
                    )
                )
            transcript.append(worker_turn_entry)
            next_final_required = out_of_room or (next_capped and not next_free)
            continuations_only = next_capped and not next_final_required
            if any("shortened_row_bytes" in call for call in entry["retrievals"]):
                freeable = _shorten_read_lists(
                    [*transcript, {"turn": turn_number, "from": "application", "responses": responses}],
                    prior_transcript_bytes + turn_used_bytes, separators)[1] if next_pages or attempt.free_turns else 0
                next_room = 0 if next_final_required or next_capped else _row_budget(
                    soft_turn_budget - turn_used_bytes, soft_total,
                    int(spec.max_input_tokens * 0.85) - projected_input_tokens, freeable,
                ) - worker_turn_bytes - _TRANSCRIPT_ENVELOPE_OVERHEAD_BYTES
                for call, response_item in zip(entry["retrievals"], responses, strict=True):
                    if "shortened_row_bytes" not in call:
                        continue
                    [row] = response_item["results"]
                    needed = (_json_bytes(response_item) - _json_bytes(row) + call["shortened_row_bytes"]
                              + _CURSOR_RESERVE_BYTES)
                    if next_room > 0 and needed <= max(
                            _full_page_bytes(call["tool"], capability),
                            next_room if capability.max_result_bytes is None else 0):
                        row["shortened"]["rest"] = _ROW_WHOLE_NEXT
                        if "return_sha256" in call.get("activity", {}):
                            call["activity"]["return_sha256"] = sha256_hex(response_item)
                        continue
                    attempt.gaps.append(_gap(
                        cell_id, spec, attempt.number, f"turn-{turn_number}/{call['index']}", GapClass.BUDGET_GAP,
                        f"row_not_shown_whole: {call['tool']}: {_short_row(row)}: "
                        f"{json.dumps(row['shortened']['cut'], sort_keys=True)}"[:1024]))
            next_effective_max = 0 if next_final_required else min(
                max_requests_per_turn, next_free + (0 if continuations_only else rem_queries))
            next_effective_min = 0 if next_final_required else min(min_requests_per_turn, max(1, next_effective_max))
            app_turn: dict[str, Any] = {
                "turn": turn_number,
                "from": "application",
                "responses": responses,
                "remaining_queries": rem_queries,
                "remaining_turns": max(0, capability.max_turns + 1 - next_counted_turn),
                "min_requests_this_turn": next_effective_min,
                "max_requests_this_turn": next_effective_max,
                "final_required": next_final_required,
                **({"open_lists": next_pages, "continuations_only": continuations_only} if next_free else {}),
            }
            if skipped_for_budget > 0:
                app_turn["transcript_budget_note"] = budget_note
            transcript.append(app_turn)
            _note_turn_remediation_succeeded(turn_model)
            checkpoint = _capture_turn_checkpoint(
                attempt,
                transcript=transcript,
                previous_catalog_sha256=previous_catalog_sha256,
                previous_given=previous_given,
                deferred_zero_query_final=deferred_zero_query_final,
            )
            break
    raise AssertionError("unreachable: the turns of an attempt are only left by its result")


def _json_bytes(value: Any, separators: tuple[str, str] = (", ", ": ")) -> int:
    return len(json.dumps(value, separators=separators, sort_keys=True, default=str).encode("utf-8"))


def _page_room(soft_total: int) -> int:
    """The transcript bytes that must be free for a turn to read on in a list."""
    return min(DEFAULT_BATCH_TOOL_MAX_RESPONSE_BYTES, soft_total // 2)


def _row_budget(soft_turn: int, soft_total: int, input_tokens: int, freeable: int) -> int:
    """How far the answers of a turn may go for a row larger than its page, so that the next turn can still ask.

    ``input_tokens`` are left until the cell has to answer; an answer is counted there with two bytes per token.
    ``freeable`` bytes come back when the lists read so far are shortened.
    """
    return min(soft_turn - max(0, _page_room(soft_total) - freeable), 2 * input_tokens + freeable // 2)


_SHORT_ROW_KEYS = ("label", "role", "section", "kind", "name", "summary", "rule", "severity", "title", "reason", "id",
                   "path", "file", "line")


def _short_row(row: Any) -> str:
    """One line for a row that has been read: its label, what it is and where."""
    entity = row.get("entity") if isinstance(row, Mapping) and isinstance(row.get("entity"), Mapping) else row
    if not isinstance(entity, Mapping):
        return str(entity)[:160]
    facts = {**entity, "label": row.get("label") or entity.get("label")}
    if facts["label"]:
        facts.pop("id", None)
    parts = [str(facts[key])[:96] for key in _SHORT_ROW_KEYS
             if isinstance(facts.get(key), (str, int)) and facts[key] != ""]
    location = entity.get("location")
    if isinstance(location, Mapping) and (place := location.get("path") or location.get("file")):
        parts.append(f"{place}:{location.get('start_line', '?')}")
    return " | ".join(parts)[:240]


def _shorten_read_lists(transcript: Sequence[Mapping[str, Any]], needed: int,
                        separators: tuple[str, str]) -> tuple[list[dict[str, Any]], int]:
    """The transcript with its oldest list pages shortened until ``needed`` bytes are free, and the bytes freed.

    First every row of a page becomes one line, then whole turns that only read pages are folded into one entry with
    the rows read per list, so that a list of any length fits. The model has read these pages, and ``expand`` shows a
    row again. Entries are replaced, never changed, because earlier requests and checkpoints hold them; the result
    depends on the arguments alone, so that a repeated attempt sends the same requests.
    """
    turns = [dict(turn) for turn in transcript]
    freed = 0

    def is_page(response: Any) -> bool:
        return (isinstance(response, Mapping) and response.get("status") in ("ok", "timeout")
                and "list_complete" in response)

    for position, turn in enumerate(turns):
        if freed >= needed:
            return turns, freed
        if turn.get("from") != "application" or not any(is_page(item) for item in turn.get("responses", ())):
            continue
        shorter = []
        for response in turn["responses"]:
            if is_page(response) and any(not isinstance(row, str) for row in response.get("results", ())):
                short = {"index": response["index"], "status": response["status"], "tool": response.get("tool"),
                         "shortened": True, "list_complete": response["list_complete"], "results": [],
                         **({"timed_out": True} if response.get("timed_out") else {}),
                         "rows_read": [_short_row(row) for row in response["results"]]}
                response = min((short, response), key=lambda item: _json_bytes(item, separators))
            shorter.append(response)
        changed = {**turn, "responses": shorter}
        freed += _json_bytes(turn, separators) - _json_bytes(changed, separators)
        turns[position] = changed
    kept: list[dict[str, Any]] = []
    folded: dict[str, Any] | None = None
    lists: dict[str, dict[str, Any]] = {}
    position = 0
    while position < len(turns):
        turn = turns[position]
        answer = turns[position + 1] if position + 1 < len(turns) else {}
        responses = answer.get("responses") or ()
        if "lists_read" in turn:
            folded = dict(turn)
            lists = {_list_key(item["request"]): dict(item) for item in turn["lists_read"]}
            kept.append(folded)
            position += 1
            continue
        if (freed >= needed or turn.get("from") != "worker" or answer.get("from") != "application"
                or not any(is_page(item) for item in responses)
                or not all(is_page(item) or item.get("status") == "skipped" for item in responses)):
            kept.append(turn)
            position += 1
            continue
        before = _json_bytes([turn, answer] + ([folded] if folded else []), separators)
        if folded is None:
            folded = {"from": "application",
                      "note": "You read rows of these lists in earlier turns; they were taken out of this conversation "
                              "to make room. Their labels stay valid: expand(label=...) shows a row again, and the "
                              "request without a cursor starts its list again."}
            kept.append(folded)
        for response in responses:
            if not is_page(response):
                continue
            asked = normalize_request(turn["content"]["requests"][response["index"]])
            request = {"tool": asked["tool"], "parameters": {
                key: value for key, value in asked["parameters"].items() if key not in {"cursor", "offset", "limit"}}}
            item = lists.setdefault(_list_key(request), {"request": request, "pages": 0, "rows": 0})
            item["pages"] += 1
            item["rows"] += len(response.get("rows_read") or response.get("results") or ())
            if response.get("timed_out"):
                item["timed_out"] = item.get("timed_out", 0) + 1        # else no rows would read as an empty list
        folded.update(turn=answer["turn"], lists_read=list(lists.values()))
        freed += before - _json_bytes([folded], separators)
        position += 2
    return kept, freed


def _list_key(request: Mapping[str, Any]) -> str:
    return json.dumps(_plain(request), sort_keys=True, default=str)


def _read_excerpt(core: Any, parameters: Mapping[str, Any], *,
                  max_window_lines: int = DEFAULT_MAX_WINDOW_LINES) -> dict[str, Any]:
    response = core.read_excerpt(**dict(parameters))
    rows = response.get("results")
    if not isinstance(rows, list) or not rows:
        return response
    capped: list[Any] = []
    changed = False
    for row in rows:
        if isinstance(row, Mapping) and isinstance(row.get("excerpt"), str):
            lines = row["excerpt"].splitlines()
            if len(lines) > max_window_lines:
                start = row.get("excerpt_start_line")
                end = (start + max_window_lines - 1) if type(start) is int else row.get("excerpt_end_line")
                row = {
                    **row,
                    "excerpt": "\n".join(lines[:max_window_lines]),
                    "excerpt_end_line": end,
                    "excerpt_truncated": True,
                }
                changed = True
        capped.append(row)
    return {**response, "results": capped} if changed else response


def _as_source_read(request: Any, view: Any) -> dict[str, Any] | None:
    """The ``read_source`` request for a file named in the shape of another tool; ``None`` for every other request."""
    if not isinstance(request, Mapping) or not isinstance(parameters := request.get("parameters"), Mapping):
        return None
    tool, path, line, end, character = request.get("tool"), None, None, None, None
    if not isinstance(tool, str):
        return None
    if tool == EXPAND_TOOL and set(parameters) <= {"files", "offset"}:
        path, offset = parameters.get("files"), parameters.get("offset")
        if not isinstance(path, str) or view is not None and path in getattr(view, "files", ()) or is_context_group(
                view, path):
            return None
        if type(offset) is int and offset > 0:
            line, end = offset + 1, 10_000_000
    elif tool in {"find", "search", "read_excerpt", READ_SOURCE_TOOL}:
        locator = parameters.get("locator")
        if isinstance(parameters.get("path"), str) and "identity" not in parameters:
            path, line, end, character = (parameters.get(key) for key in ("path", "line", "end_line", "character"))
        elif tool != READ_SOURCE_TOOL and isinstance(locator, Mapping) and (
                {"end_line", "character"} & set(locator) or tool != "find"):
            path, line, end, character = (locator.get(key) for key in ("path", "line", "end_line", "character"))
    if not isinstance(path, str) or "." not in path and "/" not in path:
        return None
    name = parameters.get("name", parameters.get("query") if tool == "search" else None)
    return {"tool": READ_SOURCE_TOOL, "parameters": {
        **({"name": name} if isinstance(name, str) and name and line is None else {}),
        "locator": {"path": path, **({"line": line} if line is not None else {}),
                    **({"end_line": end} if line is not None and end is not None else {}),
                    **({"character": character} if line is not None and character is not None else {})}}}


def _read_source(core: Any, tool: str, parameters: Mapping[str, Any], capability: CellCapability, *,
                 max_window_lines: int, room: int | None) -> dict[str, Any]:
    """``read_source``, or ``read_excerpt`` in a cell that has it: a function's name then stands for the function."""
    from appsec_review.review.source_reads import source_reads
    reader = source_reads(core, job_id=_CALLER.get().get("job_id") or "job_inference_security_review")
    if tool == READ_SOURCE_TOOL:
        if reader is None:
            raise RetrievalGap("the source snapshot can't be read")
        # Where graph rows are bound to a scope, one is judged by the rest of its row, which this answer doesn't have:
        # named after it, the lines would be dropped with it.
        bound = capability.graph_scopes or capability.read_view_sha256 is None
        indexes = tuple(name for name in capability.indexes if not bound or name != GRAPH_INDEX) or ("source",)
        response = reader.answer(parameters, indexes=indexes, max_lines=max_window_lines, room=room)
    else:
        response = core.read_excerpt(**dict(parameters))
        rows = response.get("results")
        row = rows[0] if isinstance(rows, list) and len(rows) == 1 and isinstance(rows[0], Mapping) else {}
        location = row.get("location") if isinstance(row.get("location"), Mapping) else {}
        path, line, end = (location.get(key) for key in ("path", "start_line", "end_line"))
        whole_file = row.get("kind") == "source_file"
        if (reader is None or not isinstance(path, str) or type(line) is not int
                or not (whole_file or row.get("kind") == "symbol" and end == line)):
            return _read_excerpt(core, parameters, max_window_lines=max_window_lines)
        file, _problem = reader.file(path)
        if file is None or line > len(file.lines):
            return _read_excerpt(core, parameters, max_window_lines=max_window_lines)
        place = reader.place(file, None if whole_file else line, indexes=capability.indexes,
                             max_lines=max_window_lines, room=(room or 32 * 1024) - _json_bytes([row]))
        if not whole_file and "function" not in place:
            return _read_excerpt(core, parameters, max_window_lines=max_window_lines)
        kept = {key: value for key, value in row.items() if key != "excerpt_truncated"}
        response = {**response, "truncated": bool(place.get("excerpt_truncated")), "results": [{**kept, **{
            key: value for key, value in place.items() if key not in {"identity", "kind", "index", "name"}}}]}
    if capability.scanner_blind:
        response = sanitize_retrieval_response(tool, response, capability=capability, scanner_blind=True)
    if not response.get("results") and not response.get("coverage_gaps"):
        # Without a reason an empty answer would read as "there is nothing".
        response = {**response, "coverage_gaps": ["the lines can't be shown here. This doesn't mean that there is nothing"]}
    return response


def _effective_result_bytes(capability: CellCapability, max_response_bytes: int | None) -> int | None:
    limits = [bound for bound in (capability.max_result_bytes, max_response_bytes) if bound is not None]
    return min(limits) if limits else None


def _request_tool_name(request: Any) -> str | None:
    norm = normalize_request(request)
    tool = norm.get("tool") if isinstance(norm, Mapping) else None
    return tool if isinstance(tool, str) and tool in TOOL_SCHEMAS else None


def _per_call_max_response_bytes(
    tool: str | None,
    capability: CellCapability,
    *,
    single_initial_request: bool,
    remaining_hard: int,
    fair_share_cap: int | None = None,
    single_answer_bytes: int | None = None,
) -> int | None:
    if single_initial_request:
        return single_answer_bytes
    bound = max(512, remaining_hard)
    if tool in GREEDY_DISCOVERY_TOOLS:
        bound = min(bound, GREEDY_TOOL_MAX_RESPONSE_BYTES)
    elif capability.max_result_bytes is None:
        bound = min(bound, DEFAULT_BATCH_TOOL_MAX_RESPONSE_BYTES)
    if fair_share_cap is not None:
        bound = min(bound, max(1024, fair_share_cap))
    return bound


def _can_preauthorize_specialist(
    request: Any,
    *,
    capability: CellCapability,
    core: Any,
    view: Any,
    attempt: _Attempt,
    citable_package: set[str],
) -> bool:
    auth_granted = attempt.seen | citable_package
    adapted, _ = adapt_graph_request(
        core,
        request,
        capability=capability,
        labels=attempt.labels.labels,
        seen=auth_granted,
    )
    decision = capability.authorize(
        adapted,
        queries_used=attempt.queries,
        granted=auth_granted,
        labels=attempt.labels.labels,
        locator_paths=view.locator_paths if view is not None else frozenset(),
    )
    return not isinstance(decision, AuthorityDenied)


def _schedule_turn_requests(
    requests_batch: Sequence[Any],
    *,
    capability: CellCapability,
    core: Any,
    view: Any,
    attempt: _Attempt,
    citable_package: set[str],
    remaining_queries: int,
) -> tuple[list[int], set[int], set[int]]:
    """Order multi-query batch execution so distinct specialist tools run first with reserved fair-share budget."""
    total = len(requests_batch)
    if total <= 1:
        return list(range(total)), set(), set()
    window_end = min(total, remaining_queries) if remaining_queries > 0 else 0
    seen_specialist_tools: set[str] = set()
    priority_specialists: list[int] = []
    deferred_specialists: set[int] = set()
    others_in_window: list[int] = []
    for idx in range(window_end):
        tool = _request_tool_name(requests_batch[idx])
        if tool in SPECIALIST_HIGH_SIGNAL_TOOLS and tool not in seen_specialist_tools:
            seen_specialist_tools.add(tool)
            if _can_preauthorize_specialist(
                requests_batch[idx],
                capability=capability,
                core=core,
                view=view,
                attempt=attempt,
                citable_package=citable_package,
            ):
                priority_specialists.append(idx)
            else:
                deferred_specialists.add(idx)
                others_in_window.append(idx)
        else:
            others_in_window.append(idx)
    overflow = list(range(window_end, total))
    distinct_specialists = set(priority_specialists) | deferred_specialists
    return [*priority_specialists, *others_in_window, *overflow], distinct_specialists, deferred_specialists


def effective_max_transcript_bytes(
    max_input_tokens: int,
    max_transcript_bytes: int | None = None,
) -> int | None:
    """Return the effective cumulative transcript byte target for ``max_input_tokens``."""
    if max_transcript_bytes is not None:
        return int(max_transcript_bytes)
    if int(max_input_tokens) >= LARGE_CONTEXT_MIN_INPUT_TOKENS:
        return DEFAULT_LARGE_CONTEXT_TRANSCRIPT_BYTES
    return None


def _next_turn_transcript_budgets(
    spec: CellSpec,
    *,
    cell_id: str,
    task_input: Mapping[str, Any],
    previous_catalog_sha256: str | None,
    effective_reasoning: str,
    turn_number: int,
    max_turns: int,
    turn_prompt_bytes: int,
    prior_transcript_bytes: int,
    reported_input_tokens: int | None,
    max_transcript_bytes: int | None = None,
) -> tuple[int, int]:
    """Return ``(soft_turn_budget_bytes, hard_turn_budget_bytes)`` for new transcript additions."""
    from appsec_review.inference.request import review_prompt_metrics

    probe_turn = {
        "turn": turn_number,
        "from": "application",
        "remaining_queries": 0,
        "remaining_turns": max(0, max_turns - turn_number),
        "min_requests_this_turn": 0,
        "max_requests_this_turn": 0,
        "final_required": True,
    }
    next_probe = ReviewModelRequest(
        schema=TURN_SCHEMA,
        role=Role(spec.role).value,
        persona=spec.persona,
        stack_profile=spec.stack_profile,
        guidance_bundle_sha256=spec.guidance_bundle_sha256,
        guidance_text=spec.guidance_text,
        task_input={
            **task_input,
            "artifact_admission": {
                **task_input["artifact_admission"],
                "previous_catalog_sha256": previous_catalog_sha256,
            },
        },
        transcript=(probe_turn,),
        provider=spec.provider,
        model=spec.model,
        reasoning=effective_reasoning,
        max_input_tokens=spec.max_input_tokens,
        max_output_tokens=spec.max_output_tokens,
        repair_errors=(),
        cell_id=cell_id,
    )
    probe_metrics = review_prompt_metrics(next_probe)
    base_prompt_bytes = max(0, int(probe_metrics["prompt_bytes"]) - int(probe_metrics["transcript_bytes"]))
    max_prompt_bytes = int(spec.max_input_tokens) * _BYTES_PER_TOKEN_ESTIMATE
    raw_headroom = max_prompt_bytes - base_prompt_bytes
    synthetic_mock_tokens = raw_headroom < max_prompt_bytes // 4 and (
        turn_prompt_bytes > max_prompt_bytes
        or (
            type(reported_input_tokens) is int
            and 0 < reported_input_tokens <= spec.max_input_tokens
            and turn_prompt_bytes > reported_input_tokens * 8
        )
    )
    target_cap = effective_max_transcript_bytes(spec.max_input_tokens, max_transcript_bytes)
    is_large_context = int(spec.max_input_tokens) >= LARGE_CONTEXT_MIN_INPUT_TOKENS
    if raw_headroom > 0 and not synthetic_mock_tokens:
        if max_transcript_bytes is not None:
            soft_total = min(int(max_transcript_bytes), int(raw_headroom * _HARD_TRANSCRIPT_HEADROOM_RATIO))
            hard_total = min(max(int(max_transcript_bytes), int(max_transcript_bytes * 1.10)), int(raw_headroom * 0.90))
        elif target_cap is not None:
            soft_total = min(target_cap, int(raw_headroom * 0.70))
            hard_total = min(int(target_cap * 1.10), int(raw_headroom * _HARD_TRANSCRIPT_HEADROOM_RATIO))
        else:
            soft_total = int(raw_headroom * _SAFE_TRANSCRIPT_HEADROOM_RATIO)
            hard_total = int(raw_headroom * _HARD_TRANSCRIPT_HEADROOM_RATIO)
        soft_turn = soft_total - prior_transcript_bytes
        hard_turn = hard_total - prior_transcript_bytes
        if type(reported_input_tokens) is int and 0 < reported_input_tokens <= spec.max_input_tokens:
            rem_tokens = max(0, int(spec.max_input_tokens) - reported_input_tokens)
            min_bpt = 2.2 if is_large_context else 1.6
            soft_ratio = 0.75 if (is_large_context and max_transcript_bytes is None) else _SAFE_TRANSCRIPT_HEADROOM_RATIO
            empirical_bpt = (
                min(float(_BYTES_PER_TOKEN_ESTIMATE), max(min_bpt, (turn_prompt_bytes / reported_input_tokens) * 0.85))
                if turn_prompt_bytes >= reported_input_tokens
                else float(_BYTES_PER_TOKEN_ESTIMATE)
            )
            rem_bytes = int(rem_tokens * empirical_bpt)
            soft_turn = min(soft_turn, int(rem_bytes * soft_ratio))
            hard_turn = min(hard_turn, int(rem_bytes * _HARD_TRANSCRIPT_HEADROOM_RATIO))
        return soft_turn, hard_turn

    rem_tokens = (
        max(0, int(spec.max_input_tokens) - reported_input_tokens)
        if type(reported_input_tokens) is int and 0 <= reported_input_tokens <= spec.max_input_tokens
        else max(0, int(spec.max_input_tokens))
    )
    rem_bytes = rem_tokens * _BYTES_PER_TOKEN_ESTIMATE
    soft_fallback = int(rem_bytes * _SAFE_TRANSCRIPT_HEADROOM_RATIO)
    hard_fallback = int(rem_bytes * _HARD_TRANSCRIPT_HEADROOM_RATIO)
    if max_transcript_bytes is not None:
        soft_fallback = min(soft_fallback, max_transcript_bytes - prior_transcript_bytes)
        hard_fallback = min(hard_fallback, int(max_transcript_bytes * 1.10) - prior_transcript_bytes)
    return soft_fallback, hard_fallback


def _skip_for_transcript_budget(
    capability: CellCapability,
    attempt: _Attempt,
    index: int,
    request: Any,
    entry: dict[str, Any],
) -> dict[str, Any]:
    norm = normalize_request(request)
    tool = norm.get("tool") if isinstance(norm, Mapping) else None
    tool = tool if isinstance(tool, str) and tool in TOOL_SCHEMAS else "<unknown>"
    call: dict[str, Any] = {
        "index": index,
        "tool": tool,
        "filter_sha256": sha256_hex(_plain(norm)),
        "status": "skipped",
        "reason": TRANSCRIPT_BUDGET_NOTE,
        "result_count": 0,
        "truncated": True,
        "bytes": 0,
    }
    if capability.role == Role.HYPOTHESIS_HUNTER:
        activity = hunter_activity.safe_parameters(request, capability, attempt.labels, attempt.seen)
        activity["adapted"] = False
        call["activity"] = activity
    entry["retrievals"].append(call)
    return {
        "index": index,
        "status": "skipped",
        "tool": tool,
        "code": "transcript_budget_reached",
        "reason": TRANSCRIPT_BUDGET_NOTE,
        "results": [],
        "truncated": True,
        "counted_as_query": False,
    }


def _denied_response(index: int, request: Any, decision: AuthorityDenied,
                     capability: CellCapability) -> dict[str, Any]:
    return {"index": index, "status": "denied", "code": decision.code, "reason": decision.reason,
            "corrected": corrected_shape(request, decision.code, capability.tools, capability=capability),
            "counted_as_query": decision.code != "query_cap_exceeded"}


def _asks_for_private_index(core: Any, capability: CellCapability, attempt: _Attempt, cell_id: str,
                            turn: int, request: Any) -> bool:
    """True, with an issue logged for the operator, when a cell asks for an index it may not know about."""
    norm = normalize_request(request)
    if not isinstance(norm, Mapping):
        return False
    asked = private_index.asked_for(norm.get("tool"), norm.get("parameters"))
    if asked is None:
        return False
    private_index.record_issue(
        getattr(core, "run_root", None), job_id=_CALLER.get().get("job_id"), asked=asked, request=_plain(norm),
        role=capability.role, attempt=attempt.number, cell_id=cell_id, turn=turn)
    return True


def _retrieve(spec: CellSpec, cell_id: str, attempt: _Attempt, capability: CellCapability, core: Any,
              turn: int, index: int, request: Any, entry: dict[str, Any], *,
              citable_package: set[str] | frozenset[str] = frozenset(),
              max_window_lines: int = DEFAULT_MAX_WINDOW_LINES,
              max_response_bytes: int | None = None, pages_only: bool = False,
              whole_row_bytes: int | None = None) -> dict[str, Any]:
    """Run one model request. A denial is feedback (code, reason, corrected shape), never a gap by itself.

    Reading on in an open list is free: it costs no query, and it is all that ``pages_only`` lets through.
    """
    view = spec.view
    base_granted = attempt.seen | set(citable_package)
    original = request
    orig_norm = normalize_request(original)
    orig_params = orig_norm.get("parameters") if isinstance(orig_norm, Mapping) else None
    orig_raw_subject = orig_params.get("subject") if isinstance(orig_params, Mapping) else None
    orig_resolved_subject = (
        attempt.labels.labels.get(orig_raw_subject, orig_raw_subject)
        if isinstance(orig_raw_subject, str)
        else None
    )
    orig_subject_in_scope = bool(
        isinstance(orig_resolved_subject, str)
        and (capability.entity_in_scope(orig_resolved_subject) or orig_resolved_subject in base_granted)
    )
    unanswered: list[str] = []
    request, notes = adapt_graph_request(
        core,
        request,
        capability=capability,
        labels=attempt.labels.labels,
        seen=base_granted,
        gaps_out=unanswered,
    )
    auth_granted: set[str] | frozenset[str] = base_granted
    if (
        orig_subject_in_scope
        and isinstance(request, Mapping)
        and request.get("tool") == QUERY_CODE_GRAPH
        and isinstance(request.get("parameters"), Mapping)
    ):
        adapted_subject = request["parameters"].get("subject")
        if (
            isinstance(adapted_subject, str)
            and _LOGICAL_ID.fullmatch(adapted_subject)
            and not (capability.scanner_blind and adapted_subject.startswith(TOOL_OBSERVATION_PREFIX))
        ):
            auth_granted = base_granted | {adapted_subject}
    if (
        isinstance(request, Mapping)
        and request.get("tool") == EXPAND_TOOL
        and isinstance(request.get("parameters"), Mapping)
    ):
        expand_params = request["parameters"]
        if {"label"} <= set(expand_params) <= {"label", "offset"} and is_context_group(view, expand_params["label"]):
            request = {**request, "parameters": {
                "files" if key == "label" else key: value for key, value in expand_params.items()}}
        elif "files" in expand_params and "label" not in expand_params and "ref" not in expand_params:
            raw_files = expand_params["files"]
            if isinstance(raw_files, (list, tuple)) and len(raw_files) == 1 and isinstance(raw_files[0], str):
                expand_params = {**expand_params, "files": raw_files[0]}
                request = {**request, "parameters": expand_params}
            file_candidate = expand_params.get("files")
            if (
                isinstance(file_candidate, str)
                and (view is None or file_candidate not in getattr(view, "files", ()))
                and file_candidate in attempt.labels.labels
            ):
                request = {
                    **request,
                    "parameters": {
                        **{k: v for k, v in expand_params.items() if k != "files"},
                        "label": file_candidate,
                    },
                }
    if READ_SOURCE_TOOL in capability.tools and (as_read := _as_source_read(request, view)) is not None:
        request = as_read
        notes = [*notes, f"answered with {json.dumps(as_read, sort_keys=True)}"]
    page = _page_key(request)
    short_row = _short_row_asked_for(request, attempt)
    free = _is_open_page(attempt, page) or short_row is not None
    request = _with_full_page(request, core, capability, reads_on=free)
    if free:
        queries_used = min(attempt.queries, capability.max_queries - 1)
    else:
        queries_used = capability.max_queries if pages_only else attempt.queries
    decision = capability.authorize(
        request, queries_used=queries_used, granted=auth_granted, labels=attempt.labels.labels,
        locator_paths=view.locator_paths if view is not None else frozenset())
    if (pages_only and not free and isinstance(decision, AuthorityDenied) and decision.code == "query_cap_exceeded"):
        decision = replace(decision, reason="the query and turn budget is used up; only open lists can be read on, "
                                            "each with the continuation its last answer gave, and one-line rows "
                                            "be expanded, each once")
    _missing_expand_file_reason = (
        "the cell package has no such file label; use expand(label=...) on an entity label or "
        "find(locator=...)/read_excerpt(identity=...)"
    )
    if (
        not isinstance(decision, AuthorityDenied)
        and decision.tool == EXPAND_TOOL
        and "files" in decision.parameters
        and (view is None or str(decision.parameters["files"]) not in getattr(view, "files", ()))
        and not is_context_group(view, decision.parameters["files"])
    ):
        decision = AuthorityDenied("unknown_label", _missing_expand_file_reason, decision.filter_sha256)
    elif (
        isinstance(decision, AuthorityDenied)
        and decision.code in {"schema_violation", "path_like_value"}
        and isinstance(request, Mapping)
        and request.get("tool") == EXPAND_TOOL
        and isinstance(request.get("parameters"), Mapping)
        and set(request["parameters"]) - {"offset"} == {"files"}
        and (view is None or not getattr(view, "files", ()))
    ):
        raw_files = request["parameters"]["files"]
        if (isinstance(raw_files, str) and bool(raw_files)) or (
            isinstance(raw_files, (list, tuple))
            and bool(raw_files)
            and all(isinstance(item, str) and bool(item) for item in raw_files)
        ):
            decision = AuthorityDenied("unknown_label", _missing_expand_file_reason, decision.filter_sha256)
    tool = request.get("tool") if isinstance(request, Mapping) else None
    tool = tool if isinstance(tool, str) and tool in TOOL_SCHEMAS else "<unknown>"
    call: dict[str, Any] = {"index": index, "tool": tool, "filter_sha256": decision.filter_sha256}
    if capability.role == Role.HYPOTHESIS_HUNTER:
        activity = hunter_activity.safe_parameters(original, capability, attempt.labels, attempt.seen)
        activity["adapted"] = bool(notes or original != normalize_request(request))
        if not isinstance(decision, AuthorityDenied):
            effective = hunter_activity.safe_parameters({"tool": decision.tool, "parameters": decision.parameters},
                                                        capability, attempt.labels, auth_granted)
            activity.update(effective_parameters=effective["parameters"], effective_omitted=effective["omitted"])
        call["activity"] = activity
    entry["retrievals"].append(call)
    private = _asks_for_private_index(core, capability, attempt, cell_id, turn, original)
    if private and isinstance(decision, AuthorityDenied):
        # The answer of any unknown name. It is not counted, so that asking again can never end the attempt.
        call.update(status="denied", denial_code=decision.code)
        return _denied_response(index, request, decision, capability)
    if unanswered and isinstance(decision, AuthorityDenied) and decision.code == "schema_violation":
        # The subject may stand for one that the mode takes. That lookup failed; the request did not.
        attempt.queries += 1
        call.update(status="tool_error", error_class=RetrievalGap.__name__)
        if "activity" in call:
            call["activity"]["error_code"] = "retrieval_gap"
        attempt.gaps.append(_gap(cell_id, spec, attempt.number, f"{turn}/{index}", GapClass.COVERAGE_GAP,
                                 f"tool_error:{tool}:{unanswered[0]}"))
        return {"index": index, "status": "tool_error", "tool": tool, "error_class": RetrievalGap.__name__,
                "coverage_gaps": unanswered}

    def refuse(decision: AuthorityDenied, *, counted: bool = False) -> dict[str, Any]:
        attempt.denials += 1
        if decision.code != "query_cap_exceeded" and not counted:
            attempt.queries += 1                      # a denied request costs one query from the budget
        call.update(status="denied", denial_code=decision.code)
        attempt.security_events.append({
            "event": "REVIEW_CELL_AUTHORITY_DENIED", "cell_id": cell_id, "attempt": attempt.number,
            "turn": turn, "request_index": index, "tool": tool, "denial_code": decision.code,
            "filter_sha256": decision.filter_sha256,
            "capability_sha256": capability.capability_sha256})
        key = (decision.filter_sha256, decision.code)
        attempt.denied[key] = attempt.denied.get(key, 0) + 1
        if attempt.denied[key] >= MAX_IDENTICAL_DENIALS and attempt.repeated is None:
            attempt.repeated = f"repeated_denial:{decision.code}:{tool}"
            if "activity" not in call:
                shown = json.dumps(request, sort_keys=True, default=str, ensure_ascii=True)[:120]
                attempt.repeated += f" {shown}"
        return _denied_response(index, request, decision, capability)

    if isinstance(decision, AuthorityDenied):
        return refuse(decision)
    if not free:
        attempt.queries += 1
    try:
        result_byte_limit = _effective_result_bytes(capability, max_response_bytes)
        if decision.tool == EXPAND_TOOL:
            scope = (core.application_query(EXPAND_TOOL, decision.parameters, query_sha256=decision.filter_sha256)
                     if hasattr(core, "application_query") else nullcontext())
            with scope as complete:
                response, skipped, sublists = _expand(
                    spec, attempt, capability, core, decision, citable_package=citable_package,
                    page_bytes=_full_page_bytes(EXPAND_TOOL, capability, max_response_bytes),
                    line_bytes=_list_bytes(capability, max_response_bytes))
                result = _query_result(
                    decision,
                    response,
                    capability,
                    attempt,
                    view,
                    call,
                    index,
                    notes,
                    skipped,
                    max_response_bytes=max_response_bytes,
                    core=core,
                    sublists=sublists,
                    page=page,
                    free=free,
                    short_row=short_row,
                    whole_row_bytes=whole_row_bytes,
                )
                if complete is not None:
                    complete(result)
                return result
        elif decision.tool == "query_cfg_function":
            # Charge the same JSON the worker sees, including escaped Unicode, the citation label and wrapper.
            # The lookup may run in another process, so it gets a number of bytes and never a function.
            preview_labels = deepcopy(attempt.labels) if result_byte_limit is not None else None

            def size_of(page: Mapping[str, Any]) -> int:
                preview, _ = _bound(tool, page, capability, attempt.seen,
                                    locator_paths=view.locator_paths if view is not None else None, trim=False)
                _label_rows(preview["results"], preview_labels)
                timed_out = page.get("status") == "timeout"
                return len(json.dumps({"index": index, "status": "timeout" if timed_out else "ok", **preview,
                                       **({"timed_out": True} if timed_out else {})}, sort_keys=True,
                                      default=str).encode())

            def ask(cell_bytes: int) -> dict[str, Any]:
                return core.query_cfg_function(**decision.parameters, _cell_line=decision.line,
                                               _cell_bytes=cell_bytes)

            if result_byte_limit is None:
                response = ask(sys.maxsize)
            else:
                empty = {"results": [], "coverage_gaps": [], "next_cursor": None}
                wrapper = size_of({"results": [], "coverage_gaps": [], "pagination": {"next_cursor": None}}) \
                    - len(json.dumps(empty, sort_keys=True))
                room = result_byte_limit - wrapper - _ROW_LABEL_BYTES
                response = ask(max(0, room))
                while room > 0 and (over := size_of(response) - result_byte_limit) > 0:
                    room -= over
                    response = ask(max(0, room))
            if result_byte_limit is not None and size_of(response) > result_byte_limit:
                # Even a terminal gap or timeout must fit its envelope.
                if "activity" in call:
                    rows = response.get("results")
                    call["activity"]["lookup_rows"] = len(rows) if isinstance(rows, (list, tuple)) else None
                response = {**response, "results": [], "pagination": {"next_cursor": None}, "truncated": True,
                            "gaps_truncated": True, "coverage_gaps": ["CFG result cannot fit the cell byte cap"]}
                if size_of(response) > result_byte_limit:
                    raise RetrievalGap("CFG result envelope cannot fit the cell byte cap")
        elif decision.tool == READ_SOURCE_TOOL or decision.tool == "read_excerpt" and READ_SOURCE_TOOL in capability.tools:
            response = _read_source(core, decision.tool, decision.parameters, capability,
                                    max_window_lines=max_window_lines, room=result_byte_limit)
        elif decision.tool == "read_excerpt":
            response = _read_excerpt(core, decision.parameters, max_window_lines=max_window_lines)
        elif _fills_pages(core, decision.tool, decision.parameters):
            response = lookup(core, decision.tool)(
                **dict(decision.parameters), **_order_arguments(decision.tool, view),
                _cell_bytes=_list_bytes(capability, max_response_bytes))
        else:
            response = lookup(core, decision.tool)(**dict(decision.parameters))
    except IntegrityError:
        raise
    except RetrievalIntegrityError as exc:
        raise IntegrityError(f"retrieval core integrity failure: {type(exc).__name__}") from exc
    except RequestError as exc:
        # The index is fine; what the model asked for is not.
        wrong_cursor = isinstance(exc, CursorError)
        return refuse(AuthorityDenied(
            "invalid_cursor" if wrong_cursor else "invalid_request",
            "the cursor does not belong to this request; copy next_cursor unchanged and keep the other parameters, or "
            "leave the cursor out to start the list again" if wrong_cursor else str(exc)[:200],
            decision.filter_sha256), counted=not free)
    except (RetrievalGap, ValueError, LookupError) as exc:
        raise_machine_fault(exc)
        if not _concerns_one_request(exc):
            raise
        # The ledger retains the failure site; the hunter projection never echoes raw parameters or exceptions.
        site, frames = _failure_site(exc)
        call.update(status="tool_error", error_class=type(exc).__name__)
        if "activity" in call:
            call["activity"]["error_code"] = next(code for kind, code in (
                (RetrievalGap, "retrieval_gap"), (ValueError, "invalid_value"), (LookupError, "lookup_error"))
                if isinstance(exc, kind))
        else:
            call.update(request=_bounded_parameters(decision.parameters), traceback=frames)
        attempt.gaps.append(_gap(cell_id, spec, attempt.number, f"{turn}/{index}", GapClass.COVERAGE_GAP,
                                 f"tool_error:{decision.tool}:{type(exc).__name__} at {site}"))
        if not isinstance(exc, RetrievalGap):
            from appsec_review.runtime import execution_safety as safety
            safety.fail(f"retrieval failed: {type(exc).__name__}", action=f"review.{decision.tool}")
        return {"index": index, "status": "tool_error", "tool": decision.tool,
                "error_class": type(exc).__name__}
    return _query_result(
        decision,
        response,
        capability,
        attempt,
        view,
        call,
        index,
        notes,
        (),
        max_response_bytes=max_response_bytes,
        core=core,
        page=page,
        free=free,
        short_row=short_row,
        whole_row_bytes=whole_row_bytes,
    )


def _page_key(request: Any) -> str | None:
    """What a request reads: a place in a list (its cursor, or an offset in a package file) or the request itself."""
    norm = normalize_request(request)
    parameters = norm.get("parameters") if isinstance(norm, Mapping) else None
    if not isinstance(parameters, Mapping):
        return None
    if isinstance(cursor := parameters.get("cursor"), str) and cursor:
        return f"cursor:{cursor}"
    if norm.get("tool") == EXPAND_TOOL and "files" in parameters and type(parameters.get("offset")) is int:
        return f"file:{parameters['files']}:{parameters['offset']}"
    return "request:" + sha256_hex({"tool": str(norm.get("tool")), "parameters": {
        str(key): value for key, value in _plain(parameters).items() if key != "limit"}})


def _reads_a_list(tool: str) -> bool:
    return tool == EXPAND_TOOL or "cursor" in TOOL_SCHEMAS.get(tool, {}).get("properties", {})


def _stopped_short(tool: str, response: Mapping[str, Any]) -> bool:
    """Whether the tool left rows of the list out that no cursor brings."""
    return (bool(response.get("truncated")) and tool not in _DEPTH_BOUNDED_TOOLS
            and (response.get("pagination") or {}).get("next_cursor") is None)


def _list_name(tool: str, parameters: Mapping[str, Any]) -> str:
    chosen = next((parameters[key] for key in ("files", "mode", "query_set", "kind")
                   if isinstance(parameters.get(key), str)), None)
    return f"{tool}({chosen})" if chosen else tool


def _brings_a_page_of_full_rows(capability: CellCapability, request: Any) -> bool:
    """Whether a cursor (or ``continue_with``) brings what this answer leaves out, so that it gets the size of a page.

    That holds for all that a cell asks for first, too: only the number of rows would limit such an answer, and 100
    full rows can fill the whole conversation.
    """
    tool = _request_tool_name(request)
    return tool is not None and capability.max_result_bytes is None and _reads_a_list(tool)


def _is_open_page(attempt: _Attempt, page: str | None) -> bool:
    return page is not None and page in attempt.open_pages and page not in attempt.used_pages


def _free_requests(attempt: _Attempt) -> int:
    """How many requests the cell may still send that use no query: list pages, and full rows of one-line rows."""
    return 0 if attempt.paging_closed else len(attempt.open_pages) + len(attempt.short_rows)


def _short_row_asked_for(request: Any, attempt: _Attempt) -> str | None:
    """The one-line row that this ``expand`` asks to see in full for the first time: its identity or group label."""
    norm = normalize_request(request)
    if not isinstance(norm, Mapping) or norm.get("tool") != EXPAND_TOOL:
        return None
    parameters = norm.get("parameters")
    if not isinstance(parameters, Mapping) or len(parameters) != 1:
        return None
    label, identity = parameters.get("label"), parameters.get("ref")
    if isinstance(label, str):
        identity = attempt.labels.labels.get(label)
    elif identity is None:
        identity = parameters.get("files")
    return identity if isinstance(identity, str) and identity in attempt.short_rows else None


def _with_full_page(request: Any, core: Any, capability: CellCapability, *, reads_on: bool) -> Any:
    """The request with the page size the application chooses: all rows the index gives at once.

    The byte cap of the answer decides how many of them are shown. A first request may ask for fewer; a continuation
    may not, because its page size would only decide how many turns the list takes.
    """
    norm = normalize_request(request)
    tool = norm.get("tool") if isinstance(norm, Mapping) else None
    parameters = norm.get("parameters", {}) if isinstance(norm, Mapping) else None
    if (not isinstance(tool, str) or not isinstance(parameters, Mapping)
            or "limit" not in TOOL_SCHEMAS.get(tool, {}).get("properties", {})):
        return request
    full = int(getattr(getattr(core, "limits", None), "max_results", capability.page_size))
    asked = parameters.get("limit", full)
    if type(asked) is not int or asked < 1:
        return request                       # refused with the reason
    return {**norm, "parameters": {**parameters, "limit": full if reads_on else min(asked, full)}}


def _fills_pages(core: Any, tool: str | None, parameters: Mapping[str, Any]) -> bool:
    """Whether the index itself fills this list's page by bytes: graph rows and tool results."""
    if getattr(core, "fills_cell_pages", False) is not True:
        return False
    return tool in {QUERY_CODE_GRAPH, "query_observations"} or (
        tool == "find" and parameters.get("kind") == "tool_observation" and parameters.get("identity") is None)


def _order_arguments(tool: str, view: Any) -> dict[str, Any]:
    """The lines of the package, for the lists that begin with what is nearest to them."""
    own_lines = getattr(view, "own_lines", None)
    return {"_own_lines": own_lines} if own_lines and tool in {"find", "query_observations"} else {}


def _is_one_line_list(core: Any, view: Any, request: Any) -> bool:
    norm = normalize_request(request)
    parameters = norm.get("parameters") if isinstance(norm, Mapping) else None
    if not isinstance(parameters, Mapping):
        return False
    tool = _request_tool_name(request)
    if tool == EXPAND_TOOL:
        return context_lines_of(view, parameters.get("files")) is not None
    return _fills_pages(core, tool, parameters)


def _list_bytes(capability: CellCapability, max_response_bytes: int | None) -> int:
    """The bytes of an answer that its rows may take."""
    limit = _effective_result_bytes(
        capability, DEFAULT_BATCH_TOOL_MAX_RESPONSE_BYTES if max_response_bytes is None else max_response_bytes)
    return limit - min(_LIST_ENVELOPE_BYTES, limit // 3)


def _short_mode(tool: str, parameters: Mapping[str, Any], response: Mapping[str, Any]) -> str | None:
    """The list whose rows are shown as one line each, or None when the answer shows full rows."""
    if response.get("one_line"):
        return short_rows.CONTEXT if tool == EXPAND_TOOL else short_rows.OBSERVATIONS
    mode = parameters.get("mode") if tool == QUERY_CODE_GRAPH else None
    return mode if mode in SHORT_MODES else None


def _full_page_bytes(tool: str, capability: CellCapability, max_response_bytes: int | None = None) -> int:
    """The byte cap of one answer of ``tool`` when nothing else takes room in the turn, or less when something does."""
    return min(limit for limit in (
        max_response_bytes, capability.max_result_bytes,
        GREEDY_TOOL_MAX_RESPONSE_BYTES if tool in GREEDY_DISCOVERY_TOOLS else DEFAULT_BATCH_TOOL_MAX_RESPONSE_BYTES)
        if limit is not None)


def _cursor_after(core: Any, tool: str, parameters: Mapping[str, Any], rows: Sequence[Any], count: int,
                  view: Any = None) -> str | None:
    """The cursor that goes on after the first ``count`` of ``rows``; None when the index gives none.

    Only the index can sign a cursor, so it is asked for exactly these rows again. ``rows`` proves that they are.
    """
    if not {"limit", "cursor"} <= set(TOOL_SCHEMAS.get(tool, {}).get("properties", {})):
        return None
    size = ({"_cell_rows": count, **_order_arguments(tool, view)} if _fills_pages(core, tool, parameters)
            else {"limit": count})
    try:
        again = lookup(core, tool)(**{**dict(parameters), **size})
    except RetrievalIntegrityError as exc:
        raise IntegrityError(f"retrieval core integrity failure: {type(exc).__name__}") from exc
    except (RetrievalGap, ValueError, LookupError, OSError, RuntimeError, sqlite3.Error) as exc:
        raise_machine_fault(exc)
        return None
    if [_plain(row) for row in again.get("results", ()) or ()] != [_plain(row) for row in rows[:count]]:
        return None
    return (again.get("pagination") or {}).get("next_cursor")


def _note_pages(attempt: _Attempt, decision: Any, bounded: Mapping[str, Any], read: str | None) -> None:
    """Remember where this answer's lists go on, and that the continuation ``read`` has been used."""
    if read is not None:
        attempt.open_pages.pop(read, None)
        attempt.used_pages.add(read)
    onward = [{"tool": decision.tool, "parameters": {**dict(decision.parameters), key: bounded[source]}}
              for key, source in (("cursor", "next_cursor"), ("offset", "next_offset"))
              if bounded.get(source) is not None]
    for request in (*onward, *bounded.get("continue_with", ())):
        key = _page_key(request)
        if key not in attempt.used_pages:
            attempt.open_pages[key] = _list_name(request["tool"], request["parameters"])


@dataclass(frozen=True, slots=True)
class _SubList:
    """One lookup of ``expand``: what it asked, its rows, and which of the merged rows are its own."""

    tool: str
    request: Mapping[str, Any]               # as the cell can send it
    parameters: Mapping[str, Any]            # as the index was asked
    rows: tuple[Any, ...]
    next_cursor: str | None
    merged: tuple[tuple[int, int], ...]      # (place among the merged rows, place among this lookup's rows)
    timed_out: bool = False                  # it ran out of time, so its rows are missing


def _continue_with(core: Any, sublists: Sequence[_SubList], used: int) -> list[dict[str, Any]]:
    """The requests that bring what ``expand`` left out after its first ``used`` merged rows."""
    requests = []
    for item in sublists:
        first_left = next((own for place, own in item.merged if place >= used), None)
        if first_left is None and item.next_cursor is None and not item.timed_out:
            continue
        cursor = (item.next_cursor if first_left is None
                  else _cursor_after(core, item.tool, item.parameters, item.rows, first_left) if first_left else None)
        requests.append({"tool": item.tool, "parameters": {
            **dict(item.request), **({"cursor": cursor} if cursor is not None else {})}})
    return requests


def _not_listed(decision: Any, response: Mapping[str, Any]) -> dict[str, Any]:
    """Which calls an answer leaves out, although its list is complete, and the cursor that brings them.

    The cursor is no open page: nobody has to read calls that are the same for every function.
    """
    said = response.get("not_listed") or short_rows.not_listed(str(decision.parameters.get("mode")), response)
    cursor = response.get("unknown_target_cursor")
    return {**({"not_listed": "; ".join(said)} if said else {}), **({"unknown_target_cursor": cursor} if cursor else {})}


def _query_result(decision: Any, response: Mapping[str, Any], capability: CellCapability, attempt: _Attempt,
                  view: Any, call: dict[str, Any], index: int, notes: Sequence[str], skipped: Sequence[Any], *,
                  max_response_bytes: int | None = None, core: Any = None, sublists: Sequence["_SubList"] = (),
                  page: str | None = None, free: bool = False, short_row: str | None = None,
                  whole_row_bytes: int | None = None) -> dict[str, Any]:
    raw_count = len(response["results"]) if isinstance(response.get("results"), (list, tuple)) else None
    index_rows = list(response.get("results", ()) or ())
    places = list(range(len(index_rows)))
    if decision.line is not None:
        places = [place for place in places if _covers_line(index_rows[place], decision.line)]
        response = {**response, "results": [index_rows[place] for place in places]}
    granted: set[str] = set()
    progress: dict[str, int] = {}
    short = _short_mode(decision.tool, decision.parameters, response)
    bounded, withheld = _bound(
        decision.tool,
        response,
        capability,
        attempt.seen,
        granted,
        locator_paths=view.locator_paths if view is not None else None,
        max_response_bytes=max_response_bytes,
        progress=progress,
        reserve_bytes=_CONTINUE_RESERVE_BYTES * sum(
            1 for item in sublists if item.next_cursor or item.timed_out),
        cut_reserve_bytes=_CONTINUE_RESERVE_BYTES * len(sublists) if sublists else _CURSOR_RESERVE_BYTES,
        short=short,
        extra={**({"columns": short_rows.columns(short, unknown_targets="unknown_targets_listed" in response)}
                  if short else {}),
               **({"totals": response["list_totals"]} if response.get("list_totals") else {}),
               **_not_listed(decision, response)},
        whole_row_bytes=whole_row_bytes,
        seen_notes=attempt.seen_coverage_gaps,
    )
    if response.get("status") == "timeout":
        # A gap already shown is not repeated, so without this a later timeout would read as "there is none".
        bounded["timed_out"] = True
    seen = _harvest_envelope_identities(
        bounded,
        response,
        capability=capability,
        already_seen=attempt.seen,
        granted=granted,
    )
    attempt.seen |= seen
    attempt.labels.know(seen)
    _label_rows(bounded["results"], attempt.labels)
    if READ_SOURCE_TOOL in capability.tools and (shown := places_read(bounded["results"])):
        call["places"] = shown
    for key in ("file", "count", "next_offset"):
        if key in response:
            bounded[key] = response[key]
    if "list_complete" in bounded:
        # A page that was cut goes on at the first row left out, not after the page.
        used = progress["used"]
        cut = used < len(places)
        timeout = response.get("status") == "timeout"
        if "file" in response:
            if cut:
                bounded["next_offset"] = int(response["offset"]) + used
        elif sublists:
            if left := _continue_with(core, sublists, used):
                bounded["continue_with"] = left
        elif timeout or (cut and used == 0):
            bounded["next_cursor"] = decision.parameters.get("cursor")
        elif cut:
            count = places[used]
            bounded["next_cursor"] = _cursor_after(core, decision.tool, decision.parameters, index_rows, count, view)
            if bounded["next_cursor"] is None:
                bounded["narrowing_hint"] = (f"More rows follow. Ask again with limit={count}; the next_cursor of that "
                                             "answer goes on after them.")
        bounded["list_complete"] = not (
            cut or timeout or bounded["next_cursor"] is not None or bounded.get("next_offset") is not None
            or "continue_with" in bounded or response.get("stopped_short", _stopped_short(decision.tool, response)))
        no_progress = (timeout and not index_rows) or (cut and used == 0)
        _note_pages(attempt, decision, bounded, page if free and not no_progress else None)
        if not no_progress:
            attempt.short_rows.discard(short_row)
        if free and no_progress:
            attempt.queries = min(attempt.queries + 1, capability.max_queries)
        elif free:
            call["continuation"] = True
    shown = bounded["results"]
    if short:
        attempt.short_rows.update(row.get("identity") or row.get("ref") or row["label"] for row in shown)
        bounded["results"] = [short_rows.short_line(row, short, row["label"]) for row in shown]
    call.update(status="timeout" if response.get("status") == "timeout" else "executed",
                duration_ms=response.get("duration_ms"), gaps_truncated=bounded["gaps_truncated"],
                oversized_item=bounded.get("oversized_item"), narrowing_hint_emitted="narrowing_hint" in bounded,
                result_count=len(bounded["results"]), withheld_count=withheld,
                gap_count=len(bounded["coverage_gaps"]), truncated=bounded["truncated"],
                response_sha256=sha256_hex({key: value for key, value in _plain(response).items()
                                            if key not in _VOLATILE_RESPONSE_FIELDS}),
                bytes=len(json.dumps(bounded, sort_keys=True, default=str).encode()))
    if "shortened_row_bytes" in progress:
        call["shortened_row_bytes"] = progress["shortened_row_bytes"]
    call.update(_syntax_omissions(decision.tool, shown))
    extra: dict[str, Any] = {}
    if notes:
        extra["adapted"] = notes
    if skipped:
        extra["skipped"] = skipped
    result = {"index": index, "status": "timeout" if response.get("status") == "timeout" else "ok", **extra, **bounded}
    if "activity" in call:
        call["activity"].update(hunter_activity.returns(response, {**bounded, "results": shown}, seen, attempt.labels,
            skipped=len(skipped), raw_count=call["activity"].get("lookup_rows", raw_count)))
    return result


def _syntax_omissions(tool: str, rows: Sequence[Mapping[str, Any]]) -> dict[str, int]:
    # Only count the producer's syntax/CFG projections that actually survived cell scoping and byte caps.
    if tool == "query_syntax":
        projections = (payload.get("syntax") for row in rows if isinstance(payload := row.get("payload"), Mapping))
    elif tool == "query_cfg_function":
        projections = (node for row in rows if isinstance(nodes := row.get("nodes"), list) for node in nodes)
    else:
        return {}
    totals: dict[str, int] = {}
    for projection in projections:
        if not isinstance(projection, Mapping):
            continue
        for key in ("capture_bytes_omitted", "qualifiers_omitted"):
            value = projection.get(key)
            if type(value) is int and value > 0:
                totals[key] = totals.get(key, 0) + value
    return totals


def _failure_site(exc: BaseException, frames: int = 4) -> tuple[str, str]:
    """``(file:line of the innermost frame, the last frames as text)``, both bounded, for a tool error."""
    summary = traceback.extract_tb(exc.__traceback__)
    if not summary:
        return "unknown", ""
    last = summary[-1]
    site = f"{Path(last.filename).name}:{last.lineno}"
    text = "".join(traceback.format_list(summary[-frames:])) + f"{type(exc).__name__}: {str(exc)[:120]}"
    return site, text[-1200:]


def _concerns_one_request(error: Exception) -> bool:
    """Whether a lookup failed over what was asked. A plain ``KeyError`` or ``IndexError`` is a mistake in our code."""
    return isinstance(error, (RetrievalGap, ValueError)) or type(error) is LookupError


def _bounded_parameters(parameters: Mapping[str, Any]) -> dict[str, Any]:
    return {str(key)[:64]: (value if isinstance(value, (int, float, bool)) or value is None
                            else value[:200] if isinstance(value, str)
                            else json.dumps(value, sort_keys=True, default=str)[:200])
            for key, value in sorted(dict(parameters).items())[:16]}


def _covers_line(row: Any, line: int) -> bool:
    if not isinstance(row, Mapping):
        return False
    location = row.get("location")
    span = location if isinstance(location, Mapping) else row
    try:
        return int(span["start_line"]) <= line <= int(span.get("end_line", span["start_line"]))
    except (KeyError, TypeError, ValueError):
        return False


def _expand(spec: CellSpec, attempt: _Attempt, capability: CellCapability, core: Any, decision: Any, *,
            citable_package: set[str] | frozenset[str] = frozenset(),
            page_bytes: int = GREEDY_TOOL_MAX_RESPONSE_BYTES, line_bytes: int = GREEDY_TOOL_MAX_RESPONSE_BYTES,
            ) -> tuple[dict[str, Any], list[dict[str, str]], list[_SubList]]:
    """``expand``: the rows bearing on one identity (or one page of a package file), within the cell\'s grant."""
    from appsec_review.runtime import execution_safety as safety
    parameters = decision.parameters
    if "files" in parameters:
        name, offset = str(parameters["files"]), int(parameters.get("offset", 0))
        page = None if spec.view is None else (
            context_page(spec.view, name, offset, line_bytes) or page_of_rows(spec.view.files, name, offset, page_bytes))
        if page is None:
            raise LookupError("the package has no such file")
        return {"results": page["rows"], "coverage_gaps": [], "truncated": page["next_offset"] is not None,
                "file": page["file"], "count": page["count"], "offset": page["offset"],
                "next_offset": page["next_offset"], "stopped_short": False,
                **({"one_line": True, "list_totals": page["totals"]} if "totals" in page else {})}, [], []
    ref = str(parameters["ref"])
    # What only the package records about an entry of its context is not in the index.
    unique: dict[str, dict[str, Any]] = {"": row} if (row := context_record(spec.view, ref)) else {}
    sublists: list[_SubList] = []
    gaps: list[str] = []
    calls: dict[str, Any] = {}
    skipped: list[dict[str, str]] = []
    truncated = stopped = timed_out = False
    manifest: Mapping[str, Any] = {}
    queue = expand_plan(ref, max_depth=capability.max_depth)
    planned = {params["identity"] for tool, params in queue if tool == "find"}
    done: set[str] = set()
    while queue:
        tool, params = queue.pop(0)
        sub = capability.authorize({"tool": tool, "parameters": params}, queries_used=0,
                                   granted=attempt.seen | set(citable_package))
        if isinstance(sub, AuthorityDenied):
            skipped.append({"tool": tool, "code": sub.code})
            continue
        if sub.filter_sha256 in done:
            continue
        done.add(sub.filter_sha256)
        mode = sub.parameters.get("mode") if _fills_pages(core, sub.tool, sub.parameters) else None
        paged = {"_cell_rows": sub.parameters.get("limit", 20)} if mode in short_rows.DEPTH_MODES else {}
        try:
            response = lookup(core, sub.tool)(**dict(sub.parameters), **paged)
        except (RetrievalGap, ValueError, LookupError) as exc:
            raise_machine_fault(exc)
            if isinstance(exc, RetrievalIntegrityError) or not _concerns_one_request(exc):
                raise
            if not isinstance(exc, (RetrievalGap, RequestError)):
                safety.retain_failure("review.expand", exc)
                safety.fail(f"retrieval expansion failed: {type(exc).__name__}", action="review.expand")
            skipped.append({"tool": tool, "code": f"tool_error:{type(exc).__name__}"})
            continue
        manifest = response.get("index_manifest") or manifest
        if paged:
            calls["not_listed"] = list(dict.fromkeys([*calls.get("not_listed", ()), *short_rows.not_listed(
                mode, response, f"send query_code_graph with mode {mode}, depth {sub.parameters['depth']} and this subject,")]))
            if cursor := response.get("unknown_target_cursor"):
                calls["unknown_target_cursor"] = cursor
        gaps.extend(str(item) for item in response.get("coverage_gaps", ()) or ())
        truncated = truncated or bool(response.get("truncated"))
        stopped = stopped or _stopped_short(sub.tool, response)
        rows = [_plain(row) for row in response.get("results", ()) or ()]
        merged = []
        for own, row in enumerate(rows):
            key = str(row.get("identity", id(row)))
            if key not in unique:
                merged.append((len(unique), own))
                unique[key] = row
        ran_out = response.get("status") == "timeout"
        timed_out = timed_out or ran_out
        sublists.append(_SubList(sub.tool, params, sub.parameters, tuple(rows),
                                 (response.get("pagination") or {}).get("next_cursor"), tuple(merged), ran_out))
        if tool == "find" and params.get("identity") == ref:
            for row in rows[:1]:
                for item in related_identities(row):
                    if item not in planned:
                        planned.add(item)
                        queue.append(("find", {"identity": item}))
    return {"results": list(unique.values()), "coverage_gaps": list(dict.fromkeys(gaps))[:20],
            "truncated": truncated, "stopped_short": stopped, "index_manifest": manifest, "pagination": {}, **calls,
            **({"status": "timeout"} if timed_out else {})}, skipped, sublists


def _bound(tool: str, response: Mapping[str, Any], capability: CellCapability,
           seen: set[str] | frozenset[str] = frozenset(), granted: set[str] | None = None,
           *, locator_paths: set[str] | frozenset[str] | None = None, trim: bool = True,
           max_response_bytes: int | None = None, progress: dict[str, int] | None = None,
           reserve_bytes: int = 0, cut_reserve_bytes: int = _CURSOR_RESERVE_BYTES, short: str | None = None,
           extra: Mapping[str, Any] | None = None,
           whole_row_bytes: int | None = None, seen_notes: set[str] | None = None) -> tuple[dict[str, Any], int]:
    """Withhold out-of-scope rows and trim to the cell byte cap; identities are retained.

    ``progress["used"]`` becomes the number of response rows that this answer deals with (shown, withheld or named as
    oversized): the list goes on at that row. The reserves are room for what the caller adds to name that place.
    ``short`` names the list whose rows the caller shows as one line each; they are measured as such.
    A row larger than the cap comes alone, and whole as long as the answer stays within ``whole_row_bytes``. Beyond
    that it is shortened, says so itself, and ``progress["shortened_row_bytes"]`` becomes its full size.
    The coverage notes go before rows, because a row that is left out comes with the next page and a note doesn't; only
    a single row goes before them. With ``seen_notes`` just the notes this cell hasn't seen are shown.

    A graph row of a granted CodeQL scope (``CellCapability.graph_row_in_scope``) is in scope, and its
    identity plus the graph-kind identities its payload references (facts and symbols of the same
    scope) are added to ``granted`` so the cell may address and cite them.
    """
    granted = set() if granted is None else granted
    rows = [_plain(row) for row in response.get("results", ()) or ()]
    for row in rows:
        if capability.read_view_sha256 is not None and isinstance(row, dict):
            entity = row.get("entity") if isinstance(row.get("entity"), dict) else row
            # Only record fields are citation anchors. Strings in target text, names and
            # arbitrary payload data cannot turn themselves into citable identities.
            records = [entity]
            if tool == "resolve_evidence":
                records.extend(r for r in row.get("relationships", ()) if isinstance(r, dict))
            for record in records:
                if record.get("index") is not None and record["index"] not in capability.indexes:
                    continue
                for key in ("identity", "source_identity", "ast_identity", "logical_id", "source_id", "target_id"):
                    identity = record.get(key)
                    if isinstance(identity, str) and _LOGICAL_ID.fullmatch(identity):
                        granted.add(identity)
        _grant_graph_row(row, capability, granted)
        _grant_exploration_row(tool, row, capability, seen, granted, locator_paths)
        if isinstance(row, dict) and isinstance(row.get("entity"), dict):
            _grant_graph_row(row["entity"], capability, granted)
    known = set(seen) | granted
    kept: list[Any] = []
    places: list[int] = []
    withheld, unjudged = 0, []
    for place, row in enumerate(rows):
        scoped, dropped = _scope_row(tool, row, capability, known, locator_paths)
        withheld += dropped
        if scoped is None and (at := _without_scope_data(row)) is not None:
            unjudged.append(at)
        if scoped is not None:
            kept.append(scoped)
            places.append(place)
    used = len(rows)
    manifest = response.get("index_manifest") if isinstance(response.get("index_manifest"), Mapping) else {}
    pagination = response.get("pagination") if isinstance(response.get("pagination"), Mapping) else {}
    gaps = [*(f"{at} was found and can't be shown: our own row lacks what the scope check needs. "
              "This doesn't mean that there is nothing" for at in unjudged[:3]),
            *(response.get("coverage_gaps", ()) or ())]
    notes, notes_omitted = [str(item)[:256] for item in gaps[:20]], len(gaps) > 20 or len(unjudged) > 3
    if seen_notes is not None:
        fresh = _new_notes(notes, seen_notes, has_rows=bool(kept))
        notes, notes_omitted = fresh[:MAX_ECHOED_COVERAGE_GAPS], notes_omitted or len(notes) > min(
            len(fresh), MAX_ECHOED_COVERAGE_GAPS)
    bounded = {"tool": tool, "index_manifest_sha256": manifest.get("sha256"),
               "results": kept, "withheld_out_of_scope": withheld,
               "coverage_gaps": notes,
               "gaps_truncated": bool(response.get("gaps_truncated")) or notes_omitted,
               "truncated": bool(response.get("truncated")),
               "next_cursor": pagination.get("next_cursor"), **(extra or {})}
    if _reads_a_list(tool):
        bounded["list_complete"] = bounded["next_cursor"] is None and not _stopped_short(tool, response)

    def size(value: Any) -> int:
        return len(json.dumps(value, sort_keys=True, default=str).encode())

    limit_bytes = _effective_result_bytes(capability, max_response_bytes)
    soft_capped = (
        max_response_bytes is not None
        and (capability.max_result_bytes is None or max_response_bytes < capability.max_result_bytes)
    )
    compacted_single_row = False
    smaller_rows: Any = None              # of one row whose reported path steps alone exceed the limit
    whole_size = 0
    flow_gaps: list[str] = []
    row_bytes = [short_rows.line_bytes(row, short) if short else size(row) + len(", ") for row in kept] \
        if trim and limit_bytes is not None else []
    rows_total = sum(row_bytes)

    def answer_bytes() -> int:
        return size({**bounded, "results": []}) + max(0, rows_total - len(", "))

    def allowed() -> int:
        reserve = reserve_bytes if used == len(rows) else max(reserve_bytes, cut_reserve_bytes)
        return limit_bytes - min(reserve if _reads_a_list(tool) else 0, limit_bytes // 3)

    while trim and limit_bytes is not None and answer_bytes() > allowed():
        if (whole_row_bytes is not None and len(kept) == 1 and not flow_gaps and not compacted_single_row
                and answer_bytes() <= whole_row_bytes - _CURSOR_RESERVE_BYTES):
            break
        if len(bounded["coverage_gaps"]) > len(flow_gaps) and len(kept) <= 1:
            bounded["coverage_gaps"].pop()
            bounded["gaps_truncated"] = True
            continue
        if not kept:
            break
        if len(kept) == 1 and answer_bytes() <= limit_bytes:
            break  # A row that fits is worth more than the room for naming where the list goes on.
        if len(kept) == 1 and not short and not compacted_single_row:
            if smaller_rows is None:
                smaller_rows, whole_size = bounded_evidence_rows(kept[0]), size(kept[0])
            smaller = next(smaller_rows, None)
            if smaller is not None:
                kept[0], flow_gap = smaller
                flow_gaps = [flow_gap]
                bounded["coverage_gaps"] = list(flow_gaps)
                bounded["truncated"] = True
                row_bytes[0] = rows_total = size(kept[0]) + len(", ")
                continue
        # The syntax data of an item can be larger than any answer; its source must still arrive.
        if len(kept) == 1 and (soft_capped or tool == "read_excerpt") and not compacted_single_row and not short:
            compacted_single_row = True
            whole = kept[0]
            kept[0] = _shortened_row(whole, max(256, allowed() - size({**bounded, "results": []}) - len(", ")))
            bounded["truncated"] = True
            row_bytes[0] = rows_total = size(kept[0]) + len(", ")
            if answer_bytes() <= allowed():
                if progress is not None:
                    progress["shortened_row_bytes"] = max(whole_size, size(whole))
                break
        omitted = kept.pop()
        rows_total -= row_bytes.pop()
        used = places.pop()
        bounded["truncated"] = True
        if not kept:
            flow_gaps, bounded["coverage_gaps"] = [], []
            too_large = limit_bytes >= _full_page_bytes(tool, capability)
            used += too_large
            bounded["oversized_item"] = {
                "item_bytes": max(whole_size, size(omitted)), "limit_bytes": limit_bytes,
                "hint": "Narrow the query to a smaller item or source span." if too_large
                        else "There was no room for it in this turn. Ask for the same page again."}
        # The upstream cursor resumes *after* its whole page, not after this prefix.
        bounded["next_cursor"] = pagination.get("next_cursor") if used == len(rows) else None
        if "list_complete" in bounded:
            bounded["list_complete"] = False
    if progress is not None:
        progress["used"] = used
    if seen_notes is not None:
        shown = [note for note in bounded["coverage_gaps"] if note not in flow_gaps]
        seen_notes.update(fresh if len(shown) == MAX_ECHOED_COVERAGE_GAPS else shown)
    return bounded, withheld


def _new_notes(notes: Sequence[str], seen: set[str], *, has_rows: bool) -> list[str]:
    """The coverage notes that this cell has not seen yet, shortened."""
    fresh: list[str] = []
    for note in dict.fromkeys(note[:MAX_ECHOED_COVERAGE_GAP_CHARS] for note in notes):
        # An answer without rows always says why, even if an earlier one said the same.
        if note not in seen or not (has_rows or fresh):
            fresh.append(note)
    return fresh


def _label_rows(rows: list[Any], labels: LabelTable) -> None:
    """Give every returned row its cell label (an existing package label, else the next ``Q`` label).

    A graph fact row also carries its one-line ``summary`` (``review.fact_summary``), the same text the
    package neighborhood shows for the fact.
    """
    for row in rows:
        if not isinstance(row, dict):
            continue
        entity = row.get("entity") if isinstance(row.get("entity"), dict) else row
        identity = entity.get("identity") or row.get("ref")
        if isinstance(identity, str) and _LOGICAL_ID.fullmatch(identity):
            row["label"] = labels.add_retrieved(identity)
        if entity.get("kind") in _SUMMARIZED_KINDS and isinstance(entity.get("payload"), dict):
            location = entity.get("location") if isinstance(entity.get("location"), dict) else {}
            entity["summary"] = summarize_fact(str(entity["kind"]), entity["payload"], line=location.get("start_line"))


def _grant_graph_row(row: Any, capability: CellCapability, granted: set[str]) -> None:
    if not isinstance(row, dict):
        return
    if capability.debug_symbol_row_in_scope(row, granted):
        granted.add(row["identity"])
        granted.update(link["graph_identity"] for link in row.get("graph_links", ()))
        return
    if capability.syntax_row_in_scope(row):
        # Grant only the row actually returned, not enclosing identifiers or sibling file nodes.
        granted.add(row["identity"])
        return
    if not capability.graph_row_in_scope(row):
        return
    granted.add(row["identity"])
    granted.update(identity for identity in _identities(row.get("payload"))
                   if identity.split(":", 2)[1] in GRAPH_ROW_KINDS)


def _exploration_row_in_scope(
    tool: str,
    row: Mapping[str, Any],
    capability: CellCapability,
    known: set[str] | frozenset[str],
    locator_paths: set[str] | frozenset[str] | None,
) -> bool:
    if (tool in {"query_cfg_function", "query_guard_dominators", "query_cpg_slice", "query_call_paths"}
            and "analysis" not in capability.indexes):
        return False
    if tool in {"query_cfg_function", "query_guard_dominators"}:
        src = row.get("source_identity")
        if isinstance(src, str) and (capability.entity_in_scope(src) or src in known):
            return True
        return (capability.read_view_sha256 is not None
                or locator_paths is not None and isinstance(row.get("path"), str) and row["path"] in locator_paths)
    if tool == "query_cpg_slice":
        if row.get("record_type") != "cpg_node":
            return False
        src = row.get("source_identity")
        logical_id = row.get("logical_id")
        return (capability.read_view_sha256 is not None
                or any(isinstance(value, str) and (capability.entity_in_scope(value) or value in known)
                       for value in (src, logical_id))
                or locator_paths is not None and isinstance(row.get("path"), str) and row["path"] in locator_paths)
    if tool == "query_call_paths":
        hops = row.get("hops")
        if row.get("record_type") != "cpg_path" or not isinstance(hops, (list, tuple)) or not hops:
            return False
        return all(isinstance(h, Mapping) and
                   (capability.read_view_sha256 is not None or
                    locator_paths is not None and isinstance(h.get("path"), str) and h["path"] in locator_paths)
                   for h in hops)
    return True


def _grant_exploration_row(
    tool: str,
    row: Any,
    capability: CellCapability,
    seen: set[str] | frozenset[str],
    granted: set[str],
    locator_paths: set[str] | frozenset[str] | None,
) -> None:
    if not isinstance(row, dict):
        return
    if tool in _PLACE_ROW_TOOLS:
        location = row.get("location")
        if (locator_paths and isinstance(location, Mapping) and location.get("path") in locator_paths
                and _allowed_identity(row.get("identity"), capability)):
            granted.add(row["identity"])
        return
    if tool in {"query_cfg_function", "query_guard_dominators"}:
        if "analysis" in capability.indexes and _exploration_row_in_scope(tool, row, capability, seen | granted, locator_paths):
            ast_id = row.get("ast_identity")
            if isinstance(ast_id, str) and _LOGICAL_ID.fullmatch(ast_id):
                granted.add(ast_id)
                row.setdefault("identity", ast_id)
        return
    if tool == "query_cpg_slice" and _exploration_row_in_scope(tool, row, capability, seen, locator_paths):
        identity = row.get("logical_id")
        if isinstance(identity, str) and _LOGICAL_ID.fullmatch(identity):
            granted.add(identity)
            row.setdefault("identity", identity)
        return
    if tool in {"query_threat_boundaries", "query_doc_drift", "query_engineering_signals"}:
        identity = row.get("identity")
        if not (isinstance(identity, str) and _LOGICAL_ID.fullmatch(identity)):
            return
        payload = row.get("payload") if isinstance(row.get("payload"), Mapping) else {}
        location = row.get("location") if isinstance(row.get("location"), Mapping) else {}
        subj = payload.get("subject_identity") or payload.get("subject")
        row_paths = {p for p in (location.get("path"), payload.get("subject_path"), payload.get("path")) if isinstance(p, str) and p}
        if tool == "query_threat_boundaries" and isinstance(payload.get("result"), Mapping):
            # A boundary covers many files; it is in scope through any of the ones it shows.
            row_paths.update(p for p in payload["result"].get("source_paths") or () if isinstance(p, str))
        in_scope = (
            capability.entity_in_scope(identity)
            or (isinstance(subj, str) and (capability.entity_in_scope(subj) or subj in seen or subj in granted))
            or (locator_paths is not None and bool(row_paths & set(locator_paths)))
            or (locator_paths is None and not row_paths)
        )
        if in_scope:
            granted.add(identity)
        return
    if tool == "query_call_paths" and _exploration_row_in_scope(tool, row, capability, seen | granted, locator_paths):
        for key in _ANCHOR_IDENTITY_KEYS:
            val = row.get(key)
            if _allowed_identity(val, capability):
                granted.add(val)
        for hop in row.get("hops", ()) or ():
            if isinstance(hop, Mapping):
                for key in _ANCHOR_IDENTITY_KEYS:
                    val = hop.get(key)
                    if _allowed_identity(val, capability):
                        granted.add(val)
        return
    if tool in {"query_owasp_gaps", "query_sca_reachability", "query_sanitizer_readiness"}:
        identity = row.get("identity")
        if _allowed_identity(identity, capability):
            granted.add(identity)


def _shortened_row(row: Any, target_bytes: int) -> Any:
    """The row within ``target_bytes``, with a field ``shortened`` that names each cut and how much of it is shown.

    Long texts and inner lists are cut, all to the same number of bytes. When that is not enough, whole fields are
    left out, the largest first. What identifies and locates the row stays.
    """
    if not isinstance(row, Mapping):
        return row

    def shrink(node: Any, path: str, limit: int, cut: dict[str, tuple[int, int, str]]) -> Any:
        if isinstance(node, str):
            if len(node) <= limit or _LOGICAL_ID.fullmatch(node):
                return node
            note(cut, path, limit, len(node), "characters")
            return node[:limit] + "...[truncated]"
        if isinstance(node, Mapping):
            return {key: value if key in _PRESERVED_ROW_KEYS
                    else shrink(value, f"{path}.{key}" if path else str(key), limit, cut) for key, value in node.items()}
        if isinstance(node, (list, tuple)):
            shown: list[Any] = []
            used = 0
            for item in node:
                inner: dict[str, tuple[int, int, str]] = {}
                small = shrink(item, f"{path}[]", limit, inner)
                used += _json_bytes(small)
                if shown and used > limit:
                    note(cut, path, len(shown), len(node), "entries")
                    break
                shown.append(small)
                for key, values in inner.items():
                    note(cut, key, *values)
            return shown
        return node

    def note(cut: dict[str, tuple[int, int, str]], path: str, shown: int, total: int, unit: str) -> None:
        before = cut.get(path, (0, 0, unit))
        cut[path] = (before[0] + shown, before[1] + total, unit)

    fields = dict(row)
    left_out: dict[str, str] = {}
    limit = target_bytes
    while True:
        cut: dict[str, tuple[int, int, str]] = {}
        shown = shrink(fields, "", limit, cut)
        shown["shortened"] = {
            "whole_row_bytes": _json_bytes(row),
            "cut": {**{path: f"{part} of {total} {unit} shown" for path, (part, total, unit) in cut.items()}, **left_out},
            "rest": _ROW_NOT_WHOLE}
        if _json_bytes(shown) <= target_bytes:
            return shown
        limit = limit * 3 // 4
        if limit < 64:
            largest = max((key for key in fields if key not in _PRESERVED_ROW_KEYS),
                          key=lambda key: _json_bytes(shown[key]), default=None)
            if largest is None:
                return shown
            left_out[largest] = f"left out, {_json_bytes(fields.pop(largest))} bytes"
            limit = target_bytes


def _harvest_anchor_identities(record: Any, capability: CellCapability, out: set[str]) -> None:
    if not isinstance(record, Mapping):
        return
    for key, value in record.items():
        key_str = str(key)
        if key_str in _UNTRUSTED_SNIPPET_KEYS:
            continue
        if key_str in _ANCHOR_IDENTITY_KEYS:
            if _allowed_identity(value, capability):
                out.add(value)
            elif isinstance(value, (list, tuple)):
                for item in value:
                    if _allowed_identity(item, capability):
                        out.add(item)
        elif key_str in {"entity", "payload", "scope", "subject", "enclosing_function"} and isinstance(value, Mapping):
            _harvest_anchor_identities(value, capability, out)
        elif key_str in {"relationships", "hops", "graph_links", "anchors", "evidence", "entities"} and isinstance(
            value, (list, tuple)
        ):
            for item in value:
                if _allowed_identity(item, capability):
                    out.add(item)
                elif isinstance(item, Mapping):
                    _harvest_anchor_identities(item, capability, out)


def _harvest_envelope_identities(
    bounded: Mapping[str, Any],
    response: Mapping[str, Any],
    *,
    capability: CellCapability,
    already_seen: set[str] | frozenset[str],
    granted: set[str] | frozenset[str],
) -> set[str]:
    """Harvest citable logical identities from an executed retrieval envelope."""
    harvested = {
        identity
        for identity in _identities(bounded.get("results", ()))
        if _allowed_identity(identity, capability)
        and (capability.entity_in_scope(identity) or identity in already_seen or identity in granted)
    }
    for row in bounded.get("results", ()) or ():
        _harvest_anchor_identities(row, capability, harvested)
    if response.get("status") != "timeout":
        for key in _ANCHOR_IDENTITY_KEYS:
            val = bounded.get(key) if key in bounded else response.get(key)
            if _allowed_identity(val, capability):
                harvested.add(val)
    return harvested


def _scope_row(tool: str, row: Any, capability: CellCapability,
               known: set[str] | frozenset[str] = frozenset(),
               locator_paths: set[str] | frozenset[str] | None = None) -> tuple[Any, int]:
    if not isinstance(row, dict):
        return None, 1
    if capability.read_view_sha256 is not None and row.get("index") not in (None, *capability.indexes):
        return None, 1
    if row.get("index") == "debug_symbols" and not capability.debug_symbol_row_in_scope(row, known):
        return None, 1
    if tool in {"query_cfg_function", "query_guard_dominators", "query_cpg_slice", "query_call_paths"}:
        if not _exploration_row_in_scope(tool, row, capability, known, locator_paths):
            return None, 1
    if tool == "resolve_evidence":
        dropped = 0
        entity = row.get("entity")
        def visible(record):
            return ((capability.read_view_sha256 is None or record.get("index") is None
                     or record["index"] in capability.indexes)
                    and _endpoints_in_scope(record, capability, known))
        if isinstance(entity, dict) and not visible(entity):
            entity, dropped = None, 1
        relationships = [item for item in row.get("relationships", ()) or ()
                         if isinstance(item, dict) and visible(item)]
        dropped += len(row.get("relationships", ()) or ()) - len(relationships)
        return {**row, "entity": entity, "relationships": relationships}, dropped
    if _endpoints_in_scope(row, capability, known):
        return row, 0
    if tool == "query_input_routes" and row.get("index") in capability.indexes:
        # Input goes through the whole program. A place outside the package shows the way, but can't be cited.
        return {**{key: value for key, value in row.items() if key != "identity"}, "outside_package": True}, 0
    return None, 1


def _without_scope_data(row: Any) -> str | None:
    """The place of a debug symbol whose row came without the artifact that the scope check reads; else ``None``."""
    if not isinstance(row, dict) or row.get("index") != "debug_symbols" or (
            isinstance(row.get("payload"), Mapping) and row["payload"].get("artifact_identity")):
        return None
    location = row.get("location") if isinstance(row.get("location"), Mapping) else {}
    return f"{location.get('path') or row.get('name') or row.get('identity')}:{location.get('start_line') or '?'}"


def _endpoints_in_scope(row: Mapping[str, Any], capability: CellCapability,
                        known: set[str] | frozenset[str] = frozenset()) -> bool:
    return all(capability.entity_in_scope(row[key]) or row[key] in known
               for key in ("identity", "source_id", "target_id")
               if isinstance(row.get(key), str) and _LOGICAL_ID.fullmatch(row[key]))


def _parse_turn(value: Any, *, min_requests: int = MIN_REQUESTS_PER_TURN,
                max_requests: int = MAX_REQUESTS_PER_TURN) -> tuple[dict[str, Any], str | None]:
    if not isinstance(value, Mapping):
        return {}, "the turn must be a JSON object"
    turn = {key: item for key, item in value.items() if key != "schema"}
    if "schema" in value and value["schema"] != TURN_SCHEMA:
        return {}, f"the turn schema must be {TURN_SCHEMA}"
    action = turn.get("action")
    if action == "retrieve" and set(turn) == {"action", "requests"}:
        requests = turn["requests"]
        if not isinstance(requests, list) or not min_requests <= len(requests) <= max_requests:
            return {}, f"requests must be a list of {min_requests} to {max_requests} retrieval requests"
        return {"action": "retrieve", "requests": _plain(requests)}, None
    if action == "final" and set(turn) == {"action", "result"}:
        if not isinstance(turn["result"], Mapping):
            return {}, "a final result must be a JSON object"
        return {"action": "final", "result": _plain(turn["result"])}, None
    return {}, 'a turn is exactly {"action": "retrieve", "requests": [...]} or {"action": "final", "result": {...}}'


def _verifier_final_has_citations(final: Mapping[str, Any]) -> bool:
    if bool(final.get("proposed_relations")) or bool(final.get("evidence_relations")):
        return True
    citations = final.get("citations")
    if isinstance(citations, Mapping) and any(citations.values()):
        return True
    per_pred = final.get("per_predicate")
    if isinstance(per_pred, Mapping):
        for item in per_pred.values():
            if isinstance(item, Mapping) and bool(item.get("cites")):
                return True
    return False


def _identity_paths(value: Any, path: str = "$") -> Iterator[tuple[str, str]]:
    if isinstance(value, str):
        if _LOGICAL_ID.fullmatch(value):
            yield value, path
    elif isinstance(value, Mapping):
        for key, child in value.items():
            key_str = str(key)
            child_path = f"{path}.{key_str}"
            if _LOGICAL_ID.fullmatch(key_str):
                yield key_str, f"{child_path}<key>"
            yield from _identity_paths(child, child_path)
    elif isinstance(value, (list, tuple)):
        for idx, child in enumerate(value):
            yield from _identity_paths(child, f"{path}[{idx}]")


def _citation_errors(result: Any, citable: set[str]) -> list[str]:
    paths_by_id: dict[str, list[str]] = {}
    for ident, json_path in _identity_paths(result):
        if ident not in citable:
            bucket = paths_by_id.setdefault(ident, [])
            if json_path not in bucket:
                bucket.append(json_path)
    if not paths_by_id:
        return []
    unseen = sorted(paths_by_id)
    details: list[str] = []
    for ident in unseen[:5]:
        locs = paths_by_id[ident]
        shown_locs = ", ".join(locs[:2])
        if len(locs) > 2:
            shown_locs += f" (+{len(locs) - 2} more)"
        details.append(f"{ident} at {shown_locs}")
    suffix = f" (+{len(unseen) - 5} more unseen identities)" if len(unseen) > 5 else ""
    return [
        f"cites {len(unseen)} identities not returned in this cell's transcript or package: "
        f"{'; '.join(details)}{suffix}"
    ]


def _identities(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        if _LOGICAL_ID.fullmatch(value):
            yield value
    elif isinstance(value, Mapping):
        for key, child in value.items():
            yield from _identities(key)
            yield from _identities(child)
    elif isinstance(value, (list, tuple)):
        for child in value:
            yield from _identities(child)


def _plain(value: Any) -> Any:
    """JSON-plain copy, so receipts and hashes never depend on mapping or tuple types."""
    return json.loads(json.dumps(value, default=str))


def _effective_job_id(execution: Execution) -> str:
    ctx = execution.context
    if ctx is not None and isinstance(ctx.job_id, str) and ctx.job_id.strip():
        return ctx.job_id.strip()
    enclosing = _CALLER.get().get("job_id")
    if isinstance(enclosing, str) and enclosing.strip():
        return enclosing.strip()
    return "job_inference_security_review"


def _total(values: Iterator[int | None]) -> int | None:
    known = [value for value in values if value is not None]
    return sum(known) if known else None


def _usage(attempt: _Attempt, entry: dict[str, Any], usage: Usage, *, dispatched: bool) -> None:
    entry.update(usage_source=usage.source, usage_unavailable_reason=usage.unavailable_reason,
                 cache_tokens=usage.actual["cache_tokens"], cache_write_tokens=usage.actual_cache_write_tokens)
    if usage.source == "replay":
        entry["replayed_usage"] = asdict(usage)
    turns = attempt.turns if any(item is entry for item in attempt.turns) else [*attempt.turns, entry]
    for name in ("input_tokens", "output_tokens"):
        value = usage.actual[name] if dispatched and usage.source != "replay" else 0
        entry[name] = value
        setattr(attempt, name, _total(
            item.get(name) for turn in (*attempt.superseded_turns, *turns)
            for item in (turn, *(turn.get("refusal_fallback") or {}).get("earlier_calls", ()))))


def _record_routing_gap(
    call: CallContext | None, cell_id: str, reason: str, receipt: Path, *, failed: bool = False,
) -> None:
    from appsec_review.interchange import GapCode, producer_gap
    from appsec_review.storage.shared import current, reference
    owner = current()
    if owner is not None and owner.context is not None:
        unit = f"{call.step_id}.{call.task_id}" if call and call.step_id != "-" else "job.execute"
        code = GapCode.PRODUCER_FAILED if failed else GapCode.PRODUCER_REPORTED_GAP
        owner.context.record_gap(producer_gap(code, reason, unit_id=unit, scope_id=cell_id, retryable=False,
                                              evidence_refs=[reference(owner.run_root, receipt)]))


def _gap(cell_id: str, spec: CellSpec, attempt: int, position: str, gap_class: GapClass | None,
         reason: str) -> Gap:
    gap_class = gap_class or GapClass.WORKER_GAP
    return Gap(make_id("gap", 1, {"cell_id": cell_id, "attempt": attempt, "position": position,
                                  "gap_class": gap_class.value, "reason": reason}),
               gap_class, cell_id, reason[:256], round=spec.round)


def _record(spec: CellSpec, cell_id: str, status: CellStatus, attempts: int, gaps: Sequence[Gap],
            receipt: Path) -> CellRecord:
    return CellRecord(cell_id=cell_id, lane=Lane(spec.lane), package_id=spec.package_id,
                      role=Role(spec.role), persona=spec.persona, stack_profile=spec.stack_profile,
                      task=spec.task, claim_id=spec.claim_id, status=status, attempts=attempts,
                      gap_ids=tuple(sorted(gap.gap_id for gap in gaps)),
                      receipt_sha256=file_sha256(receipt))


def _attempt_numbers(cell_root: Path) -> list[int]:
    from appsec_review.storage.shared import current, safe_path
    owner = current()
    if owner is not None:
        safe_path(owner.run_root, cell_root.relative_to(owner.run_root).as_posix())
    if not cell_root.is_dir():
        return []
    return [int(match.group(1)) for path in cell_root.iterdir()
            if (match := _ATTEMPT_FILE.fullmatch(path.name))]


def _reserve_number(cell_root: Path) -> int:
    number = max(_attempt_numbers(cell_root), default=0) + 1
    cell_root.mkdir(parents=True, exist_ok=True)
    while True:
        try:
            (cell_root / f".reservation-{number}").mkdir()
            return number
        except FileExistsError:
            number += 1


def _write_receipt(cell_root: Path, spec: CellSpec, cell_id: str, capability: CellCapability,
                   attempt: _Attempt, *, reused_from: Mapping[str, Any] | None = None) -> Path:
    path = cell_root / f"attempt-{attempt.number}.json"
    if path.exists():
        raise IntegrityError("a cell attempt receipt already exists; attempts are never overwritten")
    gaps = list(attempt.gaps)
    if attempt.status is not CellStatus.SUCCEEDED:
        gaps.append(_gap(cell_id, spec, attempt.number, "terminal", attempt.gap_class, attempt.reason))
    document = {
        "schema": RECEIPT_SCHEMA, "cell_id": cell_id, "attempt": attempt.number,
        "attempt_id": f"{cell_id}/attempt-{attempt.number}",
        "executor_version": EXECUTOR_VERSION, "validator_version": spec.validator_version,
        "capability_sha256": capability.capability_sha256,
        "guidance_bundle_sha256": spec.guidance_bundle_sha256,
        "provider": spec.provider, "model": spec.model,
        "status": attempt.status.value,
        "gap_class": attempt.gap_class.value if attempt.gap_class else None,
        "reason": attempt.reason or None,
        "turns": attempt.turns,
        "counts": {"turns": len(attempt.turns), "queries": attempt.queries, "denials": attempt.denials,
                   "input_tokens": attempt.input_tokens, "output_tokens": attempt.output_tokens},
        "gaps": [{"gap_id": gap.gap_id, "gap_class": gap.gap_class.value, "reason": gap.reason}
                 for gap in gaps],
        "security_events": attempt.security_events,
        "seen_identities": sorted(attempt.seen),
        "label_table": {"retrieved": dict(attempt.labels.retrieved)},
        "compact_result": attempt.compact, "feedback": attempt.feedback,
        "repair_errors": list(attempt.repair_errors),
        "result": attempt.result,
        "result_sha256": sha256_hex(attempt.result) if attempt.result is not None else None,
    }
    if attempt.superseded_turns:
        # ``counts`` has the tokens of these calls too; ``turns`` is the conversation without them.
        document["superseded_turns"] = [
            {name: turn[name] for name in _SUPERSEDED_FIELDS if name in turn} for turn in attempt.superseded_turns]
    if attempt.effective_model is not None and attempt.effective_model != spec.model:
        document["effective_model"] = attempt.effective_model
    if attempt.refusal_fallback is not None:
        document["refusal_fallback"] = attempt.refusal_fallback
    if attempt.reasoning is not None and attempt.reasoning != spec.reasoning:
        document["reasoning"] = attempt.reasoning
    if attempt.failure_code is not None:
        document["failure_code"] = attempt.failure_code
    if spec.admission is not None:
        document["admission"] = spec.admission
    if spec.role == Role.HYPOTHESIS_HUNTER:
        document["hunter_activity"] = {"schema": hunter_activity.SCHEMA, "previous": attempt.previous_receipt}
    if attempt.verifier_metrics is not None:
        document["verifier_metrics"] = attempt.verifier_metrics
    if reused_from is not None:
        # A memo reuse records the receipt whose result it carries; it ran no model turn of its own.
        document["reused_from"] = dict(reused_from)
    from appsec_review.storage import canonical_json
    from appsec_review.storage.shared import current, publish_named
    owner = current()
    publish_named(owner.run_root if owner is not None else cell_root.parent, path,
                  canonical_json(document), namespace="review-cell", computation={
                      "cell_fingerprint": cell_id, "executor_version": EXECUTOR_VERSION,
                      "validator_version": spec.validator_version,
                      "guidance_sha256": spec.guidance_bundle_sha256,
                      "provider": spec.provider, "model": spec.model})
    return path


_RECEIPT_KEYS = frozenset({"schema", "cell_id", "attempt", "attempt_id", "executor_version",
                           "validator_version", "capability_sha256", "guidance_bundle_sha256",
                           "provider", "model", "status", "gap_class", "reason", "turns", "counts",
                           "gaps", "security_events", "seen_identities", "label_table", "compact_result",
                           "feedback", "repair_errors", "result", "result_sha256"})
_OPTIONAL_RECEIPT_KEYS = frozenset({
    "reused_from", "admission", "verifier_metrics", "hunter_activity", "reasoning", "effective_model",
    "failure_code", "refusal_fallback", "superseded_turns",
})
_REUSED_FROM_KEYS = frozenset({"cell_id", "attempt", "receipt_sha256", "memo_key"})


def _load_receipt(path: Path, cell_id: str, number: int) -> Mapping[str, Any]:
    """A receipt that cannot be verified is an integrity failure, never a cache miss."""
    try:
        receipt = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise IntegrityError(f"cell receipt is unreadable: {path.name}") from exc
    if not isinstance(receipt, dict) or set(receipt) - _OPTIONAL_RECEIPT_KEYS != _RECEIPT_KEYS or \
            receipt["schema"] != RECEIPT_SCHEMA or receipt["cell_id"] != cell_id or \
            receipt["attempt"] != number:
        raise IntegrityError(f"cell receipt does not match its fingerprint: {path.name}")
    if "reused_from" in receipt and not _valid_reused_from(receipt["reused_from"], cell_id):
        raise IntegrityError(f"cell receipt has a malformed memo source: {path.name}")
    if receipt["status"] == CellStatus.SUCCEEDED.value and (
            not isinstance(receipt["result"], dict) or receipt["result_sha256"] != sha256_hex(receipt["result"])):
        raise IntegrityError(f"cell receipt result hash mismatch: {path.name}")
    return receipt


def _valid_reused_from(value: Any, cell_id: str) -> bool:
    if not isinstance(value, dict) or set(value) != _REUSED_FROM_KEYS:
        return False
    from appsec_review.review.result_cache import MemoPointer
    try:
        source = MemoPointer(value["cell_id"], value["attempt"], value["receipt_sha256"])
    except (TypeError, ValueError):
        return False
    return source.cell_id != cell_id and isinstance(value["memo_key"], str) and \
        re.fullmatch(r"[0-9a-f]{64}", value["memo_key"]) is not None


__all__ = ["CellBudgetExceeded", "CellNotLaunched", "CellOutcome", "CellSpec",
           "DEFAULT_LARGE_CONTEXT_TRANSCRIPT_BYTES", "DEFAULT_MAX_WINDOW_LINES", "EXECUTOR_VERSION",
           "GREEDY_DISCOVERY_TOOLS", "GREEDY_TOOL_MAX_RESPONSE_BYTES", "LARGE_CONTEXT_MIN_INPUT_TOKENS",
           "MAX_REQUESTS_PER_TURN", "MIN_REQUESTS_PER_TURN", "RECEIPT_SCHEMA", "SPECIALIST_HIGH_SIGNAL_TOOLS",
           "TURN_SCHEMA", "cell_fingerprint", "effective_max_transcript_bytes", "reuse_or_run", "run_cell"]
