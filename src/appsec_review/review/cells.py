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
import json
from pathlib import Path
import re
import sqlite3
import subprocess
import time
import traceback
from typing import Any, Callable, Iterator, Mapping, Sequence

from appsec_review.guidance.cards import REPORTED_ISSUE_TASKS, REVIEWER_DIRECTORY, GrantPopulationLookup
from appsec_review.inference import ModelOutputError, ModelResult, ReviewModelRequest, worker_scope
from appsec_review.inference.cyber_filter import is_json_embedded_cyber_refusal
from appsec_review.inference.errors import (
    CopilotRoutingError, ExecutionLimit, FailureCategory, ModelTokenCapExceeded, ProviderError, failure_category,
)
from appsec_review.inference.execution import CallAccounting, CallContext, Execution, RetryPolicy
from appsec_review.inference.usage import Usage
from appsec_review.retrieval.core import RetrievalGap, RetrievalIntegrityError, retrieval_caller
from appsec_review.graph.contract import QUERY_CODE_GRAPH
from appsec_review.review.capability import (
    EXPAND_SCHEMA, EXPAND_TOOL, GRAPH_ROW_KINDS, LOCATOR_TOOLS, TOOL_OBSERVATION_PREFIX, AuthorityDenied,
    CellCapability, TOOL_SCHEMAS, normalize_request,
)
from appsec_review.review.cell_retrieval import adapt_graph_request, corrected_shape, expand_plan, related_identities
from appsec_review.review import hunter_activity
from appsec_review.review.fact_summary import summarize_fact
from appsec_review.review.identity import make_id, sha256_hex
from appsec_review.review.labels import LabelTable
from appsec_review.review.package_view import PROTOCOL
from appsec_review.review.models import (
    CellRecord, CellStatus, Gap, GapClass, IntegrityError, Lane, Role,
)
from appsec_review.storage import atomic_json, file_sha256

TURN_SCHEMA = "appsec-review/worker-turn/1"
RECEIPT_SCHEMA = "appsec-review/cell-attempt-receipt/1"
EXECUTOR_VERSION = "review-cell-executor/3"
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
TRANSCRIPT_BUDGET_NOTE = "transcript_budget_reached: submit final answer using collected evidence"
_LOGICAL_ID = re.compile(r"^asr:[a-z][a-z0-9_]*:[0-9a-f]{64}$")
_SUMMARIZED_KINDS = frozenset({"sink_site", "range_fact", "guard_fact", "call_site", "entry_point", "dataflow_path",
                               "flow_summary"})
_ATTEMPT_FILE = re.compile(r"^attempt-([1-9][0-9]{0,5})\.json$")
# Response fields that vary with wall-clock time; they never enter a receipt hash.
_VOLATILE_RESPONSE_FIELDS = frozenset({"duration_ms"})

Infer = Callable[..., ModelResult]
ValidateFinal = Callable[[Mapping[str, Any]], Sequence[str]]


class CellBudgetExceeded(ExecutionLimit):
    """Raised by an infer wrapper when a cell reaches its wall-clock deadline or token cap.

    The cell ends ``timed_out`` with a ``budget_gap``; it is never retried.
    """

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = str(reason)[:200]


class CellNotLaunched(CellBudgetExceeded):
    """No reusable result exists and the caller forbids a fresh cell execution."""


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


@dataclass(frozen=True, slots=True)
class CellOutcome:
    record: CellRecord
    result: Mapping[str, Any] | None
    gaps: tuple[Gap, ...]
    security_events: tuple[Mapping[str, Any], ...]
    receipt_paths: tuple[Path, ...]
    reused: bool
    counts: Mapping[str, int | None]
    # How a reused outcome was obtained: "receipt" (this cell's own earlier attempt) or "memo" (another
    # cell's revalidated result, review/result_cache.py); ``None`` when the cell ran.
    reuse_source: str | None = None
    # The memo lookup for a memoized cell: "hit", "miss" or "unavailable"; ``None`` when not consulted.
    memo_status: str | None = None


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

    def end(self, status: CellStatus, gap_class: GapClass, reason: str) -> None:
        self.status, self.gap_class, self.reason = status, gap_class, reason[:256]


_GEMINI_HIGH_REASONING = frozenset({"high", "xhigh", "max"})
_GEMINI_FAILOVER_SOURCES = frozenset({"gemini-4-neon", "gemini-4-carbon"})
_GEMINI_FAILOVER_MODEL = "gemini-4-hydrogen"
_CYBER_REFUSAL_REASONS = frozenset({"cyber_policy_refusal", "content_filter"})
_CYBER_REFUSAL_CODES = frozenset({"content_filter", "content_filter_json"})


def _is_cyber_refusal_attempt(prior: _Attempt) -> bool:
    if prior.reason in _CYBER_REFUSAL_REASONS:
        return True
    err = prior.retry_error
    return (
        isinstance(err, ProviderError)
        and str(err.code or "").strip().lower() in _CYBER_REFUSAL_CODES
    )


def _is_gemini_deliberation_failure(prior: _Attempt) -> bool:
    err = prior.retry_error
    if (
        isinstance(err, (TimeoutError, subprocess.TimeoutExpired))
        or prior.status is CellStatus.TIMED_OUT
        or prior.reason == "provider_timeout"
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
) -> tuple[str, str]:
    if (
        retry_index >= 1
        and str(spec.provider) == "copilot-sdk"
        and any(_is_cyber_refusal_attempt(prior) for prior in prior_attempts)
    ):
        return (_GEMINI_FAILOVER_MODEL, "high")
    delib_failures = sum(1 for prior in prior_attempts if _is_gemini_deliberation_failure(prior))
    if (
        retry_index >= 2
        and delib_failures >= 2
        and str(spec.provider) == "copilot-sdk"
        and str(spec.model) in _GEMINI_FAILOVER_SOURCES
    ):
        return (_GEMINI_FAILOVER_MODEL, "high")
    if (
        retry_index >= 1
        and delib_failures >= 1
        and str(spec.model).startswith("gemini-")
    ):
        if spec.reasoning in _GEMINI_HIGH_REASONING:
            return (spec.model, "medium")
        if spec.reasoning == "medium":
            return (spec.model, "low")
    return (spec.model, spec.reasoning)


def _effective_attempt_reasoning(spec: CellSpec, retry_index: int, prior_attempts: Sequence[_Attempt]) -> str:
    return _effective_attempt_model_and_reasoning(spec, retry_index, prior_attempts)[1]


def _validate_turn_limits(min_requests_per_turn: int, max_requests_per_turn: int,
                          max_window_lines: int) -> None:
    if type(min_requests_per_turn) is not int or not 1 <= min_requests_per_turn <= 128:
        raise ValueError("min_requests_per_turn must be an integer between 1 and 128")
    if type(max_requests_per_turn) is not int or not 1 <= max_requests_per_turn <= 128:
        raise ValueError("max_requests_per_turn must be an integer between 1 and 128")
    if min_requests_per_turn > max_requests_per_turn:
        raise ValueError("min_requests_per_turn must not exceed max_requests_per_turn")
    if type(max_window_lines) is not int or not 1 <= max_window_lines <= 2000:
        raise ValueError("max_window_lines must be an integer between 1 and 2000")


@worker_scope()
def run_cell(spec: CellSpec, *, infer: Infer, core: Any, capability: CellCapability,
             receipts_root: Path, validate_final: ValidateFinal, max_attempts: int = 1,
             retry_on_timeout: bool = True, retry_on_provider_error: bool = True,
             retry_on_invalid_output: bool = False, backoff_seconds: tuple[int, ...] = (),
             min_requests_per_turn: int = MIN_REQUESTS_PER_TURN,
             max_requests_per_turn: int = MAX_REQUESTS_PER_TURN,
             max_window_lines: int = DEFAULT_MAX_WINDOW_LINES,
             grant_population: GrantPopulationLookup | None = None,
             execution_context: CallContext | None = None,
             accounting: CallAccounting | None = None,
             launch_allowed: Callable[[], bool] | None = None,
             clock: Callable[[], float] | None = None, sleep: Callable[[float], None] | None = None) -> CellOutcome:
    """Run one cell to exactly one terminal status, retrying per policy without widening it."""
    from appsec_review.runtime import execution_safety as safety
    _validate_turn_limits(min_requests_per_turn, max_requests_per_turn, max_window_lines)
    safety.check_running()
    cell_id = _bind(spec, capability, core)
    if launch_allowed is not None and not launch_allowed():
        raise CellNotLaunched("new_cell_not_admitted")
    cell_root = Path(receipts_root) / cell_id
    attempts: list[_Attempt] = []
    paths: list[Path] = []
    repair: tuple[str, ...] = ()
    policy = RetryPolicy(max_attempts, retry_on_timeout, retry_on_provider_error,
                         retry_on_invalid_output, backoff_seconds)
    max_calls = max(1, capability.max_turns * policy.attempts)
    execution = Execution(timeout_seconds=max_calls * spec.timeout_seconds,
                          max_calls=max_calls,
                          context=execution_context, accounting=accounting, clock=clock or time.monotonic,
                          sleep=sleep or time.sleep)
    for retry_index in range(policy.attempts):
        safety.check_running()
        number = _reserve_number(cell_root)
        attempt = _Attempt(number)
        if paths and spec.role == Role.HYPOTHESIS_HUNTER:
            attempt.previous_receipt = {"attempt": attempts[-1].number, "sha256": file_sha256(paths[-1])}
        effective_model, effective_reasoning = _effective_attempt_model_and_reasoning(spec, retry_index, attempts)
        attempt.effective_model = effective_model
        attempt.reasoning = effective_reasoning
        try:
            attempt = _run_attempt(spec, cell_id, number, infer=infer, core=core, capability=capability,
                                   grant_population=grant_population,
                                   validate_final=validate_final, repair_errors=repair, attempt=attempt,
                                   execution=execution, retry_index=retry_index,
                                   retry_reason=(failure_category(attempts[-1].retry_error).value
                                                 if attempts and isinstance(attempts[-1].retry_error, BaseException)
                                                 else attempts[-1].retry_error.value if attempts else None),
                                   model_override=effective_model,
                                   reasoning_override=effective_reasoning,
                                   min_requests_per_turn=min_requests_per_turn,
                                   max_requests_per_turn=max_requests_per_turn,
                                   max_window_lines=max_window_lines)
        except BaseException as exc:
            routing = CopilotRoutingError.observed(exc)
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
        attempts.append(attempt)
        paths.append(_write_receipt(cell_root, spec, cell_id, capability, attempt))
        if isinstance(attempt.retry_error, CopilotRoutingError):
            _record_routing_gap(execution.context, cell_id, attempt.retry_error.code, paths[-1], failed=False)
        if attempt.status is not CellStatus.SUCCEEDED and attempt.gap_class not in {
                GapClass.AUTHORITY_ERROR, GapClass.BUDGET_GAP}:
            safety.fail(attempt.reason, action="review.cell")
        if (attempt.status is CellStatus.SUCCEEDED or attempt.gap_class is GapClass.AUTHORITY_ERROR
                or attempt.reason.startswith("cell_budget_exceeded:")):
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
    gaps = [gap for attempt in attempts for gap in attempt.gaps
            if gap.gap_class is GapClass.AUTHORITY_ERROR or attempt is final]
    if final.status is not CellStatus.SUCCEEDED:
        gaps.append(_gap(cell_id, spec, final.number, "terminal", final.gap_class, final.reason))
    gaps = list({gap.gap_id: gap for gap in gaps}.values())
    counts = {"attempts": len(attempts),
              "turns": sum(len(item.turns) for item in attempts),
              "queries": sum(item.queries for item in attempts),
              "denials": sum(item.denials for item in attempts),
              "input_tokens": _total(item.input_tokens for item in attempts),
              "output_tokens": _total(item.output_tokens for item in attempts)}
    return CellOutcome(
        record=_record(spec, cell_id, final.status, final.number, gaps, paths[-1]),
        result=final.result if final.status is CellStatus.SUCCEEDED else None,
        gaps=tuple(gaps),
        security_events=tuple(event for attempt in attempts for event in attempt.security_events),
        receipt_paths=tuple(paths), reused=False, counts=counts)


def reuse_or_run(spec: CellSpec, *, infer: Infer, core: Any, capability: CellCapability,
                 receipts_root: Path, validate_final: ValidateFinal, memo: Any = None,
                 min_requests_per_turn: int = MIN_REQUESTS_PER_TURN,
                 max_requests_per_turn: int = MAX_REQUESTS_PER_TURN,
                 max_window_lines: int = DEFAULT_MAX_WINDOW_LINES, **retry: Any) -> CellOutcome:
    """Reuse a succeeded, revalidated receipt with this fingerprint; otherwise run the cell.

    With ``memo`` (``review.result_cache.Memo``) and a claim-bound cell, a cell with no reusable receipt
    of its own next looks up the run's memo: a pointer to another cell's succeeded receipt for the same
    round-free request is revalidated against this cell's evidence set and, on success, reused through a
    receipt of this cell's own (``reused_from``). Any memo failure is a miss; the cell then runs and a
    succeeded fresh result is offered to the memo.
    """
    _validate_turn_limits(min_requests_per_turn, max_requests_per_turn, max_window_lines)
    cell_id = _bind(spec, capability, core)
    cell_root = Path(receipts_root) / cell_id
    for number in sorted(_attempt_numbers(cell_root), reverse=True):
        path = cell_root / f"attempt-{number}.json"
        receipt = _load_receipt(path, cell_id, number)
        if receipt["status"] != CellStatus.SUCCEEDED.value:
            continue
        if (receipt["executor_version"], receipt["validator_version"]) != (
                EXECUTOR_VERSION, spec.validator_version):
            break
        result = receipt["result"]
        citable = set(receipt["seen_identities"]) | set(spec.evidence_set)
        if _citation_errors(result, citable) or list(validate_final(result)):
            break
        gaps = tuple(Gap(item["gap_id"], GapClass(item["gap_class"]), cell_id, item["reason"],
                         round=spec.round) for item in receipt["gaps"])
        from appsec_review.storage.shared import current, consume_named
        owner = current()
        if owner is not None:
            consume_named(owner.run_root, path, namespace="review-cell")
        return CellOutcome(
            record=_record(spec, cell_id, CellStatus.SUCCEEDED, number, gaps, path),
            result=result, gaps=gaps, security_events=tuple(receipt["security_events"]),
            receipt_paths=(path,), reused=True, counts={**receipt["counts"], "attempts": 0},
            reuse_source="receipt")
    if memo is None or not spec.claim_id:
        return run_cell(spec, infer=infer, core=core, capability=capability, receipts_root=receipts_root,
                        validate_final=validate_final,
                        min_requests_per_turn=min_requests_per_turn,
                        max_requests_per_turn=max_requests_per_turn,
                        max_window_lines=max_window_lines, **retry)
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
                       max_window_lines=max_window_lines, **retry)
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
    citable = set(receipt["seen_identities"]) | set(spec.evidence_set)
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
                       labels=LabelTable(dict(receipt["label_table"].get("retrieved", {}))))
    reused_from = {"cell_id": pointer.cell_id, "attempt": pointer.attempt,
                   "receipt_sha256": pointer.receipt_sha256, "memo_key": key}
    path = _write_receipt(cell_root, spec, cell_id, capability, attempt, reused_from=reused_from)
    counts = {"attempts": 0, "turns": 0, "queries": 0, "denials": 0, "input_tokens": 0, "output_tokens": 0}
    return CellOutcome(record=_record(spec, cell_id, CellStatus.SUCCEEDED, number, (), path), result=result,
                       gaps=(), security_events=(), receipt_paths=(path,), reused=True, counts=counts,
                       reuse_source="memo", memo_status="hit")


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
                 repair_errors: tuple[str, ...], execution: Execution, retry_index: int = 0,
                 retry_reason: str | None = None, model_override: str | None = None,
                 reasoning_override: str | None = None,
                 attempt: _Attempt | None = None,
                 grant_population: GrantPopulationLookup | None = None,
                 min_requests_per_turn: int = MIN_REQUESTS_PER_TURN,
                 max_requests_per_turn: int = MAX_REQUESTS_PER_TURN,
                 max_window_lines: int = DEFAULT_MAX_WINDOW_LINES) -> _Attempt:
    attempt = attempt if attempt is not None else _Attempt(number)
    effective_model = model_override if model_override is not None else spec.model
    effective_reasoning = reasoning_override if reasoning_override is not None else spec.reasoning
    attempt.effective_model = effective_model
    attempt.reasoning = effective_reasoning
    transcript: list[dict[str, Any]] = []
    citable_package = set(spec.evidence_set)
    view = spec.view
    attempt.labels = (view.table(citable_package) if view is not None else LabelTable({}, known=citable_package))
    from appsec_review.guidance.cards import review_admission, review_tool_catalog
    from appsec_review.retrieval.core import RetrievalGap
    try:
        admission = review_admission(core, capability, job_id="job_inference_security_review",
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
                          "tool_catalog": review_tool_catalog(capability.tools, capability=grant,
                                                              lookup_page_size=admission.get("lookup_page_size"))},
    }
    if view is not None:
        task_input["artifact_admission"]["material_gap_count"] = len(view.document.get("material_gaps", ()))
        task_input["artifact_admission"]["view_omitted"] = dict(view.document.get("omitted", {}))
    previous_catalog_sha256 = None
    previous_given = None
    deferred_zero_query_final = False
    for turn_number in range(1, capability.max_turns + 1):
        final_required = (
            turn_number == capability.max_turns
            or attempt.queries >= capability.max_queries
            or bool(transcript and transcript[-1].get("final_required"))
        )
        request = ReviewModelRequest(
            schema=TURN_SCHEMA, role=Role(spec.role).value, persona=spec.persona,
            stack_profile=spec.stack_profile, guidance_bundle_sha256=spec.guidance_bundle_sha256,
            guidance_text=spec.guidance_text, task_input={**task_input, "artifact_admission": {
                **task_input["artifact_admission"], "previous_catalog_sha256": previous_catalog_sha256}},
            transcript=tuple(transcript),
            provider=spec.provider, model=effective_model, reasoning=effective_reasoning,
            max_input_tokens=spec.max_input_tokens, max_output_tokens=spec.max_output_tokens,
            repair_errors=repair_errors if turn_number == 1 else (), cell_id=cell_id)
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
            response = execution.call(infer, request, timeout_seconds=spec.timeout_seconds,
                                      retry_count=retry_index, retry_reason=retry_reason,
                                      step_down_on_timeout=False)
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
            reason = "cell_deadline" if exc.code == "execution_deadline" else "cell_token_cap"
            attempt.end(CellStatus.TIMED_OUT, GapClass.BUDGET_GAP, f"cell_budget_exceeded:{reason}")
            attempt.retry_error = exc
            return attempt
        except ModelOutputError:
            attempt.end(CellStatus.INVALID, GapClass.SCHEMA_ERROR, "model_output_unparseable")
            attempt.repair_errors = (f"the reply was not exactly one {TURN_SCHEMA} object",)
            return attempt
        except (TimeoutError, subprocess.TimeoutExpired) as exc:
            attempt.end(CellStatus.TIMED_OUT, GapClass.WORKER_GAP, "provider_timeout")
            attempt.retry_error = exc
            return attempt
        except CopilotRoutingError as exc:
            from appsec_review.runtime import execution_safety as safety
            if safety.active() or exc.__cause__ is not None:
                raise
            attempt.end(CellStatus.FAILED, GapClass.WORKER_GAP, exc.code)
            attempt.retry_error = exc
            return attempt
        except ProviderError as exc:
            is_content_filter = str(exc.code or "").strip().lower() == "content_filter"
            rescue_across_models = (
                is_content_filter
                and str(spec.provider) == "copilot-sdk"
                and effective_model != _GEMINI_FAILOVER_MODEL
            )
            attempt.end(
                CellStatus.FAILED,
                GapClass.WORKER_GAP,
                "content_filter" if rescue_across_models else f"provider_error:{type(exc).__name__}",
            )
            attempt.retry_error = (
                ProviderError(
                    str(exc),
                    retryable=True,
                    code="content_filter",
                    policy_detail=exc.policy_detail,
                    provider_detail=exc.provider_detail,
                )
                if rescue_across_models
                else exc
            )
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
                if effective_reasoning != spec.reasoning:
                    exec_meta["requested_reasoning"] = effective_reasoning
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
        effective_max = min(max_requests_per_turn, remaining_queries_before)
        effective_min = min(min_requests_per_turn, max(1, effective_max))
        turn, error = _parse_turn(
            response.proposal,
            min_requests=effective_min,
            max_requests=max_requests_per_turn,
        )
        if over_cap is not None:
            kept = not error and turn["action"] == "final"
            attempt.gaps.append(_gap(cell_id, spec, attempt.number, f"turn-{turn_number}", GapClass.BUDGET_GAP,
                                     f"model_token_cap: {'final' if kept else 'retrieve'} turn used {over_cap.tokens} "
                                     f"of {over_cap.cap} {over_cap.dimension} tokens"))
            if not kept:
                # Only a final answer is worth keeping over the cap: the cell cannot continue after this turn.
                if not error and spec.role == Role.HYPOTHESIS_HUNTER:
                    entry["hunter_not_executed"] = hunter_activity.not_executed(
                        turn["requests"], capability, attempt.labels, attempt.seen)
                attempt.end(CellStatus.TIMED_OUT, GapClass.BUDGET_GAP, "cell_budget_exceeded:cell_token_cap")
                attempt.retry_error = over_cap
                return attempt
        if error:
            attempt.end(CellStatus.INVALID, GapClass.SCHEMA_ERROR, "malformed_turn")
            attempt.repair_errors = (error,)
            return attempt
        entry["action"] = turn["action"]
        if turn["action"] == "final":
            final = turn["result"]
            if is_json_embedded_cyber_refusal(final):
                attempt.compact = final
                attempt.end(CellStatus.INVALID, GapClass.WORKER_GAP, "cyber_policy_refusal")
                attempt.retry_error = ProviderError(
                    "Model emitted JSON-embedded cyber policy refusal",
                    retryable=True,
                    code="content_filter_json",
                )
                return attempt
            if spec.expand is not None:
                # The compact document the model sent is retained whether or not it expands (T-5036; run
                # 2026-11-16-0005 kept nothing of eight rejected lane A answers), so a rejection can be diagnosed
                # after the run. It is already bounded by the execution response byte bound.
                attempt.compact = final
                expansion = spec.expand(final, attempt.labels)
                attempt.feedback.extend(expansion.feedback)
                attempt.verifier_metrics = expansion.verifier_metrics
                if expansion.errors or expansion.result is None:
                    attempt.end(CellStatus.INVALID, GapClass.SCHEMA_ERROR, "final_result_rejected")
                    attempt.repair_errors = tuple(expansion.errors[:MAX_REPAIR_ERRORS]) or (
                        "the compact answer could not be expanded",)
                    return attempt
                final = _plain(expansion.result)
            errors = _citation_errors(final, attempt.seen | citable_package)
            errors.extend(str(item)[:256] for item in validate_final(final))
            if errors:
                if attempt.compact is None:
                    attempt.compact = final               # a rejected direct answer is retained the same way
                attempt.end(CellStatus.INVALID, GapClass.SCHEMA_ERROR, "final_result_rejected")
                attempt.repair_errors = tuple(errors[:MAX_REPAIR_ERRORS])
                return attempt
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
                    turn_number + 1 == capability.max_turns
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
                        "remaining_turns": capability.max_turns - turn_number,
                        "min_requests_this_turn": next_effective_min,
                        "max_requests_this_turn": next_effective_max,
                        "final_required": next_final_required,
                    }
                )
                continue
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
        prior_transcript_bytes = (
            len(json.dumps(transcript, separators=separators, sort_keys=True, default=str).encode("utf-8"))
            if transcript
            else 2
        )
        worker_turn_entry = {"turn": turn_number, "from": "worker", "content": turn}
        worker_turn_bytes = len(
            json.dumps(worker_turn_entry, separators=separators, sort_keys=True, default=str).encode("utf-8")
        )
        soft_turn_budget, hard_turn_budget = _next_turn_transcript_budgets(
            spec,
            cell_id=cell_id,
            task_input=task_input,
            previous_catalog_sha256=previous_catalog_sha256,
            effective_reasoning=effective_reasoning,
            turn_number=turn_number,
            max_turns=capability.max_turns,
            turn_prompt_bytes=int(entry.get("prompt_bytes") or 0),
            prior_transcript_bytes=prior_transcript_bytes,
            reported_input_tokens=turn_usage.effective_input_tokens,
        )
        requests_batch = turn["requests"]
        total_requests = len(requests_batch)
        single_initial_request = total_requests == 1 and not transcript
        responses: list[dict[str, Any]] = []
        turn_used_bytes = worker_turn_bytes + _TRANSCRIPT_ENVELOPE_OVERHEAD_BYTES
        transcript_full = False
        skipped_for_budget = 0
        with retrieval_caller(job_id="job_inference_security_review", cell_id=cell_id,
                              role=spec.role.value, turn=turn_number, caller_kind="review_cell"):
            for index, item in enumerate(requests_batch):
                remaining_after = max(0, total_requests - index - 1)
                stub_reserve = remaining_after * _TRANSCRIPT_STUB_RESERVE_BYTES
                remaining_soft = soft_turn_budget - turn_used_bytes - stub_reserve
                remaining_hard = hard_turn_budget - turn_used_bytes - stub_reserve
                must_skip = transcript_full or (
                    remaining_soft <= 0
                    and not (index == 0 and not transcript and soft_turn_budget > turn_used_bytes)
                )
                if must_skip:
                    transcript_full = True
                    skipped_for_budget += 1
                    response_item = _skip_for_transcript_budget(capability, attempt, index, item, entry)
                else:
                    max_resp_bytes = None if single_initial_request else max(512, remaining_hard)
                    response_item = _retrieve(
                        spec,
                        cell_id,
                        attempt,
                        capability,
                        core,
                        turn_number,
                        index,
                        item,
                        entry,
                        max_window_lines=max_window_lines,
                        max_response_bytes=max_resp_bytes,
                    )
                    if (
                        max_resp_bytes is not None
                        and (capability.max_result_bytes is None or max_resp_bytes < capability.max_result_bytes)
                        and response_item.get("truncated") is True
                    ):
                        transcript_full = True
                resp_bytes = (
                    len(json.dumps(response_item, separators=separators, sort_keys=True, default=str).encode("utf-8"))
                    + 2
                )
                turn_used_bytes += resp_bytes
                if turn_used_bytes + stub_reserve >= soft_turn_budget:
                    transcript_full = True
                responses.append(response_item)
        if spec.role == Role.HYPOTHESIS_HUNTER:
            for call, response in zip(entry["retrievals"], responses, strict=True):
                call["activity"]["return_sha256"] = sha256_hex(response)
        if attempt.repeated is not None:
            attempt.end(CellStatus.INVALID, GapClass.AUTHORITY_ERROR, attempt.repeated)
            attempt.repair_errors = ("the same request was denied twice; the cell ended without a usable result",)
            return attempt
        if skipped_for_budget > 0:
            entry["transcript_budget_skipped"] = skipped_for_budget
            attempt.feedback.append(
                f"turn {turn_number}: skipped {skipped_for_budget} of {total_requests} "
                f"requests ({TRANSCRIPT_BUDGET_NOTE})"
            )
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
        added_bytes = len(
            json.dumps(
                {"turn": turn, "responses": responses},
                ensure_ascii=False,
                separators=(",", ":"),
                default=str,
            ).encode("utf-8")
        )
        added_tokens = (added_bytes + 1) // 2
        reported_input_tokens = (
            turn_usage.peak_input_tokens
            if turn_usage.peak_input_tokens is not None
            else entry.get("input_tokens")
        )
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
        next_final_required = (
            turn_number + 1 == capability.max_turns
            or attempt.queries >= capability.max_queries
            or input_near_cap
            or transcript_full
        )
        next_effective_max = 0 if next_final_required else min(max_requests_per_turn, rem_queries)
        next_effective_min = 0 if next_final_required else min(min_requests_per_turn, max(1, next_effective_max))
        app_turn: dict[str, Any] = {
            "turn": turn_number,
            "from": "application",
            "responses": responses,
            "remaining_queries": rem_queries,
            "remaining_turns": capability.max_turns - turn_number,
            "min_requests_this_turn": next_effective_min,
            "max_requests_this_turn": next_effective_max,
            "final_required": next_final_required,
        }
        if skipped_for_budget > 0:
            app_turn["transcript_budget_note"] = TRANSCRIPT_BUDGET_NOTE
        transcript.append(app_turn)
    raise AssertionError("unreachable: the last permitted turn always ends the attempt")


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


def _effective_result_bytes(capability: CellCapability, max_response_bytes: int | None) -> int | None:
    limits = [bound for bound in (capability.max_result_bytes, max_response_bytes) if bound is not None]
    return min(limits) if limits else None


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
    if raw_headroom > 0 and not synthetic_mock_tokens:
        soft_total = int(raw_headroom * _SAFE_TRANSCRIPT_HEADROOM_RATIO)
        hard_total = int(raw_headroom * _HARD_TRANSCRIPT_HEADROOM_RATIO)
        soft_turn = soft_total - prior_transcript_bytes
        hard_turn = hard_total - prior_transcript_bytes
        if type(reported_input_tokens) is int and 0 < reported_input_tokens <= spec.max_input_tokens:
            rem_tokens = max(0, int(spec.max_input_tokens) - reported_input_tokens)
            empirical_bpt = (
                min(float(_BYTES_PER_TOKEN_ESTIMATE), max(1.6, (turn_prompt_bytes / reported_input_tokens) * 0.85))
                if turn_prompt_bytes >= reported_input_tokens
                else float(_BYTES_PER_TOKEN_ESTIMATE)
            )
            rem_bytes = int(rem_tokens * empirical_bpt)
            soft_turn = min(soft_turn, int(rem_bytes * _SAFE_TRANSCRIPT_HEADROOM_RATIO))
            hard_turn = min(hard_turn, int(rem_bytes * _HARD_TRANSCRIPT_HEADROOM_RATIO))
        return soft_turn, hard_turn

    rem_tokens = (
        max(0, int(spec.max_input_tokens) - reported_input_tokens)
        if type(reported_input_tokens) is int and 0 <= reported_input_tokens <= spec.max_input_tokens
        else max(0, int(spec.max_input_tokens))
    )
    rem_bytes = rem_tokens * _BYTES_PER_TOKEN_ESTIMATE
    return int(rem_bytes * _SAFE_TRANSCRIPT_HEADROOM_RATIO), int(rem_bytes * _HARD_TRANSCRIPT_HEADROOM_RATIO)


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


def _retrieve(spec: CellSpec, cell_id: str, attempt: _Attempt, capability: CellCapability, core: Any,
              turn: int, index: int, request: Any, entry: dict[str, Any], *,
              max_window_lines: int = DEFAULT_MAX_WINDOW_LINES,
              max_response_bytes: int | None = None) -> dict[str, Any]:
    """Run one model request. A denial is feedback (code, reason, corrected shape), never a gap by itself."""
    view = spec.view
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
        and (capability.entity_in_scope(orig_resolved_subject) or orig_resolved_subject in attempt.seen)
    )
    request, notes = adapt_graph_request(
        core,
        request,
        capability=capability,
        labels=attempt.labels.labels,
        seen=attempt.seen,
    )
    auth_granted: set[str] | frozenset[str] = attempt.seen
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
            auth_granted = attempt.seen | {adapted_subject}
    if (
        isinstance(request, Mapping)
        and request.get("tool") == EXPAND_TOOL
        and isinstance(request.get("parameters"), Mapping)
    ):
        expand_params = request["parameters"]
        if "files" in expand_params and "label" not in expand_params and "ref" not in expand_params:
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
    decision = capability.authorize(
        request, queries_used=attempt.queries, granted=auth_granted, labels=attempt.labels.labels,
        locator_paths=view.locator_paths if view is not None else frozenset())
    _missing_expand_file_reason = (
        "the cell package has no such file label; use expand(label=...) on an entity label or "
        "find(locator=...)/read_excerpt(identity=...)"
    )
    if (
        not isinstance(decision, AuthorityDenied)
        and decision.tool == EXPAND_TOOL
        and "files" in decision.parameters
        and (view is None or str(decision.parameters["files"]) not in getattr(view, "files", ()))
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
    if isinstance(decision, AuthorityDenied):
        attempt.denials += 1
        if decision.code != "query_cap_exceeded":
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
        return {"index": index, "status": "denied", "code": decision.code, "reason": decision.reason,
                "corrected": corrected_shape(request, decision.code, capability.tools, capability=capability),
                "counted_as_query": decision.code != "query_cap_exceeded"}
    attempt.queries += 1
    try:
        result_byte_limit = _effective_result_bytes(capability, max_response_bytes)
        if decision.tool == EXPAND_TOOL:
            scope = (core.application_query(EXPAND_TOOL, decision.parameters, query_sha256=decision.filter_sha256)
                     if hasattr(core, "application_query") else nullcontext())
            with scope as complete:
                response, skipped = _expand(spec, attempt, capability, core, decision)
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
                )
                if complete is not None:
                    complete(result)
                return result
        elif decision.tool == "query_cfg_function":
            # Only the application supplies the fit predicate. Charge the same JSON the
            # worker sees, including escaped Unicode, the citation label and wrapper.
            preview_labels = deepcopy(attempt.labels) if result_byte_limit is not None else None

            def fits(page: dict) -> bool:
                if result_byte_limit is None:
                    return True
                preview, _ = _bound(tool, page, capability, attempt.seen,
                                    locator_paths=view.locator_paths if view is not None else None, trim=False)
                _label_rows(preview["results"], preview_labels)
                return len(json.dumps({"index": index, "status": "ok", **preview}, sort_keys=True,
                                      default=str).encode()) <= result_byte_limit

            response = core.query_cfg_function(**decision.parameters, _cell_line=decision.line, _cell_fits=fits)
            if not fits(response):  # Even a terminal gap/timeout must fit its envelope.
                if "activity" in call:
                    rows = response.get("results")
                    call["activity"]["lookup_rows"] = len(rows) if isinstance(rows, (list, tuple)) else None
                response = {**response, "results": [], "pagination": {"next_cursor": None}, "truncated": True,
                            "gaps_truncated": True, "coverage_gaps": ["CFG result cannot fit the cell byte cap"]}
                if not fits(response):
                    raise RetrievalGap("CFG result envelope cannot fit the cell byte cap")
        elif decision.tool == "read_excerpt":
            response = _read_excerpt(core, decision.parameters, max_window_lines=max_window_lines)
        else:
            response = getattr(core, decision.tool)(**dict(decision.parameters))
    except IntegrityError:
        raise
    except RetrievalIntegrityError as exc:
        raise IntegrityError(f"retrieval core integrity failure: {type(exc).__name__}") from exc
    except (RetrievalGap, ValueError, LookupError, OSError, RuntimeError, sqlite3.Error) as exc:
        # The ledger retains the failure site; the hunter projection never echoes raw parameters or exceptions.
        site, frames = _failure_site(exc)
        call.update(status="tool_error", error_class=type(exc).__name__)
        if "activity" in call:
            call["activity"]["error_code"] = next(code for kind, code in (
                (RetrievalGap, "retrieval_gap"), (ValueError, "invalid_value"), (LookupError, "lookup_error"),
                (OSError, "io_error"), (sqlite3.Error, "index_error"), (RuntimeError, "runtime_error"))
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
    )


def _query_result(decision: Any, response: Mapping[str, Any], capability: CellCapability, attempt: _Attempt,
                  view: Any, call: dict[str, Any], index: int, notes: Sequence[str], skipped: Sequence[Any], *,
                  max_response_bytes: int | None = None) -> dict[str, Any]:
    raw_count = len(response["results"]) if isinstance(response.get("results"), (list, tuple)) else None
    if decision.line is not None:
        response = {**response, "results": [row for row in response.get("results", ())
                                            if _covers_line(row, decision.line)]}
    granted: set[str] = set()
    bounded, withheld = _bound(
        decision.tool,
        response,
        capability,
        attempt.seen,
        granted,
        locator_paths=view.locator_paths if view is not None else None,
        max_response_bytes=max_response_bytes,
    )
    seen = {identity for identity in _identities(bounded["results"])
            if capability.entity_in_scope(identity) or identity in attempt.seen or identity in granted}
    attempt.seen |= seen
    attempt.labels.know(seen)
    _label_rows(bounded["results"], attempt.labels)
    for key in ("file", "count", "next_offset"):
        if key in response:
            bounded[key] = response[key]
    call.update(status="timeout" if response.get("status") == "timeout" else "executed",
                duration_ms=response.get("duration_ms"), gaps_truncated=bounded["gaps_truncated"],
                oversized_item=bounded.get("oversized_item"), narrowing_hint_emitted="narrowing_hint" in bounded,
                result_count=len(bounded["results"]), withheld_count=withheld,
                gap_count=len(bounded["coverage_gaps"]), truncated=bounded["truncated"],
                response_sha256=sha256_hex({key: value for key, value in _plain(response).items()
                                            if key not in _VOLATILE_RESPONSE_FIELDS}),
                bytes=len(json.dumps(bounded, sort_keys=True, default=str).encode()))
    call.update(_syntax_omissions(decision.tool, bounded["results"]))
    extra: dict[str, Any] = {}
    if notes:
        extra["adapted"] = notes
    if skipped:
        extra["skipped"] = skipped
    result = {"index": index, "status": "ok", **extra, **bounded}
    if "activity" in call:
        call["activity"].update(hunter_activity.returns(response, bounded, seen, attempt.labels,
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


def _expand(spec: CellSpec, attempt: _Attempt, capability: CellCapability, core: Any, decision: Any
            ) -> tuple[dict[str, Any], list[dict[str, str]]]:
    """``expand``: the rows bearing on one identity (or one page of a package file), within the cell\'s grant."""
    from appsec_review.runtime import execution_safety as safety
    parameters = decision.parameters
    if "files" in parameters:
        page = spec.view.file_page(str(parameters["files"]), int(parameters.get("offset", 0)), capability.page_size) \
            if spec.view is not None else None
        if page is None:
            raise LookupError("the package has no such file")
        return {"results": page["rows"], "coverage_gaps": [], "truncated": page["next_offset"] is not None,
                "file": page["file"], "count": page["count"], "next_offset": page["next_offset"]}, []
    ref = str(parameters["ref"])
    results: list[dict[str, Any]] = []
    gaps: list[str] = []
    skipped: list[dict[str, str]] = []
    truncated = False
    manifest: Mapping[str, Any] = {}
    queue = expand_plan(ref, max_depth=capability.max_depth)
    planned = {params["identity"] for tool, params in queue if tool == "find"}
    done: set[str] = set()
    while queue:
        tool, params = queue.pop(0)
        sub = capability.authorize({"tool": tool, "parameters": params}, queries_used=0, granted=attempt.seen)
        if isinstance(sub, AuthorityDenied):
            skipped.append({"tool": tool, "code": sub.code})
            continue
        if sub.filter_sha256 in done:
            continue
        done.add(sub.filter_sha256)
        try:
            response = getattr(core, sub.tool)(**dict(sub.parameters))
        except (RetrievalGap, ValueError, LookupError, OSError, RuntimeError, sqlite3.Error) as exc:
            if isinstance(exc, RetrievalIntegrityError):
                raise
            if not isinstance(exc, RetrievalGap):
                safety.retain_failure("review.expand", exc)
                safety.fail(f"retrieval expansion failed: {type(exc).__name__}", action="review.expand")
            skipped.append({"tool": tool, "code": f"tool_error:{type(exc).__name__}"})
            continue
        manifest = response.get("index_manifest") or manifest
        gaps.extend(str(item) for item in response.get("coverage_gaps", ()) or ())
        truncated = truncated or bool(response.get("truncated"))
        rows = [_plain(row) for row in response.get("results", ()) or ()]
        results.extend(rows)
        if tool == "find" and params.get("identity") == ref:
            for row in rows[:1]:
                for item in related_identities(row):
                    if item not in planned:
                        planned.add(item)
                        queue.append(("find", {"identity": item}))
    unique: dict[str, dict[str, Any]] = {}
    for row in results:
        unique.setdefault(str(row.get("identity", id(row))), row)
    return {"results": list(unique.values()), "coverage_gaps": list(dict.fromkeys(gaps))[:20],
            "truncated": truncated, "index_manifest": manifest, "pagination": {}}, skipped


def _bound(tool: str, response: Mapping[str, Any], capability: CellCapability,
           seen: set[str] | frozenset[str] = frozenset(), granted: set[str] | None = None,
           *, locator_paths: set[str] | frozenset[str] | None = None, trim: bool = True,
           max_response_bytes: int | None = None) -> tuple[dict[str, Any], int]:
    """Withhold out-of-scope rows and trim to the cell byte cap; identities are retained.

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
    withheld = 0
    for row in rows:
        scoped, dropped = _scope_row(tool, row, capability, known, locator_paths)
        withheld += dropped
        if scoped is not None:
            kept.append(scoped)
    manifest = response.get("index_manifest") if isinstance(response.get("index_manifest"), Mapping) else {}
    pagination = response.get("pagination") if isinstance(response.get("pagination"), Mapping) else {}
    gaps = response.get("coverage_gaps", ()) or ()
    bounded = {"tool": tool, "index_manifest_sha256": manifest.get("sha256"),
               "results": kept, "withheld_out_of_scope": withheld,
               "coverage_gaps": [str(item)[:256] for item in gaps[:20]],
               "gaps_truncated": bool(response.get("gaps_truncated")) or len(gaps) > 20,
               "truncated": bool(response.get("truncated")),
               "next_cursor": pagination.get("next_cursor") if not withheld else None}

    def size(value: Any) -> int:
        return len(json.dumps(value, sort_keys=True, default=str).encode())

    limit_bytes = _effective_result_bytes(capability, max_response_bytes)
    while trim and limit_bytes is not None and size(bounded) > limit_bytes:
        if bounded["coverage_gaps"]:
            bounded["coverage_gaps"].pop()
            bounded["gaps_truncated"] = True
            continue
        if not kept:
            break
        omitted = kept.pop()
        bounded["truncated"] = True
        # The upstream cursor resumes *after* its whole page, not after this prefix.
        bounded["next_cursor"] = None
        if not kept:
            bounded["oversized_item"] = {"item_bytes": size(omitted), "limit_bytes": limit_bytes,
                                         "hint": "Narrow the query to a smaller item or source span."}
        else:
            bounded["narrowing_hint"] = "Retry with a smaller page limit; the upstream cursor would skip rows."
        if not kept:
            bounded.pop("narrowing_hint", None)
    return bounded, withheld


def _label_rows(rows: list[Any], labels: LabelTable) -> None:
    """Give every returned row its cell label (an existing package label, else the next ``Q`` label).

    A graph fact row also carries its one-line ``summary`` (``review.fact_summary``), the same text the
    package neighborhood shows for the fact.
    """
    for row in rows:
        if not isinstance(row, dict):
            continue
        entity = row.get("entity") if isinstance(row.get("entity"), dict) else row
        identity = entity.get("identity")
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
        in_scope = (
            capability.entity_in_scope(identity)
            or (isinstance(subj, str) and (capability.entity_in_scope(subj) or subj in seen or subj in granted))
            or (locator_paths is not None and bool(row_paths & set(locator_paths)))
            or (locator_paths is None and not row_paths)
        )
        if in_scope:
            granted.add(identity)
        return
    if tool in {"query_owasp_gaps", "query_sca_reachability", "query_sanitizer_readiness"}:
        identity = row.get("identity")
        if isinstance(identity, str) and _LOGICAL_ID.fullmatch(identity):
            granted.add(identity)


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
    return (row, 0) if _endpoints_in_scope(row, capability, known) else (None, 1)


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
    per_pred = final.get("per_predicate")
    if isinstance(per_pred, Mapping):
        for item in per_pred.values():
            if isinstance(item, Mapping) and bool(item.get("cites")):
                return True
    return False


def _citation_errors(result: Any, citable: set[str]) -> list[str]:
    unseen = sorted(set(_identities(result)) - citable)
    return [f"cites {len(unseen)} identities not returned in this cell's transcript or package"] if unseen else []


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


def _total(values: Iterator[int | None]) -> int | None:
    values = list(values)
    return sum(value for value in values if value is not None) if all(value is not None for value in values) else None


def _usage(attempt: _Attempt, entry: dict[str, Any], usage: Usage, *, dispatched: bool) -> None:
    entry.update(usage_source=usage.source, usage_unavailable_reason=usage.unavailable_reason,
                 cache_tokens=usage.actual["cache_tokens"], cache_write_tokens=usage.actual_cache_write_tokens)
    if usage.source == "replay":
        entry["replayed_usage"] = asdict(usage)
    for name in ("input_tokens", "output_tokens"):
        value = usage.actual[name] if dispatched and usage.source != "replay" else 0
        entry[name] = value
        prior = getattr(attempt, name)
        setattr(attempt, name, prior + value if prior is not None and value is not None else None)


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
    if attempt.effective_model is not None and attempt.effective_model != spec.model:
        document["effective_model"] = attempt.effective_model
    if attempt.reasoning is not None and attempt.reasoning != spec.reasoning:
        document["reasoning"] = attempt.reasoning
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
    "reused_from", "admission", "verifier_metrics", "hunter_activity", "reasoning", "effective_model"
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


__all__ = ["CellBudgetExceeded", "CellNotLaunched", "CellOutcome", "CellSpec", "DEFAULT_MAX_WINDOW_LINES",
           "EXECUTOR_VERSION", "MAX_REQUESTS_PER_TURN", "MIN_REQUESTS_PER_TURN", "RECEIPT_SCHEMA", "TURN_SCHEMA",
           "cell_fingerprint", "reuse_or_run", "run_cell"]
