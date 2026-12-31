"""The ``poc_writer`` model turn: request, bounded in-process retrieval, answer and receipt.

The model is granted no tools. It sees the brief once and answers with a closed turn: either
``retrieve`` (read a window of an accepted source file, or look up a declaration; the application
answers from the hash-verified accepted workspace, in process) or ``final`` (the compact answer of
review-judge-and-poc.md section 5.2, or a decline). The transport, the turn schema, the tolerant
parsing and the model recording are the review cells' (``appsec_review.inference``); the loop is
this job's own because the review cell executor is bound to the review roles and manifest-scoped
capabilities.

A denied retrieval is feedback with the corrected shape and costs one query; the second identical
denial ends the attempt, as in review-protocol-v2.md section 5.5. Receipts hold hashes and counts,
never raw prompts or retrieved text.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, field, replace
import hashlib
import json
import re
from pathlib import Path, PurePosixPath
import subprocess
from typing import Any, Protocol

from appsec_review import private_index
from appsec_review.inference import ModelOutputError, ReviewModelRequest
from appsec_review.inference.cyber_filter import is_json_embedded_cyber_refusal
from appsec_review.inference.errors import (
    CopilotRoutingError, ExecutionContractError, ExecutionLimit, FailureCategory, ModelTokenCapExceeded, ProviderError,
)
from appsec_review.runtime import execution_safety as safety
from appsec_review.inference.execution import (
    Execution,
    RetryPolicy,
    step_down_gemini_reasoning_on_timeout,
)
from appsec_review.inference.refusal_fallback import with_refusals
from appsec_review.inference.response_remediation import (
    emit_remediation_exhausted,
    emit_remediation_started,
    emit_remediation_succeeded,
    extract_output_fault_diagnostics,
    is_remediable_output_failure,
    resolve_response_remediation_attempts,
)
from appsec_review.inference.usage import total_reported
from appsec_review.retrieval.source_text import SourceEncodingError, decode_source_lossy, decode_source_text
from appsec_review.storage import atomic_bytes, canonical_json

from .brief import ANSWER_SCHEMA, Brief, BriefTooLarge, check_brief_size
from .buildctx import workspace_bytes
from .settings import Bounds, ModelProfile, PocGenerationSettings
from .source import (
    answer_errors,
    default_writer_settings,
    prebuild_answer_errors,
    ungrounded_unsafe_decline_error,
)

ROLE = "poc_writer"
SKILL = "poc-writer"
TURN_SCHEMA = "appsec-review/worker-turn/1"
PROTOCOL = "poc-writer/1"
RECEIPT_SCHEMA = "appsec-review/poc-writer-receipt/1"
GOVERNING = Path("pipeline") / "prompt-fragments" / "governing-rules.md"
ROLE_FILE = Path("pipeline") / "prompt-fragments" / "roles" / "poc_writer.md"
MIN_REQUESTS_PER_TURN = 1
MAX_REQUESTS_PER_TURN = 16
MAX_WINDOW_LINES = 240
MAX_DECLARATION_ROWS = 16
MAX_DECLARATION_NAME_CHARS = 256
MAX_HARNESS_BYTES = 49_152
ANSWER_NAME = "writer-answer"
JSON_ESCAPING_REPAIR_HINT = (
    'Ensure all embedded C/C++/shell code inside JSON string fields properly escapes quotes (\"), '
    'backslashes (\\), and newlines (\n), and emit no markdown fences or text outside the single JSON object.'
)
_GEMINI_FAILOVER_SOURCES = frozenset({"gemini-4-neon", "gemini-4-carbon"})
_GEMINI_FAILOVER_MODEL = "gemini-4-hydrogen"
_SNIPPET_MAX_CHARS = 160


@dataclass(frozen=True, slots=True)
class ReaderCapabilities:
    """Private, application-mediated reads; never a registry or transport tool grant."""

    tools: tuple[str, ...] = ("read_source", "find_declaration")
    scope: str = "hash-verified-accepted-workspace"
    read_only: bool = True


READER_CAPABILITIES = ReaderCapabilities()
TOOLS = READER_CAPABILITIES.tools


class Reader(Protocol):
    """Read-only access to the accepted workspace for the writer's retrieval requests."""

    capabilities: ReaderCapabilities

    def read_source(self, path: str, start_line: int, end_line: int) -> dict[str, Any] | None: ...

    def find_declaration(self, name: str) -> list[dict[str, Any]]: ...


@dataclass(frozen=True, slots=True)
class Guidance:
    text: str
    sha256: str


def load_guidance(repository_root: Path, run_root: Path, job_id: str, profile: ModelProfile) -> Guidance:
    """The shared rules, the role and the runtime skill, pinned under ``data/guidance/<sha256>/``."""
    from appsec_review.guidance.fragments import GuidanceError
    from appsec_review.guidance.workers import publish_worker_guidance
    if job_id != "job_poc_generation":
        raise GuidanceError("poc writer is not allowed for this job")
    text, digest = publish_worker_guidance(repository_root, run_root, "poc_writer", model=asdict(profile))
    return Guidance(text, digest)


@dataclass(slots=True)
class Attempt:
    number: int
    status: str = "answered"              # answered | declined | invalid | timed_out | failed | cap_reached
    reason: str = ""
    result: Mapping[str, Any] | None = None
    repair_errors: tuple[str, ...] = ()
    turns: list[dict[str, Any]] = field(default_factory=list)
    queries: int = 0
    denials: int = 0
    input_tokens: int | None = None
    output_tokens: int | None = None
    failure: BaseException | FailureCategory = FailureCategory.SCHEMA
    denied: dict[str, int] = field(default_factory=dict)
    effective_model: str = ""
    refusal_answer: tuple[str, str] | None = None      # model and reasoning, when another model refused


@dataclass(frozen=True, slots=True)
class WriterOutcome:
    status: str                           # answered | declined | failed
    result: Mapping[str, Any] | None
    reason: str
    attempts: tuple[Attempt, ...]
    served_profile: ModelProfile | None = None

    def receipt(self, claim_id: str, brief_sha256: str, guidance_sha256: str, profile: ModelProfile) -> dict[str, Any]:
        active = self.served_profile if self.served_profile is not None else profile
        return {"schema": RECEIPT_SCHEMA, "claim_id": claim_id, "brief_sha256": brief_sha256,
                "guidance_bundle_sha256": guidance_sha256,
                "model": {"provider": active.provider, "model": active.model, "reasoning": active.reasoning},
                "status": self.status, "reason": self.reason or None,
                "attempts": [{"attempt": item.number, "status": item.status, "reason": item.reason or None,
                              "turns": item.turns, "queries": item.queries, "denials": item.denials,
                              "input_tokens": item.input_tokens, "output_tokens": item.output_tokens,
                              "repair_errors": list(item.repair_errors)} for item in self.attempts],
                "result_sha256": (hashlib.sha256(canonical_json(self.result)).hexdigest()
                                  if self.result is not None else None)}


def _sha(value: Any) -> str:
    return hashlib.sha256(canonical_json(json.loads(json.dumps(value, default=str)))).hexdigest()


def _sanitize_error_snippet(text: str, *, center: int | None = None, max_chars: int = _SNIPPET_MAX_CHARS) -> str:
    if not text or max_chars <= 0:
        return ""
    if center is not None and 0 <= center <= len(text):
        half = max(16, max_chars // 2)
        start = max(0, center - half)
        raw_window = text[start:start + max_chars * 2]
    else:
        raw_window = text[:max_chars * 2]
    pieces: list[str] = []
    for ch in raw_window:
        if ch == "\n":
            pieces.append("\\n")
        elif ch == "\r":
            pieces.append("\\r")
        elif ch == "\t":
            pieces.append("\\t")
        elif ch == "<":
            pieces.append("[")
        elif ch == ">":
            pieces.append("]")
        elif ord(ch) < 32 or ord(ch) == 127:
            pieces.append("?")
        else:
            pieces.append(ch)
        if sum(len(part) for part in pieces) >= max_chars:
            break
    return "".join(pieces)[:max_chars]


def _extract_json_decode_diagnostic(exc: ModelOutputError) -> tuple[str | None, str | None]:
    for linked in (exc.__cause__, exc.__context__):
        if isinstance(linked, json.JSONDecodeError):
            diag = (
                f"JSONDecodeError: {linked.msg} at line {linked.lineno} "
                f"column {linked.colno} (char {linked.pos})"
            )
            return diag, _sanitize_error_snippet(linked.doc, center=linked.pos)
    raw = (
        exc.rejected_output
        if isinstance(exc.rejected_output, str) and exc.rejected_output
        else (exc.raw_response if isinstance(exc.raw_response, str) and exc.raw_response else None)
    )
    if not raw:
        return None, None
    probe = raw.strip()
    fenced = re.fullmatch(r"```(?:json)?\s*(.*?)\s*```", probe, re.I | re.S)
    if fenced:
        probe = fenced.group(1).strip()
    elif probe.startswith("```"):
        first_nl = probe.find("\n")
        if first_nl != -1:
            probe = probe[first_nl + 1:].strip()
    best_err: json.JSONDecodeError | None = None
    best_abs_pos = -1
    try:
        json.loads(probe)
    except json.JSONDecodeError as err:
        best_err = err
        best_abs_pos = err.pos
    brace_idx = probe.find("{")
    if brace_idx > 0:
        try:
            json.JSONDecoder().raw_decode(probe[brace_idx:])
        except json.JSONDecodeError as inner_err:
            abs_pos = brace_idx + inner_err.pos
            if abs_pos >= best_abs_pos:
                best_err = inner_err
                best_abs_pos = abs_pos
    if best_err is not None:
        line_no = probe.count("\n", 0, best_abs_pos) + 1
        last_nl = probe.rfind("\n", 0, best_abs_pos)
        col_no = best_abs_pos + 1 if last_nl == -1 else best_abs_pos - last_nl
        diag = (
            f"JSONDecodeError: {best_err.msg} at line {line_no} "
            f"column {col_no} (char {best_abs_pos})"
        )
        return diag, _sanitize_error_snippet(probe, center=best_abs_pos)
    return None, _sanitize_error_snippet(probe)


def _model_output_repair_errors(exc: ModelOutputError) -> tuple[str, ...]:
    base = f"the reply was not exactly one {TURN_SCHEMA} object"
    details: list[str] = []
    msg = " ".join(str(exc).split())[:160]
    if msg and msg != base:
        details.append(msg)
    if exc.failure_class:
        details.append(f"failure_class={exc.failure_class}")
    if exc.stop_reason:
        details.append(f"stop_reason={exc.stop_reason}")
    decode_diag, snippet = _extract_json_decode_diagnostic(exc)
    if decode_diag:
        details.append(decode_diag)
    header = f"{base} ({'; '.join(details)})" if details else base
    items = [header[:360]]
    if snippet:
        items.append(f"offending_snippet: {snippet}")
    items.append(JSON_ESCAPING_REPAIR_HINT)
    return tuple(items)


def _resolve_fallback_profile(
    settings: PocGenerationSettings,
    primary: ModelProfile,
    explicit_fallback: ModelProfile | None = None,
) -> ModelProfile | None:
    candidate = explicit_fallback if explicit_fallback is not None else settings.models.get("fallback")
    if candidate is None:
        if (
            str(primary.provider).strip().lower() == "copilot-sdk"
            and str(primary.model).strip().lower() in _GEMINI_FAILOVER_SOURCES
        ):
            candidate = replace(primary, model=_GEMINI_FAILOVER_MODEL, reasoning="high")
    if candidate is None:
        return None
    if (
        str(candidate.provider).strip().lower(),
        str(candidate.model).strip().lower(),
    ) == (
        str(primary.provider).strip().lower(),
        str(primary.model).strip().lower(),
    ):
        return None
    return candidate


def tool_catalog(max_window_lines: int = MAX_WINDOW_LINES,
                 max_declaration_name_chars: int = MAX_DECLARATION_NAME_CHARS) -> tuple[dict[str, Any], ...]:
    return (
        {"name": "read_source", "description": "Read a window of a source or header file of the accepted build. "
         f"path is a workspace-relative path shown in the brief; at most {max_window_lines} lines.",
         "parameters": {"type": "object", "required": ["path", "start_line", "end_line"],
                        "properties": {"path": {"type": "string"}, "start_line": {"type": "integer", "minimum": 1},
                                       "end_line": {"type": "integer", "minimum": 1}}}},
        {"name": "find_declaration", "description": "Prototype or type declaration lines of a name in the project "
         "headers on the translation unit's include path.",
         "parameters": {"type": "object", "required": ["name"],
                        "properties": {"name": {"type": "string", "maxLength": max_declaration_name_chars}}}},
    )


def _parse_turn(value: Any, *, min_requests_per_turn: int = MIN_REQUESTS_PER_TURN,
                max_requests_per_turn: int = MAX_REQUESTS_PER_TURN,
                remaining_queries: int | None = None) -> tuple[dict[str, Any], str | None]:
    if not isinstance(value, Mapping):
        return {}, "the turn must be a JSON object"
    turn = {key: item for key, item in value.items() if key != "schema"}
    if "schema" in value and value["schema"] != TURN_SCHEMA:
        return {}, f"the turn schema must be {TURN_SCHEMA}"
    action = turn.get("action")
    if action == "retrieve" and set(turn) == {"action", "requests"}:
        requests = turn["requests"]
        effective_min = (min(min_requests_per_turn, max(1, remaining_queries))
                         if remaining_queries is not None else min_requests_per_turn)
        if not isinstance(requests, list) or not effective_min <= len(requests) <= max_requests_per_turn:
            return {}, f"requests must be a list of {effective_min} to {max_requests_per_turn} requests"
        return {"action": "retrieve", "requests": json.loads(json.dumps(requests))}, None
    if action == "final" and set(turn) == {"action", "result"} and isinstance(turn["result"], Mapping):
        return {"action": "final", "result": json.loads(json.dumps(turn["result"]))}, None
    return {}, 'a turn is exactly {"action": "retrieve", "requests": [...]} or {"action": "final", "result": {...}}'


def _answer_request(attempt: Attempt, request: Any, reader: Reader, *,
                    bounds: Bounds | None = None) -> tuple[dict[str, Any], str | None]:
    """One retrieval request answered in process; the second element is a denial code, if any."""
    max_window_lines = bounds.max_window_lines if bounds is not None else MAX_WINDOW_LINES
    max_declaration_rows = bounds.max_declaration_rows if bounds is not None else MAX_DECLARATION_ROWS
    max_declaration_name_chars = (bounds.max_declaration_name_chars
                                  if bounds is not None else MAX_DECLARATION_NAME_CHARS)
    tool = request.get("tool") if isinstance(request, Mapping) else None
    parameters = request.get("parameters") if isinstance(request, Mapping) else None
    if not isinstance(tool, str) or tool not in TOOLS or not isinstance(parameters, Mapping):
        return {"status": "denied", "code": "unknown_tool", "reason": "name one of the listed tools with parameters",
                "corrected": {"tool": "find_declaration", "parameters": {"name": "<function or type name>"}}}, \
            "unknown_tool"
    if tool == "read_source":
        path, start, end = parameters.get("path"), parameters.get("start_line"), parameters.get("end_line")
        if (not isinstance(path, str) or type(start) is not int or type(end) is not int or start < 1 or end < start
                or end - start + 1 > max_window_lines):
            return {"status": "denied", "code": "malformed_request",
                    "reason": f"give path, start_line and end_line with at most {max_window_lines} lines",
                    "corrected": {"tool": "read_source",
                                  "parameters": {"path": "<path from the brief>", "start_line": 1, "end_line": 40}}}, \
                "malformed_request"
        window = reader.read_source(path, start, end)
        if window is None:
            return {"status": "denied", "code": "path_not_available",
                    "reason": "that path is not a file of the accepted build workspace",
                    "corrected": {"tool": "read_source", "parameters": {"path": "<a path shown in the brief>",
                                                                        "start_line": 1, "end_line": 40}}}, \
                "path_not_available"
        return {"status": "ok", "tool": tool, **window}, None
    name = parameters.get("name")
    if not isinstance(name, str) or not name.strip() or len(name) > max_declaration_name_chars:
        return {"status": "denied", "code": "malformed_request", "reason": "give a name",
                "corrected": {"tool": "find_declaration", "parameters": {"name": "<name>"}}}, "malformed_request"
    return {"status": "ok", "tool": tool, "name": name, "rows": reader.find_declaration(name)[:max_declaration_rows]}, None


def _task_bounds(settings: PocGenerationSettings) -> dict[str, Any]:
    bounds = settings.bounds
    return {
        "max_text_chars": bounds.max_text_chars,
        "max_list_items": bounds.max_list_items,
        "max_includes": bounds.max_includes,
        "max_functions": int(getattr(bounds, "max_functions", 2)),
        "max_function_lines": bounds.max_function_lines,
        "max_file_bytes": bounds.max_file_bytes,
        "max_harness_bytes": bounds.max_harness_bytes,
        "max_string_literal_bytes": bounds.max_string_literal_bytes,
        "max_loop_iterations": bounds.max_loop_iterations,
        "max_array_elements": bounds.max_array_elements,
        "prose_fields": [
            "setup[*]",
            "expected_observation",
            "notes",
            "breakpoints[*] (function + ' ' + why)",
        ],
    }


def _run_attempt(
    number: int,
    brief: Brief,
    guidance: Guidance,
    profile: ModelProfile,
    infer: Callable[..., Any],
    reader: Reader,
    schemas: Any,
    repair: tuple[str, ...],
    claim_id: str,
    engine: Execution,
    retry_reason: str | None,
    *,
    settings: PocGenerationSettings | None = None,
    bounds: Bounds | None = None,
    package_id: str = "",
    min_requests_per_turn: int | None = None,
    max_requests_per_turn: int | None = None,
    max_window_lines: int | None = None,
    max_declaration_rows: int | None = None,
    max_declaration_name_chars: int | None = None,
    max_harness_bytes: int | None = None,
    can_repair_decline: bool = False,
    call_denylist: Any = frozenset(),
    last_error: BaseException | None = None,
    response_remediation_attempts: int | None = None,
    run_root: Path | None = None,
) -> tuple[list[Attempt], bool]:
    active_settings = settings if settings is not None else default_writer_settings()
    active_bounds = bounds if bounds is not None else active_settings.bounds
    eff_min_requests = (min_requests_per_turn if min_requests_per_turn is not None
                        else active_bounds.min_requests_per_turn)
    eff_max_requests = (max_requests_per_turn if max_requests_per_turn is not None
                        else active_bounds.max_requests_per_turn)
    eff_window_lines = max_window_lines if max_window_lines is not None else active_bounds.max_window_lines
    eff_declaration_rows = (max_declaration_rows if max_declaration_rows is not None
                            else active_bounds.max_declaration_rows)
    eff_declaration_name_chars = (max_declaration_name_chars if max_declaration_name_chars is not None
                                  else active_bounds.max_declaration_name_chars)
    eff_harness_bytes = max_harness_bytes if max_harness_bytes is not None else active_bounds.max_harness_bytes
    effective_bounds = replace(
        active_bounds,
        min_requests_per_turn=eff_min_requests,
        max_requests_per_turn=eff_max_requests,
        max_window_lines=eff_window_lines,
        max_declaration_rows=eff_declaration_rows,
        max_declaration_name_chars=eff_declaration_name_chars,
        max_harness_bytes=eff_harness_bytes,
    )
    if effective_bounds != active_settings.bounds:
        active_settings = replace(active_settings, bounds=effective_bounds)
    task_bounds = _task_bounds(active_settings)
    catalog = list(tool_catalog(max_window_lines=eff_window_lines,
                                max_declaration_name_chars=eff_declaration_name_chars))
    completed_attempts: list[Attempt] = []
    attempt = Attempt(number)
    transcript: list[dict[str, Any]] = []
    cur_repair: tuple[str, ...] = repair
    cur_rejected_output: str | None = None
    cur_retry_reason: str | None = retry_reason
    cur_last_error: BaseException | None = last_error
    cur_call_number: int = number
    cell_id = f"poc-writer:{claim_id}"
    task_input = {
        "protocol": PROTOCOL, "task": "write_poc_function", "input": brief.document, "output_schema": ANSWER_SCHEMA,
        "bounds": task_bounds,
        "fixture_contract": (
            "Emit two authorized static AST-and-typecheck unit-test fixtures (void poc_<case>(void) and "
            "void poc_<control>(void)) calling the declared function with deterministic local inputs. "
            "When poc_basis.trigger has no numeric integer bound constraint, pass ordinary benign plain-ASCII "
            "inputs (no %n/%x format specifiers, shellcode, or undefined-behavior payloads). Reserve "
            "decline.status=unsafe_to_attempt strictly for signatures impossible to call without invoking a "
            "call-denylisted external primitive directly in the poc_* body. "
            f"Keep each prose field (setup[*], expected_observation, notes, and each breakpoint's "
            f"function + ' ' + why) at or below {task_bounds['max_text_chars']} characters."
        ),
        "capability_limits": {
            "max_queries": profile.max_queries,
            "max_turns": profile.max_turns,
            "min_requests_per_turn": eff_min_requests,
            "max_requests_per_turn": eff_max_requests,
            "max_window_lines": eff_window_lines,
            "max_declaration_rows": eff_declaration_rows,
            "max_declaration_name_chars": eff_declaration_name_chars,
            "max_harness_bytes": eff_harness_bytes,
            "max_text_chars": task_bounds["max_text_chars"],
            "max_list_items": task_bounds["max_list_items"],
            "max_includes": task_bounds["max_includes"],
            "max_functions": task_bounds["max_functions"],
            "max_function_lines": task_bounds["max_function_lines"],
            "max_file_bytes": task_bounds["max_file_bytes"],
        },
        "turn_protocol": {"schema": TURN_SCHEMA, "actions": ["retrieve", "final"],
                          "min_requests_per_turn": eff_min_requests,
                          "max_requests_per_turn": eff_max_requests,
                          "max_window_lines": eff_window_lines,
                          "max_declaration_rows": eff_declaration_rows,
                          "max_declaration_name_chars": eff_declaration_name_chars,
                          "retrieve_shape": {"action": "retrieve", "requests": [
                              {"tool": "find_declaration", "parameters": {"name": "<name>"}}]},
                          "tool_catalog": catalog, "max_queries": profile.max_queries,
                          "max_turns": profile.max_turns}}

    def _resolve_turn_remediation_budget() -> int:
        if safety.active():
            return 0
        if response_remediation_attempts is not None:
            return resolve_response_remediation_attempts(response_remediation_attempts, run_root=run_root)
        if not (active_settings.retry_on_invalid_output and active_settings.max_attempts > 1):
            return 0
        if transcript or run_root is not None:
            return resolve_response_remediation_attempts(None, run_root=run_root)
        return max(0, active_settings.max_attempts - 1)

    for turn_number in range(1, profile.max_turns + 1):
        eff_turn_remediation = _resolve_turn_remediation_budget()
        remediation_used = 0
        last_fault_cause = ""
        while True:
            final_required = (
                turn_number == profile.max_turns
                or attempt.queries >= profile.max_queries
                or bool(transcript and transcript[-1].get("final_required"))
            )
            request = ReviewModelRequest(
                schema=TURN_SCHEMA, role=ROLE, persona="", stack_profile="", guidance_bundle_sha256=guidance.sha256,
                guidance_text=guidance.text, task_input=task_input, transcript=tuple(transcript),
                provider=profile.provider, model=profile.model, reasoning=profile.reasoning,
                max_input_tokens=profile.max_input_tokens, max_output_tokens=profile.max_output_tokens,
                repair_errors=cur_repair if (turn_number == 1 or remediation_used > 0) else (),
                cell_id=cell_id,
                rejected_output=cur_rejected_output if remediation_used > 0 else None,
                remediation_attempt=remediation_used,
            )
            request = step_down_gemini_reasoning_on_timeout(request, cur_call_number, cur_last_error)
            attempt.effective_model = request.model
            entry: dict[str, Any] = {"turn": turn_number, "request_sha256": _sha(asdict(request)),
                                     "final_required": final_required, "action": None, "response_sha256": None,
                                     "retrievals": []}
            attempt.turns.append(entry)
            receipt_count = len(engine.receipts)
            over_cap: ModelTokenCapExceeded | None = None
            try:
                response = engine.call(infer, request, timeout_seconds=profile.timeout_seconds,
                                       retry_count=cur_call_number - 1, retry_reason=cur_retry_reason)
            except ModelOutputError as exc:
                attempt.status, attempt.reason = "invalid", "model_output_unparseable"
                attempt.repair_errors = _model_output_repair_errors(exc)
                attempt.failure = exc
                if is_remediable_output_failure(exc):
                    diag = extract_output_fault_diagnostics(
                        attempt.repair_errors,
                        raw_output=exc.rejected_output or exc.raw_response,
                        expected_schema=TURN_SCHEMA,
                    )
                    if remediation_used < eff_turn_remediation and not safety.active():
                        completed_attempts.append(attempt)
                        attempt = Attempt(
                            attempt.number + 1,
                            queries=attempt.queries,
                            denials=attempt.denials,
                            denied=dict(attempt.denied),
                        )
                        remediation_used += 1
                        cur_call_number += 1
                        cur_repair = diag.fault_reasons
                        cur_rejected_output = diag.previous_response
                        cur_retry_reason = "schema"
                        cur_last_error = exc
                        last_fault_cause = diag.fault_cause
                        engine.extend_for_remediation(extra_calls=1, extra_timeout_seconds=profile.timeout_seconds)
                        emit_remediation_started(
                            attempt=remediation_used,
                            max_attempts=eff_turn_remediation,
                            fault_cause=diag.fault_cause,
                            error_count=len(diag.fault_reasons),
                            schema=TURN_SCHEMA,
                            role=ROLE,
                            cell_id=cell_id,
                            provider=request.provider,
                            model=request.model,
                            run_root=run_root,
                            context=engine.context,
                            job_id="job_poc_generation",
                        )
                        continue
                    if eff_turn_remediation > 0 and not safety.active():
                        emit_remediation_exhausted(
                            attempts_tried=remediation_used,
                            last_fault_cause=diag.fault_cause,
                            schema=TURN_SCHEMA,
                            role=ROLE,
                            cell_id=cell_id,
                            provider=request.provider,
                            model=request.model,
                            run_root=run_root,
                            context=engine.context,
                            job_id="job_poc_generation",
                        )
                    completed_attempts.append(attempt)
                    return completed_attempts, True
                completed_attempts.append(attempt)
                return completed_attempts, False
            except (TimeoutError, subprocess.TimeoutExpired) as exc:
                attempt.status, attempt.reason = "timed_out", "provider_timeout"
                attempt.failure = exc
                completed_attempts.append(attempt)
                return completed_attempts, False
            except CopilotRoutingError as exc:
                if safety.active() or exc.__cause__ is not None:
                    raise
                attempt.status, attempt.reason = "failed", exc.code
                attempt.failure = exc
                completed_attempts.append(attempt)
                return completed_attempts, False
            except ProviderError as exc:
                attempt.status = "failed"
                attempt.reason = with_refusals(f"provider_error:{type(exc).__name__}", exc)
                attempt.failure = exc
                completed_attempts.append(attempt)
                return completed_attempts, False
            except ModelTokenCapExceeded as exc:
                over_cap, response = exc, exc.result
            except ExecutionLimit as exc:
                attempt.status, attempt.reason, attempt.failure = "cap_reached", exc.code, exc
                completed_attempts.append(attempt)
                return completed_attempts, False
            finally:
                if len(engine.receipts) > receipt_count:
                    receipt = engine.receipts[-1]
                    entry.update(receipt.usage.actual, usage_source=receipt.usage.source,
                                 usage_unavailable_reason=receipt.usage.unavailable_reason)
                    if engine.last_call_fallback is not None and engine.last_request is not None:
                        entry["refusal_fallback"] = engine.last_call_fallback
                        request = engine.last_request
                        attempt.effective_model = request.model
                        attempt.refusal_answer = (request.model, request.reasoning)
                    dispatched = [call for item in attempt.turns for call in
                                  (*item.get("refusal_fallback", {}).get("earlier_calls", ()), item)]
                    attempt.input_tokens = total_reported([call["input_tokens"] for call in dispatched])
                    attempt.output_tokens = total_reported([call["output_tokens"] for call in dispatched])
            entry["response_sha256"] = _sha(response.raw_response if response.raw_response is not None
                                            else response.proposal)
            remaining_queries = max(0, profile.max_queries - attempt.queries)
            turn, error = _parse_turn(response.proposal,
                                      min_requests_per_turn=eff_min_requests,
                                      max_requests_per_turn=eff_max_requests,
                                      remaining_queries=remaining_queries)
            if over_cap is not None:
                entry["over_cap"] = {
                    "dimension": over_cap.dimension,
                    "tokens": over_cap.tokens,
                    "cap": over_cap.cap,
                }
                attempt.failure = over_cap
                if error or turn.get("action") != "final":
                    attempt.status, attempt.reason = "cap_reached", over_cap.code
                    completed_attempts.append(attempt)
                    return completed_attempts, False
            if error:
                attempt.status, attempt.reason, attempt.repair_errors = "invalid", "malformed_turn", (error,)
                diag = extract_output_fault_diagnostics(
                    (error,),
                    raw_output=response.raw_response,
                    parsed_proposal=response.proposal,
                    expected_schema=TURN_SCHEMA,
                )
                if remediation_used < eff_turn_remediation and not safety.active():
                    completed_attempts.append(attempt)
                    attempt = Attempt(
                        attempt.number + 1,
                        queries=attempt.queries,
                        denials=attempt.denials,
                        denied=dict(attempt.denied),
                    )
                    remediation_used += 1
                    cur_call_number += 1
                    cur_repair = diag.fault_reasons
                    cur_rejected_output = diag.previous_response
                    cur_retry_reason = "schema"
                    cur_last_error = None
                    last_fault_cause = diag.fault_cause
                    engine.extend_for_remediation(extra_calls=1, extra_timeout_seconds=profile.timeout_seconds)
                    emit_remediation_started(
                        attempt=remediation_used,
                        max_attempts=eff_turn_remediation,
                        fault_cause=diag.fault_cause,
                        error_count=len(diag.fault_reasons),
                        schema=TURN_SCHEMA,
                        role=ROLE,
                        cell_id=cell_id,
                        provider=request.provider,
                        model=request.model,
                        run_root=run_root,
                        context=engine.context,
                        job_id="job_poc_generation",
                    )
                    continue
                if eff_turn_remediation > 0 and not safety.active():
                    emit_remediation_exhausted(
                        attempts_tried=remediation_used,
                        last_fault_cause=diag.fault_cause,
                        schema=TURN_SCHEMA,
                        role=ROLE,
                        cell_id=cell_id,
                        provider=request.provider,
                        model=request.model,
                        run_root=run_root,
                        context=engine.context,
                        job_id="job_poc_generation",
                    )
                completed_attempts.append(attempt)
                return completed_attempts, True
            entry["action"] = turn["action"]
            if turn["action"] == "final":
                result = turn["result"]
                if is_json_embedded_cyber_refusal(result):
                    attempt.status, attempt.reason = "failed", "cyber_policy_refusal"
                    attempt.failure = ProviderError(
                        "Model emitted JSON-embedded cyber policy refusal",
                        retryable=True,
                        code="content_filter_json",
                    )
                    completed_attempts.append(attempt)
                    return completed_attempts, False
                errors = [*schemas.errors(ANSWER_NAME, result), *answer_errors(result)]
                if not isinstance(result.get("decline"), Mapping) and len(canonical_json(result)) > eff_harness_bytes:
                    errors.append(f"harness answer exceeds {eff_harness_bytes} bytes")
                if not errors:
                    brief_lang = ((brief.document.get("build_facts") or {}).get("language")
                                  if isinstance(brief.document.get("build_facts"), Mapping) else None)
                    sink_obj = brief.document.get("sink") if isinstance(brief.document.get("sink"), Mapping) else {}
                    t_syms = (str(sink_obj["name"]),) if sink_obj.get("name") else ()
                    errors = prebuild_answer_errors(
                        result,
                        active_settings,
                        claim_id=claim_id,
                        package_id=package_id,
                        language=str(brief_lang) if brief_lang else None,
                        target_symbols=t_syms,
                    )
                if errors:
                    attempt.status, attempt.reason = "invalid", "final_result_rejected"
                    attempt.repair_errors = tuple(str(item)[:240] for item in errors[:20])
                    diag = extract_output_fault_diagnostics(
                        attempt.repair_errors,
                        raw_output=response.raw_response,
                        parsed_proposal=response.proposal,
                        expected_schema=ANSWER_SCHEMA,
                    )
                    if remediation_used < eff_turn_remediation and not safety.active():
                        completed_attempts.append(attempt)
                        attempt = Attempt(
                            attempt.number + 1,
                            queries=attempt.queries,
                            denials=attempt.denials,
                            denied=dict(attempt.denied),
                        )
                        remediation_used += 1
                        cur_call_number += 1
                        cur_repair = diag.fault_reasons
                        cur_rejected_output = diag.previous_response
                        cur_retry_reason = "schema"
                        cur_last_error = None
                        last_fault_cause = diag.fault_cause
                        engine.extend_for_remediation(extra_calls=1, extra_timeout_seconds=profile.timeout_seconds)
                        emit_remediation_started(
                            attempt=remediation_used,
                            max_attempts=eff_turn_remediation,
                            fault_cause=diag.fault_cause,
                            error_count=len(diag.fault_reasons),
                            schema=ANSWER_SCHEMA,
                            role=ROLE,
                            cell_id=cell_id,
                            provider=request.provider,
                            model=request.model,
                            run_root=run_root,
                            context=engine.context,
                            job_id="job_poc_generation",
                        )
                        continue
                    if eff_turn_remediation > 0 and not safety.active():
                        emit_remediation_exhausted(
                            attempts_tried=remediation_used,
                            last_fault_cause=diag.fault_cause,
                            schema=ANSWER_SCHEMA,
                            role=ROLE,
                            cell_id=cell_id,
                            provider=request.provider,
                            model=request.model,
                            run_root=run_root,
                            context=engine.context,
                            job_id="job_poc_generation",
                        )
                    completed_attempts.append(attempt)
                    return completed_attempts, True
                decline_budget = (
                    eff_turn_remediation
                    if response_remediation_attempts is not None
                    else min(eff_turn_remediation, max(0, active_settings.max_attempts - 1))
                )
                if can_repair_decline and remediation_used < decline_budget and not safety.active():
                    decline_error = ungrounded_unsafe_decline_error(
                        result,
                        declarations=brief.document.get("declarations"),
                        call_denylist=call_denylist,
                    )
                    if decline_error is not None:
                        attempt.status, attempt.reason = "invalid", "ungrounded_unsafe_decline"
                        attempt.repair_errors = (decline_error,)
                        diag = extract_output_fault_diagnostics(
                            (decline_error,),
                            raw_output=response.raw_response,
                            parsed_proposal=response.proposal,
                            expected_schema=ANSWER_SCHEMA,
                        )
                        completed_attempts.append(attempt)
                        attempt = Attempt(
                            attempt.number + 1,
                            queries=attempt.queries,
                            denials=attempt.denials,
                            denied=dict(attempt.denied),
                        )
                        remediation_used += 1
                        cur_call_number += 1
                        cur_repair = diag.fault_reasons
                        cur_rejected_output = diag.previous_response
                        cur_retry_reason = "schema"
                        cur_last_error = None
                        last_fault_cause = diag.fault_cause
                        engine.extend_for_remediation(extra_calls=1, extra_timeout_seconds=profile.timeout_seconds)
                        emit_remediation_started(
                            attempt=remediation_used,
                            max_attempts=decline_budget,
                            fault_cause=diag.fault_cause,
                            error_count=len(diag.fault_reasons),
                            schema=ANSWER_SCHEMA,
                            role=ROLE,
                            cell_id=cell_id,
                            provider=request.provider,
                            model=request.model,
                            run_root=run_root,
                            context=engine.context,
                            job_id="job_poc_generation",
                        )
                        continue
                if remediation_used > 0:
                    emit_remediation_succeeded(
                        attempt=remediation_used,
                        max_attempts=eff_turn_remediation,
                        fault_cause_resolved=last_fault_cause or "schema_validation_error",
                        schema=ANSWER_SCHEMA,
                        role=ROLE,
                        cell_id=cell_id,
                        provider=request.provider,
                        model=request.model,
                        run_root=run_root,
                        context=engine.context,
                        job_id="job_poc_generation",
                    )
                attempt.result = result
                attempt.status = "declined" if isinstance(result.get("decline"), Mapping) else "answered"
                completed_attempts.append(attempt)
                return completed_attempts, False
            if final_required:
                attempt.status, attempt.reason = "cap_reached", "cap_reached_without_final"
                attempt.repair_errors = ("the turn or query cap was reached; the next turn must be final",)
                completed_attempts.append(attempt)
                return completed_attempts, False
            if remediation_used > 0:
                emit_remediation_succeeded(
                    attempt=remediation_used,
                    max_attempts=eff_turn_remediation,
                    fault_cause_resolved=last_fault_cause or "turn_protocol_violation",
                    schema=TURN_SCHEMA,
                    role=ROLE,
                    cell_id=cell_id,
                    provider=request.provider,
                    model=request.model,
                    run_root=run_root,
                    context=engine.context,
                    job_id="job_poc_generation",
                )
            cur_repair = ()
            cur_rejected_output = None
            cur_retry_reason = None
            cur_last_error = None
            break
        responses = []
        for index, item in enumerate(turn["requests"]):
            asked = (private_index.asked_for(item.get("tool"), item.get("parameters"))
                     if isinstance(item, Mapping) else None)
            if asked is not None:
                private_index.record_issue(run_root, job_id="job_poc_generation", asked=asked, request=item,
                                           role=ROLE, attempt=attempt.number, cell_id=cell_id, turn=turn_number)
            if attempt.queries >= profile.max_queries:
                responses.append({"index": index, "status": "denied", "code": "query_cap_exceeded",
                                  "reason": "the query budget is spent; answer with a final turn"})
                continue
            if asked is None:
                attempt.queries += 1
            try:
                engine.deadline.remaining()
                outcome, denial = _answer_request(attempt, item, reader, bounds=effective_bounds)
                engine.deadline.remaining()
            except ExecutionLimit as exc:
                attempt.status, attempt.reason, attempt.failure = "cap_reached", exc.code, exc
                completed_attempts.append(attempt)
                return completed_attempts, False
            call = {"index": index, "tool": item.get("tool") if isinstance(item, Mapping) and asked is None else None,
                    "status": outcome["status"], "code": outcome.get("code")}
            entry["retrievals"].append(call)
            if denial and asked is None:
                attempt.denials += 1
                key = f"{denial}:{_sha(item)}"
                attempt.denied[key] = attempt.denied.get(key, 0) + 1
                if attempt.denied[key] >= 2:
                    attempt.status, attempt.reason = "invalid", f"repeated_denial:{denial}"
                    attempt.repair_errors = ("the same request was denied twice",)
                    completed_attempts.append(attempt)
                    return completed_attempts, True
            responses.append({"index": index, **outcome})
        transcript.append({"turn": turn_number, "from": "worker", "content": turn})
        added_bytes = len(json.dumps({"turn": turn, "responses": responses}, default=str).encode("utf-8"))
        # The receipt also knows the size of a reused answer's request; `entry` counts only new usage.
        reported_input_tokens = (
            engine.receipts[-1].usage.input_tokens if len(engine.receipts) > receipt_count else None
        )
        projected_input_tokens = (
            reported_input_tokens + (added_bytes + 1) // 2
            if reported_input_tokens is not None
            else None
        )
        input_near_cap = (
            projected_input_tokens is not None
            and profile.max_input_tokens > 0
            and projected_input_tokens >= int(profile.max_input_tokens * 0.85)
        )
        transcript.append({"turn": turn_number, "from": "application", "responses": responses,
                           "remaining_queries": max(0, profile.max_queries - attempt.queries),
                           "remaining_turns": profile.max_turns - turn_number,
                           "final_required": (turn_number + 1 == profile.max_turns
                                              or attempt.queries >= profile.max_queries
                                              or input_near_cap)})
    raise AssertionError("unreachable: the last permitted turn always ends the attempt")


def _refusal_profile(profile: ModelProfile, attempt: Attempt) -> ModelProfile | None:
    if attempt.refusal_answer is None:
        return None
    model, reasoning = attempt.refusal_answer
    return replace(profile, model=model, reasoning=reasoning)


def _attempt(number: int, brief: Brief, guidance: Guidance, profile: ModelProfile, infer: Callable[..., Any],
             reader: Reader, schemas: Any, repair: tuple[str, ...], claim_id: str,
             engine: Execution, retry_reason: str | None, *,
             settings: PocGenerationSettings | None = None,
             bounds: Bounds | None = None,
             package_id: str = "",
             min_requests_per_turn: int | None = None,
             max_requests_per_turn: int | None = None,
             max_window_lines: int | None = None,
             max_declaration_rows: int | None = None,
             max_declaration_name_chars: int | None = None,
             max_harness_bytes: int | None = None,
             can_repair_decline: bool = False,
             call_denylist: Any = frozenset(),
             last_error: BaseException | None = None,
             response_remediation_attempts: int | None = None,
             run_root: Path | None = None) -> Attempt:
    batch, _ = _run_attempt(
        number, brief, guidance, profile, infer, reader, schemas, repair, claim_id,
        engine, retry_reason,
        settings=settings,
        bounds=bounds,
        package_id=package_id,
        min_requests_per_turn=min_requests_per_turn,
        max_requests_per_turn=max_requests_per_turn,
        max_window_lines=max_window_lines,
        max_declaration_rows=max_declaration_rows,
        max_declaration_name_chars=max_declaration_name_chars,
        max_harness_bytes=max_harness_bytes,
        can_repair_decline=can_repair_decline,
        call_denylist=call_denylist,
        last_error=last_error,
        response_remediation_attempts=response_remediation_attempts,
        run_root=run_root,
    )
    return batch[-1]


def run_writer(brief: Brief, *, guidance: Guidance, settings: PocGenerationSettings | None = None,
               infer: Callable[..., Any], reader: Reader, schemas: Any, claim_id: str,
               package_id: str = "",
               fallback: ModelProfile | None = None,
               min_requests_per_turn: int | None = None,
               max_requests_per_turn: int | None = None,
               max_window_lines: int | None = None,
               max_declaration_rows: int | None = None,
               max_declaration_name_chars: int | None = None,
               max_harness_bytes: int | None = None,
               response_remediation_attempts: int | None = None,
               run_root: Path | None = None) -> WriterOutcome:
    """Run the writer to one terminal outcome, repairing per the retry policy without widening it."""
    active_settings = settings if settings is not None else default_writer_settings()
    if getattr(reader, "capabilities", None) != READER_CAPABILITIES:
        raise ExecutionContractError("PoC reader must declare the private accepted-workspace capability contract")
    try:
        check_brief_size(brief.document, active_settings.brief.max_brief_bytes)
    except BriefTooLarge as exc:
        return WriterOutcome("failed", None, str(exc), ())
    profile = active_settings.writer
    fallback_profile = _resolve_fallback_profile(active_settings, profile, fallback)
    policy = RetryPolicy(active_settings.max_attempts, active_settings.retry_on_timeout,
                         active_settings.retry_on_provider_error, active_settings.retry_on_invalid_output)
    primary_calls = max(1, policy.attempts * profile.max_turns)
    fallback_calls = (
        max(1, fallback_profile.max_turns)
        if fallback_profile is not None and active_settings.retry_on_invalid_output
        else 0
    )
    total_timeout = primary_calls * profile.timeout_seconds + (
        fallback_calls * fallback_profile.timeout_seconds if fallback_profile is not None else 0
    )
    ctx = None
    if run_root is not None:
        from appsec_review.inference.execution import CallContext
        ctx = CallContext.current()
    engine = Execution(timeout_seconds=total_timeout,
                       max_calls=policy.attempts * profile.max_turns + fallback_calls,
                       context=ctx)
    attempts: list[Attempt] = []
    repair: tuple[str, ...] = ()
    retry_reason = None
    last_error: BaseException | None = None
    for outer_step in range(1, policy.attempts + 1):
        next_num = len(attempts) + 1
        batch_attempts, rem_exhausted = _run_attempt(
            next_num, brief, guidance, profile, infer, reader, schemas, repair, claim_id,
            engine, retry_reason,
            settings=active_settings,
            bounds=active_settings.bounds,
            package_id=package_id,
            min_requests_per_turn=min_requests_per_turn,
            max_requests_per_turn=max_requests_per_turn,
            max_window_lines=max_window_lines,
            max_declaration_rows=max_declaration_rows,
            max_declaration_name_chars=max_declaration_name_chars,
            max_harness_bytes=max_harness_bytes,
            can_repair_decline=(outer_step < policy.attempts and active_settings.retry_on_invalid_output),
            call_denylist=active_settings.policy.call_denylist,
            last_error=last_error,
            response_remediation_attempts=response_remediation_attempts,
            run_root=run_root,
        )
        attempts.extend(batch_attempts)
        attempt = attempts[-1]
        if attempt.status in {"answered", "declined"}:
            served = _refusal_profile(profile, attempt) or (
                fallback_profile
                if fallback_profile is not None
                and str(attempt.effective_model).strip().lower() == str(fallback_profile.model).strip().lower()
                else None
            )
            return WriterOutcome("answered" if attempt.status == "answered" else "declined", attempt.result, "",
                                 tuple(attempts), served_profile=served)
        if rem_exhausted:
            break
        try:
            retry = engine.retry(outer_step, attempt.failure, policy)
        except ExecutionLimit:
            retry = False
        if not retry:
            break
        repair = attempt.repair_errors
        last_error = attempt.failure if isinstance(attempt.failure, BaseException) else None
        retry_reason = ("timeout" if attempt.status == "timed_out" else
                        "provider" if attempt.status == "failed" else "schema")
    if (
        attempts
        and isinstance(attempts[-1].failure, ModelOutputError)
        and active_settings.retry_on_invalid_output
        and fallback_profile is not None
        and not any(
            str(item.effective_model).strip().lower() == str(fallback_profile.model).strip().lower()
            for item in attempts
        )
    ):
        needed_calls = max(0, (engine.calls + fallback_profile.max_turns) - engine.max_calls)
        if needed_calls > 0:
            engine.extend_for_remediation(
                extra_calls=needed_calls,
                extra_timeout_seconds=fallback_profile.timeout_seconds,
            )
        fb_attempt = _attempt(
            len(attempts) + 1, brief, guidance, fallback_profile, infer, reader, schemas,
            attempts[-1].repair_errors, claim_id, engine, "schema",
            settings=active_settings,
            bounds=active_settings.bounds,
            package_id=package_id,
            min_requests_per_turn=min_requests_per_turn,
            max_requests_per_turn=max_requests_per_turn,
            max_window_lines=max_window_lines,
            max_declaration_rows=max_declaration_rows,
            max_declaration_name_chars=max_declaration_name_chars,
            max_harness_bytes=max_harness_bytes,
            can_repair_decline=False,
            call_denylist=active_settings.policy.call_denylist,
            last_error=attempts[-1].failure,
            response_remediation_attempts=0,
            run_root=run_root,
        )
        attempts.append(fb_attempt)
        if fb_attempt.status in {"answered", "declined"}:
            return WriterOutcome("answered" if fb_attempt.status == "answered" else "declined",
                                 fb_attempt.result, "", tuple(attempts),
                                 served_profile=_refusal_profile(fallback_profile, fb_attempt) or fallback_profile)
    last = attempts[-1]
    return WriterOutcome("failed", None, f"writer_{last.status}:{last.reason}", tuple(attempts))


class WorkspaceReader:
    """The writer's retrieval over the hash-verified accepted workspace (read-only, path-scoped)."""

    capabilities = READER_CAPABILITIES

    def __init__(self, workspace: Path, manifest: Mapping[str, str], allowed_directories: Sequence[str],
                 finder: Callable[[str], list[dict[str, Any]]]) -> None:
        self.workspace = Path(workspace)
        self.manifest = manifest
        self.allowed = tuple(allowed_directories)
        self.finder = finder

    def read_source(self, path: str, start_line: int, end_line: int) -> dict[str, Any] | None:
        logical = PurePosixPath(path)
        if logical.is_absolute() or ".." in logical.parts or logical.as_posix() not in self.manifest:
            return None
        if not any(d == "." or logical.as_posix().startswith(d.rstrip("/") + "/") for d in self.allowed):
            return None
        data = workspace_bytes(self.workspace, self.manifest, logical.as_posix(), byte_limit=2 * 1024 * 1024)
        if data is None:
            return None
        try:
            lines = decode_source_text(data).text.splitlines()
        except SourceEncodingError:
            return None
        end = min(end_line, len(lines))
        return {"path": logical.as_posix(), "lines": f"{start_line}-{end}",
                "text": [f"{number}| {lines[number - 1].rstrip()[:200]}" for number in range(start_line, end + 1)]}

    def find_declaration(self, name: str) -> list[dict[str, Any]]:
        return self.finder(name)


__all__ = ["ANSWER_NAME", "Guidance", "MAX_HARNESS_BYTES", "Reader", "ReaderCapabilities",
           "READER_CAPABILITIES", "WorkspaceReader", "WriterOutcome", "load_guidance",
           "run_writer", "tool_catalog"]


class NonNativeWorkspaceReader:
    """Read-only workspace reader for Python, Java, JS, Go, Rust, C#, Ruby, and PHP PoC generation."""

    capabilities = READER_CAPABILITIES

    def __init__(self, workspace: Path, manifest: Mapping[str, str], *, byte_limit: int = 262_144) -> None:
        self.workspace = Path(workspace)
        self.manifest = dict(manifest)
        self.byte_limit = byte_limit

    def read_source(self, path: str, start_line: int, end_line: int) -> dict[str, Any] | None:
        rel = PurePosixPath(path).as_posix()
        if rel not in self.manifest:
            return None
        data = workspace_bytes(self.workspace, self.manifest, rel, byte_limit=self.byte_limit)
        if data is None:
            return None
        lines = decode_source_lossy(data).splitlines()
        clamped_end = min(len(lines), end_line)
        if start_line > len(lines):
            return {"path": rel, "start_line": start_line, "end_line": start_line, "lines": []}
        return {
            "path": rel,
            "start_line": start_line,
            "end_line": clamped_end,
            "lines": [f"{ln}| {lines[ln - 1][:240]}" for ln in range(start_line, clamped_end + 1)],
        }

    def find_declaration(self, name: str) -> list[dict[str, Any]]:
        bare = name.rsplit(".", 1)[-1].rsplit("::", 1)[-1].strip()
        if not bare:
            return []
        pat = re.compile(rf"\b(?:def|class|function|func|fn)\s+{re.escape(bare)}\b")
        import re as _re  # noqa: F401
        rows: list[dict[str, Any]] = []
        for rel in sorted(self.manifest):
            if PurePosixPath(rel).suffix.lower() not in {".py", ".js", ".ts", ".java", ".go", ".rs", ".cs", ".rb", ".php"}:
                continue
            data = workspace_bytes(self.workspace, self.manifest, rel, byte_limit=self.byte_limit)
            if data is None:
                continue
            lines = decode_source_lossy(data).splitlines()
            for idx, ln in enumerate(lines):
                if pat.search(ln):
                    end = min(len(lines), idx + 20)
                    rows.append({
                        "path": rel,
                        "lines": f"{idx + 1}-{end}",
                        "text": [f"{n}| {lines[n - 1][:200]}" for n in range(idx + 1, end + 1)],
                    })
                    if len(rows) >= MAX_DECLARATION_ROWS:
                        return rows
        return rows
