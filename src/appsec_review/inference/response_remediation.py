"""Universal tunable N-attempt Response Remediation engine and telemetry for LLM calls.

Whenever a structured LLM response fails JSON parsing, closed-schema validation, enum membership,
or relational/citation invariants, callers transition into `response_remediation` for up to
`response_remediation_attempts` (default `3`, tunable under `[turn_limits]`) attempts before
faulting or degrading. Each remediation turn provides the model:
  1. Its bounded previous raw/parsed response,
  2. The exact fault cause and JSONPath/field/syntax validation error reasons,
  3. Full documentation of the expected response format, enumerated fields + per-value meanings,
     and cross-field relational invariants, and
  4. An explicit instruction to obey the format and return ONLY the corrected structured object.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from typing import Any

from appsec_review.config.turn_limits import DEFAULT_RESPONSE_REMEDIATION_ATTEMPTS
from appsec_review.machine_faults import raise_machine_fault
from appsec_review.runtime import execution_safety as safety

from .cyber_filter import (
    _append_jsonl_locked,
    is_cyber_refusal_exception,
    is_json_embedded_cyber_refusal,
    is_soft_cyber_refusal_text,
    scrub_provider_text,
    soft_cyber_refusal_provider_error,
)
from .errors import CopilotRoutingError, ExecutionContractError, ModelOutputError, ProviderError
from .recording import answer_rejected, conversation_ended
from .response_contract import compile_request_response_contract

REMEDIATION_STARTED_EVENT = "LLM_RESPONSE_REMEDIATION_STARTED"
REMEDIATION_SUCCEEDED_EVENT = "LLM_RESPONSE_REMEDIATION_SUCCEEDED"
REMEDIATION_EXHAUSTED_EVENT = "LLM_RESPONSE_REMEDIATION_EXHAUSTED"

MAX_PREVIOUS_RESPONSE_CHARS = 8_192
MAX_FAULT_REASONS = 20
MAX_REASON_CHARS = 360

REASONS_LOG = "data/logs/response-remediation/reasons.jsonl"
REASONS_SCHEMA = "appsec-review/response-remediation-reasons/1"

_LAST_DIAGNOSTIC_REASONS: ContextVar[tuple[str, ...]] = ContextVar(
    "appsec_remediation_last_reasons",
    default=(),
)
_SHORT_ROLE_RE = re.compile(r"[A-Za-z0-9_.:/@+-]{1,80}\Z")
_NON_IDENT_RE = re.compile(r"[^a-z0-9_]+")


@dataclass(frozen=True, slots=True)
class FaultDiagnostics:
    fault_cause: str
    fault_reasons: tuple[str, ...]
    previous_response: str | None


def resolve_response_remediation_attempts(
    explicit: int | None = None,
    *,
    settings: Mapping[str, Any] | Any = None,
    run_root: Path | None = None,
) -> int:
    """Resolve the active `response_remediation_attempts` count (default 3; 0 under `safety.active()`)."""
    if safety.active():
        return 0
    if type(explicit) is int and 0 <= explicit <= 16:
        return explicit

    if settings is not None:
        if hasattr(settings, "response_remediation_attempts"):
            val = getattr(settings, "response_remediation_attempts")
            if type(val) is int and 0 <= val <= 16:
                return val
        if hasattr(settings, "turn_limits"):
            tl = getattr(settings, "turn_limits")
            val = getattr(tl, "response_remediation_attempts", None)
            if type(val) is int and 0 <= val <= 16:
                return val
        if isinstance(settings, Mapping):
            direct = settings.get("response_remediation_attempts")
            if type(direct) is int and 0 <= direct <= 16:
                return direct
            tl_map = settings.get("turn_limits")
            if isinstance(tl_map, Mapping):
                tl_val = tl_map.get("response_remediation_attempts")
                if type(tl_val) is int and 0 <= tl_val <= 16:
                    return tl_val

    candidate_root = run_root
    if candidate_root is None:
        from appsec_review.storage.shared import current
        owner = current()
        if owner is not None:
            candidate_root = owner.run_root

    if candidate_root is not None:
        from appsec_review.runtime.configuration import attempt_configuration_revision
        revision = attempt_configuration_revision(candidate_root)
        if revision is not None:
            limits = revision.get("turn_limits")
            val = limits.get("response_remediation_attempts") if isinstance(limits, Mapping) else None
            return val if type(val) is int and 0 <= val <= 16 else DEFAULT_RESPONSE_REMEDIATION_ATTEMPTS
        for rel in (
            Path("data") / "configuration" / "resolved-configuration.json",
            Path("data") / "configuration" / "resolved.json",
        ):
            cfg_path = Path(candidate_root) / rel
            if cfg_path.is_file():
                try:
                    doc = json.loads(cfg_path.read_text(encoding="utf-8"))
                    tl_doc = doc.get("turn_limits") if isinstance(doc, Mapping) else None
                    if isinstance(tl_doc, Mapping):
                        val = tl_doc.get("response_remediation_attempts")
                        if type(val) is int and 0 <= val <= 16:
                            return val
                except Exception as exc:
                    raise_machine_fault(exc)

    return DEFAULT_RESPONSE_REMEDIATION_ATTEMPTS


def _short_role_identifier(role: str) -> str:
    raw = str(role or "").strip()
    if not raw:
        return ""
    if _SHORT_ROLE_RE.fullmatch(raw):
        return raw
    first_line = raw.splitlines()[0].strip()
    if first_line.lower().startswith("# role:"):
        heading = first_line[7:].strip()
        for sep in ("\u2014", " - ", ":"):
            if sep in heading:
                heading = heading.split(sep, 1)[0].strip()
        slug = _NON_IDENT_RE.sub("_", heading.lower()).strip("_")
        if slug:
            return slug[:64]
    return "model_worker"


def _keep_reasons(run_root: Path, reasons: Sequence[str], row: Mapping[str, Any]) -> str | None:
    """Write why an answer was rejected to the run's private file, and return the hash the event names.

    The reasons quote the answer, so they must not be in the event stream.
    """
    from appsec_review.observability.events import redact_secret_text

    kept = [redact_secret_text(scrub_provider_text(str(reason))).encode("utf-8", "replace").decode()
            for reason in reasons[:MAX_FAULT_REASONS]]
    if not kept:
        return None
    digest = hashlib.sha256(json.dumps(kept).encode()).hexdigest()
    try:
        _append_jsonl_locked(Path(run_root) / REASONS_LOG, {
            "schema": REASONS_SCHEMA, "timestamp": datetime.now(timezone.utc).isoformat(), **row,
            "reasons": kept, "reasons_sha256": digest})
    except Exception:
        return None
    return digest


def _extract_soft_refusal_text(
    error_or_errors: BaseException | Sequence[str] | str | None,
    *,
    raw_output: str | None = None,
) -> str | None:
    if isinstance(raw_output, str) and is_soft_cyber_refusal_text(raw_output):
        return raw_output
    if isinstance(error_or_errors, BaseException):
        for candidate in (
            getattr(error_or_errors, "rejected_output", None),
            getattr(error_or_errors, "raw_response", None),
        ):
            if isinstance(candidate, str) and is_soft_cyber_refusal_text(candidate):
                return candidate
        for note in getattr(error_or_errors, "__notes__", ()) or ():
            if isinstance(note, str):
                stripped_note = note.removeprefix("offending_snippet:").strip()
                if is_soft_cyber_refusal_text(stripped_note):
                    return stripped_note
        msg = str(error_or_errors)
        if is_soft_cyber_refusal_text(msg):
            return msg
    elif isinstance(error_or_errors, str):
        stripped = error_or_errors.removeprefix("offending_snippet:").strip()
        if is_soft_cyber_refusal_text(stripped):
            return stripped
    elif isinstance(error_or_errors, Sequence):
        for item in error_or_errors:
            stripped = str(item).removeprefix("offending_snippet:").strip()
            if is_soft_cyber_refusal_text(stripped):
                return stripped
    return None


def classify_soft_cyber_refusal(
    error_or_errors: BaseException | Sequence[str] | str | None = None,
    *,
    raw_output: str | None = None,
    parsed_proposal: Any = None,
    provider: str = "copilot-sdk",
) -> ProviderError | None:
    """Classify a soft prose or JSON-embedded refusal as a retryable content_filter ProviderError."""
    refusal_text = _extract_soft_refusal_text(error_or_errors, raw_output=raw_output)
    if refusal_text is not None:
        return soft_cyber_refusal_provider_error(refusal_text, provider=provider)
    if parsed_proposal is not None and is_json_embedded_cyber_refusal(parsed_proposal):
        return ProviderError(
            "Model emitted JSON-embedded cyber policy refusal",
            retryable=True,
            code="content_filter_json",
        )
    if isinstance(error_or_errors, BaseException) and is_cyber_refusal_exception(error_or_errors):
        if isinstance(error_or_errors, ProviderError):
            return error_or_errors
        raw_msg = (
            f"{getattr(error_or_errors, 'rejected_output', '') or ''}\n"
            f"{getattr(error_or_errors, 'raw_response', '') or ''}"
        ).strip() or str(error_or_errors)
        return soft_cyber_refusal_provider_error(raw_msg, provider=provider) or ProviderError(
            "Model returned a content-policy refusal",
            retryable=True,
            code="content_filter",
        )
    return None


def is_remediable_output_failure(
    exc: BaseException,
    *,
    raw_output: str | None = None,
    parsed_proposal: Any = None,
) -> bool:
    """Return True when `exc` is a malformed/schema/output error eligible for Response Remediation."""
    if isinstance(exc, (safety.ReviewStopped, CopilotRoutingError, ExecutionContractError)):
        return False
    if is_cyber_refusal_exception(exc):
        return False
    if classify_soft_cyber_refusal(exc, raw_output=raw_output, parsed_proposal=parsed_proposal) is not None:
        return False
    if isinstance(exc, ModelOutputError):
        if exc.failure_class == "refusal" or exc.stop_reason == "refusal":
            return False
        return True
    return False


def _bound_previous_response(raw_or_parsed: Any, *, max_chars: int = MAX_PREVIOUS_RESPONSE_CHARS) -> str | None:
    if raw_or_parsed is None:
        return None
    if isinstance(raw_or_parsed, str):
        text = raw_or_parsed.strip()
    else:
        try:
            text = json.dumps(raw_or_parsed, sort_keys=True, ensure_ascii=False, default=str)
        except Exception:
            text = str(raw_or_parsed)
    if not text:
        return None
    if len(text) <= max_chars:
        return text
    head = max_chars // 2
    tail = max_chars - head - 32
    return f"{text[:head]}\n...[truncated {len(text) - head - tail} chars]...\n{text[-tail:]}"


def _snippet_around(text: str, pos: int, width: int = 160) -> str:
    half = max(24, width // 2)
    start = max(0, pos - half)
    window = text[start:start + width]
    return (
        window.replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )[:width]


def _json_decode_detail(raw_text: str | None, exc: BaseException | None) -> tuple[str | None, str | None]:
    if exc is not None:
        for linked in (getattr(exc, "__cause__", None), getattr(exc, "__context__", None)):
            if isinstance(linked, json.JSONDecodeError):
                return (
                    f"JSONDecodeError: {linked.msg} at line {linked.lineno} column {linked.colno} (char {linked.pos})",
                    _snippet_around(linked.doc, linked.pos),
                )
        for note in getattr(exc, "__notes__", ()) or ():
            if isinstance(note, str) and note.startswith("json_decode_error:"):
                return note, None
    if not raw_text:
        return None, None
    probe = raw_text.strip()
    fenced = re.fullmatch(r"```(?:json)?\s*(.*?)\s*```", probe, re.I | re.S)
    if fenced:
        probe = fenced.group(1).strip()
    elif probe.startswith("```"):
        nl = probe.find("\n")
        if nl != -1:
            probe = probe[nl + 1:].strip()
    best_err: json.JSONDecodeError | None = None
    best_pos = -1
    try:
        json.loads(probe)
    except json.JSONDecodeError as err:
        best_err = err
        best_pos = err.pos
    except (ValueError, RecursionError):
        pass
    brace = probe.find("{")
    if brace > 0:
        try:
            json.JSONDecoder().raw_decode(probe[brace:])
        except json.JSONDecodeError as inner:
            if brace + inner.pos >= best_pos:
                best_err = inner
                best_pos = brace + inner.pos
        except (ValueError, RecursionError):  # a number or a nesting that no position explains
            pass
    if best_err is not None:
        line_no = probe.count("\n", 0, best_pos) + 1
        last_nl = probe.rfind("\n", 0, best_pos)
        col_no = best_pos + 1 if last_nl == -1 else best_pos - last_nl
        return (
            f"JSONDecodeError: {best_err.msg} at line {line_no} column {col_no} (char {best_pos})",
            _snippet_around(probe, best_pos),
        )
    return None, None


def _classify_fault_cause(exc: BaseException | None, reasons: Sequence[str]) -> str:
    joined = " | ".join(reasons).lower()
    if isinstance(exc, ModelOutputError):
        fc = exc.failure_class or ""
        if fc in {"empty_reply", "truncated_output"} or exc.stop_reason == "max_tokens":
            return "empty_or_truncated_output"
        if fc == "no_json_object" or "jsondecodeerror" in joined:
            return "json_parse_error"
        if fc in {"schema_mismatch", "several_objects"}:
            return "schema_validation_error"
    if any(tok in joined for tok in ("jsondecodeerror", "json_decode_error", "failure_class=no_json_object", "not valid json")):
        return "json_parse_error"
    if any(tok in joined for tok in ("failure_class=empty_reply", "failure_class=truncated_output", "stop_reason=max_tokens")):
        return "empty_or_truncated_output"
    if any(tok in joined for tok in ("closed set", "must be one of", "enum", "outside the vocabulary", "invalid action", "unsupported action")):
        return "enum_violation"
    if any(tok in joined for tok in ("cite", "citation", "unseen", "label", "bijection", "obligation", "relation", "anchor", "lead_id", "candidate_id")):
        return "relational_or_citation_violation"
    if any(tok in joined for tok in ("malformed_turn", "worker-turn", "requests must be", "retrieve")):
        return "turn_protocol_violation"
    return "schema_validation_error"


def extract_output_fault_diagnostics(
    error_or_errors: BaseException | Sequence[str] | str,
    *,
    raw_output: str | None = None,
    parsed_proposal: Any = None,
    expected_schema: str = "",
) -> FaultDiagnostics:
    """Build bounded, informative `FaultDiagnostics` from a `ModelOutputError` or validation errors."""
    reasons: list[str] = []
    exc: BaseException | None = None

    if isinstance(error_or_errors, BaseException):
        exc = error_or_errors
        raw_from_exc = getattr(exc, "rejected_output", None) or getattr(exc, "raw_response", None)
        if raw_output is None and isinstance(raw_from_exc, str):
            raw_output = raw_from_exc
        primary = " ".join(str(exc).split())[:MAX_REASON_CHARS]
        if primary:
            reasons.append(primary)
        fc = getattr(exc, "failure_class", None)
        sr = getattr(exc, "stop_reason", None)
        if fc:
            reasons.append(f"failure_class={fc}")
        if sr:
            reasons.append(f"stop_reason={sr}")
        decode_msg, snippet = _json_decode_detail(raw_output, exc)
        if decode_msg and decode_msg not in reasons:
            reasons.append(decode_msg[:MAX_REASON_CHARS])
        if snippet:
            reasons.append(f"offending_snippet: {snippet}")
        for note in getattr(exc, "__notes__", ()) or ():
            if isinstance(note, str) and not note.startswith("json_decode_error:"):
                clean_note = " ".join(note.split())[:MAX_REASON_CHARS]
                if clean_note and clean_note not in reasons:
                    reasons.append(clean_note)
        is_soft_refusal = (
            classify_soft_cyber_refusal(exc, raw_output=raw_output, parsed_proposal=parsed_proposal) is not None
        )
        if fc == "truncated_output" or sr == "max_tokens":
            reasons.append("Output hit max_output_tokens before closing the JSON object; make rationales concise and close all JSON braces.")
        elif decode_msg and not is_soft_refusal:
            reasons.append("Ensure all embedded quotes (\\\"), backslashes (\\\\), and newlines (\\n) inside string values are valid JSON escapes, with no markdown prose outside the single JSON object.")
    elif isinstance(error_or_errors, str):
        if error_or_errors.strip():
            reasons.append(error_or_errors.strip()[:MAX_REASON_CHARS])
    else:
        for item in error_or_errors:
            s = str(item).strip()[:MAX_REASON_CHARS]
            if s and s not in reasons:
                reasons.append(s)

    if not reasons:
        reasons.append(
            f"Response did not satisfy expected schema {expected_schema}"
            if expected_schema
            else "Response failed structured validation"
        )

    bounded_reasons = tuple(reasons[:MAX_FAULT_REASONS])
    if classify_soft_cyber_refusal(
        exc if exc is not None else bounded_reasons,
        raw_output=raw_output,
        parsed_proposal=parsed_proposal,
    ) is not None:
        fault_cause = "cyber_policy_refusal"
    else:
        fault_cause = _classify_fault_cause(exc, bounded_reasons)
    answer_rejected("refused" if fault_cause == "cyber_policy_refusal" else "invalid")
    _LAST_DIAGNOSTIC_REASONS.set(bounded_reasons)
    prev = _bound_previous_response(raw_output if raw_output is not None else parsed_proposal)
    return FaultDiagnostics(
        fault_cause=fault_cause,
        fault_reasons=bounded_reasons,
        previous_response=prev,
    )


def build_remediation_envelope(
    request: Any,
    *,
    validation_errors: Sequence[str],
    previous_response: str | None = None,
    attempt: int = 1,
    max_attempts: int = DEFAULT_RESPONSE_REMEDIATION_ATTEMPTS,
    include_rejected_response_alias: bool = False,
) -> dict[str, Any]:
    """Construct the provider-facing `repair` dictionary with full contract, enum meanings, and fault details."""
    schema = str(getattr(request, "schema", "") or "")
    contract = compile_request_response_contract(request)
    errors_list = [str(e) for e in validation_errors]
    fault_cause = _classify_fault_cause(None, errors_list)
    bounded_prev = _bound_previous_response(previous_response)

    eff_attempt = max(1, int(attempt)) if type(attempt) is int else 1
    eff_max = max(eff_attempt, int(max_attempts)) if type(max_attempts) is int and max_attempts > 0 else DEFAULT_RESPONSE_REMEDIATION_ATTEMPTS

    instruction = (
        f"RESPONSE REMEDIATION (attempt {eff_attempt} of {eff_max}): Your previous output failed validation "
        f"({fault_cause}). Inspect `previous_response` and every item in `validation_errors`, obey every closed "
        "key set, enumerated field value (see `expected_response_contract.enumerated_fields` for allowed tokens "
        "and their exact meanings), and relational invariant (`expected_response_contract.relational_invariants`), "
        f"and return ONLY one valid JSON object whose top-level `schema` is `{schema}` with no markdown fences or surrounding prose."
    )

    envelope: dict[str, Any] = {
        "state": "response_remediation",
        "attempt": eff_attempt,
        "max_attempts": eff_max,
        "fault_cause": fault_cause,
        "fault_reasons": errors_list,
        "validation_errors": errors_list,
        "previous_response": bounded_prev,
        "expected_response_contract": contract,
        "instruction": instruction,
    }
    if include_rejected_response_alias:
        envelope["rejected_response"] = previous_response if previous_response is None else bounded_prev
    return envelope


def _resolve_log_target(
    run_root: Path | None = None,
    context: Any = None,
) -> tuple[Path | None, str, str, str]:
    if context is not None:
        return (
            getattr(context, "run_root", run_root),
            str(getattr(context, "run_id", "-")),
            str(getattr(context, "job_id", "-")),
            str(getattr(context, "attempt_id", "-")),
        )
    if run_root is not None:
        return Path(run_root), Path(run_root).name, "-", "-"
    from appsec_review.storage.shared import current
    owner = current()
    if owner is not None:
        return (
            owner.run_root,
            str(owner.actor.get("run_id", "-")),
            str(owner.actor.get("job_id", "-")),
            str(owner.actor.get("attempt_id", "-")),
        )
    return None, "-", "-", "-"


def emit_remediation_started(
    *,
    attempt: int,
    max_attempts: int,
    fault_cause: str,
    error_count: int,
    schema: str,
    reasons: Sequence[str] | None = None,
    role: str = "",
    cell_id: str = "",
    provider: str = "",
    model: str = "",
    run_root: Path | None = None,
    context: Any = None,
    job_id: str | None = None,
) -> None:
    """Record that a rejected answer is asked for again.

    Without `reasons`, those of the last `extract_output_fault_diagnostics` in this context are kept.
    """
    last_reasons = _LAST_DIAGNOSTIC_REASONS.get()
    _LAST_DIAGNOSTIC_REASONS.set(())
    target_root, run_id, ctx_job, attempt_id = _resolve_log_target(run_root, context)
    if target_root is None:
        return
    try:
        from appsec_review.observability.events import PipelineLog
        details = {
            "remediation_attempt": int(attempt),
            "max_remediation_attempts": int(max_attempts),
            "fault_cause": str(fault_cause)[:128],
            "error_count": int(error_count),
            "schema": str(schema)[:128],
            "role": _short_role_identifier(role)[:128],
            "cell_id": str(cell_id)[:128],
            "provider": str(provider)[:64],
            "model": str(model)[:128],
        }
        details["reasons_sha256"] = _keep_reasons(target_root, last_reasons if reasons is None else reasons, {
            "run_id": run_id,
            "job_id": job_id or ctx_job,
            "attempt_id": attempt_id,
            **{name: getattr(context, name, None) for name in ("step_id", "task_id", "package_id", "lane")},
            "response_schema": details["schema"],
            **{name: details[name] for name in ("role", "cell_id", "provider", "model", "remediation_attempt",
                                                "fault_cause")},
        })
        PipelineLog(target_root).write(
            REMEDIATION_STARTED_EVENT,
            run_id=run_id,
            job_id=job_id or ctx_job,
            attempt_id=attempt_id,
            details=details,
        )
    except Exception:
        pass


def emit_remediation_succeeded(
    *,
    attempt: int,
    max_attempts: int,
    fault_cause_resolved: str,
    schema: str,
    role: str = "",
    cell_id: str = "",
    provider: str = "",
    model: str = "",
    run_root: Path | None = None,
    context: Any = None,
    job_id: str | None = None,
) -> None:
    conversation_ended(True)
    target_root, run_id, ctx_job, attempt_id = _resolve_log_target(run_root, context)
    if target_root is None:
        return
    try:
        from appsec_review.observability.events import PipelineLog
        PipelineLog(target_root).write(
            REMEDIATION_SUCCEEDED_EVENT,
            run_id=run_id,
            job_id=job_id or ctx_job,
            attempt_id=attempt_id,
            details={
                "remediation_attempt": int(attempt),
                "max_remediation_attempts": int(max_attempts),
                "fault_cause_resolved": str(fault_cause_resolved)[:128],
                "schema": str(schema)[:128],
                "role": _short_role_identifier(role)[:128],
                "cell_id": str(cell_id)[:128],
                "provider": str(provider)[:64],
                "model": str(model)[:128],
            },
        )
    except Exception:
        pass


def emit_remediation_exhausted(
    *,
    attempts_tried: int,
    last_fault_cause: str,
    schema: str,
    role: str = "",
    cell_id: str = "",
    provider: str = "",
    model: str = "",
    run_root: Path | None = None,
    context: Any = None,
    job_id: str | None = None,
) -> None:
    conversation_ended(False)
    target_root, run_id, ctx_job, attempt_id = _resolve_log_target(run_root, context)
    if target_root is None:
        return
    try:
        from appsec_review.observability.events import PipelineLog
        PipelineLog(target_root).write(
            REMEDIATION_EXHAUSTED_EVENT,
            run_id=run_id,
            job_id=job_id or ctx_job,
            attempt_id=attempt_id,
            level="WARNING",
            details={
                "remediation_attempts_tried": int(attempts_tried),
                "last_fault_cause": str(last_fault_cause)[:128],
                "schema": str(schema)[:128],
                "role": _short_role_identifier(role)[:128],
                "cell_id": str(cell_id)[:128],
                "provider": str(provider)[:64],
                "model": str(model)[:128],
            },
        )
    except Exception:
        pass
