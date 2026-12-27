"""Correlated transport telemetry without retaining model-facing text."""
from __future__ import annotations

from dataclasses import asdict
import hashlib
import os
from pathlib import Path
from subprocess import TimeoutExpired
import time
from typing import Any
import uuid

from appsec_review.fault_context import fault_context_fields, model_activity
from appsec_review.inference.request import Infer, ModelRequest, ModelResult, ReviewModelRequest
from appsec_review.inference.recording import MODE_ENVIRONMENT
from appsec_review.observability.events import PipelineLog
from appsec_review.observability.telemetry import emit_model_event
from appsec_review.storage import canonical_json


def _usage(reported: Any, *, replay: bool) -> dict[str, Any]:
    """Tokens of a result, or of the usage that a rejected answer carries."""
    read = reported.get if isinstance(reported, dict) else lambda name: getattr(reported, name, None)
    raw = {name: read(name) for name in ("input_tokens", "output_tokens", "cache_tokens")}
    usage = {name: value if type(value) is int and value >= 0 else None for name, value in raw.items()}
    if replay:
        return {**dict.fromkeys(usage), "usage_unavailable_reason": "recorded_replay"}
    written = read("cache_write_tokens")
    if type(written) is int and written >= 0:
        usage["cache_write_tokens"] = written
    valid = all(usage[name] == value for name, value in raw.items())
    return {**usage, "usage_unavailable_reason": None if valid else "invalid_provider_usage"}


def _over_limit(request: ModelRequest | ReviewModelRequest, usage: dict[str, Any]) -> dict[str, Any]:
    """Whether the answer was longer than its limit, which not every provider enforces. None if nobody knows."""
    tokens = usage["output_tokens"]
    return {"max_output_tokens": request.max_output_tokens,
            "output_limit_exceeded": None if tokens is None else tokens > request.max_output_tokens}


def call_model(infer: Infer, request: ModelRequest | ReviewModelRequest, *, timeout_seconds: int,
               run_root: Path, run_id: str, job_id: str, attempt_id: str,
               step_id: str, task_id: str, retry_count: int = 0,
               **correlation: Any) -> ModelResult:
    """Measure one actual dispatch; callers separately adjudicate output validity and reuse."""
    log, invocation = PipelineLog(run_root), uuid.uuid4().hex
    replay = os.environ.get(MODE_ENVIRONMENT) == "replay"
    fields = {
        "run_id": run_id, "invocation_id": invocation,
        "provider": request.provider, "model": request.model, "reasoning_level": request.reasoning,
        "guidance_bundle_sha256": (request.guidance_bundle_sha256 if isinstance(request, ReviewModelRequest)
                                   else request.summary["guidance_bundle_sha256"]),
        "request_sha256": hashlib.sha256(canonical_json(asdict(request))).hexdigest(),
        "job_id": job_id, "attempt_id": attempt_id, "step_id": step_id, "task_id": task_id,
        "role": request.role, "persona": request.persona, "cell_id": getattr(request, "cell_id", None),
        "execution_mode": "replay" if replay else "inference",
        **correlation,
    }
    emit_model_event(log, event_type="MODEL_CALL_STARTED", **fields)
    started = time.monotonic()
    try:
        with model_activity(run_root, "model.replay" if replay else "model.dispatch", fields):
            result = infer(request, timeout_seconds=timeout_seconds)
    except BaseException as exc:
        replay = replay or getattr(exc, "usage_source", None) == "replay"
        fields.update(fault_context_fields(exc), execution_mode="replay" if replay else "inference")
        status = ("TIMED_OUT" if isinstance(exc, (TimeoutError, TimeoutExpired)) else
                  "CANCELLED" if not isinstance(exc, Exception) else "FAILED")
        usage = _usage(getattr(exc, "usage", None) or getattr(exc, "result", None), replay=replay)
        emit_model_event(log, event_type="MODEL_CALL_COMPLETED", **fields,
                         terminal_status=status, retry_count=retry_count,
                         duration_ms=max(0, int((time.monotonic() - started) * 1000)),
                         error_class=type(exc).__name__,
                         **usage, **_over_limit(request, usage))
        raise
    replay = replay or result.usage_source == "replay"
    fields["execution_mode"] = "replay" if replay else "inference"
    usage = _usage(result, replay=replay)
    emit_model_event(log, event_type="MODEL_CALL_COMPLETED", **fields,
                     terminal_status="SUCCEEDED", retry_count=retry_count,
                     duration_ms=max(0, int((time.monotonic() - started) * 1000)),
                     served_provider=result.served_provider, served_model=result.served_model,
                     **usage, **_over_limit(request, usage))
    return result
