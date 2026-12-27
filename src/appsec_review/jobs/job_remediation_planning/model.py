"""Bounded no-tools model turns, shared by the independent remediation writer and reviewer."""
from __future__ import annotations

from dataclasses import asdict
import hashlib
import os
from pathlib import Path
import subprocess
import time
from typing import Any, Callable, Mapping

from appsec_review.config.remediation import RemediationBounds, RemediationModel
from appsec_review.fault_context import fault_context_fields
from appsec_review.inference import Infer, ModelOutputError, ReviewModelRequest
from appsec_review.inference.cyber_filter import is_json_embedded_cyber_refusal
from appsec_review.inference.errors import (
    CopilotRoutingError, ExecutionLimit, FailureCategory, ModelTokenCapExceeded, ProviderError,
    failure_category,
)
from appsec_review.inference.execution import (
    CallContext,
    Execution,
    RetryPolicy,
    step_down_gemini_reasoning_on_timeout,
)
from appsec_review.inference.recording import MODE_ENVIRONMENT, answer_rejected
from appsec_review.inference.refusal_fallback import with_refusals
from appsec_review.inference.response_remediation import (
    emit_remediation_exhausted,
    emit_remediation_started,
    emit_remediation_succeeded,
    extract_output_fault_diagnostics,
    is_remediable_output_failure,
    resolve_response_remediation_attempts,
)
from appsec_review.review.models import IntegrityError
from appsec_review.runtime import UnitContext, execution_safety
from appsec_review.runtime.configuration import context_configuration
from appsec_review.storage import canonical_json
from .patches import PatchError

TURN_SCHEMA = "appsec-review/worker-turn/1"
ROLE_JOBS = {"remediation_writer": "job_remediation_planning",
             "remediation_reviewer": "job_remediation_validation"}


QUERYING_SKILL_ID = "evidence-and-graph-querying"
DEADLINE_COVERAGE_REASON = "operational_deadline"


def _deadline_coverage(receipt: dict[str, Any], exc: BaseException) -> None:
    """Name the unit's missing coverage; the fault link is copied, never sampled, and may be absent."""
    receipt["coverage"] = {"state": "incomplete", "reason": DEADLINE_COVERAGE_REASON, "evidence": "none",
                           **fault_context_fields(exc)}


def deadline_gap_id(prefix: str, claim_id: str, receipt: Mapping[str, Any]) -> str | None:
    coverage = receipt.get("coverage")
    if isinstance(coverage, Mapping) and coverage.get("reason") == DEADLINE_COVERAGE_REASON:
        return f"{prefix}:{claim_id}:incomplete_coverage:{DEADLINE_COVERAGE_REASON}"
    return None


def load_remediation_querying_skill(repository_root: Path) -> str:
    from appsec_review.guidance.skills import load_runtime_skill

    return load_runtime_skill(Path(repository_root), QUERYING_SKILL_ID, job_id="job_remediation_planning",
                              fallback_to_package=False).body


def guidance(repository_root: Path, run_root: Path, role: str, *, job_id: str) -> tuple[str, str]:
    if ROLE_JOBS.get(role) != job_id:
        raise IntegrityError("remediation role is not allowed for this job")
    from appsec_review.guidance.compose import compose_selected_bundle, pin_bundle, render_prompt
    from appsec_review.guidance.skills import load_runtime_skill
    from appsec_review.guidance.workers import publish_worker_guidance, worker_bundle, worker_root

    if job_id == "job_remediation_planning":
        root = worker_root(repository_root)
        base_bundle = worker_bundle(repository_root, role)
        querying_skill = load_runtime_skill(root, QUERYING_SKILL_ID, job_id=job_id, fallback_to_package=False)
        sections = []
        for sec in base_bundle["sections"][1:]:
            copy_sec = {k: v for k, v in sec.items() if k != "sha256"}
            if copy_sec["name"] == "procedures":
                items = list(copy_sec["items"])
                if not any(item["id"] == querying_skill.name for item in items):
                    items.append({
                        "id": querying_skill.name,
                        "path": querying_skill.path,
                        "text": querying_skill.text,
                        "source_sha256": querying_skill.sha256,
                    })
                copy_sec["items"] = items
            sections.append(copy_sec)
        bundle = compose_selected_bundle(
            root,
            job=job_id,
            role=role,
            sections=sections,
            identity=base_bundle.get("identity"),
        )
        pinned = pin_bundle(run_root, bundle)
        return render_prompt(bundle), pinned["bundle_sha256"]
    return publish_worker_guidance(repository_root, run_root, role)


def _enforce_answer_bounds(answer: Mapping[str, Any], bounds: RemediationBounds) -> None:
    for key, item in answer.items():
        if key == "patch":
            continue
        if key == "evidence_ids":
            if isinstance(item, list):
                if len(item) > bounds.max_id_items:
                    raise ValueError(f"evidence_ids exceeds {bounds.max_id_items} items")
                for entry in item:
                    if isinstance(entry, str) and len(entry) > bounds.max_text_chars:
                        raise ValueError(f"evidence_ids item exceeds {bounds.max_text_chars} characters")
        elif isinstance(item, str):
            if len(item) > bounds.max_text_chars:
                raise ValueError(f"{key} exceeds {bounds.max_text_chars} characters")
        elif isinstance(item, list):
            if len(item) > bounds.max_list_items:
                raise ValueError(f"{key} exceeds {bounds.max_list_items} items")
            for entry in item:
                if isinstance(entry, str) and len(entry) > bounds.max_text_chars:
                    raise ValueError(f"{key} item exceeds {bounds.max_text_chars} characters")
        elif isinstance(item, Mapping):
            _enforce_answer_bounds(item, bounds)


def run_model(*, infer: Infer, profile: RemediationModel, role: str, cell_id: str,
              guidance_text: str, guidance_sha256: str, task: Mapping[str, Any],
              validate: Callable[[Any], Mapping[str, Any]],
              retrieve: Callable[[Mapping[str, Any]], Mapping[str, Any]] | None = None,
              bounds: RemediationBounds | None = None,
              unit: UnitContext | None = None,
              response_remediation_attempts: int | None = None,
              ) -> tuple[Mapping[str, Any] | None, dict[str, Any]]:
    effective_bounds = bounds if bounds is not None else RemediationBounds()
    writer_patch_limits = (
        {"max_edits": effective_bounds.max_edits,
         "max_patch_files": effective_bounds.max_patch_files,
         "max_patch_bytes": effective_bounds.max_patch_bytes}
        if role == "remediation_writer" else {}
    )
    turn_limits = {
        "min_requests_per_turn": effective_bounds.min_requests_per_turn,
        "max_requests_per_turn": effective_bounds.max_requests_per_turn,
        "max_window_lines": effective_bounds.max_window_lines,
        **writer_patch_limits,
    }
    transcript: list[Mapping[str, Any]] = []
    turns: list[dict[str, Any]] = []
    receipt: dict[str, Any] = {"role": role, "cell_id": cell_id, "model": asdict(profile),
                               "guidance_bundle_sha256": guidance_sha256, "turns": turns,
                               "status": "failed", "reason": "turn_bound_reached"}
    queries = 0
    started = time.monotonic()
    context = None
    if unit is not None:
        if (unit.job.config.job_id, unit.unit_id, role) not in {
            ("job_remediation_planning", "assess.propose", "remediation_writer"),
            ("job_remediation_validation", "assess.validate", "remediation_reviewer"),
        }:
            raise IntegrityError("unexpected remediation model unit")
        context = CallContext(unit.job.run_root, unit.job.run_id, unit.job.config.job_id, unit.job.attempt_id,
                              unit.step_id, unit.task_id)
    if execution_safety.active():
        eff_remediation = 0
    elif response_remediation_attempts is not None:
        eff_remediation = resolve_response_remediation_attempts(
            response_remediation_attempts,
            settings=unit.job.config.settings if unit is not None else None,
            run_root=context.run_root if context else None,
        )
    elif unit is None and isinstance(task, Mapping) and set(task.keys()) <= {"kind"} and task.get("kind") in {"unit", "u"}:
        eff_remediation = 0
    else:
        eff_remediation = resolve_response_remediation_attempts(
            None,
            settings=unit.job.config.settings if unit is not None else None,
            run_root=context.run_root if context else None,
        )
    provider_attempts = 3 if str(profile.provider).strip().lower() == "copilot-sdk" else 2
    policy = RetryPolicy(provider_attempts, on_timeout=True, on_provider_error=True, on_invalid_output=False)
    max_calls = max(1, profile.max_turns * policy.attempts)
    engine = Execution(timeout_seconds=max_calls * profile.timeout_seconds,
                       max_calls=max_calls, context=context)
    log_root = context.run_root if context is not None else None
    job_id_hint = ROLE_JOBS.get(role)
    for number in range(1, profile.max_turns + 1):
        rem_used = 0
        rem_errors: tuple[str, ...] = ()
        rem_rejected_output: str | None = None
        last_fault_cause = ""
        terminal_break = False
        while True:
            remaining_queries = max(0, profile.max_queries - queries)
            base_request = ReviewModelRequest(
                TURN_SCHEMA, role, "", "", guidance_sha256, guidance_text,
                {"task": dict(task), "protocol": {"actions": ["retrieve", "final"] if retrieve else ["final"],
                  **turn_limits,
                  "retrieve_shape": {"action": "retrieve", "request": {"path": "<admitted path>",
                                     "start_line": 1, "end_line": 40}},
                  "final_shape": {"action": "final", "result": "<task output object>"},
                  "queries_remaining": remaining_queries},
                 "capability_limits": {
                     "max_queries": profile.max_queries,
                     "max_turns": profile.max_turns,
                     "max_list_items": effective_bounds.max_list_items,
                     "max_text_chars": effective_bounds.max_text_chars,
                     "max_id_items": effective_bounds.max_id_items,
                     **turn_limits,
                 },
                 "remaining_budget": {"remaining_queries": remaining_queries,
                                      "remaining_turns": profile.max_turns - number + 1,
                                      "final_required": number == profile.max_turns or queries >= profile.max_queries}},
                tuple(transcript), profile.provider, profile.model, profile.reasoning,
                profile.max_input_tokens, profile.max_output_tokens,
                repair_errors=rem_errors,
                cell_id=cell_id,
                rejected_output=rem_rejected_output,
                remediation_attempt=rem_used)
            result = None
            retry_reason: str | None = "schema" if rem_used > 0 else None
            last_error: BaseException | None = None
            remediable_exc: ModelOutputError | None = None
            for attempt in range(1, policy.attempts + 1):
                request = step_down_gemini_reasoning_on_timeout(base_request, attempt, last_error)
                receipt_count = len(engine.receipts)
                try:
                    result = engine.call(
                        infer,
                        request,
                        timeout_seconds=profile.timeout_seconds,
                        retry_count=rem_used + (attempt - 1),
                        retry_reason=retry_reason,
                    )
                    if isinstance(result.proposal, Mapping) and is_json_embedded_cyber_refusal(result.proposal):
                        raise ProviderError(
                            "Model emitted JSON-embedded cyber policy refusal",
                            retryable=True,
                            code="content_filter_json",
                        )
                    break
                except CopilotRoutingError as exc:
                    if execution_safety.active() or exc.__cause__ is not None or profile.provider != "copilot-sdk":
                        raise
                    # Before routing diagnostics, these were handled output/provider failures. Neither
                    # yields an answer. Only a pinned ordinary dev job gets the cell-specific disposition.
                    receipt["reason"] = ("model_failure:ProviderError" if exc.dispatch_category is FailureCategory.PROVIDER
                                         else "model_failure:ModelOutputError")
                    call = engine.receipts[-1]
                    if call.usage.input_tokens is not None and call.usage.input_tokens > profile.max_input_tokens:
                        receipt["reason"] = "input_budget_exceeded"
                        terminal_break = True
                        break
                    if call.usage.output_tokens is not None and call.usage.output_tokens > profile.max_output_tokens:
                        receipt["reason"] = "output_budget_exceeded"
                        terminal_break = True
                        break
                    if (unit is not None and unit.job.resolved_config_sha256 and exc.code == "served_model_mismatch"
                            and call.dispatched and call.served_model and call.served_model != call.requested_model
                            and os.environ.get(MODE_ENVIRONMENT) != "replay"):
                        config = context_configuration(unit.job)
                        if (config["configuration_profile"]["name"] == "copilot-dev"
                                and "defensive_evidence_arm" not in config):
                            receipt["reason"] = exc.code
                            receipt["gap_id"] = f"{cell_id}:{exc.code}:{call.invocation_id}"
                    terminal_break = True
                    break
                except ModelTokenCapExceeded as exc:
                    receipt["reason"] = ("input_budget_exceeded" if exc.dimension == "input"
                                         else "output_budget_exceeded")
                    terminal_break = True
                    break
                except ExecutionLimit as exc:
                    receipt["reason"] = {"input_byte_bound": "input_budget_exceeded",
                                         "cumulative_output_byte_bound": "output_budget_exceeded"}.get(exc.code, exc.code)
                    if exc.code == "execution_deadline":
                        _deadline_coverage(receipt, exc)
                    terminal_break = True
                    break
                except ModelOutputError as exc:
                    if "byte bound" in str(exc):
                        receipt["reason"] = "output_budget_exceeded"
                        terminal_break = True
                        break
                    if is_remediable_output_failure(exc):
                        remediable_exc = exc
                        break
                    try:
                        can_retry = engine.retry(attempt, exc, policy)
                    except ExecutionLimit as deadline_exc:
                        receipt["reason"] = deadline_exc.code
                        if deadline_exc.code == "execution_deadline":
                            _deadline_coverage(receipt, deadline_exc)
                        terminal_break = True
                        break
                    if can_retry:
                        last_error = exc
                        retry_reason = failure_category(exc).value
                        continue
                    receipt["reason"] = f"model_failure:{type(exc).__name__}"
                    terminal_break = True
                    break
                except (TimeoutError, subprocess.TimeoutExpired, ProviderError) as exc:
                    try:
                        can_retry = engine.retry(attempt, exc, policy)
                    except ExecutionLimit as deadline_exc:
                        receipt["reason"] = deadline_exc.code
                        if deadline_exc.code == "execution_deadline":
                            _deadline_coverage(receipt, deadline_exc)
                        terminal_break = True
                        break
                    if can_retry:
                        last_error = exc
                        retry_reason = failure_category(exc).value
                        continue
                    receipt["reason"] = with_refusals(f"model_failure:{type(exc).__name__}", exc)
                    if not isinstance(exc, ProviderError):
                        _deadline_coverage(receipt, exc)
                    terminal_break = True
                    break
                finally:
                    if engine.last_call_fallback is not None and engine.last_request is not None:
                        answered = engine.last_request
                        receipt["model"].update(model=answered.model, reasoning=answered.reasoning)
                        receipt["refusal_fallback"] = engine.last_call_fallback
                    for index in range(receipt_count, len(engine.receipts)):
                        call = engine.receipts[index]
                        if not call.dispatched:
                            continue
                        turns.append({"number": number, "response_sha256": call.response_sha256,
                                      "invocation_id": call.invocation_id, "requested_model": call.requested_model,
                                      "served_model": call.served_model, "failure_code": call.failure_code,
                                      "execution_receipt": engine.receipt_refs[index] if engine.receipt_refs else None,
                                      **call.usage.actual, "usage_source": call.usage.source,
                                      "usage_unavailable_reason": call.usage.unavailable_reason,
                                      "duration_ms": call.elapsed_ms})
            if terminal_break:
                break
            if remediable_exc is not None:
                diag = extract_output_fault_diagnostics(remediable_exc, expected_schema=TURN_SCHEMA)
                if rem_used < eff_remediation and not execution_safety.active():
                    rem_used += 1
                    last_fault_cause = diag.fault_cause
                    rem_errors = diag.fault_reasons
                    rem_rejected_output = diag.previous_response
                    engine.extend_for_remediation(extra_calls=1, extra_timeout_seconds=profile.timeout_seconds)
                    emit_remediation_started(
                        attempt=rem_used,
                        max_attempts=eff_remediation,
                        fault_cause=diag.fault_cause,
                        error_count=len(diag.fault_reasons),
                        schema=TURN_SCHEMA,
                        role=role,
                        cell_id=cell_id,
                        provider=profile.provider,
                        model=profile.model,
                        run_root=log_root,
                        context=context,
                        job_id=job_id_hint,
                    )
                    continue
                if eff_remediation > 0 and not execution_safety.active():
                    emit_remediation_exhausted(
                        attempts_tried=rem_used,
                        last_fault_cause=diag.fault_cause,
                        schema=TURN_SCHEMA,
                        role=role,
                        cell_id=cell_id,
                        provider=profile.provider,
                        model=profile.model,
                        run_root=log_root,
                        context=context,
                        job_id=job_id_hint,
                    )
                receipt["reason"] = f"model_failure:{type(remediable_exc).__name__}"
                terminal_break = True
                break
            if result is None:
                terminal_break = True
                break
            value = result.proposal
            singular_request = False
            batch = []
            non_remediable_invalid = False
            validation_exc: BaseException | None = None
            try:
                if not isinstance(value, Mapping) or value.get("schema", TURN_SCHEMA) != TURN_SCHEMA:
                    raise ValueError("reply must be a worker-turn object")
                body = {key: item for key, item in value.items() if key != "schema"}
                if body.get("action") == "final" and set(body) == {"action", "result"}:
                    raw_res = body["result"]
                    if isinstance(raw_res, Mapping) and any(k in raw_res for k in ("commands", "exec", "shell")):
                        non_remediable_invalid = True
                    if (
                        unit is not None
                        and not unit.job.resolved_config_sha256
                        and response_remediation_attempts is None
                        and raw_res == {}
                    ):
                        non_remediable_invalid = True
                    answer = validate(raw_res)
                    _enforce_answer_bounds(answer, effective_bounds)
                    if rem_used > 0:
                        emit_remediation_succeeded(
                            attempt=rem_used,
                            max_attempts=eff_remediation,
                            fault_cause_resolved=last_fault_cause or "schema_validation_error",
                            schema=TURN_SCHEMA,
                            role=role,
                            cell_id=cell_id,
                            provider=profile.provider,
                            model=profile.model,
                            run_root=log_root,
                            context=context,
                            job_id=job_id_hint,
                        )
                    receipt.update(status="answered", reason="", queries=queries,
                                   duration_ms=max(0, int((time.monotonic() - started) * 1000)),
                                   result_sha256=hashlib.sha256(
                        canonical_json(answer)).hexdigest())
                    return answer, receipt
                if body.get("action") == "retrieve" and profile.max_queries > 0 and queries >= profile.max_queries:
                    non_remediable_invalid = True
                    raise ValueError("invalid action or retrieval budget exhausted")
                if body.get("action") != "retrieve" or retrieve is None or queries >= profile.max_queries:
                    raise ValueError("invalid action or retrieval budget exhausted")
                effective_min = min(effective_bounds.min_requests_per_turn, max(1, remaining_queries))
                if set(body) == {"action", "request"} and isinstance(body.get("request"), Mapping):
                    singular_request = True
                    batch = [body["request"]]
                elif set(body) == {"action", "requests"} and isinstance(body.get("requests"), list):
                    if any(not isinstance(req, Mapping) for req in body["requests"]):
                        raise ValueError("invalid action or retrieval budget exhausted")
                    batch = list(body["requests"])
                else:
                    raise ValueError("invalid action or retrieval budget exhausted")
                if (not (effective_min <= len(batch) <= effective_bounds.max_requests_per_turn)
                        or queries + len(batch) > profile.max_queries):
                    if queries + len(batch) > profile.max_queries and profile.max_queries > 0 and queries > 0:
                        non_remediable_invalid = True
                    raise ValueError("invalid action or retrieval budget exhausted")
                for req in batch:
                    start_line, end_line = req.get("start_line"), req.get("end_line")
                    if (type(start_line) is int and type(end_line) is int
                            and end_line - start_line >= effective_bounds.max_window_lines):
                        raise ValueError(
                            f"retrieve must name an admitted source file and at most {effective_bounds.max_window_lines} lines")
            except IntegrityError:
                raise
            except (ValueError, TypeError, KeyError, PatchError) as exc:
                validation_exc = exc
            if validation_exc is not None:
                answer_rejected()
                receipt["reason"] = f"invalid_output:{str(validation_exc)[:180]}"
                if not non_remediable_invalid and rem_used < eff_remediation and not execution_safety.active():
                    diag = extract_output_fault_diagnostics(
                        [str(validation_exc)],
                        raw_output=result.raw_response,
                        parsed_proposal=value,
                        expected_schema=TURN_SCHEMA,
                    )
                    rem_used += 1
                    last_fault_cause = diag.fault_cause
                    rem_errors = diag.fault_reasons
                    rem_rejected_output = diag.previous_response
                    engine.extend_for_remediation(extra_calls=1, extra_timeout_seconds=profile.timeout_seconds)
                    emit_remediation_started(
                        attempt=rem_used,
                        max_attempts=eff_remediation,
                        fault_cause=diag.fault_cause,
                        error_count=len(diag.fault_reasons),
                        schema=TURN_SCHEMA,
                        role=role,
                        cell_id=cell_id,
                        provider=profile.provider,
                        model=profile.model,
                        run_root=log_root,
                        context=context,
                        job_id=job_id_hint,
                    )
                    continue
                if not non_remediable_invalid and eff_remediation > 0 and not execution_safety.active():
                    diag = extract_output_fault_diagnostics(
                        [str(validation_exc)],
                        raw_output=result.raw_response,
                        parsed_proposal=value,
                        expected_schema=TURN_SCHEMA,
                    )
                    emit_remediation_exhausted(
                        attempts_tried=rem_used,
                        last_fault_cause=diag.fault_cause,
                        schema=TURN_SCHEMA,
                        role=role,
                        cell_id=cell_id,
                        provider=profile.provider,
                        model=profile.model,
                        run_root=log_root,
                        context=context,
                        job_id=job_id_hint,
                    )
                terminal_break = True
                break
            if rem_used > 0:
                emit_remediation_succeeded(
                    attempt=rem_used,
                    max_attempts=eff_remediation,
                    fault_cause_resolved=last_fault_cause or "turn_protocol_violation",
                    schema=TURN_SCHEMA,
                    role=role,
                    cell_id=cell_id,
                    provider=profile.provider,
                    model=profile.model,
                    run_root=log_root,
                    context=context,
                    job_id=job_id_hint,
                )
            break
        if terminal_break or result is None:
            break
        queries += len(batch)
        responses: list[dict[str, Any]] = []
        failed_retrieve = False
        try:
            engine.deadline.remaining()
            for req in batch:
                try:
                    responses.append(dict(retrieve(req)))  # type: ignore[misc]
                except IntegrityError:
                    raise
                except ValueError as exc:
                    receipt["reason"] = f"invalid_output:{str(exc)[:180]}"
                    answer_rejected()
                    failed_retrieve = True
                    break
            engine.deadline.remaining()
        except ExecutionLimit as exc:
            receipt["reason"] = exc.code
            if exc.code == "execution_deadline":
                _deadline_coverage(receipt, exc)
            break
        if failed_retrieve:
            break
        app_turn = ({"speaker": "application", "response": responses[0]}
                    if singular_request else {"speaker": "application", "responses": responses})
        transcript.extend(({"speaker": "worker", "turn": dict(body)}, app_turn))
    receipt["queries"] = queries
    receipt["duration_ms"] = max(0, int((time.monotonic() - started) * 1000))
    return None, receipt


def emit_model_event(events: Any, receipt: Mapping[str, Any]) -> None:
    """Only finite outcomes and aggregate usage enter telemetry; never source, prompts or answers."""
    turns = receipt["turns"]
    unavailable_count = sum(turn["input_tokens"] is None or turn["output_tokens"] is None for turn in turns)
    unavailable = not turns or bool(unavailable_count)
    def total(key: str) -> int | None:
        return (sum(turn[key] for turn in turns)
                if turns and all(turn[key] is not None for turn in turns) else None)
    unavailable_reason = (next((turn.get("usage_unavailable_reason") for turn in turns
                                if turn.get("usage_unavailable_reason")), "provider_usage_missing")
                          if unavailable else None)
    events.write("REMEDIATION_MODEL_COMPLETED", role=receipt["role"], cell_id=receipt["cell_id"],
                 outcome=receipt["status"], duration_ms=receipt["duration_ms"],
                 turn_count=len(turns), query_count=receipt["queries"],
                 input_tokens=total("input_tokens"), output_tokens=total("output_tokens"),
                 usage_unavailable=unavailable, usage_unavailable_count=unavailable_count,
                 usage_unavailable_reason=("no_completed_turns" if not turns else
                                           unavailable_reason),
                 timeout_count=int(receipt["reason"] in {"model_failure:TimeoutError",
                                                         "model_failure:TimeoutExpired",
                                                         "model_failure:ModelTimeout"}))
