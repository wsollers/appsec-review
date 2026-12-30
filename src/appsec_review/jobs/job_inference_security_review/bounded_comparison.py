"""Final-only comparison of one owner-approved question; no retrieval or claim publication."""
from __future__ import annotations

from dataclasses import replace
import os
import re
from typing import Any, Callable, Mapping

from appsec_review.guidance.compose import compose_comparison_bundle, pin_bundle, render_prompt
from appsec_review.inference import ModelOutputError, ReviewModelRequest
from appsec_review.inference.errors import (
    CopilotRoutingError, ExecutionLimit, FailureCategory, ModelTimeout, ProviderError, is_provider_outage, is_system_fault,
)
from appsec_review.inference.execution import CallContext, Execution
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
from appsec_review.review.bounded_club import ClubQuestion
from appsec_review.review.cells import CellBudgetExceeded
from appsec_review.review.identity import make_id, sha256_hex
from appsec_review.review.models import IntegrityError, Role
from appsec_review.review.provider_outage import Model, OutageGate, Reply, Sent
from appsec_review.runtime import execution_safety as safety

from .teams import CellCallAccounting, PackageWork, ReviewContext, _can_afford_cell_turn

ROLE = Role.BOUNDED_COMPARATOR
TASK = "compare_approved_question"
SCHEMA = "appsec-review/bounded-comparison-answer/1"
_ID = re.compile(r"asr:[a-z][a-z0-9_]*:[0-9a-f]{64}")
_SPAN_FIELDS = {"path", "lines", "file_sha256", "text"}


def _span(row: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(row, Mapping) or set(row) != _SPAN_FIELDS:
        raise IntegrityError("expected only the approved source span fields")
    path, digest, lines, text = (row[key] for key in ("path", "file_sha256", "lines", "text"))
    if (not isinstance(path, str) or "\\" in path or re.match(r"^[A-Za-z]:", path)
            or any(p in ("", ".", "..") for p in path.split("/"))
            or not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest)):
        raise IntegrityError("invalid approved source locator")
    if isinstance(lines, str) and (match := re.fullmatch(r"([1-9][0-9]*)-([1-9][0-9]*)", lines)):
        lines = [int(match[1]), int(match[2])]
    if (not isinstance(lines, (tuple, list)) or len(lines) != 2
            or any(type(n) is not int for n in lines) or not 1 <= lines[0] <= lines[1]):
        raise IntegrityError("source span needs an inclusive line range")
    if isinstance(text, str):
        text = text.splitlines()
    if (not isinstance(text, (tuple, list)) or len(text) != lines[1] - lines[0] + 1
            or not all(isinstance(s, str) and "\n" not in s and "\r" not in s for s in text)):
        raise IntegrityError("approved source text must contain exactly the disclosed lines")
    for number, content in enumerate(text, lines[0]):
        display = re.match(r"^([0-9]+)\| ", content)
        if content.startswith("...| ") or (display and display[1] != str(number)):
            raise IntegrityError("approved excerpt is elided or its displayed lines do not match the locator")
    return {"path": path, "file_sha256": digest, "lines": list(lines), "text": list(text)}


def _disclosure(question: ClubQuestion, evidence: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    ids = question.evidence_ids
    if (question.approved is not True or not ids or any(not isinstance(i, str) or not _ID.fullmatch(i) for i in ids)
            or len(set(ids)) != len(ids) or set(evidence) != set(ids)):
        raise IntegrityError("comparison requires the exact approved evidence set")
    rows = {}
    for ref in sorted(ids):
        record = evidence[ref]
        spans = record["spans"] if isinstance(record, Mapping) and set(record) == {"spans"} else [record]
        if not isinstance(spans, (list, tuple)) or not spans:
            raise IntegrityError("approved evidence lacks its source spans")
        rows[ref] = {"spans": [_span(span) for span in spans]}
    return rows


def _validate_answer(
    ctx: ReviewContext,
    value: Any,
    card: Mapping[str, str],
    rows: Mapping[str, Any],
) -> tuple[tuple[dict[str, Any], list[str]] | None, list[str]]:
    if not isinstance(value, Mapping):
        return None, ["invalid bounded comparison answer shape: reply must be a JSON object"]
    schema_errors = ctx.schemas.errors("bounded-comparison-answer", value)
    if schema_errors:
        return None, ["invalid bounded comparison answer shape", *[str(e) for e in schema_errors]]
    errors: list[str] = []
    if any(value[key] != card[key] for key in ("binding", "question_id")):
        errors.append("comparison answer changed the question or binding")
    cited_spans = set()
    for citation in [*value["citations"], *value["countercitations"]]:
        ref, i, line = (citation[key] for key in ("evidence_id", "span", "line"))
        if ref not in rows or i >= len(rows[ref]["spans"]):
            errors.append("comparison cited an undisclosed source span")
            continue
        span = rows[ref]["spans"][i]
        first, last = span["lines"]
        if not first <= line <= last:
            errors.append("comparison citation outside the disclosed lines")
            continue
        source = span["text"][line - first].removeprefix(f"{line}| ").strip()
        if not source or citation["quote"] != source:
            errors.append("comparison citation did not quote the disclosed source line")
            continue
        cited_spans.add((ref, i))
    cited = {ref for ref, _ in cited_spans}
    disposition, counter = value["disposition"], value["counterassessment"]
    if bool(counter) != bool(value["countercitations"]):
        errors.append("counterevidence and its assessment must be paired")
    if disposition in {"property_supported", "mismatch_supported"} and (
            not value["citations"] or not counter or len(cited_spans) != sum(len(r["spans"]) for r in rows.values())
            or counter.strip().casefold() == value["assessment"].strip().casefold()):
        errors.append("decisive comparison requires grounded assessment of the fact and countercase")
    if disposition == "no_conclusion" and not value["citations"]:
        errors.append("inconclusive comparison must cite the examined evidence")
    missing = ({key: card[key] for key in ("deciding_fact", "supplier")} if disposition == "blocked" else None)
    if value["missing"] != missing:
        errors.append("missing fact and supplier must match the approved blocked question")
    for summary in (value["assessment"], counter or ""):
        if set(re.findall(r"asr:[\w:-]+", summary)) - cited:
            errors.append("comparison narrative names uncited evidence")
            break
    if errors:
        return None, errors
    return (dict(value), sorted(cited)), []


def _answer(ctx: ReviewContext, value: Mapping[str, Any], card: Mapping[str, str],
            rows: Mapping[str, Any]) -> tuple[dict[str, Any], list[str]]:
    validated, errors = _validate_answer(ctx, value, card, rows)
    if validated is None:
        raise ModelOutputError(errors[0] if errors else "invalid bounded comparison answer shape")
    return validated


def comparison_reply(outcome: Mapping[str, Any]) -> Reply:
    if outcome["no_answer"]:
        return Reply.MISSING
    return Reply.NO_CALL if outcome["execution"] == "not_dispatched" else Reply.ANSWERED


def asked_together(gate: OutageGate, models: tuple[Model, ...]) -> tuple[
        Callable[[ReviewContext, PackageWork, ClubQuestion, Mapping[str, Mapping[str, Any]]], dict[str, Any]],
        Callable[[], dict[str, dict[str, Any]]]]:
    """``compare`` and ``ask_again`` for ``publish_club``: the questions without an answer are asked again together."""
    waiting: dict[str, tuple[Callable[[], dict[str, Any]], Sent[dict[str, Any]]]] = {}

    def published(outcome: Mapping[str, Any]) -> dict[str, Any]:
        return {key: value for key, value in outcome.items() if key != "no_answer"}

    def compare(ctx: ReviewContext, work: PackageWork, question: ClubQuestion,
                evidence: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
        def ask() -> dict[str, Any]:
            return compare_question(ctx, work, question, evidence)

        def ask_later() -> dict[str, Any]:
            with ctx.semaphore.acquire(work.lane):
                return ask()

        sent = gate.send(question.question_id, ask, comparison_reply, models=models)
        if sent.missed_at is not None:
            waiting[question.question_id] = (ask_later, sent)
        return published(sent.result)

    def ask_again() -> dict[str, dict[str, Any]]:
        return {question_id: published(gate.ask_again(question_id, ask_later, comparison_reply, sent, models=models))
                for question_id, (ask_later, sent) in waiting.items()}
    return compare, ask_again


@safety.guarded("review.bounded_comparison")
def compare_question(ctx: ReviewContext, work: PackageWork, question: ClubQuestion,
                     evidence: Mapping[str, Mapping[str, Any]], *,
                     response_remediation_attempts: int | None = None) -> dict:
    """Caller admits the team/package and authenticates every publisher-sanitized excerpt.

    The evidence hash covers the normalized projection in the request. A call receipt proves
    invocation of the application transport, not provider delivery. A replay may carry a valid
    answer without a new disclosure. A question whose answer stays invalid ends ``exhausted``. ``no_answer`` tells that the
    provider gave none; it is not part of the published record.
    """
    rows = _disclosure(question, evidence)
    card = {key: getattr(question, key) for key in (
        "question_id", "operation_id", "predicate", "binding", "deciding_fact", "countercase", "supplier")}
    if not all(isinstance(v, str) and v.strip() for v in card.values()):
        raise IntegrityError("comparison requires a complete approved question")
    profile = ctx.profile(ROLE)
    bundle = compose_comparison_bundle(ctx.repository_root)
    pin = pin_bundle(ctx.run_root, bundle)["bundle_sha256"]
    task = {"task": TASK, "question": {**card, "preconditions": list(question.preconditions)}, "evidence": rows,
            "capability_limits": {"max_turns": 1, "max_queries": 0}}
    cell_id = make_id("cell", 1, {"role": ROLE.value, "manifest": ctx.core.manifest_sha256,
        "package_id": work.package_id, "package_sha256": work.sha256, "guidance_bundle": pin, "task": task,
        "model": [profile.provider, profile.model, profile.reasoning],
        "limits": [profile.max_input_tokens, profile.max_output_tokens, profile.timeout_seconds]})
    base_request = ReviewModelRequest(
        schema=SCHEMA, role=ROLE.value, persona="none", stack_profile="none", guidance_bundle_sha256=pin,
        guidance_text=render_prompt(bundle), task_input=task, transcript=(), provider=profile.provider,
        model=profile.model, reasoning=profile.reasoning, max_input_tokens=profile.max_input_tokens,
        max_output_tokens=profile.max_output_tokens, cell_id=cell_id)
    outcome = {"run_id": ctx.run_id, "attempt_id": ctx.attempt_id,
               "role": ROLE.value, "cell_id": cell_id, "question_id": question.question_id,
               "manifest_sha256": ctx.core.manifest_sha256, "package_id": work.package_id, "package_sha256": work.sha256,
               "guidance_bundle_sha256": pin, "evidence_sha256": sha256_hex(rows), "receipt": None,
               "execution": "not_dispatched", "reason": None, "answer": None, "prepared_evidence_ids": sorted(rows),
               "application_dispatched": False, "dispatched_evidence_ids": [], "cited_evidence_ids": None,
               "provider_receipt": None, "model_attention": None, "no_answer": False}
    if not profile.enabled or not ctx.allow_new_calls:
        return {**outcome, "reason": "model_profile_disabled" if not profile.enabled else "team_package_not_admitted"}
    settings_obj = getattr(ctx, "settings", None)
    retry_cfg = getattr(settings_obj, "retry", None)
    if safety.active():
        eff_remediation = 0
    elif response_remediation_attempts is not None:
        eff_remediation = resolve_response_remediation_attempts(
            response_remediation_attempts,
            settings=settings_obj,
            run_root=ctx.run_root,
        )
    elif retry_cfg is not None and (
        getattr(retry_cfg, "max_attempts", 2) <= 1
        or getattr(retry_cfg, "retry_on_invalid_output", True) is False
    ):
        eff_remediation = 0
    else:
        eff_remediation = resolve_response_remediation_attempts(
            None,
            settings=settings_obj,
            run_root=ctx.run_root,
        )
    accounting = CellCallAccounting(ctx, cell_id)
    context = CallContext(ctx.run_root, ctx.run_id, "job_inference_security_review", ctx.attempt_id,
                          "publication", "compare_approved_questions", package_id=work.package_id, lane=work.lane.value)
    execution = Execution(max_calls=1, timeout_seconds=profile.timeout_seconds, context=context,
                          accounting=accounting, guidance_sha256=pin, max_request_bytes=profile.max_input_tokens * 4,
                          max_response_bytes=profile.max_output_tokens * 8)
    current_request = base_request
    rem_used = 0
    last_fault_cause = ""
    last_output_error: ModelOutputError | None = None
    try:
        while True:
            try:
                result = execution.call(
                    ctx.infer,
                    current_request,
                    timeout_seconds=profile.timeout_seconds,
                    retry_count=rem_used,
                    retry_reason=FailureCategory.SCHEMA.value if rem_used > 0 else None,
                )
            except CellBudgetExceeded:
                if rem_used > 0 and last_output_error is not None:
                    raise last_output_error
                if not accounting.denial_reason:
                    raise
                outcome["reason"] = accounting.denial_reason
                break
            except CopilotRoutingError as exc:
                if safety.active() or exc.__cause__ is not None:
                    raise
                outcome["reason"] = exc.code
                if execution.receipts and execution.receipts[-1].dispatched:
                    outcome["execution"] = "exhausted"
                break
            except (ProviderError, ModelTimeout) as exc:
                if safety.active() or is_system_fault(exc):
                    raise
                outcome["no_answer"] = is_provider_outage(exc)
                outcome["reason"] = with_refusals(f"provider_error:{type(exc).__name__}", exc)
                if any(call.dispatched for call in execution.last_call_receipts):
                    outcome["execution"] = "exhausted"
                break
            except ExecutionLimit as exc:
                if exc.code not in {"execution_deadline", "input_byte_bound", "model_token_cap"}:
                    raise
                outcome["reason"] = exc.code
                if execution.receipts[-1].dispatched:
                    outcome["execution"] = "exhausted"
                break
            except ModelOutputError as exc:
                if not is_remediable_output_failure(exc) or eff_remediation <= 0 or safety.active():
                    raise
                last_output_error = exc
                diag = extract_output_fault_diagnostics(exc, expected_schema=SCHEMA)
                if rem_used >= eff_remediation:
                    emit_remediation_exhausted(
                        attempts_tried=rem_used,
                        last_fault_cause=diag.fault_cause,
                        schema=SCHEMA,
                        role=ROLE.value,
                        cell_id=cell_id,
                        provider=profile.provider,
                        model=(execution.last_request or base_request).model,
                        context=context,
                    )
                    raise
                replay = os.environ.get(MODE_ENVIRONMENT) == "replay"
                if not getattr(ctx, "allow_new_calls", True) or not _can_afford_cell_turn(
                    ctx.budget,
                    input_tokens=profile.max_input_tokens,
                    output_tokens=profile.max_output_tokens,
                    replay=replay,
                ):
                    raise
                rem_used += 1
                last_fault_cause = diag.fault_cause
                execution.extend_for_remediation(
                    extra_calls=1,
                    extra_timeout_seconds=profile.timeout_seconds,
                )
                emit_remediation_started(
                    attempt=rem_used,
                    max_attempts=eff_remediation,
                    fault_cause=diag.fault_cause,
                    error_count=len(diag.fault_reasons),
                    schema=SCHEMA,
                    role=ROLE.value,
                    cell_id=cell_id,
                    provider=profile.provider,
                    model=(execution.last_request or base_request).model,
                    context=context,
                )
                current_request = replace(
                    base_request,
                    repair_errors=diag.fault_reasons,
                    rejected_output=diag.previous_response,
                    remediation_attempt=rem_used,
                )
                continue

            validated, val_errors = _validate_answer(ctx, result.proposal, card, rows)
            if validated is not None:
                if rem_used > 0:
                    emit_remediation_succeeded(
                        attempt=rem_used,
                        max_attempts=eff_remediation,
                        fault_cause_resolved=last_fault_cause,
                        schema=SCHEMA,
                        role=ROLE.value,
                        cell_id=cell_id,
                        provider=profile.provider,
                        model=(execution.last_request or base_request).model,
                        context=context,
                    )
                outcome["answer"], outcome["cited_evidence_ids"] = validated
                outcome["execution"] = "valid_final"
                break

            val_exc = ModelOutputError(val_errors[0] if val_errors else "invalid bounded comparison answer shape")
            last_output_error = val_exc
            answer_rejected()
            if eff_remediation <= 0 or safety.active():
                raise val_exc
            diag = extract_output_fault_diagnostics(
                val_errors,
                raw_output=result.raw_response,
                parsed_proposal=result.proposal,
                expected_schema=SCHEMA,
            )
            if rem_used >= eff_remediation:
                emit_remediation_exhausted(
                    attempts_tried=rem_used,
                    last_fault_cause=diag.fault_cause,
                    schema=SCHEMA,
                    role=ROLE.value,
                    cell_id=cell_id,
                    provider=profile.provider,
                    model=(execution.last_request or base_request).model,
                    context=context,
                )
                raise val_exc
            replay = os.environ.get(MODE_ENVIRONMENT) == "replay"
            if not getattr(ctx, "allow_new_calls", True) or not _can_afford_cell_turn(
                ctx.budget,
                input_tokens=profile.max_input_tokens,
                output_tokens=profile.max_output_tokens,
                replay=replay,
            ):
                raise val_exc
            rem_used += 1
            last_fault_cause = diag.fault_cause
            execution.extend_for_remediation(
                extra_calls=1,
                extra_timeout_seconds=profile.timeout_seconds,
            )
            emit_remediation_started(
                attempt=rem_used,
                max_attempts=eff_remediation,
                fault_cause=diag.fault_cause,
                error_count=len(diag.fault_reasons),
                schema=SCHEMA,
                role=ROLE.value,
                cell_id=cell_id,
                provider=profile.provider,
                model=(execution.last_request or base_request).model,
                context=context,
            )
            current_request = replace(
                base_request,
                repair_errors=diag.fault_reasons,
                rejected_output=diag.previous_response,
                remediation_attempt=rem_used,
            )
    except ModelOutputError as exc:
        if safety.active():
            raise
        outcome.update(execution="exhausted", reason=with_refusals("invalid_answer", exc))
    finally:
        # The shared engine writes this immutable receipt even for a denied reservation or a failed call.
        if execution.receipt_refs:
            # A denied refusal fallback call leaves its own receipt; the comparison ends with the last sent one.
            sent = [index for index, call in enumerate(execution.last_call_receipts, -len(execution.last_call_receipts))
                    if call.dispatched]
            last = sent[-1] if sent and execution.last_call_fallback is not None else -1
            receipt = execution.receipts[last]
            ref = execution.receipt_refs[last]
            if accounting.active_started:
                ctx.budget.pause_execution(accounting.owner_id, cessation_evidence=f"{ref['path']}#sha256={ref['sha256']}")
            outcome["receipt"] = {**ref, "execution_id": receipt.execution_id, "invocation_id": receipt.invocation_id,
                                  "request_sha256": receipt.request_sha256, "response_sha256": receipt.response_sha256,
                                  "transport_invoked": receipt.dispatched, "usage_source": receipt.usage.source,
                                  "requested_provider": receipt.requested_provider, "requested_model": receipt.requested_model,
                                  "served_provider": receipt.served_provider, "served_model": receipt.served_model}
            if execution.last_call_fallback is not None:
                outcome["refusal_fallback"] = execution.last_call_fallback
            if receipt.dispatched and receipt.usage.source != "replay":
                outcome["application_dispatched"] = True
                outcome["dispatched_evidence_ids"] = sorted(rows)
    return outcome
