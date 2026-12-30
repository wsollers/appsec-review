"""Ask a cheaper model which questions have nothing to look at, before the assessor is paid for them.

The first pass only sets questions aside; it never answers one. A question it sets aside is not assessed, is
recorded with the model's reason, and is counted. Whatever is unclear goes to the assessor: another answer than
``no``, a missing or repeated one, a failed call, and a function whose source is not complete in the package.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
import subprocess
import time
from typing import Any

from appsec_review.config.owasp import ReviewFlow
from appsec_review.guidance.compose import render_prompt
from appsec_review.inference import Infer, ReviewModelRequest
from appsec_review.inference.cyber_filter import is_json_embedded_cyber_refusal
from appsec_review.inference.errors import (
    CopilotRoutingError, ExecutionLimit, ModelOutputError, ProviderError, failure_category,
    is_system_fault,
)
from appsec_review.inference.execution import CallContext, Execution
from appsec_review.inference.recording import recorded
from appsec_review.observability import PipelineLog
from appsec_review.runtime import execution_safety as safety
from .batching import estimate_tokens
from .containment import containable_failure, error_text
from .evidence import redact
from .guidance import compose, pin_bundle
from .standards import digest

SCHEMA = "appsec-review/owasp-first-pass/1"
ROLE = "applicability_router"
WHY = "first_pass"
SET_ASIDE = "not assessed: the first pass found nothing here that the control applies to"
MAX_REASON_CHARS = 300
# Room for the longest useful answer to one question, so a reply cannot run into the output limit.
ANSWER_TOKENS = 100

_QUESTION = (
    "For each question, say whether the named subject contains anything that the control applies to. This "
    "decides only whether the question is worth asking; it is not a verdict on the control.")
_CONTRACT = {
    "schema": SCHEMA,
    "answers": [{"id": "the question's id", "applies": "yes, no or unsure", "reason": "one short sentence"}],
    "rules": [
        "Give exactly one answer for every question id.",
        "Answer no only when the subject's whole source is shown and it clearly does nothing the control is about.",
        "Answer yes when the subject does something the control is about, whether it does it well or badly, and "
        "also when it should do it and does not.",
        "Answer unsure when it depends on code, callers or configuration that are not shown.",
    ],
}


def _questions(packages: Sequence[Mapping[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """The questions the first pass can answer, grouped by function; and how many it has to leave to the assessor."""
    found, unclear = [], 0
    for package in packages:
        given = {item["evidence_id"]: item for item in package["evidence_references"]}
        for item in package["proof_obligations"]:
            if not item.get("supported") or item.get("not_asked"):
                continue
            sources = [given.get(identity) for identity in item["evidence_ids"]]
            if not sources or any(source is None or not source.get("excerpt") or source.get("truncated")
                                  or (source.get("redaction") or {}).get("applied") for source in sources):
                unclear += 1
                continue
            procedure, subject = item["procedure"], item.get("subject") or {}
            found.append({
                "key": (package["row_id"], item["obligation_id"]), "sources": sources,
                "subject": {"name": subject.get("name"), "lines": (subject.get("locator") or {}).get("lines")},
                "control": {"id": str(procedure["control"]), "text": str(procedure["control_text"]),
                            "invariant": str(procedure["invariant"])}})
    found.sort(key=lambda question: (digest([source["excerpt"] for source in question["sources"]]),
                                     question["control"]["id"], question["key"]))
    return found, unclear


def _task(questions: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Every function and every control once; the questions name them."""
    sources: dict[str, str] = {}
    controls: dict[str, str] = {}
    evidence: dict[str, Any] = {}
    named: dict[str, Any] = {}
    asked = []
    for number, question in enumerate(questions, 1):
        used = []
        for source in question["sources"]:
            name = sources.setdefault(digest(source["excerpt"]), f"s{len(sources) + 1}")
            locator = source["reference"].get("locator") or {}
            evidence[name] = {"path": locator.get("path"), "lines": locator.get("lines"), "source": source["excerpt"]}
            used.append(name)
        control = controls.setdefault(digest(question["control"]), f"c{len(controls) + 1}")
        named[control] = question["control"]
        asked.append({"id": f"q{number}", "control": control, "subject": question["subject"], "evidence": used})
    return {"mode": "first_pass", "evidence": evidence, "controls": named, "questions": asked, "contract": _CONTRACT}


def _set_aside(proposal: Any, count: int) -> dict[int, str]:
    """The positions answered with one reasoned ``no``."""
    if not isinstance(proposal, Mapping) or proposal.get("schema") != SCHEMA or not isinstance(
            proposal.get("answers"), list):
        raise ModelOutputError("the first pass returned no list of answers")
    seen: dict[str, list[Any]] = {}
    for answer in proposal["answers"]:
        if isinstance(answer, Mapping):
            seen.setdefault(str(answer.get("id")), []).append(answer)
    result = {}
    for number in range(1, count + 1):
        given = seen.get(f"q{number}", [])
        if len(given) == 1 and given[0].get("applies") == "no":
            reason = given[0].get("reason")
            if isinstance(reason, str) and reason.strip():
                result[number - 1] = redact(reason.strip())[0][:MAX_REASON_CHARS]
    return result


def run_first_pass(*, repository_root: Path, run_root: Path, batch: Mapping[str, Any],
                   packages: Sequence[Mapping[str, Any]], profile: Mapping[str, Any], infer: Infer,
                   correlation: Mapping[str, str]) -> dict[str, Any]:
    """What the profile's model would not ask, per row and obligation, with its calls."""
    questions, unclear = _questions(packages)
    result: dict[str, Any] = {
        "provider": str(profile["provider"]), "model": str(profile["model"]), "questions": len(questions) + unclear,
        "questions_without_complete_source": unclear, "failed_calls": 0, "set_aside": {}, "attempts": []}
    if not questions:
        return result
    bundle = compose(repository_root, role=ROLE, persona=None, response_schema=SCHEMA, review_flow=ReviewFlow.DIRECT,
                     task={"task_id": batch["batch_id"], "question": _QUESTION, "proof_obligations": [SCHEMA],
                           "prohibited_claims": ["a verdict on a control", "absence inferred from missing evidence"]})
    result["guidance"], text = pin_bundle(run_root, bundle), render_prompt(bundle)
    log = PipelineLog(run_root)
    limit = int(profile["max_input_tokens"])
    most = max(1, int(profile["max_output_tokens"]) // ANSWER_TOKENS)

    def request(items: Sequence[Mapping[str, Any]], number: int, retry: int) -> ReviewModelRequest:
        return ReviewModelRequest(
            SCHEMA, ROLE, "general", "owasp", result["guidance"]["bundle_sha256"], text, _task(items), (),
            str(profile["provider"]), str(profile["model"]), str(profile["reasoning"]), limit,
            int(profile["max_output_tokens"]), cell_id=f"owasp:{batch['batch_id']}:{ROLE}:{retry}:part{number}")

    def ask(items: Sequence[Mapping[str, Any]], number: int) -> dict[int, str] | None:
        tries = 1 + int(profile["retries"])
        engine = Execution(timeout_seconds=int(profile["timeout_seconds"]) * tries, max_calls=tries,
                           context=CallContext(run_root, **correlation, batch_id=str(batch["batch_id"])))
        retry_reason = None
        step = f"owasp:{batch['batch_id']}:{ROLE}"
        answers = recorded(infer, cell=step, conversation=f"{step}:part{number}")
        for retry in range(tries):
            sent = request(items, number, retry)
            attempt: dict[str, Any] = {
                "role": ROLE, "guidance": result["guidance"]["bundle_sha256"], "row_ids": [], "part": number,
                "dispatched": False, "outcome": "failed", "requested_provider": sent.provider, "requested_model": sent.model,
                "served_provider": None, "served_model": None, "input_tokens_reported": None,
                "output_tokens_reported": None, "cache_tokens_reported": None, "turn": 0, "retry": retry,
                "questions": len(items), "estimated_input_tokens": estimate_tokens(sent)}
            started, before, answered = time.monotonic(), len(engine.receipts), None
            try:
                proposal = engine.call(answers, sent, timeout_seconds=int(profile["timeout_seconds"]),
                                       retry_count=retry, retry_reason=retry_reason).proposal
                if is_json_embedded_cyber_refusal(proposal):
                    raise ModelOutputError("the first pass was refused")
                answered = _set_aside(proposal, len(items))
                attempt["outcome"] = "succeeded"
            except (ModelOutputError, CopilotRoutingError, ProviderError, TimeoutError, subprocess.TimeoutExpired,
                    ExecutionLimit) as exc:
                if isinstance(exc, CopilotRoutingError) and (safety.active() or exc.__cause__ is not None):
                    raise
                if not isinstance(exc, CopilotRoutingError) and is_system_fault(exc):
                    raise
                retry_reason = failure_category(exc).value
                attempt.update(error_class=type(exc).__name__, error=error_text(exc))
            finally:
                if len(engine.receipts) > before:
                    call = engine.receipts[-1]
                    attempt.update({"served_provider": call.served_provider, "served_model": call.served_model,
                                    "usage_source": call.usage.source,
                                    "usage_unavailable_reason": call.usage.unavailable_reason,
                                    "dispatched": call.dispatched,
                                    **{key + "_reported": value for key, value in call.usage.actual.items()}})
                measured = attempt["input_tokens_reported"]
                attempt.update(
                    input_tokens=measured, output_tokens=attempt["output_tokens_reported"],
                    cache_tokens=attempt["cache_tokens_reported"], input_estimate_delta=None if measured is None
                    else attempt["estimated_input_tokens"] - measured,
                    duration_ms=max(0, int((time.monotonic() - started) * 1000)))
                result["attempts"].append(attempt)
            log.write("OWASP_FIRST_PASS_ATTEMPT", **correlation, details={
                **{key: value for key, value in attempt.items() if key != "error"},
                "set_aside": len(answered or ()), "batch_id": batch["batch_id"], "cell_id": sent.cell_id})
            if answered is not None:
                return answered
        return None

    number, start = 0, 0
    while start < len(questions):
        end = min(len(questions), start + most)
        while end - start > 1 and estimate_tokens(request(questions[start:end], number, 0)) > limit:
            end = start + (end - start) // 2
        items = questions[start:end]
        start = end
        if len(items) == 1 and estimate_tokens(request(items, number, 0)) > limit:
            result["questions_without_complete_source"] += 1
            continue
        try:
            answered = ask(items, number)
        except Exception as error:
            if not containable_failure(error):
                raise
            answered = None
            log.write("OWASP_FIRST_PASS_FAILED", **correlation, details={
                "batch_id": batch["batch_id"], "part": number, "error_class": type(error).__name__,
                "error": error_text(error)})
        number += 1
        if answered is None:
            result["failed_calls"] += 1
        for position, reason in (answered or {}).items():
            row_id, obligation_id = items[position]["key"]
            result["set_aside"].setdefault(row_id, {})[obligation_id] = reason
    return result


def mark_set_aside(packages: Sequence[Mapping[str, Any]], first_pass: Mapping[str, Any] | None,
                   ) -> Sequence[Mapping[str, Any]]:
    """The packages with the questions the first pass set aside marked as not asked."""
    set_aside = (first_pass or {}).get("set_aside")
    if not set_aside:
        return packages
    marked = []
    for package in packages:
        reasons = set_aside.get(package["row_id"], {})
        marked.append({**package, "proof_obligations": [
            {**item, "supported": False, "reason": SET_ASIDE,
             "not_asked": {"why": WHY, "model": first_pass["model"], "reason": reasons[item["obligation_id"]]}}
            if item["obligation_id"] in reasons and item.get("supported") else item
            for item in package["proof_obligations"]]} if reasons else package)
    return marked
