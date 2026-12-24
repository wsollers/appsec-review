"""One conversation about one finding: the agent reads the source and answers."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
import json
from pathlib import Path
import subprocess
from typing import Any

from appsec_review.inference import Infer, ReviewModelRequest
from appsec_review.inference.cyber_filter import is_cyber_refusal_exception, is_json_embedded_cyber_refusal
from appsec_review.inference.errors import (
    CopilotRoutingError, ExecutionLimit, ModelOutputError, ModelTokenCapExceeded, ProviderError, failure_category,
)
from appsec_review.inference.execution import CallContext, Execution, RetryPolicy
from appsec_review.inference.request import ModelResult
from appsec_review.inference.response_remediation import (
    emit_remediation_exhausted, emit_remediation_started, emit_remediation_succeeded,
    extract_output_fault_diagnostics, is_remediable_output_failure,
)
from appsec_review.inference.usage import total_reported
from appsec_review.runtime import execution_safety as safety

from .settings import JOB_ID, SourceOnlyJudgmentSettings
from .source_reader import SourceDesk, SourceTree, tool_catalog

ROLE = "source_only_judge"
TASK = "judge_finding_from_source"
TURN_SCHEMA = "appsec-review/worker-turn/1"
ANSWER_SCHEMA = "appsec-review/source-only-answer/1"
RECORD_SCHEMA = "appsec-review/source-only-judgment/1"
PROTOCOL = "appsec-review/source-only-protocol/1"
VERDICTS = ("real", "not_real", "cannot_tell")
MAX_PLACES = 12
MAX_REASON_CHARS = 4000
MAX_SHORT_CHARS = 1000


class NoAnswer(Exception):
    """The agent gave no usable answer about this finding; becomes a visible gap."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True, slots=True)
class Guidance:
    text: str
    sha256: str


@dataclass(slots=True)
class _Work:
    turns: int = 0
    requests: list[dict[str, Any]] = field(default_factory=list)
    denied: int = 0


def answer_errors(result: Any, desk: SourceDesk) -> list[str]:
    """What is wrong with a final answer. Every place must be source the agent was shown."""
    wanted = {"verdict", "reason", "places", "missing"}
    if not isinstance(result, Mapping) or set(result) != wanted:
        return [f"result must have exactly these fields: {', '.join(sorted(wanted))}"]
    errors = []
    verdict = result["verdict"]
    if verdict not in VERDICTS:
        errors.append(f"result.verdict must be one of {', '.join(VERDICTS)}")
    reason, missing, places = result["reason"], result["missing"], result["places"]
    if not isinstance(reason, str) or not reason.strip() or len(reason) > MAX_REASON_CHARS:
        errors.append(f"result.reason must be a text of 1 to {MAX_REASON_CHARS} characters")
    if not isinstance(missing, str) or len(missing) > MAX_SHORT_CHARS:
        errors.append(f"result.missing must be a text of at most {MAX_SHORT_CHARS} characters")
    elif verdict == "cannot_tell" and not missing.strip():
        errors.append("result.missing must say what would settle the question when the verdict is cannot_tell")
    if not isinstance(places, list) or len(places) > MAX_PLACES:
        return [*errors, f"result.places must be a list of at most {MAX_PLACES} places"]
    if not places and verdict in ("real", "not_real"):
        errors.append(f"result.places must name the source lines that the verdict {verdict} rests on")
    for number, place in enumerate(places):
        where = f"result.places[{number}]"
        if not isinstance(place, Mapping) or set(place) != {"path", "start_line", "end_line", "why"}:
            errors.append(f"{where} must have exactly path, start_line, end_line and why")
            continue
        path, start, end, why = place["path"], place["start_line"], place["end_line"], place["why"]
        if not isinstance(why, str) or not why.strip() or len(why) > MAX_SHORT_CHARS:
            errors.append(f"{where}.why must be a text of 1 to {MAX_SHORT_CHARS} characters")
        if not isinstance(path, str) or path not in desk.tree.files:
            errors.append(f"{where}.path is not a file of the target")
        elif type(start) is not int or type(end) is not int or not 1 <= start <= end:
            errors.append(f"{where} must have 1 <= start_line <= end_line")
        elif not desk.was_shown(path, start, end):
            errors.append(f"{where} names lines that you have not read; read them or name others")
    return errors


def _turn_errors(value: Any, *, final_required: bool, requests_left: int, desk: SourceDesk) -> list[str]:
    if not isinstance(value, Mapping):
        return ["the turn must be a JSON object"]
    if value.get("schema", TURN_SCHEMA) != TURN_SCHEMA:
        return [f"the turn schema must be {TURN_SCHEMA}"]
    fields = set(value) - {"schema"}
    if value.get("action") == "final" and fields == {"action", "result"}:
        return answer_errors(value["result"], desk)
    if value.get("action") == "retrieve" and fields == {"action", "requests"}:
        if final_required:
            return ["no more source can be read; give the final answer with what you have seen"]
        if not isinstance(value["requests"], list) or not 1 <= len(value["requests"]) <= requests_left:
            return [f"requests must be a list of 1 to {requests_left} requests"]
        return []
    return ['a turn is exactly {"action": "retrieve", "requests": [...]} or {"action": "final", "result": {...}}']


class Conversation:
    """The turns about one finding. Holds nothing of any other finding."""

    def __init__(self, brief: Mapping[str, Any], desk: SourceDesk, *, settings: SourceOnlyJudgmentSettings,
                 guidance: Guidance, infer: Infer, context: CallContext, cell_id: str, repairs: int) -> None:
        self.desk, self.settings, self.guidance = desk, settings, guidance
        self.infer, self.context, self.cell_id, self.repairs = infer, context, cell_id, repairs
        model = settings.model
        self.engine = Execution(
            timeout_seconds=settings.finding_timeout_seconds, max_calls=model.max_turns * settings.max_attempts,
            context=context, guidance_sha256=guidance.sha256)
        self.retry = RetryPolicy(max_attempts=settings.max_attempts, on_timeout=True, on_provider_error=True,
                                 backoff_seconds=settings.backoff_seconds)
        self.work = _Work()
        self.transcript: list[dict[str, Any]] = []
        limits = {"max_queries": model.max_queries, "max_turns": model.max_turns, "min_requests_per_turn": 1,
                  "max_requests_per_turn": settings.max_requests_per_turn,
                  "max_window_lines": settings.max_window_lines}
        self.task_input = {
            "protocol": PROTOCOL, "task": TASK, "input": {"finding": dict(brief)}, "output_schema": ANSWER_SCHEMA,
            "capability_limits": limits,
            "turn_protocol": {
                "schema": TURN_SCHEMA, "actions": ["retrieve", "final"], **limits,
                "retrieve_shape": {"action": "retrieve", "requests": [
                    {"tool": "read_lines", "parameters": {"path": "<path>", "start_line": 1, "end_line": 120}}]},
                "tool_catalog": tool_catalog(settings.max_window_lines, settings.max_search_matches,
                                             settings.max_listed_files)}}

    def request(self, *, errors: Sequence[str] = (), rejected: str | None = None, repair: int = 0) -> ReviewModelRequest:
        model = self.settings.model
        return ReviewModelRequest(
            schema=TURN_SCHEMA, role=ROLE, persona="", stack_profile="",
            guidance_bundle_sha256=self.guidance.sha256, guidance_text=self.guidance.text,
            task_input=self.task_input, transcript=tuple(self.transcript), provider=model.provider,
            model=model.model, reasoning=model.reasoning, max_input_tokens=model.max_input_tokens,
            max_output_tokens=model.max_output_tokens, repair_errors=tuple(errors), cell_id=self.cell_id,
            rejected_output=rejected, remediation_attempt=repair)

    def run(self) -> dict[str, Any]:
        while True:
            self.work.turns += 1
            turn = self._turn()
            if turn["action"] == "final":
                return dict(turn["result"])
            self._answer(turn)

    def _final_required(self) -> bool:
        return (self.work.turns >= self.settings.model.max_turns
                or bool(self.transcript and self.transcript[-1]["final_required"]))

    def _turn(self) -> Mapping[str, Any]:
        """One turn of the agent, asked again while its reply has the wrong form."""
        final_required = self._final_required()
        left = min(self.settings.max_requests_per_turn,
                   self.settings.model.max_queries - len(self.work.requests))
        errors: Sequence[str] = ()
        rejected, cause = None, ""
        for repair in range(self.repairs + 1):
            request = self.request(errors=errors, rejected=rejected, repair=repair)
            reply: Mapping[str, Any] | None = None
            raw: str | None = None
            try:
                response = self._ask(request, repair)
            except ModelOutputError as exc:
                if not is_remediable_output_failure(exc):
                    raise NoAnswer("unusable_answer", f"the reply could not be read: {type(exc).__name__}") from exc
                found, raw = [str(exc)], exc.rejected_output or exc.raw_response
            else:
                reply, raw = response.proposal, response.raw_response
                if is_json_embedded_cyber_refusal(reply.get("result")):
                    raise NoAnswer("refusal", "the model refused to answer")
                found = _turn_errors(reply, final_required=final_required, requests_left=left, desk=self.desk)
                if not found:
                    if repair:
                        emit_remediation_succeeded(attempt=repair, max_attempts=self.repairs,
                                                   fault_cause_resolved=cause, **self._event(request))
                    return reply
            diagnosis = extract_output_fault_diagnostics(
                tuple(found), raw_output=raw, parsed_proposal=reply, expected_schema=ANSWER_SCHEMA)
            errors, rejected, cause = diagnosis.fault_reasons, diagnosis.previous_response, diagnosis.fault_cause
            if repair < self.repairs:
                self.engine.extend_for_remediation(extra_calls=1,
                                                   extra_timeout_seconds=self.settings.model.timeout_seconds)
                emit_remediation_started(attempt=repair + 1, max_attempts=self.repairs, fault_cause=cause,
                                         error_count=len(errors), **self._event(request))
        if self.repairs:
            emit_remediation_exhausted(attempts_tried=self.repairs, last_fault_cause=cause, **self._event(request))
        raise NoAnswer("unusable_answer", f"the answer stayed unusable: {found[0]}")

    def _event(self, request: ReviewModelRequest) -> dict[str, Any]:
        return {"schema": ANSWER_SCHEMA, "role": ROLE, "cell_id": self.cell_id, "provider": request.provider,
                "model": request.model, "run_root": self.context.run_root, "context": self.context, "job_id": JOB_ID}

    def _ask(self, request: ReviewModelRequest, repair: int) -> ModelResult:
        """One call, repeated after a timeout or a passing provider error, never after a refusal."""
        attempt, reason = 1, "schema" if repair else None
        while True:
            try:
                # Execution.call is where a refused request goes to other models; nothing is done about it here.
                return self.engine.call(self.infer, request, timeout_seconds=self.settings.model.timeout_seconds,
                                        retry_count=repair + attempt - 1, retry_reason=reason,
                                        step_down_on_timeout=False)
            except ModelTokenCapExceeded as exc:
                if exc.result.proposal.get("action") == "final":
                    return exc.result
                raise NoAnswer("limit_reached", f"the conversation reached its limit: {exc.code}") from exc
            except ExecutionLimit as exc:
                raise NoAnswer("limit_reached", f"the conversation reached its limit: {exc.code}") from exc
            except (ModelOutputError, ProviderError, TimeoutError, subprocess.TimeoutExpired) as exc:
                if is_cyber_refusal_exception(exc) or getattr(exc, "failure_class", None) == "refusal":
                    # The shared fallback names every model it asked in its own error.
                    raise NoAnswer("refusal", str(exc) if getattr(exc, "refusal_fallback", None)
                                   else "the model refused to answer") from exc
                if isinstance(exc, ModelOutputError):
                    raise
                timed_out = isinstance(exc, (TimeoutError, subprocess.TimeoutExpired))
                try:
                    again = self.engine.retry(attempt, exc, self.retry)
                except ExecutionLimit:
                    again = False
                if not again:
                    raise (NoAnswer("timeout", "the model did not answer in time") if timed_out else NoAnswer(
                        "provider_error",
                        f"the model could not be reached: {getattr(exc, 'code', None) or type(exc).__name__}")) from exc
                attempt, reason = attempt + 1, failure_category(exc).value
            except CopilotRoutingError as exc:
                if safety.active() or exc.__cause__ is not None:
                    raise
                raise NoAnswer("provider_error", f"the model could not be reached: {exc.code}") from exc

    def _answer(self, turn: Mapping[str, Any]) -> None:
        model = self.settings.model
        responses = []
        for index, request in enumerate(turn["requests"]):
            response = self.desk.answer(request)
            self.work.requests.append(request if isinstance(request, dict) else {"tool": None})
            self.work.denied += response["status"] == "denied"
            responses.append({"index": index, **response})
        used = self.engine.receipts[-1].usage.input_tokens if self.engine.receipts else None
        said = (json.dumps(turn, ensure_ascii=False), json.dumps(responses, ensure_ascii=False))
        if used is None:
            used = len(json.dumps([self.task_input, self.transcript], ensure_ascii=False)) // 3
        projected = used + sum(len(text.encode("utf-8")) for text in said) // 2
        queries_left = model.max_queries - len(self.work.requests)
        turns_left = model.max_turns - self.work.turns
        number = self.work.turns
        self.transcript += [
            {"turn": number, "from": "worker", "content": {key: turn[key] for key in ("action", "requests")}},
            {"turn": number, "from": "application", "responses": responses, "remaining_queries": queries_left,
             "remaining_turns": turns_left,
             "final_required": turns_left <= 1 or queries_left <= 0 or projected >= 0.85 * model.max_input_tokens}]


def _read_ranges(desk: SourceDesk) -> list[dict[str, Any]]:
    result = []
    for path, ranges in sorted(desk.shown.items()):
        merged: list[list[int]] = []
        for start, end in sorted(ranges):
            if merged and start <= merged[-1][1] + 1:
                merged[-1][1] = max(merged[-1][1], end)
            else:
                merged.append([start, end])
        result.append({"path": path, "lines": merged})
    return result


def judge_finding(claim_id: str, brief: Mapping[str, Any], *, tree: SourceTree,
                  settings: SourceOnlyJudgmentSettings, guidance: Guidance, infer: Infer,
                  context: CallContext, cell_id: str, repairs: int) -> dict[str, Any]:
    """The record of one finding: its verdict, or why there is none, and what it took."""
    desk = SourceDesk(tree, settings.max_window_lines, settings.max_search_matches, settings.max_listed_files)
    talk = Conversation(brief, desk, settings=settings, guidance=guidance, infer=infer, context=context,
                        cell_id=cell_id, repairs=repairs)
    answer: dict[str, Any] | None = None
    gap: dict[str, str] | None = None
    started = talk.engine.deadline.clock()
    try:
        answer = talk.run()
    except NoAnswer as exc:
        gap = {"code": exc.code, "message": str(exc)[:480]}
    receipts = talk.engine.receipts
    served = next((item for item in reversed(receipts) if item.served_model), None) if answer else None
    model = settings.model
    return {
        "schema": RECORD_SCHEMA, "claim_id": claim_id, "status": "judged" if answer else "gap",
        "verdict": answer["verdict"] if answer else None,
        "reason": answer["reason"].strip() if answer else "",
        "places": [{**place, "sha256": tree.files[place["path"]].sha256} for place in answer["places"]] if answer else [],
        "missing": answer["missing"].strip() if answer else "",
        "gap": gap, "brief": dict(brief),
        "model": {"requested_provider": model.provider, "requested_model": model.model,
                  "answered_provider": served.served_provider if served else None,
                  "answered_model": served.served_model if served else None,
                  "refusal_fallback": getattr(talk.engine, "last_call_fallback", None)},
        "usage": {"calls": len(receipts),
                  "input_tokens": total_reported([item.usage.input_tokens for item in receipts]),
                  "output_tokens": total_reported([item.usage.output_tokens for item in receipts]),
                  "elapsed_ms": max(0, round((talk.engine.deadline.clock() - started) * 1000)),
                  "model_ms": total_reported([item.elapsed_ms for item in receipts])},
        "work": {"turns": talk.work.turns, "requests": talk.work.requests, "denied_requests": talk.work.denied,
                 "source_shown": _read_ranges(desk)},
        "receipts": list(talk.engine.receipt_refs),
    }
