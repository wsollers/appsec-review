"""Put one question to the checking agent and keep what it said.

Every question is a separate model call that sees only the guidance and its own request. The job
and ``appsec-review lean check-statement`` both ask through here.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path
import time
from typing import Any

from appsec_review.guidance.compose import render_prompt
from appsec_review.guidance.workers import SPECIALIZED_WORKERS, worker_bundle
from appsec_review.inference import (
    Infer,
    ModelOutputError,
    ModelRequest,
    ProviderError,
    emit_remediation_exhausted,
    emit_remediation_started,
    emit_remediation_succeeded,
    extract_output_fault_diagnostics,
    infer as default_infer,
    is_remediable_output_failure,
)
from appsec_review.inference.errors import ExecutionLimit
from appsec_review.inference.response_contract import compile_response_contract
from appsec_review.lean.contracts import LeanModelProfile, LeanRetrySettings, validate_lean_document
from appsec_review.lean.determination.identity import Agent, Cost
from appsec_review.lean.determination.statement_check import CheckTask, StatementCheck
from appsec_review.lean.determination.vocabulary import AuthorKind, CheckAnswer
from appsec_review.runtime import execution_safety as safety
from appsec_review.storage.atomic import canonical_json_sha256

from .settings import JOB_ID, StatementCheckSettings

WORKER_ID = "lean_statement_check"
ANSWER_SCHEMA = SPECIALIZED_WORKERS[WORKER_ID].response
RESPONSE_SCHEMA = "appsec-review/statement-check-response/1"
CHECKER_NAME = "statement-checker"


@dataclass(frozen=True, slots=True)
class Checker:
    """The checking agent. ``agent.prompt_sha256`` is its guidance bundle, which also names the
    reasoning level, so an earlier answer is kept only from the same guidance and model."""

    agent: Agent
    model: LeanModelProfile
    retry: LeanRetrySettings
    bundle: Mapping[str, Any]
    prompt: str
    repository_root: Path

    @classmethod
    def configured(cls, settings: StatementCheckSettings, repository_root: Path) -> Checker:
        model = settings.model
        bundle = worker_bundle(repository_root, WORKER_ID, model={
            "provider": model.provider, "model": model.model, "reasoning": model.reasoning})
        agent = Agent(AuthorKind.MODEL, CHECKER_NAME, model.provider, model.model, bundle["sha256"])
        return cls(agent, model, settings.retry, bundle, render_prompt(bundle), repository_root)


@dataclass(frozen=True, slots=True)
class Reply:
    """Either ``check`` and the ``response`` behind it, or the ``problem`` that left the question open."""

    task: CheckTask
    cost: Cost
    check: StatementCheck | None = None
    response: Mapping[str, Any] | None = None
    problem: str | None = None
    category: str | None = None


def model_request(checker: Checker, task: CheckTask) -> ModelRequest:
    role, model = SPECIALIZED_WORKERS[WORKER_ID].role, checker.model
    return ModelRequest(
        schema=ANSWER_SCHEMA, persona="", role=role, guidance=checker.prompt,
        summary={
            "task": SPECIALIZED_WORKERS[WORKER_ID].task,
            "guidance_bundle_sha256": checker.bundle["sha256"],
            "check": _numbered(task.request.to_dict()),
            "response_contract": compile_response_contract(ANSWER_SCHEMA, role=role),
        },
        allowed_scanners=(), allowed_build_systems=(), allowed_components=(),
        allowed_paths=tuple(sorted({row.path for row in task.request.excerpts})), allowed_build_units=(),
        provider=model.provider, model=model.model, reasoning=model.reasoning,
        max_input_tokens=model.max_input_tokens, max_output_tokens=model.max_output_tokens,
    )


def _numbered(request: dict[str, Any]) -> dict[str, Any]:
    """Start every source line with its number. A model that has to count lines names the wrong ones."""
    return {**request, "excerpts": [
        {**row, "text": "\n".join(f"{number}: {line}" for number, line
                                  in enumerate(row["text"].split("\n"), row["start_line"]))}
        for row in request["excerpts"]]}


class _Spent:
    def __init__(self) -> None:
        self.started, self.calls, self.tokens = time.monotonic(), 0, [0, 0]

    def add(self, input_tokens: int | None, output_tokens: int | None) -> None:
        self.tokens[0] += input_tokens or 0
        self.tokens[1] += output_tokens or 0

    @property
    def cost(self) -> Cost:
        return Cost(wall_ms=int((time.monotonic() - self.started) * 1000), model_calls=self.calls,
                    input_tokens=self.tokens[0], output_tokens=self.tokens[1])


class _Rejected(ValueError):
    def __init__(self, errors: list[str]) -> None:
        super().__init__(errors[0])
        self.errors = errors


def ask(checker: Checker, task: CheckTask, *, attempt: int = 1, infer: Infer = default_infer,
        run_root: Path | None = None) -> Reply:
    """Ask until there is a readable answer or the configured tries are used up."""
    base = model_request(checker, task)
    request, spent, repairs, fault, problems = base, _Spent(), 0, "", []
    about: dict[str, Any] = {
        "schema": ANSWER_SCHEMA, "role": base.role, "cell_id": task.subject_id, "provider": base.provider,
        "model": base.model, "run_root": run_root, "job_id": JOB_ID}

    def may_retry(allowed: bool) -> bool:
        return allowed and spent.calls < checker.retry.max_attempts and not safety.active()

    while True:
        spent.calls += 1
        raw: str | None = None
        proposal: Any = None
        try:
            result = infer(request, timeout_seconds=checker.model.timeout_seconds)
            raw, proposal = result.raw_response, result.proposal
            spent.add(result.input_tokens, result.output_tokens)
            errors = validate_lean_document("statement-check-answer.schema.json", proposal, checker.repository_root)
            if errors:
                raise _Rejected(list(errors))
        except (_Rejected, ModelOutputError) as problem:
            rejected = isinstance(problem, _Rejected)
            if not rejected:
                usage = problem.usage or {}
                spent.add(usage.get("input_tokens"), usage.get("output_tokens"))
            found = extract_output_fault_diagnostics(
                problem.errors if rejected else problem, raw_output=raw, parsed_proposal=proposal,
                expected_schema=ANSWER_SCHEMA)
            problems.extend(found.fault_reasons[:4])
            repairable = rejected or is_remediable_output_failure(problem, raw_output=raw, parsed_proposal=proposal)
            if repairable and may_retry(checker.retry.retry_on_invalid_output):
                repairs, fault = repairs + 1, found.fault_cause
                emit_remediation_started(attempt=repairs, max_attempts=checker.retry.max_attempts - 1,
                                         fault_cause=fault, error_count=len(found.fault_reasons), **about)
                request = replace(base, repair_errors=found.fault_reasons, prior_response=found.previous_response,
                                  remediation_attempt=repairs)
                continue
            if repairs:
                emit_remediation_exhausted(attempts_tried=repairs, last_fault_cause=fault, **about)
            return Reply(task, spent.cost, problem=_told(problems), category="model_output_invalid")
        except ExecutionLimit as problem:
            return Reply(task, spent.cost, problem=_told([*problems, str(problem)]), category="provider_error")
        except (ProviderError, TimeoutError, OSError) as problem:
            timeout = isinstance(problem, TimeoutError)
            problems.append(f"{type(problem).__name__}: {problem}")
            if may_retry(checker.retry.retry_on_timeout if timeout else checker.retry.retry_on_provider_error):
                continue
            return Reply(task, spent.cost, problem=_told(problems),
                         category="timeout" if timeout else "provider_error")
        if repairs:
            emit_remediation_succeeded(attempt=repairs, max_attempts=checker.retry.max_attempts - 1,
                                       fault_cause_resolved=fault, **about)
        response = {
            "schema": RESPONSE_SCHEMA, "request_sha256": task.request.identity_sha256, "answer": dict(proposal),
            "raw_response": raw, "served_provider": result.served_provider, "served_model": result.served_model,
            "earlier_problems": [text[:2000] for text in problems],
        }
        check = task.answered(checker.agent, CheckAnswer(proposal["answer"]), proposal["reason"],
                              response_sha256=canonical_json_sha256(response), cost=spent.cost, attempt=attempt)
        return Reply(task, spent.cost, check, response)


def _told(problems: list[str]) -> str:
    return "; ".join(dict.fromkeys(problems))[:2000]
