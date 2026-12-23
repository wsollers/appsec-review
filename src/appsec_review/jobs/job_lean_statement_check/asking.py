"""Put one question to the checking agent and keep what it said.

Every question is a separate model call that sees only the guidance and its own request. The job
and ``appsec-review lean check-statement`` both ask through here.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
import re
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
from appsec_review.lean.asking import printable
from appsec_review.lean.contracts import LeanModelProfile, LeanRetrySettings, validate_lean_document
from appsec_review.lean.determination.finding_words import FindingWords
from appsec_review.lean.determination.identity import Agent, Cost
from appsec_review.lean.determination.statement_check import FINDING, CheckTask, StatementCheck
from appsec_review.lean.determination.vocabulary import AuthorKind, CheckAnswer, CheckSubject
from appsec_review.runtime import execution_safety as safety
from appsec_review.storage.atomic import canonical_json_sha256

from .settings import JOB_ID, StatementCheckSettings

WORKER_ID = "lean_statement_check"
ANSWER_SCHEMA = SPECIALIZED_WORKERS[WORKER_ID].response
RESPONSE_SCHEMA = "appsec-review/statement-check-response/1"
CHECKER_NAME = "statement-checker"
_LONGEST_REASON = 20_000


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
    worker_id: str = WORKER_ID

    @classmethod
    def configured(cls, settings: StatementCheckSettings, repository_root: Path, *,
                   worker_id: str = WORKER_ID, name: str = CHECKER_NAME) -> Checker:
        model = settings.model
        bundle = worker_bundle(repository_root, worker_id, model={
            "provider": model.provider, "model": model.model, "reasoning": model.reasoning})
        agent = Agent(AuthorKind.MODEL, name, model.provider, model.model, bundle["sha256"])
        return cls(agent, model, settings.retry, bundle, render_prompt(bundle), repository_root, worker_id)

    def request(self, content: Mapping[str, Any], *, paths: tuple[str, ...] = ()) -> ModelRequest:
        """One question to this agent. ``content`` is all it learns besides its guidance."""
        worker, model = SPECIALIZED_WORKERS[self.worker_id], self.model
        return ModelRequest(
            schema=worker.response, persona="", role=worker.role, guidance=self.prompt,
            summary={
                "task": worker.task, "guidance_bundle_sha256": self.bundle["sha256"], **content,
                "response_contract": compile_response_contract(worker.response, role=worker.role),
            },
            allowed_scanners=(), allowed_build_systems=(), allowed_components=(),
            allowed_paths=paths, allowed_build_units=(),
            provider=model.provider, model=model.model, reasoning=model.reasoning,
            max_input_tokens=model.max_input_tokens, max_output_tokens=model.max_output_tokens,
        )


@dataclass(frozen=True, slots=True)
class FailureTask:
    """The question which kinds of failure a finding reports.

    It is about the words alone, so findings with the same words share it and it belongs to none of them.
    """

    request: FindingWords
    subject: CheckSubject = field(default=CheckSubject.FAILURE_CLASS, init=False)
    subject_id: str = field(default=FINDING, init=False)
    claim: None = field(default=None, init=False)

    @property
    def subject_sha256(self) -> str:
        return self.request.identity_sha256


Task = CheckTask | FailureTask


@dataclass(frozen=True, slots=True)
class Reply:
    """Either ``check`` and the ``response`` behind it, or the ``problem`` that left the question open."""

    task: Task
    cost: Cost
    check: StatementCheck | None = None
    response: Mapping[str, Any] | None = None
    problem: str | None = None
    category: str | None = None


def model_request(checker: Checker, task: CheckTask) -> ModelRequest:
    """``lists`` is only for the record, because ``omitted`` says in words what was not shown."""
    shown = {name: value for name, value in task.request.to_dict().items() if name != "lists"}
    return checker.request({"check": _numbered(shown)},
                           paths=tuple(sorted({row.path for row in task.request.excerpts})))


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


@dataclass(frozen=True, slots=True)
class Asked:
    """Either the ``proposal`` in the required format and the ``response`` behind it, or the ``problem``."""

    cost: Cost
    proposal: Mapping[str, Any] | None = None
    response: Mapping[str, Any] | None = None
    problem: str | None = None
    category: str | None = None

    @property
    def response_sha256(self) -> str:
        return canonical_json_sha256(self.response)

    @property
    def reason(self) -> str:
        """As a record can hold it. Unusual spaces and characters are replaced, but the response keeps them."""
        return printable(re.sub(r"[^\S\n\t]", " ", (self.proposal or {})["reason"]), _LONGEST_REASON)


def ask(checker: Checker, task: CheckTask, *, attempt: int = 1, infer: Infer = default_infer,
        run_root: Path | None = None) -> Reply:
    """Ask until there is a readable answer or the configured tries are used up."""
    asked = put(checker, model_request(checker, task), lambda proposal: validate_lean_document(
        "statement-check-answer.schema.json", proposal, checker.repository_root),
        subject_id=task.subject_id, request_sha256=task.request.identity_sha256, infer=infer, run_root=run_root)
    if asked.proposal is None:
        return Reply(task, asked.cost, problem=asked.problem, category=asked.category)
    passes_on = asked.proposal.get("passes_on")
    check = task.answered(checker.agent, CheckAnswer(asked.proposal["answer"]), asked.reason,
                          response_sha256=asked.response_sha256, cost=asked.cost, attempt=attempt,
                          passes_on=None if passes_on is None else CheckAnswer(passes_on))
    return Reply(task, asked.cost, check, asked.response)


def put(checker: Checker, base: ModelRequest, errors_in: Callable[[Any], Iterable[str]], *, subject_id: str,
        request_sha256: str, infer: Infer = default_infer, run_root: Path | None = None) -> Asked:
    """Send ``base`` until ``errors_in`` finds nothing wrong with the answer or the tries are used up."""
    request, spent, repairs, fault, problems = base, _Spent(), 0, "", []
    about: dict[str, Any] = {
        "schema": base.schema, "role": base.role, "cell_id": subject_id, "provider": base.provider,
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
            if errors := list(errors_in(proposal)):
                raise _Rejected(errors)
        except (_Rejected, ModelOutputError) as problem:
            rejected = isinstance(problem, _Rejected)
            if not rejected:
                usage = problem.usage or {}
                spent.add(usage.get("input_tokens"), usage.get("output_tokens"))
            found = extract_output_fault_diagnostics(
                problem.errors if rejected else problem, raw_output=raw, parsed_proposal=proposal,
                expected_schema=base.schema)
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
            return Asked(spent.cost, problem=_told(problems), category="model_output_invalid")
        except ExecutionLimit as problem:
            return Asked(spent.cost, problem=_told([*problems, str(problem)]), category="provider_error")
        except (ProviderError, TimeoutError, OSError) as problem:
            timeout = isinstance(problem, TimeoutError)
            problems.append(f"{type(problem).__name__}: {problem}")
            if may_retry(checker.retry.retry_on_timeout if timeout else checker.retry.retry_on_provider_error):
                continue
            return Asked(spent.cost, problem=_told(problems),
                         category="timeout" if timeout else "provider_error")
        if repairs:
            emit_remediation_succeeded(attempt=repairs, max_attempts=checker.retry.max_attempts - 1,
                                       fault_cause_resolved=fault, **about)
        response = {
            "schema": RESPONSE_SCHEMA, "request_sha256": request_sha256, "answer": dict(proposal),
            "raw_response": raw, "served_provider": result.served_provider, "served_model": result.served_model,
            "earlier_problems": [text[:2000] for text in problems],
        }
        return Asked(spent.cost, dict(proposal), response)


def _told(problems: list[str]) -> str:
    return printable("; ".join(dict.fromkeys(problems)), 2000)
