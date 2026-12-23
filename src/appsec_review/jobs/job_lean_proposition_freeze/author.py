"""Ask a model which statement answers one claim, showing it the finding and the code and nothing else."""
from __future__ import annotations

import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from appsec_review.guidance.workers import publish_worker_guidance
from appsec_review.inference import (
    Infer,
    ModelOutputError,
    ModelRequest,
    ProviderError,
    emit_remediation_exhausted,
    emit_remediation_started,
    emit_remediation_succeeded,
    extract_output_fault_diagnostics,
    is_remediable_output_failure,
)
from appsec_review.inference.errors import CopilotRoutingError, ExecutionContractError, ModelTokenCapExceeded
from appsec_review.inference.response_contract import compile_response_contract
from appsec_review.lean import validate_lean_document
from appsec_review.lean.determination._fields import plain
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.component import Precondition
from appsec_review.lean.determination.expressions import EVERY, FACTS, Sort
from appsec_review.lean.determination.identity import Agent, Cost
from appsec_review.lean.determination.model import assumption_index
from appsec_review.lean.determination.proposition import Property, used_assumptions
from appsec_review.lean.determination.render import read_question
from appsec_review.lean.determination.rules import hint_for
from appsec_review.lean.determination.statement_check import FindingText
from appsec_review.lean.determination.vocabulary import AuthorKind, ModelErrorKind, PropertyTemplate
from appsec_review.runtime import execution_safety as safety

from .inputs import Component
from .records import TryResult, printable
from .settings import JOB_ID, PropositionFreezeSettings
from .source import Shown

ANSWER_SCHEMA = "appsec-review/lean-statement-choice/1"
ANSWER_FILE = "lean-statement-choice.schema.json"
WORKER_ID = "lean_statement_author"
AGENT_NAME = "statement-author"


@dataclass(frozen=True, slots=True)
class Answer:
    """``property`` is null when the author says that no template fits the finding."""

    function_id: str | None
    property: Property | None
    claimed_failure: str | None
    error_kinds: tuple[ModelErrorKind, ...]
    disputed_assumption_ids: tuple[str, ...]
    rationale: str


@dataclass(frozen=True, slots=True)
class Reply:
    """One model call. ``answer`` is null when the call gave nothing usable, and ``fault`` says why."""

    answer: Answer | None
    fault: TryResult | None
    explanation: str
    again: bool
    cost: Cost
    usage_reported: bool
    agent: Agent
    asked: Mapping[str, Any]
    answered: Any


_Conditions = tuple[tuple[str, str | None, bool], ...]


def _conditions(rows: Iterable[Precondition]) -> _Conditions:
    return tuple((row.statement, row.lean_expr, row.confirms_only) for row in rows)


def _written(rows: _Conditions) -> list[dict[str, Any]]:
    return [{"statement": statement, "expression": text, **({"not_assumed": True} if confirms_only else {})}
            for statement, text, confirms_only in rows]


def _function(function_id: str, others: Iterable[str], component: Component) -> dict[str, Any]:
    """``others`` are the other compiled versions that a statement about this function covers."""
    scoped, modeled = component.contract.function(function_id), component.manifest.function(function_id)
    assert scoped is not None and modeled is not None
    question = read_question(Property(PropertyTemplate.NO_UNDEFINED_BEHAVIOR), modeled, component.contract,
                             component.manifest)
    units: dict[_Conditions, list[str]] = {}
    for item in others:
        row = component.contract.function(item)
        assert row is not None
        units.setdefault(_conditions(row.preconditions), []).append(row.unit or "an unnamed unit")
    return {
        "function_id": function_id, "name": modeled.qualified_name, "role": scoped.role,
        "place": f"{modeled.source_path}:{modeled.start_line}-{modeled.end_line}",
        "parameters": [{"name": row.name, "source_type": row.source_type, "lean_type": row.lean_type}
                       for row in question.inputs],
        "result_lean_type": modeled.result_type,
        "preconditions": _written(_conditions(scoped.preconditions)),
        **({"unit": scoped.unit or "an unnamed unit", "other_compiled_versions": [
            {"units": names, "preconditions": _written(needs)} for needs, names in units.items()]} if units else {}),
    }


def memory_facts() -> list[dict[str, Any]]:
    """What an expression may say about memory, taken from the statement library itself."""
    rows = []
    for name, fact in FACTS.items():
        letters = {Sort.POINTER: iter("pq"), Sort.NUMBER: iter("k" if name == "aligned" else "nk")}
        names = [next(letters[sort]) for sort in fact.takes]
        rows.append({"write": f"{name}({', '.join(names)})", "gives": fact.gives.value, "means": fact.means,
                     **({"only_after_the_call": True} if fact.after_only else {})})
    return [*rows, {"write": "every(i, n, C)", "gives": Sort.CONDITION.value, "means": EVERY}]


def describe_question(claim: Claim, component: Component, functions: Mapping[str, tuple[str, ...]],
                      templates: Iterable[PropertyTemplate], shown: Shown) -> dict[str, Any]:
    """Everything the author is told. ``functions`` gives each one's compiled versions, itself first.

    Record IDs, scanner severity, alert state, commits and earlier decisions are left out, because
    they can tell the author what others think of the finding.
    """
    contract, manifest = component.contract, component.manifest
    finding = plain(FindingText.of(claim))
    hint = claim.hint or hint_for(claim.alert.rule_id if claim.alert else None, claim.cwe)
    named = assumption_index(contract, manifest)
    used = sorted({item for first, *others in functions.values()
                   for item in used_assumptions(first, contract, manifest, tuple(others))})
    symbols = {row.model_symbol.removesuffix(".run") for versions in functions.values() for item in versions
               for row in manifest.closure(item) if row.model_symbol}
    return {
        "finding": finding,
        "claimed_failure_needed": claim.statement is None,
        "templates": [row.value for row in templates],
        "error_kinds": ({"fixed_by_the_rule": [row.value for row in hint.error_kinds]} if hint else
                        {"choose_from": [row.value for row in ModelErrorKind]}),
        "functions": [_function(first, others, component) for first, *others in functions.values()],
        "assumptions": [{"assumption_id": item, "kind": named[item].kind.value, "statement": named[item].statement,
                         **({"formal_text": named[item].lean_expr} if named[item].lean_expr else {})}
                        for item in used if item in named],
        "memory_facts": memory_facts(),
        "source": [plain(row) for row in shown.excerpts],
        "source_not_shown": list(shown.omitted),
        **({} if shown.excerpts else {"generated_lean": {
            name: component.modules[name] for name in sorted(symbols) if name in component.modules}}),
    }


def read_answer(raw: Any, summary: Mapping[str, Any], repository_root: Path) -> tuple[Answer | None, tuple[str, ...]]:
    """The answer, or what is wrong with its form. Whether it can be frozen is not checked here."""
    if not isinstance(raw, Mapping):
        return None, ("the answer is not a JSON object",)
    if errors := validate_lean_document(ANSWER_FILE, raw, repository_root):
        return None, tuple(errors)
    if raw["answer"] == "no_property":
        return Answer(None, None, None, (), (), raw["rationale"]), ()
    errors = []
    try:
        chosen = Property.from_mapping(raw["property"], "property")
    except ValueError as error:
        return None, (str(error),)
    if raw["function_id"] not in {row["function_id"] for row in summary["functions"]}:
        errors.append(f"function_id {raw['function_id']} is not one of the listed functions")
    failure = raw["claimed_failure"]
    pinned = summary.get("fixed", {}).get("claimed_failure")
    if summary["claimed_failure_needed"] and not failure and pinned is None:
        errors.append("claimed_failure must state the specific failure, because the finding states none")
    if not summary["claimed_failure_needed"] and failure is not None:
        errors.append("claimed_failure must be null, because the finding states its own failure")
    if errors:
        return None, tuple(errors)
    return Answer(raw["function_id"], chosen, pinned or failure, tuple(ModelErrorKind(row) for row in raw["error_kinds"]),
                  tuple(raw["disputed_assumption_ids"]), raw["rationale"]), ()


class Author:
    """The model that chooses statements. Its guidance is published once and identifies it in every record."""

    def __init__(self, repository_root: Path, run_root: Path, settings: PropositionFreezeSettings,
                 infer: Infer) -> None:
        self.repository_root, self.run_root, self.infer = repository_root, run_root, infer
        self.profile, self.retry = settings.models["default"], settings.retry
        self.guidance, self.guidance_sha256 = publish_worker_guidance(
            repository_root, run_root, WORKER_ID,
            model={"provider": self.profile.provider, "model": self.profile.model,
                   "reasoning": self.profile.reasoning})

    def answer(self, summary: Mapping[str, Any], claim: Claim, calls: int) -> tuple[Reply, ...]:
        """Ask until an answer is usable, at most ``calls`` times. Only the last reply can have an answer."""
        event = {"schema": ANSWER_SCHEMA, "role": WORKER_ID, "cell_id": claim.claim_id,
                 "provider": self.profile.provider, "model": self.profile.model, "run_root": self.run_root,
                 "job_id": JOB_ID}
        replies: list[Reply] = []
        errors: tuple[str, ...] = ()
        previous = cause = None
        repairs = 0
        while True:
            reply, fault = self._ask(summary, claim, errors, previous, repairs)
            replies.append(reply)
            if reply.answer is not None:
                if repairs:
                    emit_remediation_succeeded(attempt=repairs, max_attempts=self.retry.max_attempts,
                                               fault_cause_resolved=cause or "schema_validation_error", **event)
                return tuple(replies)
            cause = fault.fault_cause if fault else cause
            if not reply.again or len(replies) >= calls:
                if repairs:
                    emit_remediation_exhausted(attempts_tried=repairs, last_fault_cause=cause or "provider_error",
                                               **event)
                return tuple(replies)
            if fault is not None:
                repairs += 1
                errors, previous = fault.fault_reasons, fault.previous_response
                emit_remediation_started(attempt=repairs, max_attempts=self.retry.max_attempts,
                                         fault_cause=fault.fault_cause, error_count=len(errors), **event)

    def _ask(self, summary: Mapping[str, Any], claim: Claim, errors: tuple[str, ...], previous: str | None,
             repairs: int) -> tuple[Reply, Any]:
        profile = self.profile
        asked = {**summary, "guidance_bundle_sha256": self.guidance_sha256,
                 "response_contract": compile_response_contract(ANSWER_SCHEMA, role=WORKER_ID)}
        request = ModelRequest(
            schema=ANSWER_SCHEMA, persona="", role=WORKER_ID, guidance=self.guidance, summary=asked,
            allowed_scanners=(), allowed_build_systems=(), allowed_components=(),
            allowed_paths=tuple(sorted({row["path"] for row in summary["source"]}
                                       | {row.path for row in claim.locations})),
            allowed_build_units=(), provider=profile.provider, model=profile.model, reasoning=profile.reasoning,
            max_input_tokens=profile.max_input_tokens, max_output_tokens=profile.max_output_tokens,
            repair_errors=errors, prior_response=previous, remediation_attempt=repairs)
        started = time.monotonic_ns()
        result = answered = fault = None
        kind, explanation, again = None, "", False
        tokens: tuple[int | None, int | None] = (None, None)
        answer = None
        try:
            result = self.infer(request, timeout_seconds=profile.timeout_seconds)
            answered, tokens = result.proposal, (result.input_tokens, result.output_tokens)
            answer, problems = read_answer(answered, asked, self.repository_root)
            if problems:
                fault = extract_output_fault_diagnostics(
                    problems, raw_output=result.raw_response, parsed_proposal=answered,
                    expected_schema=ANSWER_SCHEMA)
                kind, explanation = TryResult.BAD_ANSWER, "; ".join(problems)
                again = self.retry.retry_on_invalid_output and not safety.active()
        except ModelOutputError as error:
            answered = error.rejected_output or error.raw_response
            if error.usage:
                tokens = error.usage.get("input_tokens"), error.usage.get("output_tokens")
            kind, explanation = TryResult.BAD_ANSWER, _said(error)
            if is_remediable_output_failure(error, raw_output=error.raw_response):
                fault = extract_output_fault_diagnostics(error, raw_output=error.raw_response,
                                                         expected_schema=ANSWER_SCHEMA)
                again = self.retry.retry_on_invalid_output and not safety.active()
        except ExecutionContractError as error:
            if not isinstance(error, CopilotRoutingError) or safety.active() or error.__cause__ is not None:
                raise
            kind, explanation = TryResult.MODEL_FAILED, _said(error)
        except ModelTokenCapExceeded as error:
            tokens = getattr(error.result, "input_tokens", None), getattr(error.result, "output_tokens", None)
            kind, explanation = TryResult.MODEL_FAILED, _said(error)
        except Exception as error:  # noqa: BLE001 - one failed call must not stop the other claims
            kind, explanation = TryResult.MODEL_FAILED, _said(error)
            wanted = self.retry.retry_on_timeout if isinstance(error, TimeoutError) else (
                self.retry.retry_on_provider_error)
            again = (wanted and isinstance(error, (ProviderError, TimeoutError, RuntimeError, OSError))
                     and not safety.active())
        served = getattr(result, "served_provider", None), getattr(result, "served_model", None)
        provider, model = served if all(served) else (profile.provider, served[1] or profile.model)
        cost = Cost(wall_ms=(time.monotonic_ns() - started) // 1_000_000, model_calls=1,
                    input_tokens=tokens[0] or 0, output_tokens=tokens[1] or 0)
        return Reply(answer, kind, printable(explanation) if kind else "", again, cost, None not in tokens,
                     Agent(AuthorKind.MODEL, AGENT_NAME, provider, model, self.guidance_sha256),
                     {**asked, "repair_errors": list(errors), "prior_response": previous}, answered), fault


def _said(error: BaseException) -> str:
    return " ".join(f"{type(error).__name__}: {error}".split())
