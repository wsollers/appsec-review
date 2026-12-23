"""The questions to ask about a set of frozen statements or one harness.

The job and ``appsec-review lean check-statement`` both build their requests here, so the same
input gives the same requests.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from functools import partial

from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.facts import fact_needs, relied_assumptions
from appsec_review.lean.determination.model import assumption_index
from appsec_review.lean.determination.proposition import FrozenProposition
from appsec_review.lean.determination.statement_check import (
    CheckSubject,
    CheckTask,
    HarnessReading,
    StatementCheckRequest,
    assumption_task,
    harness_tasks,
    has_known_caller,
    input_limits_task,
    kind_task,
    kinds_to_check,
    statement_task,
)
from appsec_review.lean.determination.vocabulary import FunctionRole

from .sources import Code, for_assumption, for_entry, for_harness, for_statement


@dataclass(frozen=True, slots=True)
class Unasked:
    """A question that could not be put. Whatever needed its answer stays undecided."""

    kind: CheckSubject
    subject: str
    reason: str


@dataclass(frozen=True, slots=True)
class Questions:
    tasks: tuple[CheckTask, ...]
    unasked: tuple[Unasked, ...]


def _checked(tasks: Iterable[CheckTask]) -> tuple[CheckTask, ...]:
    """Refuse a request that could not be read back when somebody audits the answer."""
    result = tuple(tasks)
    for task in result:
        StatementCheckRequest.from_mapping(task.request.to_dict())
    return result


def about_statement(code: Code, claim: Claim, proposition: FrozenProposition) -> tuple[CheckTask, ...]:
    excerpts, omitted = for_statement(code, claim, proposition)
    return _checked((statement_task(claim, proposition, code.contract, code.manifest, excerpts, omitted),))


def about_assumption(code: Code, assumption_id: str) -> tuple[CheckTask, ...]:
    assumption = assumption_index(code.contract, code.manifest).get(assumption_id)
    if assumption is None:
        raise ValueError(f"assumption {assumption_id} is not in the contract or the manifest")
    return _checked((assumption_task(assumption, *for_assumption(code, assumption), manifest=code.manifest,
                                     contract=code.contract),))


def about_kind(code: Code, assumption_id: str) -> tuple[CheckTask, ...]:
    """Whether somebody really sees to this, or the component's own code does and it has to be proved."""
    assumption = code.contract.assumption(assumption_id)
    if assumption is None:
        raise ValueError(f"assumption {assumption_id} is not in the contract")
    if not assumption.pinned:
        raise ValueError(f"assumption {assumption_id} does not name the code it is about")
    return _checked((kind_task(assumption, code.contract, *for_assumption(code, assumption)),))


def about_input_limits(code: Code, function_id: str) -> tuple[CheckTask, ...]:
    return _checked((input_limits_task(function_id, code.contract, code.manifest, code.graph,
                                       *for_entry(code, function_id)),))


def about_harness(code: Code, claim: Claim, reading: HarnessReading) -> tuple[CheckTask, ...]:
    return _checked(harness_tasks(claim, reading, *for_harness(code, claim, reading), code.contract))


def _entries(code: Code, function_ids: Iterable[str]) -> tuple[str, ...]:
    """The entry functions a failure in these functions can start from.

    One that nothing is known to call is left out, because no answer could make it count.
    """
    keys = [key for name in function_ids if (key := code.key(name)) is not None and key in code.graph.rows]
    reaching = code.graph.affected_by(keys)
    return tuple(sorted(
        row.function_id for row in code.contract.functions if row.role is FunctionRole.ENTRY
        and code.key(row.function_id) in reaching
        and has_known_caller(row.function_id, code.contract, code.manifest, code.graph)))


def questions_about(code: Code, claims: Mapping[str, Claim], propositions: Iterable[FrozenProposition],
                    readings: Iterable[HarnessReading] = ()) -> Questions:
    """One question about each statement, two about each assumption that a decision about it would rest
    on, and one about each entry function a failure could start from.

    The proofs of the facts that a statement uses rest on assumptions of their own, so those are asked
    about too. A fact about an object is not asked about twice, because it has to be proved anyway. A
    harness gets one question, one about limits it leaves out, and one more for each limit, assumption
    and chosen state.
    """
    tasks: list[CheckTask] = []
    unasked: list[Unasked] = []
    needed: dict[str, None] = {}
    reached: dict[str, None] = {}

    def add(kind: CheckSubject, subject: str, build: Callable[[], tuple[CheckTask, ...]]) -> bool:
        try:
            tasks.extend(build())
        except ValueError as problem:
            unasked.append(Unasked(kind, subject, str(problem)[:2000]))
            return False
        return True

    for proposition in propositions:
        claim = claims.get(proposition.claim.id)
        if claim is None:
            unasked.append(Unasked(CheckSubject.LEAN_STATEMENT, proposition.proposition_id,
                                   "its finding is not in the claim set"))
        elif add(CheckSubject.LEAN_STATEMENT, proposition.proposition_id,
                 partial(about_statement, code, claim, proposition)):
            needed.update(dict.fromkeys(proposition.assumption_ids))
            reached[proposition.function_id] = None
    relied = relied_assumptions(needed, fact_needs(needed, code.contract, code.manifest, code.graph), code.contract)
    for assumption_id in relied:
        add(CheckSubject.ASSUMPTION, assumption_id, partial(about_assumption, code, assumption_id))
    for assumption in kinds_to_check(relied, code.contract):
        add(CheckSubject.ASSUMPTION_KIND, assumption.assumption_id, partial(about_kind, code, assumption.assumption_id))
    for function_id in _entries(code, reached):
        add(CheckSubject.INPUT_LIMITS, function_id, partial(about_input_limits, code, function_id))
    for reading in readings:
        claim = claims.get(reading.claim.id)
        if claim is None:
            unasked.append(Unasked(CheckSubject.HARNESS, reading.harness_id, "its finding is not in the claim set"))
        else:
            add(CheckSubject.HARNESS, reading.harness_id, partial(about_harness, code, claim, reading))
    return Questions(tuple(tasks), tuple(unasked))
