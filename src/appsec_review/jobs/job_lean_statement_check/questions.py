"""The questions to ask about a set of frozen statements or one harness.

The job and ``appsec-review lean check-statement`` both build their requests here, so the same
input gives the same requests.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from functools import partial

from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.facts import relied_on
from appsec_review.lean.determination.finding_words import FindingWords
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
    reported_input_task,
    reported_inputs,
    statement_task,
)
from appsec_review.lean.determination.vocabulary import FunctionRole

from .asking import FailureTask, Task
from .sources import Code, for_assumption, for_entry, for_harness, for_reported_input, for_statement


@dataclass(frozen=True, slots=True)
class Unasked:
    """A question that could not be put. Whatever needed its answer stays undecided.

    ``claim_id`` is set for a reported input, because several findings can dispute the same condition.
    """

    kind: CheckSubject
    subject: str
    reason: str
    claim_id: str | None = None


@dataclass(frozen=True, slots=True)
class Questions:
    tasks: tuple[Task, ...]
    unasked: tuple[Unasked, ...]


@dataclass(frozen=True, slots=True)
class Component:
    """One modeled contract with the statements and harnesses about it, which may be none."""

    code: Code
    propositions: tuple[FrozenProposition, ...] = ()
    readings: tuple[HarnessReading, ...] = ()


def _checked(tasks: Iterable[CheckTask]) -> tuple[CheckTask, ...]:
    """Refuse a request that could not be read back when somebody audits the answer."""
    result = tuple(tasks)
    for task in result:
        StatementCheckRequest.from_mapping(task.request.to_dict())
    return result


def about_statement(code: Code, claim: Claim, proposition: FrozenProposition) -> tuple[CheckTask, ...]:
    excerpts, omitted = for_statement(code, claim, proposition)
    return _checked((statement_task(claim, proposition, code.contract, code.manifest, excerpts, omitted),))


def about_assumption(code: Code, assumption_id: str, others: Mapping[str, Code] = {}) -> tuple[CheckTask, ...]:
    """``others`` are the other contracts, by ID. A fact that functions of several keep is about all of them."""
    assumption = assumption_index(code.contract, code.manifest).get(assumption_id)
    if assumption is None:
        raise ValueError(f"assumption {assumption_id} is not in the contract or the manifest")
    return _checked((assumption_task(assumption, *for_assumption(code, assumption, others), manifest=code.manifest,
                                     contract=code.contract, others=others),))


def about_kind(code: Code, assumption_id: str) -> tuple[CheckTask, ...]:
    """Whether somebody really sees to this, or the component's own code does and it has to be proved."""
    assumption = code.contract.assumption(assumption_id)
    if assumption is None:
        raise ValueError(f"assumption {assumption_id} is not in the contract")
    if not assumption.pinned:
        raise ValueError(f"assumption {assumption_id} does not name the code it is about")
    return _checked((kind_task(assumption, code.contract, *for_assumption(code, assumption)),))


def about_reported_input(code: Code, claim: Claim, proposition: FrozenProposition, assumption_id: str,
                         others: Mapping[str, Code] = {}) -> tuple[CheckTask, ...]:
    """Whether what the finding describes really never happens, as this condition of the contract says."""
    assumption = code.contract.assumption(assumption_id)
    if assumption is None:
        raise ValueError(f"assumption {assumption_id} is not in the contract")
    return _checked((reported_input_task(
        claim, proposition, assumption, code.contract, code.manifest, code.graph,
        *for_reported_input(code, claim, proposition, assumption, others), others=others),))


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
    """``questions_for`` when there is only one contract."""
    return questions_for([Component(code, tuple(propositions), tuple(readings))], claims)[code.contract.contract_id]


def questions_for(components: Iterable[Component], claims: Mapping[str, Claim]) -> dict[str, Questions]:
    """Everything to ask in each contract, by contract ID.

    One question about each statement, two about each assumption that a decision about it would rest on,
    and one about each entry function a failure could start from. The proofs of the facts that a
    statement uses rest on assumptions of their own, so those are asked about too. Functions of another
    contract may keep the same fact, so a contract without statements can get questions as well. A fact
    about an object is not asked about twice, because it has to be proved anyway. A condition that a
    finding disputes gets one more question for each such finding: can what it describes really not happen.
    Where the author of a statement had to name the kinds of failure that the finding reports, another agent
    names them too, from the finding's words alone.

    A harness gets one question, one about limits it leaves out, and one more for each limit, assumption
    and chosen state.
    """
    rows = {row.code.contract.contract_id: row for row in components}
    codes = {name: row.code for name, row in rows.items()}
    asking = {name: _Asking(row, claims) for name, row in rows.items()}
    needed = {name: row.statements() for name, row in asking.items()}
    relied = relied_on(needed, codes)
    for name, row in asking.items():
        others = {other: code for other, code in codes.items() if other != name}
        row.failures()
        row.reported_inputs(others)
        row.assumptions(relied[name], others)
        row.limits_and_harnesses()
    return {name: Questions(tuple(row.tasks), tuple(row.unasked)) for name, row in asking.items()}


class _Asking:
    """The questions of one contract, in the order they are listed."""

    def __init__(self, component: Component, claims: Mapping[str, Claim]) -> None:
        self._component, self._claims = component, claims
        self._reached: dict[str, None] = {}
        self._asked: list[tuple[Claim, FrozenProposition]] = []
        self.tasks: list[Task] = []
        self.unasked: list[Unasked] = []

    def _add(self, kind: CheckSubject, subject: str, build: Callable[[], tuple[Task, ...]],
             claim_id: str | None = None) -> bool:
        try:
            self.tasks.extend(build())
        except ValueError as problem:
            self.unasked.append(Unasked(kind, subject, str(problem)[:2000], claim_id))
            return False
        return True

    def _claim(self, kind: CheckSubject, subject: str, claim_id: str) -> Claim | None:
        claim = self._claims.get(claim_id)
        if claim is None:
            self.unasked.append(Unasked(kind, subject, "its finding is not in the claim set"))
        return claim

    def statements(self) -> tuple[str, ...]:
        """Ask about each statement. Returns the assumptions that those which could be asked about use."""
        kind, needed = CheckSubject.LEAN_STATEMENT, dict[str, None]()
        for row in self._component.propositions:
            claim = self._claim(kind, row.proposition_id, row.claim.id)
            if claim is not None and self._add(
                    kind, row.proposition_id, partial(about_statement, self._component.code, claim, row)):
                needed.update(dict.fromkeys(row.assumption_ids))
                self._reached.update(dict.fromkeys(row.stated_functions))
                self._asked.append((claim, row))
        return tuple(needed)

    def failures(self) -> None:
        """Findings with the same words are asked about once."""
        def new(claim: Claim, row: FrozenProposition) -> tuple[Task, ...]:
            task = FailureTask(FindingWords.of(claim, row.mapping.derived_failure))
            return () if task in self.tasks else (task,)

        for claim, row in self._asked:
            if row.mapping.failure_classes:
                self._add(CheckSubject.FAILURE_CLASS, row.proposition_id, partial(new, claim, row))

    def reported_inputs(self, others: Mapping[str, Code]) -> None:
        """Two statements about one finding can leave out the same input, which is then asked about once."""
        code, known = self._component.code, set[tuple[str, str, str | None, tuple[str, ...]]]()
        for claim, row in self._asked:
            for name in reported_inputs(row, code.contract):
                asked = (claim.claim_id, name, row.mapping.derived_failure, tuple(row.stated_functions))
                if asked in known:
                    continue
                known.add(asked)
                self._add(CheckSubject.REPORTED_INPUT, name, partial(
                    about_reported_input, code, claim, row, name, others), claim.claim_id)

    def assumptions(self, relied: tuple[str, ...], others: Mapping[str, Code]) -> None:
        code = self._component.code
        known = assumption_index(code.contract, code.manifest)
        for name in relied:
            if name not in known or not known[name].searched:
                self._add(CheckSubject.ASSUMPTION, name, partial(about_assumption, code, name, others))
        for row in kinds_to_check(relied, code.contract):
            self._add(CheckSubject.ASSUMPTION_KIND, row.assumption_id, partial(about_kind, code, row.assumption_id))

    def limits_and_harnesses(self) -> None:
        code, kind = self._component.code, CheckSubject.HARNESS
        for name in _entries(code, self._reached):
            self._add(CheckSubject.INPUT_LIMITS, name, partial(about_input_limits, code, name))
        for row in self._component.readings:
            claim = self._claim(kind, row.harness_id, row.claim.id)
            if claim is not None:
                self._add(kind, row.harness_id, partial(about_harness, code, claim, row))
