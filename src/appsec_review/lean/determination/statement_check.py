"""An independent check that a formal statement says what the finding says.

A second agent, which did not write the statement, answers one question at a time: does this
statement or harness match the finding, and does the source support this assumption. Its answer is
a model's judgement, recorded with the agent that gave it. It is never an approval by a person.
Without the yes answers it needs, a finding stays undecided.

A request is built without any result, so it has no outcome to give away. It leaves out what the
finding's source said about it, every ID, and who wrote the statement and why. Requests quote
findings, so they must not be committed.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
import hashlib
from typing import Any, ClassVar

from appsec_review.storage.atomic import canonical_json_sha256

from ._fields import Document, Fields, plain
from .claims import Claim, FlowStep, read_flow
from .component import ComponentContract, ExternalAssumption
from .identity import Agent, Cost, Dependency, DocumentRef, SourceLocation, read_cost, read_ref
from .model import ModelManifest, assumption_index
from .proposition import FrozenProposition
from .vocabulary import (
    AssumptionKind,
    AuthorKind,
    CheckAnswer,
    CheckSubject,
    DependencyKind,
    Guarantor,
    HarnessEngine,
    ModelErrorKind,
    PropertyTemplate,
)

STATEMENT_CHECK_SCHEMA = "appsec-review/statement-check/1"
STATEMENT_CHECK_REQUEST_SCHEMA = "appsec-review/statement-check-request/1"
HARNESS_READING_SCHEMA = "appsec-review/harness-reading/1"

_MATCHES = ("Does the statement say that the reported failure cannot happen, at the reported place, "
            "for every input the finding covers?")
_ESTABLISHED = "Does the source shown make this condition true in every case it covers?"
_OUTSIDE = ("Is this condition really about something outside the source shown, and does nothing in "
            "the source shown contradict it?")
_IN_SOURCE = frozenset({AssumptionKind.CALLER_OBLIGATION, AssumptionKind.DATA_INVARIANT,
                        AssumptionKind.CONCURRENCY})
_WORST_FIRST = (CheckAnswer.NO, CheckAnswer.CANNOT_TELL, CheckAnswer.YES)

_FAULTS = {
    ModelErrorKind.OUT_OF_BOUNDS_READ: "reading outside an object",
    ModelErrorKind.OUT_OF_BOUNDS_WRITE: "writing outside an object",
    ModelErrorKind.NULL_DEREFERENCE: "using a null pointer",
    ModelErrorKind.DANGLING_POINTER: "using memory that was already released",
    ModelErrorKind.INVALID_FREE: "releasing memory that must not be released",
    ModelErrorKind.UNINITIALIZED_READ: "reading memory that was never written",
    ModelErrorKind.MISALIGNED_ACCESS: "a misaligned memory access",
    ModelErrorKind.SIGNED_OVERFLOW: "signed integer overflow",
    ModelErrorKind.DIVISION_BY_ZERO: "dividing by zero",
    ModelErrorKind.INVALID_SHIFT: "shifting by an invalid amount",
    ModelErrorKind.INVALID_CONVERSION: "a conversion that does not fit the target type",
    ModelErrorKind.INVALID_POINTER_ARITHMETIC: "moving a pointer outside its object",
    ModelErrorKind.UNREACHABLE_EXECUTED: "reaching code declared unreachable",
    ModelErrorKind.CALLEE_PRECONDITION: "calling a function outside the conditions it needs",
}
_ABOUT = {
    DependencyKind.DIRECT_CALLERS: "every direct caller of {}",
    DependencyKind.TRANSITIVE_CALLERS: "everything that can reach {}",
    DependencyKind.PROGRAM: "the whole program",
    DependencyKind.LIBRARY: "the library {}",
    DependencyKind.FUNCTION_CLOSURE: "{} and everything it calls",
}


def _about(row: Dependency) -> str:
    return _ABOUT.get(row.kind, f"the {row.kind.value.replace('_', ' ')} {{}}").format(row.subject)


def describe_reading(claim: Claim, proposition: FrozenProposition, contract: ComponentContract) -> tuple[str, ...]:
    """The frozen statement in plain sentences, worked out from its parts and never by a model."""
    scoped, said = contract.function(proposition.function_id), proposition.property
    if scoped is None:
        raise ValueError(f"{proposition.function_id} is not in the contract")
    callees = len(proposition.model_functions) - 1
    code = scoped.qualified_name + (f" and the {callees} modeled functions it calls" if callees > 1
                                    else " and the one modeled function it calls" if callees else "")
    also = {
        PropertyTemplate.NO_UNDEFINED_BEHAVIOR: "",
        PropertyTemplate.POSTCONDITION: f" Afterwards this holds: {said.ensures}.",
        PropertyTemplate.GUARDED_EFFECT: f" This happens: {said.effect}, only when this holds: {said.guard}.",
        PropertyTemplate.BOUNDED_OUTPUT: f" This amount: {said.measure}, is never more than: {said.bound}.",
    }[said.template]
    faults = " or ".join(_FAULTS[row] for row in proposition.claimed_error_kinds)
    if said.template is PropertyTemplate.NO_UNDEFINED_BEHAVIOR:
        failure = faults or "any undefined behaviour"
    else:
        failure = "that last condition not holding" + (f", or {faults}" if faults else "")
    known = {row.assumption_id: row.statement for row in contract.assumptions}
    lines = [f"The statement: for every allowed input, {code} finishes without undefined behaviour.{also}",
             f"The finding is taken to claim: {failure}."]
    if proposition.mapping.derived_failure is not None:
        lines.append("The finding names no specific failure. This one was chosen for it: "
                     + proposition.mapping.derived_failure)
    if not scoped.preconditions:
        lines.append("Allowed inputs: all of them.")
    lines.extend(f"Allowed inputs only: {row.statement}" for row in scoped.preconditions)
    lines.extend(f"The finding disputes this assumption: {known.get(item, item)}"
                 for item in proposition.disputed_assumption_ids)
    return tuple(lines)


def _lines(read: Fields, name: str, minimum: int = 0) -> tuple[str, ...]:
    return read.items(name, lambda item, at: Fields({"line": item}, at).text("line", 10_000), minimum=minimum)


@dataclass(frozen=True, slots=True)
class HarnessReading(Document):
    """What a bounded model checker's harness tests for one claim, and under which limits."""

    SCHEMA: ClassVar[str] = HARNESS_READING_SCHEMA

    harness_id: str
    engine: HarnessEngine
    author: Agent
    claim: DocumentRef
    function: str
    checked_property: str
    input_limits: tuple[str, ...]
    assumptions: tuple[str, ...]
    source: str
    options: tuple[str, ...]
    code_sha256: str

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> HarnessReading:
        read = Fields(raw, "harness")
        read.schema(cls.SCHEMA)
        result = cls(
            read.identifier("harness_id"), read.enum("engine", HarnessEngine),
            Agent.from_mapping(read.take("author"), "harness.author"), read_ref(read, "claim"),
            read.text("function", 1000), read.text("checked_property"),
            read.scalars("input_limits", "text", limit=256), read.scalars("assumptions", "text", limit=256),
            read.text("source", 200_000), read.scalars("options", "argument", unique=False),
            read.sha256("code_sha256"),
        )
        read.done()
        if not result.author.known:
            raise ValueError("harness.author must name the model that wrote it")
        return result

    @property
    def content_sha256(self) -> str:
        """What a check answers for: this harness, for this claim, on exactly this code."""
        content = {name: value for name, value in self.to_dict().items()
                   if name not in ("harness_id", "author", "claim")}
        return canonical_json_sha256({"claim_sha256": self.claim.sha256, **content})

    @property
    def conditions(self) -> dict[str, str]:
        """Every limit and assumption, by the digest its own check answers for."""
        return {canonical_json_sha256([self.content_sha256, text]): text
                for text in (*self.input_limits, *self.assumptions)}


def describe_harness(reading: HarnessReading) -> tuple[str, ...]:
    return (f"The check runs {reading.function} and tests: {reading.checked_property}",
            *(f"Inputs limited to: {row}" for row in reading.input_limits),
            *(f"Assumed: {row}" for row in reading.assumptions))


@dataclass(frozen=True, slots=True)
class Excerpt:
    """Source lines as they are in the snapshot."""

    path: str
    start_line: int
    end_line: int
    text: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> Excerpt:
        read = Fields(raw, where)
        result = cls(read.path("path"), read.integer("start_line", 1), read.integer("end_line", 1),
                     read.text("text", 200_000))
        read.done()
        if result.end_line < result.start_line:
            raise ValueError(f"{where} ends before it starts")
        return result


@dataclass(frozen=True, slots=True)
class FindingText:
    """The finding in its own words.

    A lead raised from commits shows only its signal. Its commits are left out because they can
    show that the code was later fixed.
    """

    title: str
    statement: str | None
    history_signal: str | None
    cwe: str | None
    rule_id: str | None
    rule_name: str | None
    locations: tuple[SourceLocation, ...]
    data_flows: tuple[tuple[FlowStep, ...], ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> FindingText:
        read = Fields(raw, where)
        result = cls(
            read.text("title", 1000), read.optional("statement", lambda name: read.text(name, 20_000)),
            read.optional("history_signal", read.text), read.optional("cwe", read.cwe),
            read.optional("rule_id", lambda name: read.text(name, 500)),
            read.optional("rule_name", lambda name: read.text(name, 1000)),
            read.items("locations", SourceLocation.from_mapping), read.items("data_flows", read_flow, limit=10_000),
        )
        read.done()
        return result

    @classmethod
    def of(cls, claim: Claim) -> FindingText:
        alert = claim.alert
        return cls(claim.title, claim.statement, claim.history.signal if claim.history else None, claim.cwe,
                   alert.rule_id if alert else None, alert.rule_name if alert else None, claim.locations,
                   alert.data_flows if alert else ())


@dataclass(frozen=True, slots=True)
class ConditionText:
    """Something the statement relies on. ``about`` names the code or program it describes."""

    statement: str
    guarantor: Guarantor | None
    guarantor_detail: str | None
    about: tuple[str, ...]
    source_refs: tuple[str, ...]
    lean_expr: str | None

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ConditionText:
        read = Fields(raw, where)
        result = cls(read.text("statement"), read.optional("guarantor", lambda name: read.enum(name, Guarantor)),
                     read.optional("guarantor_detail", lambda name: read.text(name, 500)),
                     read.scalars("about", "text"), read.scalars("source_refs", "text", limit=64),
                     read.optional("lean_expr", read.text))
        read.done()
        return result

    @classmethod
    def of(cls, row: ExternalAssumption) -> ConditionText:
        return cls(row.statement, row.guarantor, row.guarantor_detail,
                   tuple(dict.fromkeys(map(_about, row.describes))), row.source_refs, row.lean_expr)


@dataclass(frozen=True, slots=True)
class StatementCheckRequest(Document):
    """Everything the checking agent is given, besides its fixed prompt.

    ``reading`` is a summary worked out from the parts of the statement. It may be wrong, so the
    agent has to read ``formal_text``. ``conditions`` are what the statement relies on, or the one
    that is asked about. ``omitted`` names source that was too large to show.
    """

    SCHEMA: ClassVar[str] = STATEMENT_CHECK_REQUEST_SCHEMA

    subject: CheckSubject
    question: str
    finding: FindingText | None
    formal_text: str | None
    formal_context: tuple[str, ...]
    reading: tuple[str, ...]
    conditions: tuple[ConditionText, ...]
    excerpts: tuple[Excerpt, ...]
    omitted: tuple[str, ...]

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> StatementCheckRequest:
        read = Fields(raw, "request")
        read.schema(cls.SCHEMA)
        result = cls(
            read.enum("subject", CheckSubject), read.text("question"),
            read.optional("finding", lambda name: FindingText.from_mapping(read.take(name), f"request.{name}")),
            read.optional("formal_text", lambda name: read.text(name, 200_000)),
            read.scalars("formal_context", "argument", unique=False), _lines(read, "reading"),
            read.items("conditions", ConditionText.from_mapping), read.items("excerpts", Excerpt.from_mapping),
            read.scalars("omitted", "text"),
        )
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class StatementCheck(Document):
    """One answer by one agent about one exact content.

    ``attempt`` counts the statements written for this finding in this code state: it goes up when
    the statement is rewritten and starts again at 1 when the code or the finding changes. An
    assumption is shared by findings, so it names no claim and its cost is counted once.
    """

    SCHEMA: ClassVar[str] = STATEMENT_CHECK_SCHEMA

    check_id: str
    subject: CheckSubject
    subject_id: str
    subject_sha256: str
    claim: DocumentRef | None
    attempt: int
    author: Agent
    checker: Agent
    request_sha256: str
    response_sha256: str
    answer: CheckAnswer
    reason: str
    cost: Cost

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> StatementCheck:
        read = Fields(raw, "check")
        read.schema(cls.SCHEMA)
        result = cls(
            read.identifier("check_id"), read.enum("subject", CheckSubject), read.text("subject_id"),
            read.sha256("subject_sha256"), read.optional("claim", lambda name: read_ref(read, name)),
            read.integer("attempt", 1), Agent.from_mapping(read.take("author"), "check.author"),
            Agent.from_mapping(read.take("checker"), "check.checker"), read.sha256("request_sha256"),
            read.sha256("response_sha256"), read.enum("answer", CheckAnswer), read.text("reason", 20_000),
            read_cost(read),
        )
        read.done()
        shared = result.subject is CheckSubject.ASSUMPTION
        if (result.claim is None) != shared:
            raise ValueError("check requires a claim exactly when its subject is not an assumption")
        if result.checker.kind is not AuthorKind.MODEL or not result.checker.known:
            raise ValueError("check.checker must be a named model; this record is never a person's approval")
        if result.author.name == result.checker.name:
            raise ValueError("check.checker must not be the agent that wrote what it checks")
        if not (result.author.known or shared):
            raise ValueError("check.author must name the model that wrote it")
        if not result.cost.model_calls:
            raise ValueError("check must record the model call that answered it")
        return result

    @property
    def same_model(self) -> bool:
        """Whether one model wrote and checked this, so both may share a mistake."""
        return self.author.model is not None and (self.author.provider, self.author.model) == (
            self.checker.provider, self.checker.model)

    @property
    def ref(self) -> DocumentRef:
        return DocumentRef.of(self.check_id, self)


@dataclass(frozen=True, slots=True)
class CheckTask:
    """One question to ask. Only ``request`` may be shown to the checking agent."""

    subject: CheckSubject
    subject_id: str
    subject_sha256: str
    claim: DocumentRef | None
    author: Agent
    request: StatementCheckRequest

    def answered(self, checker: Agent, answer: CheckAnswer, reason: str, *, response_sha256: str, cost: Cost,
                 attempt: int = 1) -> StatementCheck:
        identity = canonical_json_sha256([self.subject.value, self.subject_sha256, plain(checker), attempt,
                                          self.request.identity_sha256, response_sha256])
        return StatementCheck.from_mapping(StatementCheck(
            f"check:{identity[:32]}", self.subject, self.subject_id, self.subject_sha256, self.claim, attempt,
            self.author, checker, self.request.identity_sha256, response_sha256, answer, reason, cost).to_dict())


def _same_claim(claim: Claim, item: FrozenProposition | HarnessReading, name: str) -> None:
    if item.claim != claim.ref:
        raise ValueError(f"{name} answers a claim that was not given")


def statement_task(claim: Claim, proposition: FrozenProposition, contract: ComponentContract,
                   manifest: ModelManifest, excerpts: Iterable[Excerpt], omitted: Iterable[str] = ()) -> CheckTask:
    """Ask whether a frozen statement matches its finding, whatever came of it."""
    name, scoped = proposition.proposition_id, contract.function(proposition.function_id)
    _same_claim(claim, proposition, name)
    recorded = {row.sha256 for row in proposition.depends_on if row.kind is DependencyKind.CONTRACT_FUNCTION}
    if proposition.contract.id != contract.contract_id or scoped is None or recorded != {scoped.content_sha256}:
        raise ValueError(f"{name} was frozen under a different contract")
    known = assumption_index(contract, manifest)
    unknown = sorted(set(proposition.assumption_ids) - known.keys())
    if unknown:
        raise ValueError(f"{name} names unknown assumption {unknown[0]}")
    return CheckTask(
        CheckSubject.LEAN_STATEMENT, name, proposition.reading_sha256, proposition.claim,
        proposition.mapping.author, StatementCheckRequest(
            CheckSubject.LEAN_STATEMENT, _MATCHES, FindingText.of(claim), proposition.statement.source,
            proposition.statement.imports, describe_reading(claim, proposition, contract),
            tuple(ConditionText.of(known[item]) for item in sorted(proposition.assumption_ids)),
            tuple(excerpts), tuple(omitted)))


def assumption_task(assumption: ExternalAssumption, excerpts: Iterable[Excerpt], omitted: Iterable[str] = (),
                    author: Agent | None = None) -> CheckTask:
    """Ask about one assumption, once for every finding that relies on it.

    A condition the target has to establish must follow from its source. One about a library, the
    toolchain or the environment cannot, so it must only not be contradicted.
    """
    if not assumption.pinned:
        raise ValueError(f"assumption {assumption.assumption_id} does not name the code it is about")
    return CheckTask(
        CheckSubject.ASSUMPTION, assumption.assumption_id, assumption.content_sha256, None,
        author or Agent(assumption.origin, "assumption-author"), StatementCheckRequest(
            CheckSubject.ASSUMPTION, _ESTABLISHED if assumption.kind in _IN_SOURCE else _OUTSIDE, None, None, (), (),
            (ConditionText.of(assumption),), tuple(excerpts), tuple(omitted)))


def _bare(text: str) -> ConditionText:
    return ConditionText(text, None, None, (), (), None)


def harness_tasks(claim: Claim, reading: HarnessReading, excerpts: Iterable[Excerpt],
                  omitted: Iterable[str] = ()) -> tuple[CheckTask, ...]:
    """Ask whether a harness matches its finding, then about each limit and assumption it adds."""
    _same_claim(claim, reading, reading.harness_id)
    shown, left, conditions = tuple(excerpts), tuple(omitted), reading.conditions
    whole = CheckTask(
        CheckSubject.HARNESS, reading.harness_id, reading.content_sha256, reading.claim, reading.author,
        StatementCheckRequest(CheckSubject.HARNESS, _MATCHES, FindingText.of(claim), reading.source, reading.options,
                              describe_harness(reading), tuple(map(_bare, conditions.values())), shown, left))
    return (whole, *(CheckTask(
        CheckSubject.HARNESS_CONDITION, f"{reading.harness_id}:condition-{index}", key, reading.claim, reading.author,
        StatementCheckRequest(CheckSubject.HARNESS_CONDITION, _ESTABLISHED, None, None, (), (), (_bare(text),),
                              shown, left))
        for index, (key, text) in enumerate(conditions.items(), 1)))


def harness_accepted(reading: HarnessReading, checks: Mapping[str, StatementCheck]) -> bool:
    """Whether a harness result meets the same standard as a refutation by proof."""
    return all((row := checks.get(key)) is not None and row.answer is CheckAnswer.YES
               for key in (reading.content_sha256, *reading.conditions))


def in_random_order(tasks: Iterable[CheckTask], nonce: str) -> tuple[CheckTask, ...]:
    """Each question once, in an order that depends only on ``nonce`` and says nothing about results."""
    found = {row.subject_sha256: row for row in tasks}
    return tuple(found[key] for key in sorted(
        found, key=lambda key: hashlib.sha256(f"{nonce}:{key}".encode()).hexdigest()))


def index_checks(rows: Iterable[StatementCheck], checker: Agent | None = None) -> dict[str, StatementCheck]:
    """The answer that stands for each content. Give ``rows`` oldest first.

    The worst answer wins, so asking again until the answer is yes gains nothing. With ``checker``,
    answers by any other agent, model or prompt do not count.
    """
    standing: dict[str, StatementCheck] = {}
    for row in rows:
        if checker is not None and row.checker != checker:
            continue
        known = standing.get(row.subject_sha256)
        if known is None or _WORST_FIRST.index(row.answer) < _WORST_FIRST.index(known.answer):
            standing[row.subject_sha256] = row
    return standing
