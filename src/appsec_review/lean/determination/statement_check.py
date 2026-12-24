"""An independent check that a formal statement says what the finding says.

A second agent, which did not write the statement, answers one question at a time: does this
statement or harness match the finding, does the source support this assumption, does it rule out an
input that the finding describes and a condition leaves out, and does the list of conditions on an
entry function leave out a limit that the source has. Its answer is a model's judgement, recorded
with the agent that gave it. It is never an approval by a person. Without the yes answers it needs,
a finding stays undecided.

A request is built without any result, so it has no outcome to give away. It leaves out what the
finding's source said about it, every ID, and who wrote the statement and why. Requests quote
findings, so they must not be committed.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
import hashlib
import re
from typing import Any, ClassVar

from appsec_review.storage.atomic import canonical_json_sha256

from ._fields import MODEL_LIST_LIMIT, Document, Fields, optional_field, plain, read_lines
from .claims import Claim, FlowStep, read_flow
from .component import ComponentContract, ContractFunction, ExternalAssumption, OutsideInterface, with_limits
from .facts import Modeled
from .finding_words import FindingWords
from .helper_module import with_definitions
from .identity import Agent, Cost, Dependency, DocumentRef, SourceLocation, read_cost, read_ref
from .inventory import CallGraph
from .model import ModelManifest, assumption_index
from .proposition import LONGEST, FrozenProposition
from .render import ALLOCATIONS_SUCCEED, describe, describe_elsewhere, describe_outside
from .result import NativeReproduction, ScriptedAnswer
from .source_lists import SourceList, asks_about_callers, read_source_lists, rules_out_yes, shortfall, yes_counts
from .vocabulary import (
    SHOWN_BY_SOURCE,
    AssumptionKind,
    AuthorKind,
    CheckAnswer,
    CheckSubject,
    DependencyKind,
    FailureClass,
    FormalRole,
    FunctionRole,
    Guarantor,
    HarnessEngine,
    ReproductionLevel,
)

STATEMENT_CHECK_SCHEMA = "appsec-review/statement-check/1"
STATEMENT_CHECK_REQUEST_SCHEMA = "appsec-review/statement-check-request/1"
HARNESS_READING_SCHEMA = "appsec-review/harness-reading/1"

_MATCHES = ("Does the statement say that the reported failure cannot happen, at the reported place, "
            "for every input the finding covers?")
_MATCHES_VERSIONS = (f"{_MATCHES[:-1]}, in each compiled version of the function that the statement covers? Answer no as "
                     "well if the finding can only be about a version that the statement does not cover.")
_SHOWS = "If this test fails, is that the reported failure, at the reported place?"
_ESTABLISHED = "Does the source shown make this condition true in every case it covers?"
_HANDS_ON = ("Look at each direct caller by itself, as if nothing were known about the code that calls it, even where that "
             "code is shown. Does one of them hand on something that its own caller gave it, or that code outside it and "
             "outside what it calls sets, and that this condition depends on, without first making sure that the condition "
             "holds? A check against a member, a global or a computed constant that the caller did not set itself only makes "
             "sure of it if the condition then holds whatever value that has. If `omitted` names callers to read as part of "
             "every function that calls them, do not ask this about such a caller alone. Ask it about each function that "
             "calls it, with the caller's code in place of the call.")
_OUTSIDE = ("Is this condition really about something outside the source shown, and does nothing in "
            "the source shown contradict it?")
_THROUGH_WRAPPER = ("Does the source shown, together with the documented behaviour of what it calls outside "
                    "that source, make this condition true in every case it covers?")
_ELSEWHERE = ("Take one of the functions named in the reading, and a call to the outside code that is made while it runs. Is "
              "the listed memory all that this call changes besides what its arguments lead to? Answer no if it can change or "
              "release anything else that the function can still use, or if something that it starts can change such memory "
              "after it has returned, for example a queue, another thread or a stored callback.")
_ELSEWHERE_KEPT = (f"{_ELSEWHERE} Answer no as well if it changes the listed memory in any other way than through the functions "
                   "that keep the facts, if it can call one of them in a way that their own conditions do not allow, if it can "
                   "use another object of this kind while that object is only half changed, or if the code through which it "
                   "gets there is not part of what the condition is about.")
_NOTHING_LEFT_OUT = ("Do the listed conditions rule out every call that the program, as the source shown builds and "
                     "runs it, can never make? That covers the values of the arguments, the state of the object and "
                     "of global data, the configuration, and the calls that always come before it.")
_POSSIBLE = ("Can the program, as the source shown builds and runs it, really be in this state when the "
             "call starts?")
_NOTHING_ELSE = ("copy, move, change or end what it speaks of, or if, after an ending function and before the condition "
                 "is true again, a function starts that is listed as keeping it true or that relies on it in another "
                 "way. Answer no as well if a wording listed for one function says something else than the condition "
                 "does, or says it of another object.")
_KEPT_BY_THESE = ("Between calls, is this condition always true because of the listed functions alone? Answer no if "
                  f"anything else in the source shown can create, {_NOTHING_ELSE}")
_KEPT_FROM_A_START = ("Between calls, is this condition always true because whoever creates the object makes it true, "
                      "as the text after \"True from the start\" says, and because of the listed functions? Answer no if "
                      f"anything else in the source shown can {_NOTHING_ELSE}")
_NOT_OBJECT_STATE = ("Take the listed facts about objects as given. Does the guarantor alone then make every part of "
                     "the first condition true, by what it passes, by what it prepares for this one call, or by when "
                     "it calls? Answer no if a part is true only because one function of this program stored something "
                     "in an object or a global variable and a later call finds it there, even if the words describe "
                     "that as a duty to call the first function before the second.")
_NEVER_ARRIVES = ("The finding describes inputs or states that this condition leaves out. Does the source shown rule out "
                  "that any of them gets to the function, on every path by which the program, as the source builds and "
                  "runs it, can call it? Answer no if one path can deliver it, such as one that the finding names.")
_DOCUMENTED = ("The finding describes behaviour that this condition leaves out. Does the documentation of what the "
               "condition is about promise the condition, so that this behaviour cannot happen?")
_REAL_ANSWER = "Can this function, as documented, really give this answer when it is called with these arguments?"
_IN_SOURCE = frozenset({AssumptionKind.CALLER_OBLIGATION, AssumptionKind.CONCURRENCY})
_SHARED = frozenset({CheckSubject.ASSUMPTION, CheckSubject.ASSUMPTION_KIND, CheckSubject.INPUT_LIMITS,
                     CheckSubject.OUTSIDE_ANSWER, CheckSubject.FAILURE_CLASS})
_WORST_FIRST = (CheckAnswer.NO, CheckAnswer.CANNOT_TELL, CheckAnswer.YES)
#: What the question about the words of a finding is about, and who wrote them.
FINDING = "finding"
_FINDING_SOURCE = Agent(AuthorKind.DETERMINISTIC, "finding-source")

_ABOUT = {
    DependencyKind.DIRECT_CALLERS: "every direct caller of {}",
    DependencyKind.TRANSITIVE_CALLERS: "everything that can reach {}",
    DependencyKind.PROGRAM: "the whole program",
    DependencyKind.LIBRARY: "the library {}",
    DependencyKind.FUNCTION_CLOSURE: "{} and everything it calls",
}


def _about(row: Dependency) -> str:
    return _ABOUT.get(row.kind, f"the {row.kind.value.replace('_', ' ')} {{}}").format(row.subject)


@dataclass(frozen=True, slots=True)
class HarnessReading(Document):
    """What a harness tests for one claim, and under which limits.

    ``engine`` is a bounded model checker, or ``native`` for a test that runs the compiled code. A
    failing native test can confirm an issue, and a passing one shows nothing. ``function`` is the
    function the harness calls. ``setup`` lists the state, configuration or earlier calls it puts in
    place before that. ``code_sha256`` is the digest of all source the questions are about, which
    includes whatever calls the function.
    """

    SCHEMA: ClassVar[str] = HARNESS_READING_SCHEMA

    harness_id: str
    engine: HarnessEngine
    author: Agent
    claim: DocumentRef
    function: str
    checked_property: str
    input_limits: tuple[str, ...]
    assumptions: tuple[str, ...]
    setup: tuple[str, ...]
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
            read.scalars("setup", "text", limit=256), read.text("source", 200_000),
            read.scalars("options", "argument", unique=False), read.sha256("code_sha256"),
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
        """Everything that has to be true in every case for a pass to mean something.

        A state it sets up is one of them, because no other state was tried. Each is listed by the
        digest its own check answers for.
        """
        return {canonical_json_sha256([self.content_sha256, text]): text
                for text in (*self.input_limits, *self.assumptions, *self.setup)}

    @property
    def setups(self) -> dict[str, str]:
        """Everything it sets up, which has to be possible for a failure to mean something."""
        return {canonical_json_sha256(["setup", self.content_sha256, text]): text for text in self.setup}


def describe_harness(reading: HarnessReading) -> tuple[str, ...]:
    return (f"The check runs {reading.function} and tests: {reading.checked_property}",
            *(f"Inputs limited to: {row}" for row in reading.input_limits),
            *(f"Assumed: {row}" for row in reading.assumptions),
            *(f"Set up before the call: {row}" for row in reading.setup))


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
                     read.optional("lean_expr", read.expression))
        read.done()
        return result

    @classmethod
    def of(cls, row: ExternalAssumption) -> ConditionText:
        return cls(row.statement, row.guarantor, row.guarantor_detail,
                   tuple(dict.fromkeys(map(_about, row.describes))), row.source_refs, row.lean_expr)


# How a line starts that names what a description takes for granted. The agent is told to believe such a line,
# so no text that somebody wrote may contain it.
_GRANTED = "The description takes this for granted"


def _claims_granted(line: str) -> bool:
    return " ".join(_GRANTED.casefold().split()[2:]) in " ".join(line.casefold().split())


@dataclass(frozen=True, slots=True)
class StatementCheckRequest(Document):
    """Everything the checking agent is given, besides its fixed prompt.

    ``reading`` is the statement in words, what the function is called with, or what is assumed about a
    function outside the model, worked out by code from the records. ``formal_text`` is what counts: the
    statement in Lean and every definition it uses that is not part of the models or their support library.
    ``conditions`` are what the statement relies on, the one that is asked about, or for input limits
    all that are listed. ``omitted`` names source that was too large to show. ``lists`` says the same for
    code, which list each missing part belongs to, and is not shown to the agent. ``caller_question`` is
    asked as well when the condition is only about the direct callers.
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
    lists: tuple[SourceList, ...] | None = optional_field(None)
    caller_question: str | None = optional_field(None)

    def __post_init__(self) -> None:
        if self.caller_question is not None and not asks_about_callers(self.subject, self.lists):
            raise ValueError("request.caller_question is only for a condition about the direct callers")
        for line in self.reading:
            start, _, named = line.partition(": ")
            by_code = self.subject is CheckSubject.ASSUMPTION and start.startswith(_GRANTED) and "\n" not in line
            if _claims_granted(line if not by_code else named):
                raise ValueError(f"a text in the question contains {_GRANTED!r}, which only code may write there")

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> StatementCheckRequest:
        read = Fields(raw, "request")
        read.schema(cls.SCHEMA)
        result = cls(
            read.enum("subject", CheckSubject), read.text("question"),
            read.optional("finding", lambda name: FindingText.from_mapping(read.take(name), f"request.{name}")),
            read.optional("formal_text", lambda name: read.text(name, 2 * LONGEST)),
            read.scalars("formal_context", "argument", unique=False),
            read_lines(read, "reading", limit=MODEL_LIST_LIMIT),
            read.items("conditions", ConditionText.from_mapping, limit=MODEL_LIST_LIMIT),
            read.items("excerpts", Excerpt.from_mapping),
            read.scalars("omitted", "text"),
            read.optional("lists", lambda name: read_source_lists(read, name)),
            read.optional("caller_question", read.text),
        )
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class StatementCheck(Document):
    """One answer by one agent about one exact content.

    ``attempt`` counts the statements written for this finding in this code state: it goes up when
    the statement is rewritten and starts again at 1 when the code or the finding changes. Checks of
    an assumption, of the input limits of a function, of an outside function's answer and of the words of
    a finding are shared by findings, so they name no claim and their cost is counted once.

    ``failure_classes`` are the kinds of failure that the words of a finding report. Only that question
    has them, and it has no other answer: ``answer`` says whether any was named.

    ``lists`` says which lists of source the question had and what of each was missing. A yes does not
    count when a function was missing that may change what is asked about, or that can call the
    function. For a condition that is only about the direct callers, ``passes_on`` is the agent's answer
    whether one of them hands on something the condition depends on, and a yes counts only if that is
    ``no``. When a yes does not count, ``answer`` is ``cannot_tell`` and ``said`` keeps what the agent
    answered.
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
    failure_classes: tuple[FailureClass, ...] = optional_field(())
    lists: tuple[SourceList, ...] | None = optional_field(None)
    said: CheckAnswer | None = optional_field(None)
    passes_on: CheckAnswer | None = optional_field(None)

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
            read_cost(read), read.optional("failure_classes", lambda name: read.enums(name, FailureClass)) or (),
            read.optional("lists", lambda name: read_source_lists(read, name)),
            read.optional("said", lambda name: read.enum(name, CheckAnswer)),
            read.optional("passes_on", lambda name: read.enum(name, CheckAnswer)),
        )
        read.done()
        shared = result.subject in _SHARED
        if (result.claim is None) != shared:
            raise ValueError("check requires a claim, except about an assumption, input limits, an outside answer "
                             "or the failures a finding reports")
        if result.subject is not CheckSubject.FAILURE_CLASS:
            if result.failure_classes:
                raise ValueError("check.failure_classes belongs only to the question which failures a finding reports")
        elif result.failure_classes != tuple(sorted(result.failure_classes)):
            raise ValueError("check.failure_classes must be sorted")
        elif result.answer is not _named_any(result.failure_classes):
            raise ValueError("check.answer must be yes when failures are named, and no when none is")
        elif result.lists is not None:
            raise ValueError("check.lists is about shown source, and the question which failures a finding "
                             "reports shows none")
        if result.passes_on is not None and not asks_about_callers(result.subject, result.lists):
            raise ValueError("check.passes_on is only for a condition about the direct callers")
        if result.answer is CheckAnswer.YES:
            if result.lists is not None and rules_out_yes(result.lists):
                raise ValueError("check.answer cannot be yes when source that decides it was missing")
            if result.passes_on not in (None, CheckAnswer.NO):
                raise ValueError("check.answer cannot be yes when a direct caller may hand on what it was given")
        if result.said is not None and (
                result.said is not CheckAnswer.YES or result.answer is not CheckAnswer.CANNOT_TELL
                or result.lists is None or result.counts(result.said)):
            raise ValueError("check.said is only for a yes that does not count because source was missing")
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

    def counts(self, answer: CheckAnswer) -> bool:
        """Whether ``answer`` counts with the source that was shown. Only a yes needs all of it."""
        return answer is not CheckAnswer.YES or yes_counts(self.subject, self.lists, self.passes_on)

    @property
    def shortfall(self) -> int:
        return shortfall(self.subject, self.lists)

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
                 attempt: int = 1, passes_on: CheckAnswer | None = None) -> StatementCheck:
        """The record of an answer. A yes is recorded as ``cannot_tell`` when source that decides it was missing.

        ``passes_on`` is the answer to ``caller_question``, and is left out of the record when that was not asked.
        """
        lists = self.request.lists
        about_callers = passes_on if self.request.caller_question is not None else None
        lowered = answer is CheckAnswer.YES and lists is not None and not yes_counts(self.subject, lists, about_callers)
        identity = canonical_json_sha256([self.subject.value, self.subject_sha256, plain(checker), attempt,
                                          self.request.identity_sha256, response_sha256])
        return StatementCheck.from_mapping(StatementCheck(
            f"check:{identity[:32]}", self.subject, self.subject_id, self.subject_sha256, self.claim, attempt,
            self.author, checker, self.request.identity_sha256, response_sha256,
            CheckAnswer.CANNOT_TELL if lowered else answer, reason, cost, lists=lists,
            said=answer if lowered else None, passes_on=about_callers).to_dict())


def _named_any(classes: tuple[FailureClass, ...]) -> CheckAnswer:
    return CheckAnswer.YES if classes else CheckAnswer.NO


def failure_check(words: FindingWords, reader: Agent, classes: Iterable[FailureClass], reason: str, *,
                  response_sha256: str, cost: Cost) -> StatementCheck:
    """The record of which kinds of failure ``reader`` found in the words of a finding. None is an answer too."""
    named, digest = tuple(sorted(set(classes))), words.identity_sha256
    identity = canonical_json_sha256([CheckSubject.FAILURE_CLASS.value, digest, plain(reader), 1, digest, response_sha256])
    return StatementCheck.from_mapping(StatementCheck(
        f"check:{identity[:32]}", CheckSubject.FAILURE_CLASS, FINDING, digest, None, 1, _FINDING_SOURCE, reader, digest,
        response_sha256, _named_any(named), reason, cost, named).to_dict())


def _same_claim(claim: Claim, item: FrozenProposition | HarnessReading, name: str) -> None:
    if item.claim != claim.ref:
        raise ValueError(f"{name} answers a claim that was not given")


def statement_task(claim: Claim, proposition: FrozenProposition, contract: ComponentContract,
                   manifest: ModelManifest, excerpts: Iterable[Excerpt], omitted: Iterable[str] = (),
                   lists: Iterable[SourceList] = ()) -> CheckTask:
    """Ask whether a frozen statement matches its finding, whatever came of it."""
    name = proposition.proposition_id
    _same_claim(claim, proposition, name)
    recorded = {row.subject: row.sha256 for row in proposition.depends_on
                if row.kind is DependencyKind.CONTRACT_FUNCTION}
    if proposition.contract.id != contract.contract_id or recorded != {
            item: row.content_sha256 for item in proposition.stated_functions if (row := contract.function(item))}:
        raise ValueError(f"{name} was frozen under a different contract")
    if proposition.model == manifest.ref and proposition.reading != describe(
            proposition, claim, contract, manifest).lines:
        raise ValueError(f"{name} has a reading that its parts do not produce")
    known = assumption_index(contract, manifest)
    unknown = sorted(set(proposition.assumption_ids) - known.keys())
    if unknown:
        raise ValueError(f"{name} names unknown assumption {unknown[0]}")
    modeled = manifest.function(proposition.function_id)
    question = _MATCHES if modeled is None or modeled.unit is None else _MATCHES_VERSIONS
    return CheckTask(
        CheckSubject.LEAN_STATEMENT, name, proposition.reading_sha256, proposition.claim,
        proposition.mapping.author, StatementCheckRequest(
            CheckSubject.LEAN_STATEMENT, question, FindingText.of(claim), with_definitions(proposition.statement),
            proposition.statement.imports, proposition.reading,
            tuple(ConditionText.of(known[item]) for item in sorted(proposition.assumption_ids)),
            tuple(excerpts), tuple(omitted), tuple(lists)))


def _duties(fact: ExternalAssumption, contract: ComponentContract) -> dict[str, ExternalAssumption]:
    """What a fact leaves to callers: who creates its object, and what is not part of it."""
    keepers = fact.keepers
    names = {keepers.starts_by, *(row.apart_by for row in keepers.wordings)} if keepers is not None else set()
    return {row.assumption_id: row for row in contract.assumptions if row.assumption_id in names}


def _statements(fact: ExternalAssumption, contract: ComponentContract, others: Mapping[str, Modeled],
                ) -> dict[str, tuple[ExternalAssumption, ComponentContract] | None]:
    """How each other contract that keeps the same fact states it."""
    found: dict[str, tuple[ExternalAssumption, ComponentContract] | None] = {}
    for name in fact.keepers.contracts if fact.keepers is not None else ():
        other = others[name].contract if name in others else None
        said = other.assumption(fact.assumption_id) if other is not None else None
        found[name] = (said, other) if said is not None and other is not None else None
    return found


def _limits(assumption: ExternalAssumption, contract: ComponentContract,
            manifest: ModelManifest | None) -> dict[str, ExternalAssumption]:
    """What the description takes for granted. Those of a library are part of what its row says already."""
    found = {name: contract.assumption(name) or next((
        row for row in (manifest.generated_assumptions if manifest is not None else ()) if row.assumption_id == name), None)
        for name in assumption.limits}
    if missing := sorted(name for name, row in found.items() if row is None):
        raise ValueError(f"asking about {assumption.assumption_id} requires {missing[0]}, which it takes for granted")
    return {name: row for name, row in found.items() if row is not None}


def _called_from_outside(assumption: ExternalAssumption, contract: ComponentContract) -> tuple[str, ...]:
    """For a condition on callers: the functions that something outside the source calls, and what does.

    The code cannot tell this. All of them are named, because each can lead to the function in question."""
    if assumption.kind is not AssumptionKind.CALLER_OBLIGATION:
        return ()
    named = {row.function_id: row.qualified_name for row in contract.functions}
    return tuple(f"Called from outside the source: {', '.join(named.get(item, item) for item in row.calls)}. {row.description}"
                 for row in contract.interfaces if row.calls)


def assumption_sha256(assumption: ExternalAssumption, contract: ComponentContract,
                      others: Mapping[str, Modeled] = {}, manifest: ModelManifest | None = None) -> str:
    """What an answer about an assumption is for: its content, and whatever else the question quotes.

    That is more only for a condition on callers in a contract that says what calls its functions from outside,
    for a fact about an object that names callers' duties or other contracts, for a description outside the
    shared ones that takes something for granted, and for the memory that calls change elsewhere.
    """
    content = _content_sha256(assumption, contract, others, manifest)
    outside = _called_from_outside(assumption, contract)
    return content if not outside else canonical_json_sha256(
        {"subject": CheckSubject.ASSUMPTION.value, "assumption": content, "called_from_outside": sorted(outside)})


def _content_sha256(assumption: ExternalAssumption, contract: ComponentContract, others: Mapping[str, Modeled],
                    manifest: ModelManifest | None) -> str:
    def texts(rows: Mapping[str, ExternalAssumption]) -> dict[str, str]:
        return {name: row.text_sha256 for name, row in rows.items()}

    if assumption.elsewhere:
        if manifest is None:
            raise ValueError(f"asking about {assumption.assumption_id} requires the models of the functions it names")
        # Which bytes ``this_ + 640`` are, and what else such a call could reach, depends on these functions.
        functions = {name: manifest.function(name) for row in assumption.elsewhere for name in (*row.function_ids, *row.runs)}
        kept = {name: contract.assumption(name) for row in assumption.elsewhere for name in row.keeps}
        return canonical_json_sha256({
            "subject": CheckSubject.ASSUMPTION.value, "assumption": assumption.content_sha256,
            "facts": texts({name: row for name, row in kept.items() if row is not None}),
            "functions": {name: row and [row.qualified_name, plain(row.parameters), plain(tuple(
                part for part in row.depends_on if part.kind is DependencyKind.FUNCTION_CLOSURE))]
                          for name, row in functions.items()}})
    if assumption.limits and assumption.library is None:
        return canonical_json_sha256({
            "subject": CheckSubject.ASSUMPTION.value, "assumption": assumption.content_sha256,
            "limits": texts(_limits(assumption, contract, manifest))})
    duties = _duties(assumption, contract)
    if not duties and (assumption.keepers is None or not assumption.keepers.contracts):
        return assumption.content_sha256

    return canonical_json_sha256({
        "subject": CheckSubject.ASSUMPTION.value, "assumption": assumption.content_sha256, "duties": texts(duties),
        "contracts": {name: [said[0].text_sha256, texts(_duties(*said))] if said is not None else None
                      for name, said in _statements(assumption, contract, others).items()}})


def _question(assumption: ExternalAssumption) -> str:
    if assumption.elsewhere:
        return _ELSEWHERE_KEPT if any(row.keeps for row in assumption.elsewhere) else _ELSEWHERE
    if assumption.keepers is not None:
        return _KEPT_BY_THESE if assumption.keepers.starts_by is None else _KEPT_FROM_A_START
    if assumption.kind in _IN_SOURCE:
        return _ESTABLISHED
    wrapped = assumption.kind is AssumptionKind.LIBRARY_BEHAVIOR and any(
        row.kind is DependencyKind.FUNCTION_CLOSURE for row in assumption.describes)
    return _THROUGH_WRAPPER if wrapped else _OUTSIDE


def assumption_task(assumption: ExternalAssumption, excerpts: Iterable[Excerpt], omitted: Iterable[str] = (),
                    lists: Iterable[SourceList] = (), author: Agent | None = None, *, manifest: ModelManifest | None = None,
                    contract: ComponentContract | None = None, others: Mapping[str, Modeled] = {}) -> CheckTask:
    """Ask about one assumption, once for every finding that relies on it.

    A condition the target has to establish must follow from its source. One about a library, the
    toolchain or the environment cannot, so it must only not be contradicted. One that describes a
    function of the target around a library call must follow from that function and the library. For a
    fact about an object, proofs cover the listed functions, so the question is what else could break it.

    With the ``manifest``, an assumption about a function outside the model also gets a reading of its
    formal text, because its author's words may promise less than a statement takes from it. A fact that
    names a caller's duty or other contracts needs its own ``contract``, and ``others`` with the rest. So
    does a description that takes something for granted, which its reader must know is decided apart from it.
    A condition on callers also gets what the contract says about calls from outside the source.

    For a condition that is only about the direct callers, the agent is also asked whether one of them hands
    on what it was given. If one does, the condition rests on code that it does not record.
    """
    if not assumption.pinned:
        raise ValueError(f"assumption {assumption.assumption_id} does not name the code it is about")
    keepers = assumption.keepers
    if contract is None and (assumption.limits or assumption.elsewhere or keepers is not None and (
            keepers.contracts or keepers.starts_by or any(row.apart_by for row in keepers.wordings))):
        raise ValueError(f"asking about {assumption.assumption_id} requires its contract, which states what it names")
    _require_contracts(assumption, others)
    granted = [_granted(row) for row in (_limits(assumption, contract, manifest) if contract is not None else {}).values()]
    said = (*_keepers(assumption, manifest, contract, others),
            *(describe_outside(assumption, manifest, contract) if manifest is not None else ()),
            *(describe_elsewhere(assumption, contract, manifest) if contract is not None and manifest is not None else ()),
            *(_called_from_outside(assumption, contract) if contract is not None else ()))
    if any(map(_claims_granted, said)):
        raise ValueError(f"a text about {assumption.assumption_id} contains {_GRANTED!r}, which only code may write there")
    lists = tuple(lists)
    return CheckTask(
        CheckSubject.ASSUMPTION, assumption.assumption_id,
        assumption.content_sha256 if contract is None else assumption_sha256(assumption, contract, others, manifest), None,
        author or Agent(assumption.origin, "assumption-author"), StatementCheckRequest(
            CheckSubject.ASSUMPTION, _question(assumption), None, None, (), (*granted, *said),
            (ConditionText.of(assumption),), tuple(excerpts), tuple(omitted), lists,
            _HANDS_ON if asks_about_callers(CheckSubject.ASSUMPTION, lists) else None))


def _granted(limit: ExternalAssumption) -> str:
    """How a question names what the description takes for granted, so that nobody has to look for it there."""
    how = ("a search of every program decides whether it holds" if limit.searched
           else "a question of its own decides whether it holds")
    return f"{_GRANTED}, and {how}: {' '.join(limit.statement.split())}"


def _require_contracts(assumption: ExternalAssumption, others: Mapping[str, Modeled]) -> None:
    for name in assumption.keepers.contracts if assumption.keepers is not None else ():
        if name not in others:
            raise ValueError(f"asking about {assumption.assumption_id} requires contract {name}, which keeps it too")


def _keepers(assumption: ExternalAssumption, manifest: ModelManifest | None, contract: ComponentContract | None,
             others: Mapping[str, Modeled]) -> tuple[str, ...]:
    """The functions of every contract that keeps the fact, as one list, and what each says about it."""
    if assumption.keepers is None:
        return ()
    makes, keeps, ends, starts, words = [], [], [], [], []
    parts = [(assumption, contract, manifest)]
    if contract is not None:
        parts += [(*said, others[name].manifest) for name, said in _statements(assumption, contract, others).items()
                  if said is not None]
    for fact, where, model in parts:
        keepers, duties = fact.keepers, _duties(fact, where) if where is not None else {}
        if keepers is None:
            continue

        def named(item: str) -> str:
            row = model.function(item) if model is not None else None
            return row.qualified_name if row else item

        makes += map(named, keepers.established_by)
        keeps += map(named, keepers.kept_by)
        ends += map(named, keepers.ended_by)
        if keepers.starts_by is not None:
            starts.append(f"True from the start: {duties[keepers.starts_by].statement}")
        for row in keepers.wordings:
            text = f"In the words of {named(row.function_id)}: {row.lean_expr}"
            if row.apart_by is not None:
                text += (f". This function does not receive the object: {row.object} stands for any such object, and what "
                         f"the function writes is taken not to be part of it: {duties[row.apart_by].statement}")
            words.append(text)
    return (f"Makes it true: {', '.join(makes) or 'none is listed'}", *starts,
            f"Keeps it true: {', '.join(keeps) or 'none is listed'}",
            f"Ends it: {', '.join(ends) or 'none is listed'}", *words)


def _given(assumption: ExternalAssumption, contract: ComponentContract) -> tuple[ExternalAssumption, ...]:
    """Facts about objects that every function relying on this assumption relies on too, so they are proved."""
    if assumption.formal_role is FormalRole.AMBIENT:
        return ()
    users = [names for row in contract.functions if assumption.assumption_id in (
        names := {item for part in row.required for item in part.assumption_ids})]
    shared = set.intersection(*users) if users else set()
    return tuple(row for row in contract.assumptions if row.internal and row.assumption_id in shared)


def kinds_to_check(assumption_ids: Iterable[str], contract: ComponentContract) -> tuple[ExternalAssumption, ...]:
    """The assumptions whose kind decides whether a refutation may rest on them without a proof.

    Not one that is already treated as a fact about an object, not one that restates what a function
    outside the target does, because its formal text can say nothing else, and not one that a search
    of the programs answers. Nor one that says which memory a call changes elsewhere: it only allows more, and
    what it says about the contents are facts that are proved.
    """
    rows = (contract.assumption(item) for item in sorted(set(assumption_ids)))
    return tuple(row for row in rows if row is not None and not row.internal and not row.searched and not row.elsewhere
                 and not row.assumption_id.startswith("external:"))


def kind_sha256(assumption: ExternalAssumption, contract: ComponentContract) -> str:
    """What an answer about an assumption's kind is for: its content, and the text of the facts taken as given.

    Whether those facts are true is not asked, so a change to the code they describe ends no answer.
    """
    return canonical_json_sha256({
        "subject": CheckSubject.ASSUMPTION_KIND.value, "assumption": assumption.content_sha256,
        "given": {row.assumption_id: row.text_sha256 for row in _given(assumption, contract)}})


def kind_task(assumption: ExternalAssumption, contract: ComponentContract, excerpts: Iterable[Excerpt],
              omitted: Iterable[str] = (), lists: Iterable[SourceList] = (), author: Agent | None = None) -> CheckTask:
    """Ask whether an assumption is really a fact about what an object holds between calls.

    Such a fact has to be proved, so one that is filed as somebody's duty would get a refutation
    accepted that rests on nothing but trust in the component's own code.
    """
    given = _given(assumption, contract)
    return CheckTask(
        CheckSubject.ASSUMPTION_KIND, assumption.assumption_id, kind_sha256(assumption, contract), None,
        author or Agent(assumption.origin, "assumption-author"), StatementCheckRequest(
            CheckSubject.ASSUMPTION_KIND, _NOT_OBJECT_STATE, None, None, (),
            ("The first condition is the one that is asked about.",
             "The other conditions are facts about objects, which are proved separately." if given
             else "No facts about objects are given."),
            tuple(map(ConditionText.of, (assumption, *given))), tuple(excerpts), tuple(omitted), tuple(lists)))


def _reported_input_reading(proposition: FrozenProposition, assumption: ExternalAssumption, contract: ComponentContract,
                            manifest: ModelManifest, graph: CallGraph) -> Iterable[str]:
    keys = {row.key for item in proposition.stated_functions if (row := manifest.function(item)) is not None}
    reaching = keys | set(graph.affected_by(keys))
    scoped = [row for item in proposition.stated_functions if (row := contract.function(item)) is not None]
    for name in dict.fromkeys(row.qualified_name for row in scoped):
        yield f"The function: {name}"
    if proposition.mapping.derived_failure is not None:
        yield f"The finding names no failure. This one was chosen for it: {proposition.mapping.derived_failure}"
    for item in contract.interfaces:
        if any((row := manifest.function(name)) is not None and row.key in reaching for name in item.calls):
            yield f"Called from outside the source: {item.description}"
    used = dict.fromkeys((need.statement, need.lean_expr) for row in scoped for need in row.preconditions
                         if assumption.assumption_id in need.assumption_ids and not need.confirms_only)
    for words, exact in used:
        yield (f"The statement uses the condition as \"{words}\""
               + (f". In the exact notation: {exact}" if exact is not None else "."))
    yield from describe_outside(assumption, manifest)


def reported_input_task(claim: Claim, proposition: FrozenProposition, assumption: ExternalAssumption,
                        contract: ComponentContract, manifest: ModelManifest, graph: CallGraph,
                        excerpts: Iterable[Excerpt], omitted: Iterable[str] = (),
                        lists: Iterable[SourceList] = (), *, others: Mapping[str, Modeled] = {}) -> CheckTask:
    """Ask whether what the finding describes really never happens, as a condition of the contract says.

    ``assumption_task`` asks about the condition alone. This one has the finding, so a path that it
    names gets looked at. Raises ``ValueError`` when an answer could not count, for example because
    nothing is known to call the function. Then no path is left that could deliver the input, and that
    would look like a yes.
    """
    _same_claim(claim, proposition, proposition.proposition_id)
    if assumption.assumption_id not in reported_inputs(proposition, contract):
        raise ValueError(f"{proposition.proposition_id} has no question about {assumption.assumption_id}")
    _require_contracts(assumption, others)
    digest = reported_input_sha256(proposition, assumption, contract, manifest, graph, others)
    if digest is None:
        uncalled = [item for item in proposition.stated_functions
                    if not has_known_caller(item, contract, manifest, graph)]
        raise ValueError(f"nothing is known to call {uncalled[0]}, so what gets to it cannot be told" if uncalled else
                         "not all callers are known, or a change to what the condition is about would go unnoticed")
    documented = assumption.kind is AssumptionKind.LIBRARY_BEHAVIOR
    return CheckTask(
        CheckSubject.REPORTED_INPUT, assumption.assumption_id, digest, proposition.claim,
        proposition.mapping.author, StatementCheckRequest(
            CheckSubject.REPORTED_INPUT, _DOCUMENTED if documented else _NEVER_ARRIVES, FindingText.of(claim), None, (),
            tuple(_reported_input_reading(proposition, assumption, contract, manifest, graph)),
            (ConditionText.of(assumption),), tuple(excerpts), tuple(omitted), tuple(lists)))


def outside_answer_sha256(answer: ScriptedAnswer, graph: CallGraph | None) -> str:
    """The digest that a check of this answer is for.

    If the target defines the function, what it can answer depends on its code, so the digest covers that code
    with everything it calls. A library function is known by its name.
    """
    own = sorted(graph.digest(DependencyKind.FUNCTION_CLOSURE, row.key) for row in graph.inventory.functions
                 if row.linkage_name == answer.symbol and row.in_target) if graph else ()
    return canonical_json_sha256([answer.content_sha256, *own]) if own else answer.content_sha256


def outside_answer_task(answer: ScriptedAnswer, author: Agent, excerpts: Iterable[Excerpt] = (),
                        omitted: Iterable[str] = (), lists: Iterable[SourceList] = (), *,
                        graph: CallGraph | None = None) -> CheckTask:
    """Ask whether an outside function can really give the answer that a stand-in gave in a native run.

    The contract's assumption is not shown, because the answer is known to agree with it. ``graph`` is
    needed for a function that the target may define.
    """
    return CheckTask(
        CheckSubject.OUTSIDE_ANSWER, answer.answer_id, outside_answer_sha256(answer, graph), None, author,
        StatementCheckRequest(
            CheckSubject.OUTSIDE_ANSWER, _REAL_ANSWER, None, None, (),
            (f"The function: {answer.symbol}",
             *(f"Argument {index}: {text}" for index, text in enumerate(answer.arguments, 1)),
             f"The answer: {answer.result}", *(f"It writes: {text}" for text in answer.writes)),
            (), tuple(excerpts), tuple(omitted), tuple(lists)))


def _bare(text: str) -> ConditionText:
    return ConditionText(text, None, None, (), (), None)


def _ways_in(function_id: str, contract: ComponentContract) -> tuple[OutsideInterface, ...]:
    return tuple(row for row in contract.interfaces if function_id in row.calls)


def _listed(scoped: ContractFunction, contract: ComponentContract) -> tuple[ExternalAssumption, ...]:
    """What the contract says about the calls of this function, besides its preconditions."""
    named = contract.always_used.union(*(row.assumption_ids for row in scoped.preconditions))
    listed = with_limits(named, {row.assumption_id: row for row in contract.assumptions})
    return tuple(row for row in contract.assumptions if row.assumption_id in listed)


def input_limits_sha256(function_id: str, contract: ComponentContract, manifest: ModelManifest,
                        graph: CallGraph) -> str | None:
    """What an answer about input limits is for: the function, what calls it, and all that is listed."""
    scoped, row = contract.function(function_id), manifest.function(function_id)
    if scoped is None or row is None or row.key not in graph.rows:
        return None
    callers = graph.digest(DependencyKind.TRANSITIVE_CALLERS, row.key)
    return canonical_json_sha256({
        "subject": CheckSubject.INPUT_LIMITS.value, "function": scoped.content_sha256,
        "assumptions": {item.assumption_id: item.text_sha256 for item in _listed(scoped, contract)},
        "interfaces": [plain(item) for item in _ways_in(function_id, contract)],
        "code": graph.digest(DependencyKind.FUNCTION_CLOSURE, row.key),
        "callers": callers or graph.inventory.ref.sha256,
    })


def has_known_caller(function_id: str, contract: ComponentContract, manifest: ModelManifest,
                     graph: CallGraph) -> bool:
    """Whether the program, or something the contract names outside it, can get to this function.

    A caller that nothing calls does not count, so dead code never looks unlimited.
    """
    row = manifest.function(function_id)
    if row is None or row.key not in graph.rows:
        return False
    starts = {key for key, item in graph.rows.items() if item.linkage_name == "main"}
    starts |= {found.key for item in contract.interfaces for name in item.calls
               if (found := manifest.function(name))}
    return not starts.isdisjoint(graph.affected_by((row.key,)))


def may_rule_out(assumption: ExternalAssumption) -> bool:
    """Whether the source can show that an input which this condition leaves out never arrives.

    It never can for memory running out, whatever kind the contract gives that condition.
    """
    return assumption.kind in SHOWN_BY_SOURCE and (assumption.lean_expr or "").strip() != ALLOCATIONS_SUCCEED


def reported_inputs(proposition: FrozenProposition, contract: ComponentContract) -> tuple[str, ...]:
    """The disputed conditions of the contract for which it is asked whether the reported input ever arrives.

    Any other disputed assumption keeps the finding undecided.
    """
    return tuple(item for item in proposition.disputed_assumption_ids
                 if (row := contract.assumption(item)) is not None and may_rule_out(row))


def reported_input_sha256(proposition: FrozenProposition, assumption: ExternalAssumption, contract: ComponentContract,
                          manifest: ModelManifest, graph: CallGraph,
                          others: Mapping[str, Modeled] = {}) -> str | None:
    """What an answer about a reported input is for: the finding, the condition, and all that can pass the input.

    None when nobody can answer it: not every caller is known, nothing is known to call a function of
    the statement, or a change to what the condition is about would not be noticed.
    """
    if not assumption.pinned:
        return None
    functions = []
    for name in proposition.stated_functions:
        scoped, row = contract.function(name), manifest.function(name)
        if scoped is None or row is None or not has_known_caller(name, contract, manifest, graph):
            return None
        callers = graph.digest(DependencyKind.TRANSITIVE_CALLERS, row.key)
        if callers is None:
            return None
        functions.append({
            "function": name, "code": graph.digest(DependencyKind.FUNCTION_CLOSURE, row.key), "callers": callers,
            "conditions": [[item.statement, item.lean_expr] for item in scoped.preconditions
                           if assumption.assumption_id in item.assumption_ids]})
    return canonical_json_sha256({
        "subject": CheckSubject.REPORTED_INPUT.value, "claim": proposition.claim.sha256,
        "failure": proposition.mapping.derived_failure,
        "assumption": assumption_sha256(assumption, contract, others, manifest),
        "interfaces": [plain(item) for item in contract.interfaces], "functions": functions,
    })


def input_limits_task(function_id: str, contract: ComponentContract, manifest: ModelManifest, graph: CallGraph,
                      excerpts: Iterable[Excerpt], omitted: Iterable[str] = (), lists: Iterable[SourceList] = (),
                      author: Agent | None = None) -> CheckTask:
    """Ask whether the contract leaves out a limit on an entry function, once for every finding.

    Ask before any search. When a limit was left out, a new contract version lists it and is asked
    about again. It is never added because of a counterexample.
    """
    scoped, digest = contract.function(function_id), input_limits_sha256(function_id, contract, manifest, graph)
    if scoped is None or digest is None or scoped.role is not FunctionRole.ENTRY:
        raise ValueError(f"{function_id} is not an entry function of the contract and the model")
    if not has_known_caller(function_id, contract, manifest, graph):
        raise ValueError(f"nothing is known to call {function_id}, so its input limits cannot be told")
    conditions = (*(ConditionText(row.statement, None, None, (), (), row.lean_expr) for row in scoped.preconditions),
                  *map(ConditionText.of, _listed(scoped, contract)))
    return CheckTask(
        CheckSubject.INPUT_LIMITS, function_id, digest, None, author or Agent(AuthorKind.MODEL, "contract-author"),
        StatementCheckRequest(
            CheckSubject.INPUT_LIMITS, _NOTHING_LEFT_OUT, None, None, (),
            (f"The call: {scoped.qualified_name}",
             *(f"Called from outside the source: {row.description}" for row in _ways_in(function_id, contract)),
             *(() if conditions else ("No conditions are listed.",))),
            conditions, tuple(excerpts), tuple(omitted), tuple(lists)))


def start_problem(native: NativeReproduction, contract: ComponentContract) -> str | None:
    """Why a native run does not show that the target can get to its failure, if it does not."""
    if native.level is ReproductionLevel.FUNCTION_HARNESS:
        return "the failure was seen only by calling a function of the target directly"
    if native.level is ReproductionLevel.PROGRAM:
        return None if contract.interface(native.started_at) else (
            f"the run of the program names {native.started_at}, which is not an outside interface of the contract")
    scoped = contract.function(native.started_at)
    return None if scoped and scoped.role is FunctionRole.ENTRY else (
        f"the run started at {native.started_at}, which is not an entry function of the contract")


# The words of ``library_words.py`` that need a valid map. No other name can stand before a parenthesis.
_ON_A_MAP = re.compile(r"\b(?:map|entry)\s*\(")


def map_problem(native: NativeReproduction, contract: ComponentContract) -> str | None:
    """Why a native run may have started with a ``std::map`` that no program can build, if it may.

    A run of the whole program builds its maps itself.
    """
    return None if native.level is ReproductionLevel.PROGRAM else keys_problem(
        native.map_keys_ascending, native.started_at, contract)


def keys_problem(ascending: bool | None, started_at: str, contract: ComponentContract) -> str | None:
    """Why no program may be able to build the maps that a call starts with, if that is so.

    ``map(p, SIZE)`` leaves the order of the keys open, because no access to memory depends on it. Code that looks
    up or inserts then takes a path that it never takes in a real program. ``ascending`` is what the search found
    out about that order. Where it does not know, the conditions of the function say whether there is a map.
    """
    if ascending is not None:
        return None if ascending else (
            "the run started with a std::map whose keys are not in order, and no program can build one")
    scoped = contract.function(started_at)
    named = [row.precondition_id for row in (scoped.preconditions if scoped else ())
             if row.lean_expr is not None and _ON_A_MAP.search(row.lean_expr)]
    return None if not named else (
        f"the run started with a std::map ({', '.join(named)} of {started_at}), and nothing checked that its keys "
        "are in order")


def state_problem(native: NativeReproduction) -> str | None:
    """Why a native run may have started with a library object in a variable that no program has like that, if it may.

    A run of the whole program sets its variables up itself.
    """
    if native.level is ReproductionLevel.PROGRAM:
        return None
    if native.unproven_state is None:
        return "nothing checked the library objects in the variables that the run started with"
    return None if not native.unproven_state else (
        "no program is known to have the library objects that the run started with in its variables "
        f"({'; '.join(native.unproven_state[:3])})")


def _entry(reading: HarnessReading, contract: ComponentContract) -> ContractFunction | None:
    """The entry function a harness calls, when the contract has exactly one by that name."""
    found = [row for row in contract.functions if row.role is FunctionRole.ENTRY
             and reading.function in (row.function_id, row.qualified_name)]
    return found[0] if len(found) == 1 else None


def _harness_ways_in(reading: HarnessReading, contract: ComponentContract | None) -> tuple[OutsideInterface, ...]:
    scoped = _entry(reading, contract) if contract else None
    return _ways_in(scoped.function_id, contract) if scoped and contract else ()


def _harness_limits_sha256(reading: HarnessReading, contract: ComponentContract | None) -> str:
    return canonical_json_sha256({"limits_of": reading.content_sha256,
                                  "interfaces": [plain(row) for row in _harness_ways_in(reading, contract)]})


def harness_tasks(claim: Claim, reading: HarnessReading, excerpts: Iterable[Excerpt], omitted: Iterable[str] = (),
                  lists: Iterable[SourceList] = (), contract: ComponentContract | None = None) -> tuple[CheckTask, ...]:
    """Every question about a harness: does it match its finding, and what does it take for granted.

    A limit, an assumption or one chosen state can hide a failure, so a refutation needs each to be
    true in every case. A limit that is missing, or an impossible state, can invent one, so a
    confirmation needs those answers instead. ``contract`` says what outside the source calls the
    function.
    """
    _same_claim(claim, reading, reading.harness_id)
    shown, left, parts = tuple(excerpts), tuple(omitted), tuple(lists)
    native = reading.engine is HarnessEngine.NATIVE
    listed = tuple(map(_bare, reading.conditions.values()))

    def ask(subject: CheckSubject, name: str, digest: str, question: str, conditions: tuple[ConditionText, ...],
            words: tuple[str, ...] = (), whole: bool = False) -> CheckTask:
        return CheckTask(subject, name, digest, reading.claim, reading.author, StatementCheckRequest(
            subject, question, FindingText.of(claim) if whole else None, reading.source if whole else None,
            reading.options if whole else (), words, conditions, shown, left, parts))

    calls = (f"The call: {reading.function}", *(
        f"Called from outside the source: {row.description}" for row in _harness_ways_in(reading, contract)))
    return (
        ask(CheckSubject.HARNESS, reading.harness_id, reading.content_sha256, _SHOWS if native else _MATCHES, listed,
            describe_harness(reading), whole=True),
        *(ask(CheckSubject.HARNESS_CONDITION, f"{reading.harness_id}:condition-{index}", key, _ESTABLISHED,
              (_bare(row),)) for index, (key, row) in enumerate(reading.conditions.items(), 1) if not native),
        ask(CheckSubject.HARNESS_LIMITS, f"{reading.harness_id}:limits", _harness_limits_sha256(reading, contract),
            _NOTHING_LEFT_OUT, listed, calls),
        *(ask(CheckSubject.HARNESS_SETUP, f"{reading.harness_id}:setup-{index}", key, _POSSIBLE, (_bare(row),))
          for index, (key, row) in enumerate(reading.setups.items(), 1)))


def _all_yes(checks: Mapping[str, StatementCheck], digests: Iterable[str]) -> bool:
    return all((row := checks.get(key)) is not None and row.answer is CheckAnswer.YES for key in digests)


def harness_can_refute(reading: HarnessReading, checks: Mapping[str, StatementCheck]) -> bool:
    """Whether a harness that found no failure meets the same standard as a refutation by proof."""
    return reading.engine is not HarnessEngine.NATIVE and _all_yes(
        checks, (reading.content_sha256, *reading.conditions))


def harness_can_confirm(reading: HarnessReading, checks: Mapping[str, StatementCheck], native: NativeReproduction,
                        contract: ComponentContract, manifest: ModelManifest, graph: CallGraph) -> bool:
    """Whether a failure this harness found meets the same standard as a confirmation by counterexample.

    ``native`` is the run of the compiled code that showed it. A harness that calls an internal
    function needs a second one, for a native run from an entry function or through the program.
    """
    if not native.reproduced or start_problem(native, contract) is not None:
        return False
    needed = [reading.content_sha256, *reading.setups]
    if native.level is ReproductionLevel.COMPONENT_ENTRY:
        scoped = _entry(reading, contract)
        if scoped is None or scoped.function_id != native.started_at or not has_known_caller(
                scoped.function_id, contract, manifest, graph):
            return False
        needed.append(_harness_limits_sha256(reading, contract))
    return _all_yes(checks, needed)


def in_random_order(tasks: Iterable[CheckTask], nonce: str) -> tuple[CheckTask, ...]:
    """Each question once, in an order that depends only on ``nonce`` and says nothing about results."""
    found = {row.subject_sha256: row for row in tasks}
    return tuple(found[key] for key in sorted(
        found, key=lambda key: hashlib.sha256(f"{nonce}:{key}".encode()).hexdigest()))


def checking_agents(checker: Agent, reader: Agent | None = None) -> dict[CheckSubject, Agent]:
    """Whose answers count for each question. ``reader`` names the failures in a finding, ``checker`` answers the rest."""
    agents = {subject: checker for subject in CheckSubject if subject is not CheckSubject.FAILURE_CLASS}
    return agents if reader is None else {**agents, CheckSubject.FAILURE_CLASS: reader}


def _counting(rows: Iterable[StatementCheck], checkers: Mapping[CheckSubject, Agent] | None) -> Iterable[StatementCheck]:
    return rows if checkers is None else (row for row in rows if checkers.get(row.subject) == row.checker)


def _standing_order(row: StatementCheck) -> tuple[int, int]:
    """A no comes first, then the answers with the most source, and of those the worst."""
    sure = row.answer is CheckAnswer.NO or row.subject is CheckSubject.FAILURE_CLASS
    return 0 if sure else row.shortfall, _WORST_FIRST.index(row.answer)


def index_checks(rows: Iterable[StatementCheck],
                 checkers: Mapping[CheckSubject, Agent] | None = None) -> dict[str, StatementCheck]:
    """The answer that stands for each content. Give ``rows`` oldest first.

    The worst answer wins, so asking again until the answer is yes gains nothing. Only a ``cannot_tell``
    that was given while source was missing gives way to an answer with more of it. An answer that does
    not say what was missing does not count, and neither does a yes without the answer about the direct
    callers when that is needed. With ``checkers``, answers by any other agent, model or prompt do not
    count, and neither does an answer to a question that no agent is named for.
    """
    standing: dict[str, StatementCheck] = {}
    for row in _counting(rows, checkers):
        if row.subject is not CheckSubject.FAILURE_CLASS and (row.lists is None or not row.counts(row.answer)):
            continue
        known = standing.get(row.subject_sha256)
        if known is None or _standing_order(row) < _standing_order(known):
            standing[row.subject_sha256] = row
    return standing


def index_failures(rows: Iterable[StatementCheck], checkers: Mapping[CheckSubject, Agent] | None = None,
                   ) -> dict[str, tuple[StatementCheck, ...]]:
    """The answers that stand about the words of each finding, by the digest of the words. Give ``rows`` oldest first.

    An answer that names no failure stands alone. Otherwise all of them stand, and what any of them names
    counts, so asking again can only make a statement harder to accept.
    """
    found: dict[str, dict[str, StatementCheck]] = {}
    for row in _counting(rows, checkers):
        if row.subject is CheckSubject.FAILURE_CLASS:
            found.setdefault(row.subject_sha256, {}).setdefault(row.check_id, row)
    return {digest: tuple([row for row in known.values() if not row.failure_classes][:1] or known.values())
            for digest, known in found.items()}
