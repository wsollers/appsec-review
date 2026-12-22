"""The questions one person is asked, built so that nothing in them gives away an outcome.

``build_packet`` takes no results, so it has no outcome to reveal. It also leaves out what the
finding's source said about it: its state there, where it came from, its IDs, and whether an alert
was suppressed. The finding's own words are shown unchanged. A packet quotes findings, so it must
not be committed.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
import hashlib
from typing import Any, ClassVar

from ._fields import Document, Fields, unique_by
from .approvals import ApprovalEntry, ApprovalLedger, HarnessReading
from .claims import Claim, FlowStep, read_flow
from .component import ComponentContract, ExternalAssumption
from .identity import Dependency, SourceLocation
from .model import ModelManifest, assumption_index
from .proposition import FrozenProposition
from .vocabulary import (
    ApprovalDecision,
    ApprovalSubject,
    AuthorKind,
    DependencyKind,
    Guarantor,
    ModelErrorKind,
    PropertyTemplate,
)

APPROVAL_PACKET_SCHEMA = "appsec-review/lean-approval-packet/1"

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


def describe_harness(reading: HarnessReading) -> tuple[str, ...]:
    return (f"The check runs {reading.function} and tests: {reading.checked_property}",
            *(f"Inputs limited to: {row}" for row in reading.input_limits),
            *(f"Assumed: {row}" for row in reading.assumptions))


@dataclass(frozen=True, slots=True)
class AssumptionQuestion:
    """Is this true of the program?"""

    item_id: str
    subject_sha256: str
    assumption_id: str
    statement: str
    guarantor: Guarantor
    guarantor_detail: str
    about: tuple[str, ...]
    source_refs: tuple[str, ...]
    lean_expr: str | None
    origin: AuthorKind

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> AssumptionQuestion:
        read = Fields(raw, where)
        result = cls(read.identifier("item_id"), read.sha256("subject_sha256"), read.identifier("assumption_id"),
                     read.text("statement"), read.enum("guarantor", Guarantor), read.text("guarantor_detail", 500),
                     read.scalars("about", "text"), read.scalars("source_refs", "text", limit=64),
                     read.optional("lean_expr", read.text), read.enum("origin", AuthorKind))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class FindingQuestion:
    """Does this statement say what the finding says?

    ``rationale`` was written before any search for a proof, by whoever ``rationale_by`` names.
    ``history_signal`` is all a lead raised from commits says; its commits are left out because
    they can show that the code was later fixed.
    """

    item_id: str
    subject: ApprovalSubject
    subject_sha256: str
    title: str
    statement: str | None
    history_signal: str | None
    cwe: str | None
    rule_id: str | None
    rule_name: str | None
    locations: tuple[SourceLocation, ...]
    data_flows: tuple[tuple[FlowStep, ...], ...]
    reading: tuple[str, ...]
    assumption_ids: tuple[str, ...]
    rationale: str | None
    rationale_by: AuthorKind | None

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> FindingQuestion:
        read = Fields(raw, where)
        result = cls(
            read.identifier("item_id"), read.enum("subject", ApprovalSubject), read.sha256("subject_sha256"),
            read.text("title", 1000), read.optional("statement", lambda name: read.text(name, 20_000)),
            read.optional("history_signal", read.text), read.optional("cwe", read.cwe),
            read.optional("rule_id", lambda name: read.text(name, 500)),
            read.optional("rule_name", lambda name: read.text(name, 1000)),
            read.items("locations", SourceLocation.from_mapping), read.items("data_flows", read_flow, limit=10_000),
            read.items("reading", lambda item, at: Fields({"line": item}, at).text("line", 10_000), minimum=1),
            read.scalars("assumption_ids", "identifier"), read.optional("rationale", read.text),
            read.optional("rationale_by", lambda name: read.enum(name, AuthorKind)),
        )
        read.done()
        if result.subject is ApprovalSubject.ASSUMPTION:
            raise ValueError(f"{where}.subject must be reading or harness")
        return result


@dataclass(frozen=True, slots=True)
class ApprovalPacket(Document):
    """One person's questions about one component.

    ``not_asked`` counts what was left out because this person answered it already, or because
    someone who did not know the answer settled it. ``unpinned_assumption_ids`` cannot be approved
    until they name the code they are about. ``outcomes_sha256`` fixes the outcomes first.
    """

    SCHEMA: ClassVar[str] = APPROVAL_PACKET_SCHEMA

    packet_id: str
    contract_id: str
    reviewer: str
    nonce: str
    outcomes_sha256: str | None
    assumptions: tuple[AssumptionQuestion, ...]
    findings: tuple[FindingQuestion, ...]
    not_asked: int
    unpinned_assumption_ids: tuple[str, ...]

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> ApprovalPacket:
        read = Fields(raw, "packet")
        read.schema(cls.SCHEMA)
        result = cls(
            read.identifier("packet_id"), read.identifier("contract_id"), read.text("reviewer", 200),
            read.sha256("nonce"), read.optional("outcomes_sha256", read.sha256),
            read.items("assumptions", AssumptionQuestion.from_mapping, limit=100_000),
            read.items("findings", FindingQuestion.from_mapping, limit=100_000), read.integer("not_asked"),
            read.scalars("unpinned_assumption_ids", "identifier"),
        )
        read.done()
        unique_by((*result.assumptions, *result.findings), lambda row: row.item_id, "packet")
        return result

    def answer(self, item_id: str, decision: ApprovalDecision, *, decided_on: str, seconds_spent: int,
               knew_answer: bool, note: str | None = None) -> ApprovalEntry:
        """This person's answer to one question, ready to add to the ledger."""
        for row in self.assumptions:
            if row.item_id == item_id:
                subject, sha256, name = ApprovalSubject.ASSUMPTION, row.subject_sha256, row.assumption_id
                break
        else:
            found = next((row for row in self.findings if row.item_id == item_id), None)
            if found is None:
                raise ValueError(f"packet {self.packet_id} has no question {item_id}")
            subject, sha256, name = found.subject, found.subject_sha256, None
        return ApprovalEntry(subject, sha256, name, decision, self.reviewer, decided_on, seconds_spent,
                             knew_answer, self.identity_sha256, note)


def _assumption_question(row: ExternalAssumption) -> AssumptionQuestion:
    return AssumptionQuestion("", row.content_sha256, row.assumption_id, row.statement, row.guarantor,
                              row.guarantor_detail, tuple(dict.fromkeys(map(_about, row.describes))),
                              row.source_refs, row.lean_expr, row.origin)


def _finding_question(claim: Claim, subject: ApprovalSubject, sha256: str, reading: tuple[str, ...],
                      proposition: FrozenProposition | None = None) -> FindingQuestion:
    alert, mapping = claim.alert, proposition.mapping if proposition else None
    return FindingQuestion(
        "", subject, sha256, claim.title, claim.statement, claim.history.signal if claim.history else None,
        claim.cwe, alert.rule_id if alert else None, alert.rule_name if alert else None, claim.locations,
        alert.data_flows if alert else (), reading, proposition.assumption_ids if proposition else (),
        mapping.rationale if mapping else None, mapping.author_kind if mapping else None)


def build_packet(contract: ComponentContract, manifest: ModelManifest, claims: Iterable[Claim],
                 propositions: Iterable[FrozenProposition], harnesses: Iterable[HarnessReading],
                 ledger: ApprovalLedger, *, reviewer: str, nonce: str,
                 outcomes_sha256: str | None = None) -> ApprovalPacket:
    """Ask about every given proposition and harness, whatever came of it.

    The caller passes all of them, because leaving some out would itself be a hint. The order
    depends only on ``nonce``, a fresh random digest, so the same inputs rebuild the same packet.
    """
    if ledger.ledger_id != contract.contract_id:
        raise ValueError(f"ledger {ledger.ledger_id} is not for contract {contract.contract_id}")
    by_ref = {(row.claim_id, row.content_sha256): row for row in claims}
    known = assumption_index(contract, manifest)
    assumptions: dict[str, AssumptionQuestion] = {}
    findings: dict[str, FindingQuestion] = {}
    unpinned: set[str] = set()

    def claim_of(item: FrozenProposition | HarnessReading, name: str) -> Claim:
        found = by_ref.get((item.claim.id, item.claim.sha256))
        if found is None:
            raise ValueError(f"{name} answers a claim that was not given")
        return found

    for item in propositions:
        scoped = contract.function(item.function_id)
        recorded = {row.sha256 for row in item.depends_on if row.kind is DependencyKind.CONTRACT_FUNCTION}
        if item.contract.id != contract.contract_id or scoped is None or recorded != {scoped.content_sha256}:
            raise ValueError(f"{item.proposition_id} was frozen under a different contract")
        claim = claim_of(item, item.proposition_id)
        for name in item.assumption_ids:
            if name not in known:
                raise ValueError(f"{item.proposition_id} names unknown assumption {name}")
            if not known[name].pinned:
                unpinned.add(name)
            else:
                assumptions[known[name].content_sha256] = _assumption_question(known[name])
        findings[item.reading_sha256] = _finding_question(
            claim, ApprovalSubject.READING, item.reading_sha256, describe_reading(claim, item, contract), item)
    for harness in harnesses:
        findings[harness.content_sha256] = _finding_question(
            claim_of(harness, harness.harness_id), ApprovalSubject.HARNESS, harness.content_sha256,
            describe_harness(harness))

    person = " ".join(reviewer.split()).casefold()

    def asked(subject: ApprovalSubject, sha256: str) -> bool:
        return not (ledger.settled(subject, sha256)
                    or any(row.person == person for row in ledger.standing(subject, sha256)))

    def order(sha256: str) -> str:
        return hashlib.sha256(f"{nonce}:{sha256}".encode()).hexdigest()

    first = [row for key, row in sorted(assumptions.items(), key=lambda pair: order(pair[0]))
             if asked(ApprovalSubject.ASSUMPTION, key)]
    second = [row for key, row in sorted(findings.items(), key=lambda pair: order(pair[0]))
              if asked(row.subject, key)]
    return ApprovalPacket(
        f"{contract.contract_id}-{nonce[:12]}", contract.contract_id, reviewer, nonce, outcomes_sha256,
        tuple(replace(row, item_id=f"assumption-{index}") for index, row in enumerate(first, 1)),
        tuple(replace(row, item_id=f"finding-{index}") for index, row in enumerate(second, 1)),
        len(assumptions) + len(findings) - len(first) - len(second), tuple(sorted(unpinned)))
