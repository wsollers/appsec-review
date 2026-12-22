"""What a person has approved, kept apart from everything the pipeline writes.

No pipeline record has a place for an approval, so a job can only propose. Approvals live in an
append-only ledger in the repository, are looked up by the exact content approved, and never
change the decision they are about.

The ledger is a tracked file. This keeps jobs out, because the running stack mounts the checkout
read-only, but it does not stop someone with write access to the checkout from adding an entry.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
import json
from pathlib import Path
import re
from typing import Any, ClassVar

from appsec_review.storage.atomic import canonical_json_sha256

from ._fields import Document, Fields, plain
from .identity import DocumentRef, read_ref
from .proposition import FrozenProposition
from .result import DeterminationResult
from .vocabulary import ApprovalDecision, ApprovalStatus, ApprovalSubject, Outcome

APPROVAL_LEDGER_SCHEMA = "appsec-review/lean-approval-ledger/1"
HARNESS_READING_SCHEMA = "appsec-review/cbmc-harness-reading/1"
LEDGER_DIRECTORY = "data/lean/approvals"

_FILE_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")


@dataclass(frozen=True, slots=True)
class ApprovalEntry:
    """One answer by one person. The ledger is public, so ``note`` must not quote a finding.

    ``knew_answer`` is whether the person already knew if the finding is real or, for an
    assumption, whether any finding that relies on it is.
    """

    subject: ApprovalSubject
    subject_sha256: str
    assumption_id: str | None
    decision: ApprovalDecision
    reviewer: str
    decided_on: str
    seconds_spent: int
    knew_answer: bool
    packet_sha256: str
    note: str | None

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ApprovalEntry:
        read = Fields(raw, where)
        result = cls(read.enum("subject", ApprovalSubject), read.sha256("subject_sha256"),
                     read.optional("assumption_id", read.identifier), read.enum("decision", ApprovalDecision),
                     read.text("reviewer", 200), read.date("decided_on"), read.integer("seconds_spent"),
                     read.boolean("knew_answer"), read.sha256("packet_sha256"),
                     read.optional("note", lambda name: read.text(name, 500)))
        read.done()
        if (result.assumption_id is not None) != (result.subject is ApprovalSubject.ASSUMPTION):
            raise ValueError(f"{where} requires assumption_id exactly for an assumption")
        return result

    @property
    def person(self) -> str:
        return " ".join(self.reviewer.split()).casefold()


@dataclass(frozen=True, slots=True)
class ApprovalLedger(Document):
    """Every answer for one component, oldest first. ``ledger_id`` is the contract's ID."""

    SCHEMA: ClassVar[str] = APPROVAL_LEDGER_SCHEMA

    ledger_id: str
    entries: tuple[ApprovalEntry, ...] = ()

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> ApprovalLedger:
        read = Fields(raw, "ledger")
        read.schema(cls.SCHEMA)
        result = cls(read.identifier("ledger_id"),
                     read.items("entries", ApprovalEntry.from_mapping, limit=1_000_000))
        read.done()
        return result

    def add(self, *entries: ApprovalEntry) -> ApprovalLedger:
        return replace(self, entries=(*self.entries, *entries))

    def standing(self, subject: ApprovalSubject, sha256: str) -> tuple[ApprovalEntry, ...]:
        """Each person's latest answer about exactly this content."""
        latest = {row.person: row for row in self.entries
                  if row.subject is subject and row.subject_sha256 == sha256}
        return tuple(latest.values())

    def status(self, subject: ApprovalSubject, sha256: str, *, unprejudiced: bool = False) -> ApprovalStatus:
        """One standing rejection outweighs any number of approvals.

        ``unprejudiced`` counts only people who did not already know the answer.
        """
        decisions = {row.decision for row in self.standing(subject, sha256)
                     if not (unprejudiced and row.knew_answer)}
        if ApprovalDecision.REJECTED in decisions:
            return ApprovalStatus.REJECTED
        return ApprovalStatus.APPROVED if decisions else ApprovalStatus.PROPOSED

    def settled(self, subject: ApprovalSubject, sha256: str) -> bool:
        """Whether people who did not know the answer already decided it the same way."""
        fair = self.status(subject, sha256, unprejudiced=True)
        return fair is not ApprovalStatus.PROPOSED and fair is self.status(subject, sha256)

    def reopened(self, subject: ApprovalSubject, previous_sha256: str, current_sha256: str) -> bool:
        """Whether a change left something a person had answered without an answer."""
        return (self.status(subject, previous_sha256) is not ApprovalStatus.PROPOSED
                and self.status(subject, current_sha256) is ApprovalStatus.PROPOSED)


def ledger_path(repository_root: Path, contract_id: str) -> Path:
    if not _FILE_NAME_RE.fullmatch(contract_id):
        raise ValueError(f"contract ID {contract_id!r} cannot name an approval ledger")
    return repository_root / LEDGER_DIRECTORY / f"{contract_id}.json"


def load_ledger(repository_root: Path, contract_id: str) -> ApprovalLedger:
    """The ledger for one component, or an empty one.

    There is deliberately no path argument: an approval found anywhere else, such as in the
    output of a job, is not an approval.
    """
    path = ledger_path(repository_root, contract_id)
    if path.is_symlink() or path.resolve() != repository_root.resolve() / LEDGER_DIRECTORY / path.name:
        raise ValueError(f"approval ledger {path.name} must be a plain file in {LEDGER_DIRECTORY}")
    if not path.exists():
        return ApprovalLedger(contract_id)
    ledger = ApprovalLedger.from_mapping(json.loads(path.read_text(encoding="utf-8")))
    if ledger.ledger_id != contract_id:
        raise ValueError(f"approval ledger {path.name} is for {ledger.ledger_id}")
    return ledger


@dataclass(frozen=True, slots=True)
class HarnessReading(Document):
    """What a CBMC run about a claim checked, in words a person can compare with the finding.

    ``input_limits`` includes loop and recursion limits. ``harness_sha256`` covers the harness and
    the options it is run with, ``code_sha256`` the target code compiled into it.
    """

    SCHEMA: ClassVar[str] = HARNESS_READING_SCHEMA

    harness_id: str
    claim: DocumentRef
    function: str
    checked_property: str
    input_limits: tuple[str, ...]
    assumptions: tuple[str, ...]
    harness_sha256: str
    code_sha256: str

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> HarnessReading:
        read = Fields(raw, "harness")
        read.schema(cls.SCHEMA)
        result = cls(read.identifier("harness_id"), read_ref(read, "claim"), read.text("function", 1000),
                     read.text("checked_property"), read.scalars("input_limits", "text", limit=256),
                     read.scalars("assumptions", "text", limit=256), read.sha256("harness_sha256"),
                     read.sha256("code_sha256"))
        read.done()
        return result

    @property
    def content_sha256(self) -> str:
        """What a person approves. The ID and the claim's ID are labels and are left out."""
        return canonical_json_sha256({
            "claim_sha256": self.claim.sha256, "function": self.function,
            "checked_property": self.checked_property, "input_limits": plain(self.input_limits),
            "assumptions": plain(self.assumptions), "harness_sha256": self.harness_sha256,
            "code_sha256": self.code_sha256,
        })


@dataclass(frozen=True, slots=True)
class Subject:
    """One thing that has to be approved, by kind, readable ID and exact content."""

    kind: ApprovalSubject
    id: str
    sha256: str


@dataclass(frozen=True, slots=True)
class Approval:
    """Where everything a decision needs approved stands.

    ``settled`` is false while any answer rests only on people who already knew the answer.
    """

    status: ApprovalStatus
    settled: bool
    waiting: tuple[Subject, ...]
    rejected: tuple[Subject, ...]


def result_subjects(result: DeterminationResult, proposition: FrozenProposition | None) -> tuple[Subject, ...]:
    """What has to be approved before a refutation counts: its assumptions and its reading."""
    if result.proposition != (proposition.ref if proposition else None):
        raise ValueError(f"{result.result_id} was not decided with this proposition")
    if proposition is None:
        return ()
    return (*(Subject(ApprovalSubject.ASSUMPTION, row.assumption_id, row.content_sha256)
              for row in result.assumptions),
            Subject(ApprovalSubject.READING, proposition.proposition_id, proposition.reading_sha256))


def harness_subjects(reading: HarnessReading) -> tuple[Subject, ...]:
    return (Subject(ApprovalSubject.HARNESS, reading.harness_id, reading.content_sha256),)


def approval_of(subjects: tuple[Subject, ...], ledger: ApprovalLedger) -> Approval:
    found = {row: ledger.status(row.kind, row.sha256) for row in subjects}
    waiting = tuple(row for row, status in found.items() if status is ApprovalStatus.PROPOSED)
    rejected = tuple(row for row, status in found.items() if status is ApprovalStatus.REJECTED)
    status = (ApprovalStatus.REJECTED if rejected
              else ApprovalStatus.PROPOSED if waiting or not subjects else ApprovalStatus.APPROVED)
    settled = bool(subjects) and all(ledger.settled(row.kind, row.sha256) for row in subjects)
    return Approval(status, settled, waiting, rejected)


def dismissal_ready(result: DeterminationResult, proposition: FrozenProposition | None,
                    ledger: ApprovalLedger) -> bool:
    """Whether a finding may be treated as removed. The result must already have been accepted."""
    return (result.outcome is Outcome.REFUTED
            and approval_of(result_subjects(result, proposition), ledger).status is ApprovalStatus.APPROVED)


def outcomes_sha256(results: Iterable[DeterminationResult]) -> str:
    """Fixes a set of outcomes before anyone is asked about them, without revealing them."""
    return canonical_json_sha256(sorted((row.result_id, row.identity_sha256) for row in results))
