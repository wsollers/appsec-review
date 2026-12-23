"""What the job did about each question of one component, and what it cost."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, ClassVar

from appsec_review.lean.determination._fields import Document, Fields, optional_field, unique_by
from appsec_review.lean.determination.identity import Agent, Cost, DocumentRef, read_cost, read_ref
from appsec_review.lean.determination.rounds import RoundItem
from appsec_review.lean.determination.vocabulary import CheckSubject

ROUND_ITEMS_SCHEMA = "appsec-review/lean-statement-check-round-items/1"
_LIMIT = 200_000


class QuestionResult(StrEnum):
    """``failed`` was asked but got no readable answer, and ``not_asked`` could not be put."""

    ANSWERED = "answered"
    KEPT = "kept"
    FAILED = "failed"
    NOT_ASKED = "not_asked"


_ASKED = (QuestionResult.ANSWERED, QuestionResult.FAILED)
_BY_DIGEST = (CheckSubject.REPORTED_INPUT, CheckSubject.FAILURE_CLASS)


def item_name(subject: CheckSubject, subject_id: str, subject_sha256: str | None) -> str:
    """What round items and gaps call a question.

    Several can be about one assumption: whether it is true, whether its kind is right, and for each
    finding that disputes it whether the reported input ever arrives. Every question about the words of a
    finding has the same ID, so only the digest tells them apart.
    """
    if subject in _BY_DIGEST and subject_sha256 is not None:
        return f"{subject.value}:{subject_id}:{subject_sha256[:12]}"
    return f"{subject.value}:{subject_id}" if subject in (CheckSubject.ASSUMPTION_KIND, *_BY_DIGEST) else subject_id


def _once(row: QuestionRow) -> str:
    """What may be listed once. Several earlier answers can stand about the words of one finding."""
    name = f"{row.subject.value} {item_name(row.subject, row.subject_id, row.subject_sha256)}"
    return f"{name} {row.check}" if row.subject is CheckSubject.FAILURE_CLASS else name


@dataclass(frozen=True, slots=True)
class QuestionRow:
    """One question. ``request_sha256`` names the request saved in this run, if it was asked.

    ``counted_under`` is set when the same question was already needed elsewhere. It names the
    contract whose round items hold the cost.
    """

    subject: CheckSubject
    subject_id: str
    subject_sha256: str | None
    result: QuestionResult
    request_sha256: str | None
    check: DocumentRef | None
    category: str | None
    problem: str | None
    counted_under: str | None
    cost: Cost

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> QuestionRow:
        read = Fields(raw, where)
        row = cls(
            read.enum("subject", CheckSubject), read.identifier("subject_id"),
            read.optional("subject_sha256", read.sha256), read.enum("result", QuestionResult),
            read.optional("request_sha256", read.sha256), read.optional("check", lambda name: read_ref(read, name)),
            read.optional("category", read.text), read.optional("problem", read.text),
            read.optional("counted_under", read.identifier), read_cost(read))
        read.done()
        answered = row.result in (QuestionResult.ANSWERED, QuestionResult.KEPT)
        if (row.check is not None) != answered or (row.problem is not None) == answered:
            raise ValueError(f"{where} requires either a check or a problem, as its result says")
        if (row.request_sha256 is not None) != (row.result in _ASKED):
            raise ValueError(f"{where} requires a request exactly when the question was asked")
        if (row.subject_sha256 is None) != (row.result is QuestionResult.NOT_ASKED):
            raise ValueError(f"{where} requires the digest of what was asked about")
        if bool(row.cost.model_calls) != (row.result in _ASKED and row.counted_under is None):
            raise ValueError(f"{where} requires model calls exactly when it was asked and is counted here")
        return row


@dataclass(frozen=True, slots=True)
class StatementCheckRoundItems(Document):
    """One component. The questions were asked in a random order made from ``run_id``.

    ``reader`` is the agent that named the failures in the findings, and ``checker`` answered the rest.
    """

    SCHEMA: ClassVar[str] = ROUND_ITEMS_SCHEMA

    run_id: str
    claim_set: DocumentRef
    contract: DocumentRef
    model: DocumentRef
    checker: Agent
    previous_rounds: tuple[str, ...]
    items: tuple[RoundItem, ...]
    questions: tuple[QuestionRow, ...]
    reader: Agent | None = optional_field(None)

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> StatementCheckRoundItems:
        read = Fields(raw, "round_items")
        read.schema(cls.SCHEMA)
        result = cls(
            read.text("run_id"), read_ref(read, "claim_set"), read_ref(read, "contract"), read_ref(read, "model"),
            Agent.from_mapping(read.take("checker"), "round_items.checker"),
            read.scalars("previous_rounds", "identifier"),
            read.items("items", RoundItem.from_mapping, limit=_LIMIT),
            read.items("questions", QuestionRow.from_mapping, limit=_LIMIT),
            read.optional("reader", lambda name: Agent.from_mapping(read.take(name), f"round_items.{name}")))
        read.done()
        unique_by(result.items, lambda row: (row.kind, row.subject), "round_items.items")
        # Several findings can dispute one assumption, and nothing tells their questions apart without a digest.
        unique_by(tuple(row for row in result.questions
                        if row.subject is not CheckSubject.REPORTED_INPUT or row.subject_sha256 is not None),
                  _once, "round_items.questions")
        return result
