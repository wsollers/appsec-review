"""What the job did for every claim: each try, its time and its model use.

This document holds the author's reasoning. The job that checks statements must not read it.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, ClassVar

from appsec_review.lean.determination._fields import Document, Fields, unique_by
from appsec_review.lean.determination.identity import Cost, DocumentRef, read_cost, read_ref
from appsec_review.lean.determination.rounds import RoundItem
from appsec_review.lean.determination.vocabulary import PropertyTemplate, UndecidedReason

ROUND_ITEMS_SCHEMA = "appsec-review/lean-freeze-round-items/1"
_LIMIT = 200_000


def printable(text: str, limit: int = 4000) -> str:
    """Tool or model text as a record may hold it: bounded, not empty and without control characters."""
    return "".join(ch if ch.isprintable() or ch in "\n\t" else "?" for ch in text).strip()[:limit] or "no message"


class TryResult(StrEnum):
    """How one model call ended. ``refused`` means that the choice was not allowed.

    After ``tool_failed`` nothing is known about the statement, because the compiler did not finish.
    """

    FROZEN = "frozen"
    NO_PROPERTY = "no_property"
    REFUSED = "refused"
    COMPILE_FAILED = "compile_failed"
    TOOL_FAILED = "tool_failed"
    BAD_ANSWER = "bad_answer"
    MODEL_FAILED = "model_failed"


class Route(StrEnum):
    """How the claim got its record. ``kept`` and ``settled`` need no model call."""

    KEPT = "kept"
    WRITTEN = "written"
    SETTLED = "settled"


@dataclass(frozen=True, slots=True)
class StatementTry:
    """One model call and what became of its answer.

    ``usage_reported`` is false when the provider gave no token counts; the counts are then zero.
    ``refusal`` is why the choice was not allowed. The claim's own reason does not show it when a later try
    is frozen or ends for another reason.
    ``folder`` holds the request, the answer and the Lean source in ``lean_proposition_freeze_tool_io``.
    """

    number: int
    result: TryResult
    refusal: UndecidedReason | None
    explanation: str
    cost: Cost
    usage_reported: bool
    provider: str
    model: str
    template: PropertyTemplate | None
    function_id: str | None
    may_throw: bool | None
    may_abort: bool | None
    statement_sha256: str | None
    folder: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> StatementTry:
        read = Fields(raw, where)
        result = cls(
            read.integer("number", 1), read.enum("result", TryResult),
            read.optional("refusal", lambda name: read.enum(name, UndecidedReason)),
            read.text("explanation", 20_000), read_cost(read), read.boolean("usage_reported"),
            read.text("provider"), read.text("model"),
            read.optional("template", lambda name: read.enum(name, PropertyTemplate)),
            read.optional("function_id", read.identifier), read.optional("may_throw", read.boolean),
            read.optional("may_abort", read.boolean),
            read.optional("statement_sha256", read.sha256), read.text("folder"))
        read.done()
        if (result.refusal is not None) != (result.result is TryResult.REFUSED):
            raise ValueError(f"{where} requires refusal exactly when the choice was refused")
        return result


@dataclass(frozen=True, slots=True)
class ClaimRow:
    """One claim. ``record`` is its frozen statement, or its result when ``undecided_reason`` is set."""

    claim: DocumentRef
    contract_id: str | None
    route: Route
    record: DocumentRef
    undecided_reason: UndecidedReason | None
    explanation: str
    cost: Cost
    tries: tuple[StatementTry, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ClaimRow:
        read = Fields(raw, where)
        result = cls(
            read_ref(read, "claim"), read.optional("contract_id", read.identifier), read.enum("route", Route),
            read_ref(read, "record"),
            read.optional("undecided_reason", lambda name: read.enum(name, UndecidedReason)),
            read.text("explanation", 20_000), read_cost(read), read.items("tries", StatementTry.from_mapping))
        read.done()
        if result.cost.model_calls != len(result.tries):
            raise ValueError(f"{where} counts {result.cost.model_calls} model calls but lists {len(result.tries)}")
        if (result.route is Route.WRITTEN) != bool(result.tries):
            raise ValueError(f"{where} requires tries exactly when a model was asked")
        if result.route is Route.KEPT and result.undecided_reason is not None:
            raise ValueError(f"{where} keeps a statement and is also undecided")
        if result.route is Route.SETTLED and result.undecided_reason is None:
            raise ValueError(f"{where} was settled without a statement or a reason")
        return result


@dataclass(frozen=True, slots=True)
class FreezeRoundItems(Document):
    """``preparation`` is the time spent compiling models, which no single claim caused."""

    SCHEMA: ClassVar[str] = ROUND_ITEMS_SCHEMA

    run_id: str
    claim_set: DocumentRef
    contracts: tuple[DocumentRef, ...]
    models: tuple[DocumentRef, ...]
    previous_rounds: tuple[str, ...]
    preparation: Cost
    items: tuple[RoundItem, ...]
    claims: tuple[ClaimRow, ...]

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> FreezeRoundItems:
        read = Fields(raw, "round_items")
        read.schema(cls.SCHEMA)
        result = cls(
            read.text("run_id"), read_ref(read, "claim_set"), read.items("contracts", DocumentRef.from_mapping),
            read.items("models", DocumentRef.from_mapping), read.scalars("previous_rounds", "identifier"),
            read_cost(read, "preparation"), read.items("items", RoundItem.from_mapping, limit=_LIMIT),
            read.items("claims", ClaimRow.from_mapping, limit=_LIMIT))
        read.done()
        unique_by(result.items, lambda row: (row.kind, row.subject), "round_items.items")
        unique_by(result.claims, lambda row: row.claim.id, "round_items.claims")
        return result
