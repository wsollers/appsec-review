"""What the jobs did for every fact and every claim, with the time and model use of each step.

These documents are for whoever looks at a run afterwards. No agent of a later round may be shown them,
because they say how earlier searches ended.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from enum import StrEnum
from typing import Any, ClassVar

from appsec_review.lean.determination._fields import Document, Fields, optional_field, unique_by
from appsec_review.lean.determination.checker import Refusal
from appsec_review.lean.determination.identity import Cost, DocumentRef, read_cost, read_ref
from appsec_review.lean.determination.rounds import RoundItem
from appsec_review.lean.determination.vocabulary import ItemKind, Outcome, UndecidedReason

_LIMIT = 200_000


class Route(StrEnum):
    """How a claim got its result.

    ``settled`` ones were undecided before this job started and are copied. ``kept`` ones needed no
    work. For a ``rechecked`` one the old proof was run again. ``removed`` ones have no code any more.
    ``stopped`` ones could not be searched, and the result says why.
    """

    SETTLED = "settled"
    KEPT = "kept"
    RECHECKED = "rechecked"
    REMOVED = "removed"
    SEARCHED = "searched"
    STOPPED = "stopped"


class StepKind(StrEnum):
    SOURCE_SEARCH = "source_search"
    RERUN = "rerun"
    COUNTEREXAMPLE = "counterexample"
    OUTSIDE_ANSWER = "outside_answer"
    SENSITIVITY = "sensitivity"
    PROOF = "proof"


class StepResult(StrEnum):
    """``found`` means the step got what it looked for. ``not_run`` means that a rule made it pointless.

    After ``failed`` nothing is known, because a tool or a model did not finish. ``spent`` means that
    the budget ended first.
    """

    FOUND = "found"
    NOT_FOUND = "not_found"
    NOT_RUN = "not_run"
    SPENT = "spent"
    FAILED = "failed"


class TryResult(StrEnum):
    """How one model call for a proof ended.

    ``accepted`` is the finished proof. ``kept`` lemmas compile and later answers can use them, which is
    no evidence yet. ``gave_up`` means that the agent said it cannot be proved.
    """

    ACCEPTED = "accepted"
    KEPT = "kept"
    ASKED_FOR_LEMMAS = "asked_for_lemmas"
    REFUSED = "refused"
    GAVE_UP = "gave_up"
    BAD_ANSWER = "bad_answer"
    MODEL_FAILED = "model_failed"
    TOOL_FAILED = "tool_failed"


@dataclass(frozen=True, slots=True)
class LeanUse:
    """Use of Lean containers. ``waited_ms`` was spent waiting until one was allowed to start."""

    runs: int = 0
    lean_ms: int = 0
    waited_ms: int = 0

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> LeanUse:
        read = Fields(raw, where)
        result = cls(*(read.integer(name) for name in ("runs", "lean_ms", "waited_ms")))
        read.done()
        return result

    def __add__(self, other: LeanUse) -> LeanUse:
        return LeanUse(self.runs + other.runs, self.lean_ms + other.lean_ms, self.waited_ms + other.waited_ms)


def _read_use(read: Fields) -> LeanUse:
    return LeanUse.from_mapping(read.take("lean"), f"{read.where}.lean")


@dataclass(frozen=True, slots=True)
class ProofTry:
    """One model call and what the checker said about the proof in its answer.

    ``function`` is the module of the model that the lemmas are about. ``compiled_lemmas`` counts those of
    the answer that compile, which can be some of a refused one.
    ``usage_reported`` is false when the provider gave no token counts; the counts are then zero.
    ``cache_tokens`` of the input were read from the provider's cache and ``cache_write_tokens`` were stored
    there. Each is left out when the provider did not say.
    ``folder`` holds the request, the answer and the checker's output in ``lean_determination_tool_io``.
    ``refused_by`` has the models that refused the question, so ``model`` was asked instead of them.
    """

    number: int
    function: str
    result: TryResult
    refusal: Refusal | None
    explanation: str
    proof_source_sha256: str | None
    compiled_lemmas: int
    cost: Cost
    lean: LeanUse
    usage_reported: bool
    provider: str
    model: str
    folder: str
    cache_tokens: int | None = optional_field(None)
    cache_write_tokens: int | None = optional_field(None)
    refused_by: tuple[str, ...] = optional_field(())

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ProofTry:
        read = Fields(raw, where)
        result = cls(
            read.integer("number", 1), read.lean_name("function"), read.enum("result", TryResult),
            read.optional("refusal", lambda name: read.enum(name, Refusal)), read.text("explanation", 20_000),
            read.optional("proof_source_sha256", read.sha256), read.integer("compiled_lemmas"), read_cost(read),
            _read_use(read), read.boolean("usage_reported"), read.text("provider"), read.text("model"), read.text("folder"),
            read.optional("cache_tokens", read.integer), read.optional("cache_write_tokens", read.integer),
            tuple(read.optional("refused_by", lambda name: read.scalars(name, "text")) or ()))
        read.done()
        if (result.refusal is not None) != (result.result is TryResult.REFUSED):
            raise ValueError(f"{where} requires refusal exactly when the checker refused the proof")
        if result.cost.model_calls != 1 and not (result.cost.model_calls and result.refused_by):
            raise ValueError(f"{where} requires one model call, or more when a model refused")
        if result.proof_source_sha256 is None and result.result in (
                TryResult.ACCEPTED, TryResult.KEPT, TryResult.REFUSED):
            raise ValueError(f"{where} was checked and must name the proof")
        return result


@dataclass(frozen=True, slots=True)
class Step:
    """One thing done for a claim or a fact. ``cost`` and ``lean`` include those of ``tries``."""

    kind: StepKind
    result: StepResult
    detail: str
    cost: Cost
    lean: LeanUse
    folder: str | None = None
    tries: tuple[ProofTry, ...] = ()

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> Step:
        read = Fields(raw, where)
        result = cls(
            read.enum("kind", StepKind), read.enum("result", StepResult), read.text("detail", 20_000), read_cost(read),
            _read_use(read), read.optional("folder", read.text), read.items("tries", ProofTry.from_mapping))
        read.done()
        calls = sum(row.cost.model_calls for row in result.tries)
        if result.kind is StepKind.OUTSIDE_ANSWER:
            if result.tries:
                raise ValueError(f"{where} asks the checking agent and cannot list tries of a proof")
        elif result.cost.model_calls != calls:
            raise ValueError(f"{where} counts {result.cost.model_calls} model calls but lists {calls}")
        if result.result is StepResult.NOT_RUN and (result.tries or result.cost.ran):
            raise ValueError(f"{where} did not run and must have no cost")
        return result


def _read_steps(read: Fields, cost: Cost) -> tuple[Step, ...]:
    steps = read.items("steps", Step.from_mapping)
    if cost.model_calls != sum(row.cost.model_calls for row in steps):
        raise ValueError(f"{read.where} counts other model calls than its steps")
    return steps


@dataclass(frozen=True, slots=True)
class ObstacleRow:
    """Something that ruled out a refutation before any proof search, from ``refutation_obstacles``."""

    reason: UndecidedReason
    subject: str | None
    text: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ObstacleRow:
        read = Fields(raw, where)
        result = cls(read.enum("reason", UndecidedReason),
                     read.optional("subject", lambda name: read.text(name, 5000)), read.text("text", 20_000))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class FactRow:
    """One statement about an object. ``proof`` is the record that now stands for it.

    ``problem`` says why that record does not prove the statement, and is null when it does.
    """

    contract_id: str
    statement: DocumentRef
    proof: DocumentRef
    problem: str | None
    item: RoundItem
    lean: LeanUse
    steps: tuple[Step, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> FactRow:
        read = Fields(raw, where)
        item = RoundItem.from_mapping(read.take("item"), f"{where}.item")
        result = cls(read.identifier("contract_id"), read_ref(read, "statement"), read_ref(read, "proof"),
                     read.optional("problem", lambda name: read.text(name, 20_000)), item, _read_use(read),
                     _read_steps(read, item.cost))
        read.done()
        if item.kind is not ItemKind.FACT or item.current != result.proof:
            raise ValueError(f"{where}.item is about another record")
        return result


@dataclass(frozen=True, slots=True)
class ClaimRow:
    """One claim and the result published for it.

    ``contract_id`` is null when no component covers the claim or its statement can't be used.
    ``cost`` is the work of this job. ``item`` repeats the cost of the result, which for a ``settled``
    claim is the work of the job that wrote it.
    """

    contract_id: str | None
    claim: DocumentRef
    route: Route
    outcome: Outcome
    undecided_reason: UndecidedReason | None
    item: RoundItem
    cost: Cost
    lean: LeanUse
    obstacles: tuple[ObstacleRow, ...]
    steps: tuple[Step, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ClaimRow:
        read = Fields(raw, where)
        cost = read_cost(read)
        result = cls(
            read.optional("contract_id", read.identifier), read_ref(read, "claim"), read.enum("route", Route),
            read.enum("outcome", Outcome),
            read.optional("undecided_reason", lambda name: read.enum(name, UndecidedReason)),
            RoundItem.from_mapping(read.take("item"), f"{where}.item"), cost, _read_use(read),
            read.items("obstacles", ObstacleRow.from_mapping, limit=10_000), _read_steps(read, cost))
        read.done()
        if (result.item.kind is not ItemKind.DECISION or result.item.subject != result.claim.id
                or result.item.current is None):
            raise ValueError(f"{where}.item is about another record")
        if (result.outcome is Outcome.UNDECIDED) != (result.undecided_reason is not None):
            raise ValueError(f"{where} requires undecided_reason exactly when the claim is undecided")
        if result.route is Route.SETTLED:
            if result.steps or cost.ran or cost.model_calls:
                raise ValueError(f"{where} was copied and must have no cost here")
        elif cost != result.item.cost:
            raise ValueError(f"{where} and its result have different costs")
        return result


@dataclass(frozen=True, slots=True)
class RoundItems(Document):
    """What both jobs say about a round.

    ``preparation`` is work that no single claim or fact caused, such as compiling the models.
    """

    run_id: str
    claim_set: DocumentRef
    contracts: tuple[DocumentRef, ...]
    models: tuple[DocumentRef, ...]
    previous_rounds: tuple[str, ...]
    settings_sha256: str
    preparation: Cost
    preparation_lean: LeanUse

    @classmethod
    def _read(cls, raw: Mapping[str, Any], rows: str, kind: Any) -> Any:
        read = Fields(raw, "round_items")
        read.schema(cls.SCHEMA)
        result = cls(
            read.text("run_id"), read_ref(read, "claim_set"), read.items("contracts", DocumentRef.from_mapping),
            read.items("models", DocumentRef.from_mapping), read.scalars("previous_rounds", "identifier"),
            read.sha256("settings_sha256"), read_cost(read, "preparation"),
            LeanUse.from_mapping(read.take("preparation_lean"), "round_items.preparation_lean"),
            read.items(rows, kind.from_mapping, limit=_LIMIT))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class FactRoundItems(RoundItems):
    """The facts that claims of this round rest on."""

    SCHEMA: ClassVar[str] = "appsec-review/lean-fact-round-items/1"

    facts: tuple[FactRow, ...]

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> FactRoundItems:
        result = cls._read(raw, "facts", FactRow)
        unique_by(result.facts, lambda row: f"{row.contract_id}:{row.statement.id}", "round_items.facts")
        return result


@dataclass(frozen=True, slots=True)
class DeterminationRoundItems(RoundItems):
    """Every claim of this round, every record of a wrong model or description, and every answer of the
    checking agent about an outside function."""

    SCHEMA: ClassVar[str] = "appsec-review/lean-determination-round-items/1"

    claims: tuple[ClaimRow, ...]
    disagreements: tuple[DocumentRef, ...] = optional_field(())
    contradictions: tuple[DocumentRef, ...] = optional_field(())
    outside_answers: tuple[DocumentRef, ...] = optional_field(())

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> DeterminationRoundItems:
        known = dict(raw)
        found = {name: tuple(DocumentRef.from_mapping(row, f"round_items.{name}") for row in known.pop(name, ()))
                 for name in ("disagreements", "contradictions", "outside_answers")}
        result = replace(cls._read(known, "claims", ClaimRow), **found)
        unique_by(result.claims, lambda row: row.claim.id, "round_items.claims")
        return result
