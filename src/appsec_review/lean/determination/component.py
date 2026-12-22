"""External assumptions and the reviewable component contract."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import Any, ClassVar

from appsec_review.storage.atomic import canonical_json_sha256

from ._fields import Document, Fields, plain, unique_by
from .identity import Dependency, DocumentRef, SnapshotRef, read_dependencies
from .vocabulary import (
    AssumptionKind,
    AuthorKind,
    DependencyKind,
    FormalRole,
    FunctionRole,
    Guarantor,
    ReviewStatus,
)

COMPONENT_CONTRACT_SCHEMA = "appsec-review/lean-component-contract/1"

# These assumptions are about code outside the function, so that code has to be pinned.
_PINS = {
    AssumptionKind.CALLER_OBLIGATION: frozenset({
        DependencyKind.DIRECT_CALLERS, DependencyKind.TRANSITIVE_CALLERS, DependencyKind.PROGRAM}),
    AssumptionKind.CONCURRENCY: frozenset({DependencyKind.PROGRAM}),
    AssumptionKind.DATA_INVARIANT: frozenset({DependencyKind.PROGRAM}),
    AssumptionKind.LIBRARY_BEHAVIOR: frozenset({DependencyKind.LIBRARY}),
}


@dataclass(frozen=True, slots=True)
class Review:
    """A human decision bound to the exact content it covered."""

    status: ReviewStatus = ReviewStatus.PROPOSED
    reviewer: str | None = None
    reviewed_on: str | None = None
    content_sha256: str | None = None

    @classmethod
    def from_mapping(cls, raw: object, where: str, content_sha256: str) -> Review:
        read = Fields(raw, where)
        result = cls(read.enum("status", ReviewStatus),
                     read.optional("reviewer", lambda name: read.text(name, 200)),
                     read.optional("reviewed_on", lambda name: read.text(name, 32)),
                     read.optional("content_sha256", read.sha256))
        read.done()
        details = (result.reviewer, result.reviewed_on, result.content_sha256)
        if result.status is ReviewStatus.PROPOSED:
            if any(item is not None for item in details):
                raise ValueError(f"{where} is proposed and must not name a reviewer")
        elif None in details:
            raise ValueError(f"{where} is reviewed and requires reviewer, reviewed_on and content_sha256")
        elif result.content_sha256 != content_sha256:
            raise ValueError(f"{where} covers different content; review {content_sha256} instead")
        return result


@dataclass(frozen=True, slots=True)
class ExternalAssumption:
    """Something the model or proof relies on that this component does not establish.

    ``describes`` pins the code the statement is about. It is part of the reviewed content, so a
    change to that code, or to the callers of a caller obligation, voids the review.
    """

    assumption_id: str
    kind: AssumptionKind
    statement: str
    guarantor: Guarantor
    guarantor_detail: str
    formal_role: FormalRole
    lean_expr: str | None
    origin: AuthorKind
    source_refs: tuple[str, ...]
    describes: tuple[Dependency, ...]
    review: Review

    @classmethod
    def from_mapping(cls, raw: object, where: str = "assumption") -> ExternalAssumption:
        read = Fields(raw, where)
        result = cls(
            read.identifier("assumption_id"), read.enum("kind", AssumptionKind),
            read.text("statement"), read.enum("guarantor", Guarantor),
            read.text("guarantor_detail", 500), read.enum("formal_role", FormalRole),
            read.optional("lean_expr", read.text), read.enum("origin", AuthorKind),
            read.scalars("source_refs", "text", limit=64), read_dependencies(read, "describes"), Review(),
        )
        review = Review.from_mapping(read.take("review"), f"{where}.review", result.content_sha256)
        read.done()
        if (result.formal_role is FormalRole.HYPOTHESIS) != (result.lean_expr is not None):
            raise ValueError(f"{where} requires lean_expr exactly when formal_role is hypothesis")
        if review.status is ReviewStatus.REVIEWED and not result.pinned:
            needed = sorted(item.value for item in _PINS.get(result.kind, ()))
            raise ValueError(f"{where} is a reviewed {result.kind.value} and must pin everything it describes"
                             + (f", including one of {needed}" if needed else ""))
        return replace(result, review=review)

    @property
    def pinned(self) -> bool:
        """Whether a change to the code this is about would be noticed.

        A decision that uses an unpinned assumption is never carried over, reviewed or not.
        """
        needed = _PINS.get(self.kind)
        return (bool(self.describes) and all(item.sha256 is not None for item in self.describes)
                and (needed is None or any(item.kind in needed for item in self.describes)))

    @property
    def text_sha256(self) -> str:
        """What the assumption says, independent of the code it was read from."""
        return canonical_json_sha256({
            "assumption_id": self.assumption_id, "kind": self.kind.value, "statement": self.statement,
            "guarantor": self.guarantor.value, "guarantor_detail": self.guarantor_detail,
            "formal_role": self.formal_role.value, "lean_expr": self.lean_expr,
        })

    @property
    def content_sha256(self) -> str:
        """What a reviewer approves: the text for this exact state of the described code."""
        return canonical_json_sha256({"text": self.text_sha256, "describes": plain(self.describes)})


@dataclass(frozen=True, slots=True)
class Precondition:
    """An entry condition. ``assumption_ids`` names who is accountable for it."""

    precondition_id: str
    statement: str
    lean_expr: str | None
    assumption_ids: tuple[str, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> Precondition:
        read = Fields(raw, where)
        result = cls(read.identifier("precondition_id"), read.text("statement"),
                     read.optional("lean_expr", read.text),
                     read.scalars("assumption_ids", "identifier", limit=64, minimum=1))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class ContractFunction:
    function_id: str
    role: FunctionRole
    qualified_name: str
    linkage_name: str | None
    source_path: str
    start_line: int
    end_line: int
    preconditions: tuple[Precondition, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ContractFunction:
        read = Fields(raw, where)
        result = cls(read.identifier("function_id"), read.enum("role", FunctionRole),
                     read.text("qualified_name", 1000), read.optional("linkage_name", read.symbol),
                     read.path("source_path"), read.integer("start_line", 1), read.integer("end_line", 1),
                     read.items("preconditions", Precondition.from_mapping, limit=64))
        read.done()
        if result.end_line < result.start_line:
            raise ValueError(f"{where}.end_line precedes start_line")
        unique_by(result.preconditions, lambda row: row.precondition_id, f"{where}.preconditions")
        return result

    @property
    def content_sha256(self) -> str:
        """The function's contract without positions, so unrelated edits do not invalidate it."""
        return canonical_json_sha256({
            "function_id": self.function_id, "role": self.role.value,
            "qualified_name": self.qualified_name, "linkage_name": self.linkage_name,
            "preconditions": plain(self.preconditions),
        })


@dataclass(frozen=True, slots=True)
class ScopeExclusion:
    subject: str
    reason: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ScopeExclusion:
        read = Fields(raw, where)
        result = cls(read.text("subject", 1000), read.text("reason"))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class ComponentContract(Document):
    """The version-controlled scope and assumptions one generated model is built for."""

    SCHEMA: ClassVar[str] = COMPONENT_CONTRACT_SCHEMA

    contract_id: str
    title: str
    snapshot: SnapshotRef
    build_profile: str
    functions: tuple[ContractFunction, ...]
    assumptions: tuple[ExternalAssumption, ...]
    exclusions: tuple[ScopeExclusion, ...]

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> ComponentContract:
        read = Fields(raw, "contract")
        read.schema(cls.SCHEMA)
        result = cls(
            read.identifier("contract_id"), read.text("title", 300),
            SnapshotRef.from_mapping(read.take("snapshot"), "contract.snapshot"),
            read.identifier("build_profile"),
            read.items("functions", ContractFunction.from_mapping, minimum=1),
            read.items("assumptions", ExternalAssumption.from_mapping),
            read.items("exclusions", ScopeExclusion.from_mapping),
        )
        read.done()
        functions = unique_by(result.functions, lambda row: row.function_id, "contract.functions")
        assumptions = unique_by(result.assumptions, lambda row: row.assumption_id, "contract.assumptions")
        if not any(row.role is FunctionRole.ENTRY for row in functions.values()):
            raise ValueError("contract requires at least one entry function")
        for function in functions.values():
            for condition in function.preconditions:
                unknown = sorted(set(condition.assumption_ids) - assumptions.keys())
                if unknown:
                    raise ValueError(
                        f"contract precondition {condition.precondition_id} names unknown assumptions {unknown}")
        return result

    @property
    def ref(self) -> DocumentRef:
        return DocumentRef.of(self.contract_id, self)

    def function(self, function_id: str) -> ContractFunction | None:
        return next((row for row in self.functions if row.function_id == function_id), None)

    def assumption(self, assumption_id: str) -> ExternalAssumption | None:
        return next((row for row in self.assumptions if row.assumption_id == assumption_id), None)
