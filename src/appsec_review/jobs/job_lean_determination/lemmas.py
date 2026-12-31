"""The lemmas that the job for facts proved on its way, handed over to the job that decides claims.

They are a head start and no evidence: a proof that uses them is checked with their text like any other.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, ClassVar

from appsec_review.lean.asking import printable
from appsec_review.lean.determination._fields import Document, Fields
from appsec_review.lean.determination.identity import DocumentRef, read_ref

from .inputs import Ground
from .pieces import Draft, Lemma, Shelf, assemble


def _lean(read: Fields, name: str) -> str:
    """Lean text as it was compiled, whatever characters it has."""
    value = read.take(name)
    if not isinstance(value, str) or not value.strip():
        raise read.fail(name, "must be Lean text")
    return value


def _lemma(raw: object, where: str) -> Lemma:
    read = Fields(raw, where)
    result = Lemma(_lean(read, "name"), _lean(read, "statement"), _lean(read, "proof"), read.boolean("offered"))
    read.done()
    return result


@dataclass(frozen=True, slots=True)
class LemmaPiece:
    """One module of lemmas about ``functions``, which are modules of the model."""

    name: str
    functions: tuple[str, ...]
    definitions: str | None
    lemmas: tuple[Lemma, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> LemmaPiece:
        read = Fields(raw, where)
        result = cls(read.lean_name("name"), read.scalars("functions", "lean_name", minimum=1),
                     read.optional("definitions", lambda name: _lean(read, name)), read.items("lemmas", _lemma))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class ClosedFunction:
    """A function about which nothing could be proved with all tries."""

    function: str
    reason: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ClosedFunction:
        read = Fields(raw, where)
        result = cls(read.lean_name("function"), read.text("reason", 20_000))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class FactLemmas(Document):
    """Compiled lemmas about the model of one component, in an order in which each only uses earlier ones."""

    SCHEMA: ClassVar[str] = "appsec-review/lean-fact-lemmas/1"

    contract_id: str
    model: DocumentRef
    library_sha256: str
    pieces: tuple[LemmaPiece, ...]
    closed: tuple[ClosedFunction, ...]

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> FactLemmas:
        read = Fields(raw, "fact_lemmas")
        read.schema(cls.SCHEMA)
        result = cls(read.identifier("contract_id"), read_ref(read, "model"), read.sha256("library_sha256"),
                     read.items("pieces", LemmaPiece.from_mapping, limit=100_000),
                     read.items("closed", ClosedFunction.from_mapping, limit=100_000))
        read.done()
        return result

    @classmethod
    def of(cls, ground: Ground, shelf: Shelf) -> FactLemmas:
        return cls(ground.contract_id, ground.component.manifest.ref, ground.state.proof_library_sha256,
                   tuple(LemmaPiece(row.name, row.functions, row.draft.definitions, row.draft.lemmas)
                         for row in shelf.pieces),
                   tuple(ClosedFunction(name, printable(text)) for name, text in sorted(shelf.closed.items())))

    def put_on(self, shelf: Shelf, ground: Ground) -> None:
        """Lemmas about another model, or made with another library, are left out."""
        if (self.model, self.library_sha256) != (ground.component.manifest.ref, ground.state.proof_library_sha256):
            return
        for row in self.pieces:
            shelf.take_over(assemble(Draft(row.definitions, row.lemmas), row.name, row.functions, shelf.pieces, None))
        shelf.closed.update({row.function: row.reason for row in self.closed})
