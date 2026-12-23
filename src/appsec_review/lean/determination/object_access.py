"""Which functions can change what a fact about an object says, worked out from the compiled programs.

A fact such as "the buffer is null or holds 16 bytes" is proved for the functions that its contract lists.
Whether any other function can change it is a question about whole programs. The model job follows every
pointer through them once and records here what it found, so that the independent check is shown those
functions, and one that cannot get to the object is not held against the fact.

A function is cleared only by a row without ``obstacles``. What could not be followed is named, never left out.
"""
from __future__ import annotations

from collections.abc import Collection, Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, ClassVar

from ._fields import Document, Fields, unique_by
from .identity import DocumentRef

OBJECT_ACCESS_SCHEMA = "appsec-review/lean-object-access/1"


class AccessWay(StrEnum):
    #: Writes bytes the fact speaks of.
    WRITE = "write"
    #: Releases the memory.
    RELEASE = "release"
    #: Makes such an object, so it decides what is in it at first.
    CREATE = "create"
    #: Has a part that could not be followed, and the object can get there.
    UNCLEAR = "unclear"


class ObjectKind(StrEnum):
    VARIABLE = "variable"
    LOCAL = "local"
    HEAP = "heap"
    #: Memory that code outside the build made.
    OUTSIDE = "outside"


@dataclass(frozen=True, slots=True)
class FoundObject:
    """An object the fact speaks of: a variable by its name, any other by the function that makes it."""

    kind: ObjectKind
    name: str
    line: int | None

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> FoundObject:
        read = Fields(raw, where)
        result = cls(read.enum("kind", ObjectKind), read.text("name", 5000),
                     read.optional("line", lambda name: read.integer(name, 1)))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class FunctionAccess:
    """What one function, given by its inventory key, can do to the objects. ``reasons`` belong to ``unclear``."""

    key: str
    ways: tuple[AccessWay, ...]
    reasons: tuple[str, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> FunctionAccess:
        read = Fields(raw, where)
        result = cls(read.text("key", 5000), read.enums("ways", AccessWay), read.scalars("reasons", "text"))
        read.done()
        if not result.ways:
            raise ValueError(f"{where}.ways must say what the function can do")
        if bool(result.reasons) != (AccessWay.UNCLEAR in result.ways):
            raise ValueError(f"{where}.reasons must say why exactly when something is unclear")
        return result


@dataclass(frozen=True, slots=True)
class FactAccess:
    """The answer for one fact of one contract.

    ``listed`` are the inventory keys of the functions that keep the fact, in this contract and in the others
    that state it. ``programs`` are the files with the ``main`` of each program that was followed, or empty when
    the contract names no program and everything in the build was followed together. ``around`` are the
    functions in which the order of calls matters: they call one of the listed functions, directly, through a
    pointer or through library code, or they can reach one while the object exists and the fact may not be true,
    because it was just made or because a listed function ended it. ``called_outside`` are the listed functions
    that code outside the build can call too. ``obstacles`` say why the answer may be incomplete.
    """

    contract_id: str
    assumption_id: str
    content_sha256: str
    listed: tuple[str, ...]
    programs: tuple[str, ...]
    objects: tuple[FoundObject, ...]
    functions: tuple[FunctionAccess, ...]
    around: tuple[str, ...]
    called_outside: tuple[str, ...]
    obstacles: tuple[str, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> FactAccess:
        read = Fields(raw, where)
        result = cls(
            read.identifier("contract_id"), read.identifier("assumption_id"), read.sha256("content_sha256"),
            read.keys("listed"), read.scalars("programs", "path"),
            read.items("objects", FoundObject.from_mapping, limit=100_000),
            read.items("functions", FunctionAccess.from_mapping, limit=1_000_000), read.keys("around"),
            read.keys("called_outside"), read.scalars("obstacles", "text"))
        read.done()
        unique_by(result.functions, lambda row: row.key, f"{where}.functions")
        if not set(result.called_outside) <= set(result.listed):
            raise ValueError(f"{where}.called_outside has a function that is not listed")
        if not result.obstacles and not result.objects:
            raise ValueError(f"{where} found no object, so it needs an obstacle")
        return result

    def answers(self, content_sha256: str, listed: Collection[str]) -> bool:
        """Whether this is about that text and all of those functions, and leaves nothing open."""
        return not self.obstacles and self.content_sha256 == content_sha256 and set(listed) <= set(self.listed)


@dataclass(frozen=True, slots=True)
class ObjectAccess(Document):
    """The answers for all facts of the contracts that share one build."""

    SCHEMA: ClassVar[str] = OBJECT_ACCESS_SCHEMA

    access_id: str
    inventory: DocumentRef
    facts: tuple[FactAccess, ...]

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> ObjectAccess:
        read = Fields(raw, "object_access")
        read.schema(cls.SCHEMA)
        result = cls(read.identifier("access_id"), DocumentRef.from_mapping(read.take("inventory"), "object_access.inventory"),
                     read.items("facts", FactAccess.from_mapping, limit=100_000))
        read.done()
        unique_by(result.facts, lambda row: f"{row.contract_id} {row.assumption_id}", "object_access.facts")
        return result

    def fact(self, contract_id: str, assumption_id: str) -> FactAccess | None:
        return next((row for row in self.facts
                     if (row.contract_id, row.assumption_id) == (contract_id, assumption_id)), None)
