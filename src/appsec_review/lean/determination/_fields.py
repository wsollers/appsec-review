"""Strict field reading and canonical identity shared by the determination records."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import field, fields, is_dataclass
from enum import StrEnum
from pathlib import PurePosixPath
import re
from typing import Any, ClassVar, TypeVar

from appsec_review.storage.atomic import canonical_json_sha256

E = TypeVar("E", bound=StrEnum)
T = TypeVar("T")

#: What a list in a record may hold, unless its reader says otherwise.
LIST_LIMIT = 1024
#: The same for a list that grows with the number of modeled functions: modules, generated assumptions,
#: callees, and what repeats those in statements, questions and results.
MODEL_LIST_LIMIT = 32_768
#: A decision depends on the model of each function and its comparison with the code, and on the text, the
#: content and the check of each assumption.
MODEL_DEPENDENCY_LIMIT = 5 * MODEL_LIST_LIMIT

_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@/+-]{0,199}")
_SYMBOL_RE = re.compile(r"[A-Za-z_$.?][A-Za-z0-9_$.@?]{0,4095}")
_LEAN_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_'!?]*(?:\.[A-Za-z_][A-Za-z0-9_'!?]*)*")
_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_GIT_SHA_RE = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
_CWE_RE = re.compile(r"CWE-[1-9][0-9]{0,5}")
_MISSING = object()


def is_source_path(value: object) -> bool:
    """A relative POSIX path that stays inside the snapshot root."""
    if not isinstance(value, str) or not value or len(value) > 512 or not value.isprintable():
        return False
    parts = PurePosixPath(value).parts
    return (PurePosixPath(value).as_posix() == value and not value.startswith("/")
            and "\\" not in value and ":" not in value and ".." not in parts and "." not in parts)


class Fields:
    """Read a closed mapping; ``done`` rejects anything the caller did not consume."""

    def __init__(self, value: object, where: str) -> None:
        if not isinstance(value, Mapping):
            raise ValueError(f"{where} must be an object")
        self._raw = dict(value)
        self.where = where

    def fail(self, name: str, message: str) -> ValueError:
        return ValueError(f"{self.where}.{name} {message}")

    def take(self, name: str, default: Any = _MISSING) -> Any:
        value = self._raw.pop(name, default)
        if value is _MISSING:
            raise self.fail(name, "is required")
        return value

    def schema(self, expected: str) -> None:
        if self.take("schema") != expected:
            raise self.fail("schema", f"must be {expected}")

    def optional(self, name: str, read: Callable[[str], T]) -> T | None:
        if self._raw.get(name) is None:
            self._raw.pop(name, None)
            return None
        return read(name)

    def expression(self, name: str) -> str:
        """A condition in the notation of ``expressions``. The names of functions in one can be long."""
        return self.text(name, 8000)

    def text(self, name: str, limit: int = 2000) -> str:
        value = self.take(name)
        if (not isinstance(value, str) or not value.strip() or len(value) > limit
                or not all(ch.isprintable() or ch in "\n\t" for ch in value)):
            raise self.fail(name, f"must be 1..{limit} printable characters")
        return value

    def _match(self, name: str, pattern: re.Pattern[str], what: str) -> str:
        value = self.take(name)
        if not isinstance(value, str) or len(value) > 4096 or not pattern.fullmatch(value):
            raise self.fail(name, f"must be {what}")
        return value

    def identifier(self, name: str) -> str:
        return self._match(name, _ID_RE, "an identifier of 1..200 characters")

    def symbol(self, name: str) -> str:
        return self._match(name, _SYMBOL_RE, "a linkage name")

    def lean_name(self, name: str) -> str:
        return self._match(name, _LEAN_NAME_RE, "a plain ASCII Lean name")

    def sha256(self, name: str) -> str:
        return self._match(name, _SHA256_RE, "a lowercase SHA-256 digest")

    def git_sha(self, name: str) -> str:
        return self._match(name, _GIT_SHA_RE, "a full lowercase Git object ID")

    def cwe(self, name: str) -> str:
        return self._match(name, _CWE_RE, "a weakness ID such as CWE-787")

    def path(self, name: str) -> str:
        value = self.take(name)
        if not is_source_path(value):
            raise self.fail(name, "must be a relative path inside the snapshot")
        return value

    def boolean(self, name: str) -> bool:
        value = self.take(name)
        if type(value) is not bool:
            raise self.fail(name, "must be a boolean")
        return value

    def integer(self, name: str, minimum: int = 0, maximum: int = 2**63 - 1) -> int:
        value = self.take(name)
        if type(value) is not int or not minimum <= value <= maximum:
            raise self.fail(name, f"must be an integer in {minimum}..{maximum}")
        return value

    def enum(self, name: str, kind: type[E]) -> E:
        value = self.take(name)
        try:
            return kind(value)
        except ValueError:
            raise self.fail(name, f"must be one of {[item.value for item in kind]}") from None

    def items(self, name: str, read: Callable[[object, str], T], *, limit: int = LIST_LIMIT,
              minimum: int = 0) -> tuple[T, ...]:
        value = self.take(name)
        if not isinstance(value, (list, tuple)) or not minimum <= len(value) <= limit:
            raise self.fail(name, f"must be an array of {minimum}..{limit} items")
        return tuple(read(item, f"{self.where}.{name}[{index}]") for index, item in enumerate(value))

    def scalars(self, name: str, reader: str, *, limit: int = LIST_LIMIT, minimum: int = 0,
                unique: bool = True) -> tuple[Any, ...]:
        """Read an array whose items use another scalar reader, for example ``identifier``."""
        values = self.items(
            name, lambda item, where: getattr(Fields({"value": item}, where), reader)("value"),
            limit=limit, minimum=minimum)
        if unique and len(set(values)) != len(values):
            raise self.fail(name, "must not contain duplicates")
        return values

    def argument(self, name: str) -> str:
        """One command-line argument, which may be empty."""
        value = self.take(name)
        if not isinstance(value, str) or len(value) > 32768 or "\0" in value:
            raise self.fail(name, "must be a command-line argument")
        return value

    def keys(self, name: str) -> tuple[str, ...]:
        """Read sorted unique definition keys: a linkage name, optionally ``@`` its unit path."""
        values = self.items(name, lambda item, where: Fields({"value": item}, where).text("value", 5000),
                            limit=100_000)
        if len(set(values)) != len(values):
            raise self.fail(name, "must not contain duplicates")
        return tuple(sorted(values))

    def enums(self, name: str, kind: type[E]) -> tuple[E, ...]:
        values = self.items(name, lambda item, where: Fields({"value": item}, where).enum("value", kind))
        if len(set(values)) != len(values):
            raise self.fail(name, "must not contain duplicates")
        return values

    def done(self) -> None:
        if self._raw:
            raise ValueError(f"{self.where} has unknown fields: {sorted(map(str, self._raw))}")


def unique_by(rows: tuple[T, ...], key: Callable[[T], str], where: str) -> dict[str, T]:
    indexed = {key(row): row for row in rows}
    if len(indexed) != len(rows):
        raise ValueError(f"{where} contains duplicate identifiers")
    return indexed


def optional_field(default: Any, name: str | None = None) -> Any:
    """A field that documents leave out while it has its default, so that adding it changes no hash.

    ``name`` is what documents call it where Python reserves that word.
    """
    return field(default=default, metadata={"optional": True, "name": name})


def _shown(value: Any) -> dict[str, Any]:
    return {item.metadata.get("name") or item.name: getattr(value, item.name) for item in fields(value)
            if not item.metadata.get("optional") or getattr(value, item.name) != item.default}


def plain(value: Any) -> Any:
    if isinstance(value, StrEnum):
        return value.value
    if is_dataclass(value) and not isinstance(value, type):
        return {name: plain(item) for name, item in _shown(value).items()}
    if isinstance(value, Mapping):
        return {str(key): plain(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [plain(item) for item in value]
    return value


class Document:
    """A top-level record with a schema constant and a content identity."""

    __slots__ = ()
    SCHEMA: ClassVar[str]

    def to_dict(self) -> dict[str, Any]:
        return {"schema": self.SCHEMA, **plain(self)}

    @property
    def identity_sha256(self) -> str:
        return canonical_json_sha256(self.to_dict())


class LargeDocument(Document):
    """A document that computes its hash once, because that takes seconds for thousands of functions.

    The hash is not a field: comparisons and the written document leave it out, and a copy computes its own.
    """

    __slots__ = ("_identity",)
    _identity: str

    @property
    def identity_sha256(self) -> str:
        if not hasattr(self, "_identity"):
            object.__setattr__(self, "_identity", canonical_json_sha256(self.to_dict()))
        return self._identity


def read_lines(read: Fields, name: str, minimum: int = 0, *, limit: int = LIST_LIMIT) -> tuple[str, ...]:
    """Lines of text, which may be long and may repeat."""
    return read.items(name, lambda item, at: Fields({"line": item}, at).text("line", 40_000),
                      limit=limit, minimum=minimum)
