"""Snapshot identity, file and record references, dependencies and cost."""
from __future__ import annotations

import re
from dataclasses import dataclass
from hashlib import sha256

from ._fields import Document, Fields
from .vocabulary import AuthorKind, DependencyKind

_VERSION = re.compile(r"\+[0-9a-f]{8}\Z")


@dataclass(frozen=True, slots=True)
class SnapshotRef:
    """One source state of a target. ``snapshot_id`` is a label and never proves identity."""

    target: str
    snapshot_id: str
    content_algorithm: str | None = None
    content_sha256: str | None = None
    git_sha: str | None = None

    @classmethod
    def from_mapping(cls, raw: object, where: str = "snapshot") -> SnapshotRef:
        read = Fields(raw, where)
        result = cls(read.identifier("target"), read.identifier("snapshot_id"),
                     read.optional("content_algorithm", read.identifier),
                     read.optional("content_sha256", read.sha256),
                     read.optional("git_sha", read.git_sha))
        read.done()
        if (result.content_sha256 is None) != (result.content_algorithm is None):
            raise ValueError(f"{where} requires content_algorithm and content_sha256 together")
        if result.content_sha256 is None and result.git_sha is None:
            raise ValueError(f"{where} requires a content hash or a Git object ID")
        return result

    def same_source(self, other: SnapshotRef) -> bool:
        """True only when a shared strong identity agrees and none disagrees."""
        if self.target != other.target:
            return False
        agreed = False
        if self.git_sha is not None and other.git_sha is not None:
            if self.git_sha != other.git_sha:
                return False
            agreed = True
        if self.content_algorithm is not None and self.content_algorithm == other.content_algorithm:
            if self.content_sha256 != other.content_sha256:
                return False
            agreed = True
        return agreed


@dataclass(frozen=True, slots=True)
class DocumentRef:
    """A record by ID and ``identity_sha256``."""

    id: str
    sha256: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> DocumentRef:
        read = Fields(raw, where)
        result = cls(read.identifier("id"), read.sha256("sha256"))
        read.done()
        return result

    @classmethod
    def of(cls, record_id: str, document: Document) -> DocumentRef:
        return cls(record_id, document.identity_sha256)


@dataclass(frozen=True, slots=True)
class FileRef:
    path: str
    sha256: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> FileRef:
        read = Fields(raw, where)
        result = cls(read.path("path"), read.sha256("sha256"))
        read.done()
        return result


def lines_sha256(content: bytes, start_line: int, end_line: int) -> str | None:
    """The ``line_sha256`` of lines in a file, or ``None`` when the file does not have them.

    The file's bytes are split at LF. Leading and trailing ASCII whitespace, which includes the CR
    of a CRLF ending, is removed from each located line. The lines are joined with one LF and no
    final LF. Blank lines in the range stay as empty lines.
    """
    lines = content.removesuffix(b"\n").split(b"\n") if content else []
    if not 1 <= start_line <= end_line <= len(lines):
        return None
    return sha256(b"\n".join(line.strip() for line in lines[start_line - 1:end_line])).hexdigest()


@dataclass(frozen=True, slots=True)
class SourceLocation:
    """A place in the snapshot. ``line_sha256`` is defined by :func:`lines_sha256`."""

    path: str
    start_line: int | None = None
    end_line: int | None = None
    start_column: int | None = None
    function: str | None = None
    line_sha256: str | None = None

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> SourceLocation:
        read = Fields(raw, where)
        result = cls(read.path("path"), read.optional("start_line", lambda name: read.integer(name, 1)),
                     read.optional("end_line", lambda name: read.integer(name, 1)),
                     read.optional("start_column", lambda name: read.integer(name, 1)),
                     read.optional("function", lambda name: read.text(name, 1000)),
                     read.optional("line_sha256", read.sha256))
        read.done()
        if result.end_line is not None and (result.start_line is None or result.end_line < result.start_line):
            raise ValueError(f"{where}.end_line requires an earlier or equal start_line")
        return result


@dataclass(frozen=True, slots=True)
class Dependency:
    """One input of a derived record. ``sha256`` is null when the input could not be measured."""

    kind: DependencyKind
    subject: str
    sha256: str | None

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> Dependency:
        read = Fields(raw, where)
        result = cls(read.enum("kind", DependencyKind), read.text("subject", 5000),
                     read.optional("sha256", read.sha256))
        read.done()
        return result

    @property
    def key(self) -> tuple[str, str]:
        return self.kind.value, self.subject


@dataclass(frozen=True, slots=True)
class OutsideSource:
    """Where compiled code that is not part of the target came from, such as the build image.

    The ``source_path`` recorded beside it is relative to the root of this source.
    """

    name: str
    sha256: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> OutsideSource:
        read = Fields(raw, where)
        result = cls(read.text("name", 500), read.sha256("sha256"))
        read.done()
        return result


def read_code_place(read: Fields) -> tuple[str | None, int | None, int | None, bool, OutsideSource | None]:
    """Where a compiled function was written: path, first line, last line, generated, outside source.

    Only a function the compiler made up may have no line, and only then may its file be unknown.
    """
    path = read.optional("source_path", read.path)
    first, last = (read.optional(name, lambda key: read.integer(key, 1)) for name in ("start_line", "end_line"))
    generated = read.boolean("compiler_generated")
    outside = read.optional("outside", lambda name: OutsideSource.from_mapping(read.take(name), f"{read.where}.{name}"))
    if (first is None) != (last is None) or first is not None and last is not None and last < first:
        raise read.fail("end_line", "must be given with start_line and not precede it")
    if first is None and not generated:
        raise read.fail("start_line", "is required unless the function is compiler-generated")
    if path is None and (first is not None or outside is not None):
        raise read.fail("source_path", "is required with start_line or outside")
    return path, first, last, generated, outside


def read_dependencies(read: Fields, name: str, minimum: int = 0, *, limit: int = 4096) -> tuple[Dependency, ...]:
    rows = read.items(name, Dependency.from_mapping, limit=limit, minimum=minimum)
    if len({row.key for row in rows}) != len(rows):
        raise read.fail(name, "must not repeat a dependency")
    return tuple(sorted(rows, key=lambda row: row.key))


@dataclass(frozen=True, slots=True)
class Tool:
    """A program whose behaviour a record relies on, pinned by the digest of what actually ran."""

    name: str
    version: str
    sha256: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> Tool:
        read = Fields(raw, where)
        result = cls(read.identifier("name"), read.text("version", 200), read.sha256("sha256"))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class Agent:
    """Who wrote or checked something. ``name`` is the role, such as ``statement-author``."""

    kind: AuthorKind
    name: str
    provider: str | None = None
    model: str | None = None
    prompt_sha256: str | None = None

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> Agent:
        read = Fields(raw, where)
        result = cls(read.enum("kind", AuthorKind), read.identifier("name"),
                     read.optional("provider", read.identifier),
                     read.optional("model", lambda name: read.text(name, 200)),
                     read.optional("prompt_sha256", read.sha256))
        read.done()
        if (result.provider is None) != (result.model is None):
            raise ValueError(f"{where} requires provider and model together")
        if result.kind is not AuthorKind.MODEL and (result.model or result.prompt_sha256):
            raise ValueError(f"{where} names a model or prompt but is not a model")
        return result

    @property
    def known(self) -> bool:
        return self.kind is not AuthorKind.MODEL or self.model is not None


@dataclass(frozen=True, slots=True)
class NamedValue:
    name: str
    value: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> NamedValue:
        read = Fields(raw, where)
        result = cls(read.text("name", 200), read.text("value", 65536))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class Cost:
    """Measured effort. ``cost_microusd`` is null when the provider reported no price."""

    wall_ms: int = 0
    container_ms: int = 0
    model_calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cost_microusd: int | None = None

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> Cost:
        read = Fields(raw, where)
        result = cls(*(read.integer(name) for name in (
            "wall_ms", "container_ms", "model_calls", "input_tokens", "output_tokens")),
            read.optional("cost_microusd", read.integer))
        read.done()
        return result

    @property
    def ran(self) -> bool:
        """Whether a proof checker or the native code was run."""
        return self.container_ms > 0


def read_snapshot(read: Fields, name: str = "snapshot") -> SnapshotRef:
    return SnapshotRef.from_mapping(read.take(name), f"{read.where}.{name}")


def read_ref(read: Fields, name: str) -> DocumentRef:
    return DocumentRef.from_mapping(read.take(name), f"{read.where}.{name}")


def read_tool(read: Fields, name: str) -> Tool:
    return Tool.from_mapping(read.take(name), f"{read.where}.{name}")


def read_cost(read: Fields, name: str = "cost") -> Cost:
    return Cost.from_mapping(read.take(name), f"{read.where}.{name}")


def symbol_key(linkage_name: str, unit: str | None) -> str:
    """One compiled definition. ``unit`` is set when the linkage name alone is ambiguous."""
    return linkage_name if unit is None else f"{linkage_name}@{unit}"


def version_unit(path: str, digest: str) -> str:
    """The unit of one more version of a source file. A build can compile a file for two programs with other options,
    and then each version is a unit of its own. The first one has the path itself."""
    return f"{path}+{digest[:8]}"


def source_of_unit(unit: str) -> str:
    """The source file that a unit was compiled from."""
    return _VERSION.sub("", unit)
