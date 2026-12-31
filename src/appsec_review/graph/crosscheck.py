"""Cross-check of CodeQL call-site facts against accepted C/C++ secondary producers.

Rule ``graph-cross-check/1`` (docs/architecture/code-graph-precomputation.md, D1 and 4.1). Pure
functions over already-built :class:`GraphFact` values and accepted secondary shard rows read through
``indexing.store.ShardSet``; nothing here runs an analyzer or reads a target tree.

Producers and what each may conclude:

* ``clangd`` ``CALLS`` edges. Every located reference is assigned to the innermost exact CodeQL
  ``call_site`` span (by byte offset) that contains it. Same callee and caller symbol → ``agree``;
  a different callee for a direct call → ``disagree`` with a ``CONTRADICTS`` relation; a symbol
  identity only linked by name, a dynamic-dispatch candidate clangd cannot confirm, or a caller that
  differs → ``partial``. A reference no CodeQL span contains becomes a ``secondary_only`` fact.
* ``llvm-ir`` unique direct ``CALLS`` and ``clang-ast`` ``CallExpr`` nodes. They carry no call-site
  location, so they match by caller/callee name within the same translation unit and can only
  confirm (``agree``) or not cover a fact; their absence is never a contradiction. An IR edge whose
  caller CodeQL covers but whose callee CodeQL never reports becomes a ``secondary_only`` fact.
* ``tree-sitter`` call expressions (T-5016): ``ast_node`` rows whose syntax projection has category
  ``call_expression``, with exact byte spans and a *written* callee name. A CodeQL ``call_site`` whose
  exact span equals a syntax call expression ``agree``s when the written name matches the callee's
  name, and is ``partial`` when the written text differs (a function pointer, an overload: syntax never
  resolves a callee, so it can never contradict one). A syntax call expression in a parsed file that
  CodeQL covers but at a span CodeQL reports no call for becomes a bounded ``secondary_only`` fact; a
  file CodeQL exported no call for is not judged.

  In C and C++ CodeQL often locates a call at the callee name alone (``Name`` in ``obj.Name()``). Such a
  call matches the one syntax call whose callee name is written at that position, when the names are
  equal; a name position belongs to a single call, so neither an argument nor another call of a chain
  can match. A constructor, destructor, conversion or operator call, and a call a macro expands to, has
  no callee name in the source: another name written at its span leaves it ``not_covered``.

Missing secondary shards leave every fact ``not_covered``; cross-check is a second opinion, never a
prerequisite. Disagreement is published, never merged or dropped.

Shard rows are read lazily, one shard at a time, and filtered in SQL (:class:`ShardRows`). What is kept is
bounded by the CodeQL facts and the published output, never by the number of rows in the shards. A tree-sitter
shard that several scopes use is read once for all of them (:class:`SharedSyntaxCalls`).
"""
from __future__ import annotations

from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from contextlib import closing
from dataclasses import dataclass, field, replace
from functools import lru_cache
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import tempfile
from threading import Lock
from typing import Any, NamedTuple

from appsec_review.graph.contract import (
    AUTHORITY, CROSS_CHECK_RULE, GRAPH_FACT_SCHEMA, Coverage, CrossCheckState, Dispatch, Family, GraphFact,
    Producer, admissibility, fact_identity,
)
from appsec_review.graph.catalog import LANGUAGE_ALIASES
from appsec_review.indexing.store import ShardSet, shard_key
from appsec_review.retrieval.source_text import UTF_16_LE, utf_16_text
from appsec_review.retrieval.model import (
    EntityKind, EntityRecord, RelationKind, RelationRecord, SourceLocation, canonical_json,
)

METHOD_CLANGD_SPAN = "clangd-reference-in-span"
METHOD_IR_NAME = "ir-name-same-tu"
METHOD_AST_NAME = "ast-name-same-tu"
METHOD_TREE_SITTER_SPAN = "tree-sitter-call-span"
METHOD_TREE_SITTER_NAME = "tree-sitter-callee-name-position"
# Syntax-only facts per scope beyond which further unmatched call expressions are counted, not published.
MAX_SYNTAX_ONLY_FACTS = 2000
# Dispatches whose callee is a function the source names, so a macro is all that can hide the name.
_NAMED_DISPATCH = frozenset({Dispatch.DIRECT.value, Dispatch.VIRTUAL_RESOLVED.value,
                             Dispatch.TEMPLATE_INSTANTIATION.value, Dispatch.EXTERNAL_UNDEFINED.value})
METHOD_SYMBOL_SPAN = "definition-span-equal"
METHOD_SYMBOL_NAME = "name-and-file"

SECONDARY_KINDS: Mapping[Producer, str] = {
    Producer.CLANGD: EntityKind.SYMBOL.value,
    Producer.LLVM_IR: EntityKind.IR_ENTITY.value,
    Producer.CLANG_AST: EntityKind.AST_NODE.value,
    Producer.TREE_SITTER: EntityKind.AST_NODE.value,
}
_DYNAMIC = frozenset({Dispatch.VIRTUAL_RESOLVED.value, Dispatch.FUNCTION_POINTER_RESOLVED.value,
                      Dispatch.TEMPLATE_INSTANTIATION.value})
_STATE_RANK = {CrossCheckState.DISAGREE: 0, CrossCheckState.PARTIAL: 1, CrossCheckState.AGREE: 2,
               CrossCheckState.NOT_COVERED: 3}


@dataclass(frozen=True, slots=True)
class SourceFile:
    """An accepted source file's hash and bytes, for line/column to byte-offset mapping.

    ``utf_16`` names the encoding of a UTF-16 file with a byte order mark; other files count as UTF-8.
    """

    sha256: str
    data: bytes
    line_starts: tuple[int, ...] = ()
    utf_16: str | None = None

    def __post_init__(self) -> None:
        if hashlib.sha256(self.data).hexdigest() != self.sha256:
            raise ValueError("source bytes differ from their accepted sha256")
        decoded = utf_16_text(self.data)
        object.__setattr__(self, "utf_16", decoded.encoding if decoded else None)
        newline = self.encode("\n")
        width = len(newline)
        starts = [0]
        position = self.data.find(newline)
        while position != -1:
            if position % width:  # The second half of one character and the first half of the next.
                position = self.data.find(newline, position + 1)
                continue
            starts.append(position + width)
            position = self.data.find(newline, position + width)
        object.__setattr__(self, "line_starts", tuple(starts))

    @classmethod
    def from_bytes(cls, data: bytes) -> "SourceFile":
        return cls(hashlib.sha256(data).hexdigest(), bytes(data))

    @property
    def size(self) -> int:
        return len(self.data)

    @property
    def line_count(self) -> int:
        return len(self.line_starts)

    def encode(self, text: str) -> bytes:
        """The bytes of ``text`` in this file."""
        return text.encode(self.utf_16 or "utf-8")

    def line_end(self, line: int) -> int:
        """Byte offset of the end of a 1-based line, before its newline."""
        return self.line_starts[line] - len(self.encode("\n")) if line < self.line_count else self.size

    def offset(self, line: int, column: int) -> int | None:
        """Byte offset of a 1-based line and 1-based UTF-16 column (SARIF/LSP convention).

        A column one past the last character is the line's end offset (an exclusive end).
        """
        starts = self.line_starts
        if not isinstance(line, int) or not isinstance(column, int) or not 1 <= line <= len(starts) or column < 1:
            return None
        start = starts[line - 1]
        end = self.line_end(line)
        units = column - 1
        if self.utf_16:
            position = start + 2 * units
            if units and position <= end:
                previous = int.from_bytes(self.data[position - 2:position], "little" if self.utf_16 == UTF_16_LE else "big")
                position += 2 if 0xD800 <= previous <= 0xDBFF else 0  # Not between the halves of one character.
            return None if position > end else position
        consumed = 0
        for character in self.data[start:end].decode("utf-8", errors="surrogateescape"):
            if units <= 0:
                break
            units -= 2 if ord(character) > 0xFFFF else 1
            consumed += len(character.encode("utf-8", errors="surrogateescape"))
        return None if units > 0 else start + consumed


_LOCATION_COLUMNS = ("path", "file_sha256", "start_byte", "end_byte", "start_line", "end_line", "start_column",
                     "end_column", "ambiguous")
_SYNTAX_CALL = ("syntax.category", "call_expression")
# Partial expression index over syntax category; IndexBuilder writes it to ``analysis`` shards only.
_SYNTAX_INDEX = "syntax_lookup"
# A selected row's entity and location lie anywhere in the file. Through a small page cache SQLite copies the
# same pages again and again; a mapping reads them in place, from memory the kernel can take back. 2 GiB is the
# most SQLite maps, so the end of a larger shard is still read through the page cache.
_MAPPED_BYTES = 2 << 30


class SharedSyntaxCalls:
    """The call rows of tree-sitter shards that several scopes use, read from each shard only once.

    The first scope that needs a shard copies the call rows of ``paths`` (the files of all those scopes) to a
    scratch file under ``directory``, in shard order. Every scope then reads the copy, so which scope came
    first changes no result, and no rows are held in memory. The files are removed when this object closes.
    """

    def __init__(self, directory: Path, paths: Collection[str]):
        self._scratch = tempfile.TemporaryDirectory(prefix="syntax-calls-", dir=directory)
        self._paths = frozenset(paths)
        self._lock = Lock()
        self._copies: dict[tuple[str, str, str], tuple[Lock, Path]] = {}

    def rows(self, shard_rows: "ShardRows", paths: Collection[str]) -> Iterator[Sequence[Any]]:
        if not self._paths.issuperset(paths):
            raise ValueError("a scope asks for syntax calls outside the files the shared copy covers")
        key = (*shard_key(shard_rows.shard), str(shard_rows.shard["sha256"]))
        with self._lock:
            lock, copy = self._copies.setdefault(key, (Lock(), Path(self._scratch.name, f"{len(self._copies)}.jsonl")))
        with lock:
            if not copy.exists():
                self._write(copy, shard_rows)
        with copy.open("rb", buffering=1 << 20) as lines:
            for line in lines:
                row = json.loads(line)
                if row[3] in paths:
                    yield row

    def _write(self, copy: Path, shard_rows: "ShardRows") -> None:
        partial = copy.with_suffix(".partial")
        with partial.open("wb", buffering=1 << 20) as out:
            for row in shard_rows._rows(("syntax",), _SYNTAX_CALL, self._paths):
                out.write(json.dumps(tuple(row)).encode("ascii") + b"\n")
        partial.replace(copy)

    def __enter__(self) -> "SharedSyntaxCalls":
        return self

    def __exit__(self, *_exc: object) -> None:
        self._scratch.cleanup()


@dataclass(frozen=True, slots=True)
class ShardRows:
    """One shard's entity rows of some kinds, read again from the shard on every use.

    Plain iteration yields the ``ShardSet.entities`` rows. :meth:`select` and :meth:`located_paths` read
    only the rows and fields a comparison needs, so discarded payloads are never decoded or held.
    ``shared`` holds the syntax calls of a shard that several scopes use.
    """

    shard_set: ShardSet
    shard: Mapping[str, Any]
    kinds: tuple[str, ...]
    shared: SharedSyntaxCalls | None = None

    def __iter__(self) -> Iterator[Mapping[str, Any]]:
        return self.shard_set.entities([self.shard], kinds=self.kinds)

    @property
    def _kind_sql(self) -> str:
        # A literal, not a parameter: SQLite uses a partial index only when it can prove its condition.
        return "(" + " OR ".join("e.kind = '" + kind.replace("'", "''") + "'" for kind in self.kinds) + ")"

    def select(self, *, fields: Sequence[str] | None = None, where: tuple[str, str] | None = None,
               paths: Collection[str] | None = None,
               keep: Callable[[Mapping[str, Any]], bool] | None = None) -> Iterator[dict[str, Any]]:
        """Yield ``{identity, kind, name, payload, location}`` rows, in no promised order.

        ``fields`` are the top-level payload keys to decode (all when ``None``), ``where`` one payload path
        and its required text value, ``paths`` the only location paths wanted, and ``keep`` a location
        predicate applied before any payload is decoded.
        """
        offset = 3 + len(_LOCATION_COLUMNS)
        rows = (self.shared.rows(self, paths)
                if self.shared is not None and paths is not None and where == _SYNTAX_CALL and fields == ("syntax",)
                else self._rows(fields, where, paths))
        with closing(rows):
            for row in rows:
                location = None if row[3] is None else dict(zip(_LOCATION_COLUMNS, row[3:offset]))
                if keep is not None and (location is None or not keep(location)):
                    continue
                payload = (json.loads(row[offset]) if fields is None else
                           {name: json.loads(value) for name, value in zip(fields, row[offset:]) if value is not None})
                yield {"identity": row[0], "kind": row[1], "name": row[2], "payload": payload, "location": location}

    def _open(self) -> sqlite3.Connection:
        database = self.shard_set._open_shard(self.shard)
        database.execute(f"PRAGMA mmap_size = {_MAPPED_BYTES}")
        return database

    def _rows(self, fields: Sequence[str] | None, where: tuple[str, str] | None,
              paths: Collection[str] | None) -> Iterator[Sequence[Any]]:
        """``identity, kind, name``, the location columns and the JSON text of each field, undecoded."""
        parts = ("e.payload_json",) if fields is None else tuple(f"e.payload_json -> '$.{name}'" for name in fields)
        clauses, parameters = [self._kind_sql], []
        if where is not None:
            clauses.append(f"json_extract(e.payload_json, '$.{where[0]}') = ?")
            parameters.append(where[1])
        if paths is not None:
            # Unary plus: join by entity id. The (path, entity_id) index would cost one seek per row and path.
            clauses.append("+l.path IN (SELECT value FROM json_each(?))")
            parameters.append(json.dumps(sorted(paths)))
        with closing(self._open()) as database:
            hint = ""
            if where == _SYNTAX_CALL and self.kinds == (EntityKind.AST_NODE.value,) and database.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = ?", (_SYNTAX_INDEX,)).fetchone():
                hint = f" INDEXED BY {_SYNTAX_INDEX}"
            # CROSS JOIN keeps entities as the outer loop, so the row filter runs before any location lookup.
            join = "LEFT JOIN" if paths is None else "CROSS JOIN"
            columns = ", ".join(("e.identity", "e.kind", "e.name", *(f"l.{name}" for name in _LOCATION_COLUMNS), *parts))
            yield from database.execute(f"SELECT {columns} FROM entities e{hint} {join} locations l "
                                        "ON l.entity_id = e.identity WHERE " + " AND ".join(clauses), parameters)

    def located_paths(self, candidates: Collection[str]) -> set[str]:
        """The candidate paths at which this shard locates at least one row; reads no payload."""
        with closing(self._open()) as database:
            # CROSS JOIN: look the path up first. Starting from entities scans them all for every absent path.
            return {str(row[0]) for row in database.execute(
                "SELECT c.value FROM json_each(?) c WHERE EXISTS (SELECT 1 FROM locations l CROSS JOIN entities e "
                f"ON e.identity = l.entity_id WHERE l.path = c.value AND {self._kind_sql})",
                (json.dumps(sorted(candidates)),))}


@dataclass(frozen=True, slots=True)
class ShardRelations:
    """One shard's relation rows of some kinds, in relation id order, read again on every iteration."""

    shard_set: ShardSet
    shard: Mapping[str, Any]
    kinds: tuple[str, ...]

    def __iter__(self) -> Iterator[Mapping[str, Any]]:
        return self.shard_set.relations([self.shard], kinds=self.kinds)


def select_rows(entities: Iterable[Mapping[str, Any]], **narrow: Any) -> Iterable[Mapping[str, Any]]:
    """Narrow lazy shard rows; already materialised rows pass through, so callers recheck what they need."""
    return entities.select(**narrow) if isinstance(entities, ShardRows) else entities


def _located_paths(entities: Iterable[Mapping[str, Any]], candidates: Collection[str]) -> set[str]:
    if isinstance(entities, ShardRows):
        return entities.located_paths(candidates)
    return {path for row in entities if (path := str((row.get("location") or {}).get("path") or "")) in candidates}


@dataclass(frozen=True, slots=True)
class SecondaryShard:
    """Accepted rows of one secondary shard (``ShardSet.entities``/``relations`` row shapes)."""

    producer: Producer
    index: str
    shard_id: str
    sha256: str
    entities: Iterable[Mapping[str, Any]] = ()  # read more than once: a sequence or ShardRows
    relations: Iterable[Mapping[str, Any]] = ()
    tool_version: str = "unknown"

    @property
    def upstream(self) -> dict[str, str]:
        return {"index": self.index, "shard_id": self.shard_id, "sha256": self.sha256}


def read_secondary(shard_set: ShardSet, shard: Mapping[str, Any], producer: Producer | str, *,
                   tool_version: str = "unknown", shared: SharedSyntaxCalls | None = None) -> SecondaryShard:
    """Bind one accepted secondary shard's producer entities and ``CALLS`` relations; rows are read on use.

    ``shared`` serves the syntax calls of a tree-sitter shard that other scopes use too.
    """
    producer = Producer(producer)
    if producer is Producer.CODEQL_EXPORT:
        raise ValueError("codeql-export is the primary producer, not a cross-check input")
    entities = ShardRows(shard_set, shard, (SECONDARY_KINDS[producer],), shared)
    relations = ShardRelations(shard_set, shard, (RelationKind.CALLS.value,))
    return SecondaryShard(producer, str(shard["name"]), str(shard.get("shard_id", "default")), str(shard["sha256"]),
                          entities, relations, tool_version)


@dataclass(frozen=True, slots=True)
class CrossCheckInputs:
    clangd: tuple[SecondaryShard, ...] = ()
    llvm_ir: tuple[SecondaryShard, ...] = ()
    clang_ast: tuple[SecondaryShard, ...] = ()
    tree_sitter: tuple[SecondaryShard, ...] = ()

    def __post_init__(self) -> None:
        for producer, shards in ((Producer.CLANGD, self.clangd), (Producer.LLVM_IR, self.llvm_ir),
                                 (Producer.CLANG_AST, self.clang_ast), (Producer.TREE_SITTER, self.tree_sitter)):
            if any(shard.producer is not producer for shard in shards):
                raise ValueError(f"{producer.value} inputs must hold only {producer.value} shards")


@dataclass(frozen=True, slots=True)
class CrossCheckResult:
    facts: tuple[GraphFact, ...]
    relations: tuple[RelationRecord, ...]
    summary: Mapping[str, Any] = field(default_factory=dict)


def _tail(name: Any) -> str:
    text = str(name or "")
    if "(" in text:
        text = text[:text.index("(")]
    return text.rsplit("::", 1)[-1].rsplit(".", 1)[-1].strip()


def _names(name: Any) -> frozenset[str]:
    text = str(name or "").strip()
    return frozenset(value for value in (text, _tail(text)) if value)


class _Callee(NamedTuple):
    """The callee name at the end of a C/C++ callee expression or qualified name, with its byte span."""
    name: str
    start: int
    end: int
    operator: bool


_OPERATOR_TAIL = re.compile(
    rb"(?<!\w)operator\s*(\(\s*\)|\[\s*\]|[-+*/%^&|~!=<>,]{1,3}|(?<=\s)[A-Za-z_][\w\s:<>,*&]*)\s*\Z")
_IDENTIFIER_TAIL = re.compile(rb"((?:~\s*)?[A-Za-z_$\x80-\xff][\w$\x80-\xff]*)\s*\Z")
_MACRO_DEFINITION = re.compile(rb"#[ \t]*define[ \t]+([A-Za-z_]\w*)")
_BRACKETS = {ord(">"): ord("<"), ord(")"): ord("("), ord("]"): ord("["), ord("}"): ord("{")}


def _before_group(text: bytes) -> int | None:
    """Start of the bracketed group ``text`` ends with, or ``None`` when it is not balanced."""
    stack: list[int] = []
    for index in range(len(text) - 1, -1, -1):
        value = text[index]
        if value in _BRACKETS:
            if value == ord(">") and (text[index - 1:index] == b"-" or stack and stack[-1] != ord("<")):
                continue  # ``->``, or a comparison inside parentheses
            stack.append(_BRACKETS[value])
        elif stack and value == stack[-1]:
            stack.pop()
            if not stack:
                return index
    return None


@lru_cache(maxsize=65536)
def _written_callee(text: bytes) -> _Callee | None:
    """The name a callee expression calls: ``f`` for ``a.b()->n::f<int>``, nothing for ``f(x)`` or ``(*f)``."""
    text = text.rstrip()
    operator = _OPERATOR_TAIL.search(text)
    if operator is None and text.endswith(b">"):
        start = _before_group(text)
        if start is None:
            return None
        text = text[:start].rstrip()
        operator = _OPERATOR_TAIL.search(text)
    if operator is not None:
        name = b"operator" + b"".join(operator[1].split())
        return _Callee(name.decode("utf-8", "replace"), operator.start(), operator.end(), True)
    match = _IDENTIFIER_TAIL.search(text)
    if match is None:
        return None
    return _Callee(b"".join(match[1].split()).decode("utf-8", "replace"), match.start(1), match.end(1), False)


@lru_cache(maxsize=65536)
def _resolved_callee(display: str) -> tuple[str | None, bool]:
    """The unqualified C/C++ name CodeQL resolved, and whether such a callee is called without writing its name."""
    text = display.encode("utf-8", "surrogatepass").strip()
    callee = _written_callee(text)
    if callee is None and text.endswith(b")"):
        start = _before_group(text)
        text = text[:start] if start else b""
        callee = _written_callee(text)
    if callee is None:
        return None, False
    if callee.operator or callee.name.startswith("~"):
        return callee.name, True
    scope = text[:callee.start].rstrip()
    owner = _written_callee(scope[:-2]) if scope.endswith(b"::") else None
    return callee.name, owner is not None and owner.name == callee.name


@dataclass(slots=True)
class _SyntaxCall:
    identity: str
    written: str
    callee: str | None
    enclosing: str | None
    shard: SecondaryShard
    path: str
    start: int
    end: int
    line: int
    end_line: int
    column: int
    end_column: int
    covered: bool = False

    def order(self) -> tuple[str, int, int, str, str]:
        return self.path, self.start, self.end, self.written, self.identity


def _exact_location(fact: GraphFact) -> SourceLocation | None:
    location = fact.location
    if location is None or location.ambiguous or location.confidence != 1.0:
        return None
    return location


def _relations_unique(relations: Iterable[RelationRecord]) -> tuple[RelationRecord, ...]:
    found: dict[str, RelationRecord] = {}
    for relation in sorted(relations, key=lambda item: (item.relation_id, canonical_json(item.payload or {}))):
        found.setdefault(relation.relation_id, relation)
    return tuple(found[key] for key in sorted(found))


def link_symbols(graph_symbols: Sequence[EntityRecord], clangd: Sequence[SecondaryShard], *,
                 sources: Mapping[str, SourceFile]) -> tuple[dict[tuple[str, str], bool], tuple[RelationRecord, ...]]:
    """``SAME_AS`` between graph-published (CodeQL) symbols and clangd symbols (section 3.1).

    ``exact=True`` only when the clangd definition byte span (from its line/column definition and the
    accepted source bytes) equals the graph symbol's byte span; same file and same name otherwise give
    an ambiguous ``name-and-file`` link. Returns the link map ``{(graph_id, clangd_id): exact}`` with
    both orientations, and the relations.
    """
    wanted = {symbol.location.path for symbol in graph_symbols
              if symbol.identity.kind is EntityKind.SYMBOL and symbol.location is not None}
    by_file: dict[str, list[tuple[str, frozenset[str], tuple[int, int] | None]]] = {}
    for shard in clangd if wanted else ():
        for row in select_rows(shard.entities, fields=("definition",)):
            definition = (row.get("payload") or {}).get("definition")
            if row.get("kind") != EntityKind.SYMBOL.value or not isinstance(definition, Mapping):
                continue
            path = str(definition.get("path", ""))
            if path not in wanted:
                continue
            source = sources.get(path)
            span = None
            if source is not None:
                start = source.offset(int(definition.get("line", 0) or 0), int(definition.get("column", 0) or 0))
                end = source.offset(int(definition.get("end_line", 0) or 0), int(definition.get("end_column", 0) or 0))
                span = (start, end) if start is not None and end is not None else None
            by_file.setdefault(path, []).append((str(row["identity"]), _names(row.get("name")), span))
    for rows in by_file.values():
        rows.sort(key=lambda item: item[0])
    links: dict[tuple[str, str], bool] = {}
    relations: list[RelationRecord] = []
    for symbol in sorted(graph_symbols, key=lambda item: item.identity.value):
        location = symbol.location
        if symbol.identity.kind is not EntityKind.SYMBOL or location is None:
            continue
        symbol_names = _names(symbol.name)
        for clangd_id, names, span in by_file.get(location.path, ()):
            if not symbol_names & names:
                continue
            exact = (span == (location.start_byte, location.end_byte) and not location.ambiguous
                     and (sources.get(location.path) is None or sources[location.path].sha256 == location.file_sha256))
            method = METHOD_SYMBOL_SPAN if exact else METHOD_SYMBOL_NAME
            links[(symbol.identity.value, clangd_id)] = exact
            links[(clangd_id, symbol.identity.value)] = exact
            relations.append(RelationRecord(
                RelationKind.SAME_AS, symbol.identity.value, clangd_id, exact, 1.0 if exact else 0.5,
                None if exact else "CodeQL and clangd symbols share a file and name but not a definition byte span",
                {"rule": CROSS_CHECK_RULE, "method": method, "producer": Producer.CLANGD.value}))
    return links, _relations_unique(relations)


class _Symbols:
    """Symbol equivalence for one cross-check: identity, exact SAME_AS, or name-only."""

    def __init__(self, links: Mapping[tuple[str, str], bool], names: Mapping[str, str]):
        self.links = links
        self.names = names

    def match(self, left: str | None, left_display: Any, right: str | None) -> str:
        if left and right and left == right:
            return "exact"
        if left and right and (left, right) in self.links:
            return "exact" if self.links[(left, right)] else "ambiguous"
        if right and _names(left_display) & _names(self.names.get(right)):
            return "ambiguous"
        return "different"


@dataclass(slots=True)
class _Verdict:
    state: CrossCheckState
    method: str
    detail: str | None = None


def _combine(verdicts: Mapping[Producer, _Verdict]) -> CrossCheckState:
    if not verdicts:
        return CrossCheckState.NOT_COVERED
    return min((verdict.state for verdict in verdicts.values()), key=lambda state: _STATE_RANK[state])


def _call_parts(fact: GraphFact) -> tuple[Mapping[str, Any], Mapping[str, Any]]:
    result = fact.payload.get("result") or {}
    caller = result.get("caller") if isinstance(result.get("caller"), Mapping) else {}
    callee = result.get("callee") if isinstance(result.get("callee"), Mapping) else {}
    return caller, callee


def _secondary_payload(*, family: Family, producer: SecondaryShard, scope: Mapping[str, Any], result: Mapping[str, Any],
                       gaps: list[str], producers: list[dict[str, Any]]) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema": GRAPH_FACT_SCHEMA, "family": family.value,
        "producer": {"name": producer.producer.value, "tool_version": producer.tool_version,
                     "export_pack_sha256": None, "catalog_version": None, "rule_version": CROSS_CHECK_RULE},
        "scope": {key: scope.get(key) for key in ("scope_id", "language", "build_unit_id", "component_id")},
        "exact": False, "coverage_status": Coverage.PARTIAL.value, "gaps": gaps,
        "cross_check": {"rule": CROSS_CHECK_RULE, "state": CrossCheckState.PARTIAL.value, "producers": producers},
        "result": dict(result), "upstream": [producer.upstream], "authority": AUTHORITY,
    }
    payload["admissibility"] = admissibility(payload)
    return payload


def cross_check(facts: Sequence[GraphFact], inputs: CrossCheckInputs, *, target_snapshot: str,
                scope: Mapping[str, Any], sources: Mapping[str, SourceFile],
                graph_symbols: Sequence[EntityRecord] = ()) -> CrossCheckResult:
    """Apply ``graph-cross-check/1`` to one CodeQL scope's facts.

    ``facts`` are the scope's normalized facts (any family; only ``call_site`` is cross-checked, every
    other family is set ``not_covered``). ``sources`` maps accepted target-relative paths of the scope
    to their bytes; secondary references outside it are ignored. ``scope`` is the graph-fact scope block
    for published ``secondary_only`` facts. ``graph_symbols`` are the CodeQL-exported ``symbol``
    entities, linked to clangd symbols with ``SAME_AS``.

    Returns every input fact with a recomputed ``cross_check`` and ``admissibility`` block plus new
    ``secondary_only`` facts (sorted by identity), the ``CONTRADICTS``, ``DERIVED_FROM``, ``SAME_AS``,
    ``CONTAINS`` and ``CALLS`` relations (sorted by relation id) and a deterministic summary.
    """
    if not str(scope.get("scope_id") or ""):
        raise ValueError("cross-check scope requires a scope_id")
    links, relations = link_symbols(graph_symbols, inputs.clangd, sources=sources)
    out_relations: list[RelationRecord] = list(relations)
    calls = sorted((fact for fact in facts if fact.family is Family.CALL_SITE), key=lambda item: item.identity.value)
    verdicts: dict[str, dict[Producer, _Verdict]] = {fact.identity.value: {} for fact in calls}
    consulted: dict[str, list[dict[str, str]]] = {fact.identity.value: [] for fact in calls}
    new_facts: list[GraphFact] = []
    seen: set[str] = set()
    summary_gaps: list[str] = []

    # clangd: assign each located CALLS reference to the innermost exact CodeQL call span.
    if inputs.clangd:
        spans: dict[str, list[tuple[int, int, list[GraphFact]]]] = {}
        grouped: dict[tuple[str, int, int], list[GraphFact]] = {}
        for fact in calls:
            location = _exact_location(fact)
            if location is not None:
                grouped.setdefault((location.path, location.start_byte, location.end_byte), []).append(fact)
        for (path, start, end), members in sorted(grouped.items(), key=lambda item: item[0]):
            spans.setdefault(path, []).append((start, end, members))
        assigned: dict[tuple[str, int, int], list[dict[str, Any]]] = {}
        # Keyed so that the same reference seen through several shards is held once; the first one is published.
        unmatched: dict[tuple[str, int, str, str], tuple[SecondaryShard, dict[str, Any]]] = {}
        referenced: set[str] = set()
        unlocated = 0
        for shard in inputs.clangd:
            upstream = shard.upstream
            for relation in shard.relations:
                if relation.get("kind") != RelationKind.CALLS.value:
                    continue
                payload = relation.get("payload") or {}
                locations = [item for item in payload.get("locations", ()) if isinstance(item, Mapping)]
                unlocated += max(0, int(payload.get("occurrences", 0) or 0) - len(locations))
                for item in locations:
                    path = str(item.get("path", ""))
                    source = sources.get(path)
                    if source is None:
                        continue  # outside this scope's accepted sources
                    line, column = int(item.get("line", 0) or 0), int(item.get("column", 0) or 0)
                    offset = source.offset(line, column)
                    if offset is None:
                        summary_gaps.append(f"clangd reference {path}:{line}:{column} does not resolve in the source")
                        continue
                    reference = {"caller": str(relation["source_id"]), "callee": str(relation["target_id"]),
                                 "path": path, "line": line, "column": column, "offset": offset,
                                 "shard": upstream}
                    referenced.update((reference["caller"], reference["callee"]))
                    containing = [(end - start, start, end) for start, end, _ in spans.get(path, ())
                                  if start <= offset < end]
                    if containing:
                        _, start, end = min(containing)
                        assigned.setdefault((path, start, end), []).append(reference)
                    else:
                        unmatched.setdefault((path, offset, reference["caller"], reference["callee"]),
                                             (shard, reference))
        if unlocated:
            summary_gaps.append(f"{unlocated} clangd call references beyond the per-edge location bound were not checked")
        clangd_names: dict[str, str] = {}
        for shard in inputs.clangd:
            for row in select_rows(shard.entities, fields=()):
                if str(row["identity"]) in referenced:
                    clangd_names[str(row["identity"])] = str(row.get("name") or "")
        symbols = _Symbols(links, clangd_names)
        for key, members in grouped.items():
            references = sorted(assigned.get(key, ()), key=lambda item: (item["offset"], item["callee"], item["caller"]))
            for fact in members:
                caller, callee = _call_parts(fact)
                upstreams = {canonical_json(item["shard"]): item["shard"] for item in references}
                consulted[fact.identity.value].extend(upstreams[name] for name in sorted(upstreams))
                if not references:
                    verdicts[fact.identity.value][Producer.CLANGD] = _Verdict(
                        CrossCheckState.NOT_COVERED, METHOD_CLANGD_SPAN, "no clangd CALLS reference in the call span")
                    continue
                rank = {"exact": 0, "ambiguous": 1, "different": 2}
                scored = []
                for reference in references:
                    callee_match = symbols.match(callee.get("symbol"), callee.get("display"), reference["callee"])
                    caller_match = symbols.match(caller.get("symbol"), caller.get("display"), reference["caller"])
                    scored.append(((rank[callee_match], rank[caller_match]), callee_match, caller_match, reference))
                _, callee_match, caller_match, reference = min(scored, key=lambda item: item[0])
                dispatch = str(callee.get("dispatch", ""))
                if callee_match == "exact" and caller_match == "exact":
                    verdict = _Verdict(CrossCheckState.AGREE, METHOD_CLANGD_SPAN)
                    out_relations.append(RelationRecord(
                        RelationKind.DERIVED_FROM, fact.identity.value, reference["callee"], True, 1.0, None,
                        {"rule": CROSS_CHECK_RULE, "producer": Producer.CLANGD.value, "method": METHOD_CLANGD_SPAN,
                         "reference": {name: reference[name] for name in ("path", "line", "column")}}))
                elif callee_match != "different":
                    verdict = _Verdict(CrossCheckState.PARTIAL, METHOD_CLANGD_SPAN,
                                       f"clangd callee matches by {callee_match} identity, caller by {caller_match}")
                    out_relations.append(RelationRecord(
                        RelationKind.DERIVED_FROM, fact.identity.value, reference["callee"], False, 0.5,
                        f"clangd reference matched with {callee_match} callee and {caller_match} caller identity",
                        {"rule": CROSS_CHECK_RULE, "producer": Producer.CLANGD.value, "method": METHOD_CLANGD_SPAN,
                         "reference": {name: reference[name] for name in ("path", "line", "column")}}))
                elif dispatch in _DYNAMIC or dispatch == Dispatch.UNRESOLVED_INDIRECT.value:
                    verdict = _Verdict(CrossCheckState.PARTIAL, METHOD_CLANGD_SPAN,
                                       f"clangd reports one static callee for a {dispatch} call")
                    out_relations.append(RelationRecord(
                        RelationKind.DERIVED_FROM, fact.identity.value, reference["callee"], False, 0.5,
                        f"clangd names a static callee for a {dispatch} call; it cannot confirm this candidate",
                        {"rule": CROSS_CHECK_RULE, "producer": Producer.CLANGD.value, "method": METHOD_CLANGD_SPAN,
                         "reference": {name: reference[name] for name in ("path", "line", "column")}}))
                else:
                    verdict = _Verdict(CrossCheckState.DISAGREE, METHOD_CLANGD_SPAN,
                                       "clangd resolves this call span to a different callee")
                    contradicting = sorted({item["callee"] for item in references})
                    for target in contradicting:
                        where = [item for item in references if item["callee"] == target]
                        first = where[0]
                        out_relations.append(RelationRecord(
                            RelationKind.CONTRADICTS, fact.identity.value, target, False, 0.5,
                            (f"clangd resolves the call at {first['path']}:{first['line']}:{first['column']} to "
                             f"{clangd_names.get(target) or target}; CodeQL resolves it to "
                             f"{callee.get('display') or 'an unresolved callee'}")[:1024],
                            {"rule": CROSS_CHECK_RULE, "producer": Producer.CLANGD.value,
                             "method": METHOD_CLANGD_SPAN, "codeql_callee": callee.get("symbol"),
                             "clangd_callee": target,
                             "references": [{name: item[name] for name in ("path", "line", "column")}
                                            for item in where]}))
                verdicts[fact.identity.value][Producer.CLANGD] = verdict
        for fact in calls:
            if _exact_location(fact) is None:
                verdicts[fact.identity.value][Producer.CLANGD] = _Verdict(
                    CrossCheckState.NOT_COVERED, METHOD_CLANGD_SPAN, "the fact has no exact call span")
        # clangd references no CodeQL span contains become secondary_only facts.
        for _, (shard, reference) in sorted(unmatched.items(), key=lambda item: item[0]):
            source = sources[reference["path"]]
            caller_name = clangd_names.get(reference["caller"]) or reference["caller"]
            callee_name = clangd_names.get(reference["callee"]) or reference["callee"]
            identity = fact_identity(Family.CALL_SITE, target_snapshot, {
                "scope_id": scope["scope_id"], "caller_symbol": reference["caller"], "path": reference["path"],
                "start_byte": reference["offset"], "end_byte": reference["offset"], "callee_name": callee_name})
            if identity.value in seen:
                continue
            seen.add(identity.value)
            location = SourceLocation(
                target_snapshot, reference["path"], source.sha256, reference["offset"], reference["offset"],
                reference["line"], reference["line"], reference["column"], reference["column"],
                {"producer": Producer.CLANGD.value, "line": reference["line"], "column": reference["column"]},
                "clangd-reference-point", 0.5, True)
            payload = _secondary_payload(
                family=Family.CALL_SITE, producer=shard, scope=scope,
                result={"caller": {"symbol": reference["caller"], "display": caller_name},
                        "callee": {"symbol": reference["callee"], "display": callee_name,
                                   "dispatch": Dispatch.SECONDARY_ONLY.value, "candidate_count": 1},
                        "argument_count": None, "in_loop": "unknown",
                        "secondary": {"producer": Producer.CLANGD.value,
                                      "reference": {name: reference[name] for name in ("path", "line", "column")}}},
                gaps=["secondary_only: no CodeQL call_site covers this clangd reference; this is missing CodeQL "
                      "coverage, not a CodeQL negative",
                      "location is the clangd reference point, not the call expression span"],
                producers=[{"name": Producer.CLANGD.value, "state": CrossCheckState.AGREE.value,
                            "method": METHOD_CLANGD_SPAN}])
            new_facts.append(GraphFact(identity, f"{caller_name} -> {callee_name}"[:256], payload, location))
            out_relations.append(RelationRecord(RelationKind.CONTAINS, reference["caller"], identity.value, True, 1.0,
                                                None, {"rule": CROSS_CHECK_RULE, "producer": Producer.CLANGD.value}))
            out_relations.append(RelationRecord(RelationKind.CALLS, identity.value, reference["callee"], True, 1.0,
                                                None, {"rule": CROSS_CHECK_RULE, "producer": Producer.CLANGD.value}))

    # LLVM IR: callee and caller name within the same translation unit; confirm or not cover only.
    if inputs.llvm_ir:
        # Only translation units with a CodeQL call can confirm or add anything, so only their edges are kept.
        call_paths = {fact.location.path for fact in calls if fact.location is not None}
        ir_callers: dict[str, tuple[str, str]] = {}
        for shard in inputs.llvm_ir:
            for row in select_rows(shard.entities, fields=()):
                path = str((row.get("location") or {}).get("path") or "")
                if path in call_paths:
                    ir_callers[str(row["identity"])] = (str(row.get("name") or ""), path)
                elif path:
                    ir_callers.pop(str(row["identity"]), None)
        ir_paths = {path for _, path in ir_callers.values()}
        pairs: dict[tuple[str, str], SecondaryShard] = {}
        for shard in inputs.llvm_ir:
            for relation in shard.relations:
                if relation.get("kind") == RelationKind.CALLS.value and str(relation["source_id"]) in ir_callers:
                    pairs.setdefault((str(relation["source_id"]), str(relation["target_id"])), shard)
        targets = {target for _, target in pairs}
        ir_callees: dict[str, str] = {}
        for shard in inputs.llvm_ir:
            for row in select_rows(shard.entities, fields=()):
                if str(row["identity"]) in targets and (row.get("location") or {}).get("path"):
                    ir_callees[str(row["identity"])] = str(row.get("name") or "")
        edges: dict[str, list[tuple[str, str, str, str, SecondaryShard]]] = {}
        for (caller_id, callee_id), shard in pairs.items():
            if callee_id in ir_callees:
                caller_name, path = ir_callers[caller_id]
                edges.setdefault(path, []).append((caller_name, ir_callees[callee_id], caller_id, callee_id, shard))
        for path in edges:
            edges[path].sort(key=lambda item: item[:4])
        codeql_callers: dict[str, set[str]] = {}
        for fact in calls:
            caller, callee = _call_parts(fact)
            location = fact.location
            path = location.path if location is not None else ""
            if path:
                codeql_callers.setdefault(path, set()).update(_names(caller.get("display")))
            if path not in ir_paths:
                verdicts[fact.identity.value][Producer.LLVM_IR] = _Verdict(
                    CrossCheckState.NOT_COVERED, METHOD_IR_NAME, "no LLVM IR translation unit for this path")
                continue
            caller_names, callee_names = _names(caller.get("display")), _names(callee.get("display"))
            match = next((edge for edge in edges.get(path, ()) if edge[0] in caller_names and edge[1] in callee_names),
                         None)
            if match is None:
                verdicts[fact.identity.value][Producer.LLVM_IR] = _Verdict(
                    CrossCheckState.NOT_COVERED, METHOD_IR_NAME, "no IR call with this caller and callee name")
                continue
            verdicts[fact.identity.value][Producer.LLVM_IR] = _Verdict(CrossCheckState.AGREE, METHOD_IR_NAME)
            consulted[fact.identity.value].append(match[4].upstream)
            out_relations.append(RelationRecord(
                RelationKind.DERIVED_FROM, fact.identity.value, match[3], False, 0.5,
                "LLVM IR call matched by caller and callee name within the same translation unit; IR has no "
                "call-site location", {"rule": CROSS_CHECK_RULE, "producer": Producer.LLVM_IR.value,
                                       "method": METHOD_IR_NAME}))
        # IR edges whose caller CodeQL covers but whose callee it never reports in that TU.
        reported = {(fact.location.path, name_caller, name_callee)
                    for fact in calls if fact.location is not None
                    for name_caller in _names(_call_parts(fact)[0].get("display"))
                    for name_callee in _names(_call_parts(fact)[1].get("display"))}
        for path in sorted(edges):
            source = sources.get(path)
            if source is None:
                continue
            for caller_name, callee_name, caller_id, callee_id, shard in edges[path]:
                if caller_name not in codeql_callers.get(path, set()) or (path, caller_name, callee_name) in reported:
                    continue
                identity = fact_identity(Family.CALL_SITE, target_snapshot, {
                    "scope_id": scope["scope_id"], "caller_symbol": caller_id, "path": path, "start_byte": 0,
                    "end_byte": source.size, "callee_name": callee_name})
                if identity.value in seen:
                    continue
                seen.add(identity.value)
                location = SourceLocation(target_snapshot, path, source.sha256, 0, source.size, 1,
                                          source.line_count, 1, 1,
                                          {"producer": Producer.LLVM_IR.value, "translation_unit": path},
                                          "ir-translation-unit", 0.5, True)
                payload = _secondary_payload(
                    family=Family.CALL_SITE, producer=shard, scope=scope,
                    result={"caller": {"symbol": caller_id, "display": caller_name},
                            "callee": {"symbol": callee_id, "display": callee_name,
                                       "dispatch": Dispatch.SECONDARY_ONLY.value, "candidate_count": 1},
                            "argument_count": None, "in_loop": "unknown",
                            "secondary": {"producer": Producer.LLVM_IR.value, "translation_unit": path}},
                    gaps=["secondary_only: no CodeQL call_site reports this LLVM IR call; this is missing CodeQL "
                          "coverage, not a CodeQL negative",
                          "location is the whole translation unit; IR carries no call-site location"],
                    producers=[{"name": Producer.LLVM_IR.value, "state": CrossCheckState.AGREE.value,
                                "method": METHOD_IR_NAME}])
                new_facts.append(GraphFact(identity, f"{caller_name} -> {callee_name}"[:256], payload, location))
                ambiguity = "LLVM IR call matched by name; IR carries no call-site location"
                out_relations.append(RelationRecord(RelationKind.CONTAINS, caller_id, identity.value, False, 0.5,
                                                    ambiguity, {"rule": CROSS_CHECK_RULE,
                                                                "producer": Producer.LLVM_IR.value}))
                out_relations.append(RelationRecord(RelationKind.CALLS, identity.value, callee_id, False, 0.5,
                                                    ambiguity, {"rule": CROSS_CHECK_RULE,
                                                                "producer": Producer.LLVM_IR.value}))

    # Clang AST: CallExpr nodes with a referencedDecl name, within the same translation unit.
    if inputs.clang_ast:
        wanted_names: dict[str, set[str]] = {}
        for fact in calls:
            if fact.location is not None:
                wanted_names.setdefault(fact.location.path, set()).update(_names(_call_parts(fact)[1].get("display")))
        tu_paths: set[str] = set()
        named_paths: set[str] = set()
        ast_calls: dict[tuple[str, str], tuple[str, SecondaryShard]] = {}  # lowest node identity per path and name
        for shard in inputs.clang_ast if wanted_names else ():
            for row in select_rows(shard.entities, fields=("kind", "referenced_decl"), where=("kind", "CallExpr"),
                                   paths=wanted_names):
                payload = row.get("payload") or {}
                path = str((row.get("location") or {}).get("path") or "")
                if payload.get("kind") != "CallExpr" or path not in wanted_names:
                    continue
                tu_paths.add(path)
                referenced_decl = payload.get("referenced_decl")
                name = referenced_decl.get("name") if isinstance(referenced_decl, Mapping) else None
                if not name:
                    continue
                named_paths.add(path)
                key, node_id = (path, str(name)), str(row["identity"])
                if key[1] in wanted_names[path] and (key not in ast_calls or node_id < ast_calls[key][0]):
                    ast_calls[key] = (node_id, shard)
        for fact in calls:
            _, callee = _call_parts(fact)
            path = fact.location.path if fact.location is not None else ""
            if path not in named_paths:
                reason = ("Clang AST CallExpr nodes carry no referencedDecl" if path in tu_paths
                          else "no Clang AST translation unit for this path")
                verdicts[fact.identity.value][Producer.CLANG_AST] = _Verdict(
                    CrossCheckState.NOT_COVERED, METHOD_AST_NAME, reason)
                continue
            match = next((ast_calls[(path, name)] for name in sorted(_names(callee.get("display")))
                          if (path, name) in ast_calls), None)
            if match is None:
                verdicts[fact.identity.value][Producer.CLANG_AST] = _Verdict(
                    CrossCheckState.NOT_COVERED, METHOD_AST_NAME, "no CallExpr names this callee")
                continue
            verdicts[fact.identity.value][Producer.CLANG_AST] = _Verdict(CrossCheckState.AGREE, METHOD_AST_NAME)
            consulted[fact.identity.value].append(match[1].upstream)
            out_relations.append(RelationRecord(
                RelationKind.DERIVED_FROM, fact.identity.value, match[0], False, 0.5,
                "Clang AST CallExpr matched by referenced callee name within the same translation unit",
                {"rule": CROSS_CHECK_RULE, "producer": Producer.CLANG_AST.value, "method": METHOD_AST_NAME}))

    # Tree-sitter: syntax call expressions at the CodeQL call span or callee name; written names, never resolution.
    if inputs.tree_sitter:
        native = LANGUAGE_ALIASES.get(str(scope.get("language") or "").strip().lower()) == "cpp"
        # path -> start byte -> end bytes of the CodeQL call spans.
        codeql_spans: dict[str, dict[int, tuple[int, ...]]] = {}
        for fact in calls:
            location = _exact_location(fact)
            if location is not None and location.path in sources:
                ends = codeql_spans.setdefault(location.path, {})
                known = ends.get(location.start_byte, ())
                if location.end_byte not in known:
                    ends[location.start_byte] = (*known, location.end_byte)
        # Kept: the syntax calls at CodeQL call spans, and the first MAX_SYNTAX_ONLY_FACTS of the others.
        # A file CodeQL exported no call in is not judged: whole-file absence is a coverage question, not a fact.
        parsed_paths: set[str] = set()
        at_span: dict[tuple[str, int, int], list[_SyntaxCall]] = {}
        at_name: dict[tuple[str, int, int], list[_SyntaxCall]] = {}
        orphans: list[tuple[tuple[str, int, int, str, str, int], _SyntaxCall]] = []
        orphan_count = 0
        # Every row outside these files is ignored, so without them no shard is read.
        for shard in inputs.tree_sitter if codeql_spans else ():
            parsed_paths |= _located_paths(shard.entities, codeql_spans)
            for row in select_rows(shard.entities, fields=("syntax",), where=_SYNTAX_CALL, paths=codeql_spans):
                location = row.get("location") or {}
                path = str(location.get("path") or "")
                syntax = (row.get("payload") or {}).get("syntax")
                if (path not in codeql_spans or not isinstance(syntax, Mapping)
                        or syntax.get("category") != "call_expression"):
                    continue
                start, end = location.get("start_byte"), location.get("end_byte")
                if not isinstance(start, int) or not isinstance(end, int) or location.get("ambiguous"):
                    continue
                spans = codeql_spans[path]
                callee, named = None, []
                anchor = syntax.get("name_span") if native else None
                if isinstance(anchor, Mapping):
                    first, last = anchor.get("start_byte"), anchor.get("end_byte")
                    if isinstance(first, int) and isinstance(last, int) and start <= first < last <= end:
                        callee = _written_callee(sources[path].data[first:last])
                        if callee is not None:
                            # The span starts at the name, or at the qualified name or receiver before it.
                            named = [(path, begin, stop) for begin in {first, first + callee.start}
                                     for stop in spans.get(begin, ())
                                     if first + callee.end <= stop <= end and (begin, stop) != (start, end)]
                enclosing = syntax.get("enclosing_definition")
                node = _SyntaxCall(
                    str(row["identity"]), str(syntax.get("written_name") or ""), callee.name if callee else None,
                    str(enclosing) if enclosing else None, shard, path, start, end,
                    int(location.get("start_line") or 0), int(location.get("end_line") or 0),
                    int(location.get("start_column") or 0), int(location.get("end_column") or 0))
                for key in named:
                    at_name.setdefault(key, []).append(node)
                if end in spans.get(start, ()):
                    node.covered = True
                    at_span.setdefault((path, start, end), []).append(node)
                if named or node.covered:
                    continue
                orphans.append(((*node.order(), orphan_count), node))
                orphan_count += 1
                if len(orphans) > 2 * MAX_SYNTAX_ONLY_FACTS:
                    orphans.sort(key=lambda item: item[0])
                    del orphans[MAX_SYNTAX_ONLY_FACTS:]
        for members in (*at_span.values(), *at_name.values()):
            members.sort(key=lambda item: (item.written, item.identity))
        payloads: dict[tuple[str, str], dict[str, Any]] = {}
        called: set[str] | None = None

        def matched(node: _SyntaxCall, method: str) -> dict[str, Any]:
            return payloads.setdefault((node.written, method), {
                "rule": CROSS_CHECK_RULE, "producer": Producer.TREE_SITTER.value, "method": method,
                "written_name": node.written[:256]})

        for fact in calls:
            location = _exact_location(fact)
            if location is None:
                verdicts[fact.identity.value][Producer.TREE_SITTER] = _Verdict(
                    CrossCheckState.NOT_COVERED, METHOD_TREE_SITTER_SPAN, "the fact has no exact call span")
                continue
            if location.path not in parsed_paths:
                verdicts[fact.identity.value][Producer.TREE_SITTER] = _Verdict(
                    CrossCheckState.NOT_COVERED, METHOD_TREE_SITTER_SPAN, "no tree-sitter shard parsed this path")
                continue
            _, callee_block = _call_parts(fact)
            display = str(callee_block.get("display") or "")
            name, implicit = _resolved_callee(display) if native else (None, False)
            key = (location.path, location.start_byte, location.end_byte)
            nodes, method = at_span.get(key), METHOD_TREE_SITTER_SPAN
            if not nodes:
                match = None
                for node in at_name.get(key, ()):
                    if name is not None and node.callee == name:
                        match, method = match or node, METHOD_TREE_SITTER_NAME
                        node.covered = True
                    elif not implicit or name == "operator()":
                        node.covered = True  # CodeQL does report the call written here, under another name
                if match is None:
                    verdicts[fact.identity.value][Producer.TREE_SITTER] = _Verdict(
                        CrossCheckState.NOT_COVERED, METHOD_TREE_SITTER_SPAN, "no syntax call expression at this span")
                    continue
                node = match
            else:
                names = _names(display)
                match = next((node for node in nodes if _names(node.written) & names
                              or name is not None and name == node.callee), None)
                node = match or nodes[0]
            if match is None and native:
                reason = None
                if implicit:
                    reason = "the compiler inserts this constructor, destructor, conversion or operator call"
                elif callee_block.get("dispatch") in _NAMED_DISPATCH:
                    # A call that names its function writes that name unless a macro does. A name the scope calls as
                    # a function, and never defines as a macro, is the exception that stays partial.
                    if called is None:
                        displays = (str(_call_parts(item)[1].get("display") or "") for item in calls)
                        called = {value for value, _ in map(_resolved_callee, displays) if value}
                        called -= {found.decode("ascii") for source in sources.values()
                                   for found in _MACRO_DEFINITION.findall(source.data)}
                    written = node.callee or _resolved_callee(node.written)[0]
                    if written is not None and written not in called:
                        reason = "the call comes from a macro expansion"
                if reason is not None:
                    verdicts[fact.identity.value][Producer.TREE_SITTER] = _Verdict(
                        CrossCheckState.NOT_COVERED, METHOD_TREE_SITTER_SPAN,
                        f"syntax writes {node.written[:120]!r}, not {display[:120]!r}: {reason}")
                    continue
            consulted[fact.identity.value].append(node.shard.upstream)
            if match is not None:
                verdicts[fact.identity.value][Producer.TREE_SITTER] = _Verdict(CrossCheckState.AGREE, method)
                out_relations.append(RelationRecord(
                    RelationKind.DERIVED_FROM, fact.identity.value, node.identity, True, 1.0, None,
                    matched(node, method)))
            else:
                detail = (f"syntax writes {node.written[:120]!r} where CodeQL resolves "
                          f"{(display or 'an unresolved callee')[:120]!r}; written names do not "
                          "resolve callees")
                verdicts[fact.identity.value][Producer.TREE_SITTER] = _Verdict(
                    CrossCheckState.PARTIAL, METHOD_TREE_SITTER_SPAN, detail)
                out_relations.append(RelationRecord(
                    RelationKind.DERIVED_FROM, fact.identity.value, node.identity, False, 0.5, detail[:1024],
                    matched(node, METHOD_TREE_SITTER_SPAN)))
        # Only a compiler-inserted call sits at the callee name of these, so CodeQL does not report the written call.
        for node in {id(node): node for members in at_name.values() for node in members if not node.covered}.values():
            orphans.append(((*node.order(), orphan_count), node))
            orphan_count += 1
        del codeql_spans, at_span, at_name  # freed before the updated facts are built
        orphans.sort(key=lambda item: item[0])
        # Syntax calls in files CodeQL covers, at spans CodeQL reports no call for: bounded secondary_only facts.
        if orphan_count > MAX_SYNTAX_ONLY_FACTS:
            summary_gaps.append(f"{orphan_count - MAX_SYNTAX_ONLY_FACTS} tree-sitter call expressions without a "
                                f"CodeQL call site beyond the {MAX_SYNTAX_ONLY_FACTS} bound were not published")
        for (path, start, end, *_), node in orphans[:MAX_SYNTAX_ONLY_FACTS]:
            source = sources[path]
            caller = node.enclosing or f"tree-sitter:{path}"
            written = node.written or "<unnamed call>"
            identity = fact_identity(Family.CALL_SITE, target_snapshot, {
                "scope_id": scope["scope_id"], "caller_symbol": caller, "path": path, "start_byte": start,
                "end_byte": end, "callee_name": written})
            if identity.value in seen:
                continue
            seen.add(identity.value)
            location = SourceLocation(
                target_snapshot, path, source.sha256, start, end, node.line, node.end_line or node.line,
                node.column, node.end_column or node.column,
                {"producer": Producer.TREE_SITTER.value, "ast_node": node.identity},
                "tree-sitter-call-expression", 1.0, False)
            payload = _secondary_payload(
                family=Family.CALL_SITE, producer=node.shard, scope=scope,
                result={"caller": {"symbol": node.enclosing, "display": None},
                        "callee": {"symbol": None, "display": written, "dispatch": Dispatch.SECONDARY_ONLY.value,
                                   "candidate_count": 0},
                        "argument_count": None, "in_loop": "unknown",
                        "secondary": {"producer": Producer.TREE_SITTER.value, "ast_node": node.identity,
                                      "written_name": written[:256]}},
                gaps=["secondary_only: no CodeQL call_site covers this syntax call expression; this is missing "
                      "CodeQL coverage, not a CodeQL negative",
                      "the callee is a written name from syntax; it is not resolved"],
                producers=[{"name": Producer.TREE_SITTER.value, "state": CrossCheckState.AGREE.value,
                            "method": METHOD_TREE_SITTER_SPAN}])
            new_facts.append(GraphFact(identity, f"{written} (syntax call)"[:256], payload, location))
            if node.enclosing:
                out_relations.append(RelationRecord(RelationKind.CONTAINS, node.enclosing, identity.value, True,
                                                    1.0, None, {"rule": CROSS_CHECK_RULE,
                                                                "producer": Producer.TREE_SITTER.value}))

    updated: list[GraphFact] = []
    states: dict[str, int] = {state.value: 0 for state in CrossCheckState}
    for fact in facts:
        payload = dict(fact.payload)
        producers: list[dict[str, Any]] = []
        state = CrossCheckState.NOT_COVERED
        if fact.family is Family.CALL_SITE:
            fact_verdicts = verdicts[fact.identity.value]
            state = _combine(fact_verdicts)
            for producer in sorted(fact_verdicts, key=lambda item: item.value):
                verdict = fact_verdicts[producer]
                entry: dict[str, Any] = {"name": producer.value, "state": verdict.state.value, "method": verdict.method}
                if verdict.detail:
                    entry["detail"] = verdict.detail
                producers.append(entry)
            if state is not CrossCheckState.NOT_COVERED:
                upstream = {canonical_json(item): dict(item) for item in payload.get("upstream", ())}
                upstream.update({canonical_json(item): dict(item) for item in consulted[fact.identity.value]})
                payload["upstream"] = [upstream[key] for key in sorted(upstream)]
        payload["cross_check"] = {"rule": CROSS_CHECK_RULE, "state": state.value, "producers": producers}
        payload["admissibility"] = admissibility(payload)
        states[state.value] += 1
        updated.append(replace(fact, payload=payload))
    all_facts = sorted([*updated, *new_facts], key=lambda item: item.identity.value)
    if len({item.identity.value for item in all_facts}) != len(all_facts):
        raise ValueError("cross-check produced duplicate fact identities")
    secondary_counts: dict[str, int] = {}
    for fact in new_facts:
        name = fact.payload["producer"]["name"]
        secondary_counts[name] = secondary_counts.get(name, 0) + 1
    summary = {
        "rule": CROSS_CHECK_RULE, "scope_id": scope["scope_id"], "states": states,
        "secondary_only": dict(sorted(secondary_counts.items())),
        "producers": {producer.value: [shard.upstream for shard in shards]
                      for producer, shards in ((Producer.CLANGD, inputs.clangd), (Producer.LLVM_IR, inputs.llvm_ir),
                                               (Producer.CLANG_AST, inputs.clang_ast),
                                               (Producer.TREE_SITTER, inputs.tree_sitter)) if shards},
        "symbol_links": sum(1 for relation in relations if relation.kind is RelationKind.SAME_AS),
        "gaps": list(dict.fromkeys(summary_gaps)),
    }
    return CrossCheckResult(tuple(all_facts), _relations_unique(out_relations), summary)
