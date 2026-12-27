"""The accepted tree-sitter rows of one path, held as columns of numbers.

A row as the retrieval store returns it (dictionaries around its text, payload and location) takes about 5,700
bytes, and the generated and largest files of a game hold more than 100,000 of them. The slice code only asks for
a node's type, field, name, lines, columns, parent and children, so :class:`FileNodes` keeps exactly those, about
60 bytes per node. That is why no count decides which files get a syntax slice.

A node is its index in the columns. Nodes are added in row-identity order, and that order settles ties.

A row whose payload cannot be read is remembered by its lines alone. Only the function around those lines is
affected; every other function of the file keeps its syntax rows.
"""
from __future__ import annotations

from array import array
from bisect import bisect_left, bisect_right
from collections.abc import Iterable, Iterator, Mapping
from typing import Any

from appsec_review.retrieval.syntax_contract import SCHEMA as SYNTAX_SCHEMA

# Matches jobs.job_tree_sitter_ast.normalize.NORMALIZER_SCHEMA (not imported: review must not load jobs).
NORMALIZER_SCHEMA = "appsec-review/tree-sitter-normalizer/1"
_NORMALIZED = 1
_PARENT = 2
_NAME_BYTES = 80                        # one distinct name's string and table slots, without its characters


def _int(value: Any) -> int | None:
    return value if type(value) is int else None


def _is_ordinal(native_id: Any) -> bool:
    return native_id == "root" or (isinstance(native_id, str) and bool(native_id)
                                   and all(part.isdecimal() for part in native_id.split("/")))


class FileNodes:
    """The nodes of one file version: :meth:`add` every row in identity order, then :meth:`finish`."""

    def __init__(self) -> None:
        self.language: str | None = None
        self.projected = False              # some row carries the syntax projection
        self.structured = False             # some normalized row names its place in the tree
        self.root = -1
        self.root_has_error = False
        self.unreadable: list[tuple[int, int]] = []
        self.first, self.last = array("i"), array("i")
        self.start_column, self.end_column = array("i"), array("i")
        self.parent, self.depth = array("i"), array("i")
        self._child, self._kind, self._field, self._written = array("i"), array("i"), array("i"), array("i")
        self._flags = array("B")
        self._names: list[str | None] = [None]
        self._ids: dict[str, int] = {}
        self._faults: list[tuple[int, int]] = []
        self._by_parent, self._parents = array("i"), array("i")
        self._ref_line, self._ref_name, self._ref_node = array("i"), array("i"), array("i")
        self._native: dict[str, int] = {}
        self._pending: list[tuple[int, int, int, str, int]] = []
        self._callees: set[tuple[int, int]] = set()

    def _intern(self, value: Any) -> int:
        if not isinstance(value, str):
            return 0
        found = self._ids.get(value)
        if found is None:
            found = self._ids[value] = len(self._names)
            self._names.append(value)
        return found

    def add(self, native_id: Any, name: Any, payload: Mapping[str, Any] | None, location: Mapping[str, Any]) -> None:
        """One row; ``payload`` is ``None`` when it could not be read."""
        first, last = _int(location.get("start_line")), _int(location.get("end_line"))
        if payload is None and native_id == "root":
            payload = {"has_error": True}   # it spans the whole file; its faults are known from their own rows
        elif payload is None:
            self.unreadable.append((first or 1, last or first or 1))
            return
        if self.language is None and isinstance(payload.get("language"), str):
            self.language = payload["language"]
        kind, field = payload.get("grammar_native_type"), payload.get("field")
        normalized = payload.get("schema") == NORMALIZER_SCHEMA and isinstance(kind, str)
        syntax = payload.get("syntax") if isinstance(payload.get("syntax"), Mapping) else {}
        written = syntax.get("written_name")
        node = -1
        if _is_ordinal(native_id) and native_id not in self._native:
            node = self._native[native_id] = len(self.first)
            located = first is not None and last is not None
            self.first.append(first if located else 0)
            self.last.append(last if located else -1)
            for column, key in ((self.start_column, "start_column"), (self.end_column, "end_column")):
                value = _int(location.get(key))
                column.append(-1 if value is None else value)
            is_root = native_id == "root"
            self.depth.append(0 if is_root else native_id.count("/") + 1)
            self._child.append(0 if is_root else int(native_id.rpartition("/")[2]))
            self._kind.append(self._intern(str(kind or name or "")))
            self._field.append(self._intern(field))
            self._written.append(self._intern(written))
            self._flags.append(_NORMALIZED if normalized else 0)
            self.structured = self.structured or normalized
            if payload.get("error") or payload.get("missing"):
                self._faults.append((self.first[node], self.last[node]))
            if is_root:
                self.root, self.root_has_error = node, bool(payload.get("has_error"))
        if not normalized or syntax.get("schema") != SYNTAX_SCHEMA:
            return
        self.projected = True
        category = syntax.get("category")
        if category == "call_expression":
            span = syntax.get("name_span")
            if isinstance(span, Mapping) and _int(span.get("start_byte")) is not None:
                self._callees.add((span["start_byte"], _int(span.get("end_byte")) or -1))
        elif category == "reference" and isinstance(written, str) and written and first is not None and first >= 1:
            start, end = _int(location.get("start_byte")), _int(location.get("end_byte"))
            self._pending.append((first, -1 if start is None else start, -1 if end is None else end, written, node))

    def finish(self) -> None:
        """Link parents and children and order the references; nothing may be added afterwards."""
        self.parent = array("i", bytes(self.parent.itemsize * len(self.first)))
        for native_id, node in self._native.items():
            above = -1 if native_id == "root" else self._native.get(native_id.rpartition("/")[0] or "root", -1)
            self.parent[node] = above
            if above >= 0:
                self._flags[above] |= _PARENT
        self._by_parent = array("i", sorted(range(len(self.first)), key=lambda n: (self.parent[n], self._child[n])))
        self._parents = array("i", (self.parent[node] for node in self._by_parent))
        seen: tuple[int, int, int] | None = None
        for line, start, end, written, node in sorted(self._pending):
            if (line, start, end) == seen or (start, end) in self._callees:
                continue
            seen = line, start, end
            self._ref_line.append(line)
            self._ref_name.append(self._intern(written))
            self._ref_node.append(node)
        self._native, self._pending, self._callees = {}, [], set()

    @property
    def size(self) -> int:
        """About how many bytes the nodes take."""
        columns = (self.first, self.last, self.start_column, self.end_column, self.parent, self.depth, self._child,
                   self._kind, self._field, self._written, self._flags, self._by_parent, self._parents,
                   self._ref_line, self._ref_name, self._ref_node)
        return (sum(column.itemsize * len(column) for column in columns)
                + sum(_NAME_BYTES + len(name) for name in self._ids)
                + 100 * (len(self._faults) + len(self.unreadable)))

    def kind(self, node: int) -> str:
        return self._names[self._kind[node]] or ""

    def field(self, node: int) -> str | None:
        return self._names[self._field[node]]

    def written(self, node: int) -> str | None:
        return self._names[self._written[node]]

    def normalized(self, node: int) -> bool:
        return bool(self._flags[node] & _NORMALIZED)

    def is_leaf(self, node: int) -> bool:
        return not self._flags[node] & _PARENT

    def children(self, node: int) -> array:
        """The node's children in source order."""
        return self._by_parent[bisect_left(self._parents, node):bisect_right(self._parents, node)]

    def containing(self, line: int) -> list[int]:
        return [node for node, (first, last) in enumerate(zip(self.first, self.last)) if first <= line <= last]

    def faulty(self, first: int, last: int) -> bool:
        """Whether the parser reported an error or a missing token in these lines."""
        return any(start <= last and end >= first for start, end in self._faults)

    def unreadable_in(self, first: int, last: int) -> bool:
        """Whether a row in these lines could not be read; one that begins before and ends after them is not in them."""
        return any(start <= last and end >= first and not (start < first and end > last)
                   for start, end in self.unreadable)

    def unreadable_around(self, line: int, first: int | None = None, last: int | None = None) -> bool:
        """Whether a row around ``line`` could not be read; one around all of ``first``..``last`` does not count."""
        return any(start <= line <= end and not (first is not None and last is not None and start <= first
                                                 and end >= last)
                   for start, end in self.unreadable)

    @property
    def has_references(self) -> bool:
        return bool(self._ref_line)

    def references(self, first: int, last: int) -> Iterator[tuple[int, str, int]]:
        """``(line, name, node)`` of every identifier written in these lines; ``node`` is -1 without a place."""
        for index in range(bisect_left(self._ref_line, first), bisect_right(self._ref_line, last)):
            yield self._ref_line[index], self._names[self._ref_name[index]] or "", self._ref_node[index]


class SyntaxTable:
    """Every ``ast_node`` row of one path. ``len`` counts the rows, so a file without any is false."""

    def __init__(self) -> None:
        self._files: dict[tuple[Any, Any], FileNodes] = {}
        self._rows = 0

    @classmethod
    def of(cls, rows: "SyntaxTable | Iterable[Any] | None") -> "SyntaxTable | None":
        """``rows`` as a table: itself, or plain rows in the retrieval store's shape."""
        if rows is None or isinstance(rows, cls):
            return rows
        table = cls()
        for row in sorted((row for row in rows if isinstance(row, Mapping)), key=lambda row: str(row.get("identity"))):
            payload, location = row.get("payload"), row.get("location")
            table.add(row.get("native_id"), row.get("name"), payload if isinstance(payload, Mapping) else {},
                      location if isinstance(location, Mapping) else {})
        table.finish()
        return table

    def add(self, native_id: Any, name: Any, payload: Mapping[str, Any] | None, location: Mapping[str, Any]) -> None:
        key = location.get("path"), location.get("file_sha256")
        nodes = self._files.get(key)
        if nodes is None:
            nodes = self._files[key] = FileNodes()
        nodes.add(native_id, name, payload, location)
        self._rows += 1

    def finish(self) -> None:
        for nodes in self._files.values():
            nodes.finish()

    @property
    def size(self) -> int:
        return sum(nodes.size for nodes in self._files.values())

    def __len__(self) -> int:
        return self._rows

    def file(self, file_sha256: str, path: str | None = None) -> FileNodes | None:
        """The nodes of the file version with this hash (of ``path`` only, when given)."""
        if path is not None:
            return self._files.get((path, file_sha256))
        return next((nodes for (_path, sha), nodes in self._files.items() if sha == file_sha256), None)


__all__ = ["FileNodes", "NORMALIZER_SCHEMA", "SyntaxTable"]
