"""Which function nodes of a graph are one definition.

Each tool reports a function with its own lines: CodeQL often only the line of its name, tree-sitter the whole
definition. Such nodes stay separate records, and what one tool knows (calls, an entry point) hangs on another node
than what the next one knows (a sink). Nodes are one definition when they have the same file, language and name,
qualified names that do not contradict each other, and lines that are the same definition's. A name alone never
joins anything: overloads, methods of other classes and a declaration elsewhere stay on their own.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping
import re
from typing import Any, NamedTuple

# Attributes, template parameters and a result type may stand on lines before the one with the name.
_LINES_BEFORE_NAME = 8
_UNNAMED = re.compile(r"\((?:anonymous|unnamed) namespace\)::|<unnamed>::")
_ARGUMENTS = re.compile(r"<[^<>]*>|\([^()]*\)")
_SEPARATORS = re.compile(r"::|->|[.#$/\\]")


class _Definition(NamedTuple):
    node_id: str
    start: int
    end: int
    names: tuple[str, ...]
    in_bytes: tuple[int, int] | None
    in_columns: tuple[int, int] | None


def _name_parts(qualified_name: str) -> tuple[str, ...]:
    text, count = _UNNAMED.sub("", qualified_name), 1
    while count:
        text, count = _ARGUMENTS.subn("", text)
    return tuple(part.strip() for part in _SEPARATORS.split(text) if part.strip())


def _span(location: Mapping[str, Any], first: str, last: str) -> tuple[int, int] | None:
    start, end = location.get(first), location.get(last)
    return (start, end) if type(start) is int and type(end) is int and start < end else None


def _definition(node: Mapping[str, Any]) -> _Definition:
    start = int(node.get("start_line") or 0)
    location = node.get("location")
    location = location if isinstance(location, Mapping) else {}
    one_line = location.get("start_line") == location.get("end_line")
    return _Definition(str(node["node_id"]), start, max(start, int(node.get("end_line") or start)),
                       _name_parts(str(node.get("qualified_name") or "")), _span(location, "start_byte", "end_byte"),
                       _span(location, "start_column", "end_column") if one_line else None)


def _contradict(one: _Definition, other: _Definition) -> bool:
    shared = min(len(one.names), len(other.names))
    if shared and one.names[-shared:] != other.names[-shared:]:
        return True
    spans = [(one.in_bytes, other.in_bytes)]
    if one.start == other.start:
        spans.append((one.in_columns, other.in_columns))
    return any(first and second and (first[1] <= second[0] or second[1] <= first[0]) for first, second in spans)


def _is_part_of(node: _Definition, whole: _Definition) -> bool:
    """If these are the lines of one definition. ``whole`` has at least as many of them."""
    if node.start == whole.start:
        return True
    if node.start > whole.end or node.end < whole.start:
        return False
    return node.end == whole.end or (node.start == node.end and node.start > whole.start)


def definition_key(node: Mapping[str, Any]) -> tuple[str, str, str]:
    """Only nodes with the same key can be one definition."""
    return str(node.get("path") or ""), str(node.get("name") or ""), str(node.get("language") or "unknown")


def same_definitions(nodes: Iterable[Mapping[str, Any]]) -> list[tuple[str, ...]]:
    """The node IDs of each definition that has more than one node, of nodes with one ``definition_key``.

    A node that fits two definitions equally well, as with two overloads on one line, joins neither.
    """
    by_start: dict[int, list[list[_Definition]]] = defaultdict(list)
    for node in sorted(map(_definition, nodes), key=lambda node: (
            node.start - node.end, node.start, node.in_bytes is None, node.node_id)):
        for distance in range(_LINES_BEFORE_NAME + 1):   # The innermost definition begins closest to the node.
            fitting = [group for group in by_start.get(node.start - distance, ())
                       if _is_part_of(node, group[0]) and not any(_contradict(node, other) for other in group)]
            if fitting:
                break
        if len(fitting) == 1:
            fitting[0].append(node)
        else:
            by_start[node.start].append([node])
    return [tuple(sorted(node.node_id for node in group))
            for groups in by_start.values() for group in groups if len(group) > 1]


__all__ = ["definition_key", "same_definitions"]
