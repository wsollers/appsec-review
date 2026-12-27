"""Which function nodes of a graph are one definition.

Each tool reports a function with its own lines: CodeQL often only the line of its name, tree-sitter the whole
definition. Such nodes stay separate records, and what one tool knows (calls, an entry point) hangs on another node
than what the next one knows (a sink). Nodes are one definition when they have the same file, language and name,
qualified names that do not contradict each other, and lines that are the same definition's. A name alone never
joins anything: overloads, methods of other classes, a class and its constructor, and a declaration elsewhere stay
on their own.

A path search treats all nodes of a definition as one function. The first node of its group stands for it.

A template is one definition with an own node for each set of its arguments. A path that calls one of these
instances must not go on over the calls of another one, so each is a function of its own in a path search. What the
source text says of the template (the nodes from tree-sitter: calls, sinks) holds for every instance.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator, Mapping
import re
from typing import Any, NamedTuple

# Attributes, template parameters and a result type may stand on lines before the one with the name.
_LINES_BEFORE_NAME = 8
_UNNAMED = re.compile(r"\((?:anonymous|unnamed) namespace\)::|<unnamed>::")
_ARGUMENTS = re.compile(r"<[^<>]*>|\([^()]*\)")
_NOT_ARGUMENTS = re.compile(r"<(?:lambda|anonymous|unnamed)[^<>]*>|\([^()]*\)")
_SEPARATORS = re.compile(r"::|->|[.#$/\\]")
_KEYWORDS = frozenset({"class", "struct", "union", "enum", "final"})   # A parser can take one for a scope's name.
_PARSERS = frozenset({"tree_sitter", "tree-sitter"})


class Definition(NamedTuple):
    """All nodes of one function definition; the first stands for it.

    ``instances`` are the nodes of each instance, if a template has several. The other nodes are the template's own.
    """

    nodes: tuple[str, ...]
    instances: tuple[tuple[str, ...], ...] = ()

    def functions(self) -> dict[str, str]:
        """Each node with the one that stands for its function on a path."""
        return {**dict.fromkeys(self.nodes, self.nodes[0]),
                **{node_id: instance[0] for instance in self.instances for node_id in instance}}


class _Node(NamedTuple):
    node_id: str
    entry: int   # 0 if the operator listed it as an entry point, 1 if it is another one, 2 if none.
    start: int
    end: int
    names: tuple[str, ...]
    in_bytes: tuple[int, int] | None
    in_columns: tuple[int, int] | None
    whole: bool      # If the bytes are those of the whole definition, as the syntax tree has it.
    arguments: str   # Of a template instance. Empty for a node of the source text.


def _name_parts(qualified_name: str) -> tuple[str, ...]:
    text, count = _UNNAMED.sub("", qualified_name), 1
    while count:
        text, count = _ARGUMENTS.subn("", text)
    return tuple(part.strip() for part in _SEPARATORS.split(text) if part.strip() and part.strip() not in _KEYWORDS)


def _template_arguments(node: Mapping[str, Any], producers: Iterable[str]) -> str:
    if not _PARSERS.isdisjoint(producers):
        return ""
    text, count = _UNNAMED.sub("", str(node.get("qualified_name") or "")), 1
    while count:
        text, count = _NOT_ARGUMENTS.subn("", text)
    first, last = text.find("<"), text.rfind(">")
    named = "".join(text[first:last + 1].split()) if 0 <= first < last else ""
    stated = {str(item["template_arguments"]) for item in node.get("evidence") or ()
              if isinstance(item, Mapping) and item.get("template_arguments")}
    return named + "".join(sorted(stated))


def _span(location: Mapping[str, Any], first: str, last: str) -> tuple[int, int] | None:
    start, end = location.get(first), location.get(last)
    return (start, end) if type(start) is int and type(end) is int and start < end else None


class _Group:
    """Nodes of one definition, and one of each sort of them: a template can have thousands of alike instances."""

    def __init__(self, first: _Node) -> None:
        self.first, self.nodes, self._sorts = first, [], {}
        self.add(first)

    def add(self, node: _Node) -> None:
        self.nodes.append(node)
        self._sorts.setdefault((node.start, node.names, node.in_bytes, node.in_columns, node.whole), node)

    def fits(self, node: _Node) -> bool:
        return _is_part_of(node, self.first) and not any(_contradict(node, other) for other in self._sorts.values())


def _described(node: Mapping[str, Any]) -> _Node:
    start = int(node.get("start_line") or 0)
    location = node.get("location")
    location = location if isinstance(location, Mapping) else {}
    one_line = location.get("start_line") == location.get("end_line")
    entry = 0 if node.get("declared_entry_points") else 1 if node.get("is_entrypoint") else 2
    producers = node.get("producers") or ()
    return _Node(str(node["node_id"]), entry, start, max(start, int(node.get("end_line") or start)),
                 _name_parts(str(node.get("qualified_name") or "")), _span(location, "start_byte", "end_byte"),
                 _span(location, "start_column", "end_column") if one_line else None,
                 "tree_sitter" in producers, _template_arguments(node, producers))


def _inside(part: tuple[int, int] | None, whole: tuple[int, int] | None) -> bool:
    return part is not None and whole is not None and whole[0] <= part[0] and part[1] <= whole[1]


def _names_agree(one: _Node, other: _Node) -> bool:
    short, long = sorted((one.names, other.names), key=len)
    if not short or short == long[-len(short):]:
        return True
    if one.start != other.start or not (_inside(one.in_bytes, other.in_bytes) or _inside(other.in_bytes, one.in_bytes)):
        return False
    # One place in the text, and one tool leaves out a scope: ``Outer::put`` for ``Outer::Inner::put``.
    rest = iter(long)
    return short[-1] == long[-1] and all(part in rest for part in short) and long.count(long[-1]) == short.count(long[-1])


def _is_constructor(names: tuple[str, ...]) -> bool:
    return len(names) > 1 and names[-1].lstrip("~") == names[-2]


def _contradict(one: _Node, other: _Node) -> bool:
    if not _names_agree(one, other):
        return True
    if one.start != other.start and _is_constructor(one.names) != _is_constructor(other.names):
        return True   # A class has the name of its constructor.
    if one.whole and other.whole and one.in_bytes and other.in_bytes and one.in_bytes != other.in_bytes:
        return True
    spans = [(one.in_bytes, other.in_bytes)]
    if one.start == other.start:
        spans.append((one.in_columns, other.in_columns))
    return any(first and second and (first[1] <= second[0] or second[1] <= first[0]) for first, second in spans)


def _is_part_of(node: _Node, whole: _Node) -> bool:
    """If these are the lines of one definition. ``whole`` has at least as many of them."""
    if node.start == whole.start:
        return True
    if node.start > whole.end or node.end < whole.start:
        return False
    return node.end == whole.end or (node.start == node.end and node.start > whole.start)


def _innermost(node: _Node, groups: list[_Group]) -> list[_Group]:
    """Of definitions inside each other, as a class on one line and its constructor, the one closest to the node."""
    if len(groups) < 2 or any(not _inside(node.in_bytes, group.first.in_bytes) for group in groups):
        return groups
    inner = min(groups, key=lambda group: group.first.in_bytes[1] - group.first.in_bytes[0])
    return [inner] if all(_inside(inner.first.in_bytes, group.first.in_bytes) for group in groups) else groups


def definition_key(node: Mapping[str, Any]) -> tuple[str, str, str]:
    """Only nodes with the same key can be one definition."""
    return str(node.get("path") or ""), str(node.get("name") or ""), str(node.get("language") or "unknown")


def _divided(group: list[_Node]) -> list[Definition]:
    """The instances of a template that has a node of its own, or else each instance as one definition."""
    group = sorted(group, key=lambda node: node.entry)
    instances: dict[str, list[str]] = defaultdict(list)
    for node in group:
        if node.arguments:
            instances[node.arguments].append(node.node_id)
    if len(instances) < 2:
        return [Definition(tuple(node.node_id for node in group))]
    own = [node.node_id for node in group if not node.arguments]
    if not own:
        return [Definition(tuple(nodes)) for nodes in instances.values()]
    return [Definition((*own, *(node.node_id for node in group if node.arguments)), tuple(map(tuple, instances.values())))]


def same_definitions(nodes: Iterable[Mapping[str, Any]]) -> list[Definition]:
    """Each definition that has more than one node, of nodes with one ``definition_key``.

    A node that fits two definitions equally well, as with two overloads on one line, joins neither. The first node
    is one of the template's own if there are instances, then an entry point, and then the one with the most lines.
    """
    by_start: dict[int, list[_Group]] = defaultdict(list)
    for node in sorted(map(_described, nodes), key=lambda node: (
            node.start - node.end, node.start, node.in_bytes is None,
            node.in_bytes[0] - node.in_bytes[1] if node.in_bytes else 0, node.node_id)):
        for distance in range(_LINES_BEFORE_NAME + 1):   # The innermost definition begins closest to the node.
            fitting = _innermost(node, [group for group in by_start.get(node.start - distance, ()) if group.fits(node)])
            if fitting:
                break
        if len(fitting) == 1:
            fitting[0].add(node)
        else:
            by_start[node.start].append(_Group(node))
    return [definition for groups in by_start.values() for group in groups if len(group.nodes) > 1
            for definition in _divided(group.nodes) if len(definition.nodes) > 1]


def shared_keys(functions: Iterable[tuple[str, Mapping[str, Any]]]) -> list[list[str]]:
    """The node IDs with one ``definition_key``, for each key with more than one node."""
    named: dict[tuple[str, str, str], list[str]] = defaultdict(list)
    for node_id, node in functions:
        named[definition_key(node)].append(node_id)
    return [node_ids for node_ids in named.values() if len(node_ids) > 1]


def all_definitions(functions: Iterable[tuple[str, Mapping[str, Any]]], read: Callable[[str], Mapping[str, Any]]
                    ) -> Iterator[Definition]:
    """The definitions with more than one node, of all functions of a graph. ``read`` gives a full record."""
    for node_ids in shared_keys(functions):
        yield from same_definitions(map(read, node_ids))


def standing_for(functions: Iterable[tuple[str, Mapping[str, Any]]], read: Callable[[str], Mapping[str, Any]]
                 ) -> dict[str, str]:
    """Each node that is not the first of its definition, with the one that is. Instances count as one definition."""
    return {node_id: definition.nodes[0] for definition in all_definitions(functions, read)
            for node_id in definition.nodes[1:]}


def between_functions(edge: Mapping[str, Any], source_id: str, target_id: str) -> Mapping[str, Any]:
    """The edge from one function to another. It keeps the nodes it really connects if they are other ones."""
    moved = {f"edge_{end}": edge[end] for end, node_id in (("source_id", source_id), ("target_id", target_id))
             if edge[end] != node_id}
    return {**edge, **moved, "source_id": source_id, "target_id": target_id} if moved else edge


__all__ = ["Definition", "all_definitions", "between_functions", "definition_key", "same_definitions", "shared_keys",
           "standing_for"]
