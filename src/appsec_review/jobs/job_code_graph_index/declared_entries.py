"""Finds the graph's nodes for the functions that the operator listed as receivers of outside data.

The list and its format: ``config/declared_entry_points.py``. The text of the source decides which definitions
an entry means, with the scanner that security tagging uses, because most C++ nodes have no class name. A
definition inside a class body has none in the text either; there the full name in the graph decides.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
import re
from typing import Any

from appsec_review.config.declared_entry_points import MAX_FAMILY, DeclaredEntryPoint, name_regex
from appsec_review.graph.declared_definitions import MAX_DECLARED_SOURCE_BYTES, definition_lines, source_lines
from appsec_review.reachability.declared import split_name

# How an entry shows in ``entrypoint_sources``. Only the first stands for input that surely comes from outside.
DECLARED_SOURCE = "declared_entry_point"
DECLARED_LOCAL_SOURCE = "declared_local_entry_point"
DECLARED_POSSIBLE_SOURCE = "declared_possible_entry_point"
DECLARED_SOURCES = (DECLARED_SOURCE, DECLARED_LOCAL_SOURCE, DECLARED_POSSIBLE_SOURCE)
MAX_ENTRIES_PER_NODE = 8

NO_FILE = "no file with functions in the graph has such a path"
NO_FUNCTION = "the matching files have no such function definition"
NOT_IN_GRAPH = "the graph has no function at the matching definitions"
UNREADABLE = "the source of a matching file could not be read, and no other file has such a definition"


@dataclass(frozen=True, slots=True)
class Definition:
    """One function definition that an entry means, and the graph's nodes for it."""

    entry: int
    path: str
    line: int
    node_ids: tuple[str, ...]


def declared_source(entry: DeclaredEntryPoint) -> str:
    if not entry.certain:
        return DECLARED_POSSIBLE_SOURCE
    return DECLARED_LOCAL_SOURCE if entry.sender == "local_user" else DECLARED_SOURCE


def declared_record(entry: DeclaredEntryPoint, path: str, line: int) -> dict[str, Any]:
    """What a node says about an entry. ``position`` is the place in the operator's list, from 0."""
    return {"position": entry.position, "path": path, "line": line, "sender": entry.sender,
            "certain": entry.certain, "source": declared_source(entry),
            **({"parameter": entry.parameter} if entry.parameter else {}),
            **({"parameter_type": entry.parameter_type} if entry.parameter_type else {})}


def declared_strength(record: Mapping[str, Any]) -> tuple[int, int]:
    """The order in which several entries for one function count."""
    return DECLARED_SOURCES.index(record["source"]), record["position"]


class DeclaredResolver:
    """Goes through the files that the entries name; ``gaps`` is complete afterwards."""

    def __init__(self, entries: Sequence[DeclaredEntryPoint], read: Callable[[str], bytes]) -> None:
        self._entries, self._read = entries, read
        self._found: Counter[int] = Counter()
        self._problems: dict[int, str] = {}
        self._unread: Counter[str] = Counter()
        self._by_path: dict[str, list[int]] = defaultdict(list)
        for number, entry in enumerate(entries):
            self._by_path[entry.path].append(number)
        self._patterns = [(entries[numbers[0]], numbers) for path, numbers in self._by_path.items() if "*" in path]

    def _naming(self, path: str) -> list[int]:
        return sorted([*self._by_path.get(path, ()), *(
            number for entry, numbers in self._patterns if entry.matches_path(path) for number in numbers)])

    def choose_files(self, paths: Iterable[str]) -> list[str]:
        return sorted(path for path in paths if self._naming(path))

    def definitions(self, functions: Mapping[str, Mapping[str, Sequence[str]]], lines_of: Mapping[str, tuple[int, int]],
                    qualified_name: Callable[[str], str]) -> Iterator[Definition]:
        """``functions`` has the node IDs of each first-party file by simple function name."""
        reached: set[int] = set()
        for path in sorted(functions):
            numbers = self._naming(path)
            reached.update(numbers)
            wanted = [(number, nodes) for number in numbers if self._found[number] <= MAX_FAMILY
                      and (nodes := self._nodes(self._entries[number], functions[path]))]
            if not wanted:
                continue
            try:
                data = self._read(path)
                if len(data) > MAX_DECLARED_SOURCE_BYTES:
                    raise ValueError(f"{len(data)} bytes exceeds {MAX_DECLARED_SOURCE_BYTES}")
                lines = source_lines(data)
            except (OSError, ValueError, TypeError, KeyError) as exc:
                self._unread[type(exc).__name__] += 1
                for number, _nodes in wanted:
                    self._problems.setdefault(number, UNREADABLE)
                continue
            text = "\n".join(line[3] for line in lines)
            for number, nodes in wanted:
                yield from self._in_file(number, path, nodes, lines, text, lines_of, qualified_name)
        for number in range(len(self._entries)):
            if number not in reached:
                self._problems[number] = NO_FILE
            elif not self._found[number]:
                self._problems.setdefault(number, NO_FUNCTION)

    def _nodes(self, entry: DeclaredEntryPoint, names: Mapping[str, Sequence[str]]) -> list[str]:
        last = entry.function.rpartition("::")[2]
        if "*" not in last:
            return list(names.get(last, ()))
        pattern = re.compile(name_regex(last))
        return [node_id for name, node_ids in names.items() if pattern.fullmatch(name) for node_id in node_ids]

    def _in_file(self, number: int, path: str, nodes: list[str], lines: list[tuple[int, int, int, str]], text: str,
                 lines_of: Mapping[str, tuple[int, int]], qualified_name: Callable[[str], str]) -> Iterator[Definition]:
        entry = self._entries[number]

        def covering(line: int) -> list[str]:
            return [node_id for node_id in nodes if lines_of[node_id][0] <= line <= lines_of[node_id][1]]

        hits = {line[0]: covering(line[0]) for line in definition_lines(lines, text, entry)}
        if hits and not any(hits.values()):
            self._problems.setdefault(number, NOT_IN_GRAPH)
        if "::" in entry.function:
            for line, *_ in definition_lines(lines, text, entry, without_class=True):
                named = [] if line in hits else covering(line)
                if any(entry.matches_name(split_name(qualified_name(node_id))[0]) for node_id in named):
                    hits[line] = named
        for line, node_ids in sorted(hits.items()):
            if node_ids:
                self._found[number] += 1
                if self._found[number] > MAX_FAMILY:
                    return
                yield Definition(number, path, line, tuple(node_ids))

    def gaps(self) -> list[str]:
        """One text per entry without a function. They name its place only, because the list is private."""
        listed = sorted(enumerate(self._entries), key=lambda item: item[1].position)
        texts = [f"alternate_cpg_declared_entry_point_unresolved: declared_entry_points.entries[{entry.position}]: "
                 f"{self._problems[number]}"
                 for number, entry in listed if not self._found[number] and number in self._problems]
        texts += [f"alternate_cpg_declared_entry_point_limit: declared_entry_points.entries[{entry.position}]: more than "
                  f"{MAX_FAMILY} definitions match, and only the first {MAX_FAMILY} are entry points"
                  for number, entry in listed if self._found[number] > MAX_FAMILY]
        if self._unread:
            texts.append(f"alternate_cpg_declared_entry_point_source_unread: {self._unread.total()} file(s) that entries "
                         "name could not be read: "
                         + ", ".join(f"{kind} {count}" for kind, count in sorted(self._unread.items())))
        return texts


__all__ = ["DECLARED_LOCAL_SOURCE", "DECLARED_POSSIBLE_SOURCE", "DECLARED_SOURCE", "DECLARED_SOURCES",
           "MAX_ENTRIES_PER_NODE", "DeclaredResolver", "Definition", "declared_record", "declared_source",
           "declared_strength"]
