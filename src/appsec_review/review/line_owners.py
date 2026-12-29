"""Which functions a line belongs to, by a parser that owes nothing to the program store.

The store comes from CodeQL. If its export lacks a function, the lines of that function count as those of the one around
it, and a model that is asked about the wrong function says "no" with good reason. So before a no may set anything aside,
tree-sitter's parse of the same file must place the line in the function that was asked about. It parses each file as it
is written: it sees lambdas and members of local classes, but not what a macro makes, and it doesn't know which side of an
``#if`` a build took. Where it can't tell, the line isn't confirmed.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
import re
import sqlite3
from typing import NamedTuple

#: The files whose code only a build of the program can have: C, C++ and Objective-C, sources and headers.
C_FAMILY = frozenset(".c .cc .cpp .cxx .c++ .h .hh .hpp .hxx .h++ .inl .ipp .tpp .txx .m .mm".split())

LAMBDA = "lambda_expression"
FUNCTIONS = ("function_definition", LAMBDA)
OTHERWISE = ("preproc_else", "preproc_elif", "preproc_elifdef")      # the parser puts them inside the condition before them
CONDITIONS = ("preproc_if", "preproc_ifdef", *OTHERWISE)
MACROS = ("preproc_def", "preproc_function_def")
ERROR = "ERROR"
KINDS = (*FUNCTIONS, *CONDITIONS, *MACROS, ERROR)
CUT = "node limit reached"                  # in the coverage gap of a file that was parsed only in part

# Why a line isn't confirmed as one of the function that the store gives.
FILE_NOT_PARSED = "line_check_file_not_parsed"
NOT_PARSED = "line_check_parse_incomplete"
IN_MACRO = "line_check_macro_definition"
NO_FUNCTION = "line_check_no_function"
OTHER_FUNCTION = "line_check_other_function"
CONDITIONAL = "line_check_conditional_code"
LINE_CHECKS = (FILE_NOT_PARSED, NOT_PARSED, IN_MACRO, NO_FUNCTION, OTHER_FUNCTION, CONDITIONAL)


class Function(NamedTuple):
    """A function of the program store."""

    name: str
    first: int
    last: int


class Node(NamedTuple):
    """A part of the file: its lines and bytes."""

    kind: str
    first: int
    last: int
    start: int
    end: int

    def holds(self, line: int) -> bool:
        return self.first <= line <= self.last

    def inside(self, other: Node) -> bool:
        return other.start <= self.start and self.end <= other.end and self != other


@dataclass(slots=True)
class ParsedFile:
    nodes: set[Node] = field(default_factory=set)
    versions: set[str] = field(default_factory=set)     # hashes of the content that the nodes are from
    cut: bool = False

    def owners(self, line: int) -> list[Node]:
        """The functions whose code may be on the line: the innermost one, and on a lambda's first or last line also the
        function around the lambda."""
        around = [node for node in self.nodes if node.kind in FUNCTIONS and node.holds(line)]
        return [node for node in around
                if not any(inner.inside(node) and (inner.kind != LAMBDA or inner.first < line < inner.last) for inner in around)]

    def doubt(self, line: int, functions: Sequence[Function], runs: Callable[[int, int], bool]) -> str | None:
        """Why the line may belong to something else than ``functions``, which the store has there. ``None``: it doesn't.

        ``runs`` says whether the build has code of these functions between two lines.
        """
        owners = self.owners(line)
        around = [node for node in self.nodes if node.holds(line)]
        # What the parser couldn't read matters inside the function. One that it read whole may stand in a file it didn't.
        if self.cut or any(node.kind == ERROR and (not owners or any(map(node.inside, owners))) for node in around):
            return NOT_PARSED
        if any(node.kind in MACROS for node in around):
            return IN_MACRO                 # it runs where the macro is used
        if not owners:
            return NO_FUNCTION
        matched = [[function for function in functions if owner.first <= function.first <= owner.last == function.last]
                   for owner in owners]
        if (not all(matched) or any(all(function not in group for group in matched) for function in functions)
                or len({_plain(function.name) for function in functions}) < len(owners)):
            return OTHER_FUNCTION
        condition = self._condition(line, owners)
        return CONDITIONAL if condition is not None and not runs(*condition) else None

    def _condition(self, line: int, owners: Sequence[Node]) -> tuple[int, int] | None:
        """The lines of the innermost condition around the line, if it covers only a part of the function."""
        conditions = [node for node in self.nodes if node.kind in CONDITIONS and any(map(node.inside, owners))]
        inner = min((node for node in conditions if node.holds(line)), key=lambda node: node.end - node.start, default=None)
        if inner is None:
            return None
        within = [node for node in conditions if node.inside(inner)]
        other = min((node.first for node in within if node.kind in OTHERWISE and not any(map(node.inside, within))), default=None)
        return inner.first, inner.last if other is None else other - 1


def _plain(name: str) -> str:
    """The name without template arguments, which can hold others."""
    while (shorter := re.sub(r"<[^<>]*>", "", name)) != name:
        name = shorter
    return name


def read_parsed(shards: Iterable[sqlite3.Connection]) -> dict[str, ParsedFile]:
    """What tree-sitter's accepted output has of each file, by path. A file that it didn't parse is missing."""
    # The plus keeps SQLite from starting with the kind, which every node of the shard has.
    sql = ("SELECT l.path, l.file_sha256, e.name, l.start_line, l.end_line, l.start_byte, l.end_byte "
           "FROM entities e CROSS JOIN locations l ON l.entity_id = e.identity "
           f"WHERE e.name IN ({','.join('?' * len(KINDS))}) AND +e.kind = 'ast_node'")
    found: dict[str, ParsedFile] = defaultdict(ParsedFile)
    for shard in shards:
        for path, gap in shard.execute("SELECT area, gap FROM coverage WHERE status IN ('complete', 'partial')"):
            found[path].cut |= CUT in (gap or "")
        for path, version, *node in shard.execute(sql, KINDS):
            found[path].versions.add(version)
            found[path].nodes.add(Node(*node))
    return dict(found)


__all__ = ["CONDITIONAL", "FILE_NOT_PARSED", "Function", "IN_MACRO", "LINE_CHECKS", "NOT_PARSED", "NO_FUNCTION", "Node",
           "OTHER_FUNCTION", "ParsedFile", "read_parsed"]
