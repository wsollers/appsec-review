"""Compiler-neutral facts about compiled functions.

An adapter (Clang IR today; PDB plus disassembly later) turns its own evidence into ``FunctionFacts``.
Everything after that point, including allocator classification, reads only these records, so nothing
here may name an LLVM, Itanium or Microsoft construct.

A function's values are a table of hash-consed expression nodes: equal expressions have equal ids.
Each node is a tuple whose first item is its kind:

``("param", i)``                         the i-th machine-level parameter
``("const", n)`` / ``("null",)``          an integer constant / the null pointer
``("global", key)`` / ``("function", key)``  the address of a global object / of a function
``("local", i)``                         the address of ``locals[i]``
``("load", address)``                    the value stored at ``address``
``("field", base, type, offset)``        ``base`` plus a constant byte offset inside record ``type``
``("index", base, stride, index, count)``  ``base`` plus ``index`` elements of ``stride`` bytes
``("bin", op, a, b)``                    integer or pointer arithmetic
``("cmp", predicate, a, b)``             a comparison
``("call", i)``                          the result of ``calls[i]``
``("part", node, i)``                    one component of an aggregate value
``("choice", i)``                        one of ``choices[i]``, depending on control flow
``("opaque", tag)``                      a value the adapter does not model
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

PROJECT, VENDORED, GENERATED, LIBRARY, UNKNOWN = "project", "vendored", "generated", "library", "unknown"


@dataclass(slots=True)
class Variable:
    """A parameter, local variable or global object. ``size`` is in bytes; ``count`` is for arrays."""

    name: str = ""
    type: str = ""
    record: str = ""  # class or struct the variable is, or points to
    size: int | None = None
    count: int | None = None
    returned: bool = False  # space the caller provides for the return value
    position: int | None = None  # source argument number from 0; None for ``this`` and hidden arguments


@dataclass(slots=True)
class Call:
    callee: str  # symbol key, or "" for an indirect call
    target: int | None  # node holding the called address of an indirect call
    args: tuple[int, ...]
    path: str
    line: int
    column: int
    block: int
    lowered: bool = False  # the compiler replaced or generated the call; the source decides which
    returns_pointer: bool = False


@dataclass(slots=True)
class Store:
    address: int
    value: int
    block: int
    line: int
    conditional: bool = False  # copied from a helper that does not always reach it


@dataclass(slots=True)
class Branch:
    condition: int
    block: int
    when_true: int
    when_false: int


@dataclass(slots=True)
class FunctionFacts:
    key: str  # linkage symbol; internal symbols are qualified by their file
    symbol: str
    name: str  # qualified source name
    path: str
    line: int
    origin: str  # one of the origins above
    unit: str  # evidence unit the body was read from
    body: str  # digest of the body without unit-specific numbering
    owner: str = ""  # class the function is a member of
    role: str = ""  # operator_new, operator_delete, their _array forms, constructor, destructor, deleting_destructor
    params: list[Variable] = field(default_factory=list)
    return_type: str = ""
    return_record: str = ""
    returns_pointer: bool = False
    nodes: list[tuple[Any, ...]] = field(default_factory=list)
    choices: list[list[tuple[int, int]]] = field(default_factory=list)  # (node, block it arrives from)
    locals: list[Variable] = field(default_factory=list)
    calls: list[Call] = field(default_factory=list)
    stores: list[Store] = field(default_factory=list)
    branches: list[Branch] = field(default_factory=list)
    returns: list[tuple[int, int]] = field(default_factory=list)  # (node, block)
    successors: list[tuple[int, ...]] = field(default_factory=list)
    declared: dict[int, str] = field(default_factory=dict)  # node -> class of the source variable that first holds it


@dataclass(slots=True)
class RecordType:
    name: str
    size: int | None = None
    bases: tuple[str, ...] = ()
    members: dict[int, tuple[str, str]] = field(default_factory=dict)  # byte offset -> (name, type)
    virtual_table: tuple[str, ...] = ()


@dataclass(slots=True)
class UnitFacts:
    unit: str
    source: str
    functions: list[FunctionFacts] = field(default_factory=list)
    declared: dict[str, bool] = field(default_factory=dict)  # undefined function -> returns a pointer
    deleting: set[str] = field(default_factory=set)  # undefined destructors that also release the object
    globals: dict[str, Variable] = field(default_factory=dict)
    initializers: dict[str, list[tuple[str, int, str]]] = field(default_factory=dict)  # (record, offset, function)
    records: dict[str, RecordType] = field(default_factory=dict)
    aliases: dict[str, str] = field(default_factory=dict)  # second symbol of the same function
    unsupported: dict[str, int] = field(default_factory=dict)  # construct -> occurrences not modelled


class NodeTable:
    """Hash-consed expression nodes with the few algebraic identities the classifiers rely on."""

    __slots__ = ("nodes", "_ids")

    def __init__(self, nodes: list[tuple[Any, ...]] | None = None):
        self.nodes = nodes if nodes is not None else []
        self._ids = {node: index for index, node in enumerate(self.nodes)}

    def add(self, *node: Any) -> int:
        kind = node[0]
        if kind == "bin":
            _, op, left, right = node
            a = self.nodes[left] if left >= 0 else ("opaque",)
            b = self.nodes[right] if right >= 0 else ("opaque",)
            if b[0] == "const":
                if b[1] == 0 and op in {"add", "sub", "or", "xor", "shl", "shr"}:
                    return left
                if b[1] == 1 and op in {"mul", "div"}:
                    return left
                if a[0] == "const" and op in {"add", "sub", "mul"}:
                    value = {"add": a[1] + b[1], "sub": a[1] - b[1], "mul": a[1] * b[1]}[op]
                    return self.add("const", value)
            elif a[0] == "const" and op in {"add", "mul", "and", "or", "xor"}:
                node = ("bin", op, right, left)
                if a[1] == 0 and op == "add":
                    return right
                if a[1] == 1 and op == "mul":
                    return right
        elif kind == "index" and node[3] >= 0 and self.nodes[node[3]] == ("const", 0):
            return node[1]
        found = self._ids.get(node)
        if found is None:
            found = len(self.nodes)
            self.nodes.append(node)
            self._ids[node] = found
        return found


def describe(facts: FunctionFacts, node: int, depth: int = 6) -> str:
    """Readable form of a node, for record text and diagnostics."""
    row = facts.nodes[node]
    kind = row[0]
    if depth <= 0:
        return "..."

    def show(item: int) -> str:
        return describe(facts, item, depth - 1)

    if kind == "param":
        return facts.params[row[1]].name or f"arg{row[1]}"
    if kind == "const":
        return str(row[1])
    if kind == "local":
        return "&" + (facts.locals[row[1]].name or f"tmp{row[1]}")
    if kind == "load":
        return f"*({show(row[1])})"
    if kind == "field":
        return f"{show(row[1])}+{row[2]}.{row[3]}"
    if kind == "index":
        return f"{show(row[1])}[{show(row[3])}*{row[2]}]"
    if kind in {"bin", "cmp"}:
        return f"({show(row[2])} {row[1]} {show(row[3])})"
    if kind == "call":
        return f"{facts.calls[row[1]].callee or 'indirect'}#{row[1]}()"
    if kind == "choice":
        return "{" + " | ".join(describe(facts, value, min(depth - 1, 3)) for value, _ in facts.choices[row[1]]) + "}"
    if kind == "part":
        return f"{show(row[1])}.{row[2]}"
    return str(row[1]) if len(row) > 1 else kind
