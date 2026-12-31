"""Reads C/C++ source files and records what each function does with memory. Runs inside the tree-sitter tool image.

    source_scan.py <request.json> <output.jsonl>

Standard library and tree-sitter only: the file is copied into a tool container that has no appsec_review package.
It decides nothing about the program as a whole; ``source_route.py`` joins these per-file facts afterwards.

Each file is read in a worker process with a memory cap and a time limit. A worker that dies or overruns costs that
one file, which is then reported by name.
"""

from __future__ import annotations

import hashlib
import json
import multiprocessing
from multiprocessing.connection import Connection, wait
from pathlib import Path
import re
import sys
import time
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from typing import Any

Node = Any

SCHEMA = "appsec-review/memory-source-facts/1"
MAX_BODY_BYTES = 120_000
MAX_TEXT = 160

_PARSER: Any = None


def parser() -> Any:
    global _PARSER
    if _PARSER is None:
        try:
            from tree_sitter_language_pack import PackConfig, configure, get_parser
            configure(PackConfig(cache_dir="/opt/grammars"))
            _PARSER = get_parser("cpp")
        except ImportError:
            from tree_sitter import Language, Parser
            import tree_sitter_cpp
            _PARSER = Parser(Language(tree_sitter_cpp.language()))
    return _PARSER


# Syntax helpers ----------------------------------------------------------------------------------------


def text(node: Node) -> str:
    return node.text.decode("utf8", "replace")


def short(node: Node) -> str:
    return re.sub(r"\s+", " ", text(node))[:MAX_TEXT]


def base(name: str) -> str:
    """Last part of a qualified name without template arguments: ``A<B::C>::f<D>`` -> ``f``.

    Linkage macros are left out: ``EXPORT f`` and ``EXPORT(f)`` -> ``f``."""
    wrapped = re.fullmatch(r"\w+\s*\(\s*(\w+)\s*\)", name.strip())
    if wrapped:
        return wrapped[1]
    depth, start, end = 0, 0, len(name)
    position = 0
    while position < len(name):
        if position == start and re.match(r"operator\b", name[position:]):
            return name[position:].strip()
        char = name[position]
        if char in "<(":
            if depth == 0 and name.startswith("(anonymous)", position):
                position += len("(anonymous)")
                continue
            if depth == 0:
                end = position
            depth += 1
        elif char in ">)":
            depth -= 1
        elif depth == 0 and name.startswith("::", position):
            start, end = position + 2, len(name)
            position += 1
        position += 1
    return (name[start:end].split() or [name.strip()])[-1]


def last(place: str) -> str:
    return re.split(r"->|\.|::", re.sub(r"\[.*?\]", "", place))[-1]


def first(place: str) -> str:
    return re.split(r"->|\.|\[", place)[0]


def walk(node: Node) -> Iterator[Node]:
    pending = [node]
    while pending:
        item = pending.pop()
        yield item
        pending.extend(reversed(item.named_children))


def inner_declarator(node: Node, *, identifiers: bool = False) -> Node | None:
    found = node.child_by_field_name("declarator")
    if found is not None:
        return found
    return next((child for child in node.named_children
                 if child.type.endswith("declarator") or (identifiers and child.type == "identifier")), None)


def function_declarator(node: Node | None) -> tuple[Node | None, bool]:
    """The function declarator, and whether the function returns a pointer."""
    pointer = False
    while node is not None and node.type != "function_declarator":
        pointer |= node.type == "pointer_declarator"
        node = inner_declarator(node)
    return node, pointer


def parameter_name(parameter: Node) -> tuple[str | None, bool]:
    node, pointer = parameter.child_by_field_name("declarator"), False
    while node is not None:
        if node.type in {"identifier", "field_identifier"}:
            return text(node), pointer
        pointer |= node.type in {"pointer_declarator", "array_declarator", "abstract_pointer_declarator"}
        node = inner_declarator(node, identifiers=True)
    return None, pointer


def declared_identifier(node: Node | None) -> Node | None:
    while node is not None and node.type != "identifier":
        node = inner_declarator(node, identifiers=True)
    return node


def bare(node: Node | None) -> Node | None:
    """An expression without parentheses and casts."""
    while node is not None:
        if node.type == "parenthesized_expression" and node.named_children:
            node = node.named_children[0]
        elif node.type == "cast_expression":
            node = node.child_by_field_name("value")
        elif node.type == "call_expression":
            function = node.child_by_field_name("function")
            if function is None or function.type != "template_function" or "_cast" not in text(function):
                return node
            arguments = node.child_by_field_name("arguments").named_children
            node = arguments[0] if arguments else None
        else:
            return node
    return None


def root_of(node: Node | None) -> tuple[str | None, bool]:
    """Leftmost identifier of ``a.b->c[d]``, and whether a pointer is followed on the way to the end."""
    follows = False
    while node is not None:
        node = bare(node)
        if node is None:
            return None, follows
        if node.type == "field_expression":
            operator = node.child_by_field_name("operator")
            follows |= operator is not None and text(operator) == "->"
            node = node.child_by_field_name("argument")
        elif node.type == "subscript_expression":
            node = node.child_by_field_name("argument")
        elif node.type == "pointer_expression":
            follows |= text(node).startswith("*")
            node = node.child_by_field_name("argument")
        elif node.type == "this":
            return "this", True
        elif node.type in {"identifier", "qualified_identifier"}:
            return text(node), follows
        else:
            return None, follows
    return None, follows


def place_of(node: Node | None) -> str:
    """A variable or field path as comparable text, without spaces and ``this->``."""
    node = bare(node)
    if node is None:
        return ""
    return re.sub(r"\s+", "", text(node)).removeprefix("this->").removeprefix("(*this).")


_ALIGN = re.compile(r"placement|construct|make|from|align|pad|round|cast|launder|ptr|offset|min|max", re.I)


def values_in(node: Node | None) -> set[str]:
    """Every variable or field path an expression's value is built from.

    Call arguments count only for alignment-style helpers, whose result still points into the argument.
    """
    found: set[str] = set()
    pending = [node]
    while pending:
        item = pending.pop()
        if item is None:
            continue
        if item.type in {"identifier", "field_expression", "qualified_identifier"}:
            found.add(place_of(item))
            if item.type == "field_expression":
                pending.append(item.child_by_field_name("argument"))
        elif item.type == "call_expression":
            function = item.child_by_field_name("function")
            if function is not None and _ALIGN.search(base(text(function))):
                pending.append(item.child_by_field_name("arguments"))
        elif item.type != "sizeof_expression":
            pending.extend(item.named_children)
    return found


def mentioned(node: Node | None) -> set[str]:
    """Every variable or field path mentioned anywhere under a node."""
    if node is None:
        return set()
    return {place_of(item) for item in walk(node)
            if item.type in {"identifier", "field_expression", "qualified_identifier", "subscript_expression"}}


def callee_name(function: Node) -> str:
    if function.type == "field_expression" and function.child_by_field_name("field") is not None:
        return base(text(function.child_by_field_name("field")))
    return base(text(function))


def reported_at(function: Node) -> tuple[int, int]:
    """Line and column (1-based, in bytes) where a compiler reports a call: the member name for ``x->f(a)``."""
    member = function.child_by_field_name("field") if function.type == "field_expression" else None
    row, column = (member if member is not None else function).start_point
    return row + 1, column + 1


def index_of(subscript: Node) -> Node | None:
    index = subscript.child_by_field_name("indices")
    if index is None and len(subscript.named_children) > 1:
        index = subscript.named_children[1]
    if index is not None and index.type == "subscript_argument_list" and index.named_children:
        return index.named_children[0]
    return index


def squeezed(node: Node | None) -> str:
    return re.sub(r"\s+", "", text(node)) if node is not None else ""


# Function facts ----------------------------------------------------------------------------------------

_INTEGER = re.compile(
    r"\b(size_t|SIZE_T|ssize_t|ptrdiff_t|int|unsigned|long|short|u?int(8|16|32|64|ptr)?(_t)?|DWORD|UINT|ULONG|"
    r"[uUsSiI](8|16|32|64)|dword|uint|size_type|word)\b")
_FLAG_TYPE = re.compile(r"(?i)^(q?bool(ean)?|\w*(flags?|align\w*|tag|pool|heap|type|category|line))$")
_FLAG_NAME = re.compile(r"(?i)align|flag|tag|line|heap|type|categ|pool")
_OUT_PARAMETER = re.compile(r"\*\s*(const\s*)?[*&]|\*\s*\w+\s*\[\s*\]")
_POINTER_TYPE = re.compile(r"(^|_|\b)(LPVOID|PVOID|pointer|Ptr|ptr)\b")
_SIZE_CALL = re.compile(r"sizeof|strlen|wcslen|[sS]ize\s*\(|[lL]en(gth)?\s*\(")
_CHECK = re.compile(r"assert|check|verify|ensure", re.I)
_GROW = re.compile(r"^(push_?back|emplace_?back|resize\w*|add\w*|append\w*|insert\w*|setnum\w*|grow\w*|expand\w*|"
                   r"alloc\w*)$", re.I)
_TAKE = re.compile(r"pop|remove|erase|unlink|take|dequeue|detach|extract", re.I)
_CLEAR = re.compile(r"^(clear|reset|empty|removeall|deleteall|setnum|resize|truncate|rewind)\w*$", re.I)
_GIVE = re.compile(r"push|add|insert|append|enqueue|link|give|return|release|free", re.I)
_ZERO = re.compile(r"^(0+|0x0+|NULL|nullptr|false|-1)[uUlL]*$")
_CONSTANT = re.compile(r"^(-?\d+[uUlL]*|0x\w+|[A-Z][A-Z0-9_]+|q?true|q?false|nullptr)$")
_EMPTY = r"(?:0|NULL|nullptr|false|FALSE|qfalse|-1)\b"
_NOT_HANDLES = {"void", "bool", "float", "double", "BOOL", "qboolean", "HRESULT"}


def is_zero(node: Node) -> bool:
    return _ZERO.match(text(node).strip()) is not None


class _Assignment:
    __slots__ = ("target", "operator", "value", "node", "place", "bare")

    def __init__(self, target: Node, operator: str, value: Node | None, node: Node) -> None:
        self.target, self.operator, self.value, self.node = target, operator, value, node
        self.place = place_of(target)
        self.bare = bare(target)

    def plain(self) -> bool:
        return self.operator == "=" and self.value is not None

    def field(self) -> bool:
        return self.bare is not None and self.bare.type == "field_expression"


class FunctionScan:
    """Everything one function body says about memory, by behaviour rather than by name."""

    def __init__(self, node: Node, path: str, macro: str) -> None:
        self.node, self.path, self.macro = node, path, macro
        self.kinds: set[tuple[str, str]] = set()
        self.facts: dict[str, Any] = {}

    def read(self) -> dict[str, Any] | None:
        self.declarator, self.returns_pointer = function_declarator(self.node.child_by_field_name("declarator"))
        self.body = self.node.child_by_field_name("body")
        if self.declarator is None or self.body is None or self.declarator.child_by_field_name("declarator") is None \
                or self.body.end_byte - self.body.start_byte > MAX_BODY_BYTES:
            return None
        name = self.declarator.child_by_field_name("declarator")
        self.qualified = re.sub(r"\s+", " ", text(name))
        self.name = base(self.qualified)
        self.owner = self._owner()
        self.return_type = self.node.child_by_field_name("type")
        self.constant = any(child.type == "type_qualifier" and text(child) == "const" for child in self.node.named_children)
        self._parameters()
        self._collect()
        self.facts = {
            "name": self.qualified[:200], "base": self.name, "owner": self.owner[:160], "path": self.path,
            "line": self.node.start_point[0] + 1, "name_line": name.start_point[0] + 1,
            "end_line": self.node.end_point[0] + 1, "macro": self.macro,
            "parameters": self.parameters, "new": self.news, "placed": self.placed, "delete": len(self.deletes),
            "deletes": [self.positions[item] for item in self.deletes if item in self.positions],
        }
        self._origins()
        self._calls()
        self._movements()
        if self.node.type == "function_definition" and re.match(r"operator\s*new", self.name):
            self.facts["operator_new"] = 1
        if re.match(r"operator\s*delete", self.name):
            self.facts["operator_delete"] = 1
        self._hands_out()
        self._release_side()
        self._growable()
        self._containers()
        self.facts["kinds"] = sorted(self.kinds)
        keep = {"owner", "macro", "parameters", "calls", "kinds", "result_of"}
        return {key: value for key, value in self.facts.items() if value or key in keep}

    def _owner(self) -> str:
        owner = "::".join(self.qualified.split("::")[:-1])
        parent = self.node.parent
        while parent is not None and not owner:
            if parent.type in {"class_specifier", "struct_specifier"} and parent.child_by_field_name("name") is not None:
                owner = text(parent.child_by_field_name("name"))
            parent = parent.parent
        return owner

    def _parameters(self) -> None:
        self.parameters: list[str | None] = []
        self.sizes: set[str] = set()
        self.pointers: set[str] = set()
        self.flags: set[str] = set()
        self.outputs: set[str] = set()
        listed = self.declarator.child_by_field_name("parameters")
        for child in listed.named_children if listed is not None else []:
            if "parameter" not in child.type:
                continue
            name, pointer = parameter_name(child)
            self.parameters.append(name)
            declared = child.child_by_field_name("type")
            if not name:
                continue
            if pointer:
                self.pointers.add(name)
            if _OUT_PARAMETER.search(text(child)):
                self.outputs.add(name)
            elif declared is not None and _INTEGER.search(text(declared)):
                self.sizes.add(name)
            if (declared is not None and _FLAG_TYPE.match(text(declared))) or _FLAG_NAME.search(name):
                self.flags.add(name)
        self.local = {name for name in self.parameters if name}
        self.positions = {name: number for number, name in enumerate(self.parameters) if name}

    def _collect(self) -> None:
        self.used_as: dict[str, set[str]] = defaultdict(set)  # object -> methods called on it
        self.assignments: list[_Assignment] = []
        self.returns: list[Node] = []
        self.calls: list[tuple[str, list[Node | None], Node, str]] = []
        self.deletes: list[str] = []
        self.news = self.placed = self.loops = 0
        self.conditions: list[Node] = []
        self.tested: set[str] = set()
        self.statics: set[str] = set()
        for item in walk(self.body):
            kind = item.type
            if kind == "declaration":
                static = any(child.type == "storage_class_specifier" and text(child) == "static"
                             for child in item.named_children)
                for child in item.children_by_field_name("declarator"):
                    name = declared_identifier(child)
                    if name is not None:
                        (self.statics if static else self.local).add(text(name))
            if kind == "init_declarator":
                target = declared_identifier(item.child_by_field_name("declarator"))
                value = bare(item.child_by_field_name("value"))
                if target is not None and value is not None:
                    self.assignments.append(_Assignment(target, "=", value, item))
            elif kind == "assignment_expression":
                target, value = item.child_by_field_name("left"), bare(item.child_by_field_name("right"))
                operator = item.child_by_field_name("operator")
                if target is not None and value is not None:
                    self.assignments.append(_Assignment(target, text(operator) if operator is not None else "=", value, item))
            elif kind == "update_expression":
                target = item.child_by_field_name("argument")
                if target is not None:
                    self.assignments.append(_Assignment(target, "++" if "++" in text(item) else "--", None, item))
            elif kind == "return_statement" and item.named_children:
                value = bare(item.named_children[0])
                if value is not None:
                    self.returns.append(value)
            elif kind == "call_expression":
                self._collect_call(item)
            elif kind == "delete_expression" and item.named_children:
                self.deletes.append(place_of(item.named_children[-1]))
            elif kind == "new_expression":
                if item.child_by_field_name("placement") is not None:
                    self.placed += 1
                else:
                    self.news += 1
            elif kind in {"for_statement", "while_statement", "do_statement", "for_range_loop"}:
                self.loops += 1
                self.tested |= mentioned(item.child_by_field_name("condition"))
            elif kind == "if_statement":
                self.conditions.append(item)
                self.tested |= mentioned(item.child_by_field_name("condition"))
            elif kind == "conditional_expression":
                self.tested |= mentioned(item.child_by_field_name("condition"))

    def _collect_call(self, item: Node) -> None:
        function, arguments = item.child_by_field_name("function"), item.child_by_field_name("arguments")
        if function is None or arguments is None:
            return
        name = callee_name(function)
        if len(name) > 120:
            return
        values = [bare(child) for child in arguments.named_children if child.type != "comment"]
        qualifier = ""
        if function.type == "qualified_identifier":
            full = re.sub(r"<[^<>]*>", "", text(function))
            qualifier = "::".join(full.split("::")[-2:]) if "::" in full else ""
        elif function.type == "field_expression":
            qualifier = "."
            self.used_as[place_of(function.child_by_field_name("argument"))].add(name)
        self.calls.append((name, values, item, qualifier))
        if _CHECK.search(name):
            for value in values:
                self.tested |= mentioned(value)

    # Where values come from

    def persistent(self, node: Node | None) -> bool:
        """Whether a place outlives the call: a global, a member, or something reached through a pointer."""
        root, follows = root_of(node)
        return root is not None and (root == "this" or root not in self.local or follows)

    def persistent_name(self, place: str) -> bool:
        return re.split(r"->|\.", place)[0] not in self.local or "->" in place

    def _origins(self) -> None:
        self.computed_from: dict[str, set[str]] = defaultdict(set)
        self.result_of_call: dict[str, set[str]] = defaultdict(set)
        for item in self.assignments:
            if item.value is None:
                continue
            self.computed_from[item.place] |= values_in(item.value)
            for inner in walk(item.value):
                if inner.type == "call_expression":
                    self.result_of_call[item.place].add(callee_name(inner.child_by_field_name("function")))

    def origin(self, places: Iterable[str]) -> set[str]:
        seen: set[str] = set()
        pending = list(places)
        while pending:
            place = pending.pop()
            if place in seen:
                continue
            seen.add(place)
            if re.match(r"^\w+$", place) or place in self.computed_from:
                pending.extend(self.computed_from.get(place, ()))
        return seen

    def _argument(self, node: Node | None) -> int:
        """Parameter position if passed as is, ``-2 - position`` if computed from that parameter alone, else -1."""
        if node is None:
            return -1
        if node.type == "identifier" and text(node) in self.positions and text(node) not in self.computed_from:
            return self.positions[text(node)]
        if node.type in {"field_expression", "subscript_expression"}:
            return -1
        found = {self.positions[place] for place in self.origin(values_in(node)) if place in self.positions}
        if len(found) > 1:
            found = {number for number in found
                     if self.parameters[number] in self.sizes and self.parameters[number] not in self.flags}
        return -2 - found.pop() if len(found) == 1 else -1

    def _calls(self) -> None:
        self.facts["calls"] = [
            [name, [self._argument(value) for value in values], *reported_at(node.child_by_field_name("function")), qualifier]
            for name, values, node, qualifier in self.calls]
        results: set[str] = set()
        for value in self.returns:
            if value.type == "call_expression":
                results.add(callee_name(value.child_by_field_name("function")))
            elif value.type == "new_expression":
                if value.child_by_field_name("placement") is None:
                    results.add("new")
            else:
                for place in self.origin(values_in(value)):
                    results |= self.result_of_call.get(place, set())
            if value.type == "identifier" and any(
                    item.value is not None and item.value.type == "new_expression"
                    and item.value.child_by_field_name("placement") is None and item.place == place_of(value)
                    for item in self.assignments):
                results.add("new")
        self.facts["result_of"] = sorted(results)[:12]
        self.facts["writes_through"] = sorted({
            self.positions[root] for item in self.assignments for root in [root_of(item.target)[0]]
            if root in self.positions and item.bare is not None and item.bare.type != "identifier"})

    def _movements(self) -> None:
        """Which stored values this function advances, wraps, lowers or clears."""
        self.returns_pointer = self.returns_pointer or (
            self.return_type is not None and _POINTER_TYPE.search(text(self.return_type)) is not None)
        size_like = {place for place in [*self.computed_from, *self.sizes] if self.origin([place]) & self.sizes} | self.sizes
        for item in self.assignments:
            if item.value is not None and _SIZE_CALL.search(text(item.value)):
                size_like.add(item.place)
        self.size_like = size_like
        self.advanced: dict[str, str] = {}
        self.wrapped: set[str] = set()
        self.zeroed: set[str] = set()
        self.lowered: set[str] = set()
        self.moved: set[str] = set()
        for item in self.assignments:
            if self.persistent(item.target):
                self._movement(item)
        for place in list(self.advanced):
            if self._reset_when_compared(place):
                self.wrapped.add(place)
        self.stepped = {item.place for item in self.assignments
                        if item.operator in {"++", "+="} or (item.plain() and item.value.type == "field_expression"
                                                             and root_of(item.value)[0] == item.place)}

    def _movement(self, item: _Assignment) -> None:
        place, operator, value = item.place, item.operator, item.value
        if operator == "+=" or (operator == "-=" and value is not None):
            literal = re.match(r"^\(?\d+[uUlL]*\)?$", text(value).strip())
            self.advanced[place] = self.advanced.get(place, "other") if literal else "size"
        elif operator == "++":
            self.advanced.setdefault(place, "one")
        elif operator == "--":
            self.lowered.add(place)
        elif operator == "=" and value is not None:
            written = text(value)
            names = self.origin(values_in(value))
            if place in names and value.type == "binary_expression":
                if re.search(r"%|&(?!&)", written):
                    self.wrapped.add(place)
                if re.search(r"-\s*1\b", written):
                    self.lowered.add(place)
                if "+" in written or "-" in written:
                    self.advanced[place] = ("size" if names & self.size_like or "sizeof" in written else
                                            "one" if re.search(r"[+]\s*1\b", written) else
                                            self.advanced.get(place, "other"))
            elif place in names and names & self.size_like and values_in(value) & set(self.computed_from):
                self.advanced[place] = "size"
            elif _ZERO.match(written.strip()):
                self.zeroed.add(place)
            elif value.type in {"identifier", "field_expression"} and place_of(value) not in self.parameters:
                self.moved.add(place)
        if operator in {"%=", "&="}:
            self.wrapped.add(place)

    def _reset_when_compared(self, place: str) -> bool:
        for condition in self.conditions:
            tested = condition.child_by_field_name("condition")
            if tested is None or place not in values_in(tested) or not re.search(r"[<>=]=?", text(tested)):
                continue
            body = condition.child_by_field_name("consequence")
            for item in walk(body) if body is not None else ():
                if item.type != "assignment_expression" or place_of(item.child_by_field_name("left")) != place:
                    continue
                value = bare(item.child_by_field_name("right"))
                if value is not None and (is_zero(value) or (value.type in {"identifier", "field_expression"}
                                                             and place not in values_in(value))):
                    return True
        return False

    # What the function hands out

    def _hands_out(self) -> None:
        self.by_reference = (self.declarator.parent is not None
                             and self.declarator.parent.type == "reference_declarator" and not self.constant)
        given = [item.value for item in self.assignments
                 if item.plain() and self.outputs and self._writes_output(item) and not is_zero(item.value)]
        results = self.returns
        if given and not self.returns_pointer:
            results, self.returns_pointer = given, True
        elif self.by_reference:
            self.returns_pointer = True
        self.results = results
        handle = (not self.returns_pointer and self.return_type is not None
                  and text(self.return_type) not in _NOT_HANDLES)
        if (self.returns_pointer or handle) and not re.match(r"operator(?!\s*new)", self.name):
            for value in results:
                self._result(value, handle)
            if self.constant and self.return_type is not None:
                self.facts["constant_result"] = 1
        if any(kind == "block_heap" for kind, _ in self.kinds):
            self.kinds = {item for item in self.kinds if item[0] != "arena"}
        self.kinds = {item for item in self.kinds
                      if not (item[0] == "pool" and item[1].startswith("element.") and self._keyed(item[1]))}

    def _writes_output(self, item: _Assignment) -> bool:
        target = item.target
        if target.type == "pointer_expression" and text(target).startswith("*"):
            inner = bare(target.child_by_field_name("argument"))
            return inner is not None and text(inner) in self.outputs
        return target.type == "identifier" and text(target) in self.outputs

    def _keyed(self, flag: str) -> bool:
        """A table searched by a caller's key is a look-up, not a pool."""
        name = re.escape(last(flag))
        for condition in self.conditions:
            tested = squeezed(condition.child_by_field_name("condition"))
            if re.search(r"\b" + name + r"\b", tested) and re.search(r"==|cmp|equal", tested, re.I) and any(
                    re.search(r"(?<![\w.>])" + re.escape(item) + r"\b", tested) for item in self.parameters if item):
                return True
        return False

    def element(self, node: Node | None, depth: int = 0) -> tuple[str, str, Node, bool] | None:
        """(array, index text, index, handed out by address) for an element of a persistent array."""
        node, address = bare(node), False
        if node is None or depth > 3:
            return None
        if node.type == "pointer_expression" and text(node).startswith("&"):
            node, address = bare(node.child_by_field_name("argument")), True
        if node is None:
            return None
        if node.type == "subscript_expression":
            array, index = node.child_by_field_name("argument"), index_of(node)
            if array is not None and index is not None and self.persistent(array):
                return (place_of(array), place_of(index), index,
                        address or self.by_reference or root_of(array)[0] in self.statics or "new" in self.name)
        if node.type == "binary_expression" and "+" in text(node):
            left, right = bare(node.child_by_field_name("left")), bare(node.child_by_field_name("right"))
            if left is not None and right is not None and self.persistent(left) and \
                    left.type in {"identifier", "field_expression", "subscript_expression"}:
                return place_of(left), place_of(right), right, True
        if node.type == "identifier" and text(node) in self.local:
            for item in self.assignments:
                if item.plain() and item.place == text(node):
                    found = self.element(item.value, depth + 1)
                    if found:
                        return found
        return None

    def _stacks(self, value: Node) -> set[str]:
        """Counters of a stack of free items: the value is read from an array at a counter this function moves."""
        found: set[str] = set()
        sources = self.origin(values_in(value))
        moving = set(self.lowered)
        if self.returns_pointer:
            moving |= {place for place, step in self.advanced.items() if step == "one"}
        for start in [value, *(item.value for item in self.assignments if item.value is not None and item.place in sources)]:
            for item in walk(start):
                if item.type != "subscript_expression" or not self.persistent(item) or root_of(item)[0] in self.statics:
                    continue
                parent = item.parent
                if parent is not None and (parent.type == "subscript_expression" or
                                           (parent.type == "pointer_expression" and text(parent).startswith("&"))):
                    continue
                inside = mentioned(item)
                found |= {place for place in moving if place in inside and re.sub(r"\[.*", "", place_of(item)) != place}
        return found

    def _result(self, value: Node, handle: bool) -> None:
        prefix = "handle_" if handle else ""
        names = values_in(value)
        sources = self.origin(names)
        self._free_list(value, names, sources, handle)
        if not handle:
            self._recycled(value)
        for counter in self._stacks(value):
            self.kinds.add((prefix + "free_stack", counter))
        if handle:
            self._handle_pool(value, sources)
            return
        self._block_heap(value)
        self._cursor_or_element(value, sources)

    def _free_list(self, value: Node, names: set[str], sources: set[str], handle: bool) -> None:
        """head = head->next, and the old head is handed out."""
        place = place_of(value)
        for item in self.assignments:
            if not item.plain() or not self.persistent(item.target) or item.place not in sources:
                continue
            head, following = item.place, bare(item.value)
            if following is None or following.type not in {"field_expression", "pointer_expression", "subscript_expression"}:
                continue
            argument = following.child_by_field_name("argument")
            through = place_of(argument) if argument is not None else ""
            index = re.search(r"\[(.*)\]", place_of(following))
            linked = through == head or (place and through == place) or \
                (index is not None and index.group(1) in {head, place} | names) or \
                (following.type == "pointer_expression" and text(following).startswith("*")
                 and (root_of(following)[0] in names or head in values_in(following)))
            if not linked:
                continue
            same = place == head or (value.type == "identifier" and head in self.origin([place]))
            if not handle or (same and "[" in place_of(following)):
                self.kinds.add((("handle_" if handle else "") + "free_list", head))

    def _recycled(self, value: Node) -> None:
        """A block taken out of a list or container that keeps returned blocks."""
        place = place_of(value)
        if not re.match(r"^\w+$", place or "") or place not in self.local:
            return
        for item in [item for item in self.assignments if item.plain() and item.place == place]:
            source = item.value
            if source.type == "field_expression" and self.persistent(source) and root_of(source)[0] != place and any(
                    root_of(other.target)[0] == place and other.value is not None and root_of(other.value)[0] == place
                    and other.place.count("->") + other.place.count(".") == 2 for other in self.assignments):
                self.kinds.add(("free_list", place_of(source)))
            written = squeezed(source).replace("this->", "")
            for container, methods in self.used_as.items():
                if not container or not (self.persistent_name(container) or container in self.statics) \
                        or first(container) == place:
                    continue
                if not re.match(r"^(\([^()]*\))?[*&(]*" + re.escape(container) + r"(\[|(\.|->)\w+(<[^<>]*>)?\()", written):
                    continue
                if any(_TAKE.search(method) for method in methods) or any(
                        _TAKE.search(name) and any(place_of(argument) == place for argument in values)
                        for name, values, _, _ in self.calls) or any(
                        other and first(other) == place and any(_TAKE.search(method) for method in others)
                        for other, others in self.used_as.items()):
                    self.kinds.add(("recycler", container))

    def _handle_pool(self, value: Node, sources: set[str]) -> None:
        """A slot number whose used flag is tested and then set, or that is returned once its slot tests empty."""
        place = place_of(value)
        if value.type == "identifier" and (self.loops or self.advanced):
            for item in self.assignments:
                if item.bare is None or not item.plain() or is_zero(item.value) or not self.persistent(item.target):
                    continue
                if re.match(r"^(.*)\[" + re.escape(place) + r"\](.*)$", item.place) and item.place in self.tested:
                    self.kinds.add(("handle_pool", item.place))
                walked = root_of(item.bare)[0]
                if item.field() and walked != place and walked in self.stepped and place in self.stepped and \
                        item.place in self.tested and re.match(r"^\w+$", text(item.value).strip()):
                    self.kinds.add(("handle_pool", item.place))
            for condition in self.conditions:
                self._empty_slot(condition, value, place, sources)
        elif self.loops and value.type in {"field_expression", "subscript_expression"} and self.persistent(value):
            slot = re.match(r"^(.*?\[\w+\])", place)
            for item in self.assignments:
                if slot and item.plain() and item.place.startswith(slot.group(1)) and item.place in self.tested \
                        and not is_zero(item.value):
                    self.kinds.add(("handle_pool", item.place))

    def _empty_slot(self, condition: Node, value: Node, place: str, sources: set[str]) -> None:
        if not self.loops:
            return
        tested = squeezed(condition.child_by_field_name("condition"))
        body = condition.child_by_field_name("consequence")
        slot = re.escape(place)
        found = re.search(r"(?:!([\w.>\-]+\[" + slot + r"\][\w.>\-]*))|(?:([\w.>\-]+\[" + slot + r"\][\w.>\-]*)==" + _EMPTY + ")",
                          tested)
        inside = body is not None and (
            body.start_byte <= value.start_byte < body.end_byte or body.type == "break_statement"
            or (bool(body.named_children) and body.named_children[-1].type == "break_statement"))
        if found and inside:
            flag = found.group(1) or found.group(2)
            if self.persistent_name(flag.split("[")[0]):
                self.kinds.add(("handle_pool", flag))
        found = re.search(r"!([\w.>\-]+\[(\w+)\][\w.>\-]*)|([\w.>\-]+\[(\w+)\][\w.>\-]*)==" + _EMPTY, tested)
        if not found or body is None:
            return
        flag, index = found.group(1) or found.group(3), found.group(2) or found.group(4)
        if index == place or index not in sources or not self.persistent_name(flag.split("[")[0]):
            return
        kept = any(item.plain() and place_of(item.value) == index and item.place in sources
                   and body.start_byte <= item.node.start_byte < body.end_byte for item in self.assignments)
        marked = any(item.plain() and not is_zero(item.value) and item.place.split("[")[0] == flag.split("[")[0]
                     and item.node.start_byte > condition.start_byte for item in self.assignments)
        if kept and marked:
            self.kinds.add(("handle_pool", flag))

    def _block_heap(self, value: Node) -> None:
        """A header sits in front of the memory handed out; the block is size-tested and marked."""
        place = place_of(value)
        candidates = [value, *(item.value for item in self.assignments if item.plain() and item.place == place)]
        step = next((node for node in map(bare, candidates)
                     if node is not None and node.type == "binary_expression" and "+" in text(node)), None)
        if step is None or not self.sizes:
            return
        for block in sorted(values_in(step)):
            if not re.match(r"^\w+$", block) or block not in self.local or block in self.sizes:
                continue
            marked = [item.place for item in self.assignments
                      if item.operator == "=" and item.field() and root_of(item.target)[0] == block]
            behind = self.origin([block]) - {block}
            owners = {block} | {re.split(r"->|\.", item)[0] for item in behind}
            fits = any(item in self.size_like for item in self.tested) and any(
                re.split(r"->|\.", item)[0] in owners for item in self.tested if "->" in item or "." in item)
            if marked and fits and any(not re.match(r"^\w+$", item) or item not in self.local for item in behind):
                self.kinds.add(("block_heap", block + "->" + last(marked[0])))

    def _cursor_or_element(self, value: Node, sources: set[str]) -> None:
        place = place_of(value)
        element = self.element(value)
        hit = {item for item in self.advanced if item in sources}
        ring = {item for item in self.wrapped if item in sources}
        moving = set(self.advanced) | self.lowered
        by_index = set(values_in(element[2])) & moving if element and re.search(r"%|&(?!&)", text(element[2])) else set()
        if element and element[3] and (by_index or ring):
            static = root_of(element[2])[0] in self.statics or element[0] in self.statics
            self.kinds.add(("rotating_buffer" if static else "ring", sorted(ring)[0] if ring else sorted(by_index)[0]))
        elif element and not element[3]:
            return
        elif ring and any(self.advanced.get(item) == "size" for item in ring):
            self.kinds.add(("ring", sorted(ring)[0]))
        elif any(self.advanced[item] == "size" for item in hit) and value.type != "call_expression":
            self.kinds.add(("arena", sorted(item for item in hit if self.advanced[item] == "size")[0]))
        elif element:
            self._slot(element, place)
        elif self.loops and place in self.stepped and self._walked(place) and any(
                self.persistent_name(item) or item in self.statics for item in sources):
            self.kinds.add(("pool", "element." + last(self._walked(place)[0])))
        elif any(self.advanced[item] == "one" for item in hit) and value.type != "call_expression":
            self.kinds.add(("slot_counter", sorted(hit)[0]))

    def _walked(self, place: str) -> list[str]:
        """Flags tested and then set on an element that a pointer walks to."""
        return [item.place for item in self.assignments
                if item.field() and root_of(item.target)[0] == place and item.place in self.tested
                and item.plain() and not is_zero(item.value)]

    def _slot(self, element: tuple[str, str, Node, bool], place: str) -> None:
        array, index, node, _ = element
        counters = {item for item in self.advanced if item in values_in(node) or item in self.origin(values_in(node))}
        marks: list[str] = []
        for item in self.assignments:
            target = item.bare
            if target is None or item.operator not in {"=", "|="} or item.value is None or is_zero(item.value):
                continue
            if target.type == "subscript_expression" and self.persistent(target):
                other = target.child_by_field_name("argument")
                if place_of(other) != array and place_of(index_of(target)) == index:
                    marks.append(place_of(other))
            if target.type == "field_expression" and ((place and root_of(target)[0] == place) or
                                                      place_of(target).startswith(f"{array}[{index}]")):
                marks.append("element." + place_of(target.child_by_field_name("field")))
        flag = next((mark for mark in marks if any(last(item) == last(mark) and (mark.startswith("element.") or item == mark)
                                                   for item in self.tested)), None)
        if counters:
            self.kinds.add(("slot_counter", sorted(counters)[0]))
        elif flag:
            self.kinds.add(("pool", flag))
        elif self.loops and place in self.stepped and self._walked(place):
            self.kinds.add(("pool", "element.walked"))
        elif self.loops and self.conditions and place:
            passed = [[name, [place_of(value) for value in values].index(place)] for name, values, _, _ in self.calls
                      if place in [place_of(value) for value in values]]
            self.facts["maybe_pool"] = passed[:6]

    # How memory comes back

    def _release_side(self) -> None:
        pushed: list[str] = []
        moving = set(self.advanced) | self.lowered
        given = {name for name in self.parameters if name}
        for item in self.assignments:
            if not item.plain():
                continue
            place, value = item.place, place_of(item.value)
            if self.persistent(item.target) and re.match(r"^\w+$", value) and root_of(item.target)[0] != value and \
                    (value in self.pointers or self.origin([value]) & self.pointers):
                pushed += [place for other in self.assignments
                           if other.plain() and place_of(other.value) == place and root_of(other.target)[0] == value]
            target = item.bare
            if target is not None and target.type == "subscript_expression" and self.persistent(target) and \
                    self.origin(values_in(item.value)) & given:
                inside = mentioned(target)
                pushed += ["[" + counter for counter in moving if counter in inside]
        self.facts["pushes"] = sorted(set(pushed))
        self.facts["marks"] = sorted({
            last(item.place) for item in self.assignments
            if item.plain() and item.bare is not None and item.bare.type in {"field_expression", "subscript_expression"}
            and (self.persistent(item.target) or root_of(item.target)[0] in self.pointers or root_of(item.target)[1])
            and _CONSTANT.match(text(item.value).strip())})[:30]
        self.facts["steps_back"] = int(any(
            item.value is not None and item.value.type == "binary_expression" and "-" in text(item.value)
            and values_in(item.value) & self.pointers and item.place in self.local
            and any(root_of(other.target)[0] == item.place and other.field() for other in self.assignments)
            for item in self.assignments))
        self.facts["zeroed"] = sorted(self.zeroed)[:20]
        self.facts["moved"] = sorted(self.moved)[:20]
        self.facts["wraps"] = sorted(self.wrapped)[:6]
        cleared = {place_of(item.bare.child_by_field_name("argument")) for item in self.assignments
                   if item.plain() and is_zero(item.value) and item.bare is not None
                   and item.bare.type == "subscript_expression" and self.persistent(item.target)}
        cleared |= {"element." + place_of(item.bare.child_by_field_name("field")) for item in self.assignments
                    if item.plain() and is_zero(item.value) and item.field() and root_of(item.target)[0] in self.pointers}
        self.facts["flags_cleared"] = sorted(cleared)[:12]

    def _growable(self) -> None:
        """Memory inside a growable array: it moves the next time the array grows."""
        grown = sorted(item for item, methods in self.used_as.items()
                       if item and any(_GROW.match(method) for method in methods)
                       and (self.persistent_name(item) or item in self.statics))
        parent = self.declarator.parent
        reference = parent is not None and (
            parent.type == "reference_declarator"
            or "&" in text(parent)[:max(0, self.declarator.start_byte - parent.start_byte)])
        if not grown or not (self.returns_pointer or reference):
            return
        for value in self.results:
            sources = [item.value for item in self.assignments if item.value is not None and item.place == place_of(value)]
            for container in grown:
                pattern = re.compile(
                    re.escape(container) + r"(\[|\.(back|last|top|data|getdata|begin|end|ptr\w*|front)\(|->(back|last|top|data)\()",
                    re.I)
                if any(pattern.search(squeezed(item).replace("this->", "")) for item in [*sources, value]):
                    by_size = self.sizes and re.search(r"resize|setnum|grow|expand|uninit|addzeroed|insert",
                                                       " ".join(self.used_as[container]), re.I)
                    self.kinds.add(("growable_arena" if by_size else "growable_slot", container))

    def _containers(self) -> None:
        returned = sorted(
            item for item, methods in self.used_as.items()
            if item and any(_GIVE.search(method) for method in methods) and self.pointers and any(
                name in methods and any(value is not None and self.origin(values_in(value)) & self.pointers for value in values)
                for name, values, _, _ in self.calls))[:12]
        # the item's own link is put into the container: item.link.AddTo(container)
        linked = sorted({
            place_of(value) for item, methods in self.used_as.items()
            if item and (self.persistent_name(item) or first(item) in self.pointers)
            for name, values, _, _ in self.calls if name in methods and re.match(r"add|insert|append|push|link", name, re.I)
            for value in values if value is not None and value.type in {"identifier", "field_expression"}
            and self.persistent_name(place_of(value))})[:12]
        self.facts["puts"] = returned + linked
        self.facts["cleared"] = sorted(item for item, methods in self.used_as.items()
                                       if item and any(_CLEAR.match(method) for method in methods))[:12]


# One file ----------------------------------------------------------------------------------------------

_DECORATION = re.compile(
    rb"\b(?:[A-Z][A-Z0-9_]*_(?:API|EXPORT|EXPORTS|DLL|INLINE|INLINE_|CALL)|_?_?FORCE_?INLINE_?_?|__forceinline|__inline|"
    rb"__fastcall|__stdcall|__cdecl|__thiscall|__vectorcall|WINAPI|CALLBACK|APIENTRY|_ALWAYS_INLINE_|_NO_INLINE_|"
    rb"_NO_DISCARD_|__declspec\s*\([^()]*(?:\([^()]*\))?[^()]*\)|__attribute__\s*\(\([^()]*(?:\([^()]*\))?[^()]*\)\))")
_CPP_WORD = re.compile(
    rb"\b(new|delete|class|this|template|operator|private|public|protected|typename|namespace|try|catch|throw|virtual|"
    rb"friend|using|export|explicit)\b")
_CONDITIONAL = re.compile(rb"^[ \t]*#[ \t]*(if|ifdef|ifndef|elif|else|endif)\b")
_DEFINE = re.compile(r"^[ \t]*#[ \t]*define[ \t]+(\w+)(?:\\\r?\n|[^\n])*", re.M)
_MACRO_USE = re.compile(r"^[ \t]*([A-Z_][A-Z0-9_]{4,})[ \t]*\(", re.M)
_OPENS = {b"if", b"ifdef", b"ifndef"}


def one_branch(data: bytes, last_side: bool) -> bytes:
    """The text with one side of every ``#if`` kept: the first, or the ``#else``. Lines keep their numbers."""
    lines = data.split(b"\n")
    kept = [True] * len(lines)
    stack: list[dict[str, Any]] = []
    for number, line in enumerate(lines):
        found = _CONDITIONAL.match(line)
        if found is None:
            kept[number] = all(level["keep"] for level in stack)
            continue
        kept[number] = False
        word = found.group(1)
        if word in _OPENS:
            stack.append({"keep": True, "start": number})
        elif not stack:
            continue
        elif word == b"endif":
            stack.pop()
        else:
            level = stack[-1]
            level["keep"] = last_side and word == b"else"
            if level["keep"]:
                for earlier in range(level["start"], number):
                    kept[earlier] = False
    return b"\n".join(line if keep else b"" for line, keep in zip(lines, kept, strict=True))


def error_size(root: Node) -> int:
    total, pending = 0, [root]
    while pending:
        item = pending.pop()
        if item.type == "ERROR" or item.is_missing:
            total += 1 + (item.end_byte - item.start_byte)
        elif item.has_error:
            pending.extend(item.children)
    return total


def functions_in_macros(content: str, path: str) -> list[dict[str, Any]]:
    """Functions written inside ``#define`` bodies."""
    found: list[dict[str, Any]] = []
    for define in _DEFINE.finditer(content):
        body = define.group(0)
        if "{" not in body or len(body) > 40_000 or not re.search(r"operator\s*(new|delete)|\breturn\b", body):
            continue
        body = re.sub(r"/\*.*?\*/", " ", re.sub(r"\\\r?\n", "\n", body), flags=re.S).replace("##", "")
        body = re.sub(r"^[ \t]*#[ \t]*define[ \t]+\w+(\([^)]*\))?", "", body)
        best: list[dict[str, Any]] = []
        for variant in (body, f"class {define.group(1)}_ {{\n{body}\n}};"):
            facts = [FunctionScan(item, path, define.group(1)).read()
                     for item in walk(parser().parse(variant.encode("utf8")).root_node)
                     if item.type == "function_definition"]
            read = [item for item in facts if item]
            if len(read) > len(best):
                best = read
        offset = content.count("\n", 0, define.start())
        for item in best:
            for key in ("line", "name_line", "end_line"):
                item[key] += offset
            for call in item["calls"]:
                call[2] += offset
        found += best
    return found


def expressions(root: Node) -> list[list[Any]]:
    """Every call, ``new`` and ``delete`` as (line, column, kind, name, argument texts).

    Positions are those a compiler reports; see ``reported_at``.
    """
    found: list[list[Any]] = []
    for item in walk(root):
        if item.type == "call_expression":
            function, arguments = item.child_by_field_name("function"), item.child_by_field_name("arguments")
            if function is None or arguments is None:
                continue
            values = [short(child) for child in arguments.named_children if child.type != "comment"]
            found.append([*reported_at(function), "call", callee_name(function)[:MAX_TEXT], values[:12]])
        elif item.type == "new_expression":
            kind = "placement new" if item.child_by_field_name("placement") is not None else \
                "new[]" if any(child.type == "new_declarator" for child in item.children) else "new"
            named = item.child_by_field_name("type")
            found.append([item.start_point[0] + 1, item.start_point[1] + 1, kind, short(named) if named is not None else "", []])
        elif item.type == "delete_expression" and item.named_children:
            kind = "delete[]" if any(child.type == "[" for child in item.children) else "delete"
            found.append([item.start_point[0] + 1, item.start_point[1] + 1, kind, "", [short(item.named_children[-1])]])
    return found


def scan_file(source: Path, path: str, max_bytes: int) -> dict[str, Any]:
    data = source.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if len(data) > max_bytes:
        return {"path": path, "sha256": digest, "status": "too_big", "reason": f"{len(data)} bytes"}
    if data[:2] in {b"\xff\xfe", b"\xfe\xff"}:
        data = data.decode("utf-16", "replace").encode("utf8")
    tree = parser().parse(data)
    errors = 0
    if tree.root_node.has_error:
        errors = error_size(tree.root_node)
        clean = _DECORATION.sub(lambda found: b" " * len(found.group(0)), data)
        if path.lower().endswith(".c"):
            clean = _CPP_WORD.sub(lambda found: found.group(0)[:-1] + found.group(0)[-1:].upper(), clean)
        for variant in (clean, one_branch(clean, False), one_branch(clean, True)):
            other = parser().parse(variant)
            count = error_size(other.root_node)
            if count < errors:
                errors, tree = count, other
            if not errors:
                break
    facts = [FunctionScan(item, path, "").read() for item in walk(tree.root_node) if item.type == "function_definition"]
    content = data.decode("utf8", "replace")
    uses: dict[str, list[int]] = defaultdict(list)
    for found in _MACRO_USE.finditer(content):
        uses[found.group(1)].append(content.count("\n", 0, found.start(1)) + 1)
    return {"path": path, "sha256": digest, "status": "parse_error" if tree.root_node.has_error else "ok", "error_bytes": errors,
            "functions": [item for item in facts if item] + functions_in_macros(content, path),
            "macro_uses": dict(sorted(uses.items())), "expressions": expressions(tree.root_node)}


# Bounded workers ---------------------------------------------------------------------------------------


def _worker(connection: Connection, root: str, max_bytes: int, memory_bytes: int) -> None:
    import resource
    sys.setrecursionlimit(20_000)
    resource.setrlimit(resource.RLIMIT_AS, (memory_bytes, memory_bytes))
    while True:
        path = connection.recv()
        if path is None:
            return
        try:
            result = scan_file(Path(root) / path, path, max_bytes)
        except Exception as error:
            result = {"path": path, "status": "failed", "reason": type(error).__name__}
        try:
            connection.send(result)
        except MemoryError:
            connection.send({"path": path, "status": "failed", "reason": "MemoryError"})


def scan(root: str, paths: list[str], *, workers: int, seconds: float, max_bytes: int, memory_bytes: int,
         target: Any = _worker) -> Iterator[dict[str, Any]]:
    """One result per file. A worker that dies or overruns loses only the file it was reading."""
    waiting = iter(paths)
    busy: dict[Connection, tuple[Any, str, float]] = {}

    def start() -> None:
        path = next(waiting, None)
        if path is None:
            return
        ours, theirs = multiprocessing.Pipe()
        process = multiprocessing.Process(target=target, args=(theirs, root, max_bytes, memory_bytes), daemon=True)
        process.start()
        theirs.close()
        busy[ours] = (process, path, time.monotonic())
        _send(ours, path)

    for _ in range(max(1, workers)):
        start()
    while busy:
        for connection in wait(list(busy), timeout=1):
            process, path, _ = busy[connection]
            try:
                result = connection.recv()
            except (EOFError, OSError):
                del busy[connection]
                connection.close()
                process.join()
                start()
                yield {"path": path, "status": "reader_stopped", "reason": f"exit code {process.exitcode}"}
                continue
            following = next(waiting, None)
            _send(connection, following)
            if following is None:
                del busy[connection]
                connection.close()
            else:
                busy[connection] = (process, following, time.monotonic())
            yield result
        for connection, (process, path, started) in list(busy.items()):
            if time.monotonic() - started > seconds:
                del busy[connection]
                process.kill()
                process.join()
                connection.close()
                start()
                yield {"path": path, "status": "reader_stopped", "reason": f"took longer than {seconds:g} s"}


def _send(connection: Connection, path: str | None) -> None:
    try:
        connection.send(path)
    except OSError:
        pass  # the worker died; the next receive reports it


def main() -> None:
    request = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    if request.get("schema") != "appsec-review/memory-source-request/1":
        raise SystemExit("unsupported request schema")
    counts: Counter[str] = Counter()
    with Path(sys.argv[2]).open("w", encoding="utf-8") as output:
        for result in scan(request["root"], list(request["paths"]), workers=int(request["workers"]),
                           seconds=float(request["seconds_per_file"]), max_bytes=int(request["max_file_bytes"]),
                           memory_bytes=int(request["worker_memory_bytes"])):
            counts[result["status"]] += 1
            output.write(json.dumps({"schema": SCHEMA, **result}, separators=(",", ":")) + "\n")
    print(json.dumps({"files": sum(counts.values()), "states": dict(sorted(counts.items()))}))


if __name__ == "__main__":
    main()
