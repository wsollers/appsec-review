"""Decides which functions a call that tree-sitter saw can lead to.

What a compiler-based tool found for the same call comes first. Without it, the text of the call and the
declarations around it decide: the qualifier, the class of the caller, the type of the receiver and the number of
arguments. A link that has nothing but the name behind it is marked as such.
"""
from __future__ import annotations

from array import array
from bisect import bisect_left, bisect_right
from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from itertools import groupby
import re
import sys
from typing import Any, NamedTuple

from appsec_review.jobs.job_code_graph_index.function_identity import same_definitions
from appsec_review.review.models import IntegrityError

COMPILER = "compiler"
QUALIFIED = "qualified"
OWN_CLASS = "own_class"
RECEIVER_TYPE = "receiver_type"
CONSTRUCTOR = "constructor"
SAME_FILE = "same_file"
FREE_FUNCTION = "free_function"
NAME_ONLY = "name_only"

MAX_TARGETS = 4
_MAX_CALL_TEXT = 20_000
_MAX_HEADER_TEXT = 4_000
_MAX_FUNCTION_TEXT = 400_000
_MANY = 255
_LAST_COLUMN = 0xFFFFF
# In these languages a call cannot pass more arguments than the function takes, unless it says so.
_FIXED_ARITY = frozenset({"cpp", "java", "csharp", "go", "rust"})
_OUTSIDE = "\0"   # A type of the standard library: none of its functions are in the reviewed code.

_HIDDEN = re.compile(r"//(?:\\\n|[^\n])*|/\*.*?(?:\*/|\Z)|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'", re.DOTALL)
_BRACKETS = re.compile(r"->|[()\[\]{}<>,;]")
_NAME = r"[A-Za-z_]\w*"
_TEMPLATE = r"(?:<[^<>;{}()]*(?:<[^<>;{}()]*(?:<[^<>;{}()]*>[^<>;{}()]*)*>[^<>;{}()]*)*>)"
_TYPE = rf"[A-Za-z_][\w:]*{_TEMPLATE}?(?:::{_NAME})?"
_MARKS = r"\s*(?:const\s*)?[*&]+\s*(?:const\s+)?"
_OPENING = re.compile(rf"\s*(?:{_TEMPLATE}\s*)?(?=[({{])")
_QUALIFIER = re.compile(rf"((?:{_NAME}\s*{_TEMPLATE}?\s*::\s*)+|::\s*)$")
_RECEIVER = re.compile(rf"((?:{_NAME}\s*(?:\[[^\[\]]*\]\s*)*(?:->|\.)\s*)+)$")
_RECEIVER_STEP = re.compile(rf"({_NAME})\s*((?:\[[^\[\]]*\]\s*)*)(->|\.)")
# The function named last, behind a call, an index, a cast or a value in brackets
_BEHIND = re.compile(rf"[)\]]\s*[?!]*\s*(?:->|\.)\s*(?:{_NAME}\s*[?!]*(?:->|\.|::)\s*)*(?:template\s+)?(~?{_NAME})\s*"
                     rf"{_TEMPLATE}?$")
_CAST = re.compile(rf"\(\s*(?:const\s+)?({_TYPE})\s*(?:const\s*)?[*&]+\s*(?:const\s*)?\)\s*(?=[\w(*&:])")
_NAMED_CAST = re.compile(r"(?:static|dynamic|reinterpret|const)_cast\s*<\s*(?:const\s+)?([^*&]+?)[\s*&]*>$")
_LAST_NAME = re.compile(rf"({_NAME})\s*{_TEMPLATE}?$")
_RETURNED = re.compile(rf"({_TYPE})\s*(?:const\s*)?([*&]*)\s*$")
_STATIC_CALL = re.compile(rf"((?:{_NAME}\s*{_TEMPLATE}?\s*::\s*)+){_NAME}\s*\([^()]*\)\s*(?:->|\.)$")
_CLASS = re.compile(
    r"(?<!enum )(?<!enum\t)\b(?:class|struct|union)\s+(?:(?:alignas\s*\([^)]*\)|\[\[[^\]]*\]\]|__\w+\s*\([^)]*\)|"
    r"[A-Z_][A-Z0-9_]*(?:\([^)]*\))?)\s+)*"
    rf"({_NAME}(?:::{_NAME})*)\s*{_TEMPLATE}?\s*(?:final\s*|sealed\s*|abstract\s*)*(?::(?!:)([^{{}};]*))?\{{")
_NAMESPACE = re.compile(rf"\bnamespace\s*((?:{_NAME}(?:\s*::\s*{_NAME})*)?)\s*\{{")
_UNNAMED_CLASS = re.compile(r"\b(?:class|struct)\s*\{")
_SCOPE_MARKS = re.compile(r"[{}]|^[ \t]*#[ \t]*(?:if|el|endif)", re.MULTILINE)
_DIRECTIVE = re.compile(r"^[ \t]*#(?:\\\n|[^\n])*", re.MULTILINE)
_ALIAS = re.compile(
    rf"\busing\s+({_NAME})\s*=\s*(?:typename\s+)?([\w:]+{_TEMPLATE}?)\s*[*&]?\s*;|"
    rf"\btypedef\s+(?:(?:struct|class|const|typename)\s+)*([\w:]+{_TEMPLATE}?)\s*\*?\s*({_NAME})\s*;")
_FIELD = re.compile(
    rf"^([ \t]*)(?:(?:static|mutable|const|constexpr|inline|volatile|extern|thread_local|struct|class)\s+)*"
    rf"({_TYPE})({_MARKS}|\s+)({_NAME})\s*(?:\[[^\]\n]*\]\s*)*(?:=[^;\n]*|\{{[^;\n]*\}})?;", re.MULTILINE)
_LOCAL = re.compile(rf"(?<![\w.>:])({_TYPE})({_MARKS}|\s+)({_NAME})\s*(?=[=;,){{\[(]|:(?!:))")
_MADE = re.compile(
    rf"\s*=\s*(?:new\s+|(?:static|dynamic|reinterpret|const)_cast\s*<\s*(?:const\s+)?|"
    rf"(?:std::)?make_(?:unique|shared)\s*<\s*)({_NAME}(?:::{_NAME})*)")
_COPIED = re.compile(rf"\s*=\s*[*&]?\s*((?:{_NAME}\s*(?:->|\.)\s*)*{_NAME})\s*;")
_WRAPPED = re.compile(r"[\w:]+\s*<(.*)>[^>]*$", re.DOTALL)
_NOT_TYPES = frozenset({
    "return", "delete", "else", "goto", "throw", "new", "case", "using", "typedef", "namespace", "template",
    "co_return", "co_await", "co_yield", "public", "private", "protected", "if", "while", "for", "switch", "typename",
    "class", "struct", "union", "enum", "friend", "operator", "not", "and", "or", "break", "continue", "do", "sizeof",
    "const", "static"})
_NOT_CLASSES = _NOT_TYPES | {
    "void", "bool", "char", "short", "int", "long", "float", "double", "unsigned", "signed", "auto", "inline", "virtual",
    "explicit", "constexpr", "extern", "volatile"}
_USING = re.compile(r"\s*using\b")
_BODY = re.compile(r"[^;{}=]{0,1000}\{")
_HEADER_SUFFIXES = (".h", ".hh", ".hpp", ".hxx", ".inl", ".inc", ".ipp", ".tpp", ".h++")


class Call(NamedTuple):
    """What the text of a call says. ``arguments`` is ``None`` if they could not be counted."""

    form: str   # "bare", "qualified", "member", "new" or "unknown"
    qualifier: tuple[str, ...] = ()
    receiver: tuple[tuple[str, bool], ...] = ()   # ``a->b[i].f()``: a, b, and if each is followed or indexed
    arguments: int | None = None
    chain: str = ""   # Any other receiver, as in ``f(x).g[i]->h()``, with the ``->`` or ``.`` after it


class Candidate(NamedTuple):
    """One function and all nodes that stand for it."""

    ids: tuple[str, ...]
    path: str
    start: int
    end: int
    owner: tuple[str, ...] | None   # The namespaces and classes around it, ``None`` if not known
    fewest: int
    most: int
    file_local: bool
    defined: bool   # The body is here, not only a declaration

    def takes(self, arguments: int | None) -> bool:
        return arguments is None or self.fewest <= arguments <= self.most


def _bare(fid: str, node: Mapping[str, Any]) -> Candidate:
    return Candidate((fid,), node["path"], node["start_line"], node["end_line"], None, 0, _MANY, False, False)


class Links(NamedTuple):
    targets: tuple[Candidate, ...] = ()
    how: str = NAME_ONLY
    omitted: int = 0   # Candidates left out because nothing decides between them
    producers: tuple[str, ...] = ()
    display: str = ""   # The name a compiler-based tool gave, if there is no node


def _definitions(rows: Sequence[tuple[str, int, int, str]], nodes: Mapping[str, Any]
                 ) -> list[list[tuple[str, int, int, str]]]:
    """Sorted ``(path, start, -end, node ID)`` rows of functions with one name and language, by definition.

    Tools report the same function with other lines, so a definition can have several nodes. This is the only place
    that decides what counts as one candidate.
    """
    groups: list[list[tuple[str, int, int, str]]] = []
    for _, in_file in groupby(rows, key=lambda row: row[0]):
        in_file = list(in_file)
        first = {} if len(in_file) < 2 else {
            fid: one.nodes[0] for one in same_definitions(nodes[row[3]] for row in in_file) for fid in one.nodes}
        found: dict[str, list[tuple[str, int, int, str]]] = {}
        for row in in_file:
            found.setdefault(first.get(row[3], row[3]), []).append(row)
        # The instances of a template, or of a file compiled with other macros, are apart in the graph, but a call
        # names the one text they come from.
        by_text: dict[tuple[int, int], list[tuple[str, int, int, str]]] = {}
        for group in found.values():
            spans = [span for row in group if (span := _text_span(nodes[row[3]])) is not None]
            home = next((by_text[span] for span in spans if span in by_text), group)
            if home is group:
                groups.append(group)
            else:
                home.extend(group)
            for span in spans:
                by_text.setdefault(span, home)
    return groups


def _text_span(node: Mapping[str, Any]) -> tuple[int, int] | None:
    location = node.get("location")
    if not isinstance(location, Mapping):
        return None
    start, end = location.get("start_byte"), location.get("end_byte")
    return (start, end) if isinstance(start, int) and isinstance(end, int) and start < end else None


class _Header(NamedTuple):
    owner: tuple[str, ...]
    in_class: bool
    fewest: int
    most: int
    file_local: bool
    defined: bool
    returns: str = ""   # The written type, if it can be a class


class _Named:
    """The functions with one name, by what tells them apart."""

    __slots__ = ("all", "by_id", "by_owner", "by_path", "free", "kept", "makers", "members")

    def __init__(self, found: Sequence[Candidate], name: str, is_class: Callable[[str], bool]) -> None:
        self.all = found
        self.by_id = {fid: one for one in found for fid in one.ids}
        self.by_owner: dict[str, list[Candidate]] = {}
        self.by_path: dict[str, list[Candidate]] = {}
        self.free: list[Candidate] = []
        self.makers: list[Candidate] = []
        self.members: list[Candidate] = []
        # ``free`` and ``members`` by what a caller can reach, as one name can have thousands of functions.
        self.kept: dict[tuple[str, int, int | None], list[Candidate]] = {}
        for one in found:
            self.by_path.setdefault(one.path, []).append(one)
            if one.owner and one.owner[-1] == name:
                self.makers.append(one)
                continue
            if one.owner:
                self.by_owner.setdefault(one.owner[-1], []).append(one)
            if one.owner is None or (one.owner and is_class(one.owner[-1])):
                self.members.append(one)
            if not one.owner or not is_class(one.owner[-1]):
                self.free.append(one)


def _hide(text: str) -> str:
    """``text`` with comments and literals blanked, at the same positions."""
    def blank(match: re.Match[str]) -> str:
        found = match.group()
        if found[0] in "\"'":
            return found[0] + "_" * (len(found) - 2) + found[-1]
        return re.sub(r"[^\n]", " ", found)
    return _HIDDEN.sub(blank, text)


def _count(text: str) -> int:
    """The arguments or parameters in ``text``, which has no comments or literals."""
    if not text.strip():
        return 0
    depth = angle = commas = held = 0
    for match in _BRACKETS.finditer(text):
        token = match.group()
        if token in ("(", "[", "{"):
            depth += 1
        elif token in (")", "]", "}"):
            depth -= 1
        elif depth == 0 and token == "<":
            angle += 1
        elif depth == 0 and token == ">" and angle:
            angle -= 1
            held = held if angle else 0
        elif depth == 0 and token == ",":
            commas += not angle
            held += bool(angle)
    return commas + held + 1   # An angle bracket that never closes was a comparison.


def _closing(text: str, opening: int) -> int:
    """The position of the bracket that closes the one at ``opening``, or -1."""
    depth = 0
    for match in _BRACKETS.finditer(text, opening):
        token = match.group()
        if token in ("(", "[", "{"):
            depth += 1
        elif token in (")", "]", "}"):
            depth -= 1
            if depth == 0:
                return match.start()
    return -1


def _opened(text: str) -> int:
    """The position of the bracket that the last character of ``text`` closes, or -1."""
    depth = 0
    for at in range(len(text) - 1, -1, -1):
        depth += (text[at] in ")]}") - (text[at] in "([{")
        if depth == 0:
            return at
    return -1


def _outside(text: str) -> str:
    """``text`` without what is in brackets."""
    while (shorter := re.sub(r"\([^()]*\)|\[[^\[\]]*\]", "", text)) != text:
        text = shorter
    return _plain(text)


def _plain(text: str) -> str:
    """``text`` without template arguments."""
    while "<" in text and (shorter := re.sub(r"<[^<>]*>", "", text)) != text:
        text = shorter
    return text


def plain_name(name: str) -> str:
    """The name of a function without template arguments."""
    return name if "operator" in name else _plain(name)


def split_qualified(name: str) -> tuple[str, ...]:
    """The parts of a qualified name, without template arguments and unnamed namespaces."""
    cleaned = re.sub(r"\((?:unnamed|anonymous)[^()]*\)::|<unnamed[^<>]*>::|`anonymous[- ]namespace'::", "", name)
    if "operator" not in cleaned:
        cleaned = _plain(cleaned)
    return tuple(sys.intern(part) for part in re.split(r"\s*(?:::|\.)\s*", cleaned.strip()) if part)


def name_behind_call(callee: str) -> tuple[str, int] | None:
    """The function that ``callee`` names behind a call, an index or a cast, as in ``f(x)->g``, and the byte where that
    name starts. ``None`` if there is none or the text cannot be split safely."""
    if "(" not in callee and "[" not in callee:
        return None
    text = _hide(callee).rstrip()
    if (found := _BEHIND.search(text)) is None:
        return None
    opened: list[str] = []
    for mark in re.findall(r"[()\[\]{}]", text):
        if mark in "([{":
            opened.append(mark)
        elif not opened or opened.pop() + mark not in ("()", "[]", "{}"):
            return None
    return None if opened else (found.group(1), len(callee[:found.start(1)].encode()))


def parse_call(text: str, name: str, name_at: int = -1) -> Call:
    """Read the call ``text`` (without comments and literals) of a function with the simple name ``name``.

    ``name_at`` is the position of the name if other functions are called before it.
    """
    behind = name_at >= 0 and text.startswith(name, name_at)
    at = name_at - 1 if behind else -1
    while (at := text.find(name, at + 1)) >= 0:
        if not at or not (text[at - 1].isalnum() or text[at - 1] in "_~"):
            if opening := _OPENING.match(text, at + len(name)):
                break
    if at < 0 or len(text) > _MAX_CALL_TEXT:
        return Call("unknown")
    closing = _closing(text, opening.end())
    arguments = _count(text[opening.end() + 1:closing]) if closing > 0 else None
    before = text[:at].rstrip()[-1000:]
    qualifier = _QUALIFIER.search(before) if before.endswith("::") else None
    parts = split_qualified(qualifier.group()) if qualifier else ()
    if not behind and re.match(r"new\b", text):
        return Call("new", parts, arguments=arguments)
    if qualifier:
        member = before[:qualifier.start()].rstrip().endswith(("->", "."))
        return Call("member" if member else "qualified", parts, arguments=arguments)
    if before.endswith(("->", ".")):
        chain = _RECEIVER.search(before)
        if chain is None or before[:chain.start()].rstrip().endswith((")", "]", "::", ">", ".")):
            return Call("member", arguments=arguments, chain=before)
        receiver = tuple((step[1], step[3] == "->" or bool(step[2])) for step in _RECEIVER_STEP.finditer(chain.group()))
        return Call("member", receiver=receiver, arguments=arguments)
    return Call("bare" if not before else "unknown", arguments=arguments)


def _written_call(callee: str, arguments: int | None) -> Call:
    """What the recorded name of a called function says when its text is not available."""
    head = _plain(callee.split("(", 1)[0])
    if "->" not in head and "::" not in head and "." not in head:
        return Call("bare", arguments=arguments)
    return parse_call(head + "()", re.split(r"->|::|\.", head)[-1].strip())._replace(arguments=arguments)


def parse_parameters(text: str) -> tuple[int, int]:
    """The fewest and most arguments that a function with this parameter list takes."""
    stripped = text.strip()
    if stripped in ("", "void"):
        return 0, 0
    # A macro can stand for any number of parameters.
    if "..." in stripped or re.search(r"(?:^|,)\s*[A-Z_][A-Z0-9_]*\s*(?:\([^)]*\)\s*)?(?:,|$)", stripped) or (
            re.search(r"\bparams\b|#", stripped)):
        return 0, _MANY
    most = _count(stripped)
    return max(0, most - len(re.findall(r"(?<![=!<>])=(?!=)", stripped))), min(most, _MANY)


class _Types:
    """The classes of a C or C++ program by simple name: their bases, fields and places; and the types of globals."""

    def __init__(self) -> None:
        self.bases: dict[str, tuple[str, ...]] = {}
        self.derived: dict[str, list[str]] = {}
        self.places: dict[str, tuple[tuple[str, ...], ...]] = {}
        self.namespaces: set[str] = set()
        self.aliases: dict[str, str] = {}
        self.fields: dict[str, dict[str, str]] = {}
        self.globals: dict[str, str] = {}
        # The scopes of the file read last: start, end, names, index of the scope around it, unnamed namespace.
        self.scopes: list[tuple[int, int, tuple[str, ...], int, bool]] = []
        self._starts: list[int] = []

    def is_class(self, name: str) -> bool:
        return name in self.bases or name not in self.namespaces

    def read(self, text: str) -> None:
        opened: dict[int, tuple[tuple[str, ...], bool]] = {}
        for match in _NAMESPACE.finditer(text):
            parts = split_qualified(match.group(1))
            self.namespaces.update(parts)
            opened[match.end() - 1] = (parts, not parts)
        for match in _CLASS.finditer(text):
            parts = split_qualified(match.group(1))
            opened[match.end() - 1] = (parts, False)
            self._add_class(parts[-1], match.group(2) or "")
        for match in _UNNAMED_CLASS.finditer(text):
            opened[match.end() - 1] = (("",), False)   # Its fields do not belong to the class around it.
        self._read_scopes(text, opened)
        for start, _end, names, parent, _unnamed in self.scopes:
            if names and names[-1] in self.bases and start in opened:
                around = self.scopes[parent][2] if parent >= 0 else ()
                places = self.places.get(names[-1], ())
                if around not in places:
                    self.places[names[-1]] = (*places, around)
        for match in _ALIAS.finditer(text):
            alias, kind = (match.group(1), match.group(2)) if match.group(1) else (match.group(4), match.group(3))
            _agree(self.aliases, alias, kind)
        for match in _FIELD.finditer(text):
            if match.group(2) in _NOT_TYPES:
                continue
            kind = match.group(2) + ("*" if "*" in match.group(3) else "")
            names = self.around(match.start(2))[0]
            if names and names[-1] in self.bases:
                _agree(self.fields.setdefault(names[-1], {}), match.group(4), kind)
            elif not match.group(1):
                _agree(self.globals, match.group(4), kind)

    def _add_class(self, name: str, bases: str) -> None:
        known = self.bases.setdefault(name, ())
        bases = _DIRECTIVE.sub("", bases)   # A base list can have conditional parts.
        for base in _plain(bases).split(","):
            words = [word for word in re.findall(r"[\w:]+", base)
                     if word not in ("public", "private", "protected", "virtual")]
            simple = sys.intern(words[-1].rpartition("::")[2]) if words else ""
            if simple and simple not in known and simple != name:
                known += (simple,)
        self.bases[name] = known

    def _read_scopes(self, text: str, opened: Mapping[int, tuple[tuple[str, ...], bool]]) -> None:
        self.scopes = scopes = []
        stack: list[int] = []   # Of open braces: the number of the scope, or -1
        branches: list[tuple[int, ...]] = []
        for match in _SCOPE_MARKS.finditer(text):
            mark, at = match.group(), match.start()
            if mark == "{":
                if at in opened:
                    parent = next((number for number in reversed(stack) if number >= 0), -1)
                    names, unnamed = opened[at]
                    if parent >= 0:
                        names, unnamed = (*scopes[parent][2], *names), unnamed or scopes[parent][4]
                    stack.append(len(scopes))
                    scopes.append((at, len(text), names, parent, unnamed))
                else:
                    stack.append(-1)
            elif mark == "}":
                if stack and (number := stack.pop()) >= 0:
                    start, _end, names, parent, unnamed = scopes[number]
                    scopes[number] = (start, at, names, parent, unnamed)
            elif mark.endswith("if") and not mark.endswith("endif"):
                branches.append(tuple(stack))
            elif mark.endswith("endif"):
                if branches:
                    branches.pop()
            elif branches:
                stack = list(branches[-1])   # Each branch starts from the same braces.
        self._starts = [scope[0] for scope in scopes]

    def around(self, position: int) -> tuple[tuple[str, ...], bool]:
        """The names of the scopes around ``position`` in the file read last, and if one has no name."""
        number = bisect_right(self._starts, position) - 1
        while number >= 0 and self.scopes[number][1] < position:
            number = self.scopes[number][3] if self.scopes[number][3] >= 0 else -1
        return (self.scopes[number][2], self.scopes[number][4]) if number >= 0 else ((), False)

    def finish(self) -> None:
        derived: dict[str, list[str]] = defaultdict(list)
        for name, bases in self.bases.items():
            for base in bases:
                derived[base].append(name)
        self.derived = dict(derived)
        self.scopes, self._starts = [], []

    def class_of(self, kind: str, *, followed: bool) -> str:
        """The class behind a written type: ``""`` if not known. ``followed``: behind ``->`` or an index."""
        for _step in range(6):
            if not kind:
                return ""
            wrapped = _WRAPPED.match(kind) if followed and not kind.endswith("*") else None
            if wrapped:
                # A pointer or container: the last argument that is a class of the program.
                for part in reversed(re.split(r"[<>,]", wrapped.group(1))):
                    simple = re.sub(r"\bconst\b", "", part).strip(" *&").rpartition("::")[2]
                    if simple in self.bases:
                        return simple
            simple = _plain(kind).rstrip("*").rpartition("::")[2]
            if simple in self.bases:
                return simple
            if kind.startswith("std::"):
                return _OUTSIDE if not wrapped else ""
            if simple not in self.aliases:
                return ""
            kind = self.aliases[simple]
        return ""

    def behind(self, kind: str) -> list[str]:
        """Every class that a written type mentions, also through other names for it. The last argument comes first."""
        found, seen, written = [], set(), [kind]
        for text in written:
            for word in reversed(re.findall(r"[\w:]+", text)):
                simple = word.rpartition("::")[2]
                if simple in seen or len(seen) > 40:
                    continue
                seen.add(simple)
                if simple in self.bases:
                    found.append(simple)
                elif simple in self.aliases:
                    written.append(self.aliases[simple])
        return found

    def lineage(self, name: str) -> list[list[str]]:
        """``name``, then its bases, level by level."""
        levels, seen = [[name]], {name}
        while len(levels) < 16:
            following = []
            for known in levels[-1]:
                for base in self.bases.get(known, ()):
                    base = base if base in self.bases else self.class_of(base, followed=False) or base
                    if base not in seen:
                        seen.add(base)
                        following.append(base)
            if not following:
                break
            levels.append(following)
        return levels

    def heirs(self, name: str, most: int = 200) -> list[str]:
        found, seen = [name], {name}
        for known in found:
            for child in self.derived.get(known, ()):
                if child not in seen and len(found) <= most:
                    seen.add(child)
                    found.append(child)
        return found[1:]

    def field(self, owner: str, name: str) -> str:
        for level in self.lineage(owner):
            for known in level:
                if kind := self.fields.get(known, {}).get(name):
                    return kind
        return ""


def _agree(table: dict[str, str], name: str, kind: str) -> None:
    """Record a type. Two different ones for one name are none."""
    kind = sys.intern(re.sub(r"\s+", " ", kind))
    if table.setdefault(sys.intern(name), kind) != kind:
        table[name] = ""


def _within(owner: tuple[str, ...], qualifier: tuple[str, ...]) -> bool:
    """If ``qualifier``, as written in a call or by a tool, can name ``owner``."""
    shorter = min(len(owner), len(qualifier))
    return owner[len(owner) - shorter:] == qualifier[len(qualifier) - shorter:] if shorter else owner == qualifier


class CallTargets:
    """Finds the functions a call leads to.

    ``nodes`` are the graph's nodes and ``by_name`` its first-party functions by ``(language, simple name)``.
    ``read`` returns the verified text of a file and may fail; what the text would have told then stays unknown
    and rejects nothing. ``builds`` has one bit for each build that read a file.
    """

    def __init__(self, nodes: Mapping[str, Mapping[str, Any]], by_name: Mapping[tuple[str, str], Sequence[str]],
                 by_path: Mapping[str, Sequence[str]], read: Callable[[str], bytes] | None,
                 builds: Mapping[str, int] | None = None) -> None:
        self._nodes, self._by_name, self._by_path, self._read = nodes, by_name, by_path, read
        self._builds = builds or {}
        self._caller_builds: int | None = None
        self._text: tuple[str, str | None] = ("", None)
        self._headers: dict[str, _Header] = {}
        self._types = _Types()
        self._names: dict[tuple[str, str], _Named] = {}
        self._held = 0
        self._words: list[str] = []
        self._word_numbers: dict[str, int] = {}
        self._sites: dict[str, tuple[array[int], array[int], array[int]]] = {}
        self._sorted: tuple[str, list[tuple[int, int, int]]] = ("", [])
        self._owner_of: tuple[str, tuple[str, ...] | None] = ("", None)
        self._locals_of: tuple[str, dict[str, str]] = ("", {})

    # What compiler-based tools found

    def _number(self, word: str) -> int:
        number = self._word_numbers.setdefault(word, len(self._words))
        if number == len(self._words):
            self._words.append(word)
        return number

    def settle(self, path: str, line: int, column: int | None, name: str, producer: str, *, target: str | None = None,
               display: str = "") -> None:
        """``producer`` resolved the call of ``name`` here to a node or, without one, to the function ``display``."""
        if not name:
            return
        sites = self._sites.get(path)
        if sites is None:
            sites = self._sites[path] = (array("Q"), array("I"), array("Q"))
        sites[0].append(line << 20 | min(column or 0, _LAST_COLUMN))
        sites[1].append(self._number(name))
        sites[2].append(self._number(target if target is not None else _OUTSIDE + display) << 32 | self._number(producer))

    def _settled(self, path: str, name: str, start: int, end: int) -> list[tuple[str, str]] | None:
        """The targets and producers for one call, ``None`` if no tool resolved it."""
        number = self._word_numbers.get(name)
        if number is None or path not in self._sites:
            return None
        if self._sorted[0] != path:
            self._sorted = (path, sorted(set(zip(*self._sites[path], strict=True))))
        rows = self._sorted[1]
        found = [row for row in rows[bisect_left(rows, (start, 0, 0)):bisect_right(rows, (end, sys.maxsize, 0))]
                 if row[1] == number]
        # In ``f(f(x))`` the name of the outer call stands first.
        return [(self._words[target >> 32], self._words[target & 0xFFFFFFFF])
                for position, _name, target in found if position == found[0][0]] or None

    # What the source tells of functions and types

    def _source(self, path: str) -> str | None:
        if self._text[0] != path:
            text = None
            if self._read is not None:
                try:
                    text = _hide(self._read(path).decode("latin-1"))
                except (OSError, ValueError, KeyError, IntegrityError):
                    pass
            self._text = (path, text)
        return self._text[1]

    def read_declarations(self, paths: Iterable[str]) -> int:
        """Read the classes and function headers of C and C++ files, each file once. Returns the unread files."""
        unread = 0
        shared: dict[_Header, _Header] = {}
        for path in paths:
            text = self._source(path)
            if text is None:
                unread += 1
                continue
            self._types.read(text)
            lines = [0, *(match.end() for match in re.finditer("\n", text))]
            done: dict[tuple[int, str], _Header | None] = {}
            for fid in self._by_path.get(path, ()):
                node = self._nodes[fid]
                key = (int(node["start_line"]), str(node["name"]))
                if key not in done:
                    start = lines[key[0] - 1] if key[0] <= len(lines) else len(text)
                    done[key] = self._header(text, start, _plain(key[1]))
                if (header := done[key]) is not None:
                    self._headers[fid] = shared.setdefault(header, header)
        self._types.finish()
        self._text = ("", None)
        return unread

    def _header(self, text: str, start: int, name: str) -> _Header | None:
        if _USING.match(text, start):   # Constructors of the base class, with parameters that are not written here.
            return _Header(self._types.around(start)[0], True, 0, _MANY, False, False)
        end = min(len(text), start + _MAX_HEADER_TEXT)
        at = start - 1
        while name and (at := text.find(name, at + 1, end)) >= 0:
            if text[at - 1:at].isalnum() or text[at - 1:at] == "_":
                continue
            if opening := re.compile(r"\s*\(").match(text, at + len(name)):
                break
        if not name or at < 0:
            return None
        before = text[start:at]
        if ";" in before or "}" in before:
            before = before[max(before.rfind(";"), before.rfind("}")) + 1:]
        if "(" in before.partition("{")[0] and "{" in before:
            return None
        unwritten = "{" in before   # A constructor that the compiler made stands at the head of its class.
        closing = _closing(text, opening.end() - 1)
        fewest, most = parse_parameters(text[opening.end():closing]) if closing > 0 and not unwritten else (0, _MANY)
        qualifier = _QUALIFIER.search(before.rstrip()[-300:].removesuffix("~"))
        written = split_qualified(qualifier.group()) if qualifier else ()
        around, unnamed = self._types.around(at)
        static = bool(re.search(r"\bstatic\b", before))
        returned = None if unwritten else _RETURNED.search(
            (before.rstrip()[-300:][:qualifier.start()] if qualifier else before).rstrip()[-160:])
        returns = returned.group(1) + ("*" if "*" in returned.group(2) else "") if (
            returned and returned.group(1) not in _NOT_CLASSES) else ""
        in_class = not written and bool(around) and around[-1] in self._types.bases
        return _Header((*around, *written), in_class, fewest, most, unnamed or (static and not in_class and not written),
                       closing > 0 and not unwritten and bool(_BODY.match(text, closing + 1)), sys.intern(returns))

    def _owner(self, fid: str) -> tuple[str, ...] | None:
        parts = split_qualified(str(self._nodes[fid].get("qualified_name") or ""))[:-1]
        header = self._headers.get(fid)
        if header is not None and len(header.owner) >= len(parts):
            return header.owner
        return parts or None

    def _named(self, language: str, name: str) -> _Named:
        key = (language, name)
        if (known := self._names.get(key)) is not None:
            return known
        rows = sorted((node["path"], node["start_line"], -node["end_line"], fid)
                      for fid in self._by_name.get(key, ()) if (node := self._nodes[fid]))
        found = []
        for group in _definitions(rows, self._nodes):
            ids = tuple(sorted((row[3] for row in group),
                               key=lambda fid: ("tree_sitter" not in self._nodes[fid]["producers"], fid)))
            headers = [self._headers[fid] for fid in ids if fid in self._headers]
            owners = [owner for fid in ids if (owner := self._owner(fid)) is not None]
            path, first = group[0][:2]
            found.append(Candidate(
                ids, path, first, max(-row[2] for row in group), max(owners, key=len) if owners else None,
                # A function defined outside its class can have default arguments at another place.
                headers[0].fewest if headers and headers[0].in_class else 0, max((one.most for one in headers), default=_MANY),
                any(one.file_local for one in headers) and not path.lower().endswith(_HEADER_SUFFIXES),
                group[0][1] < max(-row[2] for row in group) or any(one.defined for one in headers) or any(
                    "tree_sitter" in self._nodes[fid]["producers"] for fid in ids)))
        if self._held > 200_000:
            self._names.clear()
            self._held = 0
        self._held += len(rows)
        self._names[key] = _Named(found, name, self._types.is_class)
        return self._names[key]

    # The decision

    def resolve(self, call: Mapping[str, Any], name: str) -> Links:
        """The functions that a tree-sitter call leads to, and what decided that."""
        location = call.get("location")
        line, path = int(call["line"]), str(call["path"])
        text, start, end = None, line << 20, line << 20 | _LAST_COLUMN
        if call.get("occurrence") is not None and isinstance(location, Mapping) and (
                isinstance(location.get("start_byte"), int) and isinstance(location.get("end_byte"), int)):
            text = (location["start_byte"], location["end_byte"])
            if isinstance(location.get("start_column"), int) and isinstance(location.get("end_column"), int):
                start |= location["start_column"]
                end = int(location.get("end_line") or line) << 20 | location["end_column"]
        named = self._named(str(call["language"]), name)
        settled = self._settled(path, name, start, end)
        if settled is not None:
            return self._follow(settled, named)
        return self.match(call, name, named, text)

    def one_each(self, language: str, name: str, targets: Iterable[str]) -> list[Candidate]:
        """The definitions that these nodes stand for, each once."""
        named = self._named(language, name)
        found: dict[str, Candidate] = {}
        for target in targets:
            one = named.by_id.get(target)
            ids = (target, *(fid for fid in one.ids if fid != target)) if one is not None else (target,)
            found.setdefault(min(ids), one._replace(ids=ids) if one is not None else _bare(target, self._nodes[target]))
        return list(found.values())

    def _follow(self, settled: Sequence[tuple[str, str]], named: _Named) -> Links:
        targets: dict[str, Candidate] = {}
        for target, _producer in settled:
            if target.startswith(_OUTSIDE):
                around = split_qualified(target[1:])[:-1]
                found = [one for one in named.all if one.owner is not None and _within(one.owner, around)]
            elif (one := named.by_id.get(target)) is not None:
                # The node that the tool named comes first, as its own edge leads there.
                found = [one._replace(ids=(target, *(fid for fid in one.ids if fid != target)))]
                if not one.defined and one.owner is not None:
                    # A declaration: go on to the definition if there is only one.
                    defined = [other for other in named.all if other.defined and other.owner is not None
                               and _within(other.owner, one.owner)
                               and other.takes(one.most if one.most < _MANY else None)]
                    found += defined if len(defined) == 1 else []
            else:
                found = [_bare(target, self._nodes[target])]
            for one in found:
                targets.setdefault(min(one.ids), one)
        return Links(tuple(targets.values()), COMPILER, producers=tuple(sorted({producer for _t, producer in settled})),
                     display=next((target[1:] for target, _producer in settled if target.startswith(_OUTSIDE)), ""))

    def match(self, call: Mapping[str, Any], name: str, named: _Named, span: tuple[int, int] | None) -> Links:
        """The same without the results of other tools."""
        if not named.all:
            return Links()
        path, caller = str(call["path"]), str(call["caller_fn_id"])
        self._caller_builds = self._builds.get(path)
        shape = Call("unknown")
        text = self._source(path) if span else None
        if text is not None and span:
            shape = parse_call(text[span[0]:min(span[1], span[0] + _MAX_CALL_TEXT + 1)], name, call.get("name_at", -1))
        if shape.form == "unknown" and "name_at" in call:
            shape = Call("member", arguments=shape.arguments)
        if shape.form == "unknown":
            shape = _written_call(str(call["callee_name"]), shape.arguments)
        if call["language"] == "cpp":
            if name == "defined":
                return Links()   # A word of the preprocessor
            return self._match_cpp(shape, name, named, path, caller)
        if call["language"] not in _FIXED_ARITY:
            shape = shape._replace(arguments=None)
        return self._match_other(shape, named, path, caller)

    def _built(self, found: Sequence[Candidate], builds: int, how: str) -> list[Candidate]:
        """Those of ``found`` that a build of the caller has too: another platform's functions are not meant."""
        together = [one for one in found if self._builds.get(one.path, builds) & builds]
        if together or how == NAME_ONLY:
            return together or [one for one in found if self._builds.get(one.path)]
        return list(found)

    def _reachable(self, named: _Named, which: str, arguments: int | None) -> list[Candidate]:
        key = (which, self._caller_builds or 0, arguments)
        if (kept := named.kept.get(key)) is None:
            kept = [one for one in getattr(named, which) if one.takes(arguments)]
            if self._caller_builds:
                kept = self._built(kept, self._caller_builds, NAME_ONLY)
            named.kept[key] = kept
            self._held += len(kept)
        return kept

    def _pick(self, found: Sequence[Candidate], how: str, shape: Call) -> Links:
        """Narrow ``found`` down. The limit comes last, so that only functions that can be meant count."""
        found = [one for one in found if one.takes(shape.arguments)]
        if self._caller_builds:
            found = self._built(found, self._caller_builds, how)
        if len(found) > 1 and shape.arguments is not None:
            found = [one for one in found if one.most == shape.arguments] or found
        if len(found) > 1:
            found = [one for one in found if one.defined] or found
        if len(found) > MAX_TARGETS:
            return Links((), how, len(found))
        return Links(tuple(found), how)

    def _inherited(self, name: str, named: _Named, shape: Call) -> list[Candidate]:
        """The functions that class ``name`` has itself or from its nearest bases."""
        for level in self._types.lineage(name):
            if found := [one for known in level for one in named.by_owner.get(known, ()) if one.takes(shape.arguments)]:
                return found
        return []

    def _pick_member(self, name: str, named: _Named, shape: Call, how: str) -> Links:
        """A call on an object of class ``name``. What the class only declares, the classes under it define."""
        found = self._inherited(name, named, shape)
        if any(one.defined for one in found):
            return self._pick(found, how, shape)
        links = self._pick([*found, *(one for heir in self._types.heirs(name) for one in named.by_owner.get(heir, ()))],
                           how, shape)
        return links._replace(targets=self._pick(found, how, shape).targets) if links.omitted else links

    def _match_cpp(self, shape: Call, name: str, named: _Named, path: str, caller: str, depth: int = 0) -> Links:
        types = self._types
        owner = self._caller_owner(caller)
        own_class = owner[-1] if owner and types.is_class(owner[-1]) else ""
        free = [one for one in self._reachable(named, "free", shape.arguments) if one.path == path or not one.file_local]
        if shape.form == "new":
            return self._pick_maker(named.makers, shape, owner)
        if shape.qualifier or shape.form == "qualified":
            if not shape.qualifier:
                return self._pick([one for one in free if not one.owner], QUALIFIED, shape)
            last = shape.qualifier[-1]
            if made := [one for one in named.makers if last != name and _within(one.owner or (), (*shape.qualifier, name))]:
                return self._pick(made, CONSTRUCTOR, shape)
            found = [one for one in (*named.by_owner.get(last, ()), *(named.makers if last == name else ()))
                     if _within(one.owner or (), shape.qualifier)]
            if not found and shape.qualifier[0] != "std":
                if known := types.class_of(last, followed=False):
                    found = self._inherited(known, named, shape) if known != _OUTSIDE else []
                elif own_class and len(shape.qualifier) == 1 and last not in types.namespaces:
                    # A name of the base class, as in ``Super::f()``.
                    found = [one for base in types.bases.get(own_class, ()) for one in self._inherited(base, named, shape)]
            return self._pick(found, QUALIFIED, shape)
        if shape.form == "member":
            this = [step[0] for step in shape.receiver] == ["this"]
            followed = shape.chain.endswith("->") if shape.chain else bool(shape.receiver and shape.receiver[-1][1])
            written, kind = ("", own_class) if this else (
                self._value_class(shape.chain, path, caller, own_class, depth) if shape.chain else
                self._receiver_class(shape.receiver, caller, own_class))
            if kind == _OUTSIDE:
                return Links((), RECEIVER_TYPE)
            links = self._pick_member(kind, named, shape, OWN_CLASS if this else RECEIVER_TYPE) if kind else Links()
            if links.targets or links.omitted:
                return links
            if this or not followed or written.endswith("*"):
                if kind:
                    return links
            else:
                # A smart pointer: the object is of one of the classes in its type.
                for behind in types.behind(written):
                    links = self._pick_member(behind, named, shape, RECEIVER_TYPE)
                    if links.targets or links.omitted:
                        return links
            if static := _STATIC_CALL.match(shape.chain):
                # ``X::get().f()`` where the type that ``get`` returns is not known: mostly an X.
                for behind in types.behind(static.group(1)):
                    if found := self._inherited(behind, named, shape):
                        return self._pick(found, NAME_ONLY, shape)
            return self._pick(self._reachable(named, "members", shape.arguments), NAME_ONLY, shape)
        for depth in range(len(owner or ()), 0, -1):
            around = (owner or ())[depth - 1]
            if types.is_class(around) and (found := self._inherited(around, named, shape)):
                # Two programs in one tree can each have a class of this name.
                folder = path.rpartition("/")[0]
                return self._pick([one for one in found if one.path.rpartition("/")[0] == folder] or found, OWN_CLASS, shape)
        nested = {known for part in owner or () for level in types.lineage(part) for known in level}
        if any(place and place[-1] in nested for place in types.places.get(name, ())) or (
                named.makers and (not free or name in types.bases)) or (name in types.bases and not free):
            return self._pick_maker(named.makers, shape, owner)
        if found := [one for one in free if one.path == path and one.takes(shape.arguments)]:
            return self._pick(found, SAME_FILE, shape)
        if own_class and not free:
            return self._pick_member(own_class, named, shape, OWN_CLASS)
        for depth in range(len(owner or ()), -1, -1):
            if found := [one for one in free if one.owner == (owner or ())[:depth] and one.takes(shape.arguments)]:
                links = self._pick(found, FREE_FUNCTION, shape)
                # Overloads stand in one file. In several files they are functions of different programs.
                return links if len({one.path for one in links.targets}) < 2 and name not in types.bases else (
                    links._replace(how=NAME_ONLY))
        return self._pick(free or (named.members if owner is None else []), NAME_ONLY, shape)

    def _pick_maker(self, makers: Sequence[Candidate], shape: Call, owner: tuple[str, ...] | None) -> Links:
        if shape.qualifier:
            makers = [one for one in makers if _within((one.owner or ())[:-1], shape.qualifier)]
        around = {(owner or ())[:depth] for depth in range(len(owner or ()) + 1)}
        near = [one for one in makers if one.owner and one.owner[:-1] in around]
        if near:
            deepest = max(len(one.owner or ()) for one in near)
            near = [one for one in near if len(one.owner or ()) == deepest]
        return self._pick(near or makers, CONSTRUCTOR, shape)

    def _caller_owner(self, caller: str) -> tuple[str, ...] | None:
        if self._owner_of[0] != caller:
            owner, node = self._owner(caller), self._nodes[caller]
            if not owner and str(node["name"]).startswith("<"):
                # A function without a name belongs to the one around it.
                rows = sorted((other["end_line"] - other["start_line"], fid) for fid in self._by_path.get(node["path"], ())
                              if fid != caller and (other := self._nodes[fid])["start_line"] <= node["start_line"]
                              and node["end_line"] <= other["end_line"])
                owner = next((outer for _size, fid in rows if (outer := self._owner(fid))), owner)
            self._owner_of = (caller, owner)
        return self._owner_of[1]

    def _receiver_class(self, receiver: tuple[tuple[str, bool], ...], caller: str, own_class: str) -> tuple[str, str]:
        """The type of the object that a function is called on: as written, and its class. ``""`` if not known."""
        return self._chain_class(receiver, self._locals(caller), own_class) if receiver else ("", "")

    def _value_class(self, text: str, path: str, caller: str, own_class: str, depth: int) -> tuple[str, str]:
        """The same for any receiver, as in ``f(x).g[i]->``."""
        followed = text.endswith("->")
        text = text.removesuffix("->").removesuffix(".").rstrip()
        written = ""
        while text.endswith("]") and (opening := _opened(text)) > 0:
            text, followed = text[:opening].rstrip(), True
        if depth > 6 or not text:
            return "", ""
        if text.endswith(")") and (opening := _opened(text)) >= 0:
            head, inner = text[:opening].rstrip(), text[opening + 1:-1].strip()
            if not head:
                if cast := _CAST.match(inner):
                    written = cast.group(1)
                else:
                    value = inner.lstrip("*& ")
                    # Only a value in brackets, not the result of an operator
                    if re.search(r"[-+*/%&|=?:,]", re.sub(r"->|::", "", _outside(value))):
                        return "", ""
                    return self._value_class(value + ("->" if followed or inner.startswith("*") else "."), path, caller,
                                             own_class, depth + 1)
            elif cast := _NAMED_CAST.search(head):
                written = cast.group(1)
            elif called := _LAST_NAME.search(head):
                before, made = head[:called.start()].rstrip(), called.group(1) in self._types.bases
                if not made or before.endswith((".", "->", "::")):
                    written = self._returned(text, called.group(1), called.start(1), path, caller, depth)
                if made and not written and not before.endswith((".", "->")):
                    written = called.group(1)
        elif last := re.search(rf"({_NAME})$", text):
            before = text[:last.start()].rstrip()
            if before.endswith((".", "->")):
                known = self._value_class(before, path, caller, own_class, depth + 1)[1]
                written = self._types.field(known, last.group(1)) if known and known != _OUTSIDE else ""
            elif last.group(1) == "this" and not before:
                return "", own_class
            elif not before:
                written = self._variable(last.group(1), self._locals(caller), own_class)
        return written, self._types.class_of(written, followed=followed)

    def _returned(self, text: str, name: str, name_at: int, path: str, caller: str, depth: int) -> str:
        """The written type of what the call ``text`` returns, ``""`` if its function is not known for certain."""
        shape = parse_call(text, name, name_at)
        links = self._match_cpp(shape, name, self._named("cpp", name), path, caller, depth + 1)
        kinds = {header.returns for one in links.targets for fid in one.ids if (header := self._headers.get(fid))}
        kind = kinds.pop() if len(kinds) == 1 and links.how != NAME_ONLY else ""
        inherited = shape.form == "qualified" and any(
            one.owner and one.owner[-1:] != shape.qualifier[-1:] for one in links.targets)
        if kind and shape.form == "qualified" and re.fullmatch(rf"{_NAME}\*?", kind) and not (
                self._types.class_of(kind, followed=False) or (kind.rstrip("*") in self._types.aliases and not inherited)):
            # A parameter of a template, or its other name there, as in ``X::get()`` that comes from ``Singleton<X>``:
            # the class it was called on
            return next(iter(self._types.behind("::".join(shape.qualifier))), "") + "*" * kind.endswith("*")
        return kind

    def _chain_class(self, chain: Sequence[tuple[str, bool]], variables: Mapping[str, str],
                     own_class: str) -> tuple[str, str]:
        first, followed = chain[0]
        written = "" if first == "this" else self._variable(first, variables, own_class)
        known = own_class if first == "this" else self._types.class_of(written, followed=followed)
        for name, followed in chain[1:]:
            if not known or known == _OUTSIDE:
                return "", known
            written = self._types.field(known, name)
            known = self._types.class_of(written, followed=followed)
        return written, known

    def _variable(self, name: str, variables: Mapping[str, str], own_class: str) -> str:
        if (kind := variables.get(name)) is not None:
            return kind
        return (self._types.field(own_class, name) if own_class else "") or self._types.globals.get(name, "")

    def _field_type(self, text: str, variables: Mapping[str, str], caller: str) -> str:
        """The written type of ``a->b.c``."""
        owner = self._caller_owner(caller)
        own_class = owner[-1] if owner and self._types.is_class(owner[-1]) else ""
        steps = [(step[1], step[3] == "->") for step in _RECEIVER_STEP.finditer(text)]
        last = re.split(r"->|\.", text)[-1].strip()
        if not steps:
            return self._variable(last, variables, own_class)
        _written, known = self._chain_class(steps, variables, own_class)
        return self._types.field(known, last) if known else ""

    def _locals(self, caller: str) -> dict[str, str]:
        """The types of the parameters and local variables of a function, as written."""
        if self._locals_of[0] != caller:
            found: dict[str, str] = {}
            node = self._nodes[caller]
            text, location = self._source(str(node["path"])), node.get("location")
            if text is not None and isinstance(location, Mapping) and isinstance(location.get("start_byte"), int):
                end = min(location.get("end_byte") or 0, location["start_byte"] + _MAX_FUNCTION_TEXT)
                for match in _LOCAL.finditer(text, location["start_byte"], end):
                    kind = match.group(1)
                    if kind in _NOT_TYPES:
                        continue
                    if kind == "auto":
                        if made := _MADE.match(text, match.end(), end):
                            kind = made.group(1)
                        else:
                            copied = _COPIED.match(text, match.end(), end)
                            kind = self._field_type(copied.group(1), found, caller) if copied else ""
                    elif "*" in match.group(2):
                        kind += "*"
                    known = self._types.class_of(kind, followed=False)
                    if match.group(3) not in found or (known and not found[match.group(3)]):
                        found[match.group(3)] = kind
            self._locals_of = (caller, found)
        return self._locals_of[1]

    def _match_other(self, shape: Call, named: _Named, path: str, caller: str) -> Links:
        here = named.by_path.get(path, ())
        first = shape.receiver[0][0] if len(shape.receiver) == 1 else ""
        if first in ("this", "self", "cls") and (owner := self._caller_owner(caller)):
            if found := [one for one in here if one.owner == owner]:
                return self._pick(found, OWN_CLASS, shape)
        written = shape.qualifier or tuple(step[0] for step in shape.receiver)
        if written and (found := [one for one in named.by_owner.get(written[-1], ()) if _within(one.owner or (), written)]):
            return self._pick([one for one in found if one.path == path] or found, QUALIFIED, shape)
        if here:
            return self._pick(here, SAME_FILE if shape.form in ("bare", "new") else NAME_ONLY, shape)
        return self._pick(named.all, NAME_ONLY, shape)


__all__ = ["COMPILER", "CONSTRUCTOR", "FREE_FUNCTION", "MAX_TARGETS", "NAME_ONLY", "OWN_CLASS", "QUALIFIED",
           "RECEIVER_TYPE", "SAME_FILE", "Call", "CallTargets", "Candidate", "Links", "name_behind_call", "parse_call", "parse_parameters",
           "plain_name", "split_qualified"]
