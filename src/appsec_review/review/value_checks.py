"""Where the values that a claim depends on come from, and what checks them outside the claimed code.

A size that a function uses without a check may have been checked long before, by the loader that filled the field, by
another function that compares the same field, or by a caller. A verifier that only sees the claimed function can't know.
This follows the values back over arguments, assignments and fields, and names the places. Fields are matched by their
type and name, never by the name alone. It reads C and C++ text; what the text doesn't prove is said in ``open``.
"""
from __future__ import annotations

import heapq
import json
import re
from bisect import bisect_right
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from functools import cached_property
from typing import Any, NamedTuple

from appsec_review.reachability.store import short_name
from appsec_review.review.asked_source import Lines, lines_shown
from appsec_review.review.reach_judgment_code import (
    NUMBERS,
    Code,
    Tokens,
    Type,
    declared,
    declares_function,
    is_name,
    tokens,
    type_of,
)
from appsec_review.review.source_reads import SourceReads, initializes
from appsec_review.review.source_windows import never_shown

SECTION = "where_the_value_is_checked"
CHECK, COMPARED, SET, ENTERS = "check", "compared", "set", "enters"
SHOWN, NOT_SHOWN = "in this request", "not shown; read_source gives it"

_FAMILY = (".c", ".cc", ".cpp", ".cxx", ".c++", ".h", ".hh", ".hpp", ".hxx", ".h++", ".inl", ".ipp", ".inc", ".tcc", ".m", ".mm")
_CLAIMED = 80                   # the risk of a name at the claimed lines is below this, see ``_starts`` and ``find_checks``
_MAX_HOPS = 4                   # from the claimed code back over arguments, assignments and fields
_MAX_VALUES = 16                # fields that are followed for one claim, and as many again of what is read from bytes
_MAX_STEPS = 600                # expressions that are followed for one claim
_MAX_FILES = 60                 # a field named in more files than this is searched only where its type is named too
_MAX_CALL_FILES = 40
_MAX_TYPE_LINES = 4_000
_KEPT_FILES, _KEPT_FUNCTIONS = 1_000, 1_500     # parsed text that is kept for the next claims
_WHOLE = 60                     # a function up to this long is shown whole, of a longer one the lines around the place
_AROUND = 9
_LISTED = {CHECK: 16, COMPARED: 5, SET: 10, ENTERS: 6}
_NOTES = 20

_ACCESS = (".", "->")
_ASSIGN = frozenset(("=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>="))
_RELATIONS = frozenset(("<", ">", "<=", ">=", "==", "!=", "<=>"))
_LEAVES = frozenset(("return", "throw", "goto", "break", "continue", "co_return", "exit", "_exit", "abort", "terminate", "longjmp"))
_CASTS = frozenset(("static_cast", "reinterpret_cast", "dynamic_cast", "const_cast", "bit_cast"))
_MAKERS = frozenset(("make_shared", "make_unique", "make_optional"))
_HOLDERS = frozenset(("shared_ptr", "unique_ptr", "weak_ptr", "optional", "vector", "array", "span", "deque", "list", "reference_wrapper"))
_CLAUSE = frozenset(("&&", "||", "?", ":", ",", ";"))
_ASSERTS = re.compile(r"(?i)assert|^(?:D?CHECK|ENSURE|VERIFY|REQUIRE|EXPECTS)(?:_\w+)?$")
_RISKY_CALL = re.compile(r"(?i)alloc|cpy|copy|move|memset|zero|fill|read|write|resize|reserve|printf|seek|recv|send|swap|new|substr|erase")
_LIMITS = frozenset(("min", "max", "clamp", "saturate_cast", "minimum", "maximum"))
_TYPE_HEAD = re.compile(r"\b(?:struct|class|union)\b(?:\s+(?:alignas\s*\([^)]*\)|\[\[[^\]]*\]\]|__\w+(?:\s*\([^)]*\))?))*\s+([A-Za-z_]\w*(?:\s*::\s*\w+)*)")
_TYPE_WORDS = frozenset(("struct", "class", "union"))
_NOT_A_BASE = frozenset(("public", "private", "protected", "virtual"))
_STATEMENT = frozenset((";", "{", "}"))
_CONSTANT = re.compile(r"[A-Z][A-Z0-9_]*")
_SIZES = frozenset(("size", "length", "empty", "count", "Size", "Length", "Num", "Count"))
_LIMIT_TYPES = _CASTS | {"numeric_limits"}
_GENERATED = "@generated/"
_INCLUDE = re.compile(r'\s*#\s*include\s*(["<])([^">]+)[">]')
_GENERATED_NAME = re.compile(r"(?i)generated|autogen|(?:^|[/_.-])gen[/_.-]|\.(?:pb|g)\.")
_UNPACKS = re.compile(r"(?i)^(?:m_|p_)?(?:read|recv|receive|unpack|parse|decode|extract|deseriali[sz]e|fetch|pop|ntoh|ato[ifl]|strto|sto[iflud]|sscanf|scanf"
                      r"|get_?(?:next|raw|u?int|short|byte|long|string|bit|float|double|word|char|bool|num|var|be|le)(?![a-z])"
                      r"|get_?u?int\d|get(?:Int|String|Raw|Byte|Bit)[A-Z])")


@dataclass(frozen=True, slots=True)
class Spot:
    """A line outside the claimed code that has to do with a value."""

    kind: str
    path: str
    line: int
    function: str
    extent: tuple[int, int]
    values: tuple[str, ...]
    how: str = ""
    certain: bool = True                    # the same field of the same type, or the argument of a call that is sure
    hops: int = 0
    called_from: tuple[str, ...] = ()
    against: str = ""                       # what the value is compared with, one of the kinds of ``_against``
    entry: bool = False                     # it is where the value comes in from outside, or on the way from there

    @property
    def place(self) -> str:
        return f"{self.path}:{self.line}"


@dataclass(frozen=True, slots=True)
class ValueChecks:
    values: tuple[str, ...] = ()
    spots: tuple[Spot, ...] = ()
    open: tuple[str, ...] = ()              # why other ways to the claimed code may exist
    shown: frozenset[str] = frozenset()     # the places whose lines are in the request
    code: Mapping[str, str] = field(default_factory=dict)
    absent: tuple[str, ...] = ()            # code that fills a claimed value and that no index has, also in ``open``

    @property
    def required(self) -> tuple[Spot, ...]:
        """The checks where the value comes in, and the code that unpacks it: nobody can confirm the claim who has not read them."""
        return tuple(spot for spot in self.spots if spot.entry)

    def unread(self, *read: Lines) -> tuple[str, ...]:
        """The deciding places whose lines were neither in a request nor read, and the code that nobody can read."""
        return tuple(dict.fromkeys((*(
            f"{spot.place} in {spot.function}" for spot in self.required
            if spot.place not in self.shown and not any(spot.line in lines.get(spot.path, ()) for lines in read)), *self.absent)))

    def doubts(self) -> tuple[str, ...]:
        """Why a check elsewhere does not yet cover every way to the claimed code. Empty: nothing is known to be missing."""
        unseen = [spot.place for spot in self.spots if spot.kind in (SET, ENTERS) and spot.place not in self.shown]
        return (*self.open, *((f"not shown: {_names(unseen, 5)}",) if unseen else ()))

    def places(self) -> tuple[tuple[str, int, int], ...]:
        """The functions outside the claimed code that check a value."""
        return tuple(sorted({(spot.path, *spot.extent) for spot in self.spots if spot.kind in (CHECK, COMPARED)}))

    @property
    def size(self) -> int:
        """Bytes of the section in a request."""
        section = self.task_input()
        return len(json.dumps(section, ensure_ascii=False).encode("utf-8", "replace")) if section else 0

    def task_input(self) -> dict[str, Any]:
        if not self.values and not self.open:
            return {}
        lists: dict[str, list[dict[str, Any]]] = {CHECK: [], COMPARED: [], SET: [], ENTERS: []}
        rest: dict[str, list[int]] = {}
        for spot in self.spots:
            if len(lists[spot.kind]) >= _LISTED[spot.kind] * (2 if spot.entry else 1):
                rest.setdefault(spot.path, []).append(spot.line)
                continue
            lists[spot.kind].append({
                "at": spot.place, "in": spot.function, "code": self.code.get(spot.place, ""), "value": ", ".join(spot.values),
                **({"how": spot.how} if spot.how else {}),
                **({"where_the_value_comes_in": True} if spot.entry else {}),
                **({"generated_code": True} if spot.path.startswith(_GENERATED) else {}),
                **({} if spot.certain else {"certainty": "possible"}),
                **({"called_from": list(spot.called_from)} if spot.called_from else {}),
                "source": SHOWN if spot.place in self.shown else NOT_SHOWN})
        named = {"checks": lists[CHECK], "compared_without_leaving": lists[COMPARED], "set_at": lists[SET],
                 "read_from_raw_data_at": lists[ENTERS]}
        return {SECTION: {
            "values": list(self.values),
            **{key: rows for key, rows in named.items() if rows or key == "checks"},
            **({"also_at": [f"{path}:{','.join(map(str, sorted(set(at))))}" for path, at in rest.items()]} if rest else {}),
            **({"not_known": [*self.open[:_NOTES], *((f"{len(self.open) - _NOTES} more of this kind",)
                                                     if len(self.open) > _NOTES else ())]} if self.open else {})}}


def _names(places: Sequence[str], limit: int) -> str:
    return ", ".join(places[:limit]) + (f" and {len(places) - limit} more" if len(places) > limit else "")


# -- the text ------------------------------------------------------------------------------------------


class _Function:
    """The tokens of a function with their lines. ``owner`` is the class that it belongs to, empty if none is known."""

    def __init__(self, file: Any, code: Code, first: int, last: int, name: str | None, owner: str) -> None:
        self.file, self.first, self.last, self.name = file, first, last, name or "a function without a name"
        self.text, self.numbers = _tokens_of(code, first, last)
        self.word = short_name(name) if name else ""
        self.head = next((at for at in range(len(self.text)) if self.text[at] == self.word and self.text[at + 1] == "("), -1)
        opened = self.head + 1 if self.head >= 0 else next((at for at in range(len(self.text)) if self.text[at] == "("), -1)
        self.closed = self.text.partner.get(opened, -1)
        self.body = next((at for at in range(max(self.closed, 0), len(self.text))
                          if self.text[at] == "{" and self.text.around(at) == -1 and at in self.text.partner
                          and (self.text[at - 1] == ")" or not is_name(self.text[at - 1]) or self.text[at - 1] in _AFTER_HEAD)),
                         len(self.text))
        self.parameters: list[tuple[str, Type | None, bool]] = []
        if self.closed > 0:
            for start, end in _split(self.text, opened + 1, self.closed - 1):
                default = self.text.end(start, frozenset(("=",)))
                stop = min(end + 1, default)
                while self.text[stop - 1] == "]" and stop - 1 in self.text.partner:
                    stop = self.text.partner[stop - 1]
                if stop - 1 > start and is_name(self.text[stop - 1]):
                    self.parameters.append((self.text[stop - 1], type_of(self.text.all[start:stop - 1]), default <= end))
                else:
                    self.parameters.append(("", None, default <= end))
        self.owner = owner
        at = self.head
        if at > 1 and self.text[at - 1] == "::" and is_name(self.text[at - 2]):
            self.owner = self.text[at - 2]
        self._declared: dict[str, list[tuple[int, Type, bool]]] = {}

    @property
    def key(self) -> tuple[str, int]:
        return self.file.path, self.first

    def line(self, at: int) -> int:
        return self.numbers[at] if 0 <= at < len(self.numbers) else self.first

    def places(self, word: str) -> list[int]:
        return self._places.get(word, [])

    @cached_property
    def _places(self) -> dict[str, list[int]]:
        found: dict[str, list[int]] = {}
        for at, token in enumerate(self.text.all):
            found.setdefault(token, []).append(at)
        return found

    def parameter(self, name: str) -> int | None:
        return next((number for number, (own, _type, _default) in enumerate(self.parameters) if own and own == name), None)

    def declaration(self, name: str, before: int) -> tuple[int, Type, bool] | None:
        """Token, type and whether it is a parameter, of the last declaration up to here."""
        if name not in self._declared:
            found = []
            number = self.parameter(name)
            if number is not None:
                found.append((self.head, self.parameters[number][1] or Type(("?",)), True))
            for at in self.places(name):
                if at > self.closed and self.text[at - 1] not in (*_ACCESS, "::") and (own := declared(self.text, at)) is not None:
                    found.append((at, own[0], False))
            self._declared[name] = found
        known = [item for item in self._declared[name] if item[0] <= before]
        return known[-1] if known else None


_AFTER_HEAD = frozenset(("const", "noexcept", "override", "final", "try", "volatile"))


def _tokens_of(code: Code, first: int, last: int) -> tuple[Tokens, list[int]]:
    found: list[str] = []
    numbers: list[int] = []
    for number in range(first, min(last, len(code)) + 1):
        if not code.directives[number - 1]:
            own = tokens(code.lines[number - 1])
            found += own
            numbers += [number] * len(own)
    return Tokens(found), numbers


def _split(text: Tokens, first: int, last: int) -> list[tuple[int, int]]:
    """The first and last token of each part between commas."""
    parts, start, at = [], first, first
    while at <= last:
        token = text[at]
        if token in ("(", "[", "{") and at in text.partner:
            at = text.partner[at]
        elif token == "<" and is_name(text[at - 1]) and (end := text.template_end(at)) is not None and end <= last:
            at = end
        elif token == ",":
            parts.append((start, at - 1))
            start = at + 1
        at += 1
    return [*parts, (start, last)] if start <= last else parts


def _class(found: Type | None) -> str:
    """The class of what a variable is, points to or holds; empty for a number and what isn't known."""
    if found is None:
        return ""
    if found.names[-1] in _HOLDERS and found.of:
        inner = Tokens(found.of)
        part = _split(inner, 0, len(inner) - 1)[:1]
        return _class(type_of(inner.all[part[0][0]:part[0][1] + 1])) if part else ""
    return "" if found.names[-1] in NUMBERS or found.names[-1] in ("auto", "void", "?") else found.names[-1]


class _Structure(NamedTuple):
    name: str
    members: Mapping[str, Type]
    returns: Mapping[str, Type]
    bases: tuple[str, ...]


class _Program:
    """The source as far as the values of the claims need it. What was parsed is kept for the next claim of the job.

    Claims are prepared in several threads: each entry is complete when it is stored, at worst two threads make the same one.
    """

    def __init__(self, reader: SourceReads) -> None:
        self.reader = reader
        self._codes: dict[str, Code] = {}
        self._extents: dict[str, list[tuple[int, int, str | None]]] = {}
        self._functions: dict[tuple[str, int], _Function] = {}
        self._types: dict[str, list[tuple[int, int, _Structure]]] = {}
        self._structures: dict[str, list[_Structure]] = {}
        self._returns: dict[str, Type | None] = {}
        self._named: dict[str, tuple[str, ...]] = {}
        self._raw: dict[str, tuple[tuple[_Function, int, str], ...]] = {}
        self._plain: dict[str, bool] = {}
        self._renamed: dict[str, str] = {}
        self._headers: dict[str, tuple[str, ...]] = {}

    @staticmethod
    def _keep(kept: dict[Any, Any], key: Any, value: Any, limit: int = _KEPT_FILES) -> Any:
        if len(kept) >= limit:
            kept.clear()
        kept[key] = value
        return value

    def file(self, path: str) -> Any | None:
        if not path.lower().endswith(_FAMILY) or never_shown(path):
            return None
        return self.reader.file(path)[0]

    def code(self, file: Any) -> Code:
        found = self._codes.get(file.path)
        return found if found is not None else self._keep(self._codes, file.path, Code(file.lines))

    def named_in(self, word: str) -> tuple[str, ...]:
        found = self._named.get(word)
        return found if found is not None else self._keep(self._named, word, tuple(
            path for path in self.reader.named_in(word) if path.lower().endswith(_FAMILY) and not never_shown(path)), 20_000)

    def function(self, file: Any, line: int) -> _Function | None:
        """The innermost function around the line."""
        extents = self._extents.get(file.path)
        if extents is None:
            extents = self._keep(self._extents, file.path, sorted(
                (item for item in self.reader.functions(file) if not (item[2] and initializes(file.lines, item[0], short_name(item[2])))),
                key=lambda item: (item[0], -item[1])), 10_000)
        for at in range(bisect_right(extents, line, key=lambda item: item[0]) - 1, -1, -1):
            first, last, name = extents[at]
            if last >= line:
                found = self._functions.get((file.path, first))
                if found is None:
                    around = max((item for item in self.types(file) if item[0] <= first and item[1] >= last),
                                 key=lambda item: item[0], default=None)
                    found = self._keep(self._functions, (file.path, first), _Function(
                        file, self.code(file), first, last, name, around[2].name if around is not None else ""), _KEPT_FUNCTIONS)
                return found
            if first < line - 20_000:
                break
        return None

    def functions_with(self, file: Any, word: str) -> Iterator[_Function]:
        done = set()
        pattern = re.compile(rf"(?<![\w$]){re.escape(word)}(?![\w$])")
        for number, text in enumerate(self.code(file).lines, 1):
            if word in text and pattern.search(text) and (found := self.function(file, number)) is not None and found.key not in done:
                done.add(found.key)
                yield found

    # -- types -----------------------------------------------------------------------------------------

    def types(self, file: Any) -> list[tuple[int, int, _Structure]]:
        """First line, last line and content of the classes of a file."""
        if (known := self._types.get(file.path)) is not None:
            return known
        found: list[tuple[int, int, _Structure]] = []
        code = self.code(file)
        for number, line in enumerate(code.lines, 1):
            if code.directives[number - 1]:
                continue
            for match in _TYPE_HEAD.finditer(line):
                if (own := self._type_from(code, number, match[1].split("::")[-1].strip())) is not None:
                    found.append(own)
            if "typedef" in line and re.search(r"\b(?:struct|union)\b", line) and (own := self._type_from(code, number, "")) is not None:
                found.append(own)
        return self._keep(self._types, file.path, found, 10_000)

    @staticmethod
    def _type_from(code: Code, first: int, name: str) -> tuple[int, int, _Structure] | None:
        """The class whose head begins in this line; without a name the one that a ``typedef`` names at its end."""
        own: list[str] = []
        numbers: list[int] = []
        depth, opened, ended = 0, False, -1
        for number in range(first, min(len(code), first + _MAX_TYPE_LINES) + 1):
            if code.directives[number - 1]:
                continue
            for token in tokens(code.lines[number - 1]):
                own.append(token)
                numbers.append(number)
                depth += (token == "{") - (token == "}")
                opened = opened or token == "{"
                if not depth and token in (";", ")") and (opened or token == ";"):
                    ended = len(own)
                    break
            if ended >= 0 or not opened and number > first + 8:
                break
        text = Tokens(own)
        start = next((at for at in range(len(own)) if own[at] in _TYPE_WORDS and own[at - 1:at] != ["enum"]
                      and (not name or name in own[at + 1:at + 12])), None)
        if start is None:
            return None
        body = next((at for at in range(start, len(own)) if own[at] in ("{", ";", "(", ")", "=")), None)
        if body is None or own[body] != "{" or body not in text.partner:
            return None
        end = text.partner[body]
        if not name:
            name = next((token for token in own[end + 1:end + 4] if is_name(token)), "")
        if not name:
            return None
        colon = next((at for at in range(start, body) if own[at] == ":"), body)
        bases = tuple(names[-1] for part, stop in _split(text, colon + 1, body - 1)
                      if (names := [token for token in _without_arguments(text, part, stop) if is_name(token) and token not in _NOT_A_BASE]))
        members: dict[str, Type] = {}
        returns: dict[str, Type] = {}
        for at in range(body + 1, end):
            around = text.around(at)
            if not is_name(own[at]) or around != body and not (
                    around > body and own[around] == "{" and own[around - 1] in _TYPE_WORDS and text.around(around) == body):
                continue
            if (known := declared(text, at)) is not None:
                members.setdefault(own[at], known[0])
            elif own[at + 1] == "(" and (known := _returned(text, at)) is not None:
                returns.setdefault(own[at], known)
        return numbers[start], numbers[end], _Structure(name, members, returns, bases)

    def structures(self, name: str) -> list[_Structure]:
        """The classes of this name that differ in their fields."""
        if not name:
            return []
        if (known := self._structures.get(name)) is not None:
            return known
        found: list[_Structure] = []
        head = re.compile(rf"\b(?:struct|class|union)\b[^;(]*\b{re.escape(name)}\b|\}}\s*{re.escape(name)}\b")
        paths = sorted(self.named_in(name), key=lambda path: not path.lower().rpartition(".")[2].startswith("h"))
        for path in paths[:200]:
            file = self.file(path)
            if file is None or not any(name in line and head.search(line) for line in self.code(file).lines):
                continue
            for _first, _last, own in self.types(file):
                if own.name == name and not any(own.members == other.members for other in found):
                    found.append(own)
        return self._keep(self._structures, name, found, 10_000)

    def renamed(self, name: str) -> str:
        """The class that a ``typedef`` or ``using`` gives this name."""
        if (known := self._renamed.get(name)) is None:
            head = re.compile(rf"\s*(?:typedef\s+(?:(?:const|struct|class|union)\s+)*([\w:]+)\s*(?:<[^;]*>)?[\s*]*\b{re.escape(name)}\s*;"
                              rf"|using\s+{re.escape(name)}\s*=\s*(?:(?:const|struct|class|union|typename)\s+)*([\w:]+))")
            known = next((other for path in self.named_in(name)[:_MAX_FILES] if (file := self.file(path)) is not None
                          for line in self.code(file).lines if name in line and (found := head.match(line))
                          and (other := (found[1] or found[2]).rpartition(":")[2]) != name), "")
            self._keep(self._renamed, name, known, 10_000)
        return known

    def renames(self, name: str) -> list[str]:
        """The other names of a class."""
        head = re.compile(rf"\s*(?:typedef\s+(?:(?:const|struct|class|union)\s+)*{re.escape(name)}\s+(\w+)\s*;|using\s+(\w+)\s*=\s*{re.escape(name)}\s*;)")
        found = [match[1] or match[2] for path in self.named_in(name)[:_MAX_FILES] if (file := self.file(path)) is not None
                 for line in self.code(file).lines if name in line and (match := head.match(line))]
        return [other for other in dict.fromkeys(found) if other != name and self.renamed(other) == name]

    def parameter_of_template(self, file: Any, name: str) -> bool:
        pattern = re.compile(rf"\b(?:typename|class)(?:\s*\.\.\.)?\s+{re.escape(name)}\s*[,>=]")
        return any(name in line and pattern.search(line) for line in self.code(file).lines)

    def missing_headers(self, file: Any) -> tuple[str, ...]:
        """The headers of the project itself that a file includes, over others too, and that no index has."""
        if (known := self._headers.get(file.path)) is not None:
            return known
        missing: dict[str, None] = {}
        seen, waiting = {file.path}, [file]
        while waiting and len(seen) < 300:
            for line in waiting.pop(0).lines:
                if (found := _INCLUDE.match(line)) is None:
                    continue
                name = re.sub(r"^(?:\.{1,2}/)+", "", found[2].strip().replace("\\", "/"))
                paths = [path for path in self.reader.files_like(name) if path == name or path.endswith("/" + name)]
                if not paths and (_GENERATED_NAME.search(name) or found[1] == '"' and "config" not in name.lower()):
                    missing[found[2]] = None
                for path in paths[:2]:
                    if path not in seen and (other := self.file(path)) is not None:
                        seen.add(path)
                        waiting.append(other)
        return self._keep(self._headers, file.path, tuple(missing), 10_000)

    def plain(self, name: str, depth: int = 0) -> bool:
        """Whether an object of the class can come from a file or the network as it is: numbers and no pointer."""
        if depth > 4:
            return False
        if (known := self._plain.get(name)) is not None:
            return known
        kinds = [kind for own in self.structures(name) for kind in own.members.values() if "static" not in kind.words]
        bases = [base for own in self.structures(name) for base in own.bases if self.structures(base)]
        plain = bool(kinds or bases) and all(self.plain(base, depth + 1) for base in bases) and all(
            not kind.stars and not kind.reference and kind.names[0] != "std"
            and (kind.number or not self.structures(kind.names[-1]) or self.plain(kind.names[-1], depth + 1)) for kind in kinds)
        return self._keep(self._plain, name, plain, 10_000)

    def raw(self, owner: str) -> tuple[tuple[_Function, int, str], ...]:
        """Where bytes are taken for a plain object of this class: a cast, or a read of its size."""
        if (known := self._raw.get(owner)) is not None:
            return known
        found = []
        for name in (owner, *self.renames(owner)) if self.plain(owner) else ():
            for path in self.named_in(name)[:_MAX_FILES]:
                file = self.file(path)
                for function in self.functions_with(file, name) if file is not None else ():
                    for at in function.places(name):
                        if how := _raw_read(function, at):
                            found.append((function, at, how))
        return self._keep(self._raw, owner, tuple(found), 10_000)

    def member(self, owner: str, name: str, depth: int = 0) -> tuple[str, Type, bool] | None:
        """The class that declares a field or method, its type, and whether only one class of that name exists."""
        if not owner or depth > 6:
            return None
        known = self.structures(owner)
        if not known and (other := self.renamed(owner)):
            return self.member(other, name, depth + 1)
        for own in known:
            if (found := own.members.get(name) or own.returns.get(name)) is not None:
                return owner, found, len(known) == 1
        for own in known:
            for base in own.bases:
                if base != owner and (inherited := self.member(base, name, depth + 1)) is not None:
                    return inherited[0], inherited[1], inherited[2] and len(known) == 1
        return None

    def returned(self, name: str) -> Type | None:
        """What a function of this name returns, if all functions of the name return the same class."""
        if name not in self._returns:
            kinds: dict[str, Type] = {}
            for file, first, _last, _called in self.reader.definitions(name)[0][:12]:
                own = self.function(file, first) if file.path.lower().endswith(_FAMILY) else None
                if own is not None and own.head >= 0 and own.word == name and (found := _returned(own.text, own.head)) is not None:
                    kinds.setdefault(_class(found) or "number", found)
            return self._keep(self._returns, name, next(iter(kinds.values())) if len(kinds) == 1 else None, 20_000)
        return self._returns.get(name)

    def type_at(self, function: _Function, end: int, depth: int = 0) -> Type | None:
        """The type of the expression that ends at this token."""
        text = function.text
        token = text[end]
        if depth > 8 or not token:
            return None
        if token == "]":
            opened = text.partner.get(end)
            found = self.type_at(function, opened - 1, depth + 1) if opened is not None else None
            if found is not None and found.names[-1] in _HOLDERS and found.of:
                return type_of([token for token in found.of if token != ","][:len(found.of)]) if "," not in found.of else (
                    type_of(found.of[:found.of.index(",")]))
            return found
        if token == ")":
            opened = text.partner.get(end)
            if opened is None:
                return None
            before = opened - 1
            if text[before] == ">":
                start = text.template_start(before)
                if start is None:
                    return None
                parts = _split(text, start + 1, before - 1)
                if text[start - 1] in _CASTS | _MAKERS and parts:
                    return type_of(text.all[parts[0][0]:parts[0][1] + 1])
                return self.returned(text[start - 1])
            if is_name(text[before]):
                if text[before - 1] in _ACCESS:
                    owner = _class(self.type_at(function, before - 2, depth + 1))
                    if (known := self.member(owner, text[before])) is not None:
                        return known[1]
                elif function.owner and (known := self.member(function.owner, text[before])) is not None:
                    return known[1]
                return self.returned(text[before])
            if text[opened + 1] == "(" and (inner := text.partner.get(opened + 1)) is not None and inner < end - 1:
                if (cast := type_of(text.all[opened + 2:inner])) is not None:
                    return cast
            return self.type_at(function, end - 1, depth + 1)
        if token == "this":
            return Type((function.owner,), stars=1) if function.owner else None
        if not is_name(token):
            return None
        if text[end - 1] in _ACCESS:
            known = self.member(_class(self.type_at(function, end - 2, depth + 1)), token)
            return known[1] if known is not None else None
        if text[end - 1] == "::":
            return None
        own = function.declaration(token, end)
        if own is not None:
            if own[1].names != ("auto",):
                return own[1]
            return self._initial(function, own[0], depth)
        known = self.member(function.owner, token)
        return known[1] if known is not None else None

    def _initial(self, function: _Function, at: int, depth: int) -> Type | None:
        """The type of what an ``auto`` variable is set from."""
        text = function.text
        if text[at + 1] not in ("=", ":", "{", "("):
            return None
        start = at + 2
        end = text.end(start, frozenset((";", ","))) - 1
        if text[start] == "new":
            stop = next((stop for stop in range(start + 1, end + 1) if text[stop] in ("(", "[", "{")), end + 1)
            return type_of(text.all[start + 1:stop])
        if text[start] == "(" and (closed := text.partner.get(start)) is not None and closed < end and (
                cast := type_of(text.all[start + 1:closed])) is not None:
            return cast
        found = self.type_at(function, end, depth + 1)
        if text[at + 1] == ":" and found is not None and found.names[-1] in _HOLDERS and found.of:
            return type_of(found.of[:found.of.index(",")] if "," in found.of else found.of)
        return found


def _without_arguments(text: Tokens, first: int, last: int) -> list[str]:
    end = next((at for at in range(first, last + 1) if text[at] == "<"), last + 1)
    return text.all[first:end]


def _returned(text: Tokens, at: int) -> Type | None:
    """What the function that is declared here returns."""
    start = at
    while text[start - 1] == "::" and is_name(text[start - 2]):
        start -= 2
    first = text.begin(start, frozenset((";", "{", "}", ":")))
    return type_of([token for token in text.all[first:start] if token not in ("virtual", "explicit", "friend")])


# -- following the values ------------------------------------------------------------------------------


class _Site(NamedTuple):
    """A call: the function it is in, the token of the called name, its arguments, and whether it surely is this function."""

    function: _Function
    at: int
    arguments: list[tuple[int, int]]
    certain: bool


class _Search:
    def __init__(self, program: _Program, claimed: set[tuple[str, int]], callers: Callable[..., int] | None) -> None:
        self.program, self.claimed, self.callers = program, claimed, callers
        self.queue: list[tuple[tuple[int, int, int], int, tuple[Any, ...]]] = []
        self.done: set[tuple[Any, ...]] = set()
        self.members: dict[tuple[str, str], int] = {}
        self.spots: dict[tuple[str, int, str], Spot] = {}
        self.open: dict[str, None] = {}
        self.unknown: dict[str, list[str]] = {}
        self.steps = 0
        self.raw: set[str] = set()              # classes whose objects are made of bytes from elsewhere
        self.skipped: dict[str, None] = {}
        self.used: set[str] = set()             # the fields that the claimed lines depend on
        self.filled: set[str] = set()           # the fields that some code sets
        self.unpacks: set[tuple[str, int]] = set()      # where one is set from what a reader or parser gives
        self.absent: dict[str, None] = {}
        self._sites: dict[tuple[str, int], list[_Site]] = {}

    def add(self, function: _Function, first: int, last: int, hops: int, risk: int) -> None:
        key = (*function.key, first, last)
        if first <= last and key not in self.done:
            self.done.add(key)
            heapq.heappush(self.queue, ((hops, 0, risk), len(self.done), (function, first, last, hops, risk)))

    def run(self) -> None:
        while self.queue:
            item = heapq.heappop(self.queue)[2]
            if len(item) == 4:
                self._field(*item)
                continue
            function, first, last, hops, risk = item
            self.steps += 1
            if self.steps > _MAX_STEPS:
                self.open["the search for where the values come from stopped at its limit"] = None
                return
            for at in range(first, last + 1):
                if is_name(function.text[at]):
                    self.name(function, at, hops, risk)

    def name(self, function: _Function, at: int, hops: int, risk: int) -> None:
        """Follow one name: a field to its other uses, a parameter to the callers, a local to what it is set from."""
        text, word = function.text, function.text[at]
        after = at + 1
        while text[after] == "[" and after in text.partner:
            after = text.partner[after] + 1
        call = text[after] == "("
        if call and after in text.partner:
            after = text.partner[after] + 1
        if text[after] in (*_ACCESS, "::") or text[at - 1] == "::":
            return                                      # the owner of a field that is a name of its own
        if call:
            if text[at + 2] == ")":
                self._result(word, hops, risk)
            return
        if text[at - 1] in _ACCESS:
            kind = self.program.type_at(function, at - 2)
            owner = _class(kind)
            known = self.program.member(owner, word)
            if known is not None:
                self.member(known, word, hops, risk)
            elif owner and kind is not None and "std" not in kind.names and not self.program.structures(owner):
                self.not_here(function, owner, word, risk)
            elif not owner:
                self.unknown.setdefault(word, []).append(f"{function.file.path}:{function.line(at)}")
            return
        own = function.declaration(word, at)
        if own is None:
            known = self.program.member(function.owner, word)
            if known is not None:
                self.member(known, word, hops, risk)
            return
        key = (*function.key, word, own[0])
        if key in self.done:
            return
        self.done.add(key)
        if own[2]:
            self.argument(function, word, hops, risk)
        for first, last in self._set_from(function, word):
            self.add(function, first, last, hops, risk)

    def _result(self, word: str, hops: int, risk: int) -> None:
        """Follow what a short function without arguments returns."""
        for file, first, last, _called in self.program.reader.definitions(word)[0][:3]:
            own = self.program.function(file, first) if last - first <= 8 and file.path.lower().endswith(_FAMILY) else None
            for at in own.places("return") if own is not None and own.word == word else ():
                self.add(own, at + 1, own.text.end(at + 1, frozenset((";",))) - 1, hops, risk)

    @staticmethod
    def _set_from(function: _Function, word: str) -> Iterator[tuple[int, int]]:
        """What a local is set from, and what it is compared with: the end of a loop is the limit of its counter."""
        text = function.text
        for at in function.places(word):
            if text[at - 1] in (*_ACCESS, "::"):
                continue
            if text[at + 1] in _ASSIGN:
                yield at + 2, text.end(at + 2, frozenset((";", ","))) - 1
            elif text[at + 1] in ("(", "{") and at + 1 in text.partner and declared(text, at) is not None:
                yield at + 2, text.partner[at + 1] - 1
            elif text[at + 1] in _RELATIONS and text.around(at) >= 0 and text[text.around(at) - 1] in ("for", "while"):
                yield at + 2, text.end(at + 2, _CLAUSE) - 1

    def argument(self, function: _Function, word: str, hops: int, risk: int) -> None:
        number = function.parameter(word)
        if number is None or not function.word:
            return
        if hops >= _MAX_HOPS:
            self.skipped[f"the argument {word} of {function.name}"] = None
            return
        for site in self.sites(function):
            if number >= len(site.arguments):
                continue                                # its default
            first, last = site.arguments[number]
            self._caller_checks(site, first, last, f"{word} of {function.name}", hops + 1)
            self.add(site.function, first, last, hops + 1, risk)

    def _caller_checks(self, site: _Site, first: int, last: int, value: str, hops: int) -> None:
        """What a caller compares before the call, when it is a value of its own and no field."""
        for at, found in self._compared(site.function, first, last, site.at):
            self.spot(site.function, at, found, value, "the caller compares it before the call", hops, site.certain, caller=True)

    def _compared(self, function: _Function, first: int, last: int, until: int, depth: int = 2) -> Iterator[tuple[int, _Seen]]:
        """The comparisons, before ``until``, of the locals in an expression and of those they are set from."""
        text = function.text
        words = [text[at] for at in range(first, last + 1) if is_name(text[at]) and text[at - 1] not in (*_ACCESS, "::")]
        for word in dict.fromkeys(words):
            if function.declaration(word, first) is None:
                continue
            for at in function.places(word):
                if at < until and text[at - 1] not in (*_ACCESS, "::") and (found := _condition(text, at)) is not None:
                    yield at, found
            for start, end in self._set_from(function, word) if depth else ():
                if start < until and start != first:
                    yield from self._compared(function, start, end, until, depth - 1)

    def sites(self, function: _Function) -> list[_Site]:
        """The calls of a function that the text shows. ``open`` says when there may be others."""
        if function.key in self._sites:
            return self._sites[function.key]
        found: list[_Site] = []
        self._sites[function.key] = found
        word = function.word
        paths = self.program.named_in(word)
        if len(paths) > _MAX_CALL_FILES:
            near = set(self.program.named_in(function.owner)) if function.owner else set()
            near.add(function.file.path)
            wide = len(paths)
            paths = tuple(path for path in paths if path in near)[:_MAX_CALL_FILES]
            self.open[f"callers of {function.name}: {word} is in {wide} files, {len(paths)} were searched"] = None
        maker = bool(function.owner) and word == function.owner
        for path in paths:
            file = self.program.file(path)
            for own in self.program.functions_with(file, word) if file is not None else ():
                for at in own.places(word):
                    if own.key == function.key and at == function.head:
                        continue
                    if (site := self._site(function, own, at, maker)) is not None:
                        found.append(site)
        more = self.callers(function.file, function.first, function.last, word) if self.callers is not None else -1
        if not found:
            self.open[f"no caller of {function.name} was found in the text"] = None
        elif more:
            self.open[f"{function.name} may have callers that are not known"] = None
        return found

    def _site(self, function: _Function, own: _Function, at: int, maker: bool) -> _Site | None:
        text = own.text
        opened = at + 1
        if text[opened] == ">" and maker:
            opened += 1
        elif is_name(text[opened]) and maker:           # ``Box box(4, 5);``
            opened += 1
        if text[opened] not in (("(", "{") if maker else ("(",)) or opened not in text.partner or text[at - 1] == "~":
            if not maker and text[at - 1] == "&" and text[at + 1] in (",", ")", ";", "="):
                self.open[f"the address of {function.name} is taken at {own.file.path}:{own.line(at)}"] = None
            return None
        if at == own.head or not maker and declares_function(text, at) and at < own.body:
            return None
        arguments = _split(text, opened + 1, text.partner[opened] - 1)
        least = sum(not default for _name, _type, default in function.parameters)
        if not least <= len(arguments) <= len(function.parameters):
            return None
        certain = True
        if not maker and function.owner:
            if text[at - 1] in _ACCESS:
                owner = _class(self.program.type_at(own, at - 2))
                known = self.program.member(owner, function.word)
                if owner and known is None:
                    return None
                certain = known is not None and known[0] == function.owner
                if known is not None and not certain and not self._related(function.owner, known[0]):
                    return None
            elif text[at - 1] == "::":
                certain = text[at - 2] == function.owner
            else:
                certain = own.owner == function.owner
        elif not maker and text[at - 1] in _ACCESS:
            return None                                 # the method of a class, but this is a function without one
        return _Site(own, at, arguments, certain)

    def _related(self, one: str, other: str) -> bool:
        def above(name: str, depth: int = 0) -> set[str]:
            return {name}.union(*(above(base, depth + 1) for own in self.program.structures(name) for base in own.bases)) if depth < 6 else {name}
        return other in above(one) or one in above(other)

    # -- fields ----------------------------------------------------------------------------------------

    def member(self, known: tuple[str, Type, bool], word: str, hops: int, risk: int) -> None:
        """Queue a field. What is read from bytes comes first, it is what the claim is about; then the fields in the fewest files."""
        owner, kind, _only = known
        if risk < _CLAIMED:
            self.used.add(f"{owner}::{word}")
        if ("field", owner, word) in self.done or _CONSTANT.fullmatch(word) and "static" in kind.words:
            return
        self.done.add(("field", owner, word))
        raw = bool(self.program.raw(owner))
        order = (-1, hops, 0) if raw else (hops, 1, len(self.program.named_in(word)))
        heapq.heappush(self.queue, (order, len(self.done), (known, word, hops, risk)))

    def _field(self, known: tuple[str, Type, bool], word: str, hops: int, risk: int) -> None:
        owner, _kind, only = known
        label = f"{owner}::{word}"
        raw = bool(self.program.raw(owner))
        if sum(bool(self.program.raw(other)) == raw for other, _word in self.members) >= _MAX_VALUES or hops > _MAX_HOPS:
            self.skipped[label] = None
            return
        self.members[owner, word] = hops
        if not only:
            self.open[f"several classes are called {owner}"] = None
        paths = self.program.named_in(word)
        if len(paths) > _MAX_FILES:
            wide = len(paths)
            near = set(self.program.named_in(owner))
            paths = tuple(path for path in paths if path in near)[:_MAX_FILES]
            self.open[f"{word} is in {wide} files; {label} was looked for in the {len(paths)} that also name {owner}"] = None
        for path in paths:
            file = self.program.file(path)
            for function in self.program.functions_with(file, word) if file is not None else ():
                for at in function.places(word):
                    self._use(function, at, owner, word, label, hops, risk, only)

    def _use(self, function: _Function, at: int, owner: str, word: str, label: str, hops: int, risk: int, only: bool) -> None:
        text = function.text
        if text[at - 1] == "::" or at == function.head:
            return
        if text[at - 1] in _ACCESS:
            receiver = _class(self.program.type_at(function, at - 2))
            if not receiver:
                if text[at + 1] != "(":
                    self.unknown.setdefault(word, []).append(f"{function.file.path}:{function.line(at)}")
                return
        else:
            if function.declaration(word, at) is not None:
                return
            receiver = function.owner
        known = self.program.member(receiver, word)
        if known is None or known[0] != owner:
            return
        first, last = _expression(text, at)
        if text[last + 1] in _ACCESS and text[last + 2] not in _SIZES:
            return                                      # a field of what it points to, which is a name of its own
        outside = function.key not in self.claimed
        number = known[1].number and not known[1].stars
        if last != at and not number and known[1].stars + known[1].dimensions + bool(known[1].of) == 1:
            return                                      # something behind the pointer or in the container is set, not the field
        if text[last + 1] in _ASSIGN or text[last + 1] in ("(", "{") and last == at and at < function.body and word not in _returns_of(self.program, owner):
            end = (text.partner.get(last + 1, last + 2) if text[last + 1] in ("(", "{")
                   else text.end(last + 2, frozenset((";", ","))))
            self.filled.add(label)
            if self._unpacked(function, last + 2, end - 1):
                self.unpacks.add((function.file.path, function.line(at)))
            if outside:
                self.spot(function, at, _Seen(SET), label, "", hops, only)
                for number, found in self._compared(function, last + 2, end - 1, len(text)):
                    self.spot(function, number, found, label, f"{text[number]} is what it is set from", hops, only)
            if not known[1].stars and not self.program.structures(_class(known[1])):
                self.add(function, last + 2, end - 1, hops + 1, risk)   # where an object comes from is not where a size does
            return
        if text[last + 1] in ("++", "--") or text[first - 1] in ("++", "--", ">>") or text[first - 1] == "&" and (
                text[first - 2] in ("(", ",", "=", "return", "{")):
            self.filled.add(label)
            around = text.around(at)
            if text[first - 1] == ">>" or text[first - 1] == "&" and around >= 0 and _UNPACKS.search(text[around - 1]):
                self.unpacks.add((function.file.path, function.line(at)))
            if outside:
                self.spot(function, at, _Seen(SET), label, "its address is passed on" if text[first - 1] == "&" else "", hops, only)
            return
        if not outside:
            return
        found = _condition(text, at)
        if found is not None:
            self.spot(function, at, found, label, "", hops, only)
        else:
            self._derived(function, first, label, hops, only)
        if text[first - 1] == "return" and not function.parameters and function.last - function.first <= 8 and function.owner and function.word:
            accessor = self.program.member(function.owner, function.word)
            if accessor is not None:
                self.member(accessor, function.word, hops, risk)

    def _unpacked(self, function: _Function, first: int, last: int) -> bool:
        """Whether an expression, or what its locals are set from, takes something from a reader or parser."""
        text = function.text
        ranges = [(first, last)]
        for at in range(first, last + 1):
            if is_name(text[at]) and text[at - 1] not in (*_ACCESS, "::") and text[at + 1] not in ("(", *_ACCESS, "::"):
                ranges += [found for found in self._set_from(function, text[at]) if found != (first, last)]
        return any(text[at + 1] == "(" and _UNPACKS.search(text[at]) for start, end in ranges for at in range(start, end + 1))

    def _derived(self, function: _Function, at: int, label: str, hops: int, only: bool, depth: int = 0) -> None:
        """Checks of a local that is calculated from the value: ``n = p->width * p->height; if(n > limit) return;``."""
        text = function.text
        first = text.begin(at, _STATEMENT)
        around = text.around(at)
        while text[first - 1] == "(" and around >= 0 and text[around - 1] not in ("if", "for", "while", "switch"):
            first, around = text.begin(around, _STATEMENT), text.around(around)
        equals = next((number for number in range(first, at) if text[number] == "="), None)
        if equals is None or not is_name(text[equals - 1]) or text[equals - 2] in (*_ACCESS, "::"):
            return
        word = text[equals - 1]
        if function.declaration(word, equals) is None or (*function.key, word, label) in self.done:
            return
        self.done.add((*function.key, word, label))
        for number in function.places(word):
            if number <= equals:
                continue
            if (found := _condition(text, number)) is not None:
                self.spot(function, number, found, label, f"{word} is calculated from it", hops, only)
            elif depth < 2:
                self._derived(function, number, label, hops, only, depth + 1)

    def spot(self, function: _Function, at: int, seen: _Seen, value: str, how: str, hops: int, certain: bool, *,
             caller: bool = False) -> None:
        if function.key in self.claimed:
            return
        certain = certain and not seen.assertion
        how = "; ".join(filter(None, (how, seen.how)))
        key = (function.file.path, function.line(at), seen.kind)
        before = self.spots.get(key)
        if before is None:
            self.spots[key] = Spot(seen.kind, *key[:2], function.name, (function.first, function.last), (value,), how, certain, hops,
                                   against=seen.against, entry=caller)
            return
        values = before.values if value in before.values else (*before.values, value)
        first = min(before.against, seen.against, key=_AGAINST.index)
        self.spots[key] = replace(before, values=values, certain=before.certain or certain, hops=min(before.hops, hops),
                                  against=first, entry=before.entry or caller)

    def entries(self) -> list[Spot]:
        """The spots, with the checks marked that stand where the value comes in: in a caller, in the function that also sets it,
        or of a field whose object is read from bytes."""
        sets = {(spot.path, spot.extent[0], value) for spot in self.spots.values() if spot.kind == SET for value in spot.values}
        found = []
        for spot in self.spots.values():
            entry = spot.entry or any((spot.path, spot.extent[0], value) in sets or value.partition("::")[0] in self.raw
                                      for value in spot.values)
            unpacked = spot.kind == SET and (spot.path, spot.line) in self.unpacks and not self.used.isdisjoint(spot.values)
            found.append(replace(spot, entry=unpacked or entry and spot.kind == CHECK and spot.certain and spot.against in (
                _CONSTANT_LIMIT, _OTHER), how="; ".join(filter(None, (spot.how, "unpacked or parsed here" if unpacked else "")))))
        return found

    def never_set(self) -> None:
        """Name the claimed fields that nothing sets: either a field without a first value or code that no index has."""
        for owner, word in self.members:
            label = f"{owner}::{word}"
            if label not in self.used:
                continue
            kind = next((own.members[word] for own in self.program.structures(owner) if word in own.members), None)
            if (kind is not None and kind.number and not kind.stars and not kind.dimensions and label not in self.filled
                    and owner not in self.raw and word not in self.unknown and not {"static", "const", "constexpr"} & set(kind.words)):
                self.open[f"no code was found that sets {label}: it has no first value, or the code that sets it is not indexed"] = None

    def not_here(self, function: _Function, owner: str, word: str, risk: int) -> None:
        """Name the class of a value when no index has it: the code that fills it is not shown, a check in it neither."""
        if owner == "std" or self.program.parameter_of_template(function.file, owner):
            return
        label = f"{owner}::{word}"
        headers = self.program.missing_headers(function.file) if risk < _CLAIMED else ()
        if headers:
            self.absent[f"the code that fills {label}: its type is not in the indexed source, and neither is "
                        f"{_names(headers, 3)}; it may be generated"] = None
        else:
            self.open[f"the type of {label} is not in the indexed source, what fills it is not known"] = None

    def raw_reads(self, owner: str, hops: int) -> None:
        """Where bytes are taken for the objects of this class."""
        if self.program.plain(owner) and len(self.program.named_in(owner)) > _MAX_FILES:
            self.open[f"{owner} is in {len(self.program.named_in(owner))} files; where its bytes are read was looked for in {_MAX_FILES}"] = None
        for function, at, how in self.program.raw(owner):
            self.raw.add(owner)
            self.spot(function, at, _Seen(ENTERS), owner, how, hops, False)


def _returns_of(program: _Program, owner: str) -> set[str]:
    return {name for own in program.structures(owner) for name in own.returns}


_READS = re.compile(r"(?i)read|recv|memcpy|mem_copy|copy")


def _raw_read(function: _Function, at: int) -> str:
    text = function.text
    if is_name(text[at + 1]) and declared(text, at + 1) is not None:        # ``Head head; read(file, &head, sizeof(head));``
        for number in function.places(text[at + 1]):
            call = text.around(number)
            if number > at + 1 and text[number - 1] == "&" and call >= 0 and _READS.search(text[call - 1]):
                return "its bytes are read"
    around = text.around(at)
    if text[at + 1] == "*" and around >= 0 and text[around] == "(":
        closed = text.partner.get(around, -1)
        if closed == at + 2 and (is_name(text[closed + 1]) or text[closed + 1] in ("(", "&", "*", "this")) and not is_name(
                text[around - 1]) and text[around - 1] not in (")", "]", ">"):
            return "bytes are cast to it"
    if text[at + 1] == "*" and text[at + 2] == ">":
        start = text.template_start(at + 2)
        if start is not None and text[start - 1] in ("reinterpret_cast", "static_cast"):
            return "bytes are cast to it"
    if around >= 0 and text[around - 1] == "sizeof" and (
            call := text.around(around)) >= 0 and _READS.search(text[call - 1]):
        return "its bytes are read"
    return ""


def _expression(text: Tokens, at: int) -> tuple[int, int]:
    """First and last token of ``a->b[i].c`` around its last name, with the arguments of a method that is called."""
    first = at
    while text[first - 1] in _ACCESS:
        first -= 2
        while text[first] in (")", "]") and first in text.partner:
            first = text.partner[first]
            if is_name(text[first - 1]):
                first -= 1
            elif text[first - 1] not in (")", "]"):
                break
            else:
                first -= 1
    last = at
    while text[last + 1] == "[" and last + 1 in text.partner:
        last = text.partner[last + 1]
    return first, last


_CONSTANT_LIMIT, _OTHER, _EQUAL, _STATE, _INDEX, _THROUGH = (
    "a constant", "another value", "one fixed value", "zero", "a single variable", "a call")
_AGAINST = (_CONSTANT_LIMIT, _OTHER, _EQUAL, _STATE, _THROUGH, _INDEX, "")


class _Seen(NamedTuple):
    kind: str
    how: str = ""
    against: str = ""
    assertion: bool = False


def _condition(text: Tokens, at: int) -> _Seen | None:
    """Whether a value is compared here in an ``if`` or an assertion, and what happens then."""
    around, through, against = text.around(at), "", _against(text, at)
    while around >= 0:
        if text[around] != "(" or around not in text.partner:
            return None
        before = text[around - 1]
        if before == "if" or before == "constexpr" and text[around - 2] == "if":
            kind = CHECK if _leaves(text, text.partner[around] + 1) else COMPARED
            if through:
                return _Seen(kind, f"the condition asks {through}", _THROUGH)
            return _Seen(kind, "compared with " + against if against == _INDEX else "", against or _STATE)
        if before in ("while", "for", "switch", "catch", "sizeof"):
            return None
        if _ASSERTS.search(before) and against:
            return _Seen(CHECK, f"an assertion ({before}), which a release build may not have", against, True)
        if before in _LIMITS:
            return _Seen(COMPARED, f"limited with {before}", _OTHER)
        if is_name(before):
            through = through or before
        against = against or ("" if through else _against(text, around))
        around = text.around(around)
    return _Seen(COMPARED, "the result of the comparison is returned", against) if (
        against and text[text.begin(at, _STATEMENT)] == "return") else None


def _against(text: Tokens, at: int) -> str:
    """What the value here is compared with. Empty: it isn't compared."""
    first, last = text.begin(at, _CLAUSE), text.end(at, _CLAUSE)
    number, parts, own, start = first, [], 0, first
    while number < last:
        if text[number] in _RELATIONS and not (text[number] == "<" and text.template_end(number) is not None and text[number - 1] in _LIMIT_TYPES):
            parts.append((start, number))
            own = len(parts) if at > number else own
            start = number + 1
        number = text.partner.get(number, number) + 1 if text[number] in ("(", "[", "{") else number + 1
    if not parts:
        return _STATE if "!" in text.all[first:at] else ""
    parts.append((start, last))
    other = [token for number, (one, end) in enumerate(parts) if number != own for token in text.all[one:end]]
    names = [token for token in other if is_name(token) and not _CONSTANT.fullmatch(token) and token not in NUMBERS
             and token not in ("std", "numeric_limits", "max", "min")]
    if not names or "sizeof" in other:
        near = {text[end] for _one, end in parts[max(0, own - 1):own + 1] if end < last}
        return _EQUAL if near <= {"==", "!="} and "sizeof" not in other else _CONSTANT_LIMIT     # which kind it is, no limit
    return _INDEX if len([token for token in other if token not in ("(", ")", "-", "+", "1", "0")]) == 1 else _OTHER


def _leaves(text: Tokens, at: int) -> bool:
    """Whether the branch that begins here, or its ``else``, leaves the function or the loop."""
    for _branch in range(2):
        end = text.partner.get(at, at) if text[at] == "{" else text.end(at, frozenset((";",)))
        if not _LEAVES.isdisjoint(text.all[at:end + 1]):
            return True
        if text[end + 1] != "else":
            return False
        at = end + 2
    return False


# -- the claim -----------------------------------------------------------------------------------------


def find_checks(reader: SourceReads, functions: Iterable[tuple[Any, int, int, str | None, int | None]],
                focus: Mapping[str, set[int]], callers: Callable[..., int] | None = None) -> ValueChecks:
    """The values that the claimed functions use and the places outside them where these are set, read in and checked.

    ``functions`` are ``(file, first, last, name, focus)``; ``focus`` has the claimed lines by file. ``callers`` says how
    many callers of a function the text search can't know of, -1 if that isn't sure.
    """
    program = reader.kept.get("values") or reader.kept.setdefault("values", _Program(reader))
    wanted = []
    for file, first, _last, _name, _line in functions:
        if file.path.lower().endswith(_FAMILY) and (own := program.function(file, first)) is not None:
            wanted.append(own)
    if not wanted:
        return ValueChecks()
    search = _Search(program, {own.key for own in wanted}, callers)
    for number, own in enumerate(wanted):
        for first, risk in _starts(own, focus.get(own.file.path, set())):
            search.add(own, first, first, 0, risk * 20 + min(number, 19))
    search.run()
    for owner, hops in sorted({owner: hops for (owner, _word), hops in search.members.items()}.items(), key=lambda item: item[1]):
        search.raw_reads(owner, hops)
    search.never_set()
    unsure = [f"{word} at {_names(list(dict.fromkeys(places)), 4)}" for word, places in sorted(search.unknown.items())
              if any(word == member for _owner, member in search.members)]
    if unsure:
        search.open[f"of these uses the type is not known, they may be the same field: {_names(unsure, 6)}"] = None
    if search.skipped:
        search.open[f"not followed: {_names(list(search.skipped), 12)}"] = None
    order = {CHECK: 0, SET: 1, COMPARED: 2, ENTERS: 3}
    spots = sorted(search.entries(), key=lambda spot: (
        not spot.entry, spot.entry and not any(value.partition("::")[0] in search.raw for value in spot.values), order[spot.kind], not spot.certain, spot.hops, spot.path, spot.line))
    called: dict[tuple[str, int], tuple[str, ...]] = {}
    search.callers = None
    for spot in spots:
        if spot.kind == CHECK and (spot.path, spot.extent[0]) not in called and len(called) < 12:
            file = program.file(spot.path)
            own = program.function(file, spot.line) if file is not None else None
            before = dict(search.open)
            sites = search.sites(own) if own is not None and own.word else []
            search.open = before                        # the callers of a check are a help to read it, not a way to the claim
            called[spot.path, spot.extent[0]] = tuple(
                f"{site.function.name} at {site.function.file.path}:{site.function.line(site.at)}" for site in sites[:4])
    spots = [replace(spot, called_from=called.get((spot.path, spot.extent[0]), ())) if spot.kind == CHECK else spot for spot in spots]
    code = {}
    for spot in spots:
        file = program.file(spot.path)
        code[spot.place] = reader.line_text(file, spot.line, spot.values[0].rpartition("::")[2], 160) if file is not None else ""
    return ValueChecks(tuple(f"{owner}::{word}" for owner, word in search.members), tuple(spots), (*search.absent, *search.open), code=code,
                       absent=tuple(search.absent))


def _starts(function: _Function, focus: set[int]) -> list[tuple[int, int]]:
    """The names in the claimed function that a memory access, a calculation or a loop depends on, the claimed lines first."""
    text = function.text
    found: list[tuple[int, int]] = []
    for at in range(function.closed + 1, len(text)):
        if not is_name(text[at]) or text[at + 1] in ("(", "::") or _CONSTANT.fullmatch(text[at]) and text[at - 1] not in _ACCESS:
            continue
        risk = 3
        around = text.around(at)
        first, last = _expression(text, at)
        if text[first - 1] in ("*", "+", "<<", "-", "/", "%") or text[last + 1] in ("*", "+", "<<", "-", "/", "%"):
            risk = 2
        while around > function.body:
            before = text[around - 1]
            if text[around] == "[" or text[around] == "(" and _RISKY_CALL.search(before):
                risk = 1
                break
            if text[around] == "(" and before in ("for", "while"):
                risk = min(risk, 2)
            if text[around] == "{":
                break
            around = text.around(around)
        near = not focus or function.line(at) in focus
        found.append((at, risk if near else risk + 3))
    return [item for item in found if item[1] % 3] or found


def with_source(reader: SourceReads, checks: ValueChecks, held: Lines, *, indexes: Sequence[str], room: int
                ) -> tuple[ValueChecks, tuple[Mapping[str, Any], ...]]:
    """The source around the places, the deciding checks first, and which of the places the request then holds."""
    rows: list[Mapping[str, Any]] = []
    have = {path: set(lines) for path, lines in held.items()}
    left = room
    for spot in checks.spots:
        if spot.line in have.get(spot.path, ()) or left < 1_200:
            continue
        file, _problem = reader.file(spot.path)
        if file is None:
            continue
        first, last = spot.extent
        if last - first >= _WHOLE:
            near = [other.line for other in checks.spots if other.path == spot.path and other.extent == spot.extent
                    and other.kind == spot.kind and abs(other.line - spot.line) <= 2 * _AROUND]
            first, last = max(first, min(near) - _AROUND), min(last, max(near) + _AROUND)
        row = reader.window(file, first, last, indexes=indexes, room=min(left, 12_000), focus=spot.line)
        size = len(str(row).encode("utf-8", "replace"))
        if size > left:
            continue
        rows.append(row)
        left -= size
        for path, lines in lines_shown([row]).items():
            have.setdefault(path, set()).update(lines)
    return replace(checks, shown=frozenset(spot.place for spot in checks.spots if spot.line in have.get(spot.path, ()))), tuple(rows)
