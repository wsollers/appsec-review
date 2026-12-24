"""What a statement's Lean text says about its input, read back so that a search can aim for it.

Lean decides which inputs are allowed. A condition that this module cannot read is left out, so the
search is weaker there and no result changes.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from functools import cached_property, lru_cache
from typing import Any

from .expressions import ERRNO, POINTER
from .named_reads import written_out
from .proposition import LeanStatement

#: The helper functions that a condition can use, by their Lean names, with the number of arguments.
HELPERS = {"readable'": 2, "writable'": 2, "initialized'": 2, "exact'": 2, "plain'": 2, "aligned'": 2, "number'": 2,
           "pointer'": 1, "distance'": 2, "length'": 1, "lacks'": 2, "same'": 3, "separate'": 4, "owned'": 2,
           "heap'": 1, "moved'": 2, "differentObjects'": 2, "dangling'": 1, "notInVariable'": 1}
#: What says that entries of different sizes follow each other, and that all they are asked about is there.
CHAINS = ("chained", "chainThere")
#: Helpers with another ``op``. An input has no NaN that the program computed, so there ``exact'`` and
#: ``initialized'`` say the same.
RENAMED = {"number'": "stored", "exact'": "initialized"}
#: What a condition can say about a member of a structure in a register, by the name in Lean.
MEMBERS = {"int": "member", "isSet": "isSet"}
KINDS = {".malloc": "m", ".new": "n", ".newArray": "a"}
#: What a statement says about a ``std::map``. Each has the memory, the size of an entry and the place of the map.
MAPS = ("CxxMaps.map", "CxxMaps.entry", "CxxMaps.hasEntry")
#: The characters of a ``std::string``.
TEXT = "CxxObjects.stringText"
COMPARISONS = ("=", "≠", "<", "≤", ">", "≥")
#: The most terms one condition may have once it is written out for each index.
MOST_TERMS = 4000
#: The most places of maps that are worked out for one input.
MOST_PLACES = 4096
#: How many of the first indexes of each ``every`` a longer condition is read for, from the first that fits. It
#: mostly says something of each element of a vector, and an input has few elements.
FIRST_INDEXES = (8, 4, 2)

_TOKEN = re.compile(r'"[^"]*"' r"|[()¬∀]|[^\s()¬]+")
_DEFINITION = re.compile(r"^def (Allowed|Limits)(\d*) .*?\(mem' : \S+\)(.*) : Prop :=\n((?:  .*(?:\n|\Z))+)", re.M)
_BINDER = re.compile(r"\((\S+) : ([^()]*)\)")
_PLACE = re.compile(r'Ptr\.loc \(\.glob "([^"]+)"\) ')
_AFTERWARDS = re.compile(r"^def (?:Claimed|Thrown|Stopped) .* : Prop :=\n((?:  .*(?:\n|\Z))+)", re.M)
# A definition of an earlier version that a later one uses, and any name.
_EARLIER = re.compile(r"(?<![\w'.])(Version\d+)\.([\w']+)")
_DEFINED = re.compile(r"^def ([\w']+)", re.M)
_WORD = re.compile(r"(?<![\w'.])[A-Za-z_][\w']*")
_INFIX = (("→",), ("∨",), ("∧",), COMPARISONS, ("+", "-"), ("*",))


class Unreadable(ValueError):
    """A condition has a form that this module does not know."""


class _TooLong(Exception):
    pass


@dataclass(frozen=True)
class Node:
    """A term. ``op`` is an operator, a helper without its mark, or the name of a leaf.

    ``some`` asks whether an optional value is there, and ``get`` is that value. ``stored`` is a number in
    memory. ``signed`` reads the lowest ``value`` bits as a signed number. ``choice`` is a number that
    counts only on a condition. ``variable`` and ``function`` are the address of the program's variable or function
    ``value``. ``member`` is the number in a structure that arrives in a register, and ``isSet`` says that all its bytes have a value.
    ``value`` has the parameter, the offset and the size of both. A chain has its end, the smallest size, and
    the size and condition of the first entry. ``value`` has those of the others. ``each`` has a count and the
    condition for index 0, and ``value`` has it for the others. ``map``, ``entry`` and ``hasEntry`` are about a
    ``std::map`` whose entries have ``value`` bytes: whether it is one, where entry i is, and whether it has it.
    """

    op: str
    args: tuple[Node, ...] = ()
    value: Any = None

    @cached_property
    def size(self) -> int:
        return 1 + sum(a.size for a in self.args)


@dataclass(frozen=True)
class MapAt:
    """A ``std::map`` that a statement names. ``size`` is the size of an entry and ``place`` the term for its address.

    ``inside`` has each index that the term can use, with the term for how many there are, or none if the
    statement does not say it.
    """

    parameters: Mapping[str, str]
    size: int
    place: Any
    inside: tuple[tuple[str, Any], ...] = ()

    def places(self, value: Callable[[Node], Any]) -> Iterator[Any]:
        """Every address that the term stands for in one input. ``value`` works out a term there."""
        left = MOST_PLACES

        def each(inside: tuple[tuple[str, Any], ...], known: dict[str, int]) -> Iterator[Any]:
            nonlocal left
            left -= 1
            if left < 0:
                raise Unreadable("too many places")
            if not inside:
                yield value(_Reader(self.parameters).read(self.place, known))
                return
            (name, count), *rest = inside
            if count is None:
                raise Unreadable(f"nothing says how many {name} there are")
            for k in range(value(_Reader(self.parameters).read(count, known))):
                yield from each(tuple(rest), {**known, name: k})

        return each(self.inside, {})


@dataclass(frozen=True)
class Stated:
    """The parameters of one compiled version's definitions, and the conditions on them that could be read.

    ``parameters`` has the Lean type of each. ``limits`` are the conditions that only a confirmation
    has to keep. ``unread`` has the conditions of which at least a part was left out. ``about_unset_bytes`` says that after the
    call the statement asks only which bytes are initialized, and for no value that a byte has to have.
    ``maps`` has every ``std::map`` that a condition names, also in a condition that was left out.
    ``places`` are the program variables whose address the statement uses anywhere.
    """

    parameters: Mapping[str, str] = field(default_factory=dict)
    allowed: tuple[Node, ...] = ()
    limits: tuple[Node, ...] = ()
    unread: tuple[str, ...] = ()
    about_unset_bytes: bool = False
    maps: tuple[MapAt, ...] = ()
    places: frozenset[str] = frozenset()


def text_of(statement: LeanStatement, space: str) -> str:
    """The part of a statement's file that defines a namespace of one compiled version, or else all of it.

    After a version's own definitions come those of earlier versions that it uses, directly or through another one.
    Reads that a long statement gives a name are written out again.
    """
    _, inside, version = space.removeprefix(statement.constant.rpartition(".")[0]).rpartition(".")
    if not inside:
        return written_out(statement.source)
    parts = [_part(statement.source, version)]
    done, pending = set(), set(_EARLIER.findall(parts[0]))
    while pending:
        there, name = at = min(pending)
        done.add(at)
        definitions = {found[1]: block for block in _part(statement.source, there).split("\n\n")
                       if (found := _DEFINED.search(block))}
        parts.append(definitions[name])
        pending |= {*_EARLIER.findall(parts[-1]), *((there, word) for word in _WORD.findall(parts[-1]) if word in definitions)}
        pending -= done
    return written_out("\n\n".join(parts))


def _part(source: str, version: str) -> str:
    return source.partition(f"\nnamespace {version}\n")[2].partition(f"\nend {version}\n")[0]


@lru_cache(maxsize=64)
def read(statement: LeanStatement, space: str) -> Stated:
    text = text_of(statement, space)
    parameters: dict[str, str] = {}
    found: dict[str, list[Node]] = {"Allowed": [], "Limits": []}
    unread, maps = [], []
    for m in _DEFINITION.finditer(text):
        parameters = dict(_BINDER.findall(m[3]))
        # The first lines of ``Allowed`` are about the model, and a long one refers to its parts.
        for line in m[4].rstrip("\n").split("\n"):
            condition = line.strip().removesuffix(" ∧")
            if any(word in condition for word in MAPS):
                try:
                    maps += _maps(parameters, _nested(condition), ())
                except (Unreadable, ValueError, IndexError):
                    maps.append(MapAt(parameters, 0, condition))  # no input can say where this is
            if condition.startswith("("):
                try:
                    whole = _nested(condition)
                    nodes, all_ = _parts(parameters, whole)
                except (Unreadable, ValueError, IndexError):
                    nodes, all_ = [], False
                found[m[1]] += nodes
                if not all_:
                    unread.append(condition)
    said = "".join(m[1] for m in _AFTERWARDS.finditer(text))
    # A value that is read from memory comes with the condition that it is there. ``same'`` needs one too.
    about = re.search(r"initialized'|exact'|plain'|\.isSet", said) and not re.search(r"\.isSome|same'", said)
    return Stated(parameters, tuple(found["Allowed"]), tuple(found["Limits"]), tuple(unread), bool(about),
                  tuple({repr((one.size, one.place, one.inside)): one for one in maps}.values()),
                  frozenset(_PLACE.findall(text)))


def _maps(parameters: Mapping[str, str], row: list, inside: tuple[tuple[str, Any], ...]) -> Iterator[MapAt]:
    """The maps in a term, with every index that is known where each of them stands."""
    if row and row[0] == "∀":  # ∀ i'' : Nat, i'' < Int.toNat (…) → …
        then = row.index("→")
        count = row[6:then]
        yield from _maps(parameters, count, inside)
        inside, row = (*inside, (row[1], count[1:] if count[0] == "Int.toNat" else count)), row[then + 1:]
    for n, token in enumerate(row):
        if isinstance(token, list):
            yield from _maps(parameters, token, inside)
        elif token == "fun":  # total' 4 fun i'' => …, or the entries of a chain
            count = [row[n - 1]] if n > 1 and row[n - 2] == "total'" else None
            yield from _maps(parameters, row[n + 3:], (*inside, (row[n + 1], count)))
            return
        elif token in MAPS:
            size, place = row[n + 2:n + 4]
            yield MapAt(parameters, int(size), place, inside)


def _parts(parameters: Mapping[str, str], row: list) -> tuple[list[Node], bool]:
    """A condition, or else those of its parts that can be read. Also says whether that is all of it."""
    try:
        return [_condition(parameters, row)], True
    except (Unreadable, ValueError, IndexError):
        pieces = {repr(piece): piece for piece in _pieces(row)}
    found = []
    for piece in pieces.values() if len(pieces) > 1 else ():
        try:
            found.append(_condition(parameters, [piece]))
        except (Unreadable, ValueError, IndexError):
            pass
    return found, len(found) == len(pieces)


def _pieces(row: Any) -> list:
    """The conditions that a term joins. Each keeps what the term says before it, such as ``∀ i'' …`` or ``A →``."""
    row = _bare(row)
    if isinstance(row, str):
        return [row]
    if "→" in row:
        then = row.index("→") + 1
        return [[*row[:then], piece] for piece in _pieces(row[then:])]
    if "∧" in row and "∨" not in row:
        return [piece for part in _split(row, ("∧",)) for piece in _pieces(part)]
    return [row]


def _condition(parameters: Mapping[str, str], row: list) -> Node:
    for first in (None, *FIRST_INDEXES):
        try:
            return _Reader(parameters, first).read(row, {})
        except _TooLong:
            pass
    raise Unreadable("too many terms")


def _nested(text: str) -> list:
    stack: list[list] = [[]]
    for token in _TOKEN.findall(text):
        if token == "(":
            stack.append([])
        elif token == ")":
            done = stack.pop()
            stack[-1].append(done)
        else:
            stack[-1].append(token)
    if len(stack) != 1:
        raise Unreadable(text)
    return stack[0]


def _bare(row: Any) -> Any:
    """A term without the parentheses around it and without the type that is written after it."""
    while isinstance(row, list):
        if row[0] != "∀" and ":" in row:
            row = row[:row.index(":")]
        if len(row) > 1:
            break
        row = row[0]
    return row


def _split(row: list, signs: tuple[str, ...]) -> Iterator[list]:
    part: list = []
    for token in row:
        if isinstance(token, str) and token in signs:
            yield part
            part = []
        else:
            part.append(token)
    yield part


class Entries:
    """What a statement says about each entry of a chain, by where it starts, or for each index below a count. Only
    the input says how many there are, so each is read when the input has one there."""

    def __init__(self, parameters: Mapping[str, str], first: int | None, known: Mapping[str, int], *rows: list) -> None:
        self.parameters, self.first, self.known, self.rows = parameters, first, known, rows
        self.at = lru_cache(maxsize=1024)(self._at)

    def _at(self, start: int) -> tuple[Node, ...]:
        return tuple(self.body(start, *row) for row in self.rows)

    def body(self, start: int, fun: str, name: str, _: str, *body: Any) -> Node:  # fun i'' => …
        if fun != "fun":
            raise Unreadable(fun)
        if body == ("true",):
            return Node("∧")
        body = body[1:] if body[0] == "decide" else body
        return _Reader(self.parameters, self.first).read(list(body), {**self.known, name: start})


class _Reader:
    def __init__(self, parameters: Mapping[str, str], first: int | None = None) -> None:
        self.parameters, self.first, self.terms = parameters, first, 0

    def read(self, row: Any, known: Mapping[str, int]) -> Node:
        """``known`` has the value of each index that the term is inside of."""
        row = _bare(row)
        self.terms += 1
        if self.terms > MOST_TERMS:
            raise _TooLong
        if isinstance(row, str):
            return self.atom(row, known)
        if row[0] == "∀":  # ∀ i'' : Nat, i'' < 4 → …, or i'' < Int.toNat (…) → …
            then = row.index("→")
            _, name, _, _, _, sign, first, *count = row[:then]
            body = row[then + 1:]
            if sign != "<" or count and first != "Int.toNat":
                raise Unreadable(str(row))
            if count:
                entries = Entries(self.parameters, self.first, known, ["fun", name, "=>", *body])
                return Node("each", (self.read(count, known), *entries.at(0)), entries)
            return Node("∧", tuple(self.read(body, {**known, name: k}) for k in range(int(first))[:self.first]))
        if row[0] == "if":
            then, other = row.index("then"), row.index("else")
            if row[other + 1:] != ["0"]:
                raise Unreadable(str(row))
            return Node("choice", (self.read(row[1:then], known), self.read(row[then + 1:other], known)))
        if row[0] == "total'":  # total' 4 fun i'' => …
            _, count, _, name, _, *body = row
            return Node("total", tuple(self.read(body, {**known, name: k}) for k in range(int(count))))
        for signs in _INFIX:
            at = next((i for i, t in enumerate(row) if i and isinstance(t, str) and t in signs), None)
            if at is None:
                continue
            if signs[0] in ("∧", "∨"):
                return Node(signs[0], tuple(self.read(part, known) for part in _split(row, signs)))
            if any(isinstance(t, str) and t in signs for t in row[at + 1:]):
                raise Unreadable(str(row))  # it is not clear which of the signs comes first
            left, right = row[:at], row[at + 1:]
            if right == ["true"] and row[at] == "=":
                node = self.read(left, known)
                return Node("true", (node,)) if node.op == "name" else node
            return Node(row[at], (self.read(left, known), self.read(right, known)))
        return self.applied(row, known)

    def applied(self, row: list, known: Mapping[str, int]) -> Node:
        head, rest = row[0], [t for t in row[1:] if t != "mem'"]
        if head == "¬":
            return Node("¬", (self.read(rest, known),))
        if head == "-":
            return Node("-", (Node("number", value=0), self.read(rest, known)))
        if head == f"{POINTER}.loc" and rest[1:] == ["0"] and rest[0][0] == ".glob" and rest[0][1] != f'"{ERRNO}"':
            return Node("variable", value=rest[0][1].strip('"'))
        if head == f"{POINTER}.loc" and rest[1:] == ["0"] and rest[0][0] == ".code":
            return Node("function", value=rest[0][1].strip('"'))
        if isinstance(head, str) and len(rest) == 2:  # at.int 4 2
            name, _, what = head.rpartition(".")
            if what in MEMBERS and name in self.parameters:
                return Node(MEMBERS[what], value=(name, int(rest[0]), int(rest[1])))
        if rest[0] == ".isSome" and len(rest) == 1:
            return Node("some", (self.read(head, known),))
        if rest[0] == ".getD" and len(rest) == 2:
            return Node("get", (self.read(head, known),))
        if head == "BitVec.toNat" and len(rest) == 1:
            return self.read(rest[0], known)
        if head == "BitVec.toInt" and len(rest) == 1:
            inner = rest[0]
            if isinstance(inner, list) and inner[0] == "BitVec.ofNat" and len(inner) == 3:
                return Node("signed", (self.read(inner[2], known),), int(inner[1]))
            if isinstance(inner, list) and (member := self.read(inner, known)).op == "get" and member.args[0].op == "member":
                return Node("signed", (member,), 8 * member.args[0].value[2])
            if not isinstance(inner, str) or inner not in self.parameters:
                raise Unreadable(str(row))
            return Node("signed", (self.read(inner, known),), int(self.parameters[inner].removeprefix("BitVec ")))
        if isinstance(head, str) and head[:-1] in CHAINS and len(rest) == 4:
            entries = Entries(self.parameters, self.first, known, rest[2], rest[3])
            return Node(head[:-1], (self.read(rest[0], known), self.read(rest[1], known), *entries.at(0)), entries)
        if head in MAPS and len(rest) == (2 if head == MAPS[0] else 3):  # CxxMaps.entry mem' 16 p i
            return Node(head.rpartition(".")[2], tuple(self.read(t, known) for t in rest[1:]), int(rest[0]))
        if head == TEXT and len(rest) == 1:
            return Node("text", (self.read(rest[0], known),))
        if head == "inVariable'" and len(rest) == 3:  # inVariable' mem' p "name" 256
            return Node("inVariable", (self.read(rest[0], known),), rest[1].strip('"'))
        if isinstance(head, str) and HELPERS.get(head) == len(rest):
            return Node(RENAMED.get(head, head[:-1]), tuple(self.read(t, known) for t in rest))
        raise Unreadable(str(row))

    def atom(self, text: str, known: Mapping[str, int]) -> Node:
        if text in known:
            return Node("number", value=known[text])
        if text in self.parameters:
            return Node("name", value=text)
        if re.fullmatch(r"-?\d+", text):
            return Node("number", value=int(text))
        if text in (".null", "CxxModel.Ptr.null"):
            return Node("null")
        if text in KINDS:
            return Node("kind", value=KINDS[text])
        raise Unreadable(text)
