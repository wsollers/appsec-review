"""What a function outside the model did in one call, as part of a comparison case.

A model has no body for such a function, so the native run and the Lean run must be given the same answer:
what the call returned, wrote, created and released. A case lists its answers in call order, after its
arguments::

    <n> { answer }
    answer  <symbol> <shape> <r | t | t:<type> | e>
            <nvalues>   { value }
            <nreads>    { <i|r> <size> place }
            <nwrites>   { place <hex> <nlinks> { <at> value } }
            <nnew>      { <m|n|a|l> <align> <size> <hex> <nlinks> { <at> value } }
            <nreleased> { place }
    value   i <hex> | f <width> <hex> | n | place
    place   a <argument> <offset> | p <buffer> <offset> | o <object> <offset> | d <offset> place

``<shape>`` is ``<arguments>><results>`` with one letter each: ``p``, ``f``, ``d``, or ``b c s i l`` for an
integer of 1, 8, 16, 32 or 64 bits. ``o`` counts the new objects of the whole case. ``d`` is the pointer
stored at a place, plus an offset.
In ``<hex>``, ``??`` is a byte nobody set, and ``**`` one that belongs to the library: it can be copied,
but a case in which the program reads it proves nothing. ``==``, only in a write, is a byte with its old
value. The call may have written that value, so a byte nobody had set then counts as ``**``.
The bytes of a new object can end early. Nobody set the rest.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import TypeVar

T = TypeVar("T")

#: A byte that belongs to the library. ``None`` is a byte nobody set.
OPAQUE = -1
#: In a write: the byte has its old value, whether the call wrote it or not.
KEPT = -2
#: malloc, ``new``, ``new[]``, and memory the library keeps: usable by the program, but not its to release.
OBJECTS = ("m", "n", "a", "l")
RETURNS, THROWS, ENDS = "r", "t", "e"


class AnswerError(ValueError):
    pass


@dataclass(frozen=True)
class At:
    """``offset`` bytes into argument ``a``, buffer ``p`` or new object ``o`` number ``number``."""

    space: str
    number: int
    offset: int = 0

    def words(self) -> list[str]:
        return [self.space, str(self.number), str(self.offset)]


@dataclass(frozen=True)
class Through:
    """``offset`` bytes from where the pointer stored at ``base`` leads."""

    base: At | Through
    offset: int = 0

    def words(self) -> list[str]:
        return ["d", str(self.offset), *self.base.words()]


@dataclass(frozen=True)
class Int:
    value: int

    def words(self) -> list[str]:
        return ["i", f"{self.value:x}"]


@dataclass(frozen=True)
class Float:
    width: int
    bits: int

    def words(self) -> list[str]:
        return ["f", str(self.width), f"{self.bits:x}"]


@dataclass(frozen=True)
class Null:
    def words(self) -> list[str]:
        return ["n"]


Place = At | Through
Pointer = Null | At | Through
Value = Int | Float | Pointer
Data = tuple[int | None, ...]


@dataclass(frozen=True)
class Read:
    """Memory the call needs. ``initialized`` is false where it only has to be readable."""

    place: Place
    size: int
    initialized: bool = True

    def words(self) -> list[str]:
        return ["i" if self.initialized else "r", str(self.size), *self.place.words()]


@dataclass(frozen=True)
class Write:
    place: Place
    data: Data
    links: tuple[tuple[int, Pointer], ...] = ()

    def words(self) -> list[str]:
        return [*self.place.words(), _hex(self.data), *_links(self.links)]


@dataclass(frozen=True)
class New:
    kind: str
    data: Data
    align: int = 16
    links: tuple[tuple[int, Pointer], ...] = ()

    def words(self) -> list[str]:
        n = len(self.data)
        while n and self.data[n - 1] is None:
            n -= 1
        return [self.kind, str(self.align), str(len(self.data)), _hex(self.data[:n]), *_links(self.links)]


@dataclass(frozen=True)
class Answer:
    """``arguments`` and ``results`` are their types, so both sides can tell which call an answer belongs to.
    ``end`` is ``r``, ``e``, or ``t`` with the exception's type after a colon if it is known."""

    symbol: str
    arguments: str = ""
    results: str = ""
    end: str = RETURNS
    values: tuple[Value, ...] = ()
    reads: tuple[Read, ...] = ()
    writes: tuple[Write, ...] = ()
    new: tuple[New, ...] = ()
    released: tuple[Place, ...] = ()

    def words(self) -> list[str]:
        out = [_word(self.symbol), _word(f"{self.arguments}>{self.results}"), _word(self.end)]
        for part in (self.values, self.reads, self.writes, self.new, self.released):
            out.append(str(len(part)))
            for x in part:
                out += x.words()
        return out

    def renumbered(self, buffers: Mapping[int, int]) -> Answer:
        """The same answer after the case's buffers got other numbers."""

        def move(x: T) -> T:
            if isinstance(x, At):
                return replace(x, number=buffers.get(x.number, x.number)) if x.space == "p" else x
            return replace(x, base=move(x.base)) if isinstance(x, Through) else x

        def linked(x: T) -> T:
            return replace(x, links=tuple((at, move(v)) for at, v in x.links))  # type: ignore[attr-defined, type-var]

        return replace(
            self,
            values=tuple(move(v) for v in self.values),
            reads=tuple(replace(r, place=move(r.place)) for r in self.reads),
            writes=tuple(replace(linked(w), place=move(w.place)) for w in self.writes),
            new=tuple(linked(n) for n in self.new),
            released=tuple(move(p) for p in self.released),
        )


def _word(text: str) -> str:
    if not text or len(text.split()) != 1 or text != text.strip():
        raise AnswerError(f"not one word: {text!r}")
    return text


def _hex(data: Data) -> str:
    marks = {None: "??", OPAQUE: "**", KEPT: "=="}
    return "".join(marks[x] if x in marks else f"{x:02x}" for x in data) or "-"


def _links(links: Sequence[tuple[int, Pointer]]) -> list[str]:
    out = [str(len(links))]
    for at, value in links:
        out += [str(at), *value.words()]
    return out


def words(answers: Sequence[Answer]) -> list[str]:
    """The end of a case line. Empty without answers, so that other cases keep their form."""
    return [str(len(answers)), *(w for a in answers for w in a.words())] if answers else []


def read_answers(text: str) -> tuple[Answer, ...]:
    """The answers that ``words`` or the native harness printed."""
    found = iter(text.split())
    out = _many(found, _answer)
    if left := next(found, None):
        raise AnswerError(f"text after the last answer: {left}")
    return out


def _next(found: Iterator[str]) -> str:
    try:
        return next(found)
    except StopIteration:
        raise AnswerError("the answers end early") from None


def _number(found: Iterator[str], base: int = 10) -> int:
    text = _next(found)
    try:
        return int(text, base)
    except ValueError:
        raise AnswerError(f"not a number: {text}") from None


def _count(found: Iterator[str]) -> int:
    n = _number(found)
    if n < 0:
        raise AnswerError(f"a negative count: {n}")
    return n


def _many(found: Iterator[str], one: Callable[[Iterator[str]], T]) -> tuple[T, ...]:
    return tuple(one(found) for _ in range(_count(found)))


def _answer(found: Iterator[str]) -> Answer:
    symbol, shape, end = _next(found), _next(found), _next(found)
    if end not in (RETURNS, THROWS, ENDS) and not end.startswith("t:"):
        raise AnswerError(f"{symbol} neither returns, throws nor ends: {end}")
    return Answer(
        symbol,
        *_shape(shape),
        end,
        _many(found, _value),
        _many(found, _read),
        _many(found, _write),
        _many(found, _new),
        _many(found, _place),
    )


def _shape(text: str) -> tuple[str, str]:
    arguments, mark, results = text.partition(">")
    if not mark or set(arguments + results) - set("pfdbcsil"):
        raise AnswerError(f"not the shape of a call: {text}")
    return arguments, results


def _value(found: Iterator[str]) -> Value:
    kind = _next(found)
    if kind == "i":
        return Int(_number(found, 16))
    if kind == "f":
        return Float(_count(found), _number(found, 16))
    return Null() if kind == "n" else _place(found, kind)


def _pointer(found: Iterator[str]) -> Pointer:
    value = _value(found)
    if isinstance(value, Int | Float):
        raise AnswerError("a link is not a pointer")
    return value


def _place(found: Iterator[str], kind: str | None = None) -> Place:
    kind = kind or _next(found)
    if kind == "d":
        offset = _number(found)
        return Through(_place(found), offset)
    if kind not in ("a", "p", "o"):
        raise AnswerError(f"not a place: {kind}")
    return At(kind, _count(found), _number(found))


def _read(found: Iterator[str]) -> Read:
    kind = _next(found)
    if kind not in ("i", "r"):
        raise AnswerError(f"not a kind of read: {kind}")
    size = _count(found)
    return Read(_place(found), size, kind == "i")


def _bytes(found: Iterator[str]) -> Data:
    text = _next(found)
    if text == "-":
        return ()
    if len(text) % 2:
        raise AnswerError("half a byte")
    pairs = (text[i : i + 2] for i in range(0, len(text), 2))
    marks = {"??": None, "**": OPAQUE, "==": KEPT}
    try:
        return tuple(marks[p] if p in marks else bytes.fromhex(p)[0] for p in pairs)
    except (ValueError, IndexError):
        raise AnswerError(f"not bytes: {text[:80]}") from None


def _linked(found: Iterator[str], size: int) -> tuple[tuple[int, Pointer], ...]:
    links = _many(found, lambda f: (_count(f), _pointer(f)))
    if any(at + 8 > size for at, _ in links):
        raise AnswerError("a link outside its bytes")
    return links


def _write(found: Iterator[str]) -> Write:
    place = _place(found)
    data = _bytes(found)
    return Write(place, data, _linked(found, len(data)))


def _new(found: Iterator[str]) -> New:
    kind, align, size = _next(found), _count(found), _count(found)
    data = _bytes(found)
    if kind not in OBJECTS or len(data) > size or KEPT in data:
        raise AnswerError(f"not a new object: {kind} of {size} bytes with {len(data)}")
    return New(kind, (*data, *[None] * (size - len(data))), align, _linked(found, size))
