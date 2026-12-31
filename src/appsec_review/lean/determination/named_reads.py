"""Names for what a long condition reads from memory more than once.

A condition says of everything it reads that it is there, and does so again wherever the value is used. In a contract
about an object with many members, most of the text can be the same few reads. ``let`` gives such a term a name and
changes nothing else, so for Lean and for a proof the condition stays the same.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterator
import re

_READS = ("(pointer' ", "(number' ")
_WITH_INDEXES = (*_READS, "(distance' ", "(CxxMaps.entry ")
_PARENTHESIS = re.compile(r'"[^"]*"|[()]')
_OUTSIDE = re.compile(r'"[^"]*"|[()]|→ ')
_INDEX = re.compile(r"\w+''")
_BINDER = re.compile(r"∀ (\w+'') : Nat, \1 < |fun (?:\((\w+'') : Nat\)|(\w+'')) => ")
_NAMED = re.compile(r"let (read[0-9]+') := ([^;]*);\s+")


def with_names(condition: str, indexed: bool = False) -> str:
    """The same condition in Lean with a name for each repeated read, or unchanged if that is not shorter.

    A read that uses an index, as in ``i''``, has a meaning only where that index is. With ``indexed`` it gets its name
    there, and otherwise none. Distances and entries of a map then get names too.
    """
    return condition if ";" in condition else _named(condition, frozenset(), 0, indexed)


def written_out(text: str) -> str:
    """A text with each condition in it as ``with_names`` was given it."""
    # What starts last has no other names inside it. Names around it stay in what it is replaced with.
    while (start := text.rfind("(let read")) >= 0:
        named = next(row for row in _parts(text[start:]) if row.startswith("(let read"))
        condition = _NAMED.sub("", named)[1:-1]
        for name, term in reversed(_NAMED.findall(named)):
            condition = condition.replace(name, f"({term})")
        text = text[:start] + condition + text[start + len(named):]
    return text


def _named(text: str, known: frozenset[str], taken: int, indexed: bool) -> str:
    """A condition, or the part of one in which the indexes ``known`` have a meaning, with ``taken`` names around it."""
    names: list[str] = []
    short = text
    while found := _repeated(short, known, _WITH_INDEXES if indexed else _READS):
        names.append(f"let read{taken + len(names) + 1}' := {found[1:-1]};\n   ")
        short = short.replace(found, f"read{taken + len(names)}'")
    if len(short) + sum(map(len, names)) + 2 >= len(text):
        short, names = text, []
    if indexed:
        done, at = "", 0
        while binder := _BINDER.search(short, at):
            start, end = _body(short, binder)
            index = next(row for row in binder.groups() if row)
            done += short[at:start] + _named(short[start:end], known | {index}, taken + len(names), indexed)
            at = end
        short = done + short[at:]
    return f"({''.join(names)}{short})" if names else short


def _body(text: str, binder: re.Match[str]) -> tuple[int, int]:
    """Where the part starts and ends in which the index of ``binder`` has a meaning, without the number it stays below."""
    start = 0 if binder[1] else binder.end()
    depth = 0
    for found in _OUTSIDE.finditer(text, binder.end()):
        if depth == 0 and found[0] == ")":
            return start, found.start()
        if depth == 0 and found[0] == "→ ":
            start = start or found.end()
        depth += {"(": 1, ")": -1}.get(found[0], 0)
    raise ValueError(f"nothing ends the part that starts with {binder[0]}")


def _repeated(text: str, known: frozenset[str], reads: tuple[str, ...]) -> str | None:
    """The shortest read that is there twice, so that a longer one is named with the name of what it contains."""
    counts = Counter(row for row in _parts(text) if row.startswith(reads) and known.issuperset(_INDEX.findall(row)))
    return min((row for row, count in counts.items() if count > 1), key=lambda row: (len(row), row), default=None)


def _parts(text: str) -> Iterator[str]:
    """Everything in parentheses, with them."""
    starts: list[int] = []
    for found in _PARENTHESIS.finditer(text):
        if found[0] == "(":
            starts.append(found.start())
        elif found[0] == ")":
            yield text[starts.pop():found.end()]
