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
_PARENTHESIS = re.compile(r'"[^"]*"|[()]')
_NAMED = re.compile(r"let (read[0-9]+') := ([^;]*);\s+")


def with_names(condition: str) -> str:
    """The same condition in Lean with a name for each repeated read, or unchanged if that is not shorter."""
    if ";" in condition:
        return condition
    text = condition
    names: list[str] = []
    while found := _repeated(text):
        names.append(f"let read{len(names) + 1}' := {found[1:-1]};\n   ")
        text = text.replace(found, f"read{len(names)}'")
    short = f"({''.join(names)}{text})"
    return short if len(short) < len(condition) else condition


def written_out(text: str) -> str:
    """A text with each condition in it as ``with_names`` was given it."""
    while (start := text.find("(let read1' := ")) >= 0:
        named = next(row for row in _parts(text[start:]) if row.startswith("(let read1' := "))
        condition = _NAMED.sub("", named)[1:-1]
        for name, term in reversed(_NAMED.findall(named)):
            condition = condition.replace(name, f"({term})")
        text = text[:start] + condition + text[start + len(named):]
    return text


def _repeated(text: str) -> str | None:
    """The shortest read that is there twice, so that a longer one is named with the name of what it contains.

    One that uses an index, as in ``i''``, has a meaning only where that index is.
    """
    counts = Counter(row for row in _parts(text) if row.startswith(_READS) and "''" not in row)
    return min((row for row, count in counts.items() if count > 1), key=lambda row: (len(row), row), default=None)


def _parts(text: str) -> Iterator[str]:
    """Everything in parentheses, with them."""
    starts: list[int] = []
    for found in _PARENTHESIS.finditer(text):
        if found[0] == "(":
            starts.append(found.start())
        elif found[0] == ")":
            yield text[starts.pop():found.end()]
