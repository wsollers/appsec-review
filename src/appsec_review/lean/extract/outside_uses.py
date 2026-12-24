"""What a call out of the model does with the pointers it gets, as far as its description says.

``limits.py`` has to know which bytes around a pointer such a call may use. Without a description these
are all of them. A description names ranges: the memory that has to be there, what is read and what is
changed. A result about a caller is proved for calls that the description covers, so the function is
taken to use these ranges and nothing else. If each of them ends inside the member that its pointer was
formed from, the call leaves no member.

A range that this module cannot measure has an unknown length. A description that it cannot read counts
as none.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from functools import lru_cache
from math import inf

from appsec_review.lean.determination.expressions import ExpressionError, Sort, Term, mentioned_variables, show
from appsec_review.lean.determination.model import ModelVariable
from appsec_review.lean.determination.outside import Outside, Signature

#: The size of a pointer in bytes.
POINTER = 8
#: The facts about memory: for each range the argument with its start, and the one with its size.
#: A size in brackets is a number of bytes. None is for a range that ends wherever its contents say.
RANGES: dict[str, tuple[tuple[int, int | tuple[int] | None], ...]] = {
    **dict.fromkeys(("readable", "writable", "initialized", "plain"), ((0, 1),)),
    "same": ((0, 2), (1, 2)),
    "separate": ((0, 1), (2, 3)),
    **dict.fromkeys(("terminated", "strlen", "lacks"), ((0, None),)),
    **{f"{sign}{bits}": ((0, (bits // 8,)),) for sign in "iu" for bits in (8, 16, 32, 64)},
    "ptr": ((0, (POINTER,)),),
}
#: The facts that say something about an address or a number, and need no byte there.
NO_RANGE = frozenset({
    "aligned", "distance", "different_objects", "dangling", "from_malloc", "from_new", "from_new_array", "from_heap",
    "is_function", "not_in_variable", "in_variable", "finite", "nan", "trunc",
})  # fmt: skip
#: Everything else that a condition is made of. What is inside is looked at on its own.
OTHER = frozenset({
    "∧", "∨", "→", "¬", "=", "≤", "<", "+", "-", "*", "number", "parameter", "signed", "unsigned", "null", "move+", "move-",
    "every", "total", "chained", "index", "passed", "range", "named", "variable",
})  # fmt: skip


@dataclass(frozen=True, slots=True)
class Range:
    """Bytes behind an argument, counted from zero: from ``offset`` on ``constant`` bytes, and for each pair in
    ``lengths`` as many times the value of an argument."""

    argument: int
    offset: int = 0
    constant: float = inf
    lengths: tuple[tuple[int, int], ...] = ()


@dataclass(frozen=True, slots=True)
class Uses:
    ranges: tuple[Range, ...] = ()
    #: Whether a range starts at a pointer that the function finds in memory.
    memory: bool = False
    #: Whether memory can hold a pointer after the call that the description says something about.
    stores: bool = False


#: A function that ends the program changes nothing for the code that called it.
ENDING = Uses()


@lru_cache(maxsize=4096)
def read_uses(statement: str, text: str) -> Uses | None:
    """What the description ``text`` of the function in a generated ``statement`` says, or None if it is no help."""
    # Which variables stay as they are says nothing about bytes behind an argument.
    text = ";".join(row for row in text.split(";") if row.split()[:1] != ["keeps"])
    # A variable that the model does not use counts too, because the call can leave a pointer in it.
    variables = [ModelVariable(name, name, "", 1, False) for name in mentioned_variables(text)]
    try:
        said = Outside.read("external:", Signature.read(statement), (), text, variables)
        if said.unknown:
            return None
        rows = [term for term in (said.covered, *(t for row in said.changes for t in row)) if term is not None]
        found = [row for term in rows for row in _ranges(term)]
        found += [row for start, size, _ in said.changes for row in _range(start, size)]
        after = [] if said.ensures is None else list(said.ensures.walk())
    except ExpressionError:
        return None
    stores = any(row.op == "fact" and (row.name == "ptr" or row.meaning is not None) for row in after)
    stores |= said.elsewhere or any(" ".join(clause.split()) == "changes variables" for clause in text.split(";"))
    # What is in changed memory is open, so it may be a pointer unless the description says that it is not.
    plain = {(show(row.args[0]), show(row.args[1])) for row in after if row.op == "fact" and row.name == "plain"}
    stores |= any(not _less_than_a_pointer(size) and (show(start), show(size)) not in plain for start, size, _ in said.changes)
    return Uses(tuple(dict.fromkeys(row for row in found if row is not None)), None in found, stores)


def _less_than_a_pointer(size: Term) -> bool:
    length = _length(size)
    return length is not None and not length[1] and length[0] < POINTER


def _ranges(term: Term) -> Iterator[Range | None]:
    """Every range that a condition is about, whether the condition says that it is there or not.

    None is for one that starts at a pointer that the function finds in memory. One that starts at a variable of
    the program is left out, because the function gets there without a pointer of the caller.
    """
    if term.op != "fact":
        if term.op not in OTHER:
            raise ExpressionError(f"it is not known what {term.op} is about")
    elif term.name in ("format", "scan"):
        # How much the conversions use is up to the text, so each pointer counts in full.
        for row in term.args:
            if row.op != "range" and row.sort is Sort.POINTER:
                yield from _range(row.args[0] if row.op == "passed" else row, None)
    elif term.meaning is not None or term.name not in RANGES.keys() | NO_RANGE:
        raise ExpressionError(f"it is not known what {term.name} is about")
    else:
        for start, size in RANGES.get(term.name, ()):
            yield from _range(term.args[start], term.args[size] if isinstance(size, int) else size)
    for row in term.args:
        yield from _ranges(row)


def _range(start: Term, size: Term | tuple[int] | None) -> Iterator[Range | None]:
    offset: int | None = 0
    while start.op in ("move+", "move-"):
        sign, (start, step) = 1 if start.op == "move+" else -1, start.args
        offset = None if offset is None or step.op != "number" else offset + sign * step.value
    if start.op in ("null", "variable"):
        return
    if start.op != "parameter":
        yield None
        return
    argument = int(start.name.removeprefix("arg")) - 1
    length = (size[0], ()) if isinstance(size, tuple) else None if size is None else _length(size)
    yield Range(argument) if offset is None or length is None else Range(argument, offset, *length)


def _length(size: Term) -> tuple[int, tuple[tuple[int, int], ...]] | None:
    """A size as a number and multiples of arguments, or None if it is something else."""
    if size.op == "number":
        return (size.value, ()) if size.value >= 0 else None
    if size.op in ("signed", "unsigned") and size.args[0].op == "parameter":
        return 0, ((int(size.args[0].name.removeprefix("arg")) - 1, 1),)
    if size.op not in ("+", "*"):
        return None
    left, right = (_length(row) for row in size.args)
    if left is None or right is None:
        return None
    if size.op == "+":
        return left[0] + right[0], left[1] + right[1]
    if left[1]:
        left, right = right, left
    return None if left[1] else (left[0] * right[0], tuple((n, left[0] * times) for n, times in right[1] if left[0]))
