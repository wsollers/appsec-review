"""Limits inside one array or block that no model checks.

A model reports an access that leaves the whole array, block or object. A finding can mean a smaller limit,
and then a proof that nothing goes wrong does not answer it:

- One element of an array of structs or arrays. A write that runs from one row into the next stays in the
  array. The generator lists those places in ``ModelFunction.unchecked_elements``.
- The part of an array that is in use: the bytes that were received, the entries that were counted, the ``size()``
  of a vector, or the piece that an allocator of the program handed out. The rest is allocated, so the model reports
  nothing there. The generator lists in ``ModelFunction.unchecked_use`` where the code uses memory that can have
  such a rest. Behind a pointer parameter there is none if the contract promises exactly as many bytes as another
  parameter says.

Every claim about an access outside an array counts, whatever it says. "Past the end of the heap block" can mean a
piece of the block, and the words give no way to tell. A property that states the limit itself, such as a
postcondition, could still answer a claim about the part in use, but the rules for a finding rarely allow one for a
wrong access.
"""
from __future__ import annotations

import re
from collections.abc import Collection, Iterator
from typing import TYPE_CHECKING

from .blind_spots import rule_of, words_of
from .claims import Claim
from .container_ends import called_directly, without_arguments
from .expressions import Term, parameters_of, reads_memory, show
from .member_bounds import OF_A_NUMBER, ORDER, RANGES, moved_from, places_of, said_by
from .model import ModelFunction, ModelManifest, ModelParameter
from .stored_ties import plain
from .vocabulary import LimitAccess, ModelErrorKind

if TYPE_CHECKING:
    from .render import Question

# Words for code that can read or that can write. They only keep a rule from excluding the other access.
_EITHER = (r"\baccess\w*|\bcop(?:y|ies|ied|ying)\w*|\bw?mem\w*(?:cpy|move|copy)\w*|\b(?:str|stp|wcs|lstr)\w*(?:cpy|cat|dup)\w*|\bconcat\w*"
           r"|\bmov(?:e|es|ed|ing)\b|\bswap\w*|\bshift\w*|\b(?:de)?serial\w*|\b(?:en|de)cod\w*|\b(?:un)?pack(?:s|ed|ing)?\b"
           r"|\bde?compress\w*|\b\w*printf\b")
_READS = re.compile(_EITHER + (
    r"|\b(?:over-?)?read\w*|\bdisclos\w*|\bleak\w*|\bexpos\w*|\bload\w*|\bfetch\w*|\bprint\w*|\bsen[dt]\w*|\btransmi\w*|\boutput\w*"
    r"|\bdisplay\w*|\blog(?:s|ged|ging)?\b|\bsource\w*|\bcompar\w*|\bmem\w*(?:cmp|chr|mem)\b|\bstr\w*(?:cmp|chr|str|len)\b|\bcheck-?sum\w*"
    r"|\bhash\w*|\bcrc\w*|\bsum(?:s|med|ming)?\b|\bscan\w*|\bsearch\w*|\blook\w*|\biterat\w*|\btravers\w*|\bdereferenc\w*"
    r"|\binspect\w*|\breturn\w*|\bpars(?:e|es|ed|ing)\b"), re.I)
_WRITES = re.compile(_EITHER + (
    r"|\bwr(?:ite|ote|itten|iting)\w*|\bover-?wr\w*|\bover-?(?:flow|r[ua]n)\w*|\bmem\w*set\b|\bbzero\b|\bcorrupt\w*|\bsmash\w*|\bclobber\w*"
    r"|\bstor(?:e|es|ed|ing)\b|\bsav(?:e|es|ed|ing)\b|\bappend\w*|\bset(?:s|ting)?\b|\bassign\w*|\bmodif\w*|\bupdat\w*|\bchang\w*"
    r"|\breplac\w*|\bfill\w*|\bclear\w*|\bzero(?:s|es|ed|ing)?\b|\breset\w*|\binitiali[sz]\w*|\binsert\w*|\bput(?:s|ting)?\b|\bplac\w*"
    r"|\badd(?:s|ed|ing)?\b|\bpush\w*|\b(?:in|de)crement\w*|\brecv\w*|\bdestination\w*|\bterminat\w*|\bpatch\w*"), re.I)
# CWE-120 is about copies, which also read.
_READ_RULES = frozenset({"CWE-125", "CWE-126", "CWE-127"})
_WRITE_RULES = frozenset({"CWE-121", "CWE-122", "CWE-123", "CWE-124", "CWE-787"})

# Functions that lead to an element or to the characters without a look at ``size()``. The models of
# ``std::string`` check the index themselves.
_CONTAINER = re.compile(r"std::(?:\w+::)*(vector|deque|span|bitset|valarray|basic_string_view|basic_string)::([^:]+)")
_HANDS_OUT = frozenset({
    "operator[]", "front", "back", "data", "c_str", "begin", "end", "cbegin", "cend", "rbegin", "rend", "crbegin", "crend",
    "pop_back", "remove_prefix", "remove_suffix", "first", "last", "subspan"})
# The same from outside the class, such as ``std::data(v)``.
_FREE = re.compile(r"std::(?:ranges::\w+::_)?(C?R?(?:Begin|End|Data)|c?r?(?:begin|end)|data)(?:::operator\(\))?")
_TO_ONE = re.compile(r"[\w: ]+&{1,2}")
_TO_VALUE = re.compile(r"(?:const )?(?:[\w: ]+ \()?([\w: ]+?|.*\*)\)? ?\*(?: const)?")
_SIZES = {name: size for size, names in {
    1: ("bool", "char", "signed char", "unsigned char"), 2: ("short", "unsigned short"), 4: ("int", "unsigned int", "float"),
    8: ("long", "unsigned long", "long long", "unsigned long long", "double")}.items() for name in names}
_LENGTH_WORDS = frozenset({
    "n", "sz", "cnt", "num", "number", "used", "avail", "available", "fill", "filled", "limit", "max", "min", "cap", "capacity", "end"})
_LENGTH_ENDS = ("len", "length", "size", "count", "bytes")
# Words for how much fits. What is there can be less.
_ROOM_WORDS = frozenset({"cap", "capacity", "room", "space", "limit"})
_ROOM_STARTS = ("max", "buf", "alloc", "avail", "reserv")
_REST = "The model reports nothing when an access only reaches bytes that are there but not in use."


def open_elements(function: ModelFunction) -> str | None:
    """Where the model does not notice that an access runs from one element of an array into the next."""
    rows = function.unchecked_elements
    if rows is None:
        return (f"Nobody checked where the model of {function.qualified_name}, or of what it calls, does not notice that an "
                "access runs from one element of an array into the next.")
    return (f"The model reports nothing when an access at {places_of(rows)} runs from one element of an array into the next."
            if rows else None)


def beyond_use(question: Question, claim: Claim, manifest: ModelManifest, derived_failure: str | None = None,
               kinds: Collection[ModelErrorKind] = ()) -> tuple[str, ...]:
    """Why an access behind the part in use could be there although the model reports none, for a claim about an access.

    ``kinds`` are the faults that someone read in the claim.
    """
    return unused_parts(question, manifest, _side(claim, OF_A_NUMBER.sub(" ", words_of(claim, derived_failure)), kinds))


def unused_parts(question: Question, manifest: ModelManifest, other: LimitAccess | None = None) -> tuple[str, ...]:
    """Where memory that the function uses can be there without being in use. ``other`` is an access that does not count."""
    return tuple(dict.fromkeys((*_listed(question.function, other), *_behind_parameters(question, other),
                                *_of_containers(question.function, manifest))))


def _side(claim: Claim, text: str, kinds: Collection[ModelErrorKind]) -> LimitAccess | None:
    """The access that no part of the claim is about.

    Only a rule can exclude one. Words and the faults that someone read in the claim can only keep it from doing so: "the
    size is not checked after reading the header" does not say whether a read or a write goes out of bounds.
    """
    rules = {row for row in (rule_of(claim), claim.cwe) if row is not None}
    for named, other, words, fault in (
            (_READ_RULES, LimitAccess.WRITE, _WRITES, ModelErrorKind.OUT_OF_BOUNDS_WRITE),
            (_WRITE_RULES, LimitAccess.READ, _READS, ModelErrorKind.OUT_OF_BOUNDS_READ)):
        if rules and rules <= named:
            return other if fault not in kinds and words.search(text) is None else None
    return None


def _listed(function: ModelFunction, other: LimitAccess | None) -> Iterator[str]:
    rows = function.unchecked_use
    if rows is None:
        yield (f"Nobody checked where {function.qualified_name}, or what it calls, uses an array or block of which only a part "
               f"can be in use. {_REST}")
    elif left := [row for row in rows if row.access is not other]:
        yield f"Only a part of the array or block that is used at {places_of(left)} can be in use. {_REST}"


def _of_containers(function: ModelFunction, manifest: ModelManifest) -> Iterator[str]:
    """The functions of a container that the code calls itself. What the library does inside is not meant."""
    called = called_directly(function, manifest)
    kinds = filter(None, map(_CONTAINER.fullmatch, called))
    found = {f"std::{kind[1].removeprefix('basic_')}::{kind[2]}" for kind in kinds
             if kind[2] in _HANDS_OUT and (kind[1], kind[2]) != ("basic_string", "operator[]")}
    found |= {f"std::{free[1].lower()}" for free in filter(None, map(_FREE.fullmatch, called))}
    if found:
        yield (f"The code uses {', '.join(sorted(found))}, which do not check the size. The memory of such an object can be "
               f"larger than its size(). {_REST}")


def _behind_parameters(question: Question, other: LimitAccess | None) -> Iterator[str]:
    """What the contract says about memory behind a parameter that can be more than the part in use."""
    rows = [(plain(leaf), holds) for term in question.allowed for leaf, holds in said_by(term)]
    pointers = {row.name: row for row in question.inputs if row.name != "this_" and not row.source_type.startswith("address of ")}
    promised = [(row, item, at) for leaf, holds in rows if holds for item in leaf.walk() if item.op == "fact" and item.name in RANGES
                for start, at in (moved_from(item.args[0]),) if start.op == "parameter" and (row := pointers.get(start.name))]
    filled = {(row.name, show(item.args[1])) for row, item, at in promised if at == 0 and item.name in ("initialized", "plain")}
    lengths: dict[str, str] = {}
    rooms: set[str] = set()
    for row, item, at in promised:
        names = _counted_by(item.args[1])
        # ``writable`` says how much fits. That is the limit of a write, but what is read there can be less.
        fits = item.name == "writable" and (row.name, show(item.args[1])) not in filled
        if names is not None and at == 0 and (other is LimitAccess.READ if fits else not any(map(_is_room, names))):
            lengths.update(dict.fromkeys(names, row.name))
        elif not _is_one_object(question.function, row, at, item.args[1]):
            rooms.update(names or ())
            yield f"The contract promises {show(item)}, which can be more than the part in use. {_REST}"
    for name, pointer in lengths.items():
        for leaf, holds in rows:
            if _is_above_another(name, leaf, holds):
                yield (f"The contract promises as many bytes at {pointer} as {name} says, and also says {show(leaf)}. So the part "
                       f"in use can be smaller. {_REST}")
    if promised:
        for row in question.inputs:
            if row.lean_type.startswith("BitVec") and row.name not in {*lengths, *rooms} and _is_length(row.name):
                yield (f"The parameter {row.name} can be the length of the part in use, but the contract promises no memory of "
                       f"that size. {_REST}")


def _counted_by(size: Term) -> tuple[str, ...] | None:
    """The parameter that says the size, () if two pointers do, or None if nothing says that all of it is in use."""
    if size.op == "*" and "number" in (size.args[0].op, size.args[1].op):
        size = size.args[1] if size.args[0].op == "number" else size.args[0]
    if size.op in ("signed", "unsigned"):
        size = size.args[0]
    if size.op == "parameter":
        return (size.name,)
    return () if size.name == "distance" and all(row.op == "parameter" for row in size.args) else None


def _is_one_object(function: ModelFunction, row: ModelParameter, at: int | None, size: Term) -> bool:
    """Whether the bytes are those of one object. The generator lists the use of the arrays in it."""
    if at is None or at < 0 or size.low is None or size.low != size.high:
        return False
    pointer = _TO_VALUE.fullmatch(row.source_type)
    if pointer is not None and at == 0 and size.low == (8 if pointer[1].endswith("*") else _SIZES.get(pointer[1])):
        return True
    return _TO_ONE.fullmatch(without_arguments(row.source_type)) is not None or any(
        own.parameter == row.name and own.size >= at + size.low for own in function.own_objects)


def _is_above_another(name: str, leaf: Term, holds: bool) -> bool:
    """Whether a condition puts another number, which is not fixed, below the parameter or next to it."""
    if leaf.op == "=":
        sides = [leaf.args, leaf.args[::-1]] if holds else []
    elif leaf.op in ORDER:
        sides = [leaf.args if (leaf.op in ("≤", "<")) is holds else leaf.args[::-1]]
    else:
        return False
    return any(name in parameters_of(high) and (reads_memory(low) or parameters_of(low) - {name}) for low, high in sides)


def _is_length(name: str) -> bool:
    return any(word in _LENGTH_WORDS or word.endswith(_LENGTH_ENDS) for word in _words_in(name))


def _is_room(name: str) -> bool:
    return any(word in _ROOM_WORDS or word.startswith(_ROOM_STARTS) for word in _words_in(name))


def _words_in(name: str) -> list[str]:
    return [word.lower() for word in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+", name)]
