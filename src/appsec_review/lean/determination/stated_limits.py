"""Limits inside one array or block that no model checks.

A model reports an access that leaves the whole array, block or object. A finding can mean a smaller limit,
and then a proof that nothing goes wrong does not answer it:

- One element of an array of structs or arrays. A write that runs from one row into the next stays in the
  array. The generator lists those places in ``ModelFunction.unchecked_elements``.
- The part of an array that is in use: the bytes that were received, the entries that were counted, or the
  ``size()`` of a vector. The rest is allocated, so the model reports nothing there. The generator lists in
  ``ModelFunction.unchecked_use`` where the code uses memory that can have such a rest. Behind a pointer
  parameter there is none if the contract promises exactly as many bytes as another parameter says.

What a claim means is decided by its words, and unclear words count as the smaller limit. A property that
states the limit itself, such as a postcondition, can still answer a claim about the part in use.
"""
from __future__ import annotations

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING

from .blind_spots import rule_of, words_of
from .claims import Claim
from .expressions import Term, parameters_of, reads_memory, show
from .member_bounds import OF_A_NUMBER, ORDER, RANGES, moved_from, places_of, said_by
from .model import ModelFunction, ModelManifest, ModelParameter
from .stored_ties import plain
from .vocabulary import LimitAccess

if TYPE_CHECKING:
    from .render import Question

_DET = r"(?:(?:the|its|a|an|this|that|any|each|every|one|single|own|\w+'s) )*"
_OUT = (r"(?:past|beyond|outside|behind|exceed\w*|leav(?:e|es|ing)|after (?:the )?(?:end|last)"
        r"|over[- ]?(?:flow|r[ua]n|read|writ)\w*|overwr\w*|(?:more|longer|larger|greater|bigger|higher) than)")
_LIMIT = r"(?:(?:the |its )?(?:end|bounds?|limits?|boundar\w+|sizes?|lengths?|extent|capacity|storage|memory) of )?"
_ONE = r"(?:row|entry|element|slot|record|item|cell|column)"
_NOT_ONE = r"(?!(?:of|last|final|number|count|end|heap|stack|global|\w+s)\b)"

# The limit is one element, whatever else the claim says.
_ELEMENT = re.compile("|".join((
    rf"\b(?:next|following|neighbou?ring|adjacent|other|another|previous|subsequent|wrong|different) (?:{_NOT_ONE}\w+ ){{0,2}}"
    r"(?:elements?|entr(?:y|ies)|rows?|slots?|records?|items?|cells?|columns?|structs?|structures?|objects?)\b",
    rf"\b{_OUT} (?:of )?{_LIMIT}{_DET}(?:{_NOT_ONE}[\w-]+ ){{0,3}}{_ONE}\b",
    rf"\binto (?:{_NOT_ONE}[\w-]+ ){{0,3}}{_ONE}\b",
    r"\b(?:row|column|cell|slot|entry|element|item)(?:'s)? (?:bounds?|boundar\w+|limits?|end)\b")), re.I)
# The limit is the outermost thing. An array or a buffer alone could be one inside an element, or a part in use.
_WHOLE_THING = (
    r"(?:(?:whole|entire|full|complete|outer) (?:\w+ )?(?:arrays?|buffers?|objects?|structs?|structures?|tables?|allocations?"
    r"|blocks?|variables?|memory|vectors?)|allocations?|allocated (?:memory|blocks?|region|storage)|(?:global|static|local|stack)"
    r" (?:variables?|objects?)|heap (?:blocks?|chunks?|allocations?|objects?)|stack frame"
    r"|arrays? of (?:\w+ )?(?:structs|structures|rows|records)|last (?:row|record|struct))")
_WHOLE = re.compile(
    rf"\b{_OUT} (?:of )?{_LIMIT}{_DET}(?:(?!(?:of|in|inside|within|when|if|while|because)\b)[\w-]+ ){{0,2}}{_WHOLE_THING}\b"
    r"|\b(?:adjacent|neighbou?ring) heap (?:memory|blocks?|chunks?|allocations?)\b"
    rf"|\b(?:overwr\w*|corrupt\w*|smash\w*|clobber\w*|replac\w*) {_DET}(?:saved )?(?:return address|registers|heap metadata)\b", re.I)

_THING = (r"(?:packets?|datagrams?|messages?|payloads?|chunks?|frames?|records?|inputs?|requests?|responses?|repl(?:y|ies)|strings?"
          r"|texts?|lines?|tokens?|bod(?:y|ies)|headers?|views?|spans?|vectors?|containers?|lists?|deques?|queues?|sequences?)")
_IN_USE = (r"(?:(?:received|valid|used|filled|populated|occupied|active|live|declared|initiali[sz]ed|written|actual|current|logical"
           r"|remaining|available|copied|parsed|stored|claimed|advertised|sent) (?:\w+ ){0,2}(?:data|bytes?|lengths?|sizes?|entries"
           r"|elements?|items?|records?|part|portion|area|region|range|contents?|counts?)|data|counts?|number of|(?:size|length|count)\(\))")
# The limit is what is in use, even if the claim also names the array.
_USED = re.compile("|".join((
    rf"\b{_OUT} (?:of )?{_LIMIT}{_DET}(?:[\w-]+ ){{0,3}}(?:{_THING}\b|{_IN_USE})",
    r"\bthan (?:[\w-]+ ){0,4}(?:received|sent|read|available|remaining|present|left|used|filled|stored|held|contained|valid|counted)\b",
    rf"\b(?:short(?:er)?|truncated|small(?:er)?|incomplete|empty|runt|undersized|tiny) (?:[\w-]+ ){{0,3}}{_THING}\b",
    rf"\b{_THING} (?:[\w-]+ ){{0,5}}(?:shorter|smaller|less|fewer) than\b",
    r"\b(?:unused|stale|populated|uncounted|pop_back|reserved?|resized?|erased?|iterators?)\b",
    r"\b(?:size|empty|back|front|clear|length|count)\(\)")), re.I)
_NAMES_LENGTH = re.compile(r"\b\w*(?:length|size|count|capacity)s?\b|\bnumber of\b|\blen\b|\bcap\b|\blimits?\b", re.I)
_OF_THE_WHOLE = re.compile(
    r"\bsizeof\b|\bsize_t\b|\b(?:array|buffer|allocation|object|struct)(?:'s)? size\b|\bfixed[- ]size\b"
    rf"|\bsize of {_DET}(?:[\w-]+ ){{0,2}}(?:arrays?|buffers?|allocations?|objects?|structs?|destination|dst)\b", re.I)
_LENGTH_RULES = frozenset({"CWE-130", "CWE-240", "CWE-1284"})
# The array or block is named, next to a length that could be the limit or just the value that is too large.
_NAMES_ARRAY = re.compile("|".join((
    rf"\b{_OUT} (?:of )?{_LIMIT}{_DET}(?:[\w-]+ ){{0,3}}(?:buffers?|arrays?|tables?|allocations?|heap|stack|objects?|memory|blocks?"
    r"|variables?|structs?)\b",
    r"\b(?:heap|stack|global)(?:[- ]based)?(?: buffer)?[- ]over(?:flow|r[ua]n|read|writ)\w*",
    r"\bbuffer[- ]over[- ]?(?:flow|r[ua]n|read|writ)\w*|\bsmash\w*|\badjacent (?:\w+ )?memory\b"
    r"|\b(?:heap|stack|memory) corruption\b|\breturn address\b")), re.I)

_READS = re.compile(r"\b(?:over-?)?read\w*|\bdisclos\w*|\bleak\w*", re.I)
_WRITES = re.compile(r"\bwr(?:ite|ote|itten|iting)\w*|\boverwr\w*|\bover(?:flow|r[ua]n)\w*|\bcop(?:y|ies|ied|ying)\b|\bmem(?:cpy|move|set)\b"
                     r"|\bstr\w*(?:cpy|cat)\b|\bcorrupt\w*|\bsmash\w*|\bstor(?:e|es|ed|ing)\b|\bappend\w*", re.I)
_READ_RULES = frozenset({"CWE-125", "CWE-126", "CWE-127"})
_WRITE_RULES = frozenset({"CWE-120", "CWE-121", "CWE-122", "CWE-123", "CWE-124", "CWE-787"})

# Functions that lead to an element or to the characters without a look at ``size()``. The models of
# ``std::string`` check the index themselves.
_CONTAINER = re.compile(r"std::(?:\w+::)*(vector|deque|span|basic_string_view|basic_string)::([^:]+)")
_HANDS_OUT = frozenset({
    "operator[]", "front", "back", "data", "c_str", "begin", "end", "cbegin", "cend", "rbegin", "rend", "crbegin", "crend",
    "pop_back", "remove_prefix", "remove_suffix", "first", "last", "subspan"})
_TO_ONE = re.compile(r"[\w: ]+&{1,2}")
_LIBRARY = re.compile(r"(?:std|__gnu_cxx|__gnu_debug)::")
_LENGTH_WORDS = frozenset({
    "n", "sz", "cnt", "num", "number", "used", "avail", "available", "fill", "filled", "limit", "max", "min", "cap", "capacity", "end"})
_LENGTH_ENDS = ("len", "length", "size", "count", "bytes")
_REST = "The model reports nothing when an access only reaches bytes that are there but not in use."


def leaves_the_whole(claim: Claim, derived_failure: str | None = None) -> bool:
    """Whether the claim clearly says that the whole array, block or object is left, and names no limit inside it.

    Only its own words can say so. The words of an agent, or of a rule, only count for the smaller limit.
    """
    return _WHOLE.search(_own(claim)) is not None and _ELEMENT.search(words_of(claim, derived_failure)) is None


def _own(claim: Claim) -> str:
    return OF_A_NUMBER.sub(" ", f"{claim.title}. {claim.statement}")


def open_elements(function: ModelFunction) -> str | None:
    """Where the model does not notice that an access runs from one element of an array into the next."""
    rows = function.unchecked_elements
    if rows is None:
        return (f"Nobody checked where the model of {function.qualified_name}, or of what it calls, does not notice that an "
                "access runs from one element of an array into the next.")
    return (f"The model reports nothing when an access at {places_of(rows)} runs from one element of an array into the next."
            if rows else None)


def beyond_use(question: Question, claim: Claim, manifest: ModelManifest,
               derived_failure: str | None = None) -> tuple[str, ...]:
    """Why an access behind the part in use could be there although the model reports none, for a claim that could mean one.

    A claim about an access outside an array that names no limit means the end of the array. Only a vector or a
    similar class has another end: there it is ``size()``.
    """
    text = OF_A_NUMBER.sub(" ", words_of(claim, derived_failure))
    if _USED.search(text) is None:
        if leaves_the_whole(claim, derived_failure):
            return ()
        names_length = _NAMES_LENGTH.search(_OF_THE_WHOLE.sub(" ", text)) is not None or not _LENGTH_RULES.isdisjoint(
            (rule_of(claim), claim.cwe))
        if not names_length or _NAMES_ARRAY.search(_own(claim)) is not None:
            return tuple(_of_containers(question.function, manifest))
    return unused_parts(question, manifest, _side(claim, text))


def unused_parts(question: Question, manifest: ModelManifest, other: LimitAccess | None = None) -> tuple[str, ...]:
    """Where memory that the function uses can be there without being in use. ``other`` is an access that does not count."""
    return tuple(dict.fromkeys((*_listed(question.function, other), *_behind_parameters(question, manifest),
                                *_of_containers(question.function, manifest))))


def _side(claim: Claim, text: str) -> LimitAccess | None:
    """The access that no part of the claim is about, if it is clearly only about reading or only about writing."""
    rules = {rule_of(claim), claim.cwe}
    reads = _READS.search(text) is not None or bool(rules & _READ_RULES)
    writes = _WRITES.search(text) is not None or bool(rules & _WRITE_RULES)
    return None if reads is writes else LimitAccess.WRITE if reads else LimitAccess.READ


def _listed(function: ModelFunction, other: LimitAccess | None) -> Iterator[str]:
    rows = function.unchecked_use
    if rows is None:
        yield (f"Nobody checked where {function.qualified_name}, or what it calls, uses an array or block of which only a part "
               f"can be in use. {_REST}")
    elif left := [row for row in rows if row.access is not other]:
        yield f"Only a part of the array or block that is used at {places_of(left)} can be in use. {_REST}"


def _of_containers(function: ModelFunction, manifest: ModelManifest) -> Iterator[str]:
    """The functions of a container that the code calls itself. What the library does inside is not meant."""
    rows = {row.function_id: row for row in manifest.functions}
    found = {}
    for row in manifest.closure(function.function_id):
        if _LIBRARY.match(row.qualified_name) is None:
            for name in (_without_arguments(rows[item].qualified_name) for item in row.callees if item in rows):
                kind = _CONTAINER.fullmatch(name)
                if kind is not None and kind[2] in _HANDS_OUT and (kind[1], kind[2]) != ("basic_string", "operator[]"):
                    found[f"std::{kind[1].removeprefix('basic_')}::{kind[2]}"] = True
    if found:
        yield (f"The code uses {', '.join(sorted(found))}, which do not check the size. The memory of such an object can be "
               f"larger than its size(). {_REST}")


def _without_arguments(name: str) -> str:
    """The name of a function without template arguments."""
    while (shorter := re.sub(r"(?<!operator)(?<!operator<)<[^<>]*>", "", name)) != name:
        name = shorter
    return name.strip()


def _behind_parameters(question: Question, manifest: ModelManifest) -> Iterator[str]:
    """What the contract says about memory behind a parameter that can be more than the part in use."""
    rows = [(plain(leaf), holds) for term in question.allowed for leaf, holds in said_by(term)]
    pointers = {row.name: row for row in question.inputs if row.name != "this_" and not row.source_type.startswith("address of ")}
    promised = [(row, item, at) for leaf, holds in rows if holds for item in leaf.walk() if item.op == "fact" and item.name in RANGES
                for start, at in (moved_from(item.args[0]),) if start.op == "parameter" and (row := pointers.get(start.name))]
    lengths: dict[str, str] = {}
    for row, item, at in promised:
        names = _counted_by(item.args[1])
        if names is not None and at == 0:
            lengths.update(dict.fromkeys(names, row.name))
        elif not _is_one_object(question.function, row, at, item.args[1]):
            yield f"The contract promises {show(item)}, which can be more than the part in use. {_REST}"
    for name, pointer in lengths.items():
        for leaf, holds in rows:
            if _is_above_another(name, leaf, holds):
                yield (f"The contract promises as many bytes at {pointer} as {name} says, and also says {show(leaf)}. So the part "
                       f"in use can be smaller. {_REST}")
    if promised:
        for row in question.inputs:
            if row.lean_type.startswith("BitVec") and row.name not in lengths and _is_length(row.name):
                yield (f"The parameter {row.name} can be the length of the part in use, but the contract promises no memory of "
                       f"that size. {_REST}")


def _counted_by(size: Term) -> tuple[str, ...] | None:
    """The parameter that says the size, () if two pointers do, or None if nothing says that all of it is in use."""
    if size.op == "*" and "number" in (size.args[0].op, size.args[1].op):
        size = size.args[1] if size.args[0].op == "number" else size.args[0]
    if size.op == "unsigned":
        size = size.args[0]
    if size.op == "parameter":
        return (size.name,)
    return () if size.name == "distance" and all(row.op == "parameter" for row in size.args) else None


def _is_one_object(function: ModelFunction, row: ModelParameter, at: int | None, size: Term) -> bool:
    """Whether the bytes are those of one object. The generator lists the use of the arrays in it."""
    if at is None or at < 0 or size.low is None or size.low != size.high:
        return False
    return _TO_ONE.fullmatch(_without_arguments(row.source_type)) is not None or any(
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
    words = [word.lower() for word in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+", name)]
    return any(word in _LENGTH_WORDS or word.endswith(_LENGTH_ENDS) for word in words)