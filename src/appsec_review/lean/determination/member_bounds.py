"""Accesses that leave an array or a member but stay inside the object around it.

A model reports an access as out of bounds when it leaves the whole object: the block from ``malloc``, the
local or the global variable. It also reports one that leaves a member, but only while it knows that the
pointer was made for this member. Where it lost track, a write into the next member is no error in the
model. So a proof that nothing goes wrong says nothing about a finding of this kind, unless both of these
can be excluded:

- The model lost track itself. The generator lists those places in ``ModelFunction.unchecked_limits``.
- The pointer came from outside the model. Then the proof covers memory in which the object ends right
  after the bytes that the contract promises, and there the same access is an error. This fails when a
  condition ties the pointer to a larger object, as in ``arg2 = arg1 + 16``. Ties between a parameter and
  pointers that are kept in memory do no harm if nothing is reached through those: see ``stored_ties``.
  Neither does a pointer that is ``errno``, or a function that returns the very object it was called on.

Whether a claim is about such an access is decided by its rule and its words. Unclear words count.
``stated_limits`` covers two limits inside one array: the end of an element, and the end of the part in use.
"""
from __future__ import annotations

import re
from collections.abc import Collection, Iterable, Iterator
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING

from .blind_spots import NAMES_NO_FAILURE, failure_of, hint_of, rule_of, words_of
from .claims import Claim
from .expressions import ERRNO, Scope, Sort, Term, alternatives, condition, required, show
from .model import ModelFunction, UncheckedLimit
from .stored_ties import counted, harmless_ties, leaves_object, plain
from .vocabulary import ModelErrorKind, PropertyTemplate

if TYPE_CHECKING:
    from .render import Question

MEMBER_ASSUMPTION = "model:member-bounds"
TEXT_TYPE = r"std::(?:\w+::)*(?:basic_)?string"

_K, _T = ModelErrorKind, PropertyTemplate
_KINDS = frozenset({_K.OUT_OF_BOUNDS_READ, _K.OUT_OF_BOUNDS_WRITE, _K.INVALID_POINTER_ARITHMETIC})
_ONLY_NUMBERS = frozenset({_K.SIGNED_OVERFLOW, _K.DIVISION_BY_ZERO, _K.INVALID_SHIFT, _K.INVALID_CONVERSION})
_RULES = frozenset(f"CWE-{number}" for number in (
    *range(118, 128), 129, 130, 131, 135, 170, 193, *range(466, 470), 680, *range(785, 789), 805, 806, 823, 839,
    1284, 1285))
_THE = r"(?:(?:the|its|a|an|this|that|his|given|whole|entire|allocated|fixed|static|local|internal|\w+'s) )*"
_MEMORY = (r"(?:end|bounds?|limits?|boundar\w+|buffers?|arrays?|sizes?|lengths?|capacity|memory|objects?|members?|fields?"
           r"|allocations?|blocks?|structs?|structures?|elements?|tables?|storage|space|vectors?|strings?|ranges?|stack|heap)\b")
# An overflow of a number, which is no access.
OF_A_NUMBER = re.compile(
    r"\b(?:integers?|signed|unsigned|arithmetic|numeric(?:al)?|counters?|size_t|u?int\d*(?:_t)?"
    r"|(?:multiplication|product|addition|sum|subtraction)s?(?: of(?: \w+){1,5})?) (?:(?:can|could|may|might|will|would|does|silently|then|also|possibly) ){0,3}"
    rf"(?:over|under)flow\w*\b(?! {_THE}(?:\w+ ){{0,2}}{_MEMORY})"
    r"|\b(?:over|under)flow\w* (?:of|in) (?:(?:the|a|an|this|that|its) )*(?:sum|product|multiplication|addition|subtraction"
    r"|counter|integer|arithmetic|calculation|computation)\b", re.I)
_LEAVES = re.compile("|".join((
    r"\bout[- ]of[- ](?:the[- ])?(?:bounds?|range)\b|\boob\b",
    r"\b(?:over|under)[- ]?(?:flow|r[ua]n|read|writ|cop[iy]|index)\w*|\boverwr\w+|\boff[- ]by[- ]\w+|\bfence-?post\b",
    rf"\b(?:past|beyond|outside|behind|exceed\w*) (?:of )?{_THE}(?:\w+ ){{0,3}}{_MEMORY}",
    rf"\b(?:before|after) {_THE}(?:\w+ ){{0,1}}(?:start|beginning|begin|end)\b"
    r"(?! of (?:\w+ ){0,2}(?:functions?|scopes?|lifetimes?|calls?|loops?|program|session|connection)\b)",
    r"\b(?:adjacent|neighbou?ring|surrounding) (?:\w+ ){0,2}(?:members?|fields?|memory|objects?|variables?|elements?"
    r"|bytes?|data|structs?)\b|\b(?:next|following) (?:\w+ )?(?:members?|fields?|memory|variables?)\b",
    r"\b(?:memory|heap|stack|buffers?|data|pointers?|objects?|state|structs?|members?|fields?) (?:\w+ )?corrupt\w*"
    r"|\bcorrupt\w* (?:\w+ ){0,3}(?:memory|heap|stack|buffers?|data|pointers?|objects?|state|structs?|members?|fields?)\b"
    r"|\bsmash\w*",
    r"\b(?:negative|invalid|wrong|bad|illegal|large|huge) (?:\w+ ){0,2}(?:index\w*|indices|offsets?|subscripts?)\b",
    r"\b(?:not|never|without|missing|no|lacks?|lacking|un)[- ]?(?:\w+[- ]){0,3}(?:nul|null|zero|0)?[- ]?terminat\w*")), re.I)
# These say why an access may leave its array, or name a function that copies. They can mean something else as well.
_MAY_LEAVE = re.compile("|".join((
    r"\b(?:missing|no|not|never|without|lacks?|lacking|absent|insufficient\w*|incorrect\w*|wrong\w*|improper\w*|inadequate\w*"
    r"|fail\w* to|forg[eo]t\w* to|skip\w*|omit\w*|ignor\w*|trust\w*) (?:\w+ ){0,5}(?:length|size|bound|range|ind(?:ex|ic)"
    r"|limit|capacity|offset|count)\w*",
    r"\b(?:length|size|bound|range|index|indices|limit|capacity|offset|count)\w* (?:\w+ ){0,3}(?:not|never|missing|absent"
    r"|unchecked|unvalidated|wrong|incorrect)\b|n't (?:\w+ ){0,3}(?:check|valid|verif|limit|bound|compar)\w*",
    r"\bun(?:checked|bounded|validated|verified|sanitized|limited|controlled|restricted|safe(?:ly)?)\b",
    r"\b(?:larger|longer|more|bigger|greater|higher|smaller|shorter|less|fewer|lower) than\b",
    r"\btoo (?:small|long|large|big|short|many|much|few|high|low|far)\b|(?:\bnot|n't|\bcannot|\bnever) fit\b",
    r"\b(?:mem|str|wcs|wmem|stp)n?(?:cpy|cat|move|set)\w*|\bv?sn?printf\b|\bgets\b|\bcop(?:y|ies|ied|ying)\b")), re.I)

# An access to the bytes before the array, or one that could be: the last byte of an empty text is one.
_BACKWARD = re.compile("|".join((
    r"\bunder[- ]?(?:flow|r[ua]n|read|writ|index)\w*|\bbefore\b|\bpreced\w*|\bin front of\b|\bahead of\b|\bbackwards?\b",
    r"\bnegative\b|\bminus\b|- ?1\b|\bdecrement\w*|\bsubtract\w*|\bwrap\w*",
    r"\bempty\b|\bblank\b|\b(?:zero|0)[- ]?(?:length|size|byte)\w*|\b(?:length|size|count)\w* (?:\w+ ){0,2}(?:0|zero)\b",
    r"\bback\(\)|\brbegin\b|\b(?:last|final|previous|prior) (?:\w+ )?(?:bytes?|char\w*|elements?|entry)\b",
    r"\btrail\w*|\btrim\w*|\bstrip\w*|\bchomp\w*|\bnewline\b|\boff[- ]by\b|\bfence-?post\b")), re.I)
_FORWARD = re.compile("|".join((
    r"\bover[- ]?(?:flow|r[ua]n|read|writ)\w*|\boverwr\w+|\b(?:past|beyond|exceed\w*|behind)\b",
    rf"\bafter {_THE}(?:\w+ ){{0,1}}end\b|\btoo (?:small|long|large|big|many|much|far)\b|(?:\bnot|n't|\bcannot|\bnever) fit\b",
    r"\b(?:larger|longer|more|bigger|greater|higher) than\b")), re.I)
_ONLY_FORWARD = frozenset({"CWE-120", "CWE-121", "CWE-122", "CWE-126", "CWE-680", "CWE-788", "CWE-805", "CWE-806"})

# A string keeps a short text inside itself: 32 bytes with the pointer first and the text in the last 16.
_STRING = re.compile(
    rf"(?:const )?{TEXT_TYPE}(?:<[^*&]*>)? (?:\*|&&?)(?: const)?"
    rf"|address of (?:a|the returned|the constructed) {TEXT_TYPE}(?:<[^*&]*>)?(?: \(the callee has its own copy\))?")
_STRING_SIZE, _INLINE_AT, _LENGTH_AT = 32, 16, 8
_FROM_HEAP = ("from_heap", "from_new", "from_new_array", "from_malloc")

# What says that two things share no memory, and what says that one is a part of the other. The last four are words
# of a library, such as ``apart(packet(p), string(q))``.
_APART = frozenset({"separate", "different_objects", "apart", "distinct", "disjoint"})
_WITHIN = frozenset({"in_variable", "inside"})

# Library functions that return a pointer into the array they were given, or store one. It is the same array.
_SAME_ARRAY = re.compile(
    r"(?:__)?(?:isoc\d+_)?(?:w?mem(?:p?cpy|move|set|r?chr|mem|ccpy)|rawmemchr|stp?n?cpy|str(?:n?cpy|n?cat|lcpy|lcat|r?chr|chrnul"
    r"|str|casestr|pbrk|tok(?:_r)?|sep|to(?:u?ll?|[dfl]|[iu]max))|fgets|gets|getcwd|realpath|inet_ntop|ctime_r|asctime_r"
    r"|strerror_r)(?:_l|_chk)?"
    # A string view, whose characters stay where they are.
    r"|_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE(?:17_S_to_string_view|12__sv_wrapperC[12])ESt17basic_string_view\w+")
# C++ functions that return the stream, string or JSON value they were called on, by reference. It keeps its type.
# A function that returns a pointer to the first member of its argument looks the same to a caller, so no other
# function is taken for one of these.
_SAME_OBJECT = re.compile("|".join((
    r"_ZSt\d*\w+?I\w*ERSt13basic_[io]streamI\w+",
    r"_ZNSo(?:ls|3put|5write|5flush|5seekp)\w+",
    r"_ZNSi(?:rs|3get|4read|5unget|5seekg|6ignore|7getline|7putback)\w+",
    r"_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE(?:aS|pL|6append|6assign|7replace|5eraseEmm|6insertEm)\w+",
    r"_ZN8nlohmann4jsonaSE(?:OS0_|RKS0_|S0_)")))
RANGES = ("readable", "writable", "initialized", "plain")
_TEXTS = ("terminated", "strlen", "lacks")
ORDER = ("≤", "<", "≥", ">")


def why_out_of_bounds(claim: Claim, kinds: Iterable[ModelErrorKind] = (), derived_failure: str | None = None) -> str | None:
    """What makes the claim one about an access outside an array, or None."""
    rule, hint = rule_of(claim), hint_of(claim)
    if named := sorted({row for row in (rule, claim.cwe) if row is not None} & _RULES):
        return f"{named[0]} is about accesses outside an array"
    if _KINDS & {*kinds, *(() if hint is None else hint.error_kinds)}:
        return "the claimed error is an access outside an array"
    text = OF_A_NUMBER.sub(" ", words_of(claim, derived_failure))
    said = _LEAVES.search(text) or (_MAY_LEAVE.search(text) if _is_open(claim) else None)
    return None if said is None else f"the claim says {said[0]!r}, so it could be about an access outside an array"


def _is_open(claim: Claim) -> bool:
    """Whether the rule leaves open which failure a wrong size or index leads to."""
    failure = failure_of(claim)
    return rule_of(claim) is None or rule_of(claim) in NAMES_NO_FAILURE or failure is None or (
        {*failure.templates} <= {_T.NO_UNDEFINED_BEHAVIOR, _T.POSTCONDITION} and {*failure.error_kinds} <= _ONLY_NUMBERS)


def only_past_the_end(claim: Claim, derived_failure: str | None = None) -> bool:
    """Whether the claim is clearly about an access behind the last byte, and in no way about one before the first."""
    text = words_of(claim, derived_failure)
    return _BACKWARD.search(text) is None and (
        rule_of(claim) in _ONLY_FORWARD or _FORWARD.search(OF_A_NUMBER.sub(" ", text)) is not None)


def lost_track(function: ModelFunction) -> str | None:
    """Where the model of the function, or of one it calls, does not know the limits of a part of an object."""
    rows = function.unchecked_limits
    if rows is None:
        return (f"Nobody checked where the model of {function.qualified_name}, or of what it calls, does not know the end "
                "of an array or member. It reports nothing there when an access only reaches the next member of the same "
                "object.")
    if not rows:
        return None
    return (f"The model does not know where the array or member ends that is used at {places_of(rows)}. So it reports "
            "nothing there when an access only reaches the next member of the same object.")


def places_of(rows: Collection[UncheckedLimit], most: int = 5) -> str:
    texts = list(dict.fromkeys(
        (f"{row.source_path}:{row.line}" if row.source_path else "a place without a line")
        + (f" (called from {row.called_from.source_path}:{row.called_from.line})"
           if row.called_from is not None and row.called_from.source_path else "") for row in rows))
    left = len(texts) - most
    return ", ".join(texts[:most]) + (f" and {left} more" if left > 0 else "")


def unseen(question: Question, *, only_past_end: bool) -> tuple[str, ...]:
    """Why an access outside an array could be there although the statement is true. Empty if it cannot.

    The generator can leave an access out because a parameter leads to one object of a class and the access would
    leave that object too. This holds only while the contract says nothing about bytes outside that object.

    ``only_past_end`` is for a claim that is only about accesses behind the last byte. A string keeps a
    short text inside itself, at its end. An access behind that text leaves the string, so the model
    reports it. One before the text reaches the length of the string.
    """
    texts = [row.name for row in question.inputs if _STRING.fullmatch(row.source_type)]
    tied, inline = _tied(question.allowed, texts, () if question.function.uses_stored_pointers is not False else harmless_ties(
        # Every statement requires that a variable is in memory with its size.
        (*question.allowed, *(condition(f"readable(variable({row.name}), {row.size})", Scope((), variables=(row.name,)))
                              for row in question.function.variables if row.size > 0))))
    found = [f"The contract says {row}" for row in tied]
    for item in question.outside:
        if item.ensures is not None and _SAME_ARRAY.fullmatch(item.symbol) is None:
            found.extend(f"The contract says about {item.symbol} that {row}" for row in ties_of(item.symbol, item.ensures))
    lost = lost_track(question.function)
    larger = [row for row in question.function.own_objects if leaves_object(question.allowed, row.parameter, row.size)]
    return tuple(dict.fromkeys((
        *(() if lost is None else (lost,)),
        *(f"The parameter {row.parameter} leads to one object of {row.size} bytes, but the contract describes other bytes "
          "there too, or a number of bytes that is not known. The model does not report an access that leaves its part of "
          "the object and ends in those bytes." for row in larger),
        *(f"{row}. That can put a pointer inside a larger object, and then the model does not report an access that "
          "leaves its part of it." for row in found),
        *(f"The contract says that the text of {name} is stored inside the string itself. The model does not report an "
          "access before the first byte of the text there, because it only reaches the length of the string."
          for name in inline if not only_past_end))))


def ties_of(symbol: str, ensures: Term) -> list[str]:
    """Where the description of a function outside the model puts one pointer into the object of another one.

    It does not say how large that object is. The contract can promise more bytes of it than the description
    names, so no such place is harmless.
    """
    links, problems = _links(list(said_by(ensures)), (), _same_object(ensures) if _SAME_OBJECT.fullmatch(symbol) else ())[:2]
    return list(dict.fromkeys((*problems, *(show(row.leaf) for row in links if _name(row.left) != _name(row.right)))))


def _same_object(ensures: Term) -> set[Term]:
    """What it says about the result being the first argument itself."""
    return {row for leaf, holds in said_by(ensures) if holds and (row := plain(leaf)).op == "="
            and {show(side) for side in row.args} == {"result", "arg1"}}


def promises_bytes(question: Question) -> bool:
    """Whether a condition says how many bytes there are behind a pointer. Those of a variable are known."""
    return any(_name(start).op != "variable"
               for start, _ in _ranges([row for term in question.allowed for row in said_by(term)]))


def said_by(term: Term, holds: bool = True, without: Term | None = None) -> Iterator[tuple[Term, bool]]:
    """Every comparison and fact, and whether the condition says it or only its opposite or a case for it.

    Alternatives that need ``without`` are left out. So is ``in_variable(p, x)`` next to ``not_in_variable(p)``: the
    pointer can then lead into an object of any size as well.
    """
    if term.op == "∨":
        rows = alternatives(term)
        free = {row.args for row in rows if row.name == "not_in_variable"} if holds else set()
        for row in rows:
            if (without is None or not holds or without not in required(row)) and not (
                    row.name == "in_variable" and row.args[:1] in free):
                yield from said_by(row, holds, without)
    elif term.op == "→":
        yield from said_by(term.args[0], not holds, without)
        yield from said_by(term.args[1], holds, without)
    elif term.op == "¬":
        yield from said_by(term.args[0], not holds, without)
    elif term.op in ("∧", "every"):
        for row in term.args:
            yield from said_by(row, holds, without)
    elif term.op == "each":
        yield from said_by(term.args[1], holds, without)
    elif term.op == "chained":
        yield replace(term, args=term.args[:2]), holds
        for row in term.args[2:]:
            yield from said_by(row, holds, without)
    else:
        yield term, holds
        for row in counted(term):
            yield from said_by(row, True, without)
            yield from said_by(row, False, without)


def moved_from(term: Term) -> tuple[Term, int | None]:
    """The pointer that offsets are added to, and their sum if it is a fixed number."""
    at: int | None = 0
    while term.op.startswith("move"):
        term, by = term.args
        fixed = by.low if by.low == by.high else None
        at = None if at is None or fixed is None else at + fixed
    return term, at


def _is_moved(term: Term) -> bool:
    return term.op.startswith("move")


@dataclass(frozen=True, slots=True)
class _Link:
    """Two pointers into one object, and the comparison or fact that says so. ``size`` is set when ``right``
    is exactly that many bytes after ``left`` and the number is not fixed."""

    leaf: Term
    holds: bool
    left: Term
    right: Term
    size: Term | None = None

    @property
    def is_equal(self) -> bool:
        return self.size is None and self.leaf.op in ("=", "≠") and self.leaf.args[0].sort is Sort.POINTER


def _tied(terms: Collection[Term], texts: Collection[str],
          harmless: Collection[Term] = ()) -> tuple[list[str], tuple[str, ...]]:
    rows = [row for term in terms for row in said_by(term)]
    links, problems, inline = _links(rows, texts, harmless)
    ranges = list(_ranges(rows))
    # A variable has all bytes of its type, so another pointer into it can always lead to a part of something larger.
    problems.extend(show(group[0].leaf) for group in _groups(links) if _with_variable(group) or not (
        _is_one_thing(group, ranges) or _is_one_array(group, ranges)))
    seen = []
    for text, leaves in inline.items():
        if any(at is None or size.high is None or not 0 <= at <= at + size.high <= _STRING_SIZE
               for start, size in ranges for root, at in (moved_from(start),) if root == text):
            problems.append(show(leaves[0]))
        elif not _may_be_on_heap(text, leaves, terms):
            seen.append(text.name)
    return list(dict.fromkeys(problems)), tuple(seen)


def _links(rows: Iterable[tuple[Term, bool]], texts: Collection[str],
           harmless: Collection[Term]) -> tuple[list[_Link], list[str], dict[Term, list[Term]]]:
    """What the conditions say about two pointers into one object: what can be harmless, what cannot, and which
    strings have their text inside."""
    problems: list[str] = []
    inline: dict[Term, list[Term]] = {}
    links: list[_Link] = []
    for leaf, holds in rows:
        if plain(leaf) in harmless:
            continue
        links.extend(_Link(leaf, holds, *item.args) for item in leaf.walk() if item.name == "distance")
        if leaf.name in _APART and not holds:
            problems.append(f"that {show(leaf)} is false")
        if leaf.name in _WITHIN and holds:
            problems.append(show(leaf))
        if leaf.op == "linked":
            # What it says about each entry is not compared with what is said about other pointers.
            problems.append(show(leaf))
            continue
        if leaf.op not in ("=", "≠") or (leaf.op == "=") is not holds or leaf.args[0].sort is not Sort.POINTER:
            continue
        left, right = sorted(leaf.args, key=_is_moved)
        if "null" in (left.op, right.op):
            continue
        root, at = moved_from(right)
        moved_once = right.op == "move+" and not _is_moved(right.args[0])
        if left.name == "ptr" and left.args == (root,) and at == _INLINE_AT and root.op == "parameter" and root.name in texts:
            inline.setdefault(root, []).append(leaf)
        elif not _is_moved(right):
            # ``errno`` is an object of its own, so what is equal to it is a part of nothing larger.
            if ERRNO not in (left.name, right.name):
                links.append(_Link(leaf, holds, left, right))
        elif moved_once and at is None:
            links.append(_Link(leaf, holds, right.args[0], left, right.args[1]))
        else:
            problems.append(show(leaf))
    return links, problems, inline


_UNKNOWN = Term("unknown", Sort.NUMBER)


def _ranges(rows: Iterable[tuple[Term, bool]]) -> Iterator[tuple[Term, Term]]:
    """The places and sizes of all memory that the conditions promise or read."""
    for leaf, holds in rows:
        for item in leaf.walk():
            if item.op != "fact":
                continue
            if item.name in RANGES and holds:
                yield item.args[0], item.args[1]
            elif item.name in _TEXTS:
                yield item.args[0], _UNKNOWN
            elif item.name == "same":
                yield item.args[0], item.args[2]
                yield item.args[1], item.args[2]
            elif item.name == "ptr" or re.fullmatch(r"[iu]\d+", item.name):
                size = 8 if item.name == "ptr" else int(item.name[1:]) // 8
                yield item.args[0], Term("number", Sort.NUMBER, value=size, low=size, high=size)


def _groups(links: Iterable[_Link]) -> list[list[_Link]]:
    """The links, with those together that share a pointer."""
    groups: list[tuple[set[Term], list[_Link]]] = []
    for link in links:
        names, rows = {_name(link.left), _name(link.right)}, [link]
        for group in [row for row in groups if row[0] & names]:
            groups.remove(group)
            names |= group[0]
            rows = [*group[1], *rows]
        groups.append((names, rows))
    return [rows for _, rows in groups]


def _name(pointer: Term) -> Term:
    """The pointer that offsets are added to, whether it was read before or after the call."""
    return plain(moved_from(pointer)[0])


def _with_variable(group: Iterable[_Link]) -> bool:
    return any(_name(item).op == "variable" for link in group for item in (link.left, link.right))


def _is_one_thing(group: list[_Link], ranges: Iterable[tuple[Term, Term]]) -> bool:
    """Whether the pointers are equal and the same fixed number of bytes is promised at each of them.

    With fewer at one of them it could lead to the first member of what another one leads to.
    """
    if not all(link.is_equal for link in group):
        return False
    sizes = {_name(item): 0 for link in group for item in (link.left, link.right)}
    for start, size in ranges:
        if (name := _name(start)) in sizes:
            at = moved_from(start)[1]
            if at is None or at < 0 or size.high is None or size.low != size.high:
                return False
            sizes[name] = max(sizes[name], at + size.high)
    return len({*sizes.values()}) == 1 and 0 not in sizes.values()


def _is_one_array(group: list[_Link], ranges: Iterable[tuple[Term, Term]]) -> bool:
    """Whether the pointers are the start, the end and places in between of one array.

    Then there is memory in which the object is exactly this array. Pointers with an offset, and memory
    of a fixed size next to them, could be parts of something larger.
    """
    pointers = {item for link in group for item in (link.left, link.right)}
    if any(_is_moved(item) or any(row.op == "index" for row in item.walk()) for item in pointers):
        return False
    names = {_name(item) for item in pointers}
    used = [(start, size) for start, size in ranges if _name(start) in names]
    if not used:
        return all(map(_allows_zero, group))
    if any(_is_moved(start) for start, _ in used):
        return False
    ends = {(link.left, link.size): link.right for link in group if link.size is not None}

    def measured(start: Term, size: Term) -> set[Term]:
        rows = {item.args[1] for item in size.walk() if item.name == "distance" and item.args[0] == start}
        return rows | ({ends[start, size]} if (start, size) in ends else set())

    def end(start: Term, size: Term) -> Term | None:
        return size.args[1] if size.name == "distance" and size.args[0] == start else ends.get((start, size))

    if not all(measured(*row) for row in used):
        return False
    if len({start for start, _ in used}) > 1 and (None in (found := {end(*row) for row in used}) or len(found) > 1):
        return False
    starts, last = {_name(start) for start, _ in used}, {_name(item) for row in used for item in measured(*row)}
    known = starts | last
    while more := {item for link in group if link.is_equal and (both := {_name(link.left), _name(link.right)}) & known
                   for item in both} - known:
        known |= more
    return all(_may_touch(item, group) or _is_before(item, last, starts, group) for item in names - known)


def _may_touch(pointer: Term, group: Iterable[_Link]) -> bool:
    """Whether nothing says that the pointer has to be some way off from the others."""
    return all(_allows_zero(link) for link in group if pointer in (_name(link.left), _name(link.right)))


def _allows_zero(link: _Link) -> bool:
    if link.is_equal or link.size is not None or link.leaf.name == "separate":
        return True
    if not link.holds or link.leaf.op not in ORDER:
        return False
    low, high = link.leaf.args if link.leaf.op in ("≤", "<") else link.leaf.args[::-1]
    strict = link.leaf.op in ("<", ">")
    if high.name == "distance":
        return low.high is not None and low.high + strict <= 0
    return low.name == "distance" and high.low is not None and high.low - strict >= 0


def _is_before(pointer: Term, last: Collection[Term], starts: Collection[Term], group: Iterable[_Link]) -> bool:
    """Whether a condition puts the pointer before the end of the promised memory, and none puts it before the start."""
    def is_behind(link: _Link) -> bool:
        leaf = link.leaf
        if not link.holds or _name(link.left) != pointer or _name(link.right) not in last or leaf.op not in (*ORDER, "="):
            return False
        low, high = leaf.args[::-1] if leaf.op in ("≥", ">") or leaf.args[0].name == "distance" else leaf.args
        return high.name == "distance" and low.low is not None and low.low >= 0 and (leaf.op == "=" or high is (
            leaf.args[1] if leaf.op in ("≤", "<") else leaf.args[0]))

    return any(map(is_behind, group)) and all(
        _allows_zero(link) for link in group if _name(link.left) == pointer and _name(link.right) in starts)


def _may_be_on_heap(text: Term, leaves: list[Term], terms: Collection[Term]) -> bool:
    """Whether the contract also allows an empty text in memory of its own, where an access before it is an error."""
    if any(leaf in required(term) for term in terms for leaf in leaves):
        return False
    stored = leaves[0].args[0] if not _is_moved(leaves[0].args[0]) else leaves[0].args[1]

    def on_heap(row: Term) -> bool:
        return any(item.op == "fact" and item.name in _FROM_HEAP and item.args == (stored,) for item in required(row))

    if not any(on_heap(row) for term in terms for item in term.walk() if item.op == "∨" for row in alternatives(item)):
        return False
    for leaf, holds in (row for term in terms for row in said_by(term, without=leaves[0])):
        lengths = [item for item in leaf.walk() if item.op == "fact" and item.name == "u64"
                   and moved_from(item.args[0]) == (text, _LENGTH_AT)]
        if leaf.op == "fact" and leaf.name in (*RANGES, "separate") or not lengths:
            continue
        if not holds or leaf.op not in ("≤", "<") or leaf.args[0] != lengths[0] or lengths[0] in leaf.args[1].walk():
            return False
    return True
