"""Finds where a variable may be changed by code that a list of the lines with its name doesn't show.

``Read(&size)`` changes ``size``, but the line that does it says ``*out = ...``. So a list of all lines that name the variable
only shows everything that sets it if what gets its address, or the variable by reference, is shown, too. The text decides
this, without types: where it isn't clear, the variable counts as handed on.
"""
from __future__ import annotations

from collections.abc import Iterator, Sequence
import re
from typing import NamedTuple

from appsec_review.review.reach_judgment_evidence import KEYWORDS, code_of, whole_word

STATEMENT_LINES = 12                # a statement is followed over this many lines before and after one of its lines

_NO_RECEIVER = frozenset(("if", "while", "for", "switch", "return", "sizeof", "alignof", "decltype", "typeof", "catch", "defined",
                          "static_assert", "assert", "co_return", "co_yield", "co_await", "noexcept", "typeid", "case", "not"))
# The line with such a call shows by itself what it does with its arguments.
_KNOWN = frozenset(("memcpy", "memmove", "memset", "memcmp", "memchr", "strlen", "strnlen", "strcmp", "strncmp", "strcpy", "strncpy",
                    "strcat", "strncat", "strchr", "strrchr", "strstr", "printf", "fprintf", "sprintf", "snprintf", "vsnprintf", "puts",
                    "free", "abs", "min", "max", "swap", "size", "data", "begin", "end"))
_READS = frozenset(("size", "empty", "length", "c_str", "count", "capacity", "contains", "load", "has_value", "value_or", "compare",
                    "starts_with", "ends_with", "substr"))
_SAME_VALUE = frozenset(("move", "forward", "static_cast", "reinterpret_cast", "const_cast", "dynamic_cast", "ref", "addressof"))
# Methods of the standard library that change only their own object, in the way that the line with the call shows. Not those that
# return an iterator, a pointer or a reference, with which another line can change it.
_LINE_SHOWS = frozenset(("clear", "push_back", "pop_back", "resize", "reserve", "store", "exchange", "compare_exchange_strong",
                         "compare_exchange_weak", "fetch_add", "fetch_sub", "fetch_and", "fetch_or"))
_NUMBER = re.compile(r"(?:const\s+)?(?:std\s*::\s*)?(?:(?:unsigned|signed|long|short|int|char|bool|float|double|size_t|ssize_t|ptrdiff_t|"
                     r"u?int(?:8|16|32|64|ptr)_t|time_t)\s*)+(?:const\s*)?(?:\b\w+)?\s*(?:=.*)?$")
_READ_ONLY = re.compile(r"^\s*(?:const\b[^*&]*|[^*&]*\bconst\s*)[*&]\s*(?:const\s*)?(?:\w+\s*)?(?:\[[^\]]*\]\s*)?(?:=.*)?$")
_BEFORE_ARGUMENT = re.compile(r"\s*(?:[*&]\s*|\((?:[\w:\s*&<>]|\([\w:\s*&<>,]*\)|\[\w*\])+\)\s*)*$")
_AFTER_ARGUMENT = re.compile(r"\s*(?:[+-](?!=)[^=<>!&|?]*)?$")
_ALIAS = re.compile(r"([\w:<>,\s]*[\w>])\s*(&&?|\*)\s*(?:const\s+)?\w+\s*(?:=|:(?!:))\s*(?:\([\w:\s*&<>]+\)\s*)?$")
_BOUND = re.compile(r"\bauto\s*&&?\s*\[[^\]]*\]\s*(?:=|:)\s*$")
_GETTER = re.compile(r"([\w:<>,\s]*[\w>])\s*([&*]+)\s*(?:\w+\s*::\s*)*\w+\s*\([^()]*\)\s*(?:const\s*)?(?:noexcept\s*)?\{\s*return\s*$")
# ``void (*name)(int)`` looks like a call, but declares the variable. After such a type, it can never be one.
_POINTER_TO_FUNCTION = re.compile(r"\b(?:void|bool|char|short|int|long|float|double|signed|unsigned)\s*\(\s*\*\s*(?:const\s+)?$")
_OPERAND = re.compile(r"[\w\])]\s*$")
_WORD_BEFORE = re.compile(r"(~?[A-Za-z_]\w*)\s*(?:<[^()<>]*(?:<[^()<>]*>[^()<>]*)*>)?\s*$")
_CONSTANT = re.compile(r"^\s*(?:(?:static|inline|extern|export)\s+)*(?:constexpr\b|const\b[^*&]*$)")

_NOT_A_TYPE = re.compile(r"\s*(?:return|co_return|co_yield|case|goto|delete|throw|new|else|using|typedef|namespace)\b")
_NEAR = 400                         # characters before a name that are read for its type or its receiver


class HandedOn(NamedTuple):
    """Code that may change the variable. ``receiver``: the function that gets it, empty if it isn't clear who does."""

    line: int
    receiver: str = ""
    argument: int = -1


def handed_on(name: str, lines: Sequence[str], number: int, *, pointer: bool = False) -> Iterator[HandedOn]:
    """Where line ``number`` (from 1) of a file hands the variable to code that can change it.

    ``pointer``: it is known to be a pointer, so a copy of its value can't be used to set the variable."""
    before, after = _statement(lines, number)
    text = before + code_of(lines[number - 1])
    whole = text + after
    for match in whole_word(name).finditer(text, len(before)):
        start, (end, method) = _chain_start(whole, match.start()), _chain_end(whole, match.end())
        if method:
            if method not in _READS:
                yield HandedOn(number, method)
            continue
        ahead = whole[:start]
        if start == match.start() and _POINTER_TO_FUNCTION.search(ahead[-_NEAR:]):
            continue
        address = ahead.rstrip().endswith("&") and _is_address(ahead.rstrip()[:-1])
        found = _argument(whole, start, end)
        if found is not None:
            if found[0] not in _KNOWN:
                yield HandedOn(number, *found)
        elif address or _names_it(ahead, pointer):
            yield HandedOn(number)


def declares(text: str, name: str) -> bool:
    """Whether the line declares the variable, with its type before the name."""
    code = code_of(text)
    match = whole_word(name).search(code)
    if match is None or re.match(r"\s*(?:[=;,{\[:]|$)", code[match.end():]) is None:
        return False
    before = re.sub(r"\[[^\]]*\]", " ", re.sub(r"<[^()]*>", " ", code[:match.start()], count=1))
    return (_NOT_A_TYPE.match(before) is None and re.search(r"[A-Za-z_]", before) is not None
            and re.fullmatch(r"[\w:,\s*&]*", before) is not None and before[-1] not in ":,")


def is_pointer(text: str, name: str) -> bool:
    """Whether the line declares the variable as a pointer, and not as an array of them."""
    return re.search(rf"\*\s*(?:const\s+)?{re.escape(name)}\s*(?:[=;,{{]|$)", code_of(text)) is not None


def is_constant(text: str, name: str) -> bool:
    """Whether the line declares the variable in a way that nothing can change it."""
    match = whole_word(name).search(code := code_of(text))
    return match is not None and _CONSTANT.match(code[:match.start()]) is not None


def only_reads(head: str, argument: int) -> bool:
    """Whether a function that begins with this text can't change what it gets as this argument, or for -1 its own object."""
    code = " ".join(map(code_of, head.splitlines()))
    opened = code.find("(")
    if opened < 0:
        return False
    parameters, depth, start = [], 0, opened + 1
    for at in range(opened, len(code)):
        if code[at] in "([{<":
            depth += 1
        elif code[at] in ")]}>":
            depth -= 1
        if (code[at] == "," and depth == 1) or not depth:
            parameters.append(code[start:at].strip())
            start = at + 1
        if not depth:
            break
    else:
        return False
    if argument < 0:
        return re.match(r"\s*const\b", code[at + 1:]) is not None
    if argument >= len(parameters):
        return False
    one = parameters[argument]
    return _NUMBER.fullmatch(one) is not None or _READ_ONLY.match(one) is not None


def line_shows(handed: HandedOn) -> bool:
    """Whether the line itself shows how the variable is changed, if the method is the one of the standard library."""
    return handed.argument < 0 and handed.receiver in _LINE_SHOWS


def _names_it(ahead: str, pointer: bool) -> bool:
    """Whether what comes before the variable gives it a second name that isn't read-only, or returns it so that it can be set."""
    ahead = ahead[-_NEAR:]
    if _BOUND.search(ahead):
        return "const" not in ahead[-60:]
    match = _ALIAS.search(ahead) or _GETTER.search(ahead)
    if match is not None and pointer and match[2] == "*":
        return False
    return match is not None and "const" not in match[1].split() and match[1].split()[-1] not in ("return", "case")


def _is_address(before: str) -> bool:
    """Whether an ``&`` after this text takes an address: it isn't one of ``a & b``, ``a && b`` or ``T &name``."""
    if before.endswith("&"):
        return False
    word = re.search(r"([A-Za-z_]\w*)\s*$", before)
    return not _OPERAND.search(before) and not before.rstrip().endswith(">") or (word is not None and word[1] in _NO_RECEIVER)


def _statement(lines: Sequence[str], number: int) -> tuple[str, str]:
    """What the statement around a line has before and after it."""
    before: list[str] = []
    for at in range(number - 2, max(-1, number - 2 - STATEMENT_LINES), -1):
        code = code_of(lines[at])
        head = code.rstrip()
        if head.lstrip().startswith("#") or head.endswith((";", "}")) or (head.endswith("{") and before and "return" not in before[-1]):
            break
        before.append(code)
    after: list[str] = []
    if not code_of(lines[number - 1]).rstrip().endswith((";", "{", "}")):
        for text in lines[number:number + STATEMENT_LINES]:
            after.append(code_of(text))
            if after[-1].rstrip().endswith((";", "{", "}")):
                break
    return "".join(f"{one} " for one in reversed(before)), "".join(f" {one}" for one in after)


def _chain_start(text: str, at: int) -> int:
    """Where ``object->part.name`` begins."""
    while match := re.search(r"(?:->|\.|::)\s*$", text[:at]):
        at = len(text[:match.start()].rstrip())
        while at and text[at - 1] in ")]":
            at = len(text[:_opening(text, at - 1)].rstrip())
        word = re.search(r"\w+$", text[:at])
        if word is None:
            return at
        at = word.start()
    return at


def _chain_end(text: str, at: int) -> tuple[int, str]:
    """Where ``name[0].part`` ends, and the method that is called on it."""
    while True:
        if match := re.compile(r"\s*\[").match(text, at):
            depth, at = 1, match.end()
            while at < len(text) and depth:
                depth += (text[at] == "[") - (text[at] == "]")
                at += 1
        elif match := re.compile(r"\s*(\.|->)\s*(~?\w+)\s*(\(?)").match(text, at):
            if match[3]:
                return at, match[2] if match[1] == "." else "size"      # a call through a pointer doesn't change the pointer
            at = match.end()
        else:
            return at, ""


def _opening(text: str, closing: int) -> int:
    depth = 0
    for at in range(closing, -1, -1):
        depth += (text[at] in ")]}") - (text[at] in "([{")
        if not depth:
            return at
    return 0


def _argument(text: str, start: int, end: int) -> tuple[str, int] | None:
    """The function that gets the value between these two places as an argument, and as which one."""
    while True:
        depth, count, left = 0, 0, -1
        first = start
        for at in range(start - 1, -1, -1):
            if text[at] in ")]}":
                depth += 1
            elif text[at] in "([{":
                if not depth:
                    left = at
                    break
                depth -= 1
            elif text[at] == ";" and not depth:
                break
            elif text[at] == "," and not depth:
                first = first if count else at + 1
                count += 1
        if left < 0 or text[left] != "(":
            return None
        if not count:
            first = left + 1
        depth, right = 0, len(text)
        for at in range(end, len(text)):
            if text[at] in "([{":
                depth += 1
            elif text[at] in ")]}":
                if not depth:
                    right = at
                    break
                depth -= 1
            elif text[at] == "," and not depth:
                right = at
                break
        if not _BEFORE_ARGUMENT.match(text[first:start]) or not _AFTER_ARGUMENT.match(text[end:right]):
            return None
        word = _WORD_BEFORE.search(text, max(0, left - _NEAR), left)
        if word is not None and word[1] in _NO_RECEIVER:
            return None
        if word is None and _OPERAND.search(text[:left]):
            return "", count                                            # (*callback)(name), table[2](name)
        if word is not None and word[1] not in _SAME_VALUE:
            made = re.search(r"([A-Za-z_]\w*)\s*(?:<[^()]*>)?\s+$", text[:word.start()])      # Type object(name)
            return (made[1] if made and made[1] not in KEYWORDS | _NO_RECEIVER else word[1]), count
        start = left if word is None else word.start()                  # the same value in brackets or as another type
        end = min(len(text), text.find(")", right) + 1 or len(text))
        start = _chain_start(text, start)


__all__ = ["HandedOn", "declares", "handed_on", "is_constant", "is_pointer", "line_shows", "only_reads"]
