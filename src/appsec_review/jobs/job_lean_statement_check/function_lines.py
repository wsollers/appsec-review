"""Which lines of a file hold nothing but functions.

The compiled records only say on which lines a function starts and ends. These two lines can hold other text
as well: a class that is written on one line, or the row of a table with a lambda in it. Whoever leaves out
the functions of a file must not lose that text.
"""
from __future__ import annotations

from collections.abc import Collection
from dataclasses import dataclass, field, replace
import re

from appsec_review.jobs.job_lean_statement_check.included_text import DIRECTIVE, TOKEN, Around, opens
from appsec_review.lean.determination.inventory import SnapshotInventory

_HEAD = "head"
_FUNCTION = "function"
_OPENS = {"(": "()", "[": "[]", "{": "{}"}
_NAME = re.compile(r"[^\W\d]\w*")
#: Words before a parenthesis that does not hold the parameters of a function.
_NO_FUNCTION = frozenset("if for while switch return sizeof catch new delete decltype alignas explicit noexcept requires "
                         "__attribute__ __declspec".split())
_WITH_ARGUMENTS = frozenset("decltype alignas explicit __attribute__ __declspec".split())
_NO_TYPE = frozenset("static inline constexpr consteval virtual explicit extern friend __inline __inline__ __forceinline "
                     "public private protected template typename class".split())
#: What can stand between the parameters of a function and its body.
_AFTER = re.compile(r"(?:(?:const|volatile|&|override|final|mutable|try|(?:noexcept|throw|__attribute__)(?: \(\))?|\[\]"
                    r"|- > [^(){}=]*?) )*(?:: (?!: )[^=]*)?")


@dataclass(frozen=True, slots=True)
class FunctionLines:
    """The lines on which only functions stand, and those of the functions that share no line with anything else."""

    own: frozenset[int] = frozenset()
    whole: frozenset[int] = frozenset()


@dataclass(frozen=True, slots=True)
class _Block:
    """Something with a body: the lines on which it starts, on which its first brace stands and on which it ends."""

    start: int
    brace: int
    end: int
    function: bool


@dataclass(slots=True)
class _Place:
    """Where a reader of the text is: the open brackets, and what stands since the last declaration."""

    open_: tuple[str, ...] = (Around.DECLARATIONS,)
    classes: tuple[str, ...] = ()
    head: list[tuple[str, int]] = field(default_factory=list)
    #: The lines on which what has the open body and its first brace start.
    body: tuple[int, int] = (0, 0)
    #: Whether that is a function, and whether it could be over.
    function: bool = False
    over: bool = False


@dataclass(slots=True)
class _Read:
    """What the text of a file has: bodies, the lines with something else, and those with what others can depend on."""

    blocks: list[_Block] = field(default_factory=list)
    others: set[int] = field(default_factory=set)
    always: set[int] = field(default_factory=set)


def places_of(inventory: SnapshotInventory) -> dict[str, frozenset[tuple[int, int]]]:
    """The first and last lines of the functions in each file of the target.

    A function that the compiler made has no text. The lines it is given are those of its class.
    """
    found: dict[str, set[tuple[int, int]]] = {}
    for row in inventory.functions:
        if row.in_target and not row.compiler_generated and row.source_path is not None and row.start_line is not None:
            found.setdefault(row.source_path, set()).add((row.start_line, row.end_line or row.start_line))
    return {path: frozenset(rows) for path, rows in found.items()}


def function_lines(text: str, places: Collection[tuple[int, int]]) -> FunctionLines:
    """Which lines belong to the functions whose first and last lines are ``places``.

    The lines between these two do, as far as the function's body goes: the last line of a constructor can be
    that of a member's initial value, further down in the class. The first and the last line do if it is clear
    that nothing else stands there. What other code can depend on never does: a macro, and a number, a text or
    a default value in the head of a function.
    """
    if not places:
        return FunctionLines()
    read = _read(text)
    starts = {first for first, _ in places}
    own, whole = set[int](), set[int]()
    for first, last in places:
        block = min((row for row in read.blocks if row.start <= first <= row.brace and row.function),
                    key=lambda row: abs(row.end - last), default=None)
        if block is not None and starts.isdisjoint(range(max(first, last) + 1, block.end + 1)):
            lines = set(range(first, block.end + 1))
            own |= {*lines} - ({first, block.end} & read.others)
            whole |= lines if read.others.isdisjoint((first, block.end)) else set()
        else:
            end = min((row.end for row in read.blocks if first <= row.brace <= last), default=last)
            own.update(range(first + 1, min(last, end)))
    return FunctionLines(frozenset(own - read.always), frozenset(whole))


def _read(text: str) -> _Read:
    read = _Read()
    others, always = read.others, read.always
    now, branches = _Place(), list[_Place]()
    line, at = 1, 0
    for found in TOKEN.finditer(text):
        token = found[0]
        line, at = line + text.count("\n", at, found.start()), found.start()
        if token.startswith(("//", "/*")):
            continue
        lines = range(line, line + token.count("\n") + 1)
        directive = DIRECTIVE.match(token) if token.lstrip(" \t").startswith("#") else None
        if directive is not None:
            name = directive[1]
            if name == "define":
                always.update(lines)
            elif name.startswith("if"):
                branches.append(replace(now, head=list(now.head)))
            elif name.startswith("el") and branches:
                others.update(number for _, number in now.head)
                now = replace(branches[-1], head=list(branches[-1].head))
            elif name == "endif" and branches:
                branches.pop()
            continue
        if now.over:
            # The braces of an initial value in a constructor, or a handler, can come before or after the body.
            now.over = False
            if token == ";":
                others.update(range(now.body[0], line + 1))  # It may be a variable with an initial value.
            now.function = token in (",", "{", "catch")
        inside = now.open_[-1]
        if now.function:
            _bracket(now, token, _FUNCTION)
            if token == "}" and now.open_[-1] != _FUNCTION:
                read.blocks.append(_Block(*now.body, line, True))
                now.over = True
        elif inside in (Around.TEXT, Around.VALUES):
            others.update(lines)
            _bracket(now, token, Around.TEXT)
            if token == "}" and now.open_[-1] not in (Around.TEXT, Around.VALUES):
                read.blocks.append(_Block(*now.body, line, False))
        elif inside == _HEAD or token not in ("{", "}", ";"):
            now.head += [(token, number) for number in lines]
            _bracket(now, token, _HEAD)
        else:
            words = [word for word, _ in now.head]
            now.body = (now.head[0][1] if now.head else line, line)
            end = _parameters(words, now.classes[-1:]) if token == "{" else None
            if end is not None:
                if _has_value(words[:end]):
                    always.update(number for _, number in now.head[:end])
                now.function, now.head = True, []
                _bracket(now, token, _FUNCTION)
                continue
            others.update((line, *(number for _, number in now.head)))
            now.head = []
            if token == "{":
                kind = opens(Around.MEMBERS if inside == Around.MEMBERS else Around.DECLARATIONS, words)
                now.open_ += (kind,)
                now.classes += (_class_name(words) if kind == Around.MEMBERS else "",)
                # What follows the closing brace of an initial value belongs to it, such as the next variable.
                if kind == Around.TEXT and ("=" in words or "(" not in words and words):
                    now.head = [("=", line)]
            elif token == "}" and len(now.open_) > 1:
                now.open_, now.classes = now.open_[:-1], now.classes[:-1]
    others.update(number for _, number in now.head)
    return read


def _bracket(now: _Place, token: str, inside: str) -> None:
    if token in _OPENS:
        now.open_, now.classes = (*now.open_, inside), (*now.classes, "")
    elif token in (")", "]", "}") and len(now.open_) > 1:
        now.open_, now.classes = now.open_[:-1], now.classes[:-1]


def _class_name(words: list[str]) -> str:
    """The name in the head of a class, without what stands in angle brackets and without its base classes."""
    depth, name = 0, ""
    for place, word in enumerate(words):
        depth += (word == "<") - (word == ">")
        if word == ":" and not depth and place and name and ":" not in (words[place - 1], *words[place + 1:place + 2]):
            break
        if not depth and _NAME.fullmatch(word) and word != "final":
            name = word
    return name


def _parameters(words: list[str], class_name: tuple[str, ...]) -> int | None:
    """Where the parameters end in what stands before the body of a function. None if it may be something else."""
    flat, ends, depth = list[str](), list[int](), 0
    for place, word in enumerate(words, 1):
        if word in (")", "]", "}"):
            depth -= 1
            if not depth:
                ends[-1] = place
        else:
            if not depth:
                flat.append(_OPENS.get(word, word))
                ends.append(place)
            depth += word in _OPENS
    at = next((place for place, word in enumerate(flat) if word == "()" and _AFTER.fullmatch(
        "".join(f"{after} " for after in flat[place + 1:]))), None)
    if at is None:
        return None
    before = flat[:at]
    if "operator" in before:
        before = before[:before.index("operator")]
    else:
        if before[-1:] == [">"]:
            before = before[:_before_angles(before)]
        if not before or not _NAME.fullmatch(before[-1]) or before[-1] in _NO_FUNCTION:
            return None
        name = before.pop()
        if (name,) != class_name and before[-2:] != [":", ":"] and not any(
                _NAME.fullmatch(word) and word not in _NO_TYPE for word in before):
            return None
    plain = [word for place, word in enumerate(before)
             if word != "[]" and not (word == "()" and before[place - 1:place] and before[place - 1] in _WITH_ARGUMENTS)]
    if len(plain) == 2 and plain[1] == "()":
        plain = []  # A macro that stands for the type, as in ``API(int) name() {``.
    return None if {"=", "()", "{}"} & set(plain) else ends[at]


def _has_value(words: list[str]) -> bool:
    """Whether a head has a default value, or a number or text that other code can depend on."""
    if "operator" in words:
        name = words.index("operator")
        words = [*words[:name], *words[words.index("(", name):]]
    return any(word == "=" or word[0].isdigit() or word[-1] in "\"'" and word != '"C"' for word in words)


def _before_angles(words: list[str]) -> int:
    """Where the angle bracket opens that the last word closes."""
    depth = 0
    for place in reversed(range(len(words))):
        depth += (words[place] == ">") - (words[place] == "<")
        if not depth:
            return place
    return 0
