"""What stands before a ``{`` in C/C++ code: a second, more patient reading of the blocks the first one left out.

``c_subjects`` reads a block by matching its whole head. One unexpected word there, and the block with everything
in it is passed over: a macro call without a semicolon before a ``namespace``, an export macro in a class head,
``public:`` before a constructor, a specialised template, a call operator. This module looks at the parts of the
head instead. What it can't read either is returned with its lines, so that it is counted and named.
"""
from __future__ import annotations

from bisect import bisect_left
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
import re

CONTAINER, TYPE, FUNCTION = "container", "type", "function"

_TOKEN = re.compile(r"[A-Za-z_]\w*|\d[\w.']*|::|->|\"[^\"]*\"|'[^']*'|\.\.\.|&&|\|\||[=!<>]=|[^\s\w]")
_WORD = re.compile(r"[A-Za-z_]\w*\Z")
_MACRO = re.compile(r"[A-Z_][A-Z0-9_]*\Z")
_ACCESS = frozenset({"public", "protected", "private", "signals", "slots", "Q_SIGNALS", "Q_SLOTS"})
_TYPE_KEYS = frozenset({"class", "struct", "union"})
_WITH_ARGUMENTS = frozenset({"noexcept", "throw", "__attribute__", "__declspec", "alignas", "requires", "__pragma"})
_AFTER_PARAMETERS = frozenset({"const", "volatile", "override", "final", "&", "&&", "try", "mutable", "constexpr"})
_NOT_A_NAME = frozenset({
    "if", "else", "for", "while", "do", "switch", "return", "sizeof", "case", "default", "try", "catch", "alignof",
    "decltype", "typeid", "static_assert", "_Static_assert", "throw", "new", "delete", "alignas", "noexcept",
    "__attribute__", "__declspec", "__pragma", "requires", "template", "explicit", "const", "volatile", "void", "enum",
    "class", "struct", "union", "namespace", "using", "typedef",
})
_NO_DECLARATION = frozenset({"return", ",", "(", "&&", "||", "!", "?", "case", "goto", "throw", "new"})
_CLOSES = {"(": ")", "[": "]", "{": "}"}
_OPEN_INITIALISERS = re.compile(r"\)\s*(?:(?:const|try|noexcept(?:\s*\([^()]*\))?)\s*)*:(?!:)")
_DIRECTIVE = re.compile(r"[ \t]*#[ \t]*(ifdef|ifndef|if|elif|else|endif)\b(.*)")
_BRACE = re.compile(r"[{}]")
_BOUNDARY = re.compile(r"[;{}]")
# Every nested type is read with all that it holds. Blocks deeper than this are unread, so that no file costs more
# than this many readings of its text.
_MOST_NESTED = 64


@dataclass(frozen=True, slots=True)
class Head:
    kind: str
    name: str = ""
    # Where the definition begins in the head: after access labels and macro calls that stand on their own.
    start: int = 0


@dataclass(frozen=True, slots=True)
class Block:
    """A definition by offsets: from the start of its head to behind its closing brace."""
    kind: str
    name: str
    written: str
    start: int
    end: int


@dataclass(frozen=True, slots=True)
class _Tokens:
    words: list[str]
    starts: list[int]
    # Index behind the group that opens at an index: parentheses, brackets, braces and template arguments.
    behind: dict[int, int]
    # The other way round, for template arguments only.
    opened: dict[int, int] = field(default_factory=dict)
    # From here on something stands that can't follow a parameter list (``_ends_head``).
    no_end: set[int] = field(default_factory=set)


def _tokens(head: str) -> _Tokens:
    found = list(_TOKEN.finditer(head))
    values, behind, stack = [item.group() for item in found], {}, []
    for number, value in enumerate(values):
        if value in _CLOSES:
            stack.append((number, _CLOSES[value]))
        elif value in ")]}":
            while stack:
                opened, closing = stack.pop()
                if closing == value:
                    behind[opened] = number + 1
                    break
    angles = _angles(values, behind)
    return _Tokens(values, [item.start() for item in found], {**behind, **angles},
                   {end: start for start, end in angles.items()})


def _angles(values: list[str], behind: Mapping[int, int]) -> dict[int, int]:
    """The template arguments: index of each ``<`` behind a name to the index behind its ``>``."""
    found: dict[int, int] = {}
    levels: list[list[int]] = [[]]  # The open ``<`` of every group around the token.
    closers: list[int] = []
    for number, value in enumerate(values):
        if value == "<":
            levels[-1].append(number)
        elif value == ">" and levels[-1]:
            opened = levels[-1].pop()
            if opened and _WORD.match(values[opened - 1]) and values[opened - 1] != "operator":
                found[opened] = number + 1
        elif value in _CLOSES and number in behind:
            levels.append([])
            closers.append(behind[number] - 1)
        elif value in _CLOSES or value in {";", ")", "]", "}"}:
            if closers and closers[-1] == number:
                closers.pop()
                levels.pop()
            else:
                levels[-1].clear()
    return found


def _top(tokens: _Tokens, start: int, end: int | None = None) -> Iterator[int]:
    """The tokens outside every group, with each group's opening token."""
    end = len(tokens.words) if end is None else end
    while start < end:
        yield start
        start = tokens.behind.get(start, start + 1)


def _skip_lead(tokens: _Tokens) -> int:
    """Behind the access labels and attributes a declaration can follow."""
    at, values = 0, tokens.words
    while at < len(values):
        if values[at] in _ACCESS:
            end = at + 1
            while end < len(values) and _WORD.match(values[end]):
                end += 1
            if end < len(values) and values[end] == ":" and end - at <= 2:
                at = end + 1
                continue
        if values[at] == "[" and values[at + 1:at + 2] == ["["] and at in tokens.behind:
            at = tokens.behind[at]
            continue
        break
    return at


def _own_macros(tokens: _Tokens, at: int, limit: int) -> int:
    """Behind macro calls that stand before the declaration without a semicolon."""
    while (at + 1 < limit and _WORD.match(tokens.words[at]) and tokens.words[at + 1] == "("
           and tokens.words[at] not in _WITH_ARGUMENTS and tokens.words[at] not in _NOT_A_NAME
           and tokens.behind.get(at + 1, limit) < limit):
        at = tokens.behind[at + 1]
    return at


def read_head(head: str) -> Head | None:
    """What the block after ``head`` is, or None if its head can't be read."""
    tokens = _tokens(head)
    values = tokens.words
    if not values:
        return None
    lead = _skip_lead(tokens)
    if lead >= len(values):
        return None
    top = list(_top(tokens, lead))

    def begin(limit: int) -> int:
        return tokens.starts[_own_macros(tokens, lead, limit)]

    if values[-1].startswith('"') and len(values) > 1 and values[-2] == "extern":
        return Head(CONTAINER)
    spaces = [at for at in top if values[at] == "namespace"]
    if spaces and _is_namespace(tokens, spaces[-1] + 1):
        return Head(CONTAINER)
    enums = [at for at in top if values[at] == "enum"]
    if enums and not any(values[at] in {"(", "="} for at in _top(tokens, enums[-1])):
        return None
    assigned = next((at for at in top if values[at] == "=" and values[at - 1:at] != ["operator"]), None)
    if assigned is not None:
        return _assigned(tokens, lead, assigned, begin)
    keys = [at for at in top if values[at] in _TYPE_KEYS]
    if keys and (name := _type_name(tokens, keys[-1] + 1)) is not None:
        return Head(TYPE, name, begin(keys[-1]))
    for at in top:
        if values[at] == "(" and at in tokens.behind and (named := _function(tokens, lead, at)) is not None:
            return Head(FUNCTION, named[0], begin(named[1]))
    return None


def _is_namespace(tokens: _Tokens, at: int) -> bool:
    values = tokens.words
    while at < len(values):
        if at in tokens.behind and values[at] in {"(", "["}:
            at = tokens.behind[at]
        elif _WORD.match(values[at]) or values[at] == "::":
            at += 1
        else:
            return False
    return True


def _assigned(tokens: _Tokens, lead: int, at: int, begin: Callable[[int], int]) -> Head | None:
    """An initialiser. One that ends in the head of a lambda is a function with the name of its variable."""
    values = tokens.words
    opened = next((number for number in _top(tokens, at + 1) if values[number] == "[" and number in tokens.behind
                   and not (_WORD.match(values[number - 1]) or values[number - 1] in {")", "]"})), None)
    before = next((number for number in range(at - 1, lead - 1, -1) if _WORD.match(values[number])), None)
    if opened is None or before is None:
        return None
    end = tokens.behind[opened]
    if end < len(values) and values[end] == "(":
        end = tokens.behind.get(end, len(values) + 1)
    return Head(FUNCTION, values[before], begin(before)) if _ends_head(tokens, end) else None


def _type_name(tokens: _Tokens, at: int) -> str | None:
    values, name = tokens.words, "<anonymous>"
    while at < len(values):
        value = values[at]
        if value == ":":
            return name if name != "<anonymous>" else None
        if value == "[" and at in tokens.behind:
            at = tokens.behind[at]
        elif value == "(" and at in tokens.behind:
            # The arguments of an attribute or export macro: a name still has to follow.
            at, name = tokens.behind[at], "<anonymous>"
            if at >= len(values):
                return None
        elif value == "<" and at in tokens.behind:
            at = tokens.behind[at]
        elif value == "final":
            at += 1
        elif value == "::":
            if at + 1 >= len(values) or not _WORD.match(values[at + 1]):
                return None
            name, at = f"{name}::{values[at + 1]}" if name != "<anonymous>" else values[at + 1], at + 2
        elif _WORD.match(value):
            # ``struct Name FINAL_CLASS``: an attribute macro behind the name.
            if name == "<anonymous>" or _MACRO.match(name) or not ("_" in value and _MACRO.match(value)):
                name = value
            at += 1
        else:
            return None
    return name


def _function(tokens: _Tokens, lead: int, at: int) -> tuple[str, int] | None:
    """The name of the function whose parameter list opens at ``at``, and where that name begins."""
    values = tokens.words
    operator = next((number for number in range(at, max(lead, at - 12) - 1, -1) if values[number] == "operator"), None)
    if operator is not None:
        if at == operator + 1:  # ``operator()``: this pair is part of the name.
            if values[at + 1:at + 3] != [")", "("] or at + 2 not in tokens.behind:
                return None
            name, first, behind = "operator()", operator, tokens.behind[at + 2]
        else:
            said = values[operator + 1:at]
            space = " " if _WORD.match(said[0]) else ""
            name, first, behind = f"operator{space}{''.join(said)}", operator, tokens.behind[at]
    else:
        first, behind = _back_over_arguments(tokens, at - 1, lead), tokens.behind[at]
        if first < lead or not _WORD.match(values[first]) or values[first] in _NOT_A_NAME:
            return None
        name = values[first]
        if first > lead and values[first - 1] == "~":
            name, first = "~" + name, first - 1
    while first - 2 >= lead and values[first - 1] == "::":
        scope = _back_over_arguments(tokens, first - 2, lead)
        if scope < lead or not _WORD.match(values[scope]):
            break
        name, first = f"{values[scope]}::{name}", scope
    if first > lead and values[first - 1] in _NO_DECLARATION or not _ends_head(tokens, behind):
        return None
    return name, first


def _back_over_arguments(tokens: _Tokens, at: int, lead: int) -> int:
    if at >= lead and tokens.words[at] == ">":
        return tokens.opened.get(at + 1, lead) - 1
    return at


def _ends_head(tokens: _Tokens, at: int) -> bool:
    """Whether only what can follow a parameter list stands from ``at`` to the end."""
    values, seen = tokens.words, []
    if at > len(values):
        return False
    while at < len(values) and at not in tokens.no_end:
        value = values[at]
        seen.append(at)
        if value in _AFTER_PARAMETERS:
            at += 1
        elif value == "[" and at in tokens.behind:
            at = tokens.behind[at]
        elif value in _WITH_ARGUMENTS or _MACRO.match(value):
            at += 1
            if at < len(values) and values[at] == "(":
                at = tokens.behind.get(at, len(values) + 1)
        elif value == "->":
            at += 1
            while at < len(values) and values[at] != ":":
                if not (_WORD.match(values[at]) or values[at] in {"::", "*", "&", "&&", "<", "(", "["}):
                    tokens.no_end.update(seen)
                    return False
                at = tokens.behind.get(at, at + 1)
        elif value == ":" and values[-1] in {")", "}", "..."}:
            return True
        else:
            break
    if at != len(values):
        tokens.no_end.update(seen)
    return at == len(values)


def _partners(blanked: str) -> tuple[dict[int, int], bool]:
    found, stack = {}, []
    for match in _BRACE.finditer(blanked):
        if match.group() == "{":
            stack.append(match.start())
        elif stack:
            found[stack.pop()] = match.start()
        else:
            return found, False
    return found, not stack


def one_branch(text: str, blanked: str) -> str:
    """``blanked`` with one branch of each conditional group whose branches open or close braces of their own.

    ``#if A / void f(int x) { / #else / void f() { / #endif`` opens one body, not two. Offsets stay as they are.
    """
    rows, starts, at = text.split("\n"), [], 0
    for row in rows:
        starts.append(at)
        at += len(row) + 1
    groups: list[list[tuple[int, str]]] = []
    blanks = []

    braces = [match.start() for match in _BRACE.finditer(blanked)]
    depths = [0]
    for place in braces:
        depths.append(depths[-1] + (1 if blanked[place] == "{" else -1))
    # For each depth, where the text first comes out below it.
    below, waiting = [len(depths)] * len(depths), []
    for place, depth in enumerate(depths):
        while waiting and depths[waiting[-1]] > depth:
            below[waiting.pop()] = place
        waiting.append(place)

    def balanced(first: int, last: int) -> bool:
        begin, end = bisect_left(braces, starts[first]), bisect_left(braces, starts[last])
        return depths[begin] == depths[end] and below[begin] > end

    for number, row in enumerate(rows):
        match = _DIRECTIVE.match(row) if "#" in row else None
        if match is None:
            continue
        if match[1].startswith("if"):
            groups.append([(number, match[2].strip() if match[1] == "if" else "")])
        elif groups and match[1] == "endif":
            branches = groups.pop()
            ends = [item for item, _ in branches[1:]] + [number]
            spans = [(first, last) for (first, _), last in zip(branches, ends)]
            if len(spans) > 1 and not all(balanced(*span) for span in spans):
                kept = 1 if branches[0][1] == "0" else 0
                blanks += [span for place, span in enumerate(spans) if place != kept]
        elif groups:
            groups[-1].append((number, ""))
    if not blanks:
        return blanked
    lines, done = blanked.split("\n"), 0
    for first, last in sorted(blanks):
        for number in range(max(first, done), last):
            lines[number] = " " * len(lines[number])
        done = max(done, last)
    return "\n".join(lines)


def read_blocks(text: str, blanked: str, known: Mapping[int, str]) -> tuple[list[Block], list[tuple[int, int]]]:
    """The definitions that ``known`` (offset behind a definition -> its kind) does not have, and the unread blocks.

    An unread block is given by the offsets of its head and its end. A block without a statement, such as a list of
    values, holds no code and is not one of them. The work grows with the length of the text, whatever stands in it.
    """
    partners, balanced = _partners(blanked)
    if not balanced:
        blanked = one_branch(text, blanked)
        partners, balanced = _partners(blanked)
        if not balanced:
            partners = _closed(blanked)
    found: list[Block] = []
    unread: list[tuple[int, int]] = []
    regions = [(0, len(blanked), "", 0)]
    while regions:
        begin, end, owner, depth = regions.pop()
        head_start = at = begin
        members = False
        while (match := _BOUNDARY.search(blanked, at, end)) is not None:
            at = match.start()
            if match.group() != "{":
                at = head_start = at + 1
                members = False
                continue
            close = partners.get(at, end)
            stop = min(close + 1, end)
            kind = known.get(stop)
            if kind != FUNCTION and close < end and _after_name(blanked, head_start, at):
                members = members or _OPEN_INITIALISERS.search(blanked, head_start, at) is not None
                if members:
                    at = stop  # ``Name() : member{1} {``: the body is still to come.
                    continue
            head = blanked[head_start:at]
            read = read_head(head) if kind != FUNCTION else None
            if kind == TYPE and (read is None or read.kind != TYPE):
                read = Head(TYPE, "<anonymous>")
            if kind == FUNCTION:
                pass
            elif read is not None and read.kind in {CONTAINER, TYPE} and depth < _MOST_NESTED:
                named = read.kind == TYPE and read.name != "<anonymous>"
                if read.kind == TYPE and kind is None and close < end:
                    found.append(Block(TYPE, read.name, read.name, head_start + read.start, stop))
                regions.append((at + 1, min(close, end), f"{owner}{read.name}::" if named else owner,
                                depth + 1))
            elif read is not None and read.kind == FUNCTION and close < end:
                name = read.name if "::" in read.name else owner + read.name
                found.append(Block(FUNCTION, name, read.name, head_start + read.start, stop))
            elif ";" in blanked[at:stop]:
                unread.append((head_start + len(head) - len(head.lstrip()), stop))
            at = head_start = stop
            members = False
    return found, sorted(unread)


def _after_name(blanked: str, start: int, at: int) -> bool:
    while at > start and blanked[at - 1].isspace():
        at -= 1
    return at > start and (blanked[at - 1] in "_>" or blanked[at - 1].isalnum())


def _closed(blanked: str) -> dict[int, int]:
    """The partners of a text with a closing brace too many: such a brace closes nothing."""
    found, stack = {}, []
    for match in _BRACE.finditer(blanked):
        if match.group() == "{":
            stack.append(match.start())
        elif stack:
            found[stack.pop()] = match.start()
    return found
