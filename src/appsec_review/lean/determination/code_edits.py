"""Edits to C and C++ source that make a claimed issue real, for checking that a statement fails there.

The code is read as tokens. An edit that does not compile, or that changes nothing, costs one attempt.
"""
from __future__ import annotations

import re
from bisect import bisect_left
from collections.abc import Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from itertools import zip_longest
from typing import NamedTuple

from .identity import SourceLocation
from .model import ModelFunction
from .vocabulary import ModelErrorKind, RunEnding, VariantKind

K = ModelErrorKind


#: Where a file changes, from one character to another, and the new text there.
Change = tuple[int, int, str]


@dataclass(frozen=True)
class Edit:
    """A change to one file that keeps every line where it is."""

    kind: VariantKind
    path: str
    line: int
    what: str
    changes: tuple[Change, ...]

    def apply(self, text: str) -> str:
        for start, end, new in sorted(self.changes, reverse=True):
            text = text[:start] + new + "\n" * text.count("\n", start, end) + text[end:]
        return text


class Token(NamedTuple):
    text: str
    start: int
    end: int
    line: int
    kind: str


TOKEN = re.compile(
    r"""(?P<skip>\s+|//[^\n]*|/\*.*?\*/|^[ \t]*\#(?:\\.|[^\n\\])*)
      |(?P<text>R"(?P<mark>[^(\s]*)\(.*?\)(?P=mark)"|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')
      |(?P<word>[A-Za-z_]\w*)
      |(?P<number>\.?\d(?:[eEpP][+-]|[\w.]|'\w)*)
      |(?P<sign>->|\+\+|--|<<=|>>=|<<|>>|[<>=!]=|&&|\|\||[-+*/%&|^]=|::|\.\.\.|.)""",
    re.X | re.S | re.M,
)
EXITS = ("return", "break", "continue", "throw", "goto")
KEYWORDS = frozenset((*EXITS, *"""if else for while do switch case default sizeof alignof new delete const constexpr
    static struct class enum union void bool char short int long float double signed unsigned auto this nullptr true
    false static_cast reinterpret_cast const_cast dynamic_cast catch try operator typename template""".split()))
ASSIGN = frozenset("= += -= *= /= %= &= |= ^= <<= >>=".split())
CLAMPS = re.compile(r"(?i)(min|max|clamp|minimum|maximum|limit)")
CHECKS = re.compile(r"(?i)(?!static_)\w*assert\w*|D?CHECK\w*|ENSURE\w*|VERIFY\w*|REQUIRE\w*")
#: A check that compares its first two arguments.
COMPARES = re.compile(r"(?i)_(eq|ne|lt|le|gt|ge)$")

#: Which argument is the format, for the functions of the C library that take one and write text.
FORMATS = {"printf": 0, "vprintf": 0, "fprintf": 1, "dprintf": 1, "sprintf": 1, "syslog": 1, "vfprintf": 1,
           "vsprintf": 1, "snprintf": 2, "vsnprintf": 2}
#: A format that asks for more than a call passes. Its variable is volatile: no compiler warning stops the build, and
#: the text doesn't become a constant, which has no model if it is wrong.
_WRONG = '__extension__ ({{ const char *volatile wrong = "' + "%s" * 12 + '"; wrong; }})'

#: How to make each kind of failure happen on a line: which part of the line to replace, and by what.
_BEYOND = (("index", "({0}) + 1024"), ("pointer", "({0}) + 1"), ("argument", "({0}) + 1024"),
           ("argument", "(char *)({0}) + 1024"), ("pointer", "({0}) + 1024"), ("member", "(this + 1)->{0}"))
_FREED = (("pointer", "__builtin_free((void *)({0})), ({0})"), ("argument", "__builtin_free((void *)({0})), ({0})"),
          ("deleted", "__builtin_free((void *)({0})), ({0})"))
#: A null pointer in a variable. The compiler would turn a plain one into a constant address.
_NULL = "__extension__ ({{ __typeof__(&*({0})) none = 0; none; }})"
FAULTS: dict[ModelErrorKind, tuple[tuple[str, str], ...]] = {
    K.OUT_OF_BOUNDS_READ: _BEYOND,
    K.OUT_OF_BOUNDS_WRITE: _BEYOND,
    K.NULL_DEREFERENCE: (("pointer", _NULL), ("argument", "0")),
    K.DANGLING_POINTER: _FREED,
    K.INVALID_FREE: (*_FREED[1:], ("pointer", "__builtin_free((char *)({0}) + 1), ({0})")),
    K.UNINITIALIZED_READ: (("initial value", ""),),
    K.MISALIGNED_ACCESS: (("pointer", "(__typeof__(&*({0})))((char *)({0}) + 1)"),),
    K.SIGNED_OVERFLOW: (("sum", "{0} 2147483647 {0}"), ("sum", "{0} 9223372036854775807 {0}")),
    K.DIVISION_BY_ZERO: (("quotient", "{0} 0 *"),),
    K.INVALID_SHIFT: (("shift", "{0} 64 +"),),
    K.INVALID_POINTER_ARITHMETIC: (("pointer", _NULL + " + 1"),),
    K.UNREACHABLE_EXECUTED: (("argument", "__builtin_unreachable(), ({0})"), ("value", "__builtin_unreachable(), ({0})")),
    K.CALLEE_PRECONDITION: (("format", _WRONG), ("argument", "0"), ("second argument", "(char *)({1}) + 1")),
}
#: The same for each way in which a call can stop the program.
STOPS: dict[RunEnding, tuple[tuple[str, str], ...]] = {
    ending: (("statement", f"{stop}; "), ("value", f"{stop}, ({{0}})"), ("argument", f"{stop}, ({{0}})"))
    for ending, stop in ((RunEnding.ABORTS, "__builtin_abort()"), (RunEnding.THROWS, "throw 0"))
}
STOPS[RunEnding.ABORTS] = (("check", "0"), *STOPS[RunEnding.ABORTS])
#: What a removed check leaves.
_GONE = "((void)0)"
WRONG_VALUES = (("value", "({0}) + 1"), ("value", "!({0})"), ("value", "0"))
#: True, and read anew in every round. An optimizer may delete an endless loop that does nothing else.
_ON = "__extension__ ({ volatile char on = 1; on; })"


class _Code:
    """The tokens of one file, without comments and preprocessor lines."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.tokens: list[Token] = []
        self.pair: dict[int, int] = {}
        line, at, opened = 1, 0, []
        for m in TOKEN.finditer(text):
            line, at = line + text.count("\n", at, m.start()), m.start()
            if m.lastgroup == "skip":
                continue
            if m[0] in ("(", "[", "{"):
                opened.append(len(self.tokens))
            elif m[0] in (")", "]", "}") and opened:
                self.pair[opened[-1]] = len(self.tokens)
                self.pair[len(self.tokens)] = opened.pop()
            self.tokens.append(Token(m[0], m.start(), m.end(), line, m.lastgroup or ""))

    def at(self, i: int) -> str:
        return self.tokens[i].text if 0 <= i < len(self.tokens) else ""

    def said(self, lo: int, hi: int) -> str:
        """The code of a range on one line and without comments, so that repeating it moves no other line."""
        out = ""
        for i in range(lo, hi):
            gap = self.text[self.tokens[i - 1].end:self.tokens[i].start] if i > lo else ""
            out += (gap if "\n" not in gap and not gap.strip() else " ") + self.at(i)
        return out

    def change(self, lo: int, hi: int, new: str) -> Change:
        return self.tokens[lo].start, self.tokens[hi - 1].end, new

    def words(self, change: Change) -> str:
        """A change in words."""
        if change[0] == change[1]:
            return f"`{change[2].strip()}` put in"
        old = self.said(*(bisect_left(self.tokens, at, key=lambda t: t.start) for at in change[:2]))[:300]
        return f"`{old}` replaced by `{' '.join(change[2].split())[:300]}`" if change[2] else f"`{old}` removed"

    def line(self, change: Change) -> int:
        return self.tokens[bisect_left(self.tokens, change[0], key=lambda t: t.start)].line

    def names(self, lo: int, hi: int) -> set[str]:
        """Variables and members named in a range, not functions, types in casts or keywords."""
        return {t.text for i, t in enumerate(self.tokens[lo:hi], lo)
                if t.kind == "word" and t.text not in KEYWORDS and self.at(i + 1) not in ("(", "::")}

    def split(self, lo: int, hi: int, mark: str) -> list[tuple[int, int]]:
        """The parts of a range between marks that are not inside brackets."""
        out, i, start = [], lo, lo
        while i < hi:
            if self.at(i) == mark:
                out.append((start, i))
                start = i + 1
            i = self.pair.get(i, i) + 1 if self.at(i) in ("(", "[", "{") else i + 1
        return [*out, (start, hi)]

    def until(self, i: int, marks: Collection[str]) -> int:
        """The first of some marks from ``i`` on, or the end of the enclosing bracket."""
        while i < len(self.tokens) and self.at(i) not in marks and self.at(i) not in (")", "]", "}"):
            i = self.pair.get(i, i) + 1 if self.at(i) in ("(", "[", "{") else i + 1
        return i

    def back(self, i: int, marks: Collection[str]) -> int:
        """Where the expression that ends before ``i`` starts, going back to one of some marks."""
        while i > 0 and self.at(i - 1) not in marks and self.at(i - 1) not in ("(", "[", "{", "}"):
            i = self.pair.get(i - 1, i - 1) if self.at(i - 1) in (")", "]") else i - 1
        return i

    def statement(self, i: int) -> int:
        """The end of the statement that starts at ``i``."""
        word = self.at(i)
        if word == "{":
            return self.pair.get(i, i) + 1
        if word in ("if", "for", "while", "switch"):
            j = i + 2 if self.at(i + 1) == "constexpr" else i + 1
            end = self.statement(self.pair.get(j, j) + 1)
            return self.statement(end + 1) if word == "if" and self.at(end) == "else" else end
        if word in ("do", "try", "else"):
            i = self.statement(i + 1)
        return self.until(i, (";",)) + 1

    def primary(self, i: int) -> int:
        """Where the expression with members, calls and elements that ends at ``i`` starts."""
        while True:
            if self.at(i) in (")", "]"):
                i = self.pair.get(i, i)
                if self.at(i) == "[" or self.tokens[i - 1].kind == "word" and self.at(i - 1) not in KEYWORDS:
                    i -= 1
                    continue
                return i
            if self.at(i - 1) not in ("->", ".", "::"):
                return i
            i -= 2

    def onward(self, i: int) -> int:
        """The end of the expression with members, calls and elements that starts at ``i``."""
        end = self.pair.get(i, i) + 1
        while self.at(end) in ("->", ".", "::", "[", "("):
            end = self.pair.get(end, end + 1) + 1
        return end


def _forced(code: _Code, lo: int, hi: int, new: str) -> Change:
    """A condition with a fixed value. What it does besides comparing still happens."""
    acts = any(code.at(i) in ASSIGN | {"++", "--"} or code.at(i + 1) == "(" and code.tokens[i].kind == "word"
               and code.at(i) not in KEYWORDS for i in range(lo, hi))
    text = code.said(lo, hi)
    return code.change(lo, hi, new if not acts else f"(({text}) {'||' if new == '1' else '&&'} {new})")


class _Guard(NamedTuple):
    """A check and the ways to remove it: each part of its condition, then all of it."""

    line: int
    names: set[str]
    ways: tuple[Change, ...]
    whole: Change | None


def _guards(code: _Code, lo: int, hi: int, lines: Collection[int]) -> Iterator[_Guard]:
    for i in range(lo, hi):
        word, line = code.at(i), code.tokens[i].line
        if word in ("if", "while", "for"):
            j = i + 2 if code.at(i + 1) == "constexpr" else i + 1
            end = code.pair.get(j, j)
            parts = code.split(j + 1, end, ";")
            if code.at(j) != "(" or word == "for" and len(parts) != 3:
                continue
            a, b = parts[1] if word == "for" else parts[-1]
            if a >= b:
                continue
            inside = any(t.line in lines for t in code.tokens[end + 1:code.statement(end + 1)])
            itself = any(t.line in lines for t in code.tokens[i:end])
            # The claimed line is reached through the body, or by not entering it.
            values = ("1", "0") if itself else ("1",) if inside else ("0",)
            ways = []
            for value in values:
                clauses = code.split(a, b, "&&" if value == "1" else "||")
                ways += [_forced(code, *c, value) for c in clauses if len(clauses) > 1]
            whole = [_forced(code, a, b, value) for value in values] if inside or not itself else []
            yield _Guard(line, code.names(a, b), (*ways, *whole), whole[0] if whole else None)
        elif word == "?":
            a, b = code.back(i, (";", ",", ":", "return", *ASSIGN)), code.until(i + 1, (";", ","))
            colon = code.until(i + 1, (":",))
            if code.at(colon) == ":":
                arms = [code.change(a, b, f"({code.said(*arm)})") for arm in ((i + 1, colon), (colon + 1, b))]
                yield _Guard(line, code.names(a, b), tuple(arms), None)
        elif code.tokens[i].kind == "word" and code.at(i + 1) in ("(", "<"):
            j = i + 1
            if code.at(j) == "<":
                j = next((k + 1 for k in range(j, min(j + 8, hi)) if code.at(k) == ">"), j)
            if code.at(j) != "(" or j not in code.pair:
                continue
            args, first = code.split(j + 1, code.pair[j], ","), code.primary(i)
            if CLAMPS.fullmatch(word) and len(args) > 1:
                ways = [code.change(first, code.pair[j] + 1, f"({code.said(*a)})") for a in args]
                yield _Guard(line, code.names(j, code.pair[j]), tuple(ways), None)
            elif CHECKS.fullmatch(word) and code.at(first - 1) in (";", "{", "}", ")", ":", "else"):
                gone = code.change(first, code.pair[j] + 1, _GONE)
                yield _Guard(line, code.names(j, code.pair[j]), (gone,), gone)
        elif word in ("&", "%") and _operand(code, i - 1) and code.tokens[i + 1].kind in ("word", "number"):
            end = i + 2
            while code.at(end) in ("->", ".", "::"):
                end += 2
            yield _Guard(line, code.names(code.primary(i - 1), end), (code.change(i, end, ""),), None)


def _operand(code: _Code, i: int) -> bool:
    """Whether an operand ends here, so that a sign after it takes two operands."""
    return code.at(i) in (")", "]") or code.tokens[i].kind != "sign" and code.at(i) not in KEYWORDS - {"this"}


def _starts(code: _Code, i: int) -> bool:
    """Whether a statement starts here, so that another one fits before it."""
    before, word = code.at(i - 1), code.at(i)
    if word in ("}", ";", ")", ",", "else", "case", "default", "catch") or code.at(code.until(i, ())) != "}":
        return False
    if before == "{":
        return code.at(i - 2) in (")", "]", "else", "do", "try", ";", "}", ":", "const", "noexcept", "override", "final")
    if before == ")" and i - 1 in code.pair:
        # With two statements before it, an ``else`` has no ``if``.
        return code.at(code.pair[i - 1] - 1) in ("if", "for", "while", "constexpr") and code.at(code.statement(i)) != "else"
    return before in (";", "}", "else")


def _parts(code: _Code, lo: int, hi: int, lines: Collection[int]) -> dict[str, list[Change]]:
    """The parts of the claimed lines that a fault can replace. The text is what ``{1}`` stands for.

    The part of a ``statement`` is empty: something can be put in there.
    """
    out: dict[str, list[Change]] = {}

    def add(role: str, a: int, b: int, other: str = "") -> None:
        if a < b and (a, b, other) not in out.setdefault(role, []):
            out[role].append((a, b, other))

    for i in (i for i in range(lo, hi) if code.tokens[i].line in lines):
        word, before = code.at(i), _operand(code, i - 1)
        if i > lo and _starts(code, i):
            out.setdefault("statement", []).append((i, i, ""))
        if word == "(" and before and code.tokens[i - 1].kind == "word" and i in code.pair:
            args = code.split(i + 1, code.pair[i], ",")
            for n, a in enumerate(args):
                add("argument", *a)
                literal = a[0] < a[1] and code.tokens[a[0]].kind == "text" and "%" in code.said(*a)
                if literal or n == FORMATS.get(code.at(i - 1)):
                    add("format", *a)
            if CHECKS.fullmatch(code.at(i - 1)) and not COMPARES.search(code.at(i - 1)):
                add("check", *args[0])
            if len(args) > 1:
                add("second argument", *args[1], code.said(*args[0]))
        elif word == "->":
            add("pointer", code.primary(i - 1), i)
        elif word == "[" and before and i in code.pair:
            add("pointer", code.primary(i - 1), i)
            add("index", i + 1, code.pair[i])
        elif word == "*" and not before and (code.tokens[i + 1].kind == "word" or code.at(i + 1) == "("):
            add("pointer", i + 1, code.onward(i + 1))
        elif word in ("+", "-", "*", "<<", "/", "%", ">>") and before:
            add("sum" if word in "+-*" else "quotient" if word in "/%" else "shift", i, i + 1)
        elif word in ("return", "delete") or word in ASSIGN:
            start = i + 3 if code.at(i + 1) == "[" else i + 1
            add("deleted" if word == "delete" else "value", start, code.until(start, (";", ",")))
            if word in ASSIGN and code.back(i, (";",)) == i - 1:
                add("member", i - 1, i)
    used = _named(code, lo, hi, lines)
    for i in (i for i in range(lo, hi) if code.tokens[i].line not in lines):
        if code.at(i) == "=":
            start, end = code.back(i, (";",)), code.until(i, (";",))
            if code.names(start, i) & used:
                add("initial value", i if code.tokens[start + 1].kind == "word" or code.at(start + 1) == "*"
                    else start, end)
        elif code.at(i) == "memset" and i + 1 in code.pair and code.names(i + 1, code.pair[i + 1]) & used:
            add("initial value", i, code.pair[i + 1] + 1)
    return out


def _faults(code: _Code, lo: int, hi: int, lines: Collection[int],
            kinds: Collection[ModelErrorKind], endings: Collection[RunEnding]) -> Iterator[Change]:
    parts = _parts(code, lo, hi, lines)
    ways = [*(FAULTS.get(k, ()) for k in sorted(kinds)), *(STOPS.get(e, ()) for e in sorted(endings))]
    for row in zip_longest(*(ways or [WRONG_VALUES])):
        for role, template in filter(None, row):
            found = parts.get(role, [])
            if role == "argument" and K.OUT_OF_BOUNDS_WRITE not in kinds:
                found = [*found[1:], *found[:1]]
            for a, b, other in found:
                if a == b:
                    yield code.tokens[a].start, code.tokens[a].start, template
                    continue
                new = template.format(code.said(a, b), other)
                yield code.change(a, b, new if code.tokens[a].kind == "sign" and b == a + 1 or not new else f"({new})")


def _named(code: _Code, lo: int, hi: int, lines: Collection[int]) -> set[str]:
    return {name for i in range(lo, hi) if code.tokens[i].line in lines for name in code.names(i, i + 1)}


def _hops(code: _Code, lo: int, hi: int, names: Iterable[str]) -> dict[str, int]:
    """The given names, and names whose values reach them through that many assignments."""
    hops = dict.fromkeys(names, 0)
    flows = [(code.names(code.back(i, (";", ",")), i), code.names(i, code.until(i, (";",))))
             for i in range(lo, hi) if code.at(i) in ASSIGN]
    for n in range(1, 5):
        for target, source in flows:
            if any(hops.get(name, n) < n for name in target):
                for name in source:
                    hops.setdefault(name, n)
    return hops


class _Loop(NamedTuple):
    """A loop with a condition, as ranges of tokens. Only a ``for`` has a step."""

    start: int
    test: tuple[int, int]
    step: tuple[int, int]
    body: tuple[int, int]

    @property
    def end(self) -> int:
        return max(self.test[1], self.body[1])


def _loops(code: _Code, lo: int, hi: int) -> Iterator[_Loop]:
    tails = set()
    for i in range(lo, hi):
        word = code.at(i)
        if word == "do":
            tail = code.statement(i + 1)
            if code.at(tail) == "while" and code.at(tail + 1) == "(":
                tails.add(tail)
                end = code.pair.get(tail + 1, tail + 2)
                yield _Loop(i, (tail + 2, end), (end, end), (i + 1, tail))
        elif word in ("while", "for") and i not in tails and code.at(i + 1) == "(":
            end = code.pair.get(i + 1, i + 2)
            parts = code.split(i + 2, end, ";")
            if word == "while" or len(parts) == 3:
                yield _Loop(i, parts[1] if word == "for" else parts[0], parts[2] if word == "for" else (end, end),
                            (end + 1, code.statement(end + 1)))


def _target(code: _Code, lo: int, hi: int) -> str:
    """The variable or member that an assignment to a range changes."""
    name = ""
    while lo < hi:
        name = code.at(lo) if code.tokens[lo].kind == "word" else name
        lo = code.pair.get(lo, lo) + 1 if code.at(lo) == "[" else lo + 1
    return name


def _apart(changes: Iterable[Change]) -> tuple[Change, ...]:
    """Changes to make together. One that overlaps an earlier one is left out."""
    out: list[Change] = []
    for change in sorted(changes):
        if not out or change[0] >= out[-1][1]:
            out.append(change)
    return tuple(out)


def _endless(code: _Code, loop: _Loop) -> list[tuple[Change, ...]]:
    """Changes that could keep a loop from ending: no progress, no way out of its body, a test that always holds.

    Without progress the loop repeats one round. With only another test it soon breaks memory instead,
    which shows nothing about a claim that it never ends.
    """
    def within(*words: str) -> list[tuple[int, int]]:
        return [(i, code.statement(i)) for i in range(*loop.body) if code.at(i) in words]

    inner, switches = within("for", "while", "do"), within("switch")
    exits = [i for i in range(*loop.body) if code.at(i) in ("break", "return", "goto", "throw")
             and not any(a <= i < b for a, b in (*inner, *(switches if code.at(i) == "break" else ())))]
    deciding = code.names(*loop.test)
    for a, b in within("if"):
        if any(a <= i < b for i in exits):
            deciding |= code.names(a + 2, code.pair.get(a + 1, a + 2))
    deciding = set(_hops(code, loop.start, loop.end, deciding))

    progress = [code.change(*loop.step, "")] if loop.step[0] < loop.step[1] else []
    others = []
    for i in sorted({*range(*loop.test), *range(*loop.body)}):
        if code.at(i) in ("++", "--"):
            before = code.tokens[i + 1].kind != "word" and code.at(i + 1) != "(" and _operand(code, i - 1)
            if _target(code, *((code.primary(i - 1), i) if before else (i + 1, code.onward(i + 1)))) in deciding:
                progress.append(code.change(i, i + 1, ""))
        elif code.at(i) in ASSIGN:
            start, end = code.primary(i - 1), code.until(i + 1, (";", ","))
            while code.at(start - 1) == "*" and not _operand(code, start - 2):
                start -= 1
            name, left = _target(code, start, i), code.said(start, i)
            # Not a declaration, and nothing happens twice when the left side is read as well.
            if name in deciding and not re.search(r"\+\+|--|\(", left) and (
                    code.at(start - 1) in (*";{})(,:?", "else", "do", "&&", "||", "=")):
                same = code.change(i, end, f"= ((void)({code.said(i + 1, end)}), {left})")
                (progress if code.at(i) != "=" or name in code.names(i + 1, end) else others).append(same)
    stays = [code.change(i, code.until(i, (";",)), "continue") for i in exits]
    test = [_forced(code, *loop.test, "1")] if code.said(*loop.test) not in ("", "1", "true") else []
    alone = [(change,) for change in (*progress, *stays, *test)]
    ways = [*alone[:1], _apart([*progress, *stays]), *alone[1:], _apart([*test, *stays]), *((c,) for c in others)]
    return list(dict.fromkeys(way for way in ways if way))


class _Body(NamedTuple):
    """A function's tokens in its file, and the claimed lines in it."""

    path: str
    code: _Code
    lo: int
    hi: int
    lines: set[int]


def _bodies(files: Mapping[str, str], functions: Sequence[ModelFunction],
            locations: Sequence[SourceLocation]) -> Iterator[_Body]:
    codes = {path: _Code(text) for path, text in files.items()}
    for f in functions:
        if f.source_path not in codes or f.start_line is None or f.end_line is None:
            continue
        path, code = f.source_path, codes[f.source_path]
        inside = [i for i, t in enumerate(code.tokens) if f.start_line <= t.line <= f.end_line]
        if not inside:
            continue
        lines = {n for p in locations if p.path == path and p.start_line
                 for n in range(p.start_line, (p.end_line or p.start_line) + 1) if f.start_line <= n <= f.end_line}
        if not lines and any(p.path == path and not p.start_line and p.function == f.qualified_name for p in locations):
            lines = set(range(f.start_line, f.end_line + 1))
        yield _Body(path, code, inside[0], inside[-1] + 1, lines)


def _loop_edits(bodies: Iterable[_Body]) -> Iterator[Edit]:
    """Edits to the loops around the claimed lines, innermost first, or else to those of the same functions."""
    around, beside, others = [], [], []
    for body in bodies:
        for loop in _loops(body.code, body.lo, body.hi):
            claimed = any(t.line in body.lines for t in body.code.tokens[loop.start:loop.end])
            (around if claimed else beside if body.lines else others).append((body.path, body.code, loop))
    around.sort(key=lambda row: row[2].end - row[2].start)
    chosen = around or beside or others

    def edit(path: str, code: _Code, loop: _Loop, changes: tuple[Change, ...]) -> Edit:
        at, tested = code.tokens[loop.test[0]].start, loop.test[0] < loop.test[1]
        made = _apart([(at, at, f"(void){_ON}, " if tested else _ON), *changes])
        return Edit(VariantKind.SEEDED_FAULT, path, code.line(changes[0]), ", ".join(map(code.words, made)), made)

    for row in zip_longest(*([edit(path, code, loop, changes) for changes in _endless(code, loop)]
                             for path, code, loop in chosen)):
        yield from filter(None, row)


def candidate_edits(files: Mapping[str, str], functions: Sequence[ModelFunction], locations: Sequence[SourceLocation],
                    kinds: Collection[ModelErrorKind], endings: Collection[RunEnding] = ()) -> Iterator[Edit]:
    """Edits that could make the claimed failure happen: missing checks first, then faults put in.

    Checks on the values used at the claimed place come before other checks, nearest first. If the claim
    is only that a call never ends, only its loops change.
    """
    bodies = _bodies(files, functions, locations)
    # Versions of a function share their lines, so each edit is found once for each of them.
    seen = set()
    endless = not kinds and set(endings) == {RunEnding.NEVER_ENDS}
    for edit in _loop_edits(bodies) if endless else _fault_edits(bodies, kinds, endings):
        if (edit.path, edit.changes) not in seen:
            seen.add((edit.path, edit.changes))
            yield edit


def _fault_edits(bodies: Iterable[_Body], kinds: Collection[ModelErrorKind],
                 endings: Collection[RunEnding]) -> Iterator[Edit]:
    near: list[Edit] = []
    together: list[Edit] = []
    faults: list[Edit] = []
    rest: list[Edit] = []
    for path, code, lo, hi, lines in bodies:
        def removed(guard: _Guard, change: Change, path: str = path, code: _Code = code) -> Edit:
            return Edit(VariantKind.GUARD_REMOVED, path, guard.line, code.words(change), (change,))

        hops = _hops(code, lo, hi, _named(code, lo, hi, lines))
        guards = sorted(_guards(code, lo, hi, lines), key=lambda g: (
            g.line > max(lines, default=0), min((hops.get(n, 9) for n in g.names), default=9), -g.line))
        if RunEnding.ABORTS in endings:
            # The claimed check is what stops the program. Without it nothing does.
            guards = [g for g in guards if g.line not in lines or g.whole is None or g.whole[2] != _GONE]
        relevant = [g for g in guards if lines and g.line <= max(lines) and any(n in hops for n in g.names)]
        near += [removed(g, way) for g in relevant for way in g.ways]
        rest += [removed(g, way) for g in guards if g not in relevant for way in g.ways]
        whole = tuple(g.whole for g in relevant if g.whole)
        if len(whole) > 1:
            together.append(Edit(VariantKind.GUARD_REMOVED, path, min(lines), "all checks on the values used here removed",
                                 whole))
        faults += [Edit(VariantKind.SEEDED_FAULT, path, code.line(change), code.words(change), (change,))
                   for change in _faults(code, lo, hi, lines, kinds, endings)] if lines else []
    near, faults = list(dict.fromkeys(near)), list(dict.fromkeys(faults))
    yield from (*near[:6], *together, *faults[:6], *near[6:], *faults[6:], *rest)
