"""Edits to C and C++ source that make a claimed issue real, for checking that a statement fails there.

The code is read as tokens. An edit that does not compile, or that changes nothing, costs one attempt.
"""
from __future__ import annotations

import re
from collections.abc import Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass
from itertools import zip_longest
from typing import NamedTuple

from .identity import SourceLocation
from .model import ModelFunction
from .vocabulary import ModelErrorKind, VariantKind

K = ModelErrorKind


@dataclass(frozen=True)
class Edit:
    """A change to one file that keeps every line where it is."""

    kind: VariantKind
    path: str
    line: int
    what: str
    changes: tuple[tuple[int, int, str], ...]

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
    K.CALLEE_PRECONDITION: (("argument", "0"), ("second argument", "(char *)({1}) + 1")),
}
WRONG_VALUES = (("value", "({0}) + 1"), ("value", "!({0})"), ("value", "0"))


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
        return self.text[self.tokens[lo].start:self.tokens[hi - 1].end] if lo < hi else ""

    def change(self, lo: int, hi: int, new: str) -> tuple[int, int, str]:
        return self.tokens[lo].start, self.tokens[hi - 1].end, new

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


def _forced(code: _Code, lo: int, hi: int, new: str) -> tuple[int, int, str]:
    """A condition with a fixed value. What it does besides comparing still happens."""
    acts = any(code.at(i) in ASSIGN | {"++", "--"} or code.at(i + 1) == "(" and code.tokens[i].kind == "word"
               and code.at(i) not in KEYWORDS for i in range(lo, hi))
    text = code.said(lo, hi)
    return code.change(lo, hi, new if not acts else f"(({text}) {'||' if new == '1' else '&&'} {new})")


class _Guard(NamedTuple):
    """A check and the ways to remove it: each part of its condition, then all of it."""

    line: int
    names: set[str]
    ways: tuple[tuple[int, int, str], ...]
    whole: tuple[int, int, str] | None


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
                gone = code.change(first, code.pair[j] + 1, "((void)0)")
                yield _Guard(line, code.names(j, code.pair[j]), (gone,), gone)
        elif word in ("&", "%") and _operand(code, i - 1) and code.tokens[i + 1].kind in ("word", "number"):
            end = i + 2
            while code.at(end) in ("->", ".", "::"):
                end += 2
            yield _Guard(line, code.names(code.primary(i - 1), end), (code.change(i, end, ""),), None)


def _operand(code: _Code, i: int) -> bool:
    """Whether an operand ends here, so that a sign after it takes two operands."""
    return code.at(i) in (")", "]") or code.tokens[i].kind != "sign" and code.at(i) not in KEYWORDS - {"this"}


def _parts(code: _Code, lo: int, hi: int, lines: Collection[int]) -> dict[str, list[tuple[int, int, str]]]:
    """The parts of the claimed lines that a fault can replace. The text is what ``{1}`` stands for."""
    out: dict[str, list[tuple[int, int, str]]] = {}

    def add(role: str, a: int, b: int, other: str = "") -> None:
        if a < b and (a, b, other) not in out.setdefault(role, []):
            out[role].append((a, b, other))

    for i in (i for i in range(lo, hi) if code.tokens[i].line in lines):
        word, before = code.at(i), _operand(code, i - 1)
        if word == "(" and before and code.tokens[i - 1].kind == "word" and i in code.pair:
            args = code.split(i + 1, code.pair[i], ",")
            for a in args:
                add("argument", *a)
            if len(args) > 1:
                add("second argument", *args[1], code.said(*args[0]))
        elif word == "->":
            add("pointer", code.primary(i - 1), i)
        elif word == "[" and before and i in code.pair:
            add("pointer", code.primary(i - 1), i)
            add("index", i + 1, code.pair[i])
        elif word == "*" and not before and (code.tokens[i + 1].kind == "word" or code.at(i + 1) == "("):
            end = code.pair.get(i + 1, i + 1) + 1
            while code.at(end) in ("->", ".", "[", "("):
                end = code.pair.get(end, end + 1) + 1
            add("pointer", i + 1, end)
        elif word in ("+", "-", "*", "<<", "/", "%", ">>") and before:
            add("sum" if word in "+-*" else "quotient" if word in "/%" else "shift", i, i + 1)
        elif word in ("return", "delete") or word in ASSIGN:
            start = i + 3 if code.at(i + 1) == "[" else i + 1
            add("deleted" if word == "delete" else "value", start, code.until(start, (";", ",")))
            if word in ASSIGN and code.back(i, (";",)) == i - 1:
                add("member", i - 1, i)
    used = {name for i in range(lo, hi) if code.tokens[i].line in lines for name in code.names(i, i + 1)}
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
            kinds: Collection[ModelErrorKind]) -> Iterator[tuple[str, tuple[int, int, str]]]:
    parts = _parts(code, lo, hi, lines)
    for row in zip_longest(*([FAULTS.get(k, ()) for k in sorted(kinds)] or [WRONG_VALUES])):
        for role, template in filter(None, row):
            found = parts.get(role, [])
            if role == "argument" and K.OUT_OF_BOUNDS_WRITE not in kinds:
                found = [*found[1:], *found[:1]]
            for a, b, other in found:
                new = template.format(code.said(a, b), other)
                yield code.said(a, b), code.change(a, b, new if code.tokens[a].kind == "sign" and b == a + 1 or not new
                                                   else f"({new})")


def _hops(code: _Code, lo: int, hi: int, lines: Collection[int]) -> dict[str, int]:
    """Names on the claimed lines, and names whose values reach them through that many assignments."""
    hops = {name: 0 for i in range(lo, hi) if code.tokens[i].line in lines for name in code.names(i, i + 1)}
    flows = [(code.names(code.back(i, (";", ",")), i), code.names(i, code.until(i, (";",))))
             for i in range(lo, hi) if code.at(i) in ASSIGN]
    for n in range(1, 5):
        for target, source in flows:
            if any(hops.get(name, n) < n for name in target):
                for name in source:
                    hops.setdefault(name, n)
    return hops


def candidate_edits(files: Mapping[str, str], functions: Sequence[ModelFunction], locations: Sequence[SourceLocation],
                    kinds: Collection[ModelErrorKind]) -> Iterator[Edit]:
    """Edits that could make the claimed failure happen: missing checks first, then faults put in.

    Checks on the values used at the claimed place come before other checks, nearest first.
    """
    near: list[Edit] = []
    together: list[Edit] = []
    faults: list[Edit] = []
    rest: list[Edit] = []
    codes = {path: _Code(text) for path, text in files.items()}
    for f in functions:
        if f.source_path not in codes or f.start_line is None or f.end_line is None:
            continue
        path, code = f.source_path, codes[f.source_path]
        inside = [i for i, t in enumerate(code.tokens) if f.start_line <= t.line <= f.end_line]
        if not inside:
            continue
        lo, hi = inside[0], inside[-1] + 1
        lines = {n for p in locations if p.path == path and p.start_line
                 for n in range(p.start_line, (p.end_line or p.start_line) + 1) if f.start_line <= n <= f.end_line}
        if not lines and any(p.path == path and not p.start_line and p.function == f.qualified_name for p in locations):
            lines = set(range(f.start_line, f.end_line + 1))

        def removed(guard: _Guard, change: tuple[int, int, str], path: str = path, code: _Code = code) -> Edit:
            old = " ".join(code.text[change[0]:change[1]].split())[:300]
            what = f"`{old}` replaced by `{' '.join(change[2].split())[:300]}`" if change[2] else f"`{old}` removed"
            return Edit(VariantKind.GUARD_REMOVED, path, guard.line, what, (change,))

        hops = _hops(code, lo, hi, lines)
        guards = sorted(_guards(code, lo, hi, lines), key=lambda g: (
            g.line > max(lines, default=0), min((hops.get(n, 9) for n in g.names), default=9), -g.line))
        relevant = [g for g in guards if lines and g.line <= max(lines) and any(n in hops for n in g.names)]
        near += [removed(g, way) for g in relevant for way in g.ways]
        rest += [removed(g, way) for g in guards if g not in relevant for way in g.ways]
        whole = tuple(g.whole for g in relevant if g.whole)
        if len(whole) > 1:
            together.append(Edit(VariantKind.GUARD_REMOVED, path, min(lines), "all checks on the values used here removed",
                                 whole))
        faults += [Edit(VariantKind.SEEDED_FAULT, path, code.text.count("\n", 0, change[0]) + 1,
                        f"`{' '.join(old.split())[:300]}` replaced by `{' '.join(change[2].split())[:300]}`"
                        if change[2] else f"`{' '.join(old.split())[:300]}` removed", (change,))
                   for old, change in _faults(code, lo, hi, lines, kinds)] if lines else []
    # Versions of a function share their lines, so each edit is found once for each of them.
    near, faults = list(dict.fromkeys(near)), list(dict.fromkeys(faults))
    seen = set()
    for edit in (*near[:6], *together, *faults[:6], *near[6:], *faults[6:], *rest):
        if (edit.path, edit.changes) not in seen:
            seen.add((edit.path, edit.changes))
            yield edit
