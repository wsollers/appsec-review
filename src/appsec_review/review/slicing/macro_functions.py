"""C and C++ function definitions written through a macro, found by text.

``COMMAND( Name, "description", 0 ) { ... }`` is a function after preprocessing, but not to a parser that never
expands macros: tree-sitter reports its body as a block outside every function. :func:`macro_definitions` finds
these bodies. A match is a guess about the macro, so the rule is narrow. It accepts a body only when

- it opens at file, namespace, ``extern "C"`` or class scope,
- the header is exactly ``identifier ( balanced arguments )``, and the identifier is no keyword. Only complete
  macro calls on earlier lines may stand between it and the end of the previous declaration,
- the body closes, holds at least one statement, and defines no function of its own (then it is a namespace-like
  block). A body followed by ``;`` could be a type or a table; it needs a control statement at its top level.

Preprocessor lines are never code. Each branch of a conditional starts from the state at its ``#if``, and the first
branch (for ``#if 0`` the next one) decides what follows ``#endif``, so braces repeated per branch stay balanced.
"""
from __future__ import annotations

from bisect import bisect_right
from collections.abc import Sequence
from dataclasses import dataclass, field
from functools import lru_cache
import re

_TOKEN = re.compile(r"""
    (?P<comment>//(?:\\\n|[^\n])*|/\*.*?(?:\*/|\Z))
  | (?P<directive>^[^\S\n]*\#[^\S\n]*(?P<command>\w*)
        (?P<rest>(?://(?:\\\n|[^\n])*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|\\\n|[^\n])*))
  | (?P<string>(?:u8|[uUL])?R"(?P<tag>[^()\\\s]{0,16})\(.*?\)(?P=tag)"|(?:u8|[uUL])?"(?:\\.|[^"\\\n])*"?)
  | (?P<char>(?:u8|[uUL])?'(?:\\.|[^'\\\n])*'?)
  | (?P<word>[A-Za-z_]\w*)
  | (?P<number>\.?\d(?:'?[\w.])*)
  | (?P<mark>::|\S)
""", re.VERBOSE | re.DOTALL | re.MULTILINE)

_CONTROL = frozenset({"if", "for", "while", "do", "switch", "return", "goto", "try"})
_KEYWORDS = _CONTROL | frozenset(
    "else case default break continue catch throw new delete sizeof alignof alignas decltype typeof typeid noexcept "
    "requires operator template typename using typedef namespace extern enum struct union class static_assert "
    "_Static_assert _Alignas _Alignof _Generic asm __asm __asm__ __attribute__ __attribute __declspec __try __except "
    "__finally explicit constexpr consteval constinit co_await co_return co_yield defined and or not".split())
_NO_NAME = _KEYWORDS | {"true", "false", "nullptr", "NULL"}
_TYPES = frozenset({"class", "struct", "union"})
_ACCESS = frozenset({"public", "private", "protected", "signals", "Q_SIGNALS"})
_ATTRIBUTES = frozenset({"alignas", "__declspec", "__attribute__", "__attribute"})

_Token = tuple[str, str, int]                   # kind, text, offset


@dataclass(frozen=True, slots=True)
class MacroDefinition:
    first: int      # the header identifier's line
    last: int
    name: str       # ``MACRO(Name)``: the macro and its first argument that is an identifier


@dataclass(slots=True)
class _Candidate:
    offset: int
    name: str
    last: int = 0
    statements: bool = False
    control: bool = False       # a control statement at the body's top level
    holds_functions: bool = False
    followed: bool = False      # by ``;``

    @property
    def accepted(self) -> bool:
        return not self.holds_functions and (self.control or (self.statements and not self.followed))


@dataclass(frozen=True, slots=True)
class _Block:
    """An open ``{``. ``scope`` blocks hold declarations, ``body`` is a candidate's own block, ``other`` the rest."""

    kind: str
    above: "_Block | None"
    candidate: _Candidate | None = None
    resume: "_State | None" = None      # the unfinished argument list around a brace inside parentheses


@dataclass(frozen=True, slots=True)
class _State:
    """Immutable, so a preprocessor branch can restore it."""

    block: _Block | None = None
    statement: tuple | None = None      # linked list of the tokens since the last ``;``, ``{`` or ``}``
    parens: int = 0


@dataclass(slots=True)
class _Conditional:
    before: _State
    dead: bool
    after: _State | None = None


def _tokens(statement: tuple | None) -> list[_Token]:
    found = []
    while statement is not None:
        statement, token = statement
        found.append(token)
    return found[::-1]


def _group(tokens: Sequence[_Token], close: int) -> int | None:
    """The index of the ``(`` that matches the ``)`` at ``close``, when a word stands before it."""
    depth = 0
    for index in range(close, 0, -1):
        depth += {")": 1, "(": -1}.get(tokens[index][1], 0)
        if depth == 0:
            return index if tokens[index][1] == "(" and tokens[index - 1][0] == "word" else None
    return None


def _first_name(arguments: Sequence[_Token]) -> str | None:
    depth, argument = 0, []
    for token in (*arguments, ("mark", ",", 0)):
        depth += {"(": 1, "[": 1, ")": -1, "]": -1}.get(token[1], 0)
        if token[1] != "," or depth:
            argument.append(token)
            continue
        if len(argument) == 1 and argument[0][0] == "word" and argument[0][1] not in _NO_NAME:
            return argument[0][1]
        argument = []
    return None


def _is_type(tokens: Sequence[_Token]) -> bool:
    """``class|struct|union [attributes] Name [: bases]``, and no function or initializer that mentions one."""
    words = [text for _kind, text, _offset in tokens]
    key = next((index for index, text in enumerate(words) if text in _TYPES), None)
    if key is None or "enum" in words or "=" in words:
        return False
    end = next((index for index in range(key, len(words)) if words[index] == ":"), len(words))
    depth, last = 0, words[key]
    for index in range(key + 1, end):
        if words[index] == "(" and depth == 0 and index != key + 2 and words[index - 1] not in _ATTRIBUTES:
            return False
        depth += {"(": 1, ")": -1}.get(words[index], 0)
        last = words[index]
    return last != ")"


class _Scan:
    def __init__(self, text: str) -> None:
        self.text = text
        self.starts = [0, *(match.end() for match in re.finditer("\n", text))]
        self.state = _State()
        self.conditionals: list[_Conditional] = []
        self.closed: list[_Candidate] = []
        self.checked = 0                # candidates an unmatched ``}`` has already been held against
        self.just_closed: _Candidate | None = None

    def _line(self, offset: int) -> int:
        return bisect_right(self.starts, offset)

    def _column(self, offset: int) -> int:
        return offset - self.starts[self._line(offset) - 1]

    def _macro_header(self, tokens: Sequence[_Token]) -> _Candidate | None:
        """The candidate whose header is the end of ``tokens``, if macro calls on earlier lines are all else."""
        groups, close = [], len(tokens) - 1
        while close >= 0:
            start = _group(tokens, close) if tokens[close][1] == ")" else None
            if start is None or tokens[start - 1][1] in _KEYWORDS:
                return None
            groups.append((start - 1, start, close))
            close = start - 2
        if not groups:
            return None
        word, start, end = groups[0]
        offset = tokens[word][2]
        if len(groups) > 1:
            before, _start, before_end = groups[1]
            if (self._line(tokens[before_end][2]) >= self._line(offset)
                    or self._column(offset) > self._column(tokens[before][2])):
                return None             # an annotation behind another header, not a header of its own
        name = _first_name(tokens[start + 1:end])
        return _Candidate(offset, f"{tokens[word][1]}({name})" if name else tokens[word][1])

    def _open(self) -> None:
        state, block = self.state, self.state.block
        candidate = block.candidate if block else None
        if block is not None and block.kind == "other":
            self.state = _State(_Block("other", block, candidate))
            return
        if state.parens:
            self.state = _State(_Block("other", block, candidate, state))
            return
        tokens = _tokens(state.statement)
        words = [text for _kind, text, _offset in tokens]
        namespace = "namespace" in words or (len(tokens) > 1 and words[-2] == "extern" and tokens[-1][0] == "string")
        if block is not None and block.kind == "body":
            start = _group(tokens, len(tokens) - 1) if words and words[-1] == ")" else None
            if namespace or (start is not None and start > 1 and words[start - 1] not in _KEYWORDS
                             and words[start - 2] not in _KEYWORDS
                             and (tokens[start - 2][0] == "word" or words[start - 2] in "*&")):
                candidate.holds_functions = True
            self.state = _State(_Block("other", block, candidate))
        elif namespace or _is_type(tokens):
            self.state = _State(_Block("scope", block))
        else:
            header = self._macro_header(tokens)
            self.state = _State(_Block("body" if header else "other", block, header))

    def _close(self, offset: int) -> None:
        block = self.state.block
        if block is None:
            # Something closed too early above, so the code since then only looked like file scope.
            column = self._column(offset)
            self.closed[self.checked:] = [item for item in self.closed[self.checked:]
                                          if self._column(item.offset) <= column]
            self.checked = len(self.closed)
            self.state = _State()
            return
        if block.kind == "body":
            if not block.candidate.last:
                self.closed.append(block.candidate)
            block.candidate.last = max(block.candidate.last, self._line(offset))
            self.just_closed = block.candidate
        self.state = block.resume or _State(block.above)

    def _directive(self, command: str, rest: str) -> None:
        if command in ("if", "ifdef", "ifndef"):
            self.conditionals.append(_Conditional(self.state, command == "if" and rest.split()[:1] == ["0"]))
        elif command in ("elif", "elifdef", "elifndef", "else", "endif") and self.conditionals:
            current = self.conditionals[-1]
            if not current.dead and current.after is None:
                current.after = self.state
            current.dead = False
            self.state = current.before
            if command == "endif":
                self.state = current.after or current.before
                self.conditionals.pop()

    def _access_label(self) -> bool:
        words = [text for _kind, text, _offset in _tokens(self.state.statement)]
        return 1 <= len(words) <= 2 and words[0] in _ACCESS

    def run(self) -> list[_Candidate]:
        for match in _TOKEN.finditer(self.text):
            kind, text, offset = match.lastgroup, match.group(), match.start()
            if kind == "comment":
                continue
            if kind == "directive":
                self.just_closed = None
                self._directive(match["command"], match["rest"])
                continue
            if self.just_closed is not None:
                self.just_closed.followed = self.just_closed.followed or text == ";"
                self.just_closed = None
            state, block = self.state, self.state.block
            if text == "{":
                self._open()
            elif text == "}":
                self._close(offset)
            elif text == ";" and block is not None and block.candidate is not None:
                block.candidate.statements = True
                if block.kind == "body" and not state.parens:
                    self.state = _State(block)
            elif block is not None and block.kind == "other":
                continue
            elif text == ";" or (text == ":" and self._access_label()):
                self.state = _State(block)
            else:
                if kind == "word" and text in _CONTROL and block is not None and block.kind == "body":
                    block.candidate.control = True
                parens = max(0, state.parens + {"(": 1, ")": -1}.get(text, 0))
                self.state = _State(block, (state.statement, (kind, text, offset)), parens)
        return self.closed

    def definitions(self) -> tuple[MacroDefinition, ...]:
        return tuple(sorted((MacroDefinition(self._line(item.offset), item.last, item.name)
                             for item in self.run() if item.accepted), key=lambda item: (item.first, item.last)))


@lru_cache(maxsize=32)
def _definitions(lines: tuple[str, ...]) -> tuple[MacroDefinition, ...]:
    return _Scan("\n".join(line.rstrip("\r\n") for line in lines)).definitions()


def macro_definitions(lines: Sequence[str]) -> tuple[MacroDefinition, ...]:
    """Every macro-style function definition of a C or C++ file, in line order."""
    return _definitions(tuple(lines))


def macro_definition(lines: Sequence[str], line: int) -> MacroDefinition | None:
    """The innermost macro-style function definition of a C or C++ file whose header or body holds ``line``."""
    return max((item for item in _definitions(tuple(lines)) if item.first <= line <= item.last),
               key=lambda item: item.first, default=None)


__all__ = ["MacroDefinition", "macro_definition", "macro_definitions"]
