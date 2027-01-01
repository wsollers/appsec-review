"""Function spans: the named function or method that encloses a source line, in every catalog language.

A slice stays inside the functions its dataflow path passes through, so every anchor line needs the extent of
its enclosing *named* function or method. Lambdas, closures, anonymous functions and blocks are part of the
named function around them. Function-valued bindings are the exception: in JavaScript, TypeScript and Go,
``const f = (...) => {...}`` and ``f := func(...) {...}`` count as named. :func:`resolve` tries four layers
in order, most precise first, and the first one that answers wins. The winning layer is the span's
``basis``:

1. ``tree_sitter``: the accepted ``ast_node`` rows of the file whose ``file_sha256`` equals the anchor's.
   The innermost row of a callable node type (:data:`CALLABLES`, or a function literal bound to a name)
   whose lines contain the anchor gives the extent. When the parse has no errors and the rows cover the
   anchor line, finding no callable is definitive and produces a gap, with one exception: tree-sitter does not
   expand macros, so in C and C++ a line inside ``MACRO( Name, ... ) { ... }`` lies outside every function it
   knows. The strict rule of ``review.slicing.macro_functions`` is then tried; its answer has the basis ``text``,
   the name ``MACRO(Name)`` and a ``slice_function_fallback`` gap. No other text rule overrides tree-sitter.
   If the parse has errors near the anchor, a row near it could not be read, or the rows do not cover the line
   (the parser's node bound cut the file), resolution falls back to the next layers and records a
   ``slice_function_fallback`` gap.
2. ``graph_symbol``: the function-name lines of accepted graph symbols for the file (same hash). The
   anchor's step symbol is tried first, then the nearest preceding header. The extent comes from the
   language's text rule.
3. ``text``: for C and C++ the macro-style definitions first, then the language's header patterns
   (:data:`LANGUAGES`, keyed by suffix), scanning upward from the anchor. The innermost header whose extent
   contains the anchor wins. A C preprocessor line is never a header.
4. Otherwise ``None`` with a reason that names the language and the layers tried. The caller records it as
   a ``slice_function_unresolved`` gap and never invents a window.

Extent rules: ``indent`` (Python) is the block below the header. ``brace`` (C family, Java, C#, JS/TS, Go,
Rust, PHP, Kotlin, Swift, Scala, Dart, Objective-C, Shell, PowerShell) runs from the first body ``{`` at
parenthesis depth 0 to its matching ``}``, ignoring braces in that language's strings, character literals
and comments. An expression body (``= expr``, ``=> expr``) ends at its statement's end, and a header with
no body is a declaration, not a function. ``keyword`` (Ruby) runs from ``def`` to the matching ``end``.

An extent longer than ``max_lines`` is cut and marked truncated. The cut keeps the anchor: when it lies deeper in
the function than ``max_lines``, the window is centred on it and ``Extent.start`` still names the function's real
first line. For such an anchor the graph and text layers accept a header only when its function is closed in the
file and no other function with the same or a smaller indentation starts in between. Unbalanced braces, for
example around ``#if`` branches, would otherwise let one function swallow the ones below it.
"""
from __future__ import annotations

from bisect import bisect_right
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from functools import cached_property, lru_cache
from pathlib import PurePosixPath
import re
from typing import Any

from appsec_review.review.slicing.macro_functions import macro_definition
from appsec_review.review.slicing.syntax_table import FileNodes, SyntaxTable

SPAN_TREE_SITTER = "tree_sitter"
SPAN_GRAPH_SYMBOL = "graph_symbol"
SPAN_TEXT = "text"
SPAN_BASES = (SPAN_TREE_SITTER, SPAN_GRAPH_SYMBOL, SPAN_TEXT)   # most precise first
GAP_FUNCTION_FALLBACK = "slice_function_fallback"
MAX_FUNCTION_LINES = 160
UNKNOWN_WINDOW = 40


@dataclass(frozen=True, slots=True)
class Extent:
    first: int
    last: int
    truncated: bool
    basis: str
    name: str | None = None
    start: int | None = None    # the function's first line, when the cut made the extent begin below it

    @property
    def begins(self) -> int:
        """The function's own first line, inside the extent or above it."""
        return self.first if self.start is None else self.start


@dataclass(frozen=True, slots=True)
class Header:
    """A graph symbol's function-name line in one file."""

    line: int
    name: str | None = None
    identity: str | None = None


@dataclass(frozen=True, slots=True)
class Resolution:
    """The enclosing function's extent, or ``None`` with ``reason``. ``notes`` are gaps recorded either way."""

    extent: Extent | None
    reason: str | None = None
    notes: tuple[str, ...] = ()


# ------------------------------------------------------------------------------------------------
# Text rules


@dataclass(frozen=True, slots=True)
class _Lexis:
    line_comments: tuple[str, ...] = ("//",)
    block_comment: tuple[str, str] | None = ("/*", "*/")
    quotes: str = "\"'"
    char_quote: bool = False    # "'" quotes one character (C family, Java, C#, Go, Rust, Kotlin, Scala)
    escape: str = "\\"
    hash_comment: bool = False  # "#" starts a comment at line start or after whitespace (not "#[" or "${#")


@dataclass(frozen=True, slots=True)
class _Language:
    name: str
    extent: str                                 # "indent" | "brace" | "keyword"
    headers: tuple[re.Pattern[str], ...]
    lexis: _Lexis = _Lexis()


_C_LEXIS = _Lexis(char_quote=True)
_GO_LEXIS = _Lexis(quotes="\"'`", char_quote=True)
_JS_LEXIS = _Lexis(quotes="\"'`")
_SWIFT_LEXIS = _Lexis(quotes="\"")
_PHP_LEXIS = _Lexis(hash_comment=True)
_SHELL_LEXIS = _Lexis(line_comments=(), block_comment=None, hash_comment=True)
_POWERSHELL_LEXIS = _Lexis(line_comments=(), block_comment=("<#", "#>"), escape="`", hash_comment=True)
_CHAR = re.compile(r"'(?:\\[^']{1,10}|[^\\'])'")

_KEYWORDS = ("if|else|for|foreach|while|do|switch|case|return|throw|new|delete|sizeof|catch|try|finally|"
             "synchronized|using|lock|fixed|checked|unchecked|unsafe|when|match|with|await|yield|typeof|"
             "alignof|decltype|static_assert|assert|defined|elif|until|loop|select|go|defer|in|is|as|not|"
             "and|or|throws|requires|noexcept|template|operator\\s*[=!<>]")
_GENERIC = re.compile(rf"^\s*(?!\s|(?:{_KEYWORDS})\b)[^;{{}}()=]*?(?<![.>\w])(?<!->)([A-Za-z_~][\w:<>~]*)\s*\(")
_OBJC_METHOD = re.compile(r"^\s*[-+]\s*\([^)]*\)\s*(\w+)")
_JS_FUNCTION = re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:declare\s+)?(?:async\s+)?function\s*\*?\s*"
                          r"([A-Za-z_$][\w$]*)\s*[<(]")
_JS_BINDING = re.compile(r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::.*?)?=\s*(?:async\s+)?"
                         r"(?:function\b|\(.*?\)\s*(?::[^=]*)?=>|[A-Za-z_$][\w$]*\s*=>)")
_JS_PROPERTY = re.compile(r"^\s*(?:(?:public|private|protected|static|readonly|override)\s+)*(?:this\.)?"
                          r"([A-Za-z_$#][\w$.]*)\s*(?::[^=(]*)?[:=]\s*(?:async\s+)?"
                          r"(?:function\b|\(.*?\)\s*(?::[^=]*)?=>|[A-Za-z_$][\w$]*\s*=>)")
_JS_METHOD = re.compile(r"^\s*(?:(?:public|private|protected|static|async|get|set|readonly|override|abstract|"
                        r"accessor)\s+)*\*?\s*(?!(?:if|for|while|switch|catch|function|return|with|await|yield|"
                        r"typeof|new|delete|void|super|import)\b)([A-Za-z_$#][\w$]*)\s*(?:<[^>]*>)?\s*\(")
_GO_FUNC = re.compile(r"^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)")
_GO_BINDING = re.compile(r"^\s*(?:var\s+)?([A-Za-z_]\w*)(?:\s+[^=:]+)?\s*:?=\s*func\s*\(")
_RUST_FN = re.compile(r"^\s*(?:[\w\"()]+\s+)*?fn\s+([A-Za-z_]\w*)")
_KOTLIN_FUN = re.compile(r"^\s*(?:@?[\w.]+(?:\([^)]*\))?\s+)*?fun\s+(?:<[^>]*>\s*)?(?:[\w.<>?, ]+\.)?"
                         r"(\w+|`[^`]+`)\s*\(")
_KOTLIN_OTHER = re.compile(r"^\s*(?:@?\w+\s+)*?(constructor)\s*\(|^\s*(init)\s*\{|^\s*(?:@?\w+\s+)*?(get|set)\s*\(")
_SWIFT_FUNC = re.compile(r"^\s*(?:@?\w+(?:\([^)]*\))?\s+)*?(?:func\s+([^\s(<]+)|(init|deinit|subscript)\b)")
_SCALA_DEF = re.compile(r"^\s*(?:@?[\w\[\]]+\s+)*?def\s+([^\s(\[:=]+)")
_PHP_FUNCTION = re.compile(r"^\s*(?:(?:public|private|protected|static|final|abstract|readonly)\s+)*function\s+"
                           r"&?\s*([A-Za-z_]\w*)\s*\(")
_PYTHON_DEF = re.compile(r"^\s*(?:async\s+)?def\s+(\w+)")
_RUBY_DEF = re.compile(r"^\s*def\s+(\S+?)(?=\(|\s|;|$)")
_SHELL_FUNCTION = re.compile(r"^\s*(?:function\s+([\w.:@+-]+)\s*(?:\(\s*\))?|([\w.:@+-]+)\s*\(\s*\))\s*"
                             r"(?:[{(].*|#.*)?$")
_POWERSHELL_FUNCTION = re.compile(r"^\s*(?:function|filter|workflow)\s+([\w.:-]+)", re.IGNORECASE)
_POWERSHELL_METHOD = re.compile(
    r"^\s*(?:(?:static|hidden)\s+)*\[[^\]]+\]\s*(\w+)\s*\(|^\s*(?:(?:static|hidden)\s+)+(\w+)\s*\(|"
    r"^\s*(?!(?:if|elseif|foreach|for|while|switch|catch|until|trap|param|return|do)\b)(\w+)\s*\([^)]*\$[^)]*\)\s*"
    r"(?:\{.*)?$", re.IGNORECASE)

_C_FAMILY = _Language("C/C++", "brace", (_GENERIC,), _C_LEXIS)
_JS = _Language("JavaScript/TypeScript", "brace", (_JS_FUNCTION, _JS_BINDING, _JS_PROPERTY, _JS_METHOD), _JS_LEXIS)
LANGUAGES: dict[str, _Language] = {
    **{suffix: _Language("Python", "indent", (_PYTHON_DEF,)) for suffix in (".py", ".pyi", ".pyw")},
    **{suffix: _C_FAMILY for suffix in (".c", ".h", ".cc", ".cpp", ".cxx", ".c++", ".hh", ".hpp", ".hxx", ".h++",
                                        ".inl", ".ipp", ".tpp", ".tcc", ".txx", ".ixx", ".cppm")},
    **{suffix: _Language("Objective-C", "brace", (_OBJC_METHOD, _GENERIC), _C_LEXIS) for suffix in (".m", ".mm")},
    ".java": _Language("Java", "brace", (_GENERIC,), _C_LEXIS),
    ".cs": _Language("C#", "brace", (_GENERIC,), _C_LEXIS),
    ".dart": _Language("Dart", "brace", (_GENERIC,), _JS_LEXIS),
    **{suffix: _JS for suffix in (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")},
    ".go": _Language("Go", "brace", (_GO_FUNC, _GO_BINDING), _GO_LEXIS),
    ".rs": _Language("Rust", "brace", (_RUST_FN,), _C_LEXIS),
    ".php": _Language("PHP", "brace", (_PHP_FUNCTION,), _PHP_LEXIS),
    **{suffix: _Language("Kotlin", "brace", (_KOTLIN_FUN, _KOTLIN_OTHER), _GO_LEXIS) for suffix in (".kt", ".kts")},
    ".swift": _Language("Swift", "brace", (_SWIFT_FUNC,), _SWIFT_LEXIS),
    **{suffix: _Language("Scala", "brace", (_SCALA_DEF,), _C_LEXIS) for suffix in (".scala", ".sc")},
    **{suffix: _Language("Shell", "brace", (_SHELL_FUNCTION,), _SHELL_LEXIS)
       for suffix in (".sh", ".bash", ".zsh", ".ksh")},
    **{suffix: _Language("PowerShell", "brace", (_POWERSHELL_FUNCTION, _POWERSHELL_METHOD), _POWERSHELL_LEXIS)
       for suffix in (".ps1", ".psm1")},
    ".rb": _Language("Ruby", "keyword", (_RUBY_DEF,)),
}
_CONTINUATION = (",", "(", "[", "=", "=>", "->", ":", "&&", "||", "+", "-", "*", "/", ".", "?", "\\", "|", "`")


def _suffix(path: str) -> str:
    return PurePosixPath(path).suffix.lower()


def language_of(path: str) -> _Language | None:
    return LANGUAGES.get(_suffix(path))


def _indent(text: str) -> int:
    return len(text) - len(text.lstrip())


def _next_code_line(lines: Sequence[str], number: int, limit: int) -> str | None:
    for candidate in range(number + 1, limit + 1):
        if lines[candidate - 1].strip():
            return lines[candidate - 1]
    return None


def _indent_extent(lines: Sequence[str], start: int, limit: int) -> tuple[int, int, bool, str]:
    base = _indent(lines[start - 1])
    end = start
    for number in range(start + 1, limit + 1):
        text = lines[number - 1]
        if not text.strip():
            continue
        if _indent(text) <= base and not text.lstrip().startswith(("#", ")")):
            return start, end, False, "body"
        end = number
    following = _next_code_line(lines, limit, len(lines))
    return start, end, following is not None and _indent(following) > base, "body"


_PLAIN = re.compile(r"[A-Za-z0-9_ \t]+")      # no language here starts a comment or a literal with one of these


def _brace_extent(lines: Sequence[str], start: int, limit: int, lexis: _Lexis) -> tuple[int, int, bool, str]:
    """``(first, last, truncated, kind)``; kind is ``body``, ``expression``, ``declaration`` or ``none``."""
    base = _indent(lines[start - 1])
    depth = parens = 0
    opened = expression = params_closed = in_block = False
    block_open, block_close = lexis.block_comment or ("", "")
    for number in range(start, limit + 1):
        text = lines[number - 1]
        index, quote, last_code = 0, None, ""
        while index < len(text):
            if in_block:
                index = text.find(block_close, index)
                if index < 0:
                    break
                in_block, index = False, index + len(block_close)
                continue
            if quote is None and (plain := _PLAIN.match(text, index)) is not None:
                index = plain.end()
                last_code = plain[0].rstrip()[-1:] or last_code
                continue
            char = text[index]
            if quote:
                if char == lexis.escape:
                    index += 1
                elif char == quote:
                    quote = None
            elif text.startswith(lexis.line_comments, index):
                break
            elif block_open and text.startswith(block_open, index):
                in_block, index = True, index + len(block_open) - 1
            elif (lexis.hash_comment and char == "#" and (index == 0 or text[index - 1].isspace())
                  and not text.startswith("#[", index)):
                break
            elif char == "'" and lexis.char_quote:
                literal = _CHAR.match(text, index)
                if literal:
                    index = literal.end() - 1
                last_code = char
            elif char in lexis.quotes:
                quote, last_code = char, char
            else:
                if not char.isspace():
                    last_code = text[index:index + 2] if text.startswith(("=>", "->"), index) else char
                if char == "(":
                    parens += 1
                elif char == ")":
                    parens = max(0, parens - 1)
                    params_closed = params_closed or parens == 0
                elif not opened and parens == 0 and text.startswith("=>", index):
                    expression = True
                elif (not opened and parens == 0 and params_closed and char == "="
                      and text[index - 1:index] not in ("=", "!", "<", ">", "+", "-", "*", "/", "%", "&", "|", "^",
                                                        ":", "?")
                      and text[index + 1:index + 2] not in ("=", ">")):
                    expression = True
                elif char in "{}" and not opened and parens > 0:
                    pass                    # a parameter type or a callback argument, never the body
                elif char == "{":
                    depth += 1
                    opened = opened or not expression
                elif char == "}":
                    depth -= 1
                    if opened and depth <= 0:
                        return start, number, False, "body"
                    depth = max(depth, 0)
                elif char == ";" and parens == 0 and depth == 0 and not opened:
                    return start, number, False, "expression" if expression else "declaration"
            index += 1
        if not opened and not in_block and parens == 0 and depth == 0 and not last_code.endswith(_CONTINUATION):
            following = _next_code_line(lines, number, len(lines))
            if following is None or (_indent(following) <= base and not following.lstrip().startswith("{")):
                return start, number, False, "expression" if expression else "declaration"
    return start, limit, limit < len(lines), "body" if opened or expression else "none"


_RUBY_STRING = re.compile(r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'")
_RUBY_OPENER = re.compile(r"^\s*(def|class|module|if|unless|while|until|case|begin|for)\b")
_RUBY_ASSIGNED = re.compile(r"=\s*(if|unless|case|begin|while|until)\b")
_RUBY_DO = re.compile(r"\bdo\b\s*(?:\|[^|]*\|)?\s*$")
_RUBY_END = re.compile(r"(?<![.\w])end\b(?![?!])")
_RUBY_ENDLESS = re.compile(r"^\s*def\s+[^\s(=;]+\s*(?:\([^)]*\))?\s*=(?!=)")


def _keyword_extent(lines: Sequence[str], start: int, limit: int) -> tuple[int, int, bool, str]:
    if _RUBY_ENDLESS.match(lines[start - 1]):
        return start, start, False, "expression"
    depth = 0
    for number in range(start, limit + 1):
        code = _RUBY_STRING.sub('""', lines[number - 1]).split("#", 1)[0]
        opener = _RUBY_OPENER.match(code)
        depth += bool(opener) + len(_RUBY_ASSIGNED.findall(code))
        if _RUBY_DO.search(code) and not (opener and opener.group(1) in ("while", "until", "for")):
            depth += 1
        depth -= len(_RUBY_END.findall(code))
        if depth <= 0:
            return start, number, False, "body"
    return start, limit, limit < len(lines), "body"


def _extent(lines: Sequence[str], start: int, language: _Language, max_lines: int) -> tuple[int, int, bool, str]:
    limit = min(len(lines), start + max_lines - 1)
    if language.extent == "indent":
        return _indent_extent(lines, start, limit)
    if language.extent == "keyword":
        return _keyword_extent(lines, start, limit)
    return _brace_extent(lines, start, limit, language.lexis)


def text_extent(lines: Sequence[str], start_line: int, path: str, *, max_lines: int = MAX_FUNCTION_LINES
                ) -> tuple[int, int, bool]:
    """``(first, last, truncated)`` of the definition whose header is on ``start_line``.

    Uses the path language's extent rule. For a language without one, the result is a fixed window of
    :data:`UNKNOWN_WINDOW` lines, which serves only as a display fallback; :func:`resolve` never uses it.
    """
    start = max(1, min(int(start_line), len(lines) or 1))
    language = language_of(path)
    if language is None or not lines:
        return start, min(len(lines), start + UNKNOWN_WINDOW), len(lines) > start + UNKNOWN_WINDOW
    first, last, truncated, _kind = _extent(lines, start, language, max_lines)
    return first, last, truncated


def _header_name(language: _Language, text: str) -> tuple[bool, str | None]:
    if language.lexis is _C_LEXIS and text.lstrip().startswith("#"):
        return False, None              # a macro's definition or condition is not a function
    for pattern in language.headers:
        found = pattern.match(text)
        if found:
            return True, next((group for group in found.groups() if group), None)
    return False, None


def c_header_name(text: str) -> tuple[str, int, int] | None:
    """What the header rule for C and C++ takes for the name in ``text``, where it starts, and where the ``(`` behind it is.

    The rule reads only this far, so it can be a macro or a base class before the real name."""
    found = _GENERIC.match(text)
    return (found[1], found.start(1), found.end() - 1) if found is not None else None


def _has_body(kind: str) -> bool:
    return kind in ("body", "expression")


def function_extents(lines: Sequence[str], path: str, starts: Iterable[tuple[int, str | None]] | None = None
                     ) -> list[tuple[int, int, str | None]]:
    """``(first, last, name)`` of every function of the file, however long, in line order.

    ``starts`` are the known definition lines with their names; without them the language's header rules find them.
    """
    language = language_of(path)
    if language is None:
        return []
    if starts is None:
        headers = ((number, *_header_name(language, text)) for number, text in enumerate(lines, 1))
        starts = [(number, name) for number, matched, name in headers if matched]
    found = []
    for start, name in sorted(set(starts), key=lambda item: (item[0], item[1] or "")):
        if 1 <= start <= len(lines):
            first, last, _truncated, kind = _extent(lines, start, language, len(lines))
            if _has_body(kind):
                found.append((first, last, name))
    return found


def _contains(lines: Sequence[str], start: int, line: int, language: _Language, max_lines: int
              ) -> tuple[int, int, bool] | None:
    first, last, truncated, kind = _extent(lines, start, language, max_lines)
    if not _has_body(kind) or not first <= line <= last:
        return None
    return first, last, truncated


class _WholeFile:
    """Function headers and full extents of one file, for anchors deeper in a function than the line bound."""

    def __init__(self, lines: tuple[str, ...], language: _Language) -> None:
        self._lines = (*lines, "")      # one more line, so an extent that never closes is reported as cut
        self._length = len(lines)
        self._language = language
        self._extents: dict[int, tuple[int, int] | None] = {}

    @cached_property
    def headers(self) -> tuple[tuple[int, ...], tuple[str | None, ...]]:
        numbers, names = [], []
        for number, text in enumerate(self._lines[:-1], 1):
            matched, name = _header_name(self._language, text)
            if matched:
                numbers.append(number)
                names.append(name)
        return tuple(numbers), tuple(names)

    def body(self, start: int) -> tuple[int, int] | None:
        """``(last line or 0 when it never closes, indentation)`` of the function starting here, if it has a body."""
        if start not in self._extents:
            _first, last, cut, kind = _extent(self._lines, start, self._language, self._length - start + 1)
            indent = _indent(self._lines[start - 1])
            self._extents[start] = (0 if cut else last, indent) if _has_body(kind) else None
        return self._extents[start]


@lru_cache(maxsize=32)
def _whole_file(lines: tuple[str, ...], suffix: str) -> _WholeFile:
    return _WholeFile(lines, LANGUAGES[suffix])


def _cut_around(start: int, last: int, line: int, max_lines: int, basis: str, name: str | None) -> Extent:
    first = max(start, line - max_lines // 2)
    return Extent(first, min(last, first + max_lines - 1), True, basis, name, start if first > start else None)


def macro_extent(lines: Sequence[str], line: int, path: str, *, max_lines: int = MAX_FUNCTION_LINES) -> Extent | None:
    """The C or C++ function around ``line`` whose header is a macro call (``review.slicing.macro_functions``)."""
    found = macro_definition(lines, line) if language_of(path) is _C_FAMILY else None
    if found is None:
        return None
    if found.last - found.first + 1 > max_lines:
        return _cut_around(found.first, found.last, line, max_lines, SPAN_TEXT, found.name)
    return Extent(found.first, found.last, False, SPAN_TEXT, found.name)


def _text(lines: Sequence[str], line: int, language: _Language, max_lines: int) -> Extent | None:
    for candidate in range(line, max(1, line - max_lines + 1) - 1, -1):
        matched, name = _header_name(language, lines[candidate - 1])
        if not matched:
            continue
        found = _contains(lines, candidate, line, language, max_lines)
        if found:
            return Extent(*found, SPAN_TEXT, name)
    return None


def _far_text(lines: Sequence[str], line: int, path: str, max_lines: int) -> Extent | None:
    """As ``_text``, for a header ``max_lines`` or more above the line."""
    whole = _whole_file(tuple(lines), _suffix(path))
    numbers, names = whole.headers
    shallowest: int | None = None
    for index in range(bisect_right(numbers, line) - 1, -1, -1):
        body = whole.body(numbers[index])
        if body is None:
            continue
        last, indent = body
        if (numbers[index] <= line - max_lines and last >= line
                and (shallowest is None or indent < shallowest)):
            return _cut_around(numbers[index], last, line, max_lines, SPAN_TEXT, names[index])
        shallowest = indent if shallowest is None else min(shallowest, indent)
        if shallowest == 0:
            return None
    return None


def _preceding(line: int, count: int, headers: Sequence[Header], function: str | None) -> list[Header]:
    return sorted((item for item in headers if 1 <= item.line <= min(line, count)),
                  key=lambda item: (item.identity != function or function is None, -item.line))


def _graph(lines: Sequence[str], line: int, language: _Language, headers: Sequence[Header],
           function: str | None, max_lines: int) -> Extent | None:
    for header in _preceding(line, len(lines), headers, function):
        found = _contains(lines, header.line, line, language, max_lines)
        if found:
            return Extent(*found, SPAN_GRAPH_SYMBOL, header.name)
    return None


def _far_graph(lines: Sequence[str], line: int, path: str, headers: Sequence[Header], function: str | None,
               max_lines: int) -> Extent | None:
    """As ``_graph``, for a header ``max_lines`` or more above the line."""
    whole = _whole_file(tuple(lines), _suffix(path))
    preceding = _preceding(line, len(lines), headers, function)
    for header in preceding:
        body = whole.body(header.line) if header.line <= line - max_lines else None
        if body is None or body[0] < line:
            continue
        if not any(between is not None and between[1] <= body[1] for between in
                   (whole.body(item.line) for item in preceding if item.line > header.line)):
            return _cut_around(header.line, body[0], line, max_lines, SPAN_GRAPH_SYMBOL, header.name)
    return None


# ------------------------------------------------------------------------------------------------
# Tree-sitter rows

# Catalog language -> locked grammar (containers/tools/tree-sitter/parser.py LANGUAGES).
GRAMMARS = {"C": "c", "C++": "cpp", "C/C++": "cpp", "Rust": "rust", "Go": "go", "Java": "java",
            "JavaScript": "javascript", "TypeScript": "typescript", "TSX": "tsx", "C#": "csharp",
            "Python": "python", "PHP": "php", "Kotlin": "kotlin", "PowerShell": "powershell", "Shell": "bash",
            "Ruby": "ruby"}
_JS_CALLABLES = frozenset({"function_declaration", "generator_function_declaration", "method_definition"})
CALLABLES: dict[str, frozenset[str]] = {
    "c": frozenset({"function_definition"}),
    "cpp": frozenset({"function_definition"}),
    "csharp": frozenset({"method_declaration", "constructor_declaration", "destructor_declaration",
                         "operator_declaration", "conversion_operator_declaration", "local_function_statement",
                         "accessor_declaration"}),
    "go": frozenset({"function_declaration", "method_declaration"}),
    "java": frozenset({"method_declaration", "constructor_declaration", "compact_constructor_declaration"}),
    "javascript": _JS_CALLABLES, "typescript": _JS_CALLABLES, "tsx": _JS_CALLABLES,
    "kotlin": frozenset({"function_declaration", "secondary_constructor", "anonymous_initializer", "getter",
                         "setter"}),
    "php": frozenset({"function_definition", "method_declaration"}),
    "powershell": frozenset({"function_statement", "class_method_definition"}),
    "python": frozenset({"function_definition"}),
    "ruby": frozenset({"method", "singleton_method"}),
    "rust": frozenset({"function_item"}),
    "bash": frozenset({"function_definition"}),
}
_JS_LITERALS = frozenset({"arrow_function", "function_expression", "function", "generator_function"})
BOUND_LITERALS: dict[str, frozenset[str]] = {"javascript": _JS_LITERALS, "typescript": _JS_LITERALS,
                                             "tsx": _JS_LITERALS, "go": frozenset({"func_literal"})}
BINDINGS = frozenset({"variable_declarator", "assignment_expression", "pair", "public_field_definition",
                      "field_definition", "short_var_declaration", "var_spec", "assignment_statement"})
_PASS_THROUGH = frozenset({"parenthesized_expression", "expression_list"})
_NAME_FIELDS = ("name", "declarator", "left", "key", "property")
_NAME_KINDS = ("function_name", "word", "identifier", "simple_identifier")
_FIXED_NAMES = {"secondary_constructor": "constructor", "anonymous_initializer": "init", "getter": "get",
                "setter": "set", "destructor_declaration": "~", "operator_declaration": "operator"}


def _binding(nodes: FileNodes, node: int) -> int | None:
    above = nodes.parent[node]
    while above >= 0:
        if nodes.kind(above) in BINDINGS:
            return above
        if nodes.kind(above) not in _PASS_THROUGH:
            return None
        above = nodes.parent[above]
    return None


def _node_text(lines: Sequence[str], nodes: FileNodes, node: int) -> str | None:
    number, start, end = nodes.first[node], nodes.start_column[node], nodes.end_column[node]
    if number != nodes.last[node] or start < 0 or end < 0 or number > len(lines):
        return None
    return lines[number - 1][start - 1:end - 1].strip() or None


def _name(nodes: FileNodes, node: int, lines: Sequence[str]) -> str | None:
    if nodes.kind(node) in _FIXED_NAMES:
        return _FIXED_NAMES[nodes.kind(node)]
    if nodes.written(node):
        return nodes.written(node)
    current = node
    for _ in range(16):
        children = nodes.children(current)
        found = next((child for field in _NAME_FIELDS for child in children if nodes.field(child) == field), None)
        if found is None:
            found = next((child for child in children if nodes.kind(child) in _NAME_KINDS), None)
        if found is None:
            return None
        if nodes.written(found) or nodes.is_leaf(found):
            return nodes.written(found) or _node_text(lines, nodes, found)
        current = found
    return None


def _syntax(rows: SyntaxTable, sha: str, line: int, lines: Sequence[str], max_lines: int
            ) -> tuple[str, Extent | str | None]:
    """``("found", Extent)``, ``("none", reason)`` (definitive) or ``("fallback", note | None)``."""
    nodes = rows.file(sha)
    grammar = GRAMMARS.get(nodes.language or "") if nodes is not None else None
    unread = (f"{GAP_FUNCTION_FALLBACK}: tree_sitter rows near line {line} could not be read; the graph symbol and "
              "text rules resolve it")
    if nodes is None or grammar not in CALLABLES or nodes.root < 0:
        return "fallback", unread if nodes is not None and nodes.unreadable_around(line) else None
    around = nodes.containing(line)
    if not any(nodes.first[node] == line or nodes.is_leaf(node) for node in around if node != nodes.root):
        return "fallback", unread if nodes.unreadable_around(line) else (
            f"{GAP_FUNCTION_FALLBACK}: tree_sitter rows do not cover line {line} (the parser's node "
            "bound may have cut the file); the text rules resolve it")
    best: tuple[int, int, int] | None = None        # node, first line, the node that carries the name
    for node in around:
        first, named = None, node
        if nodes.kind(node) in CALLABLES[grammar]:
            first = nodes.first[node]
        elif nodes.kind(node) in BOUND_LITERALS.get(grammar, ()):
            binding = _binding(nodes, node)
            if binding is not None:
                first, named = min(nodes.first[binding], nodes.first[node]), binding
        if first is not None and (best is None or nodes.depth[node] > nodes.depth[best[0]]):
            best = node, first, named
    begin, end = (best[1], nodes.last[best[0]]) if best else (line, line)
    if nodes.unreadable_around(line, *((begin, end) if best else ())):
        return "fallback", unread       # that row may be the function itself, or one inside the best known one
    if nodes.root_has_error and nodes.faulty(begin, end):
        return "fallback", (f"{GAP_FUNCTION_FALLBACK}: tree_sitter parse errors near line {line}; the graph symbol "
                            "and text rules resolve it")
    if best is None:
        return "none", f"tree_sitter places line {line} outside every named function or method ({grammar} grammar)"
    name = _name(nodes, best[2], lines)
    if end - begin + 1 > max_lines:
        return "found", _cut_around(begin, end, line, max_lines, SPAN_TREE_SITTER, name)
    return "found", Extent(begin, end, False, SPAN_TREE_SITTER, name)


# ------------------------------------------------------------------------------------------------


def resolve(lines: Sequence[str], line: int, path: str, file_sha256: str, *,
            rows: SyntaxTable | Sequence[Mapping[str, Any]] | None = None, headers: Sequence[Header] = (),
            function: str | None = None, max_lines: int = MAX_FUNCTION_LINES) -> Resolution:
    """The named function enclosing ``line`` of ``path`` (verified ``lines`` with hash ``file_sha256``)."""
    if isinstance(max_lines, bool) or not isinstance(max_lines, int) or max_lines < 1:
        raise ValueError("max_lines must be a positive integer")
    if not 1 <= line <= len(lines):
        return Resolution(None, f"line {line} is outside the file")
    notes: list[str] = []
    tried = []
    table = SyntaxTable.of(rows)
    if table:
        tried.append(SPAN_TREE_SITTER)
        state, value = _syntax(table, file_sha256, line, lines, max_lines)
        if state == "found" and isinstance(value, Extent):
            return Resolution(value)
        if state == "none":
            macro = macro_extent(lines, line, path, max_lines=max_lines)
            if macro is None:
                return Resolution(None, str(value))
            return Resolution(macro, None, (
                f"{GAP_FUNCTION_FALLBACK}: tree_sitter places line {line} outside every named function; the text rule "
                f"for macro-style definitions resolves it to {macro.name}, which is less certain",))
        if value:
            notes.append(str(value))
    language = language_of(path)
    suffix = _suffix(path) or "files without a suffix"
    if language is None:
        return Resolution(None, f"no function-span rule for {suffix} and no tree_sitter rows "
                                f"(tried: {', '.join(tried) or 'none'})", tuple(notes))
    if headers:
        tried.append(SPAN_GRAPH_SYMBOL)
        found = _graph(lines, line, language, headers, function, max_lines)
        if found:
            return Resolution(found, None, tuple(notes))
    tried.append(SPAN_TEXT)
    found = macro_extent(lines, line, path, max_lines=max_lines) or _text(lines, line, language, max_lines)
    if found is None and line > max_lines:
        found = ((_far_graph(lines, line, path, headers, function, max_lines) if headers else None)
                 or _far_text(lines, line, path, max_lines))
    if found:
        return Resolution(found, None, tuple(notes))
    return Resolution(None, f"no enclosing named {language.name} function found (tried: {', '.join(tried)})",
                      tuple(notes))


def basis_rank(basis: str) -> int:
    """Index in :data:`SPAN_BASES` (0 = most precise)."""
    return SPAN_BASES.index(basis)


__all__ = ["BINDINGS", "BOUND_LITERALS", "CALLABLES", "Extent", "GAP_FUNCTION_FALLBACK", "GRAMMARS", "Header",
           "LANGUAGES", "MAX_FUNCTION_LINES", "Resolution", "SPAN_BASES", "SPAN_GRAPH_SYMBOL", "SPAN_TEXT",
           "SPAN_TREE_SITTER", "UNKNOWN_WINDOW", "basis_rank", "c_header_name", "function_extents",
           "language_of", "macro_extent", "resolve", "text_extent"]
