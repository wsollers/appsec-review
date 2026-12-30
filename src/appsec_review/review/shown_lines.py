"""The lines of a source file as a reviewer reads them: whole, and without credentials.

The shared redaction hides every value that looks like a credential, in code also some long names. Only such a name is
shown again, and only where it can't be anything else. All else that was hidden stays hidden: in a comment, in any kind of
string, in a preprocessor directive, and on a line with a known token. A private key stays hidden wherever the lines that
are asked for begin.
"""
from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Sequence
from functools import cached_property
from itertools import accumulate
from pathlib import PurePosixPath

from appsec_review.review.readable_names import reads_as_symbol
from appsec_review.review.secret_redaction import (
    _KNOWN_SECRET_TOKEN,
    _LINES_ABOVE,
    placeholder,
    redact_code_secrets,
)
from appsec_review.review.slicing.spans import language_of

_HIDDEN = re.compile(r"<redacted:(\d+) chars>")
_NAME = re.compile(r"[&*!]*[A-Za-z_][A-Za-z0-9_]*(?:(?:\.|::|->)[A-Za-z_][A-Za-z0-9_]*)*")
_PART = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")

_KEY_EDGE = re.compile(r"-----(BEGIN|END) [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
_KEY_BLOCK = 400                    # more lines than this between BEGIN and END are a program that handles keys
# These read each line once from its start: a line can hold megabytes.
_KEY_RUN = re.compile(r"(?<![A-Za-z0-9+/])(?=[A-Za-z+/]*[0-9])[A-Za-z0-9+/]{40,}={0,2}")
_KEY_HEADER = re.compile(r"(?:Proc-Type|DEK-Info|Version|Comment|Hash): .*")
_KEY_DATA = re.compile(r"[A-Za-z0-9+/]*(?:={1,3}[A-Za-z0-9+/]*)?")
_BEFORE_DATA = re.compile(r"[\s/*#>|;+@-]*(?:b?[\"'`])?")
_AFTER_DATA = re.compile(r"(?:[nr]\\|[\"'`+;,)\\\s])*")             # for the line read backwards

# Comments and strings by language. A missing end takes the rest of the line, or of the file where it can span lines.
_COMMENTS = r"//(?:[^\n\\]|\\[\s\S])*|/\*[\s\S]*?(?:\*/|\Z)"
_STRING = r'"(?:[^"\\\n]|\\[\s\S])*"?'
_SINGLE = r"'(?:[^'\\\n]|\\[\s\S])*'?"
_CHAR = r"'(?:[^'\\\n]|\\.){1,10}'"
_TRIPLE = r'"""[\s\S]*?(?:"""|\Z)'
_TICKS = r"`(?:[^`\\]|\\[\s\S])*(?:`|\Z)"
_C = (_COMMENTS, r'(?<![A-Za-z0-9_])(?:u8|[uUL])?R"(?P<raw>[^()\\\s]{0,16})\([\s\S]*?(?:\)(?P=raw)"|\Z)', _STRING, _CHAR)
_NOT_CODE = {language: re.compile("|".join(parts)) for language, parts in {
    "C/C++": _C, "Objective-C": _C,
    "C#": (_COMMENTS, _TRIPLE, r'(?:\$?@\$?)"(?:[^"]|"")*(?:"|\Z)', _STRING, _CHAR),
    "Java": (_COMMENTS, _TRIPLE, _STRING, _CHAR), "Scala": (_COMMENTS, _TRIPLE, _STRING, _CHAR),
    "Kotlin": (_COMMENTS, _TRIPLE, _TICKS, _STRING, _CHAR), "Swift": (_COMMENTS, _TRIPLE, _STRING),
    "Dart": (_COMMENTS, _TRIPLE, r"'''[\s\S]*?(?:'''|\Z)", _STRING, _SINGLE),
    "Go": (_COMMENTS, r"`[^`]*(?:`|\Z)", _STRING, _CHAR),
    "Rust": (_COMMENTS, r'(?<![A-Za-z0-9_])b?r(?P<raw>#*)"[\s\S]*?(?:"(?P=raw)|\Z)',
             r'"(?:[^"\\]|\\[\s\S])*(?:"|\Z)', _CHAR),
    "JavaScript/TypeScript": (_COMMENTS, _TICKS, _STRING, _SINGLE),
    "Python": (r"#[^\n]*", _TRIPLE, r"'''[\s\S]*?(?:'''|\Z)", _STRING, _SINGLE),
}.items()}
_TEXT_IN_CODE = frozenset({".jsx", ".tsx"})             # text stands beside the code without any quotes


class ShownLines:
    """One file. What a line shows does not depend on the other lines that are asked for with it."""

    def __init__(self, path: str, lines: Sequence[str]) -> None:
        self._raw = lines
        self._last: tuple[tuple[int, int], list[str]] | None = None        # a very long line is read in parts
        language = language_of(path)
        self._language = (None if language is None or PurePosixPath(path).suffix.lower() in _TEXT_IN_CODE
                          else language.name if language.name in _NOT_CODE else None)

    def lines(self, first: int, last: int) -> list[str]:
        kept = self._last
        if kept is None or kept[0] != (first, last):
            kept = self._last = ((first, last), self._safe(first, last))
        return kept[1]

    def _safe(self, first: int, last: int) -> list[str]:
        start = max(1, first - _LINES_ABOVE)            # the redaction reads the lines above for a credential's name
        raw = [text.rstrip() for text in self._raw[start - 1:last]]
        given = ["" if number in self._keys else text for number, text in enumerate(raw, start)]
        safe = redact_code_secrets("\n".join(given)).split("\n")
        if len(safe) != len(given):
            safe = [redact_code_secrets(text) for text in given]
        return [self._key_line(raw[at]) if number in self._keys
                else self._with_names(number, raw[at], safe[at])
                for at, number in enumerate(range(start, start + len(raw))) if number >= first]

    # -- private keys -----------------------------------------------------------------------------------
    @cached_property
    def _keys(self) -> frozenset[int]:
        """The lines that begin, hold or end a private key."""
        edges = [(number, found[1]) for number, text in enumerate(self._raw, 1) if "PRIVATE KEY" in text
                 for found in _KEY_EDGE.finditer(text)]
        found = {number for number, _kind in edges}
        for at, (number, kind) in enumerate(edges):
            if kind != "BEGIN":
                continue
            following, ends = edges[at + 1] if at + 1 < len(edges) else (len(self._raw) + 1, "")
            if ends == "END" and following - number <= _KEY_BLOCK and any(
                    _KEY_RUN.search(text) for text in self._raw[number:following - 1]):
                found.update(range(number + 1, following))
                continue
            data = False
            for inside in range(number + 1, following):
                text = self._raw[inside - 1]
                core = text[_BEFORE_DATA.match(text).end():]
                core = core[:len(core) - _AFTER_DATA.match(core[::-1]).end()]
                whole = _KEY_DATA.fullmatch(core) is not None and (data or len(core) >= 16)
                if not (whole or not core or _KEY_HEADER.match(core) or _KEY_RUN.search(text)):
                    break
                data = data or whole
                found.add(inside)
        return frozenset(found)

    @staticmethod
    def _key_line(text: str) -> str:
        if _KEY_EDGE.search(text):
            return _KEY_RUN.sub(lambda match: placeholder(len(match[0])), redact_code_secrets(text))
        body = text.lstrip()
        return text[:len(text) - len(body)] + (placeholder(len(body)) if body else "")

    # -- names in code ----------------------------------------------------------------------------------
    def _with_names(self, number: int, text: str, safe: str) -> str:
        """The redacted line with the names of the program that it hid."""
        if text == safe or self._language is None or _KNOWN_SECRET_TOKEN.search(text):
            return safe
        shown, at, done = [], 0, 0
        for hidden in _HIDDEN.finditer(safe):
            kept = safe[done:hidden.start()]
            begin = at + len(kept)
            end = begin + int(hidden[1])
            if text[at:begin] != kept or end > len(text):
                return safe
            value = text[begin:end]
            shown += [kept, value if self._is_name(number, begin, value) else hidden[0]]
            at, done = end, hidden.end()
        if text[at:] != safe[done:]:
            return safe
        return "".join([*shown, safe[done:]])

    def _is_name(self, number: int, column: int, value: str) -> bool:
        if not _NAME.fullmatch(value) or not all(map(reads_as_symbol, _PART.findall(value))):
            return False
        above = number
        while above > 1 and self._raw[above - 2].rstrip().endswith("\\"):
            above -= 1
        if self._language != "Python" and self._raw[above - 1].lstrip().startswith("#"):
            return False
        begins, ends = self._not_code
        place = self._offsets[number - 1] + column
        before = bisect_right(begins, place + len(value) - 1) - 1
        return before < 0 or ends[before] <= place

    @cached_property
    def _offsets(self) -> list[int]:
        return [0, *accumulate(len(text) + 1 for text in self._raw)]

    @cached_property
    def _not_code(self) -> tuple[list[int], list[int]]:
        """Where the comments and strings of the file begin and end."""
        assert self._language is not None
        spans = [match.span() for match in _NOT_CODE[self._language].finditer("\n".join(self._raw))]
        return [begin for begin, _end in spans], [end for _begin, end in spans]


__all__ = ["ShownLines"]
