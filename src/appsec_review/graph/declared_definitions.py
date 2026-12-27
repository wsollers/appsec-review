"""Finds the definitions of the functions that the operator listed in the text of a source file.

The list and its format: ``config/declared_entry_points.py``. Security tagging and the code graph both use
this, so that an entry means the same functions in both.
"""
from __future__ import annotations

from collections.abc import Iterator
import re

from appsec_review.config.declared_entry_points import DeclaredEntryPoint, name_regex
from appsec_review.graph.crosscheck import SourceFile
from appsec_review.retrieval.source_text import UTF_8, WINDOWS_1252, SourceEncodingError, decode_source_text

MAX_DECLARED_SOURCE_BYTES = 16 * 1024 * 1024
_MAX_PARAMETER_TEXT = 8192
_TEMPLATE_ARGUMENTS = r"\s*(?:<(?:[^<>;{}()]|<(?:[^<>;{}()]|<[^<>;{}()]{0,200}>){0,200}>){0,200}>\s*)?"
_NO_KEYWORD = r"(?!(?:if|for|while|switch|catch)\b)"
# What may stand between a parameter list and the body it belongs to.
_BEFORE_BODY = re.compile(
    r"(?:\s|//[^\n]*|/\*.*?\*/|const\b|volatile\b|noexcept\b|override\b|final\b|&)*\{", re.DOTALL)


def source_lines(data: bytes) -> list[tuple[int, int, int, str]]:
    """``(line_number, start_byte, end_byte, text)`` per line, bytes exact, text decoded for matching."""
    decoded = decode_source_text(data)
    if decoded.encoding not in {UTF_8, WINDOWS_1252}:
        raise SourceEncodingError("UTF-16 source has no byte-exact line table")
    source = SourceFile.from_bytes(data)
    result = []
    for number, start in enumerate(source.line_starts, 1):
        if start == len(data):
            break
        end = source.line_starts[number] if number < source.line_count else len(data)
        raw = data[start:end]
        if raw.endswith(b"\n"):
            raw = raw[:-1].removesuffix(b"\r")
        result.append((number, start, start + len(raw), decoded.decode(raw)))
    return result


def definition_lines(lines: list[tuple[int, int, int, str]], text: str, entry: DeclaredEntryPoint, *,
                     without_class: bool = False) -> Iterator[tuple[int, int, int, str]]:
    """The lines where matching definitions start; calls and declarations without a body do not count.

    ``without_class`` looks for the last name alone, as in a definition inside a class body.
    """
    parts = entry.function.split("::")[-1 if without_class else 0:]
    if not all(piece in text for part in parts for piece in part.split("*")):
        return
    name = rf"{_TEMPLATE_ARGUMENTS}::\s*".join(map(name_regex, parts))
    before = r"\w.>~:" if without_class else r"\w.>~"
    for match in re.finditer(rf"(?<![{before}]){_NO_KEYWORD}{name}{_TEMPLATE_ARGUMENTS}\(", text):
        depth, end = 1, match.end()
        stop = min(len(text), end + _MAX_PARAMETER_TEXT)
        while end < stop and depth:
            depth += {"(": 1, ")": -1}.get(text[end], 0)
            end += 1
        if depth:
            continue
        parameters = text[match.end():end - 1]
        if (isinstance(entry.parameter, str) and entry.parameter
                and not re.search(rf"\b{re.escape(entry.parameter)}\b", parameters)):
            continue
        if _BEFORE_BODY.match(text, end) and entry.matches_parameters(parameters):
            yield lines[text.count("\n", 0, match.start())]


__all__ = ["MAX_DECLARED_SOURCE_BYTES", "definition_lines", "source_lines"]
