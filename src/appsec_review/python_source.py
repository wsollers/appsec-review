"""Parse Python code that a target or a model wrote. Code that Python can't parse never looks like a full memory."""
from __future__ import annotations

import ast
from collections.abc import Callable
from typing import Any

_MAX_CHARACTERS = 2_000_000     # A dense file takes a few hundred bytes of memory for each character.


def _parsed(parse: Callable[[], Any], text: str) -> Any:
    if len(text) > _MAX_CHARACTERS:
        raise SyntaxError(f"Python source has more than {_MAX_CHARACTERS} characters")
    try:
        return parse()
    except MemoryError as error:
        # CPython reports too deep nesting like this, but only then with a text: a full memory has none.
        if "too complex" not in str(error):
            raise
        raise SyntaxError("Python source is too complex to parse") from error


def parse_python(text: str, *, path: str = "<unknown>") -> ast.Module:
    """The syntax tree; ``SyntaxError`` for any code that can't be parsed, also if it is too large or too complex."""
    try:
        return _parsed(lambda: ast.parse(text, filename=path), text)
    except (ValueError, RecursionError) as error:
        raise SyntaxError(f"unusable Python source: {error}") from error


def python_literal(text: str) -> Any:
    """The value of a Python literal; ``ValueError`` if the text isn't one."""
    try:
        return _parsed(lambda: ast.literal_eval(text), text)
    except (SyntaxError, TypeError, RecursionError) as error:
        raise ValueError(f"not a Python literal: {error}") from error
