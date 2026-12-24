"""Which includes put their text into the middle of something, such as the rows of a table.

Most includes add declarations. One that stands inside brackets or after an operator completes what is
around it, so whoever reads that without the included text does not see all of it.
"""
from __future__ import annotations

from collections.abc import Iterator
import re

_TOKEN = re.compile(r"""//(?:[^\n\\]|\\.)*|/\*.*?\*/|^[ \t]*\#(?:[^\n\\]|\\.)*|(?:u8|[uUL])?R"([^()\\\s]{0,16})\(.*?\)\1"
                        |"(?:\\.|[^"\\\n])*"|\d[\w']*|\w+|'(?:\\.|[^'\\\n])*'|\S""", re.DOTALL | re.MULTILINE | re.VERBOSE)
_DIRECTIVE = re.compile(r"\s*#\s*(\w+)\s*((?:[^\n\\/]|\\.|/(?![/*]))*)", re.DOTALL)
_GOES_ON = frozenset("=,([+-*/%|&^<?:!~")


def text_includes(text: str) -> Iterator[tuple[int, str]]:
    """The line of each such include, and what it names with its quotes or angle brackets.

    A block of a namespace or of ``extern "C"`` holds declarations like the file itself. Of the branches of an
    ``#if``, each is read as if it came first, and the last one decides how the text goes on.
    """
    open_: list[bool] = []
    branches: list[tuple[list[bool], list[str]]] = []
    head: list[str] = []
    line = 1
    at = 0
    for found in _TOKEN.finditer(text):
        token = found[0]
        line, at = line + text.count("\n", at, found.start()), found.start()
        if token.startswith(("//", "/*")):
            continue
        directive = _DIRECTIVE.match(token) if token.lstrip(" \t").startswith("#") else None
        if directive is not None:
            name = directive[1]
            if name.startswith("if"):
                branches.append((list(open_), list(head)))
            elif name.startswith("el") and branches:
                open_, head = list(branches[-1][0]), list(branches[-1][1])
            elif name == "endif" and branches:
                branches.pop()
            elif name in ("include", "import") and (any(open_) or head and head[-1] in _GOES_ON):
                yield line, directive[2].strip()
            continue
        if token in ("(", "[", "{"):
            only_groups = token == "{" and ("namespace" in head or head[-2:-1] == ["extern"] and head[-1][0] == '"')
            open_.append(not only_groups)
        elif token in (")", "]", "}") and open_:
            open_.pop()
        head = [] if token in (";", "{", "}") else [*head[-7:], token]
