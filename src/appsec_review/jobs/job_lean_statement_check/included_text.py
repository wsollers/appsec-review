"""Which includes put their text into the middle of something, such as the rows of a table.

Most includes add declarations. One that stands inside brackets or after an operator completes what is
around it, so whoever reads that without the included text does not see all of it. One that stands among the
members of a class or the values of an enumeration adds some of these. What is around it can be read without
them, as long as it does not depend on one.
"""
from __future__ import annotations

from collections.abc import Iterator
from enum import StrEnum
import re

TOKEN = re.compile(r"""//(?:[^\n\\]|\\.)*|/\*.*?\*/|^[ \t]*\#(?:[^\n\\]|\\.)*|(?:u8|[uUL])?R"([^()\\\s]{0,16})\(.*?\)\1"
                        |"(?:\\.|[^"\\\n])*"|\d[\w']*|\w+|'(?:\\.|[^'\\\n])*'|\S""", re.DOTALL | re.MULTILINE | re.VERBOSE)
DIRECTIVE = re.compile(r"\s*#\s*(\w+)\s*((?:[^\n\\/]|\\.|/(?![/*]))*)", re.DOTALL)
_GOES_ON = frozenset("=,([+-*/%|&^<?:!~")
_ACCESS = r"(?:(?:public|protected|private) : )"
#: What stands before the body of a class or an enumeration. Anything less plain counts as other code.
_TYPE = re.compile(
    _ACCESS + r"*(?:template < [^()]*> )*(?:(?:typedef|static|const|constexpr|extern|volatile|inline|thread_local|export) )*"
    r"(?:(?P<class>class|struct|union)|enum(?: class| struct)?) (?:\[ \[ [\w ,:]*\] \] |alignas \( [\w :]*\) )*"
    r"(?:\w+ (?:: : \w+ )*(?:< [^()=]*> )?(?:final )?)?(?:: [^()=]*)?")


class Around(StrEnum):
    """What an include stands in."""

    DECLARATIONS = "declarations"
    MEMBERS = "members"
    VALUES = "values"
    TEXT = "text"


def text_includes(text: str, around: Around = Around.DECLARATIONS) -> Iterator[tuple[int, str, Around]]:
    """The line of each such include, what it names with its quotes or angle brackets, and what it stands in.

    A block of a namespace or of ``extern "C"`` holds declarations like the file itself. ``around`` is what the
    text itself is taken into. Of the branches of an ``#if``, each is read as if it came first, and the last one
    decides how the text goes on.
    """
    if "include" not in text and "import" not in text:
        return
    open_ = [around]
    branches: list[tuple[list[Around], list[str]]] = []
    head: list[str] = []
    line = 1
    at = 0
    for found in TOKEN.finditer(text):
        token = found[0]
        line, at = line + text.count("\n", at, found.start()), found.start()
        if token.startswith(("//", "/*")):
            continue
        directive = DIRECTIVE.match(token) if token.lstrip(" \t").startswith("#") else None
        if directive is not None:
            name = directive[1]
            if name.startswith("if"):
                branches.append((list(open_), list(head)))
            elif name.startswith("el") and branches:
                open_, head = list(branches[-1][0]), list(branches[-1][1])
            elif name == "endif" and branches:
                branches.pop()
            elif name in ("include", "import", "include_next"):
                stands_in = _stands_in(open_[-1], head)
                if stands_in is not Around.DECLARATIONS:
                    # The next file with that name in the search path is one that nobody here can tell.
                    yield line, ("" if name != "include_next" else f"{name} ") + directive[2].strip(), stands_in
            continue
        if token in ("(", "[", "{"):
            open_.append(opens(open_[-1], head) if token == "{" else Around.TEXT)
        elif token in (")", "]", "}") and len(open_) > 1:
            open_.pop()
        if token in (";", "{", "}"):
            head = []
        else:
            head.append(token)


def opens(outer: Around, head: list[str]) -> Around:
    """What stands between a brace and the one that closes it."""
    if "namespace" in head or head[-2:-1] == ["extern"] and head[-1][0] == '"':
        return outer
    found = _TYPE.fullmatch("".join(f"{token} " for token in head))
    return Around.TEXT if found is None else Around.MEMBERS if found["class"] else Around.VALUES


def _is_function(head: list[str]) -> bool:
    """Whether these words are a function without its body. A macro has no type before its name."""
    while head[-1] in ("const", "noexcept", "override", "final"):
        head = head[:-1] or [""]
    before = head[:head.index("(")] if head[-1] == ")" and "(" in head else []
    return len(before) > 1 and all(re.fullmatch(r"\w+|[*&:<>~]", word) for word in before)


def _stands_in(inside: Around, head: list[str]) -> Around:
    """What comes after ``head`` there. In the middle of a member or of a value it completes that one."""
    if inside is Around.DECLARATIONS:
        return Around.TEXT if head and (head[-1] in _GOES_ON or _is_function(head)) else inside
    between = not head or (head[-1] == "," if inside is Around.VALUES
                           else re.fullmatch(_ACCESS + "+", "".join(f"{token} " for token in head)) is not None)
    return inside if between else Around.TEXT
