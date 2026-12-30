"""If the files that the analysis of a build can't read fully can call one function.

Such a file can define a macro that nobody knows, and code that a compile error cost can use it. A store therefore says
that any function may have callers it doesn't hold. A macro still has to write the name of the function that it calls, so
the text of the file answers that for one function: does its name stand there as a word, or can ``##`` make it?

This is a search for a name and nothing more: it doesn't see a call by way of a macro of another file. In every other doubt
the file can call the function.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from functools import lru_cache
import re
from typing import NamedTuple

from .outside import as_utf8

#: The text of a file of a build, from its database and path; without a path, the macros of its command lines. Empty: not available.
Texts = Callable[[str, str], Sequence[bytes]]

# What the store says of a file, or of the command lines, that can define such a macro.
_BY_MACRO = "can define a macro that nobody knows"
# Then the macro can be in another file, whose text nobody has.
_IN_ANOTHER_FILE = ("it includes a file that the database doesn't have", "the compiler can have stopped before it included all files",
                    "it has a comment in the name of an included file", "it imports a module")
_OTHER_FILE = re.compile(rb"^[ \t]*(?:export[ \t]+)?@?import\b|(?:include|import|embed)[^\r\n]*<[^>\r\n]*/\*", re.M)

_JOINED = re.compile(rb"(?:\\|\?\?/)[ \t\f\v]*(?:\r\n|\r|\n)")
_COMMENT = re.compile(rb"/\*.*?\*/", re.S)
_WORD = re.compile(rb"[\w$]+")
_DEFINE = re.compile(rb"[ \t\f\v]*(?:#|%:|\?\?=)[ \t\f\v]*define[ \t\f\v]+[\w$]+(\([^)]*\))?")
_PASTE = re.compile(rb"##|%:%:|\?\?=\?\?=")
_PASTED = re.compile(rb"[\w$]+(?:\s*(?:##|%:%:|\?\?=\?\?=)\s*[\w$]+)+")
_LITERAL = frozenset((b"L", b"u", b"U", b"u8", b"R", b"LR", b"uR", b"UR", b"u8R"))  # ``L ## text`` makes a string
_NAME = re.compile(r"(?!operator\b)([A-Za-z_$][A-Za-z0-9_$]*)(?:\(.*)?", re.S)  # with or without the parameters
# The compiler calls these where a loop, a structured binding or a coroutine doesn't write them.
_NOT_WRITTEN = frozenset(("begin", "end", "get", "await_ready", "await_suspend", "await_resume", "await_transform", "initial_suspend",
                          "final_suspend", "get_return_object", "return_void", "return_value", "yield_value", "unhandled_exception"))


class _Words(NamedTuple):
    whole: frozenset[bytes]
    made: tuple[tuple[bytes, bytes], ...]  # how a name begins and ends that ``##`` can make; empty: in any way


@lru_cache(maxsize=256)
def _words(data: bytes) -> _Words | None:
    """The words of a file, in comments and literals too. None: they don't tell."""
    if (text := as_utf8(data)) is None:
        return None
    joined = _JOINED.sub(b"", text)
    if _OTHER_FILE.search(joined):
        return None
    made = set()
    for line in re.split(rb"[\r\n]", _COMMENT.sub(b" ", joined)):
        if b"define" not in line or _PASTE.search(line) is None:
            continue
        # Without a definition that can be read, every part can stand for something else.
        head = _DEFINE.match(line)
        fixed = set(_WORD.findall(line)) - set(_WORD.findall(head[1] or b"")) - {b"__VA_ARGS__"} if head else set()
        for found in _PASTED.finditer(line, head.end() if head else 0):
            first, *_, last = _WORD.findall(found[0])
            if first not in _LITERAL or last in fixed:
                made.add((first if first in fixed else b"", last if last in fixed else b""))
    return _Words(frozenset((*_WORD.findall(text), *_WORD.findall(joined))), tuple(sorted(made)))


def can_name(data: bytes, name: str) -> bool | None:
    """If this text names a function, or can put its name together. None: nobody can tell."""
    if (words := _words(data)) is None:
        return None
    wanted = name.encode()
    return wanted in words.whole or any(wanted.startswith(first) and wanted.endswith(last) for first, last in words.made)


def written_name(scope: str, name: str) -> str | None:
    """The name that every call of this function has to write. None: some calls don't, such as those of a constructor."""
    found = _NAME.fullmatch(name)
    return found[1] if found and found[1] not in _NOT_WRITTEN and found[1] != scope else None


def places(rows: Iterable[tuple[str, str]]) -> dict[str, tuple[str, bool]]:
    """What the rows of a store, each a path and a reason, speak of: how to call it, and if its own text tells what it can call."""
    found: dict[str, tuple[str, bool]] = {}
    for path, reason in rows:
        if tells := bool(path) or _BY_MACRO in reason:
            called = path or "the command lines of a build"
        else:
            called = "a file without a name"
        tells = tells and not reason.startswith(_IN_ANOTHER_FILE)
        found[path] = called, tells and found.get(path, (called, True))[1]
    return found


__all__ = ["Texts", "can_name", "places", "written_name"]
