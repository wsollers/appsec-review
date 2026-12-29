"""Functions with a body that a library can call, because the body is in a header of the library.

The library was compiled with its own headers, and the database doesn't have that code. So it says nothing about whether the
library calls an inline function or a template of its own.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import PurePosixPath
import re
from sys import intern

from .declared import plain_name, special_member
from .outside import COMPILED, LINKED, MANAGED, PROBE

Row = Mapping[str, str]
CALLED_BY_LIBRARY = "its body is in a header of a library that the database doesn't have the code of, and that code may call it"
_NAMED, CALLED = 1, 2               # what the program does with a function that it has no body of
# Only these need code of exactly this function. What else a call can run is not known here.
USES = {**dict.fromkeys(("direct", "constructor", "destructor", "thread_start", "virtual_single"), CALLED), "address_taken": _NAMED,
        "address_in_global_data": _NAMED}
_TOP = re.compile(r"/?|\.|[A-Za-z]:")
_COMPARISON = re.compile(r"\boperator\s*(<=>|[=!<>]=|[<>])$")
_OPERATOR = re.compile(r"::operator\b")
_TYPE = re.compile(r"(?<![\w$:])[\w$]+(?:::[\w$]+)*(::\*)?")
_TYPE_PLACE = re.compile(r"@(.+?):\d+:\d+:")
_LONG = 1000                        # CodeQL's own names of longer types leave the namespaces out


@dataclass(slots=True)
class Prebuilt:
    functions: list[str] = field(default_factory=list)                  # their keys
    templates: set[tuple[str, int, int, str]] = field(default_factory=set)      # path, first and last line, and name without arguments
    headers: set[str] = field(default_factory=set)                      # those with such a function
    declared: int = 0                                                   # functions of libraries that the program uses


class _Files:
    """Which files are headers of a library: from the files that the database compiled, and the headers that need a library."""

    def __init__(self, files: Iterable[tuple[str, bool]], same: Callable[[str], str]) -> None:
        self._same = same
        self._sources = {same(path) for path, compiled in files if (compiled or _suffix(path) in COMPILED) and not PROBE.search(path)}
        self._beside = {_folder(path) for path in self._sources}
        self._busy = {above for folder in self._beside for above in _upwards(folder)}
        self._headers: set[str] = set()
        self._folders: set[str] = set()
        self._known: dict[str, bool] = {}

    def is_header(self, path: str) -> bool:
        return bool(path) and _suffix(path) not in COMPILED | LINKED | MANAGED and self._same(path) not in self._sources

    def add(self, path: str) -> None:
        """This header needs a library. So do the others in the largest folder around it without a compiled file."""
        self._headers.add(self._same(path))
        widest = None
        for folder in _upwards(_folder(self._same(path))):
            if folder in self._busy or _TOP.fullmatch(folder):
                break
            widest = folder
        if widest is not None:
            self._folders.add(widest)

    def of_library(self, path: str) -> bool:
        if (known := self._known.get(path)) is None:
            name = self._same(path)
            known = self._known[path] = self.is_header(path) and (
                name in self._headers or not self._folders.isdisjoint(_upwards(_folder(name))))
        return known

    def of_program(self, path: str) -> bool:
        """A compiled file, or a header beside one. Any other header can also belong to something that a library uses."""
        name = self._same(path)
        return not self.of_library(path) and (name in self._sources or _folder(name) in self._beside)


def find(rows: Callable[[], Iterator[Row]], identity: Callable[[str], str], key: Callable[[str], str | None], used: Mapping[str, int],
         has_a_body: Callable[[str], bool], files: Iterable[tuple[str, bool]], same: Callable[[str], str]) -> Prebuilt:
    """The functions that a library can call, although no code of the database does.

    ``rows``: all of ``functions``, also the declarations of functions whose body has a row of its own. ``identity`` and ``key``:
    the signature in the key of such a row, and its short key, None for a build probe. ``used``: what the program does with the
    functions that it has no body of. ``has_a_body``: whether a body can be the one of this declaration. ``files``: those of the
    database, and whether it compiled them.
    """
    where = _Files(files, same)
    homes: dict[str, set[str]] = {}             # the files with the members of each class or namespace
    classes, unfinished = set(), set()
    found = Prebuilt()
    for row in rows():
        path, scope = row["path"], _scope(plain_name(row["name"]))
        if not path or PROBE.search(path):
            continue
        if scope:
            homes.setdefault(intern(scope), set()).add(intern(path))
            if special_member(row["name"]):
                classes.add(scope)
        if row["has_body"] == "true" or row["kind"] != "function" or not where.is_header(path) or _may_be_defaulted(row):
            continue
        use = used.get(short := key(row["function_key"]) or "", 0)
        if (use & CALLED or use and row["is_virtual"] != "true") and not has_a_body(short):
            found.declared += 1
            where.add(path)
            unfinished.add(scope)
    unfinished &= classes

    def names_the_program(text: str) -> bool:
        """Whether an instance has a type of the program in its arguments, so that no library can have made it."""
        if places := _TYPE_PLACE.findall(text):         # around such a type, some names have no namespace
            return any(map(where.of_program, places))
        return len(text) < _LONG and any(
            not name[1] and (paths := homes.get(name[0])) is not None and all(map(where.of_program, paths))
            for name in _TYPE.finditer(text))

    for row in rows():
        path = row["path"]
        if row["has_body"] != "true" or PROBE.search(path):
            continue
        name = plain_name(row["name"])
        if not where.of_library(path) and not (_scope(name) in unfinished and where.is_header(path)):
            continue
        if row["kind"] == "template_instance":
            # The library can also have an instance that the database doesn't have. It has the same lines.
            found.templates.add((path, int(row["start_line"] or 0), int(row["end_line"] or 0), name))
            if names_the_program(identity(row["function_key"])):
                continue
        if (short := key(row["function_key"])) is not None:
            found.headers.add(same(path))
            found.functions.append(short)
    return found


def _may_be_defaulted(row: Row) -> bool:
    """The database has no body of some functions with ``= default``, and the rows don't tell which these are."""
    name = row["name"]
    if not special_member(name):
        return _COMPARISON.search(name) is not None
    last = name.rpartition("::")[2]
    parameters = row["signature"][len(name):] if row["signature"].startswith(name) else row["signature"].partition("(")[2]
    return last.startswith("~") or name.endswith("operator=") or parameters.strip("()") == "" or \
        re.search(rf"\b{re.escape(last)}\b", parameters) is not None


def _scope(name: str) -> str:
    if operator := _OPERATOR.search(name):
        return name[:operator.start()]
    return name.rpartition("::")[0]


def _suffix(path: str) -> str:
    return PurePosixPath(path).suffix.lower()


def _folder(path: str) -> str:
    return path.rpartition("/")[0]


def _upwards(folder: str) -> Iterator[str]:
    """The folder and all around it, up to the top."""
    yield folder
    while folder:
        folder = _folder(folder)
        yield folder
