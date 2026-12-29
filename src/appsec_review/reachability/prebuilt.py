"""Functions with a body that a library can call, because the body is in a header of the library.

The library was compiled with its own headers, and the database doesn't have that code. So it says nothing about whether the
library calls an inline function or a template of its own.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import PurePosixPath
import re

from .declared import plain_name, special_member
from .outside import COMPILED, HEADERS, LINKED, MANAGED, PROBE

Row = Mapping[str, str]
CALLED_BY_LIBRARY = "its body is in a header, and a library that the database doesn't have the code of may have been compiled with it and call it"
_NAMED, CALLED = 1, 2               # what the program does with a function that it has no body of
# Only these need code of exactly this function. What else a call can run is not known here.
USES = {**dict.fromkeys(("direct", "constructor", "destructor", "thread_start", "virtual_single"), CALLED), "address_taken": _NAMED,
        "address_in_global_data": _NAMED}
_WITH_CODE = ("function", "template_instance")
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


@dataclass(slots=True)
class Known:
    """What the database says about its files. ``SETS`` are the result sets of ``gaps`` that this needs."""
    files: list[tuple[str, bool]]                                       # and whether the database compiled them
    includes: dict[str, set[str]] = field(default_factory=dict)
    declared_in: dict[str, set[str]] = field(default_factory=dict)      # the files with a declaration, for functions with several
    classes: dict[str, set[str]] = field(default_factory=dict)          # the files that declare a class or enum with this name
    definitions: dict[str, set[str]] = field(default_factory=dict)      # by header: the files with the bodies of its member functions


SETS = ("includes", "declared_in", "linkages", "class_declarations", "member_definitions")


class _Files:
    """Which headers a library can have too: those that need a library, and all that nothing shows to be the program's own."""

    def __init__(self, known: Known, same: Callable[[str], str]) -> None:
        self._same = same
        self._files = {same(path) for path, _ in known.files if path and not PROBE.search(path)}
        self._includes = _by_file(known.includes, same)
        self._definitions = _by_file(known.definitions, same)
        # Some builds also compile each header on its own. A source file that another one includes is a part of that one.
        self._sources = {same(path) for path, compiled in known.files if compiled and _suffix(path) not in HEADERS} & self._files
        self._sources |= _reached(self._sources, lambda path: {each for each in self._includes.get(path, ()) if _suffix(each) in COMPILED})
        self._beside = {_folder(path) for path in self._sources}
        self._busy = {above for folder in self._beside for above in _upwards(folder)}
        self._headers: set[str] = set()
        self._folders: set[str] = set()
        self._detected: set[str] = set()            # the folders of the headers that need a library
        self._included: set[str] = set()
        self._programs: dict[str, bool] = {}
        self.library = False                        # whether the program needs one

    def is_header(self, path: str) -> bool:
        return bool(path) and _suffix(path) not in LINKED | MANAGED and self._same(path) not in self._sources

    def add(self, path: str) -> None:
        """This header needs a library. So do the others in the largest folder around it without a compiled file."""
        name = self._same(path)
        self._headers.add(name)
        self._detected.add(_folder(name))
        widest = None
        for folder in _upwards(_folder(name)):
            if folder in self._busy or _TOP.fullmatch(folder):
                break
            widest = folder
        if widest is not None:
            self._folders.add(widest)

    def include(self) -> None:
        """What a header of a library includes, the library was compiled with."""
        self._included = _reached({path for path in self._files | self._headers if self.of_library(path)},
                                  lambda path: self._includes.get(path, ()))

    def of_library(self, path: str) -> bool:
        name = self._same(path)
        return self.is_header(path) and (name in self._headers or name in self._included
                                         or not self._folders.isdisjoint(_upwards(_folder(name))))

    def of_program(self, path: str) -> bool:
        if (known := self._programs.get(path)) is None:
            known = self._programs[path] = self._same(path) in self._sources or not self.of_library(path) and self.is_programs_own(path)
        return known

    def is_programs_own(self, path: str) -> bool:
        """Whether code that the program compiles belongs to this header: beside it, or the bodies of its member functions."""
        name = self._same(path)
        return _folder(name) in self._beside - self._detected or not self._sources.isdisjoint(self._definitions.get(name, ()))

    def can_be_called(self, path: str) -> bool:
        """Whether a library can have the functions of this file: any header, once there is a library."""
        return self.library and self.is_header(path) and not self.of_program(path)


def find(rows: Callable[[], Iterator[Row]], identity: Callable[[str], str], key: Callable[[str], str | None], used: Mapping[str, int],
         has_a_body: Callable[[str], bool], known: Known, same: Callable[[str], str]) -> Prebuilt:
    """The functions that a library can call, although no code of the database does.

    ``rows``: all of ``functions``, also the declarations of functions whose body has a row of its own. ``identity`` and ``key``:
    the signature in the key of such a row, and its short key, None for a build probe. ``used``: what the program does with the
    functions that it has no body of. ``has_a_body``: whether a body can be the one of this declaration.
    """
    where = _Files(known, same)
    classes, unfinished = set(), set()
    found = Prebuilt()
    for row in rows():
        path, scope = row["path"], _scope(plain_name(row["name"]))
        if not path or PROBE.search(path):
            continue
        if scope and special_member(row["name"]):
            classes.add(scope)
        if row["has_body"] == "true" or row["kind"] not in _WITH_CODE or _may_be_defaulted(row):
            continue
        use = used.get(short := key(row["function_key"]) or "", 0)
        # A body of another instance of a template isn't the one of this instance.
        if (use & CALLED or use and row["is_virtual"] != "true") and (row["kind"] == "template_instance" or not has_a_body(short)):
            found.declared += 1
            where.library = True
            for header in filter(where.is_header, {path, *known.declared_in.get(short, ())}):
                where.add(header)
                unfinished.add(scope)
    where.include()
    unfinished &= classes

    for row in rows():
        path = row["path"]
        if row["has_body"] != "true" or PROBE.search(path):
            continue
        name = plain_name(row["name"])
        if not where.can_be_called(path) and not (_scope(name) in unfinished and where.is_header(path)):
            continue
        if row["kind"] == "template_instance":
            # The library can also have an instance that the database doesn't have. It has the same lines.
            found.templates.add((path, int(row["start_line"] or 0), int(row["end_line"] or 0), name))
            if _has_type_of_program(identity(row["function_key"]), row["name"], known.classes, where):
                continue
        if (short := key(row["function_key"])) is not None:
            found.headers.add(same(path))
            found.functions.append(short)
    return found


def _has_type_of_program(identity: str, name: str, classes: Mapping[str, set[str]], where: _Files) -> bool:
    """Whether an instance has a type in its arguments that only the program knows, so that no library can have made it."""
    if places := _TYPE_PLACE.findall(identity):         # around such a type, some names have no namespace
        return any(map(where.of_program, places))
    return len(identity) < _LONG and any(
        not found[1] and (paths := classes.get(found[0])) is not None and all(map(where.of_program, paths))
        for found in _TYPE.finditer(_spelled_out(identity, name)))


def _spelled_out(identity: str, name: str) -> str:
    """An identity without the names of its functions. In those, the types in template arguments have no namespace."""
    own, *around = identity.split(" in ")
    parts = [own.removeprefix(name)] if own.startswith(name) else []
    for text in around:
        if text.startswith("<"):
            parts.append(text)
            continue
        # The function around a lambda or a local class. Its name is the start of ``name``.
        at = name.rfind("::")
        while at > 0:
            if text.startswith(name[:at]) and text[at:at + 1] in ("<", "("):
                parts.append(text[at:])
                break
            at = name.rfind("::", 0, at)
    return " ".join(parts)


def _by_file(pairs: Mapping[str, Iterable[str]], same: Callable[[str], str]) -> dict[str, set[str]]:
    found: dict[str, set[str]] = {}
    for path, others in pairs.items():
        found.setdefault(same(path), set()).update(map(same, others))
    return found


def _reached(starts: Iterable[str], following: Callable[[str], Iterable[str]]) -> set[str]:
    """The starts, and all that comes after them."""
    found = set(starts)
    left = list(found)
    while left:
        new = set(following(left.pop())) - found
        found |= new
        left += new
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
