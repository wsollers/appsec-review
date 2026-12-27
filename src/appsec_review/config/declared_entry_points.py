"""The operator's private list of functions that receive data from outside the program.

Some programs hand network messages to a class of their own that no rule can know. The
``[declared_entry_points]`` table names those functions. It lives only in the host's untracked
local-exclusions layer (``data/local-exclusions.toml``), never in the repository. This module is the
strict parser and says what an entry matches. Security tagging looks each function up in the reviewed
source (``jobs/job_security_tagging/collation.py``); the code graph marks it as an entry point
(``jobs/job_code_graph_index/declared_entries.py``); the reachability core starts at the matching
functions of a build (``reachability/declared.py``).
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import PurePosixPath
import re
from typing import Any

TABLE = "declared_entry_points"
# The jobs that apply the list. A changed list makes their accepted results, and what is built on them, stale.
DECLARED_ENTRY_POINT_JOB = "job_security_tagging"
DECLARED_ENTRY_POINT_GRAPH_JOB = "job_code_graph_index"
MAX_ENTRIES = 1000
# How many functions one entry may match.
MAX_FAMILY = 5000
ENTRY_FIELDS = ("function", "path", "parameter", "parameter_type", "sender", "certain")
# The value of ``parameter`` when the object that the method belongs to holds the outside data.
THE_OBJECT = -1
SENDERS = ("unauthenticated_remote", "logged_in_user", "other_user_through_server", "server_only", "local_user", "unknown")

_NAME = r"~?[A-Za-z_*][A-Za-z0-9_*]*"
_FUNCTION = re.compile(rf"{_NAME}(?:::{_NAME})*")
_PARAMETER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_PARAMETER_TYPE = re.compile(r"[A-Za-z0-9_:<>,&* ]{1,256}")
_MAX_WILDCARDS = 8
_COMMENT = re.compile(r"//[^\n]*|/\*.*?\*/", re.DOTALL)
_TOKEN = re.compile(r"\w+|::|&&|[^\s\w]")
_FILLERS = frozenset({"const", "volatile", "class", "struct", "enum", "union", "typename"})


def name_regex(part: str) -> str:
    """The regular expression of one part of ``function``. ``*`` never crosses a ``::``."""
    return r"~?\w+" if part == "*" else "".join(r"\w*" if letter == "*" else re.escape(letter) for letter in part)


@lru_cache(4096)
def _name_pattern(part: str) -> re.Pattern[str]:
    return re.compile(name_regex(part))


@lru_cache(4096)
def _path_pattern(path: str, ignore_case: bool) -> re.Pattern[str]:
    *folders, name = path.split("/")
    text = "".join("(?:[^/]+/)*" if folder == "**" else _within(folder) + "/" for folder in folders)
    return re.compile(text + (".+" if name == "**" else _within(name)), re.IGNORECASE if ignore_case else 0)


def _within(name: str) -> str:
    return "[^/]*".join(map(re.escape, name.split("*")))


def _parameters(text: str) -> list[tuple[list[str], bool]]:
    """The tokens of each parameter without fillers and default value, and whether it has a ``const``."""
    found: list[list[str]] = [[]]
    depth = 0
    for token in _TOKEN.findall(_COMMENT.sub(" ", text)):
        depth += (token in "<([{") - (token in ">)]}")
        if token == "," and depth == 0:
            found.append([])
        else:
            found[-1].append(token)
    found = [tokens[:tokens.index("=")] if "=" in tokens else tokens for tokens in found]
    return [([token for token in tokens if token not in _FILLERS], "const" in tokens) for tokens in found]


_wanted_type = lru_cache(4096)(_parameters)


@dataclass(frozen=True, slots=True)
class DeclaredEntryPoint:
    """A function, or with ``*`` a family of functions, in one source file or in several.

    ``parameter`` names the argument that carries the outside data, or is ``THE_OBJECT``. ``position`` is the
    place in the operator's list, for messages; it is no part of the entry's identity.
    """

    path: str
    function: str
    parameter: str | int = ""
    parameter_type: str = ""
    sender: str = "unknown"
    certain: bool = True
    position: int = field(default=-1, compare=False)

    @property
    def is_family(self) -> bool:
        return "*" in self.function or "*" in self.path

    def matches_path(self, path: str, *, ignore_case: bool = False) -> bool:
        return _path_pattern(self.path, ignore_case).fullmatch(path) is not None

    def matches_name(self, parts: Sequence[str]) -> bool:
        """``parts`` is the full name without template arguments. The entry may leave out the outer scopes."""
        wanted = self.function.split("::")
        return len(parts) >= len(wanted) and all(
            _name_pattern(part).fullmatch(name) for part, name in zip(wanted, parts[-len(wanted):], strict=True))

    def matches_parameters(self, text: str) -> bool:
        """``text`` is what stands between the parentheses. One parameter must have the type of the entry."""
        if not self.parameter_type:
            return True
        [(wanted, const)] = _wanted_type(self.parameter_type)
        size = len(wanted)
        return any((has_const or not const) and tokens[at:at + size] == wanted and tokens[at + size:at + size + 1] != ["::"]
                   for tokens, has_const in _parameters(text) for at in range(len(tokens) - size + 1))

    def view(self) -> dict[str, Any]:
        """Fields that say nothing new are left out, so an entry without them keeps its identity."""
        return {"function": self.function, "path": self.path,
                **({"parameter": self.parameter} if self.parameter else {}),
                **({"parameter_type": self.parameter_type} if self.parameter_type else {}),
                **({"sender": self.sender} if self.sender != "unknown" else {}),
                **({} if self.certain else {"certain": False})}


@dataclass(frozen=True, slots=True)
class DeclaredEntryPoints:
    entries: tuple[DeclaredEntryPoint, ...] = ()

    def view(self) -> dict[str, Any]:
        return {"entries": [entry.view() for entry in self.entries]}


def _wildcards_are_sound(text: str, separator: str) -> bool:
    parts = text.split(separator)
    if separator == "/":
        parts = [part for part in parts if part != "**"]
    return text.count("*") <= _MAX_WILDCARDS and not any("**" in part for part in parts)


def _entry(value: Any, label: str, position: int) -> DeclaredEntryPoint:
    if not isinstance(value, Mapping):
        raise ValueError(f"{label} must be a table")
    unknown = sorted(str(key) for key in set(value) - set(ENTRY_FIELDS))
    if unknown:
        raise ValueError(f"{label} has unknown fields: {', '.join(unknown)}")
    function, path, parameter = value.get("function"), value.get("path"), value.get("parameter", "")
    if not isinstance(function, str) or len(function) > 512 or not _FUNCTION.fullmatch(function):
        raise ValueError(f'{label}.function must be a function name such as "Receiver::HandleMessage" or "*::HandleMessage"')
    if not _wildcards_are_sound(function, "::") or not re.search("[A-Za-z0-9_]", function):
        raise ValueError(f"{label}.function must have a letter, at most {_MAX_WILDCARDS} wildcards and no ** in it")
    if (not isinstance(path, str) or not 0 < len(path) <= 1024 or "\\" in path or not path.isprintable()
            or path != str(PurePosixPath(path)) or path.startswith("/") or ".." in path.split("/") or path == "."):
        raise ValueError(f"{label}.path must be a file path relative to the reviewed source, with forward slashes")
    if not _wildcards_are_sound(path, "/"):
        raise ValueError(f"{label}.path may have at most {_MAX_WILDCARDS} wildcards, and ** only as a whole folder")
    if (parameter != "" and not (isinstance(parameter, str) and _PARAMETER.fullmatch(parameter))
            and not (type(parameter) is int and parameter == THE_OBJECT)):
        raise ValueError(f"{label}.parameter must be a parameter name, or {THE_OBJECT} for the object itself")
    parameter_type = value.get("parameter_type", "")
    if parameter_type != "" and not _is_type(parameter_type):
        raise ValueError(f'{label}.parameter_type must be the type of one parameter, such as "const Message&"')
    sender, certain = value.get("sender", "unknown"), value.get("certain", True)
    if sender not in SENDERS:
        raise ValueError(f"{label}.sender must be one of: {', '.join(SENDERS)}")
    if not isinstance(certain, bool):
        raise ValueError(f"{label}.certain must be true or false")
    return DeclaredEntryPoint(path, function, parameter, parameter_type, sender, certain, position)


def _is_type(value: Any) -> bool:
    if not isinstance(value, str) or not _PARAMETER_TYPE.fullmatch(value) or value.count("<") != value.count(">"):
        return False
    parameters = _parameters(value)
    return len(parameters) == 1 and any(_PARAMETER.fullmatch(token) for token in parameters[0][0])


def parse_declared_entry_points(value: Any) -> DeclaredEntryPoints:
    if not isinstance(value, Mapping) or set(value) != {"entries"}:
        raise ValueError(f"{TABLE} must be a table with only a list named entries")
    rows = value["entries"]
    if not isinstance(rows, list) or len(rows) > MAX_ENTRIES:
        raise ValueError(f"{TABLE}.entries must be a list of at most {MAX_ENTRIES} tables")

    def what(entry: DeclaredEntryPoint) -> tuple[str, ...]:
        return entry.path, entry.function, str(entry.parameter), entry.parameter_type

    entries = tuple(sorted((_entry(row, f"{TABLE}.entries[{number}]", number) for number, row in enumerate(rows)), key=what))
    if len(set(map(what, entries))) != len(entries):
        raise ValueError(f"{TABLE}.entries repeats an entry")
    return DeclaredEntryPoints(entries)


__all__ = ["DECLARED_ENTRY_POINT_GRAPH_JOB", "DECLARED_ENTRY_POINT_JOB", "DeclaredEntryPoint", "DeclaredEntryPoints",
           "MAX_FAMILY", "SENDERS", "TABLE", "THE_OBJECT", "name_regex", "parse_declared_entry_points"]
