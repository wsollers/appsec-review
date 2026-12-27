"""The operator's private list of functions that receive data from outside the program.

Some programs hand network messages to a class of their own that no rule can know. The
``[declared_entry_points]`` table names those functions. It lives only in the host's untracked
local-exclusions layer (``data/local-exclusions.toml``), never in the repository. This module is the
strict parser; security tagging looks each function up in the reviewed source
(``jobs/job_security_tagging/collation.py``).
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import PurePosixPath
import re
from typing import Any

TABLE = "declared_entry_points"
# The job that applies the list.
DECLARED_ENTRY_POINT_JOB = "job_security_tagging"
MAX_ENTRIES = 1000
ENTRY_FIELDS = ("function", "path", "parameter")

_NAME = r"~?[A-Za-z_][A-Za-z0-9_]*"
_FUNCTION = re.compile(rf"{_NAME}(?:::{_NAME})*")
_PARAMETER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


@dataclass(frozen=True, slots=True, order=True)
class DeclaredEntryPoint:
    """A function in one source file. ``parameter`` names the argument that carries the outside data."""

    path: str
    function: str
    parameter: str = ""

    def view(self) -> dict[str, str]:
        return {"function": self.function, "path": self.path,
                **({"parameter": self.parameter} if self.parameter else {})}


@dataclass(frozen=True, slots=True)
class DeclaredEntryPoints:
    entries: tuple[DeclaredEntryPoint, ...] = ()

    def view(self) -> dict[str, Any]:
        return {"entries": [entry.view() for entry in self.entries]}


def _entry(value: Any, label: str) -> DeclaredEntryPoint:
    if not isinstance(value, Mapping):
        raise ValueError(f"{label} must be a table")
    unknown = sorted(str(key) for key in set(value) - set(ENTRY_FIELDS))
    if unknown:
        raise ValueError(f"{label} has unknown fields: {', '.join(unknown)}")
    function, path, parameter = value.get("function"), value.get("path"), value.get("parameter", "")
    if not isinstance(function, str) or len(function) > 512 or not _FUNCTION.fullmatch(function):
        raise ValueError(f'{label}.function must be a function name such as "Receiver::HandleMessage"')
    if (not isinstance(path, str) or not 0 < len(path) <= 1024 or "\\" in path or not path.isprintable()
            or path != str(PurePosixPath(path)) or path.startswith("/") or ".." in path.split("/") or path == "."):
        raise ValueError(f"{label}.path must be a file path relative to the reviewed source, with forward slashes")
    if parameter != "" and (not isinstance(parameter, str) or not _PARAMETER.fullmatch(parameter)):
        raise ValueError(f"{label}.parameter must be a parameter name")
    return DeclaredEntryPoint(path, function, parameter)


def parse_declared_entry_points(value: Any) -> DeclaredEntryPoints:
    if not isinstance(value, Mapping) or set(value) != {"entries"}:
        raise ValueError(f"{TABLE} must be a table with only a list named entries")
    rows = value["entries"]
    if not isinstance(rows, list) or len(rows) > MAX_ENTRIES:
        raise ValueError(f"{TABLE}.entries must be a list of at most {MAX_ENTRIES} tables")
    entries = tuple(sorted(_entry(row, f"{TABLE}.entries[{number}]") for number, row in enumerate(rows)))
    if len(set(entries)) != len(entries):
        raise ValueError(f"{TABLE}.entries repeats an entry")
    return DeclaredEntryPoints(entries)


__all__ = ["DECLARED_ENTRY_POINT_JOB", "DeclaredEntryPoint", "DeclaredEntryPoints", "TABLE",
           "parse_declared_entry_points"]
