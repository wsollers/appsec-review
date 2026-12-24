"""Settings of ``job_lean_model_generation``, including the earlier round every Lean job reads."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import PurePosixPath
import re
from typing import Any, TypeVar

from appsec_review.lean.contracts import (
    DEFAULT_LEAN_HEARTBEATS,
    DEFAULT_LEAN_MEMORY_MB,
    DEFAULT_LEAN_NUM_THREADS,
    DEFAULT_MEMORY_LIMIT,
    DEFAULT_MEMORY_SWAP_LIMIT,
    LEAN_TOOL_ID,
)

JOB_ID = "job_lean_model_generation"
DEFAULT_CONTRACTS_DIR = "data/lean/components"
_SHA256 = re.compile(r"[0-9a-f]{64}")
_SYMBOL = re.compile(r"[A-Za-z_.$][A-Za-z0-9_.$@?/+-]*")
_MEMORY = re.compile(r"[1-9][0-9]{0,5}[mg]")


def _refuse(field: str, what: str) -> ValueError:
    return ValueError(f"jobs.{JOB_ID}.settings.{field} {what}")


def _text(raw: Mapping[str, Any], field: str, default: str) -> str:
    value = raw.get(field, default)
    if not isinstance(value, str) or value != value.strip() or "\n" in value:
        raise _refuse(field, "must be one line of text")
    return value


def _integer(raw: Mapping[str, Any], field: str, default: int, minimum: int, maximum: int) -> int:
    value = raw.get(field, default)
    if type(value) is not int or not minimum <= value <= maximum:
        raise _refuse(field, f"must be an integer in {minimum}..{maximum}")
    return value


def _memory(raw: Mapping[str, Any], field: str, default: str) -> str:
    value = _text(raw, field, default)
    if not _MEMORY.fullmatch(value):
        raise _refuse(field, "must be a size such as 4g")
    return value


def _is_path(value: str) -> bool:
    return bool(value) and "\\" not in value and ".." not in PurePosixPath(value).parts


def _folder(raw: object, field: str, index: str) -> tuple[str, str]:
    """A folder of an earlier run and the SHA-256 of the file in it that names all others."""
    if not isinstance(raw, Mapping) or set(raw) != {"path", "sha256"}:
        raise _refuse(field, "needs exactly path and sha256")
    path, sha256 = _text(raw, "path", ""), _text(raw, "sha256", "")
    if not _is_path(path):
        raise _refuse(field, "needs a path without '..'")
    if not _SHA256.fullmatch(sha256):
        raise _refuse(field, f"needs the SHA-256 of the run's {index}")
    return path, sha256


@dataclass(frozen=True, slots=True)
class PreviousRound:
    """The saved round of an earlier run for one component contract."""

    contract_id: str
    path: str
    sha256: str

    @classmethod
    def from_mapping(cls, raw: object, field: str) -> PreviousRound:
        if not isinstance(raw, Mapping) or set(raw) != {"contract_id", "path", "sha256"}:
            raise _refuse(field, "needs exactly contract_id, path and sha256")
        contract_id, path = _text(raw, "contract_id", ""), _text(raw, "path", "")
        sha256 = _text(raw, "sha256", "")
        if not contract_id or not _is_path(path):
            raise _refuse(field, "needs a contract ID and a path without '..'")
        if not _SHA256.fullmatch(sha256):
            raise _refuse(field, "needs the SHA-256 of the round's bundle.json")
        return cls(contract_id, path, sha256)


@dataclass(frozen=True, slots=True)
class PreviousRun:
    """The record of the run that saved the previous rounds. It also has the claims that no round has."""

    path: str
    sha256: str

    @classmethod
    def from_mapping(cls, raw: object, field: str) -> PreviousRun:
        return cls(*_folder(raw, field, "run.json"))


@dataclass(frozen=True, slots=True)
class PreviousModels:
    """The compiled models of an earlier run. They only save time: what is not in them is compiled."""

    path: str
    sha256: str

    @classmethod
    def from_mapping(cls, raw: object, field: str) -> PreviousModels:
        return cls(*_folder(raw, field, "compiled-models.json"))


@dataclass(frozen=True, slots=True)
class BoundaryFunctions:
    """Compiled functions that an assumption describes instead of a model.

    Each is a linker name, or ``name@file`` for a function that only its own file can call.
    """

    contract_id: str
    functions: tuple[str, ...]

    @classmethod
    def from_mapping(cls, raw: object, field: str) -> BoundaryFunctions:
        if not isinstance(raw, Mapping) or set(raw) != {"contract_id", "functions"}:
            raise _refuse(field, "needs exactly contract_id and functions")
        contract_id, functions = _text(raw, "contract_id", ""), raw["functions"]
        if not contract_id or not isinstance(functions, (list, tuple)) or not functions:
            raise _refuse(field, "needs a contract ID and at least one function")
        if any(not isinstance(name, str) or not _SYMBOL.fullmatch(name) for name in functions):
            raise _refuse(field, "must list linker names")
        if len(set(functions)) != len(functions):
            raise _refuse(field, "lists a function twice")
        return cls(contract_id, tuple(sorted(functions)))


_Row = TypeVar("_Row", PreviousRound, BoundaryFunctions)


def _by_contract(raw: Mapping[str, Any], field: str, parse: Callable[[object, str], _Row]) -> tuple[_Row, ...]:
    items = raw.get(field, ())
    if not isinstance(items, (list, tuple)):
        raise _refuse(field, "must be an array")
    rows = tuple(parse(item, f"{field}[{index}]") for index, item in enumerate(items))
    if len({row.contract_id for row in rows}) != len(rows):
        raise _refuse(field, "names a contract twice")
    return rows


@dataclass(frozen=True, slots=True)
class ModelGenerationSettings:
    enabled: bool = False
    contracts_dir: str = DEFAULT_CONTRACTS_DIR
    target: str = ""
    previous_rounds: tuple[PreviousRound, ...] = ()
    boundary_functions: tuple[BoundaryFunctions, ...] = ()
    memory: str = DEFAULT_MEMORY_LIMIT
    memory_swap: str = DEFAULT_MEMORY_SWAP_LIMIT
    lean_num_threads: int = DEFAULT_LEAN_NUM_THREADS
    lean_memory_mb: int = DEFAULT_LEAN_MEMORY_MB
    lean_max_heartbeats: int = DEFAULT_LEAN_HEARTBEATS
    tool_id: str = LEAN_TOOL_ID
    previous_run: PreviousRun | None = None
    #: The image that configures and compiles the target's other projects. Empty means the compiler image.
    other_projects_tool_id: str = ""
    previous_models: PreviousModels | None = None
    #: Limits for following the pointers of one program.
    program_seconds: int = 1800
    program_memory_mb: int = 4096

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> ModelGenerationSettings:
        unknown = set(raw) - set(cls.__dataclass_fields__)
        if unknown:
            raise ValueError(f"jobs.{JOB_ID}.settings has unknown keys: {', '.join(sorted(unknown))}")
        enabled = raw.get("enabled", False)
        if type(enabled) is not bool:
            raise _refuse("enabled", "must be a boolean")
        contracts_dir = _text(raw, "contracts_dir", DEFAULT_CONTRACTS_DIR)
        folder = PurePosixPath(contracts_dir)
        if not contracts_dir or "\\" in contracts_dir or folder.is_absolute() or ".." in folder.parts:
            raise _refuse("contracts_dir", "must be a folder inside the repository")
        previous = _by_contract(raw, "previous_rounds", PreviousRound.from_mapping)
        boundary = _by_contract(raw, "boundary_functions", BoundaryFunctions.from_mapping)
        tool_id = _text(raw, "tool_id", LEAN_TOOL_ID)
        if not tool_id.startswith("tool-"):
            raise _refuse("tool_id", "must name a tool-* catalog entry")
        other_projects = _text(raw, "other_projects_tool_id", "")
        if other_projects and not other_projects.startswith("tool-"):
            raise _refuse("other_projects_tool_id", "must be empty or name a tool-* catalog entry")
        return cls(
            enabled, contracts_dir, _text(raw, "target", ""), previous, boundary,
            _memory(raw, "memory", DEFAULT_MEMORY_LIMIT),
            _memory(raw, "memory_swap", DEFAULT_MEMORY_SWAP_LIMIT),
            _integer(raw, "lean_num_threads", DEFAULT_LEAN_NUM_THREADS, 1, 8),
            _integer(raw, "lean_memory_mb", DEFAULT_LEAN_MEMORY_MB, 256, 16384),
            _integer(raw, "lean_max_heartbeats", DEFAULT_LEAN_HEARTBEATS, 1000, 10_000_000),
            tool_id,
            PreviousRun.from_mapping(run, "previous_run") if (run := raw.get("previous_run")) else None,
            other_projects,
            PreviousModels.from_mapping(models, "previous_models") if (models := raw.get("previous_models")) else None,
            _integer(raw, "program_seconds", 1800, 1, 86_400),
            _integer(raw, "program_memory_mb", 4096, 64, 65_536),
        )
