"""Settings of ``job_lean_proposition_freeze``."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any

from appsec_review.lean.contracts import (
    DEFAULT_LEAN_HEARTBEATS,
    DEFAULT_LEAN_MEMORY_MB,
    DEFAULT_LEAN_NUM_THREADS,
    DEFAULT_MEMORY_LIMIT,
    DEFAULT_MEMORY_SWAP_LIMIT,
    LEAN_TOOL_ID,
    LeanModelProfile,
    LeanRetrySettings,
    _bool,
    _mem,
    _pos_int,
)

JOB_ID = "job_lean_proposition_freeze"


@dataclass(frozen=True, slots=True)
class PropositionFreezeSettings:
    """``max_statement_tries`` limits the usable answers examined for one claim.

    ``retry.max_attempts`` limits the calls for one claim that gave no usable answer.
    """

    enabled: bool = False
    tool_id: str = LEAN_TOOL_ID
    workers: int = 2
    max_statement_tries: int = 3
    max_excerpt_lines: int = 400
    memory: str = DEFAULT_MEMORY_LIMIT
    memory_swap: str = DEFAULT_MEMORY_SWAP_LIMIT
    lean_num_threads: int = DEFAULT_LEAN_NUM_THREADS
    lean_memory_mb: int = DEFAULT_LEAN_MEMORY_MB
    lean_max_heartbeats: int = DEFAULT_LEAN_HEARTBEATS
    models: Mapping[str, LeanModelProfile] = MappingProxyType({"default": LeanModelProfile()})
    retry: LeanRetrySettings = LeanRetrySettings()

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> PropositionFreezeSettings:
        unknown = set(raw) - set(cls.__dataclass_fields__)
        if unknown:
            raise ValueError(f"jobs.{JOB_ID}.settings has unknown keys: {', '.join(sorted(unknown))}")
        try:
            return cls._read(raw)
        except ValueError as error:
            raise ValueError(f"jobs.{JOB_ID}.settings: {error}") from error

    @classmethod
    def _read(cls, raw: Mapping[str, Any]) -> PropositionFreezeSettings:
        def number(name: str, minimum: int, maximum: int) -> int:
            return _pos_int(raw.get(name, defaults[name]), name, minimum=minimum, maximum=maximum)

        defaults = {name: field.default for name, field in cls.__dataclass_fields__.items()}
        tool_id = raw.get("tool_id", LEAN_TOOL_ID)
        if not isinstance(tool_id, str) or not tool_id.startswith("tool-"):
            raise ValueError("tool_id must name a tool-* catalog entry")
        models = raw.get("models", {"default": {}})
        if not isinstance(models, Mapping) or set(models) != {"default"}:
            raise ValueError("models must be a table with exactly 'default'")
        return cls(
            enabled=_bool(raw.get("enabled", False), "enabled"),
            tool_id=tool_id,
            workers=number("workers", 1, 8),
            max_statement_tries=number("max_statement_tries", 1, 8),
            max_excerpt_lines=number("max_excerpt_lines", 20, 2000),
            memory=_mem(raw.get("memory", DEFAULT_MEMORY_LIMIT), "memory"),
            memory_swap=_mem(raw.get("memory_swap", DEFAULT_MEMORY_SWAP_LIMIT), "memory_swap"),
            lean_num_threads=number("lean_num_threads", 1, 8),
            lean_memory_mb=number("lean_memory_mb", 256, 16384),
            lean_max_heartbeats=number("lean_max_heartbeats", 1000, 10_000_000),
            models=MappingProxyType({
                "default": LeanModelProfile.from_mapping(models["default"], field="models.default")}),
            retry=LeanRetrySettings.from_mapping(raw.get("retry")),
        )
