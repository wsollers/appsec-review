"""Declared memory-introspection bounds. None of them drops input: a file over a bound is a named gap."""

from __future__ import annotations

from dataclasses import dataclass, fields
from typing import Any, Mapping


@dataclass(frozen=True, slots=True)
class MemoryIntrospectionSettings:
    compile_workers: int
    compile_batch_units: int
    scan_workers: int
    scan_seconds_per_file: int
    scan_max_file_bytes: int
    scan_worker_memory_bytes: int
    read_workers: int

    def __post_init__(self) -> None:
        for field in fields(self):
            value = getattr(self, field.name)
            if type(value) is not int or value <= 0:
                raise ValueError(f"job_memory_introspection.settings.{field.name} must be a positive integer")

    @classmethod
    def from_mapping(cls, settings: Mapping[str, Any]) -> MemoryIntrospectionSettings:
        names = {field.name for field in fields(cls)}
        unknown = set(settings) - names - {"enabled"}
        if unknown:
            raise ValueError(f"unknown job_memory_introspection settings: {sorted(unknown)}")
        return cls(**{name: settings.get(name) for name in sorted(names)})
