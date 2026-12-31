"""Settings of ``job_lean_correspondence``.

The Lean image, its limits and the earlier rounds are settings of ``job_lean_model_generation``. They
are read from there, because compiled models are only usable under the same Lean options.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

JOB_ID = "job_lean_correspondence"

_RANGES = {"total_seconds": (60, 86_400), "group_size": (1, 64), "cases": (10, 5_000),
           "seed": (0, 2**31 - 1), "controls": (1, 64)}


@dataclass(frozen=True, slots=True)
class CorrespondenceSettings:
    """``cases``, ``seed`` and ``controls`` are part of every record: changing one redoes them all."""

    enabled: bool = False
    total_seconds: int = 7_200
    group_size: int = 18
    cases: int = 500
    seed: int = 1
    controls: int = 12

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> CorrespondenceSettings:
        unknown = set(raw) - set(cls.__dataclass_fields__)
        if unknown:
            raise ValueError(f"jobs.{JOB_ID}.settings has unknown keys: {', '.join(sorted(unknown))}")
        if type(raw.get("enabled", False)) is not bool:
            raise ValueError(f"jobs.{JOB_ID}.settings.enabled must be a boolean")
        for name, (low, high) in _RANGES.items():
            value = raw.get(name, low)
            if type(value) is not int or not low <= value <= high:
                raise ValueError(f"jobs.{JOB_ID}.settings.{name} must be an integer in {low}..{high}")
        return cls(**raw)
