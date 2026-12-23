"""Settings of ``job_lean_round_record``. Which run it continues from is a setting of ``job_lean_model_generation``."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .records import JOB_ID


@dataclass(frozen=True, slots=True)
class RoundRecordSettings:
    enabled: bool = False

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> RoundRecordSettings:
        unknown = set(raw) - set(cls.__dataclass_fields__)
        if unknown:
            raise ValueError(f"jobs.{JOB_ID}.settings has unknown keys: {', '.join(sorted(unknown))}")
        if type(raw.get("enabled", False)) is not bool:
            raise ValueError(f"jobs.{JOB_ID}.settings.enabled must be a boolean")
        return cls(**raw)
