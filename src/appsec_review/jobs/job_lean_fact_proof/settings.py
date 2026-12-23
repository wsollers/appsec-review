"""Settings of ``job_lean_fact_proof``.

How it searches, with which model, and how often it asks are settings of ``job_lean_determination``, so
that both jobs search alike. Its own settings only say how much runs side by side and for how long.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from appsec_review.lean.contracts import _bool, _pos_int

JOB_ID = "job_lean_fact_proof"


@dataclass(frozen=True, slots=True)
class FactProofSettings:
    """A fact that is not reached within ``total_seconds`` stays unproved in this run."""

    enabled: bool = False
    workers: int = 2
    total_seconds: int = 14_400

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> FactProofSettings:
        unknown = set(raw) - set(cls.__dataclass_fields__)
        if unknown:
            raise ValueError(f"jobs.{JOB_ID}.settings has unknown keys: {', '.join(sorted(unknown))}")
        try:
            return cls(_bool(raw.get("enabled", False), "enabled"),
                       _pos_int(raw.get("workers", 2), "workers", minimum=1, maximum=8),
                       _pos_int(raw.get("total_seconds", 14_400), "total_seconds", minimum=60, maximum=86_400))
        except ValueError as error:
            raise ValueError(f"jobs.{JOB_ID}.settings: {error}") from error
