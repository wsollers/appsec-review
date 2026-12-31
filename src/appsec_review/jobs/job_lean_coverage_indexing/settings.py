"""Settings of ``job_lean_coverage_indexing``."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from appsec_review.private_index import JOB_ID


@dataclass(frozen=True, slots=True)
class CoverageIndexSettings:
    """There is no size limit to set: the index has every row or names the gap."""

    enabled: bool = False

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> CoverageIndexSettings:
        unknown = set(raw) - set(cls.__dataclass_fields__)
        if unknown:
            raise ValueError(f"jobs.{JOB_ID}.settings has unknown keys: {', '.join(sorted(unknown))}")
        if type(raw.get("enabled", False)) is not bool:
            raise ValueError(f"jobs.{JOB_ID}.settings.enabled must be a boolean")
        return cls(**raw)
