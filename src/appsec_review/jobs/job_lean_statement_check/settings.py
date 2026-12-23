"""Settings of ``job_lean_statement_check``. ``appsec-review lean check-statement`` uses the same ones."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field, fields
from typing import Any

from appsec_review.lean.contracts import LeanModelProfile, LeanRetrySettings

JOB_ID = "job_lean_statement_check"
DEFAULT_MODEL = "claude-sonnet-5-5"


def _refuse(name: str, what: str) -> ValueError:
    return ValueError(f"jobs.{JOB_ID}.settings.{name} {what}")


def _integer(raw: Mapping[str, Any], name: str, default: int, minimum: int, maximum: int) -> int:
    value = raw.get(name, default)
    if type(value) is not int or not minimum <= value <= maximum:
        raise _refuse(name, f"must be an integer in {minimum}..{maximum}")
    return value


def _model(raw: object) -> LeanModelProfile:
    models = {} if raw is None else raw
    if not isinstance(models, Mapping) or set(models) - {"default"}:
        raise _refuse("models", "may only hold the table default")
    return LeanModelProfile.from_mapping({"model": DEFAULT_MODEL, **models.get("default", {})},
                                         field=f"jobs.{JOB_ID}.settings.models.default")


@dataclass(frozen=True, slots=True)
class StatementCheckSettings:
    """``max_source_characters`` limits the source shown with one question. The rest is listed as left out."""

    enabled: bool = False
    max_source_characters: int = 60_000
    parallel_questions: int = 4
    model: LeanModelProfile = field(default_factory=lambda: _model(None))
    retry: LeanRetrySettings = LeanRetrySettings()

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> StatementCheckSettings:
        unknown = set(raw) - ({item.name for item in fields(cls)} - {"model"} | {"models"})
        if unknown:
            raise ValueError(f"jobs.{JOB_ID}.settings has unknown keys: {', '.join(sorted(unknown))}")
        enabled = raw.get("enabled", False)
        if type(enabled) is not bool:
            raise _refuse("enabled", "must be a boolean")
        return cls(
            enabled,
            _integer(raw, "max_source_characters", 60_000, 1_000, 200_000),
            _integer(raw, "parallel_questions", 4, 1, 16),
            _model(raw.get("models")),
            LeanRetrySettings.from_mapping(raw.get("retry")),
        )
