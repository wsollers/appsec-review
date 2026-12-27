"""Typed settings of ``job_source_only_judgment``."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, fields
from types import MappingProxyType
from typing import Any

from appsec_review.config.limits import CountOrAuto, parse_count_or_auto
from appsec_review.config.timeouts import TimeoutSettings

JOB_ID = "job_source_only_judgment"


def _integer(value: Any, name: str, low: int, high: int) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"jobs.{JOB_ID}.settings.{name} must be an integer from {low} to {high}")
    return value


def _table(value: Any, name: str, allowed: set[str]) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"jobs.{JOB_ID}.settings.{name} must be a table")
    unknown = set(value) - allowed
    if unknown:
        raise ValueError(f"jobs.{JOB_ID}.settings.{name} has unknown keys: {', '.join(sorted(unknown))}")
    return dict(value)


@dataclass(frozen=True, slots=True)
class JudgeModel:
    """The model that judges, and what it may use for one finding. The timeout is that of one call."""

    provider: str = "claude-cli"
    model: str = "claude-sonnet-5-5"
    reasoning: str = "high"
    max_input_tokens: int = 200_000
    max_output_tokens: int = 32_768
    max_queries: int = 64
    max_turns: int = 16
    timeout_seconds: int = TimeoutSettings().quick_model_seconds

    @classmethod
    def from_mapping(cls, raw: Any, name: str) -> JudgeModel:
        data = _table(raw, name, {item.name for item in fields(cls)})
        for key in ("provider", "model", "reasoning"):
            if key in data and (not isinstance(data[key], str) or not data[key].strip()):
                raise ValueError(f"jobs.{JOB_ID}.settings.{name}.{key} must be a non-empty string")
        for key, high in (("max_input_tokens", 2_000_000), ("max_output_tokens", 1_000_000),
                          ("max_queries", 1000), ("max_turns", 200), ("timeout_seconds", 14_400)):
            if key in data:
                _integer(data[key], f"{name}.{key}", 1, high)
        return cls(**data)


@dataclass(frozen=True, slots=True)
class SourceOnlyJudgmentSettings:
    enabled: bool = True
    parallel_findings: CountOrAuto = 8
    # Total time for one finding; 0 allows every call its full limit.
    finding_timeout_seconds: int = 0
    max_requests_per_turn: int = 8
    max_window_lines: int = 240
    max_search_matches: int = 60
    max_listed_files: int = 200
    max_attempts: int = 2
    backoff_seconds: tuple[int, ...] = (5,)
    models: Mapping[str, JudgeModel] = MappingProxyType({"default": JudgeModel()})

    @property
    def model(self) -> JudgeModel:
        return self.models["default"]

    @property
    def finding_seconds(self) -> int:
        return self.finding_timeout_seconds or self.model.max_turns * self.max_attempts * self.model.timeout_seconds

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any] | None) -> SourceOnlyJudgmentSettings:
        data = {key: value for key, value in dict(raw or {}).items()
                if key != "response_remediation_attempts"}
        limits = {"finding_timeout_seconds": 14_400, "max_requests_per_turn": 32,
                  "max_window_lines": 1000, "max_search_matches": 500, "max_listed_files": 2000}
        unknown = set(data) - {"enabled", "models", "retry", "parallel_findings", *limits}
        if unknown:
            raise ValueError(f"jobs.{JOB_ID}.settings has unknown keys: {', '.join(sorted(unknown))}")
        enabled = data.get("enabled", True)
        if type(enabled) is not bool:
            raise ValueError(f"jobs.{JOB_ID}.settings.enabled must be true or false")
        chosen: dict[str, Any] = {
            name: _integer(data[name], name, int(name != "finding_timeout_seconds"), high)
            for name, high in limits.items() if name in data}
        if "parallel_findings" in data:
            chosen["parallel_findings"] = parse_count_or_auto(
                data["parallel_findings"], f"jobs.{JOB_ID}.settings.parallel_findings", high=16)
        retry = _table(data.get("retry", {}), "retry", {"max_attempts", "backoff_seconds"})
        backoff = retry.get("backoff_seconds", (5,))
        if not isinstance(backoff, (list, tuple)) or len(backoff) > 10:
            raise ValueError(f"jobs.{JOB_ID}.settings.retry.backoff_seconds must be a short list of seconds")
        models = data.get("models", {"default": {}})
        if not isinstance(models, Mapping) or set(models) != {"default"}:
            raise ValueError(f"jobs.{JOB_ID}.settings.models must define exactly 'default'")
        return cls(
            enabled=enabled, **chosen,
            max_attempts=_integer(retry.get("max_attempts", 2), "retry.max_attempts", 1, 10),
            backoff_seconds=tuple(_integer(value, "retry.backoff_seconds", 0, 600) for value in backoff),
            models=MappingProxyType({"default": JudgeModel.from_mapping(models["default"], "models.default")}))
