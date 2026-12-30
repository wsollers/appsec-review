"""Provider-reported usage, separate from estimates, reservations and replay."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any, Literal

from .errors import ExecutionContractError
from .request import ModelResult

UsageSource = Literal["provider", "replay"]

#: The token counts are only a part: at least one request of this call was paid for and not reported.
INCOMPLETE_USAGE = "incomplete_provider_usage"


class _PeakModelResult(ModelResult):
    """ModelResult carrying per-subcall peak_output_tokens without widening dataclass fields."""

    __slots__ = ("peak_output_tokens",)

    def __init__(self, *args: Any, peak_output_tokens: int | None = None, **kwargs: Any) -> None:
        ModelResult.__init__(self, *args, **kwargs)
        object.__setattr__(self, "peak_output_tokens", token_count(peak_output_tokens))

    def __eq__(self, other: object) -> bool:
        if isinstance(other, ModelResult):
            return (
                all(getattr(self, name) == getattr(other, name) for name in ModelResult.__slots__)
                and self.peak_output_tokens == getattr(other, "peak_output_tokens", None)
            )
        return NotImplemented


def token_count(value: object) -> int | None:
    return value if type(value) is int and value >= 0 else None


def attach_peak_tokens(
    result: ModelResult,
    *,
    peak_input_tokens: int | None = None,
    peak_output_tokens: int | None = None,
) -> ModelResult:
    """Attach per-subcall peak input/output token counts while preserving ModelResult fields."""
    if not isinstance(result, ModelResult):
        raise ExecutionContractError("Infer must return ModelResult")
    peak_in = token_count(
        peak_input_tokens if peak_input_tokens is not None else getattr(result, "peak_input_tokens", None)
    )
    peak_out = token_count(
        peak_output_tokens if peak_output_tokens is not None else getattr(result, "peak_output_tokens", None)
    )
    base_fields = {name: getattr(result, name) for name in ModelResult.__slots__}
    base_fields["peak_input_tokens"] = peak_in
    if peak_out is None:
        return ModelResult(**base_fields)
    return _PeakModelResult(**base_fields, peak_output_tokens=peak_out)


def reported_cache_write(report: Any) -> Any:
    """Read an SDK event or JSON usage object. A reported zero is not a missing alias."""
    for name in ("cache_write_tokens", "cache_creation_input_tokens", "cache_write_input_tokens",
                 "cacheWriteTokens", "cacheCreationInputTokens", "cacheWriteInputTokens"):
        value = report.get(name) if isinstance(report, Mapping) else getattr(report, name, None)
        if value is not None:
            return value
    return None


@dataclass(frozen=True, slots=True)
class Usage:
    input_tokens: int | None = None
    output_tokens: int | None = None
    cache_tokens: int | None = None
    source: UsageSource = "provider"
    unavailable_reason: str | None = None
    cache_write_tokens: int | None = None
    peak_input_tokens: int | None = None
    peak_output_tokens: int | None = None

    @classmethod
    def from_result(cls, result: ModelResult | None) -> Usage:
        if result is None:
            return cls(unavailable_reason="no_provider_response")
        if not isinstance(result, ModelResult):
            raise ExecutionContractError("Infer must return ModelResult")
        if result.usage_source not in {"provider", "replay"}:
            raise ExecutionContractError("unsupported model usage source")
        raw = (result.input_tokens, result.output_tokens, result.cache_tokens, result.cache_write_tokens)
        values = tuple(token_count(value) for value in raw)
        invalid = any(value is not None and normalized is None for value, normalized in zip(raw, values))
        peak_in = None if invalid else token_count(getattr(result, "peak_input_tokens", None))
        peak_out = None if invalid else token_count(getattr(result, "peak_output_tokens", None))
        reason = ("recorded_replay" if result.usage_source == "replay" else
                  "invalid_provider_usage" if invalid else result.usage_unavailable_reason or
                  ("provider_usage_missing" if any(value is None for value in values[:2]) else None))
        return cls(
            values[0],
            values[1],
            values[2],
            source=result.usage_source,
            unavailable_reason=reason,
            cache_write_tokens=values[3],
            peak_input_tokens=peak_in,
            peak_output_tokens=peak_out,
        )

    @classmethod
    def combine(cls, usages: Sequence[Usage], *, source: UsageSource = "provider") -> Usage:
        """Sum billable totals across sub-calls while tracking max single sub-call peaks."""
        if not usages:
            return cls(source=source, unavailable_reason="no_provider_response")
        in_sum = total_reported([u.input_tokens for u in usages])
        out_sum = total_reported([u.output_tokens for u in usages])
        cache_sum = total_reported([u.cache_tokens for u in usages])
        write_sum = total_reported([u.cache_write_tokens for u in usages])
        peak_in = peak_reported([u.effective_input_tokens for u in usages])
        peak_out = peak_reported([u.effective_output_tokens for u in usages])
        reason = (
            "recorded_replay"
            if source == "replay"
            else next((u.unavailable_reason for u in usages if u.unavailable_reason), None)
            or ("provider_usage_missing" if in_sum is None or out_sum is None else None)
        )
        return cls(
            in_sum,
            out_sum,
            cache_sum,
            source=source,
            unavailable_reason=reason,
            cache_write_tokens=write_sum,
            peak_input_tokens=peak_in,
            peak_output_tokens=peak_out,
        )

    @property
    def effective_input_tokens(self) -> int | None:
        return self.peak_input_tokens if self.peak_input_tokens is not None else self.input_tokens

    @property
    def effective_output_tokens(self) -> int | None:
        return self.peak_output_tokens if self.peak_output_tokens is not None else self.output_tokens

    @property
    def actual(self) -> dict[str, int | None]:
        """Only new provider reports are billable; cache tokens are not silently subtracted."""
        return {name: getattr(self, name) if self.source == "provider" else None
                for name in ("input_tokens", "output_tokens", "cache_tokens")}

    @property
    def actual_cache_write_tokens(self) -> int | None:
        # Keep the existing closed accounting dimensions in `actual`; writes are observational.
        return self.cache_write_tokens if self.source == "provider" else None

    def normalize(self, result: ModelResult) -> ModelResult:
        base = ModelResult(**{name: getattr(result, name) for name in ModelResult.__slots__})
        updated = replace(
            base,
            input_tokens=self.input_tokens,
            output_tokens=self.output_tokens,
            cache_tokens=self.cache_tokens,
            cache_write_tokens=self.cache_write_tokens,
            usage_source=self.source,
            usage_unavailable_reason=self.unavailable_reason,
            peak_input_tokens=self.peak_input_tokens,
        )
        if self.peak_output_tokens is None:
            return updated
        return attach_peak_tokens(
            updated,
            peak_input_tokens=self.peak_input_tokens,
            peak_output_tokens=self.peak_output_tokens,
        )

    def to_result(self, proposal: Mapping[str, Any], **kwargs: Any) -> ModelResult:
        return self.normalize(ModelResult(proposal=proposal, **kwargs))


def total_reported(values: list[int | None]) -> int | None:
    """A cumulative total is unknown if any contributing call is unknown."""
    if values and all(value is not None for value in values):
        return sum(value for value in values if value is not None)
    return None


def usage_counts(event: Any) -> dict[str, Any]:
    """The token counts of one SDK usage event, as reported."""
    return {"input_tokens": getattr(event, "input_tokens", None),
            "output_tokens": getattr(event, "output_tokens", None),
            "cache_tokens": getattr(event, "cache_read_tokens", None),
            "cache_write_tokens": reported_cache_write(event)}


def total_counts(rows: Sequence[Mapping[str, Any]]) -> dict[str, int | None]:
    return {name: total_reported([token_count(row[name]) for row in rows])
            for name in ("input_tokens", "output_tokens", "cache_tokens", "cache_write_tokens")}


def peak_reported(values: Sequence[object]) -> int | None:
    """Maximum known single sub-call token count across reported sub-calls."""
    known = [v for value in values if (v := token_count(value)) is not None]
    return max(known) if known else None
