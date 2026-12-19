"""Universal defaults for model-calling worker turn and structured-repair limits."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict, dataclass
from typing import Any

DEFAULT_RESPONSE_REMEDIATION_ATTEMPTS = 3


@dataclass(frozen=True, slots=True)
class TurnLimitSettings:
    """Repository-wide defaults for worker retrieval request bounds, source windows, and response remediation."""

    min_requests_per_turn: int = 1
    max_requests_per_turn: int = 24
    max_window_lines: int = 240
    response_remediation_attempts: int = DEFAULT_RESPONSE_REMEDIATION_ATTEMPTS

    def view(self) -> dict[str, Any]:
        return asdict(self)


_FIELDS: dict[str, tuple[int, int]] = {
    "min_requests_per_turn": (1, 1024),
    "max_requests_per_turn": (1, 1024),
    "max_window_lines": (1, 2000),
    "response_remediation_attempts": (0, 16),
}


def parse_turn_limits(raw: Any) -> TurnLimitSettings:
    if raw is None:
        return TurnLimitSettings()
    if not isinstance(raw, Mapping):
        raise ValueError("[turn_limits] must be a TOML table")
    unknown = sorted(set(raw) - set(_FIELDS))
    if unknown:
        raise ValueError(f"unknown [turn_limits] field(s): {', '.join(unknown)}")
    defaults = asdict(TurnLimitSettings())
    values: dict[str, int] = {}
    for key, (low, high) in _FIELDS.items():
        value = raw.get(key, defaults[key])
        if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
            raise ValueError(
                f"turn_limits.{key} must be an integer in {low}..{high}"
            )
        values[key] = value
    if values["min_requests_per_turn"] > values["max_requests_per_turn"]:
        raise ValueError(
            "turn_limits.min_requests_per_turn cannot exceed turn_limits.max_requests_per_turn"
        )
    return TurnLimitSettings(**values)
