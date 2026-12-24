"""Repository-wide settings of the shared inference layer."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

#: Models that get a request another Copilot model refused, in this order.
DEFAULT_REFUSAL_FALLBACK_MODELS: tuple[str, ...] = (
    "gemini-4-neon",
    "gemini-helium",
    "gemini-4-hydrogen",
    "claude-opus-5.5",
)
_MAX_MODELS = 16


@dataclass(frozen=True, slots=True)
class InferenceSettings:
    """``[inference]``: an empty ``refusal_fallback_models`` switches the refusal fallback off."""

    refusal_fallback_models: tuple[str, ...] = DEFAULT_REFUSAL_FALLBACK_MODELS

    def view(self) -> dict[str, Any]:
        return {"refusal_fallback_models": list(self.refusal_fallback_models)}


def valid_model_list(value: Any) -> bool:
    return (isinstance(value, (list, tuple)) and len(value) <= _MAX_MODELS
            and all(isinstance(item, str) and item and item == item.strip() for item in value)
            and len({item.lower() for item in value}) == len(value))


def parse_inference_settings(raw: Any) -> InferenceSettings:
    if raw is None:
        return InferenceSettings()
    if not isinstance(raw, Mapping):
        raise ValueError("[inference] must be a TOML table")
    unknown = sorted(set(raw) - {"refusal_fallback_models"})
    if unknown:
        raise ValueError(f"unknown [inference] field(s): {', '.join(unknown)}")
    models = raw.get("refusal_fallback_models", DEFAULT_REFUSAL_FALLBACK_MODELS)
    if not valid_model_list(models):
        raise ValueError(
            "inference.refusal_fallback_models must be a list of at most "
            f"{_MAX_MODELS} different model names; an empty list switches the fallback off")
    return InferenceSettings(tuple(models))
