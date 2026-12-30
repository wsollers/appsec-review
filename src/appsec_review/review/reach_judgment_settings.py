"""Settings of the model's answers about unknown reachability (``settings.reach_judgments``, ``review.reach_judgments``)."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, fields
import re

_PROFILE = re.compile(r"[a-z][a-z0-9_]{0,63}")
_OPTIONAL_MODEL = re.compile(r"[A-Za-z0-9._:/@-]{0,128}")


@dataclass(frozen=True, slots=True)
class ReachJudgmentSettings:
    """``batch_size`` questions go into one request, if they fit. ``max_function_lines`` is the length of the parts in which
    the rating of the club's propositions shows a long function; the questions about reachability show a function whole, or
    in parts that fill a request. ``outage_fallback_model`` answers the remaining questions when the
    profile's model can't be reached any more; empty means none, and what is unanswered stays in scope."""

    enabled: bool = False
    batch_size: int = 10
    model_profile: str = "first_check"
    max_function_lines: int = 400
    outage_fallback_model: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.enabled, bool):
            raise ValueError("reach_judgments.enabled must be a Boolean")
        for name, high in (("batch_size", 100), ("max_function_lines", 4_000)):
            value = getattr(self, name)
            if type(value) is not int or not 1 <= value <= high:
                raise ValueError(f"reach_judgments.{name} must be an integer between 1 and {high}")
        if not isinstance(self.model_profile, str) or not _PROFILE.fullmatch(self.model_profile):
            raise ValueError("reach_judgments.model_profile is invalid")
        if not isinstance(self.outage_fallback_model, str) or not _OPTIONAL_MODEL.fullmatch(self.outage_fallback_model):
            raise ValueError("reach_judgments.outage_fallback_model must be a model name, or empty for none")

    @classmethod
    def from_mapping(cls, value: object, field: str) -> "ReachJudgmentSettings":
        if value is None:
            return cls()
        if not isinstance(value, Mapping):
            raise ValueError(f"{field} must be a table")
        unknown = sorted(str(key) for key in set(value) - {item.name for item in fields(cls)})
        if unknown:
            raise ValueError(f"{field} has unknown settings: {', '.join(unknown)}")
        if "enabled" not in value:
            raise ValueError(f"{field} is missing settings: enabled")
        try:
            return cls(**value)
        except ValueError as exc:
            raise ValueError(f"{field}: {exc}") from exc


__all__ = ["ReachJudgmentSettings"]
