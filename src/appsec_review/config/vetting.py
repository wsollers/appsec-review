"""Which potential issues are vetted, ``[vetting]``.

Every potential issue is identified, scored and reported. Refutation, verification, judgment and all later
stages only take the ones whose severity reaches ``severities`` and, with ``reachable_only``, that untrusted input
can lead to.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

#: From most to least severe.
SEVERITY_LEVELS: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
_ALIASES = {"informational": "info", "none": "info", "moderate": "medium"}


def severity_level(value: object) -> str | None:
    """The level a stored severity names, or None when it names none."""
    text = str(getattr(value, "value", value) or "").strip().lower()
    text = _ALIASES.get(text, text)
    return text if text in SEVERITY_LEVELS else None


@dataclass(frozen=True, slots=True)
class VettingSettings:
    severities: tuple[str, ...] = ("critical", "high")
    reachable_only: bool = True

    def view(self) -> dict[str, Any]:
        return {"severities": list(self.severities), "reachable_only": self.reachable_only}

    @property
    def rates(self) -> bool:
        """Whether a rating can set an issue aside."""
        return self.severities != SEVERITY_LEVELS

    @property
    def filters(self) -> bool:
        """Whether anything can be set aside before it is vetted."""
        return self.rates or self.reachable_only

    def admits(self, floor: object, ceiling: object = None) -> bool:
        """Whether an issue rated ``floor`` to ``ceiling`` is vetted; one without a valid rating always is."""
        levels = [level for level in (severity_level(floor), severity_level(ceiling)) if level is not None]
        if not levels:
            return True
        lowest_vetted = SEVERITY_LEVELS.index(self.severities[-1])
        return min(map(SEVERITY_LEVELS.index, levels)) <= lowest_vetted


def valid_severities(value: Any) -> bool:
    """A list from critical downwards without a gap, so that nothing worse than a vetted level is left out."""
    return isinstance(value, (list, tuple)) and bool(value) and tuple(value) == SEVERITY_LEVELS[:len(value)]


def parse_vetting(raw: Any) -> VettingSettings:
    if raw is None:
        return VettingSettings()
    if not isinstance(raw, Mapping):
        raise ValueError("[vetting] must be a TOML table")
    unknown = sorted(set(raw) - {"severities", "reachable_only"})
    if unknown:
        raise ValueError(f"unknown [vetting] field(s): {', '.join(unknown)}")
    severities = raw.get("severities", VettingSettings().severities)
    if not valid_severities(severities):
        raise ValueError("vetting.severities must list the severities to vet from critical downwards without a gap: "
                         + ", ".join(SEVERITY_LEVELS))
    reachable_only = raw.get("reachable_only", VettingSettings().reachable_only)
    if not isinstance(reachable_only, bool):
        raise ValueError("vetting.reachable_only must be true or false")
    return VettingSettings(tuple(severities), reachable_only)
