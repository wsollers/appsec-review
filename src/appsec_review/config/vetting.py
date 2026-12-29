"""Which potential issues are vetted, ``[vetting]``.

Every potential issue is identified, scored and reported. Refutation, verification, judgment and all later stages only
take the ones whose severity reaches ``severities`` and, with ``reachable_only``, that untrusted input can lead to. One
that has no valid score after all tries is held, unless it is known to be exploited or about an open password or key.
Until ``not_reachable_is_proof`` is set, an issue to which the analysis found no route is held, and so is one for which
it lacks a named fact, unless its weakness type does harm without any input: it isn't vetted, and nothing says that
input can't get there. Where reachability can't be decided at all, because a C++ database has no program store or
nothing is parsed, the review stops before its first model call; ``allow_missing_reachability`` lets every issue that is
severe enough go on instead. An issue in a C or C++ file that every analysed build records as not compiled is held, too,
unless it is known to be exploited or ``allow_files_not_built`` is set. A configuration without the table, like that of
a run frozen before it existed, isn't ``configured``: the review stops before it pays for anything.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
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
    not_reachable_is_proof: bool = False
    allow_missing_reachability: bool = False
    allow_files_not_built: bool = False
    #: Whether the configuration has the table at all. The review job doesn't pay for anything without it.
    configured: bool = field(default=True, compare=False)

    def view(self) -> dict[str, Any]:
        return {"severities": list(self.severities), **{name: getattr(self, name) for name in _SWITCHES}}

    @property
    def rates(self) -> bool:
        """Whether a rating can set an issue aside."""
        return self.severities != SEVERITY_LEVELS

    @property
    def filters(self) -> bool:
        """Whether anything can be set aside before it is vetted."""
        return self.rates or self.reachable_only

    def admits(self, floor: object, ceiling: object = None) -> bool:
        """Whether an issue rated ``floor`` to ``ceiling`` is vetted; one without a valid rating counts as
        if it did, and ``review.issue_stream`` holds it."""
        levels = [level for level in (severity_level(floor), severity_level(ceiling)) if level is not None]
        if not levels:
            return True
        lowest_vetted = SEVERITY_LEVELS.index(self.severities[-1])
        return min(map(SEVERITY_LEVELS.index, levels)) <= lowest_vetted


def valid_severities(value: Any) -> bool:
    """A list from critical downwards without a gap, so that nothing worse than a vetted level is left out."""
    return isinstance(value, (list, tuple)) and bool(value) and tuple(value) == SEVERITY_LEVELS[:len(value)]


_SWITCHES = ("reachable_only", "not_reachable_is_proof", "allow_missing_reachability", "allow_files_not_built")


def parse_vetting(raw: Any) -> VettingSettings:
    if raw is None:
        return VettingSettings(configured=False)
    if not isinstance(raw, Mapping):
        raise ValueError("[vetting] must be a TOML table")
    unknown = sorted(set(raw) - {"severities", *_SWITCHES})
    if unknown:
        raise ValueError(f"unknown [vetting] field(s): {', '.join(unknown)}")
    severities = raw.get("severities", VettingSettings().severities)
    if not valid_severities(severities):
        raise ValueError("vetting.severities must list the severities to vet from critical downwards without a gap: "
                         + ", ".join(SEVERITY_LEVELS))
    switches = {name: raw.get(name, getattr(VettingSettings(), name)) for name in _SWITCHES}
    for name, value in switches.items():
        if not isinstance(value, bool):
            raise ValueError(f"vetting.{name} must be true or false")
    return VettingSettings(tuple(severities), **switches)
