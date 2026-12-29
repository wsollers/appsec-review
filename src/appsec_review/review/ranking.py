"""Lane B review-unit rank weights (``review-unit-rank/6``), typed and validated.

The weights turn each accepted rank signal into integer points on the 0-1000 signal scale. They are
semantic configuration (``jobs.job_inference_security_review.settings.ranking``): they change which
units are hunted, so they enter the package manifest and every fingerprint derived from the settings.
The numerical weights retain prior configuration defaults; version 3 replaces raw label counting
with evidenced operation sites. The version change invalidates prior ranking/package identities.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, fields
from typing import Any, Mapping

MAX_SIGNAL_POINTS = 1000


@dataclass(frozen=True, slots=True)
class RankWeights:
    """Points per rank signal; every weight is an integer in ``[0, MAX_SIGNAL_POINTS]``.

    - ``lps``, ``sii``, ``hotspot``: points for a full (1.0 or 100 %) producer score; a partial score
      scales linearly and is capped at the weight.
    - ``tag_density``: retained configuration name for distinct invoked security-operation sites,
      not tag counts. ``tag_density_full_tags_per_file`` is the retained saturation setting:
      multiple labels/producers at one physical site count once, with no file-count multiplier.
    - ``lead_hint_high``/``_medium``/``_low``/``_info``: points per lead hint in the unit by *effective*
      severity (critical and high count as high), the sum capped at ``lead_hints_max``. Version 5 adds the
      high weight: run 2026-11-16-0005 ranked the ``popen`` site (eight leads, five high) level with a
      ``printf("ok %u")`` because only medium, low and info leads counted.
    - ``advisory_kev``: points when any of the unit's advisories is CISA KEV-listed.
    - ``advisory_epss``: points for an EPSS percentile of 1.0; the unit's highest percentile scales it.
    - ``facet_exposure`` / ``facet_trust``: points when a collation facet (T-5008) marks a file of the
      unit ``exposure:client-facing`` / ``trust:user-tainted``; routing weight, never evidence.
    - ``model_check``: points when the accepted threat model names a line of the unit as an authentication or
      key-material step, so that this code is hunted early although no scanner reports it.
    """

    lps: int = 1000
    sii: int = 1000
    hotspot: int = 1000
    tag_density: int = 1000
    tag_density_full_tags_per_file: int = 4
    lead_hint_high: int = 250
    lead_hint_medium: int = 100
    lead_hint_low: int = 30
    lead_hint_info: int = 10
    lead_hints_max: int = 1000
    advisory_kev: int = 250
    advisory_epss: int = 250
    facet_exposure: int = 50
    facet_trust: int = 50
    model_check: int = 250

    def __post_init__(self) -> None:
        for item in fields(self):
            value = getattr(self, item.name)
            low = 1 if item.name == "tag_density_full_tags_per_file" else 0
            high = 1000 if item.name == "tag_density_full_tags_per_file" else MAX_SIGNAL_POINTS
            if type(value) is not int or not low <= value <= high:
                raise ValueError(f"ranking.{item.name} must be an integer between {low} and {high}")

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any] | None, field: str = "ranking") -> "RankWeights":
        """Weights from a TOML table; unknown keys are rejected and absent keys keep their default."""
        if value is None:
            return cls()
        if not isinstance(value, Mapping):
            raise ValueError(f"{field} must be a table")
        known = {item.name for item in fields(cls)}
        unknown = sorted(str(key) for key in set(value) - known)
        if unknown:
            raise ValueError(f"{field} has unknown settings: {', '.join(unknown)}")
        try:
            return cls(**dict(value))
        except ValueError as exc:
            raise ValueError(str(exc).replace("ranking.", f"{field}.", 1)) from exc

    def record(self) -> dict[str, int]:
        return asdict(self)


DEFAULT_RANK_WEIGHTS = RankWeights()

__all__ = ["DEFAULT_RANK_WEIGHTS", "MAX_SIGNAL_POINTS", "RankWeights"]
