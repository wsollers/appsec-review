"""The score of a known library vulnerability before vetting, from its published CVSS score and without a model call.

Three stored forms are read: a row of the library analysis (``vulnerabilities.jsonl``), the ``advisory_context`` of a
lead (``review.advisories.context_for``) and a finding of the native CVE lookup (``job_dependency_intelligence``). Each
becomes a ``LibraryVulnerability``, and that a ``ScoringIssue`` and a ``PreVettingScore``.

The score says how bad the vulnerability is, not whether this copy has it or an attacker can reach it. Without a usable
CVSS score the result is ``unscored``, and while severity filters, ``review.issue_stream`` holds such a lead. A listing
in KEV (known exploited vulnerabilities) raises the score to at least ``high``.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
import math
import re
from typing import Any

from appsec_review.config.vetting import SEVERITY_LEVELS
from appsec_review.review.pre_vetting import SCORED, UNSCORED, PreVettingScore, ScoringIssue

_BANDS = ((9.0, "critical"), (7.0, "high"), (4.0, "medium"), (0.1, "low"), (0.0, "info"))
_KEV_MINIMUM = "high"
_SHOWN = 4                                      # advisory ids named in one sentence


@dataclass(frozen=True, slots=True)
class PublishedCvss:
    advisory_id: str
    base_score: Any                             # as stored; ``level`` decides whether it is usable
    version: str = ""
    vector: str | None = None
    source: str = ""

    @property
    def level(self) -> str | None:
        """The CVSS severity band, or None when the stored value is no published score."""
        value = self.base_score
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            return None
        if not 0 <= value <= 10 or (value == 0 and not self.vector):    # a bare zero is a placeholder
            return None
        return next(name for limit, name in _BANDS if value >= limit or limit == 0)

    def __str__(self) -> str:
        return " ".join(part for part in (f"{self.advisory_id}: CVSS", self.version, str(self.base_score),
                                          f"({self.source})" if self.source else "") if part)


@dataclass(frozen=True, slots=True)
class LibraryVulnerability:
    issue_id: str
    library: str
    version: str | None
    advisory_ids: tuple[str, ...]               # each needs a score of its own
    description: str = ""
    weaknesses: tuple[str, ...] = ()
    cvss: tuple[PublishedCvss, ...] = ()
    kev: bool | None = None                     # None when the KEV list was not looked at
    binary: str | None = None
    omitted: str | None = None                  # what the record says it leaves out
    withdrawn: bool = False


# ------------------------------------------------------------------------------------------------- records

def from_library_row(row: Mapping[str, Any]) -> LibraryVulnerability:
    """One row of ``vulnerabilities.jsonl``: one CVE in one library copy."""
    score, cve = row["score"], str(row["cve_id"])
    return LibraryVulnerability(
        str(row["id"]), str(row["library"]), row.get("version") or None, (cve,), str(row.get("description") or ""),
        _cwes(score.get("weaknesses")),
        (PublishedCvss(cve, score.get("cvss_base"), str(score.get("cvss_version") or ""), score.get("cvss_vector"),
                       str(score.get("cvss_source") or "")),),
        _listed(score.get("kev")), row.get("binary") or None)


def from_observation(issue_id: str, payload: Mapping[str, Any]) -> LibraryVulnerability:
    """The payload of one finding of the native CVE lookup."""
    cve = str(payload["advisory_id"])
    return LibraryVulnerability(
        issue_id, str(payload["package_name"]), payload.get("package_version") or None, (cve,),
        str(payload.get("description") or ""), (),
        (PublishedCvss(cve, payload.get("cvss_score"), str(payload.get("cvss_version") or ""),
                       payload.get("cvss_vector"), str(payload.get("data_source") or "")),),
        # The lookup also says False when its database holds no list of exploited CVEs.
        True if payload.get("known_exploited") is True else None)


def from_advisory_context(issue_id: str, context: Mapping[str, Any]) -> LibraryVulnerability:
    """The ``advisory_context`` of one lead. A withdrawn advisory counts only when there is no other."""
    advisories = list(context["advisories"])
    live = [item for item in advisories if not (item.get("osv") or {}).get("withdrawn")]
    used = live or advisories
    entries = {entry["cve_id"]: entry for item in used for entry in item["nvd"]}
    ids = dict.fromkeys(name for item in used for name in item["cve_ids"] or (item["advisory_id"],))
    omitted = [gap for item in used for gap in item["gaps"] if gap.startswith("truncated:")]
    if context.get("omitted_advisories"):
        omitted.append(f"{context['omitted_advisories']} more advisories are not in the record")
    summaries = [text for item in used if (text := (item.get("osv") or {}).get("summary"))]
    descriptions = [entry["description"] for entry in entries.values() if entry.get("description")]
    return LibraryVulnerability(
        issue_id, str(used[0].get("package") or "a library") if used else "a library",
        used[0].get("version") if used else None, tuple(ids), " ".join(dict.fromkeys(descriptions or summaries)),
        _cwes(cwe for entry in entries.values() for cwe in entry["cwes"]),
        tuple(PublishedCvss(name, metric.get("base_score"), str(metric.get("version") or ""), metric.get("vector"), "nvd")
              for name, entry in entries.items() if str(entry.get("status") or "").lower() != "rejected"
              for metric in entry["cvss"]),
        context["summary"]["kev_listed"], None, "; ".join(omitted) or None, bool(advisories) and not live)


def _listed(value: Any) -> bool | None:
    return bool(value.get("listed")) if isinstance(value, Mapping) else None


def _cwes(values: Iterable[Any] | None) -> tuple[str, ...]:
    return tuple(sorted({str(value) for value in values or () if re.fullmatch(r"CWE-\d+", str(value))},
                        key=lambda name: int(name[4:])))


# -------------------------------------------------------------------------------------------------- results

def scoring_issue(item: LibraryVulnerability) -> ScoringIssue:
    """The common issue record. It has no source lines: the vulnerability is known by name, not by a place."""
    name = " ".join(filter(None, (item.library, item.version)))
    facts = [f"Published score: {score}{f', {score.vector}' if score.vector else ''}"
             for score in item.cvss if score.level is not None]
    if item.kev:
        facts.append("Listed in KEV: attackers use it")
    if item.binary:
        facts.append(f"Linked into: {item.binary}")
    if len(item.weaknesses) > 1:
        facts.append("Weakness types: " + ", ".join(item.weaknesses))
    return ScoringIssue(item.issue_id, item.weaknesses[0] if item.weaknesses else None,
                        f"{name} matches {_named(item.advisory_ids)}. {item.description}".strip(),
                        reasoning="\n".join(facts))


def library_score(item: LibraryVulnerability) -> PreVettingScore:
    """The severity range that the published scores give.

    Sources can disagree about one CVE: their scores are the ends of the range. Of several CVEs the worst counts. An old
    CVSS 2 score counts only when a CVE has no newer one.
    """
    note = {True: "listed in KEV", False: "not in KEV", None: "KEV not checked"}[item.kev]
    if item.withdrawn:
        return _unscored(item, f"the advisory was withdrawn; {note}")
    ranges: list[tuple[PublishedCvss, PublishedCvss]] = []
    missing = []
    for name in item.advisory_ids:
        usable = [score for score in item.cvss if score.advisory_id == name and score.level is not None]
        usable = [score for score in usable if not score.version.startswith("2")] or usable
        if usable:
            ranges.append((min(usable, key=_base), max(usable, key=_base)))
        else:
            missing.append(name)
    if not ranges:
        return _unscored(item, f"no usable CVSS score for {_named(missing)}; {note}")
    lowest = max((low for low, _high in ranges), key=_base)
    highest = max((high for _low, high in ranges), key=_base)
    floor, ceiling = str(lowest.level), str(highest.level)
    unknown = "; ".join(filter(None, (f"no usable CVSS score for {_named(missing)}" if missing else "", item.omitted)))
    if unknown and ceiling != SEVERITY_LEVELS[0]:      # what is unknown could be worse
        return _unscored(item, f"{unknown}; the known score is {highest}; {note}")
    if item.kev:
        floor, ceiling = _at_least(floor), _at_least(ceiling)
    reason = str(highest) + (f", lowest {lowest}" if lowest.level != highest.level else "")
    return PreVettingScore(item.issue_id, SCORED, floor, ceiling, None, f"{reason}; {note}")


def library_scores(items: Iterable[LibraryVulnerability]) -> dict[str, PreVettingScore]:
    """The score of every item by issue id, the form that ``score_issues`` returns."""
    found: dict[str, PreVettingScore] = {}
    for item in items:
        if item.issue_id in found:
            raise ValueError(f"an issue id appears twice: {item.issue_id}")
        found[item.issue_id] = library_score(item)
    return found


def _base(score: PublishedCvss) -> float:
    return float(score.base_score)


def _at_least(level: str) -> str:
    return min(level, _KEV_MINIMUM, key=SEVERITY_LEVELS.index)


def _named(ids: Iterable[str]) -> str:
    names = list(ids)
    more = f" and {len(names) - _SHOWN} more" if len(names) > _SHOWN else ""
    return (", ".join(names[:_SHOWN]) or "a known vulnerability") + more


def _unscored(item: LibraryVulnerability, reason: str) -> PreVettingScore:
    return PreVettingScore(item.issue_id, UNSCORED, None, None, None, reason)


__all__ = ["LibraryVulnerability", "PublishedCvss", "from_advisory_context", "from_library_row", "from_observation",
           "library_score", "library_scores", "scoring_issue"]
