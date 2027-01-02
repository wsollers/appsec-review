"""What the lead gate and the first check say about a tool's lead, for a tracker of a review that isn't done.

The review writes both long before its account of the alerts. They say whether a lead is still under review, was set
aside, or is held because something about it isn't known. None of that is a verdict on the lead, so none of it makes a
lead real or not an issue. ``docs/architecture/filtered-issue-stream.md`` describes what the tracker shows.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import IntEnum
from pathlib import Path
from typing import Any

from appsec_review.review.issue_stream import HELD, LABELS, IssueRecord, Outcome, Rating, rows_so_far
from appsec_review.review.lead_families import (
    FIRST_CHECK_HARMLESS_SET_ASIDE,
    FIRST_CHECK_REJECTED,
    FIRST_CHECK_RESIDUALS,
    FIRST_CHECK_SET_ASIDE,
)
from appsec_review.review.lead_gate import STATES, lead_rating
from appsec_review.review.team_contracts import SAST_SET_ASIDE_PREFIX, sast_incomplete_disposition

UNDER_REVIEW_STAGE = "in_review_queue"
HIGH_AND_ABOVE = frozenset({"critical", "high"})
_OUTCOMES = {state: outcome for outcome, state in STATES.items()}
#: Why the first check left a lead out that the gate never saw.
_LEFT_OUT = {FIRST_CHECK_REJECTED: "it does not look real", FIRST_CHECK_HARMLESS_SET_ASIDE: "it is true but harmless",
             FIRST_CHECK_SET_ASIDE: "it stayed undecided"}


class Standing(IntEnum):
    """How open a lead is. Of several leads in one row, the most open one speaks for the row."""

    OPEN = 0
    HELD = 1
    SET_ASIDE = 2


@dataclass(frozen=True, slots=True)
class LeadDecision:
    """``severity`` is the worst level of the rating, None without one. ``stage`` is what the review's final account
    of the alerts calls the same decision."""

    standing: Standing
    stage: str
    rationale: str
    severity: str | None = None
    passed: bool = False
    record: IssueRecord | None = None

    @property
    def passed_as_high(self) -> bool:
        return self.passed and self.severity in HIGH_AND_ABOVE

    @property
    def location(self) -> tuple[str | None, int | None]:
        place = self.record.locations[0] if self.record and self.record.locations else {}
        path, line = place.get("path"), place.get("start_line")
        return path if isinstance(path, str) else None, line if isinstance(line, int) else None


def lead_decisions(attempt: Path, first_check: Any) -> dict[str, LeadDecision]:
    """The decision about each lead by its observation id. The gate's row goes before the first check's.

    ``first_check`` is that member of ``lead-triage.json``, if there is one. A lead whose gate row is damaged is shown
    as not vetted, unless a sound row of either kind says what happened to it.
    """
    damaged: set[str] = set()
    records = [record for record in rows_so_far([attempt], damaged=lambda _where, issue_id: damaged.add(issue_id))
               if record.is_lead]
    rows = first_check.get("leads") if isinstance(first_check, Mapping) else None
    found = {lead_id: LeadDecision(Standing.HELD, UNDER_REVIEW_STAGE, "Not vetted: the lead gate's row can't be read.")
             for lead_id in damaged if lead_id}
    for row in rows if isinstance(rows, list) else ():
        if isinstance(row, Mapping) and isinstance(row.get("lead_id"), str) and isinstance(row.get("state"), str):
            found[row["lead_id"]] = _of_first_check(row)
    found.update((record.issue_id, _of_gate(record.outcome, record.rating, label=record.label, record=record))
                 for record in records)
    return found


def most_open(decisions: Iterable[LeadDecision | None]) -> LeadDecision | None:
    """The decision that speaks for a row with these leads. None when a lead without one is as open as any other."""
    given = list(decisions)
    best = min((item for item in given if item), key=lambda item: item.standing, default=None)
    return None if best and best.standing is not Standing.OPEN and None in given else best


def _of_first_check(row: Mapping[str, Any]) -> LeadDecision:
    try:
        rating = lead_rating(row)
    except (AttributeError, KeyError, TypeError, ValueError):
        rating = Rating()
    state, gap = row["state"], row.get("gap")
    remark = _words(rating.reason) or _words(row.get("reason")) or _words(gap.get("reason") if isinstance(gap, Mapping) else "")
    if state in _OUTCOMES:
        return _of_gate(_OUTCOMES[state], rating, label=LABELS[_OUTCOMES[state]], remark=remark)
    if state in _LEFT_OUT:
        undecided = state == FIRST_CHECK_SET_ASIDE
        return LeadDecision(
            Standing.HELD if undecided else Standing.SET_ASIDE, sast_incomplete_disposition(FIRST_CHECK_RESIDUALS[state]),
            _sentences(f"{'Not vetted' if undecided else 'Set aside'}: to the first check {_LEFT_OUT[state]}", _rated(rating),
                       _words(row.get("reason")) or remark), rating.upper)
    return LeadDecision(Standing.OPEN, UNDER_REVIEW_STAGE, _sentences(
        f"Under review: the first check says {state.replace('_', ' ')}", _rated(rating), remark), rating.upper)


def _of_gate(outcome: Outcome, rating: Rating, *, label: str, remark: str = "",
             record: IssueRecord | None = None) -> LeadDecision:
    remark = _words(rating.reason) or remark
    if outcome is Outcome.PASSED:
        return LeadDecision(Standing.OPEN, UNDER_REVIEW_STAGE, _sentences(
            "Under review: passed the lead gate", _rated(rating), remark), rating.upper, True, record)
    held = outcome in HELD or outcome is Outcome.NOT_SCORED
    if outcome is Outcome.BELOW_SEVERITY:
        what = "Set aside, not vetted: rated below the severities that are vetted"
    else:
        what = f"Not vetted, held by the lead gate: {label}" if held else f"Set aside by the lead gate: {label}"
    return LeadDecision(
        Standing.HELD if held else Standing.SET_ASIDE, f"{SAST_SET_ASIDE_PREFIX}{outcome.value}",
        _sentences(what, "" if outcome is Outcome.NOT_SCORED else _rated(rating), remark), rating.upper, False, record)


def _rated(rating: Rating) -> str:
    return f"Rated {rating.text}" if rating.rated else "Not rated"


def _words(value: Any) -> str:
    return " ".join(value.split()) if isinstance(value, str) else ""


def _sentences(*parts: str) -> str:
    return " ".join(part if part.endswith((".", "!", "?")) else f"{part}." for part in parts if part)
