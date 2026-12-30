"""The severity score of a potential issue before it is vetted, whoever gave it.

``review.pre_vetting`` scores candidate issues with a model, ``review.lead_first_check`` scores scanner leads with one,
and ``review.library_scores`` reads the published CVSS score of a known library vulnerability. All of them return a
``PreVettingScore``. ``settled`` holds the conditions under which such a score may be used, ``combined`` joins two of
them. Which scores are vetted is ``job.vetting``'s decision (``config.vetting``).
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, replace
from typing import Any

from appsec_review.config.vetting import SEVERITY_LEVELS, VettingSettings, severity_level

SCORED, UNSCORED = "scored", "unscored"
CONFIRMED, RAISED, MISSING = "confirmed", "raised", "missing"       # how a second opinion ended
MODEL, CVSS = "model", "cvss"                   # what a score rests on
BASES = (MODEL, CVSS)
SERIOUS = frozenset({"critical", "high"})       # what one model answer alone does not overrule
KNOWN_EXPLOITED_MINIMUM = "high"
# Why an issue is unscored, next to the short causes of a failed conversation such as ``refused``.
UNDECIDED, INVALID, NO_LINE = "undecided", "invalid_output", "no_source_line"
NO_SECOND_OPINION, NO_CVSS = "second_opinion_missing", "no_usable_cvss"
REFUSED_SECOND_OPINION = "second_opinion_refused"
#: Every configured model refused.
REFUSALS = frozenset({"refused", REFUSED_SECOND_OPINION})
#: The issue alone, without any source, is too large for every configured model, or no try kept to the output limit.
TOO_LARGE, OUTPUT_LIMIT = "request_too_large", "output_limit_every_try"
#: A restart with the same settings ends like this again. Any other failed conversation can go better the next time.
SAME_AGAIN = REFUSALS | {TOO_LARGE, OUTPUT_LIMIT}
#: Goes into a second conversation, so that it is a request of its own and not answered from the recorded first one.
SECOND_COPY = {"copy": "B"}


@dataclass(frozen=True, slots=True)
class PreVettingScore:
    issue_id: str
    status: str                                 # SCORED or UNSCORED
    floor: str | None                           # a level of config.vetting; None when unscored
    ceiling: str | None                         # equal to ``floor`` for a single rating
    model: str | None                           # the model that answered
    reason: str                                 # why the score is what it is, or why there is none
    lines: tuple[str, ...] = ()                 # the source lines a model's rating rests on, ``path:line``
    second_opinion: str | None = None           # CONFIRMED, RAISED or MISSING; None when none was needed
    basis: str = MODEL                          # MODEL or CVSS
    cause: str | None = None                    # short code of ``reason`` when unscored, for counting
    critical_type: str | None = None            # the usually critical weakness type of an issue rated below the setting
    goes_on: bool = False                       # all the same, for that type

    def __post_init__(self) -> None:
        if self.basis not in BASES:
            raise ValueError(f"unknown basis of a score: {self.basis!r}")

    def document(self) -> dict[str, Any]:
        return {"issue_id": self.issue_id, "status": self.status, "severity_floor": self.floor,
                "severity_ceiling": self.ceiling, "model": self.model, "reason": self.reason,
                "lines": list(self.lines), "second_opinion": self.second_opinion, "basis": self.basis,
                "cause": self.cause, "critical_type": self.critical_type, "goes_on": self.goes_on}


def unscored(score: PreVettingScore, reason: str, **values: Any) -> PreVettingScore:
    return replace(score, status=UNSCORED, floor=None, ceiling=None, reason=reason, critical_type=None, goes_on=False,
                   **values)


def in_scope(score: PreVettingScore, vetting: VettingSettings) -> bool:
    """Whether no rating keeps the issue out: it reaches ``vetting``, there is none, or the weakness type keeps the issue.

    ``issue_stream.decide`` holds one without a rating all the same, except for the kinds that ``issue_gate.ScoredIssue``
    names.
    """
    return score.status != SCORED or score.goes_on or vetting.admits(score.floor, score.ceiling)


def reversed_range(severity: str | None, ceiling: str | None) -> bool:
    """Whether an answer names a ceiling below its severity. It contradicts itself, so it counts as invalid."""
    return None not in (severity, ceiling) and SEVERITY_LEVELS.index(ceiling) > SEVERITY_LEVELS.index(severity)


def rating_of(severity: str, ceiling: str | None, *, known_exploited: bool = False) -> tuple[str, str]:
    """Floor and ceiling of an answer. What is known to be exploited is never rated below high."""
    ends = sorted((severity, ceiling or severity), key=SEVERITY_LEVELS.index)
    if known_exploited:
        ends = [min(end, KNOWN_EXPLOITED_MINIMUM, key=SEVERITY_LEVELS.index) for end in ends]
    return ends[1], ends[0]


def needs_second_opinion(reported: object, usual_impact: object = None, rule_author_severity: object = None,
                         rated: object = None) -> bool:
    """Whether one answer is not enough to rate an issue below the setting.

    That is so when a tool reported it as critical or high, when its weakness type usually has that impact, when CERT
    gives the rule that found it a high severity, or when the answer itself says so: ``rated`` is its worse end.
    """
    return bool(SERIOUS & {severity_level(level) for level in (reported, usual_impact, rule_author_severity, rated)})


def serious_can_be_below(vetting: VettingSettings) -> bool:
    """Whether the setting leaves out critical or high, so that any issue may turn out to need a second opinion."""
    return not all(vetting.admits(level) for level in SERIOUS)


def higher(first: PreVettingScore, second: PreVettingScore) -> PreVettingScore:
    """The one with the worse ceiling, then the worse floor; the first of equals."""
    return min(first, second, key=lambda score: (SEVERITY_LEVELS.index(str(score.ceiling)),
                                                 SEVERITY_LEVELS.index(str(score.floor))))


def with_second_opinion(first: PreVettingScore, second: PreVettingScore, vetting: VettingSettings) -> PreVettingScore:
    """A rating below the setting counts when both conversations gave one. Otherwise the higher rating counts.

    It is enough when one of the two names source lines.
    """
    if second.status != SCORED:
        return unscored(first, f"rated {first.ceiling}, but the second opinion that this needs is missing: "
                               f"{second.reason}", second_opinion=MISSING, cause=NO_SECOND_OPINION)
    opinion = RAISED if vetting.admits(second.floor, second.ceiling) else CONFIRMED
    counts = higher(first, second)
    return replace(counts, lines=counts.lines or first.lines or second.lines, second_opinion=opinion)


def settled(score: PreVettingScore, vetting: VettingSettings, *, reported: object = None,
            usual_impact: object = None, rule_author_severity: object = None, known_exploited: bool = False,
            rated: object = None) -> PreVettingScore:
    """The score as it may be used.

    Every score: what is known to be exploited is never rated below high. Only a model's score, when it does not reach
    ``vetting``: it names source lines, and it was confirmed when ``needs_second_opinion`` says so. Without that the
    issue is unscored and waits. A published CVSS score stands as it is.
    """
    if score.status != SCORED:
        return score
    floor, ceiling = rating_of(str(score.floor), score.ceiling, known_exploited=known_exploited)
    if (floor, ceiling) != (score.floor, score.ceiling):
        score = replace(score, floor=floor, ceiling=ceiling,
                        reason=f"{score.reason} Known to be exploited, so not rated below {KNOWN_EXPLOITED_MINIMUM}.")
    if score.basis != MODEL or vetting.admits(floor, ceiling):
        return score
    if not score.lines:
        return unscored(score, f"rated {ceiling} without a source line that backs the rating: {score.reason}",
                        cause=NO_LINE)
    if needs_second_opinion(reported, usual_impact, rule_author_severity, rated) and score.second_opinion is None:
        return unscored(score, f"rated {ceiling}, but the second opinion that this needs is missing",
                        second_opinion=MISSING, cause=NO_SECOND_OPINION)
    return score


def with_critical_type(score: PreVettingScore, vetting: VettingSettings, weakness: str | None, *,
                       goes_on: bool) -> PreVettingScore:
    """Notes the usually critical weakness type on a model's score that would set the issue aside.

    With ``goes_on`` the issue stays in scope: model ratings alone do not set it aside. Its rating stays as it is.
    """
    if weakness is None or score.basis != MODEL or in_scope(score, vetting):
        return score
    if goes_on:
        score = replace(score, goes_on=True, reason=(
            f"{score.reason} Goes on although rated {score.ceiling}: {weakness} usually has a critical impact."))
    return replace(score, critical_type=weakness)


def combined(first: PreVettingScore, second: PreVettingScore) -> PreVettingScore:
    """One score from two that belong to the same issue id, such as a claim about own code and a library vulnerability.

    Each end is the higher one of the two. It is unscored when either of them is. What keeps one of them in scope keeps
    both.
    """
    for score in (first, second):
        if score.status != SCORED:
            return unscored(first, score.reason, cause=score.cause)
    floor, ceiling = (min(ends, key=SEVERITY_LEVELS.index)
                      for ends in ((first.floor, second.floor), (first.ceiling, second.ceiling)))
    return replace(first, floor=floor, ceiling=ceiling, reason=f"{first.reason} {second.reason}",
                   lines=tuple(dict.fromkeys((*first.lines, *second.lines))),
                   second_opinion=first.second_opinion or second.second_opinion, basis=higher(first, second).basis,
                   critical_type=first.critical_type or second.critical_type, goes_on=first.goes_on or second.goes_on)


def score_counts(scores: Iterable[tuple[Any, PreVettingScore]]) -> dict[str, dict[str, int]]:
    """Per source (lane): the issues by their score's worst level or ``unscored``, and the second opinions.

    ``unscored_<cause>`` splits the unscored ones. ``set_aside_critical_type`` counts the issues that model ratings set
    aside although their weakness type is usually critical, ``set_aside_critical_type_<type>`` splits them, and
    ``kept_critical_type`` counts those that go on because of it. What does not occur has no such key.
    """
    counts: dict[str, Counter[str]] = {}
    for lane, score in scores:
        found = counts.setdefault(str(getattr(lane, "value", lane)), Counter(dict.fromkeys(
            ("issues", *SEVERITY_LEVELS, UNSCORED, "ranges", "from_cvss", "second_opinions", "second_opinions_changed",
             "second_opinions_missing"), 0)))
        found["issues"] += 1
        found[score.ceiling if score.status == SCORED and score.ceiling else UNSCORED] += 1
        if score.status != SCORED:
            found[f"unscored_{score.cause or (NO_CVSS if score.basis == CVSS else INVALID)}"] += 1
        found["ranges"] += score.floor != score.ceiling
        found["from_cvss"] += score.basis == CVSS
        found["second_opinions"] += score.second_opinion is not None
        found["second_opinions_changed"] += score.second_opinion == RAISED
        found["second_opinions_missing"] += score.second_opinion == MISSING
        if score.goes_on and score.critical_type is not None:
            found["kept_critical_type"] += 1
        elif score.critical_type is not None:
            found["set_aside_critical_type"] += 1
            found[f"set_aside_critical_type_{score.critical_type}"] += 1
    return {lane: dict(found) for lane, found in sorted(counts.items())}
