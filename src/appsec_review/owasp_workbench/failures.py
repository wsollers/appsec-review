"""One failed answer about one function is one finding.

A control result row holds the answers about every function of one component. These helpers split the failed
answers of the published rows by place, so that each finding has its own function, evidence and reachability.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .engine import AGREED_ONLY, REACH_NOT_SHOWN, REACH_SHOWN, agreed_failures, untrusted_input_reach
from .observations import dispute_of
from .other_flaws import finding as besides_the_question


def obligation_id(answer: Mapping[str, Any]) -> str:
    return str(answer["obligation"]["obligation_id"])


def failed_answers(record: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """What the result fails, what only one of assessor and reviewer failed, and what they mention besides."""
    answers = record.get("obligations") or ()
    return [*(item for item in answers if item.get("final_outcome") == "not_satisfied" or dispute_of(item)),
            *(flaw for item in answers if (flaw := besides_the_question(item)) and place_of(flaw))]


def place_of(answer: Mapping[str, Any]) -> dict[str, Any] | None:
    """The function that an answer is about, or ``None`` for a question that names no code."""
    subject = answer["obligation"].get("subject") or {}
    locator = subject.get("locator") or {}
    lines = locator.get("lines") or ()
    if locator.get("kind") != "source" or not locator.get("path") or len(lines) != 2:
        return None
    return {"path": str(locator["path"]), "start_line": int(lines[0]), "end_line": int(lines[1]),
            "function": str((subject.get("source_subject") or {}).get("name") or subject.get("name") or "")}


def _site_of(answer: Mapping[str, Any]) -> Any:
    """What tells two places on the same lines apart: the columns, or the text where a site has no columns."""
    subject = answer["obligation"].get("subject") or {}
    return (subject.get("locator") or {}).get("columns") or subject.get("content_sha256")


def reach_of(control: Any, answer: Mapping[str, Any]) -> str | None:
    """Whether outside input is shown in this one function, whoever failed it; not known for another flaw."""
    if answer.get("besides"):
        return None
    return untrusted_input_reach({"control_identity": control,
                                  "obligations": [{**answer, "final_outcome": "not_satisfied"}]})


def _question(answer: Mapping[str, Any]) -> str:
    """What was asked, without the version of the rule that found the function."""
    obligation = answer["obligation"]
    recogniser = str((obligation.get("procedure") or {}).get("recognizer") or "")
    return recogniser.rpartition("/")[0] or recogniser or str(obligation.get("invariant") or "")


def limitations_of(answers: Iterable[Mapping[str, Any]]) -> set[str]:
    """The limitations that the models and the checks gave for these answers."""
    return {text for answer in answers for item in (
        answer, answer.get("independent_assessment") or {}, answer.get("failure_check") or {})
        for text in item.get("limitations") or ()}


def own_record(record: Mapping[str, Any], answers: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """The row as if only these failed answers had been given."""
    wanted = {obligation_id(answer) for answer in answers}
    failed = [answer for answer in answers if answer.get("final_outcome") == "not_satisfied"]
    dispositions = {answer.get("disposition") for answer in failed or answers}
    reviews = [answer.get("independent_assessment") or {} for answer in answers]
    own_limits = limitations_of(answers)
    of_row = len({*(record.get("limitations") or ())} - own_limits - {AGREED_ONLY})
    unconfirmed = "independently_assessed" in dispositions and untrusted_input_reach(
        {"control_identity": record.get("control_identity"), "obligations": answers}) == REACH_NOT_SHOWN
    shared = [item for item in record.get("shared_answers") or () if item.get("obligation_id") in wanted]
    return {
        **record, "obligations": list(answers), "evidence_used": [],
        "observations": [item for item in record.get("observations") or () if item.get("obligation_id") in wanted],
        "disagreements": [item for item in record.get("disagreements") or () if item.get("obligation_id") in wanted],
        "control_status": "not_satisfied" if failed else "cannot_verify",
        "verification_status": next((state for state in ("independently_assessed", "dissent", "unresolved")
                                     if state in dispositions), "pending"),
        "shared_answers": shared, "shared_answer_count": len(shared),
        "gaps": sorted({text for item in (*answers, *reviews) for text in item.get("gaps") or ()}),
        "limitations": sorted(own_limits | ({AGREED_ONLY} if unconfirmed else set()) | (
            {f"{of_row} more limitation(s) of this control and component are on its summary row"} if of_row else set())),
    }


@dataclass(frozen=True)
class Failed:
    """Failed answers of one row that make one finding: one answer, or all answers that name no function.

    ``apart`` marks the unconfirmed answers without a function in a row that also has confirmed ones.
    """

    record: Mapping[str, Any]
    answers: tuple[Mapping[str, Any], ...]
    place: Mapping[str, Any] | None
    apart: bool = False

    @property
    def key(self) -> dict[str, Any]:
        """The same in every attempt, and for every component that builds the function."""
        control = self.record.get("control_identity")
        if self.place is None:
            return {"control": control, "component": self.record.get("component_id"), "place": None,
                    **({"confirmed": False} if self.apart else {})}
        site = _site_of(self.answers[0])
        return {"control": control, **self.place, "question": _question(self.answers[0]),
                **({"site": site} if site else {}), **({"besides": True} if self.answers[0].get("besides") else {})}

    @property
    def rank(self) -> tuple[Any, ...]:
        """The strongest answer first; an answer that was asked here before one taken over from another component."""
        first = self.answers[0]
        shared = {item.get("obligation_id") for item in self.record.get("shared_answers") or ()}
        return (first.get("final_outcome") != "not_satisfied", first.get("disposition") != "independently_assessed",
                reach_of(self.record.get("control_identity"), first) != REACH_SHOWN, obligation_id(first) in shared,
                str(self.record.get("component_id")), str(self.record.get("row_id")), obligation_id(first))


def split_failures(record: Mapping[str, Any]) -> list[Failed]:
    """The findings of one row; none when the row itself is the finding.

    That is so when no failed answer names a function. Confirmed answers without a function never share a finding with
    unconfirmed ones: together they would all count as confirmed.
    """
    answers = failed_answers(record)
    placed = [Failed(record, (answer,), place) for answer in answers if (place := place_of(answer))]
    placeless = [answer for answer in answers if place_of(answer) is None]
    agreed = {obligation_id(answer) for answer in agreed_failures({"obligations": placeless})}
    confirmed = tuple(answer for answer in placeless if obligation_id(answer) in agreed)
    others = tuple(answer for answer in placeless if obligation_id(answer) not in agreed)
    if not placed and not (confirmed and others):
        return []
    return [*placed, *([Failed(record, confirmed, None)] if confirmed else []),
            *([Failed(record, others, None, apart=bool(confirmed))] if others else [])]


def by_finding(failures: Iterable[Failed]) -> list[list[Failed]]:
    """The same answer under several components is one finding; the strongest copy comes first."""
    groups: dict[tuple[tuple[str, str], ...], list[Failed]] = {}
    for item in failures:
        groups.setdefault(tuple(sorted((name, repr(value)) for name, value in item.key.items())), []).append(item)
    return [sorted(groups[key], key=lambda item: item.rank) for key in sorted(groups)]
