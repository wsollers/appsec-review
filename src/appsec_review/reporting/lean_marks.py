"""Lean decisions as marks in the reports that already list a run's findings.

The renderers of those reports know nothing else about the Lean decisions. A marked view is a copy of the
report in which each finding carries the text about its decision. It never drops a finding and changes no count. Without
marks the view is the report itself, so a run without Lean decisions renders exactly as before.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

MARK, SET_APART, MARKED, NOTICE = "lean_decision", "lean_set_apart", "lean_marked", "lean_notice"
CONTRADICTIONS = "lean_contradictions"
PAGE_MARKDOWN, PAGE_HTML = "lean-decisions.md", "lean-decisions.html"
LABEL = "Lean decision"
NO_DECISION = "No decision"
CONFIRMED = "confirmed"
NOTICE_TITLE = "Lean decisions"
SECTION = "Refuted by a Lean proof"
SEE_PAGE = f"Details of the Lean run: {PAGE_MARKDOWN} and {PAGE_HTML}, in the folder of the final report."
NONE_LEFT = f'Every finding of this list was refuted. See "{SECTION}".'


class LeanReportError(ValueError):
    """The findings that would leave the report are not the ones that entered the run."""


@dataclass(frozen=True, slots=True)
class FindingMark:
    """What an older report shows next to one of its own findings: one or two words and a full line."""

    label: str
    text: str
    refuted: bool = False


@dataclass(frozen=True, slots=True)
class LeanMarks:
    """The mark of each finding. With ``move_refuted`` the refuted ones get a section of their own.

    ``rejected`` has the claims that Lean confirmed although the review had rejected them. ``missing_files``
    has a sentence about each build with files that did not compile.
    """

    marks: Mapping[str, FindingMark]
    move_refuted: bool
    complete: bool
    rejected: tuple[str, ...] = ()
    missing_files: tuple[str, ...] = ()

    def mark(self, finding_id: str) -> FindingMark:
        return self.marks.get(finding_id) or FindingMark(
            NO_DECISION, f"{NO_DECISION}. The finding was not given to the Lean jobs.")

    def notice(self, finding_ids: Iterable[str]) -> tuple[str, ...]:
        """What the marks mean, for the top of a report that lists these findings."""
        refuted = sum(self.mark(name).refuted for name in set(finding_ids))
        lines = [
            "Each finding shows its Lean decision. It is an automatic decision, and no person checked it.",
            "Confirmed means that the failure was reproduced in the compiled code. Refuted means that a proof about a "
            "generated model was checked, under the assumptions that the decision lists.",
            f"This report lists {refuted} refuted finding{'s' if refuted != 1 else ''}. "
            + (f'Refuted findings are in the section "{SECTION}", apart from the main list.' if self.move_refuted
               else "Refuted findings stay in their usual place."),
            "Counts and ratings in this report do not take the decisions into account.",
        ]
        if not self.complete:
            lines.append("The Lean jobs did not finish all their work, so some findings have no decision for that "
                         "reason alone.")
        return (*self.missing_files, *lines)

    def as_json(self) -> dict[str, Any]:
        return {"marks": {name: [row.label, row.text, row.refuted] for name, row in sorted(self.marks.items())},
                "move_refuted": self.move_refuted, "complete": self.complete, "rejected": list(self.rejected),
                "missing_files": list(self.missing_files)}

    @classmethod
    def from_json(cls, value: Mapping[str, Any]) -> LeanMarks:
        return cls({name: FindingMark(*row) for name, row in value["marks"].items()},
                   value["move_refuted"], value["complete"], tuple(value["rejected"]), tuple(value["missing_files"]))


@dataclass(frozen=True, slots=True)
class Contradictions:
    """Findings on which the review and Lean say the opposite. Nothing here says which side is right."""

    refuted: tuple[str, ...]
    rejected: tuple[str, ...]

    def line(self, names: Mapping[str, str]) -> str:
        """``names`` has what a report calls its findings, in its order. Without a name it is the ID."""
        order = {name: at for at, name in enumerate(names)}
        refuted = [names.get(name, name) for name in sorted(self.refuted, key=lambda name: order.get(name, len(order)))]
        count = len(refuted) + len(self.rejected)
        text = f"The review and Lean contradict each other on {count or 'no'} finding{'s' if count > 1 else ''}."
        if refuted:
            text += f" Confirmed by the review and refuted by Lean: {', '.join(refuted)}."
        if self.rejected:
            text += (f" Rejected by the review and confirmed by Lean: {', '.join(self.rejected)}. This report does not "
                     "list rejected findings. The details of the Lean run do.")
        return text


def marked_view(report: Mapping[str, Any], marks: LeanMarks | None, id_key: str, state_key: str, lists: Sequence[str],
                fixed_lists: Sequence[str] = ()) -> Mapping[str, Any]:
    """The report with a mark on each finding of ``lists``. No finding of ``fixed_lists`` is ever set apart.

    Every finding stays in its list, because other parts of a report count and look up findings there.
    ``state_key`` is where a finding has what the review decided.
    """
    if marks is None:
        return report
    view, names, refuted = dict(report), [], []
    for key in (*lists, *fixed_lists):
        rows = []
        for row in report[key]:
            mark = marks.mark(row[id_key])
            rows.append({**row, MARK: mark,
                         SET_APART: marks.move_refuted and mark.refuted and key not in fixed_lists})
            names.append(row[id_key])
            if mark.refuted and row[state_key] == CONFIRMED:
                refuted.append(row[id_key])
        view[key] = rows
    view[NOTICE], view[MARKED] = marks.notice(names), True
    view[CONTRADICTIONS] = Contradictions(tuple(refuted), marks.rejected)
    return view


def notice_lines(report: Mapping[str, Any], names: Mapping[str, str] | None = None) -> tuple[str, ...]:
    """The text for the top of a report that has a ``NOTICE``. ``names`` is for ``Contradictions.line``."""
    found = report.get(CONTRADICTIONS)
    return (*((found.line(names or {}),) if found else ()), *report[NOTICE])


def mark_fields(row: Mapping[str, Any]) -> tuple[tuple[str, str], ...]:
    """The decision as a named value for a finding's details, or nothing without marks."""
    mark = row.get(MARK)
    return ((LABEL, mark.text),) if mark else ()


def mark_heads(report: Mapping[str, Any]) -> tuple[str, ...]:
    """The head of the column that ``mark_cells`` fills, or nothing if the findings of this report have no marks."""
    return (LABEL,) if report.get(MARKED) else ()


def mark_cells(row: Mapping[str, Any]) -> tuple[str, ...]:
    """The decision in short as one more cell of a table row, or nothing without marks."""
    mark = row.get(MARK)
    return (mark.label,) if mark else ()


def main_list(rows: Iterable[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    return [row for row in rows if not row.get(SET_APART)]


def set_apart(rows: Iterable[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    return [row for row in rows if row.get(SET_APART)]
