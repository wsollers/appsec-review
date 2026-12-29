"""The view of ``jobs/review_scope_view`` as Markdown and as boxes for HTML and PDF.

A report carries the certified view as ``review_scope``. Reports of runs from before that view don't have it.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any

from .model import Box, Bullets, Cell, Field, Fields, Para, Table
from .tokens import BoxKind

ATTACHED = "review_scope"
TITLE = "Issues that were not examined further"
OWASP_TITLE = "OWASP controls"
FOUND_BY = {"lead": "SAST leads", "hunt": "SAST hunt", "club": "review club"}
RATED = {"model": "rated by a model", "cvss": "taken from a CVSS score", "review": "rated after vetting"}
ISSUE_HEADERS, ISSUE_WIDTHS = ("Issue", "Found by", "Severity", "Where", "Weakness and reason"), (.17, .13, .17, .20, .33)
TOTAL_WIDTHS = (.40, .12, .12, .12, .12, .12)

Rows = list[tuple[str, ...]]


def _part(report: Mapping[str, Any], name: str) -> Mapping[str, Any]:
    return (report.get(ATTACHED) or {}).get(name) or {}


def summary_line(report: Mapping[str, Any]) -> str:
    """The numbers before vetting in one line, or nothing."""
    return _part(report, "issues").get("summary", "")


def _totals(issues: Mapping[str, Any]) -> tuple[tuple[str, ...], Rows]:
    return ("", *issues["columns"].values()), [
        (row["title"], *(f"{row['counts'][column]:,}" for column in issues["columns"])) for row in issues["totals"]]


def _issue_rows(group: Mapping[str, Any]) -> Rows:
    return [_cells(row) for row in group["rows"]]


def _cells(row: Mapping[str, Any]) -> tuple[str, ...]:
    # Reports show no text that a model wrote. An older view still has the issue's statement and maybe such a reason.
    why = row["why"] if "statement" not in row else ""
    lines = ", ".join(row["lines"]) + (f" and {row['more_lines']} more" if row["more_lines"] else "")
    return (
        row["issue_id"],
        ", ".join(FOUND_BY[lane] for lane in row["lanes"]) + (f" ({', '.join(row['tools'])})" if row["tools"] else ""),
        "; ".join(part for part in (row["severity"], RATED.get(row["basis"], ""), f"lines {lines}" if lines else "")
                  if part),
        " in ".join(part for part in (row["location"], row["function"]) if part) or "not recorded",
        " — ".join(part for part in (", ".join(row["weaknesses"]) or "weakness type not recorded", why) if part))


def issue_markdown(report: Mapping[str, Any], text: Callable[[Any], str], *, number: str = "") -> list[str]:
    """The section on the issues that weren't examined further. ``text`` escapes a value for Markdown."""
    issues = _part(report, "issues")
    if not issues:
        return []
    lines = [f"## {number}{TITLE}", "", *(f"- {text(note)}" for note in issues["notes"]), "",
             *_markdown_table(*_totals(issues), text)]
    for group in issues["groups"]:
        lines += [f"### {text(group['title'])} ({group['count']:,})", "", text(group["note"]), "",
                  *_markdown_table(ISSUE_HEADERS, _issue_rows(group), text)]
        if group["more"]:
            lines += [text(group["more"]), ""]
    return lines


def _markdown_table(headers: Sequence[str], rows: Rows, text: Callable[[Any], str]) -> list[str]:
    lines = [headers, ("---",) * len(headers), *([text(cell) for cell in row] for row in rows)]
    return [*("| " + " | ".join(line) + " |" for line in lines), ""]


def owasp_markdown(report: Mapping[str, Any], text: Callable[[Any], str]) -> list[str]:
    owasp = _part(report, "owasp")
    if not owasp:
        return []
    statement = text(owasp["statement"])
    return [f"## {OWASP_TITLE}", "", statement if owasp["assessed"] else f"**{statement}**", "",
            *(f"- {text(label)}: {count:,}" for label, count in owasp["numbers"].items()), ""]


def issue_box(report: Mapping[str, Any]) -> list[Box]:
    issues = _part(report, "issues")
    if not issues:
        return []
    items: list[Any] = [*(Para(note) for note in issues["notes"]), _table(*_totals(issues), TOTAL_WIDTHS)]
    for group in issues["groups"]:
        items += [Para(f"{group['title']} ({group['count']:,}). {group['note']}"),
                  _table(ISSUE_HEADERS, _issue_rows(group), ISSUE_WIDTHS)]
        if group["more"]:
            items.append(Para(group["more"], muted=True))
    return [Box(BoxKind.RESULT, TITLE, items=tuple(items))]


def _table(headers: tuple[str, ...], rows: Rows, widths: tuple[float, ...]) -> Table:
    return Table(headers, tuple(tuple(Cell(cell) for cell in row) for row in rows), widths)


def owasp_box(report: Mapping[str, Any]) -> list[Box]:
    owasp = _part(report, "owasp")
    if not owasp:
        return []
    items: list[Any] = [Para(owasp["statement"])]
    if owasp["numbers"]:
        items.append(Fields(tuple(Field(label, f"{count:,}") for label, count in owasp["numbers"].items())))
    return [Box(BoxKind.RESULT if owasp["assessed"] else BoxKind.GAP, OWASP_TITLE, items=tuple(items))]


def short_box(report: Mapping[str, Any]) -> list[Box]:
    """Both parts in a few lines, for the short report layouts."""
    lines = [line for line in (summary_line(report), _part(report, "owasp").get("statement")) if line]
    return [Box(BoxKind.RESULT, "What this review did not examine", items=(Bullets(tuple(lines)),))] if lines else []
