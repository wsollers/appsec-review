"""What the reports say about the issues that weren't examined further and about the OWASP controls.

The publication gate builds this view once from the accepted review and binds it, and ``reporting/review_scope`` shows
it in every report. It has the totals and, for each list, the most severe issues of each lane. All of them are in the
review's ``records.jsonl``, so the view stays small however many there are.

A row has only what the tools and this program determined: no statement of a claim and no reason that a model gave.

``findings`` has one row for each finding package, with its rating before vetting and the place of its issue. The
reports use them for a finding that has no final rating or whose dossier names no place.
"""

from __future__ import annotations

import json
import re
from bisect import insort
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

from appsec_review.config.vetting import SEVERITY_LEVELS
from appsec_review.interchange import GapCode, producer_gap
from appsec_review.jobs.artifacts import ATTACK_CHAINS, ISSUE_GATE, OWASP_DOCUMENTS, REVIEW_SCOPE
from appsec_review.jobs.bound_artifacts import read_bound_json
from appsec_review.review.issue_gate import FINDER
from appsec_review.review.issue_stream import (
    GATE_NO_RECORD, GATE_NOT_IN_THIS_RUN, GATE_PASSED, GATE_SET_ASIDE, KEPT_FOR_TYPE, KEPT_WITHOUT_FACT, LABELS, LANES,
    NOT_RATED,
    REACHABILITY_UNKNOWN, REACHABLE_BY_MODEL, RECORDS_FILE, SAST_LANES, SEVERITY_NOT_RATED, SUMMARY_FILE,
    FilteredIssue, IssueRecord, Outcome, Rating, artifact_files, read_records, vetted_issues,
)
from appsec_review.review.models import IntegrityError
from appsec_review.review.secret_redaction import redact_message_for_people
from appsec_review.review.shown_places import PlacesByClaim, ShownPlaces, places_damage, places_to_show, shown_places
from appsec_review.review.without_input import MISSING_FACT_KEPT
from appsec_review.runtime import UnitContext
from appsec_review.storage.rows import read_document

SCHEMA = REVIEW_SCOPE.schema
FILE_NAME = "review-scope.json"
#: Issues shown per list and lane, and the length of a text and the number of cited lines shown.
SHOWN, TEXT, LINES = 10, 240, 5

COLUMNS = (("lead", "SAST leads"), ("hunt", "SAST hunt"), ("sast", "SAST together"), ("club", "Review club"),
           ("total", "All, each issue once"))

FROM_CVSS, NO_RECORD, FINAL_BELOW = "from_cvss", "no_record", "final_severity_below"
USUALLY_CRITICAL = "usually_critical"
GATE_MARKS = (SEVERITY_NOT_RATED, KEPT_FOR_TYPE, REACHABLE_BY_MODEL, REACHABILITY_UNKNOWN, KEPT_WITHOUT_FACT)
MEASURES = (
    ("in", "Potential issues"),
    (FROM_CVSS, "– severity taken from a CVSS score, not from a model"),
    (Outcome.BELOW_SEVERITY.value, "Not vetted: severity below the setting"),
    (USUALLY_CRITICAL, "– although their weakness type is usually critical"),
    (Outcome.NOT_SCORED.value, "Held: not scored"),
    (f"{Outcome.NOT_SCORED}_severe", "– not scored, critical or high by the tool"),
    (Outcome.NOT_REACHABLE.value, "Not reachable"),
    (Outcome.NO_INPUT_PATH.value, "No input path found (model-judged)"),
    (Outcome.NO_ROUTE_FOUND.value, "Held: no route found, not ruled out"),
    (f"{Outcome.NO_ROUTE_FOUND}_severe", "– no route found, critical or high"),
    (Outcome.MISSING_FACT.value, "Held: no route found, not ruled out (missing fact)"),
    (f"{Outcome.MISSING_FACT}_severe", "– missing fact, critical or high"),
    (Outcome.FILE_NOT_BUILT.value, "Held: route not checked, file in no build"),
    (f"{Outcome.FILE_NOT_BUILT}_severe", "– file in no build, critical or high"),
    (Outcome.FILE_NOT_PARSED.value, "Held: route not checked, file not parsed"),
    (f"{Outcome.FILE_NOT_PARSED}_severe", "– file not parsed, critical or high"),
    (Outcome.PASSED.value, "Went on to vetting"),
    (SEVERITY_NOT_RATED, "– severity not rated"),
    (KEPT_FOR_TYPE, "– rated below the setting, kept for its weakness type"),
    (REACHABLE_BY_MODEL, "– reachable by model judgement"),
    (REACHABILITY_UNKNOWN, "– reachability unknown"),
    (KEPT_WITHOUT_FACT, "– – a named fact is missing, kept for its weakness type"),
    ("not_vetted_yet", "Went on, but has no vetting result of its own"),
    (NO_RECORD, "Vetted without a record of this filter"),
    ("vetted", "Vetted"),
    (FINAL_BELOW, "Severity after vetting below the setting"),
    ("goes_on", "Handed to the later stages"),
)
ONLY_IF_ANY = (FROM_CVSS, USUALLY_CRITICAL, Outcome.NOT_SCORED.value, f"{Outcome.NOT_SCORED}_severe",
               Outcome.FILE_NOT_BUILT.value, f"{Outcome.FILE_NOT_BUILT}_severe",
               Outcome.FILE_NOT_PARSED.value, f"{Outcome.FILE_NOT_PARSED}_severe", KEPT_FOR_TYPE, KEPT_WITHOUT_FACT,
               "not_vetted_yet", NO_RECORD)
#: The lists: what is in each one, and why.
GROUPS: Mapping[str, tuple[str, str]] = {
    Outcome.BELOW_SEVERITY.value: (
        "Not vetted: severity below the setting", "Their score doesn't reach the severity that this review vets."),
    Outcome.NOT_SCORED.value: (
        "Held: not scored",
        "These issues have no valid score after all tries, so they wait. A lead of a scanner names the severity that its tool "
        "reported."),
    Outcome.NOT_REACHABLE.value: (
        "Not reachable", "Nothing in the analysed builds leads from untrusted input to these functions."),
    Outcome.NO_INPUT_PATH.value: (
        "No input path found (model-judged)",
        "A model ruled out every path from untrusted input. This is a judgment and not a proof."),
    Outcome.NO_ROUTE_FOUND.value: (
        "Held: no route found, not ruled out",
        "The analysis found no route from untrusted input to them. It isn't confirmed yet, so input may still get there."),
    Outcome.MISSING_FACT.value: (
        "Held: no route found, not ruled out (missing fact)",
        "The analysis found no complete route to them, because the program data lacks a fact that every route needs. Each "
        "issue names what is missing. Input may still get there."),
    Outcome.FILE_NOT_BUILT.value: (
        "Held: route not checked, file in no build",
        "They are in C or C++ files that no analysed build has, so nothing shows whether a program contains their code. Input "
        "may still get there in another build."),
    Outcome.FILE_NOT_PARSED.value: (
        "Held: route not checked, file not parsed",
        "tree-sitter has no usable output for their files, so nothing confirms which function their lines belong to. Input "
        "may still get there."),
    SEVERITY_NOT_RATED: (
        "Vetted with severity not rated",
        "They have no valid score, but the rules of this review let them go on, for example because they are known to be "
        "exploited."),
    KEPT_FOR_TYPE: (
        "Vetted although rated below the setting",
        "A model rated them below the setting, but their weakness type is usually critical. So they went on."),
    REACHABLE_BY_MODEL: (
        "Vetted as reachable by model judgement",
        "A model confirmed the steps on the path that nobody proved. This is a judgment and not a proof."),
    REACHABILITY_UNKNOWN: (
        "Vetted with reachability unknown",
        "A path from untrusted input was not shown and not ruled out, so they went on."),
    KEPT_WITHOUT_FACT: (
        "Vetted although a named fact is missing",
        "The program data lacks a fact that every route to them needs. Other issues wait for it, but the weakness type of these "
        "does harm without any input. So they went on."),
    NO_RECORD: (
        "Vetted without a record of this filter", "The review has no earlier score or reachability decision for them."),
    FINAL_BELOW: (
        "Severity after vetting below the setting",
        "They stay ordinary findings of the review. The later stages didn't work on them."),
}
NOTE = "An issue that was not vetted was not examined further. That says nothing about whether it is real."

_MARKER = re.compile(r"<redacted:[^>]*>")


def review_scope(source: Any, *, with_places: bool = False) -> dict[str, Any]:
    """The view of the accepted review of ``source``, a job context or a run root.

    ``with_places`` adds the places to show for each vetted issue. The publication gate certifies them for the other reports.
    A review whose gate recorded no places has none. ``place_gaps`` names what couldn't be read for them.
    """
    run_root = Path(source if isinstance(source, (str, Path)) else source.run_root)
    shown = shown_places(source) if with_places else PlacesByClaim()
    view = {"schema": SCHEMA, "run_id": run_root.name, "issues": _issues(source, run_root, shown), "owasp": _owasp(source),
            "findings": _findings(source)}
    if shown:
        view["places"] = [{"claim_id": claim_id, **shown[claim_id].view()} for claim_id in sorted(
            {issue.issue_id for issue in vetted_issues(source)} & shown.keys())]
    if shown.gaps:
        view["place_gaps"] = list(shown.gaps)
    return view


def record_place_gaps(unit: UnitContext, gaps: Iterable[str]) -> None:
    """The reports then show the reported places of the issues in question. A new attempt would read the same data."""
    for text in gaps:
        unit.job.record_gap(producer_gap(GapCode.PRODUCER_REPORTED_GAP, text, unit_id=unit.unit_id),
                            unit_id=unit.unit_id, code=GapCode.PRODUCER_REPORTED_GAP.value)


def _findings(source: Any) -> list[dict[str, Any]]:
    """Every finding package with the rating to show if it has no final one, and with the place of its issue."""
    rows: dict[str, dict[str, Any]] = {}
    for issue in vetted_issues(source):
        if issue.finding is None or issue.finding.finding_package_id in rows:
            continue
        rating, basis = _rating_not_final(issue)
        place = next((place for place in issue.record.locations if place.get("path")), None) if issue.record else None
        rows[issue.finding.finding_package_id] = {
            "finding_package_id": issue.finding.finding_package_id, "claim_id": issue.issue_id,
            "severity": rating.upper, "range": rating.text if rating.rated else "", "basis": basis,
            "place": {key: place.get(key) for key in ("path", "start_line", "end_line")} if place else None}
    return [rows[finding_id] for finding_id in sorted(rows)]


def _rating_not_final(issue: FilteredIssue) -> tuple[Rating, str]:
    """The range after vetting, or else the rating before it. Not rated if vetting ended with one level.

    A lower end alone is the default of a weakness type and no rating of the issue.
    """
    final = issue.final
    if final and final.ceiling:
        return (NOT_RATED, "") if final.floor == final.ceiling else (final, "review")
    before = issue.record.rating if issue.record else NOT_RATED
    return before, before.basis if before.rated else ""


class _Excerpt:
    """The most severe issues of each lane; the rest are only counted elsewhere."""

    def __init__(self) -> None:
        self._best: dict[str, list[tuple[tuple[int, str], dict[str, Any]]]] = {lane: [] for lane in LANES}

    def add(self, lane: str, rating: Rating, issue_id: str, row: Any) -> None:
        best = self._best[lane]
        level = rating.upper or rating.reported
        key = SEVERITY_LEVELS.index(level) if level else len(SEVERITY_LEVELS), issue_id
        if len(best) < SHOWN or key < best[-1][0]:
            insort(best, (key, row()), key=lambda item: item[0])
            del best[SHOWN:]

    def rows(self) -> list[dict[str, Any]]:
        return [row for lane in LANES for _key, row in self._best[lane]]


def _issues(source: Any, run_root: Path, shown: Mapping[str, ShownPlaces]) -> dict[str, Any] | None:
    """The totals and lists; None if the review had no filter and every vetted issue went on."""
    files = artifact_files(source, ISSUE_GATE)
    if SUMMARY_FILE not in files:  # a review that ended degraded has a placeholder instead
        files = {}
    summary = json.loads(files[SUMMARY_FILE].read_bytes()) if files else None
    ids: dict[str, dict[str, set[str]]] = {
        name: {column: set() for column, _title in COLUMNS}
        for name in ("vetted", GATE_PASSED, NO_RECORD, FINAL_BELOW, "goes_on")}
    listed: dict[str, dict[str, FilteredIssue]] = {NO_RECORD: {}, FINAL_BELOW: {}}
    for issue in vetted_issues(source):
        if issue.gate == GATE_SET_ASIDE:
            continue
        lanes = _vetted_lanes(issue)
        names = ["vetted", "goes_on" if issue.goes_on else FINAL_BELOW,
                 *(name for name, gate in ((NO_RECORD, GATE_NO_RECORD), (GATE_PASSED, GATE_PASSED)) if issue.gate == gate)]
        for name in names:
            columns = issue.record.lanes if name == GATE_PASSED and issue.record else lanes
            for column in _columns(columns):
                ids[name][column].add(issue.issue_id)
            if name in listed:
                listed[name][issue.issue_id] = issue
    for column, _title in COLUMNS:
        ids[FINAL_BELOW][column] -= ids["goes_on"][column]
    if summary is None and not ids[FINAL_BELOW]["total"]:
        return None

    totals = {name: {column: len(found) for column, found in ids[name].items()}
              for name in ("vetted", FINAL_BELOW, "goes_on")}
    excerpts = {name: _Excerpt() for name in GROUPS}
    titles = (summary or {}).get("weakness_titles") or {}
    if summary is not None:
        by_column = {column: summary["lanes"][column] if column in LANES else summary[column]
                     for column, _title in COLUMNS}
        # A summary names only the outcomes that its setting allows.
        for name in ("in", *(outcome.value for outcome in Outcome if outcome.value in summary["total"])):
            totals[name] = {column: counts[name] for column, counts in by_column.items()}
        for name in _held(summary["total"]):
            totals[f"{name}_severe"] = {column: sum(_severe(_held(counts)[name])) for column, counts in by_column.items()}
        if _not_scored(summary["total"]):
            totals[f"{Outcome.NOT_SCORED}_severe"] = {
                column: sum(_severe(_not_scored(counts))) for column, counts in by_column.items()}
        for mark in GATE_MARKS:
            # A summary from before a mark existed doesn't name it.
            totals[mark] = {column: counts["marks"].get(mark, 0) for column, counts in by_column.items()}
        totals[FROM_CVSS] = {column: counts["steps"]["severity"][FROM_CVSS] for column, counts in by_column.items()}
        totals[USUALLY_CRITICAL] = {
            column: sum(_usually_critical(counts).values()) for column, counts in by_column.items()}
        totals[NO_RECORD] = {column: len(found) for column, found in ids[NO_RECORD].items()}
        totals["not_vetted_yet"] = {column: counts[Outcome.PASSED.value] - len(ids[GATE_PASSED][column])
                                    for column, counts in by_column.items()}
        for record in read_records(files[RECORDS_FILE]):
            for name in record.marks if record.outcome is Outcome.PASSED else (record.outcome.value,):
                excerpts[name].add(record.lane, record.rating, record.issue_id,
                                   lambda name=name, record=record: _record_row(name, record, titles, shown))
    for name, issues in listed.items():
        for issue_id, issue in issues.items():
            if issue_id in ids[name]["total"] and (name == FINAL_BELOW or summary is not None):
                excerpts[name].add(_vetted_lanes(issue)[0], issue.severity, issue_id,
                                   lambda issue=issue, name=name: _vetted_row(name, issue, titles, shown))
    records = files[RECORDS_FILE].resolve().relative_to(run_root.resolve()).as_posix() if files else None
    chains = _attack_chains(source)
    return {
        "gate": "in_this_run" if summary else GATE_NOT_IN_THIS_RUN, "records": records,
        "summary": _summary(totals) if summary else "", "notes": _notes(summary, chains, records),
        "columns": dict(COLUMNS), "attack_chains": chains,
        "totals": [{"measure": name, "title": title, "counts": totals[name]} for name, title in MEASURES
                   if name in totals and (name not in ONLY_IF_ANY or totals[name]["total"])],
        "groups": [_group(name, totals[name]["total"], excerpts[name].rows(), records if name not in listed else None)
                   for name in GROUPS if name in totals and totals[name]["total"]]}


def _summary(totals: Mapping[str, Mapping[str, int]]) -> str:
    return (f"{totals['in']['total']:,} potential issues: {totals[Outcome.PASSED.value]['total']:,} went on to vetting, "
            + ", ".join(f"{totals[outcome.value]['total']:,} {label}" for outcome, label in LABELS.items()
                        if outcome.value in totals and (outcome.value not in ONLY_IF_ANY or totals[outcome.value]["total"])))


def _held(counts: Mapping[str, Any]) -> Mapping[str, Mapping[str, int]]:
    """By outcome, the issues that the reachability step only holds, by severity. Older summaries have none."""
    return counts["steps"]["reachability"].get("held") or {}


def _not_scored(counts: Mapping[str, Any]) -> Mapping[str, int]:
    """The issues held without a score, by the severity that a tool reported. Older summaries have none."""
    return counts["steps"]["severity"].get("not_scored_by_reported") or {}


def _severe(by_severity: Mapping[str, int]) -> tuple[int, int]:
    return by_severity["critical"], by_severity["high"]


def _usually_critical(counts: Mapping[str, Any]) -> Mapping[str, int]:
    """By weakness type, the issues set aside although that type is usually critical. Older summaries have none."""
    return counts["steps"]["severity"].get(USUALLY_CRITICAL) or {}


def _attack_chains(source: Any) -> int:
    path = artifact_files(source, ATTACK_CHAINS).get("manifest.json")
    return len(read_document(path, ("items",)).get("items") or ()) if path else 0


def _notes(summary: Mapping[str, Any] | None, chains: int, records: str | None) -> list[str]:
    if summary is None:
        return ["This review vetted every issue: it ran without the filter for severity and reachability."]
    held = _held(summary["total"])
    exceptions = " or ".join(text for outcome, text in (
        (Outcome.FILE_NOT_BUILT, "its C or C++ file is in no analysed build"),
        (Outcome.FILE_NOT_PARSED, "tree-sitter has no usable output for its file"),
        (Outcome.MISSING_FACT, "the program data lacks a named fact about it and its weakness type needs input"))
        if outcome.value in held)
    lines = [f"This review vets issues of severity {' or '.join(summary['severities'])} that untrusted input can reach. "
             + "An issue with unknown reachability is vetted too" + (f", unless {exceptions}." if exceptions else "."), NOTE]
    if any(_not_scored(summary["total"]).values()):
        critical, high = _severe(_not_scored(summary["total"]))
        lines.append(f"{sum(_not_scored(summary['total']).values()):,} issues are held because they have no valid score after all "
                     f"tries. The scanners report {critical:,} of them as critical and {high:,} as high.")
    if any(sum(levels.values()) for levels in held.values()):
        lines.append("Some issues are held: they were not vetted, although untrusted input may reach them. " + " ".join(
            f"{label.capitalize()}: {sum(held[outcome.value].values()):,}, of them {_severe(held[outcome.value])[0]:,} "
            f"critical and {_severe(held[outcome.value])[1]:,} high." for outcome, label in LABELS.items()
            if outcome.value in held and (outcome.value not in ONLY_IF_ANY or any(held[outcome.value].values()))))
    leads = summary["lead_scoring"]
    if leads["in"]:
        lines.append(f"{leads['in']:,} leads of the scanners were rated before the review looked at them. "
                     f"{leads[Outcome.BELOW_SEVERITY.value]:,} of them were below the setting.")
    kept_out = [f"{title}: " + ", ".join(f"{weakness} {count:,}" for weakness, count in sorted(
        types.items(), key=lambda item: (-item[1], item[0])))
        for lane, title in COLUMNS if lane in LANES and (types := _usually_critical(summary["lanes"][lane]))]
    if kept_out:
        lines.append(f"{sum(_usually_critical(summary['total']).values()):,} issues were not vetted although their "
                     f"weakness type is usually critical. {'; '.join(kept_out)}.")
    if chains:
        lines.append(f"The review also combined vetted issues into attack chains ({chains:,}). They are made after this "
                     "filter, so they have no record of it and are not counted here.")
    lines.append(f"This report doesn't repeat what an analyst or a model wrote about these issues. That is in {records}.")
    return lines


def _group(name: str, count: int, rows: list[dict[str, Any]], records: str | None) -> dict[str, Any]:
    title, note = GROUPS[name]
    hidden = count - len(rows)
    where = f"in {records}" if records else "among the findings of the review"
    return {"group": name, "title": title, "note": note, "count": count, "rows": rows,
            "more": f"{hidden:,} more {where}. Shown are the most severe ones of each source." if hidden else ""}


def _vetted_lanes(issue: FilteredIssue) -> tuple[str, ...]:
    if issue.source == "club":
        return ("club",)
    found = set(issue.claim.get("origin_lanes") or ()) | {issue.claim.get("lane")}
    return tuple(lane for lane in SAST_LANES if lane in found) or ("lead",)


def _columns(lanes: Iterable[str]) -> set[str]:
    return {*lanes, "total", *(("sast",) if set(lanes) & set(SAST_LANES) else ())}


def _text(value: Any, bound: int = TEXT) -> str:
    # Cut only after the markers are replaced, so that none is left in half.
    clean = _MARKER.sub("[REDACTED]", redact_message_for_people(str(value or ""), bound=4 * bound) or "")
    return clean if len(clean) <= bound else clean[:bound - 1].rstrip() + "…"


def _words(codes: Iterable[str]) -> str:
    return ", ".join(str(code).replace("_", " ") for code in codes)


def _why(group: str, record: IssueRecord) -> str:
    """Why the issue is in this list. Never the rating's own reason, because a model may have written it."""
    rating = record.rating
    if group == Outcome.BELOW_SEVERITY.value:
        return "severity below the setting" + (
            f", although {rating.critical_type} is usually critical" if rating.critical_type else "")
    if group == KEPT_FOR_TYPE:
        return f"{rating.critical_type} is usually critical"
    if group in (SEVERITY_NOT_RATED, Outcome.NOT_SCORED.value):
        return "no valid severity" + (f": {_words((rating.cause,))}" if rating.cause else "") + (
            f"; the tool reported {rating.reported}" if rating.reported else "")
    if record.label:
        return record.label
    reasons = record.reachability.reasons if record.reachability else ()
    return _words(reason for reason in reasons if reason != MISSING_FACT_KEPT)      # the list's title says that one


def _record_row(group: str, record: IssueRecord, titles: Mapping[str, str],
                shown: Mapping[str, ShownPlaces]) -> dict[str, Any]:
    return _row(record.issue_id, record.lanes, record.rating, record.rating.basis, _why(group, record),
                record.weaknesses, record, titles, shown)


def _vetted_row(group: str, issue: FilteredIssue, titles: Mapping[str, str],
                shown: Mapping[str, ShownPlaces]) -> dict[str, Any]:
    rating = issue.severity
    weakness = str(issue.claim.get("weakness_cwe") or "")
    return _row(issue.issue_id, _vetted_lanes(issue), rating, "review" if issue.final else rating.basis,
                "severity after vetting below the setting" if group == FINAL_BELOW else "no earlier score or decision",
                (weakness,) if weakness else (), issue.record, titles, shown)


def _function(record: IssueRecord, place: Mapping[str, Any]) -> str:
    """The function at the place that is shown. A path ends in it, unless the issue was judged at more than the finder's places."""
    named = place.get("function") or next((judged["function"] for judged in record.places if (
        judged["path"], judged["line"]) == (place.get("path"), place.get("start_line"))), "")
    path = record.reachability.path if record.reachability else ()
    if named or not path or any(FINDER not in judged["from"] for judged in record.places):
        return str(named)
    return str(path[-1].get("name") or "")


def _row(issue_id: str, lanes: Iterable[str], rating: Rating, basis: str, why: str, weaknesses: Iterable[str],
         record: IssueRecord | None, titles: Mapping[str, str], shown: Mapping[str, ShownPlaces]) -> dict[str, Any]:
    if record and places_damage(record):
        record = replace(record, places=())
    place: Mapping[str, Any] = next(iter(record.locations), {}) if record else {}
    # An issue that went on is shown where it was judged. Any other one stays where it was reported.
    if record and record.goes_on and record.places:
        place = next((each.location for each in (shown.get(issue_id) or places_to_show(record)).places), place)
    return {
        "issue_id": issue_id, "lanes": list(lanes), "tools": list(record.tools) if record else [],
        "severity": rating.text, "basis": basis if rating.rated else "", "model": rating.model,
        "lines": [_text(line) for line in rating.lines[:LINES]], "more_lines": max(0, len(rating.lines) - LINES),
        "location": _text(place["path"] + (f":{place['start_line']}" if place.get("start_line") else ""))
        if place.get("path") else "",
        "function": _text(_function(record, place) if record else ""),
        "weaknesses": [f"{cwe} ({titles[cwe]})" if cwe in titles else cwe for cwe in weaknesses], "why": _text(why)}


def _owasp(source: Any) -> dict[str, Any]:
    """How many control checks have a result. A check is one control for one component.

    Without a result the statement says so, because an empty list looks like a pass.
    """
    unknown = " Whether the target meets the OWASP controls is unknown."
    try:
        files = artifact_files(source, OWASP_DOCUMENTS)
    except FileNotFoundError:
        files = {}
    path = files.get("control-results.json")
    if path is None:
        return {"assessed": 0, "applicable": None, "numbers": {}, "statement":
                "No OWASP control was assessed: this run has no published control assessment." + unknown}
    found: Counter[str] = Counter()
    controls, components = set[str](), set[str]()
    for row in read_document(path, ("results",)).get("results") or ():
        controls.add(str(row["control_identity"]))
        components.add(str(row["component_id"]))
        found[_control_result(row)] += 1
    met, not_met = found["satisfied"], found["not_satisfied"]
    assessed, applicable = met + not_met, met + not_met + found["cannot_verify"] + found["not_dispatched"]
    if assessed:
        statement = (f"{assessed:,} of {applicable:,} applicable OWASP checks have a result: {met:,} met, "
                     f"{not_met:,} not met.") + (
                         " Whether the target meets the others is unknown." if assessed < applicable else "")
    else:
        statement = "No OWASP control was assessed in this run." + (
            f" {applicable:,} checks apply to the target, and none of them has a result." if applicable else
            " No check was found to apply to the target.") + unknown
    if (result := files.get("owasp-workbench-result.json")) is not None:
        statement += _never_asked(read_document(result, ("telemetry", "non_dispatch_dispositions")).get("coverage") or {})
    return {"assessed": assessed, "applicable": applicable, "statement": statement, "numbers": {
        "Controls": len(controls), "Components": len(components), "Checks (one control for one component)": found.total(),
        "Applicable": applicable, "– met": met, "– not met": not_met,
        "– no result, never given to an assessor": found["not_dispatched"],
        "– no result, the assessor couldn't decide": found["cannot_verify"],
        "Not applicable": found["not_applicable"], "Applicability not determined": found["undetermined"]}}


def _never_asked(coverage: Mapping[str, Any]) -> str:
    """What the counted checks don't show: source and message handlers that no question was asked about."""
    unread, handlers = coverage.get("source_not_read") or {}, coverage.get("message_handlers") or {}
    limits = sum((coverage.get("questions_beyond_limit") or {}).values()) + sum(
        coverage.get(name) or 0 for name in ("questions_in_batches_not_run", "questions_left_out_by_control_choice"))
    parts = [f"{count:,} {what}" for count, what in (
        (unread.get("blocks") or 0, f"code blocks ({unread.get('lines') or 0:,} lines) that could not be read"),
        (len(handlers.get("not_checked") or ()), "handlers of remote messages without a question"),
        (handlers.get("messages_without_a_known_handler") or 0, "messages whose handler is not known"),
        (limits, "questions left out by the settings of the run")) if count]
    return f" Not checked: {'; '.join(parts)}." if parts else ""


def _control_result(row: Mapping[str, Any]) -> str:
    if row["applicability"] == "not_applicable":
        return "not_applicable"
    if row["applicability"] not in ("applicable", "conditional"):
        return "undetermined"
    if row["control_status"] in ("satisfied", "not_satisfied") and row["assessment_mode"] == "assessment":
        return str(row["control_status"])
    return "not_dispatched" if row["execution_completion"] == "not_dispatched" else "cannot_verify"


def certified_places(run_root: Path, gate: Mapping[str, Any]) -> dict[str, ShownPlaces]:
    """By claim, the places to show that the gate certified. Empty if the review recorded none."""
    return {str(row["claim_id"]): ShownPlaces.from_view(row) for row in (certified_scope(run_root, gate) or {}).get("places", ())}


def certified_scope(run_root: Path, gate: Mapping[str, Any]) -> Mapping[str, Any] | None:
    """The view that the gate certified; None for a gate decision from before there was one."""
    root = f"jobs/{REVIEW_SCOPE.job}/"
    for row in gate.get("bindings") or ():
        path = str(row.get("path")) if isinstance(row, Mapping) else ""
        if path.startswith(root) and f"/out/{REVIEW_SCOPE.name}/" in path:
            document = read_bound_json(Path(run_root), {"path": path, "sha256": str(row.get("sha256"))})
            if document.get("schema") != SCHEMA or document.get("run_id") != Path(run_root).name:
                raise IntegrityError("the certified review scope belongs to another run or format")
            return document
    return None
