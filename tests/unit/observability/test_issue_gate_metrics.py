"""The run metrics say, per step and source, what the filter before vetting let through and left out."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from appsec_review.config import VettingSettings
from appsec_review.observability.issue_gate import issue_gate_metrics
from appsec_review.reporting.model import Box, BoxKind, Fields, Para, Table
from appsec_review.reporting.telemetry import TelemetryInputs
from appsec_review.reporting.telemetry.overview import overview_sections
from appsec_review.review.issue_stream import Rating, Reachability, record_reachability_limits
from appsec_review.review.without_input import MISSING_FACT_KEPT
from tests.issue_stream_support import (
    FILE_NOT_BUILT, FILE_NOT_PARSED, KEPT, NOT_REACHABLE, USUALLY_CRITICAL, AcceptedReview, every_case, gate_record, lead_record,
)


def boxes(section: Any) -> list[Box]:
    inputs = TelemetryInputs(
        run_id="2026-11-02-0001", summary={"issue_gate": section}, summary_source="summary.json", summary_sha256=None,
        events=(), events_sha256=None, torn_tail=False, run_started_at=None, run_ended_at=None,
        completion_status="UNKNOWN", source_date_epoch=0, jobs=(), named_gaps=())
    return [block for block in overview_sections(inputs) if getattr(block, "title", "") == "Filter before vetting"]


def test_each_step_is_counted_for_the_leads_the_hunt_and_the_club(tmp_path: Path) -> None:
    review = every_case(tmp_path / "2026-11-02-0001")
    review.gate(lead_record("only_a_lead", rating=Rating("low", "low", basis="cvss")))
    (box,) = boxes(json.loads(json.dumps(issue_gate_metrics(review.publish()))))
    table = next(item for item in box.items if isinstance(item, Table))
    # leads, hunt, SAST together, club, each issue once
    assert {row[0].text.removeprefix("– "): tuple(int(cell.text) for cell in row[1:]) for row in table.rows} == {
        "Issues scored": (10, 0, 10, 3, 12),
        "severity not rated": (1, 0, 1, 0, 1),
        "severity from a CVSS score": (1, 0, 1, 0, 1),
        "not vetted: severity below the setting": (2, 0, 2, 0, 2),
        "Checked for reachability": (8, 0, 8, 3, 10),
        "reachable": (4, 0, 4, 3, 6),
        "reachable by model judgement": (1, 0, 1, 0, 1),
        "reachability unknown, went on": (0, 0, 0, 0, 0),
        "no input path found (model-judged)": (1, 0, 1, 0, 1),
        "held: no route found, not ruled out": (1, 0, 1, 0, 1),
        "– no route found, critical": (0, 0, 0, 0, 0),
        "– no route found, high": (1, 0, 1, 0, 1),
        "held: no route found, not ruled out (missing fact)": (1, 0, 1, 0, 1),
        "– missing fact, critical": (0, 0, 0, 0, 0),
        "– missing fact, high": (1, 0, 1, 0, 1),
        "Went on to vetting": (5, 0, 5, 3, 7),
        "rated below the setting, kept for its weakness type": (0, 0, 0, 0, 0)}


def test_issues_that_wait_for_a_parsed_or_built_file_have_rows_of_their_own(tmp_path: Path) -> None:
    review = AcceptedReview(tmp_path / "2026-11-02-0001")
    review.gate(gate_record("waits", reachability=FILE_NOT_PARSED), gate_record("waits too", lane="club", reachability=FILE_NOT_PARSED),
                gate_record("not built", lane="club", reachability=FILE_NOT_BUILT))
    (box,) = boxes(json.loads(json.dumps(issue_gate_metrics(review.publish()))))
    table = next(item for item in box.items if isinstance(item, Table))
    rows = {row[0].text.removeprefix("\u2013 "): tuple(int(cell.text) for cell in row[1:]) for row in table.rows}
    assert rows["held: route not checked, file not parsed"] == rows["\u2013 file not parsed, high"] == (1, 0, 1, 1, 2)
    assert rows["held: route not checked, file in no build"] == rows["\u2013 file in no build, high"] == (0, 0, 0, 1, 1)
    notes = [item.text for item in box.items if isinstance(item, Para)]
    assert notes[0] == "1 issue is held because its file is in no analysed build."
    assert notes[1].startswith("2 issues are held because tree-sitter")


def test_issues_that_go_on_without_a_fact_have_a_row_of_their_own(tmp_path: Path) -> None:
    kept = Reachability("unknown", reasons=(MISSING_FACT_KEPT,))
    review = AcceptedReview(tmp_path / "2026-11-02-0001")
    review.gate(gate_record("one", reachability=kept), *(gate_record(name, lane="club", reachability=kept) for name in ("two", "three")))
    (box,) = boxes(json.loads(json.dumps(issue_gate_metrics(review.publish()))))
    table = next(item for item in box.items if isinstance(item, Table))
    rows = {row[0].text.removeprefix("\u2013 "): tuple(int(cell.text) for cell in row[1:]) for row in table.rows}
    assert rows["a named fact is missing, kept for its weakness type"] == rows["Went on to vetting"] == (1, 0, 1, 2, 3)


def test_issues_that_nobody_could_score_have_rows_of_their_own(tmp_path: Path) -> None:
    review = AcceptedReview(tmp_path / "2026-11-02-0001")
    review.gate(lead_record("one", rating=Rating(reported="high")), lead_record("two", rating=Rating(reported="critical")),
                lead_record("three", rating=Rating()), gate_record("claim", lane="club", rating=Rating()))
    (box,) = boxes(json.loads(json.dumps(issue_gate_metrics(review.publish()))))
    table = next(item for item in box.items if isinstance(item, Table))
    rows = {row[0].text.replace("\u2013 ", ""): tuple(int(cell.text) for cell in row[1:]) for row in table.rows}
    assert rows["severity not rated"] == rows["held: not scored"] == (3, 0, 3, 1, 4)
    assert rows["not scored, critical by the tool"] == rows["not scored, high by the tool"] == (1, 0, 1, 0, 1)
    assert rows["Checked for reachability"] == rows["Went on to vetting"] == (0, 0, 0, 0, 0)
    details = {item.label: item.value for block in box.items if isinstance(block, Fields) for item in block.rows}
    assert details["\u2013 held, not scored"] == "3"


def test_a_review_that_takes_the_cores_answer_as_proof_has_no_held_issues(tmp_path: Path) -> None:
    proof = VettingSettings(not_reachable_is_proof=True)
    review = AcceptedReview(tmp_path / "2026-11-02-0001", proof)
    review.gate(gate_record("dead", reachability=NOT_REACHABLE, vetting=proof))
    metrics = json.loads(json.dumps(issue_gate_metrics(review.publish())))
    (box,) = boxes(metrics)
    table = next(item for item in box.items if isinstance(item, Table))
    titles = [row[0].text for row in table.rows]
    assert metrics["not_reachable_is_proof"] is True
    assert "– not reachable" in titles and not any("held" in title or "missing" in title for title in titles)


def test_a_review_whose_reachability_filters_nothing_says_so_first(tmp_path: Path) -> None:
    review = every_case(tmp_path / "2026-11-02-0001")
    record_reachability_limits(review.attempt, ["reachability filters nothing: no store"])
    (box,) = boxes(json.loads(json.dumps(issue_gate_metrics(review.publish()))))
    assert box.kind is BoxKind.GAP and box.items[0].text == "Reachability filters nothing: no store."


def test_usually_critical_types_have_their_own_numbers(tmp_path: Path) -> None:
    review = AcceptedReview(tmp_path / "2026-11-02-0001")
    review.gate(gate_record("kept", lane="hunt", rating=KEPT), gate_record("club", lane="club", rating=USUALLY_CRITICAL),
                *(lead_record(name, rating=USUALLY_CRITICAL) for name in ("one", "two")))
    (box,) = boxes(json.loads(json.dumps(issue_gate_metrics(review.publish()))))
    table = next(item for item in box.items if isinstance(item, Table))
    assert [cell.text for cell in table.rows[-1]] == [
        "– rated below the setting, kept for its weakness type", "0", "1", "1", "0", "1"]
    details = {item.label: item.value for block in box.items if isinstance(block, Fields) for item in block.rows}
    assert {name.rpartition(", ")[2]: value for name, value in details.items() if name.startswith("Not vetted")} == {
        "SAST leads": "CWE-787: 2", "Review club": "CWE-787: 1"}


def test_a_run_without_the_filter_has_no_numbers_and_no_zeros(tmp_path: Path) -> None:
    unfinished = issue_gate_metrics(tmp_path)
    before_the_filter = issue_gate_metrics(AcceptedReview(tmp_path / "2026-11-02-0001").publish())
    assert (unfinished["status"], before_the_filter["status"]) == ("review_not_published", "not_in_this_run")
    for section in (unfinished, before_the_filter):
        assert section["total"] is section["sast"] is section["lanes"] is None and not boxes(section)
