"""What the report and the run metrics make of the verdicts."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from appsec_review.inference import ProviderError
from appsec_review.jobs.job_final_report_publication.render import _source_only_lines
from appsec_review.jobs.source_only_view import certified_summary, published_summary_ref
from appsec_review.observability.source_only_judgment import source_only_judgment_metrics
from appsec_review.reporting.executive_report import _source_only_box
from appsec_review.reporting.model import Box, Fields, Table
from appsec_review.reporting.telemetry import TelemetryInputs
from appsec_review.reporting.telemetry.overview import overview_sections
from appsec_review.reporting.tokens import BoxKind
from appsec_review.runtime.artifacts import unseal_tree

from .support import EVENTS, LEDGER_SUM, Runs, Script, claim, final, moved, proposed, read, retrieve

SWITCHED_ON = {"jobs": {"job_source_only_judgment": {"settings": {"enabled": True}}}}
OPEN = claim("claim-open", "A third | finding with `markup`.")


@pytest.fixture(autouse=True)
def _unseal(tmp_path: Path):
    yield
    unseal_tree(tmp_path)


@pytest.fixture
def judged(tmp_path: Path) -> Runs:
    """One finding on which the verdicts differ, one on which they agree and one without a verdict."""
    runs = Runs(tmp_path).source().review((*EVENTS, proposed(OPEN), moved("claim-open", "supported")))
    runs.judge(Script({
        "parcel_store": [retrieve(read()), final()],
        "total()": [retrieve(read("src/ledger.py", 1, 2)), final(
            places=[{"path": "src/ledger.py", "start_line": 1, "end_line": 2, "why": "no tenants"}],
            reason="Nothing here belongs to a tenant.")],
        "A third": [retrieve(read()), ProviderError("blocked by the content policy", code="content_filter")],
    }))
    return runs


def shown(runs: Runs, configuration: Any = SWITCHED_ON) -> Any:
    reference = published_summary_ref(runs.root)
    return certified_summary(runs.root, {"bindings": [reference] if reference else []}, configuration)


def overview(section: Any) -> list[Box]:
    inputs = TelemetryInputs(
        run_id="2026-11-02-0001", summary={} if section is None else {"source_only_judgment": section},
        summary_source="summary.json", summary_sha256=None, events=(), events_sha256=None, torn_tail=False,
        run_started_at=None, run_ended_at=None, completion_status="UNKNOWN", source_date_epoch=0, jobs=(),
        named_gaps=())
    return [block for block in overview_sections(inputs)
            if isinstance(block, Box) and block.title == "Judgment from the source code alone"]


def test_both_verdicts_are_shown_and_differences_come_first(judged: Runs) -> None:
    document = shown(judged)
    lines = [line for line in _source_only_lines(document) if line.startswith("|")][2:]
    assert [line.split(" | ")[1:4] for line in lines] == [
        ["claim-parcel", "supported", "not real"], ["claim-ledger-sum", "contradicted", "not real"],
        ["claim-open", "supported", "no verdict"]]
    assert lines[0].startswith("| **differs** |") and not any("differs" in line for line in lines[1:])
    assert "The only caller checks the length first." in lines[0] and "the model refused" in lines[2]
    assert "third \\| finding with \\`markup\\`" in lines[2]

    box = _source_only_box(document)
    (table,) = (item for item in box.items if isinstance(item, Table))
    assert [[cell.text for cell in row][:4] for row in table.rows] == [
        ["differs", "claim-parcel", "supported", "not real"], ["", "claim-ledger-sum", "contradicted", "not real"],
        ["", "claim-open", "supported", "no verdict"]]
    assert box.kind is BoxKind.GAP


def test_the_metrics_count_agreement_differences_and_gaps(judged: Runs) -> None:
    section = source_only_judgment_metrics(judged.root)
    assert section["available"] and section["status"] == "degraded" and not section["integrity_gap_codes"]
    assert section["counts"] == {"findings": 3, "judged": 2, "gaps": 1, "real": 0, "not_real": 2, "cannot_tell": 0,
                                 "agree": 1, "differ": 1, "not_comparable": 0}
    assert section["agreement_ratio"] == 0.5 and section["gap_codes"] == {"refusal": 1}
    (box,) = overview(json.loads(json.dumps(section)))
    fields = {row.label: row.value for item in box.items if isinstance(item, Fields) for row in item.rows}
    assert (fields["Same as the review"], fields["Different from the review"], fields["Same, of those compared"],
            fields["Why without a verdict"]) == ("1", "1", "50.0%", "refusal: 1")


def test_missing_verdicts_are_a_gap_and_never_zero(tmp_path: Path) -> None:
    runs = Runs(tmp_path)
    document = shown(runs)
    assert "- gap: this run has no published verdicts from the source code alone" in _source_only_lines(document)
    assert _source_only_box(document).kind is BoxKind.GAP
    section = source_only_judgment_metrics(runs.root)
    assert section["available"] is False and section["integrity_gap_codes"] == ["summary_unavailable"]
    assert set(section["counts"].values()) == {None} and section["agreement_ratio"] is None
    assert overview(section)[0].kind is BoxKind.GAP


def test_a_run_without_the_job_shows_nothing(tmp_path: Path) -> None:
    assert shown(Runs(tmp_path), {"jobs": {}}) is None
    assert _source_only_lines(None) == [] and overview(None) == []


def test_a_changed_summary_is_not_shown(judged: Runs) -> None:
    reference = {**published_summary_ref(judged.root), "sha256": "0" * 64}
    document = certified_summary(judged.root, {"bindings": [reference]}, SWITCHED_ON)
    assert document["status"] == "unavailable" and document["findings"] == []


def test_switched_off_is_said_in_one_line(tmp_path: Path) -> None:
    runs = Runs(tmp_path, enabled=False).source().review((proposed(LEDGER_SUM), moved("claim-ledger-sum", "supported")))
    runs.judge(Script({}))
    assert "- status: switched off for this run" in _source_only_lines(shown(runs))
    assert not any(line.startswith("|") for line in _source_only_lines(shown(runs)))
    assert overview(source_only_judgment_metrics(runs.root))[0].kind is BoxKind.RESULT
