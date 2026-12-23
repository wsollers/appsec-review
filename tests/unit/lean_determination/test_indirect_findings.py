"""Findings in indirect words, written by an agent that did not know the word lists."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.mapping import templates_for
from appsec_review.lean.determination.render import NotRendered
from appsec_review.lean.determination.unmodeled import names_fault
from tests.unit.lean_determination.examples import Target, claim

ROWS: list[dict[str, Any]] = json.loads(
    Path(__file__).with_name("indirect_findings.json").read_text(encoding="utf-8"))["findings"]
STOPPED = [row for row in ROWS if row["first_run"].get("stopped_by")]
ANSWERED = [row for row in ROWS if row["first_run"].get("got_one")]


def about(row: dict[str, Any]) -> Claim:
    return claim(Target(), title=row["title"], statement=row["statement"], cwe=None, hint=None)


def test_first_run_is_the_published_one() -> None:
    """13 of 20 findings that no statement covers got one, and 12 of 20 others got none that fits."""
    outside, covered = ROWS[:20], ROWS[20:]
    assert (len(outside), len(STOPPED), sum(bool(row["first_run"]["statements"]) for row in outside)) == (20, 7, 13)
    assert (len(covered), len(ANSWERED)) == (20, 8)


@pytest.mark.parametrize("row", STOPPED, ids=lambda row: row["finding_id"])
def test_what_was_stopped_stays_stopped(row: dict[str, Any]) -> None:
    with pytest.raises(NotRendered) as error:
        templates_for(about(row))
    assert error.value.reason == row["first_run"]["stopped_by"]


@pytest.mark.parametrize("row", ANSWERED, ids=lambda row: row["finding_id"])
def test_what_got_a_statement_still_gets_one(row: dict[str, Any]) -> None:
    finding = about(row)
    offered = templates_for(finding)
    assert any(
        wanted["template"] in offered and (
            wanted["template"] != V.PropertyTemplate.NO_UNDEFINED_BEHAVIOR
            or names_fault(finding, (V.ModelErrorKind(wanted["chosen"]),)))
        for wanted in row["first_run"]["right_statements"])
