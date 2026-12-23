"""What the reports say about a run whose Lean jobs judged no finding."""
from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from appsec_review.reporting.lean_marks import LeanReportError
from appsec_review.reporting.linked_page import render_markdown
from appsec_review.reporting.suite.lean_nothing_judged import (
    NO_VERDICT,
    Cause,
    NothingJudged,
    Supplied,
    group,
)

from .published import full_run, intake, small_run

EARLIER = "This run continues an earlier one and saved no decision. The next run can still start from the earlier saved run."


def test_the_page_names_the_reason_and_every_finding() -> None:
    run = full_run()
    found = NothingJudged((Cause("Clang ran out of memory.", ("packet",)),), Supplied.from_intake(intake(run, {})))
    text = render_markdown(found.page("../intake.json"))
    assert "- No model for `packet`: Clang ran out of memory." in text
    assert "## Findings without a decision (7)" in text and "](../intake.json)" in text
    for row in run.saved.claims.claims:
        assert text.count(f"| `{row.claim_id}` | `{row.source_finding_id}` |") == 1
        assert not row.locations or f"`{row.locations[0].path}:" in text
    assert found.notice() == ("The Lean jobs were on, but they judged no finding. They were given 7 findings.",
                              "Reason: No model for packet: Clang ran out of memory.", NO_VERDICT, EARLIER)
    assert all(line in text for line in (NO_VERDICT, EARLIER))


def test_only_a_run_that_continues_another_mentions_an_earlier_one() -> None:
    supplied = Supplied.from_intake(intake(small_run(), {}))
    assert EARLIER in NothingJudged((), replace(supplied, continues=True)).notice()
    assert not [line for line in NothingJudged((), supplied).notice() if "earlier" in line]


@pytest.mark.parametrize(("change", "message"), [
    (lambda record: record["claims"].pop(), "had 2 records, the report accounts for 1"),
    (lambda record: record["claims"].append({**record["claims"][0], "source_id": "other"}), "unknown source other")])
def test_a_finding_that_is_not_accounted_for_stops_the_report(change: Any, message: str) -> None:
    record = intake(small_run(), {})
    change(record)
    with pytest.raises(LeanReportError, match=message):
        Supplied.from_intake(record)


def test_contracts_with_the_same_reason_are_named_together() -> None:
    causes = group([("a", "No build."), ("b", "Clang failed."), ("c", "No build."), (None, "Not readable.")])
    assert causes == (Cause("No build.", ("a", "c")), Cause("Clang failed.", ("b",)), Cause("Not readable."))


def test_the_main_reports_stay_short_and_say_what_they_leave_out() -> None:
    many = Cause("x" * 5000, tuple(f"c{at}" for at in range(8)))
    lines = NothingJudged((many, *(Cause(f"Reason {at}.") for at in range(4))), None).notice()
    assert max(map(len, lines)) < 450 and "xx (shortened)" in lines[1]
    assert "No model for c0, c1, c2, c3, c4 and 3 more contracts: " in lines[1]
    assert "There are 2 more reasons." in lines
    assert "x" * 5000 in render_markdown(NothingJudged((many,), None).page(None))
