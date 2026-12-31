"""The claims that every verifier confirmed and no machine check could judge, as each report lists them.

They stand directly after the confirmed issues. They are not issues: no count of confirmed issues has them.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from appsec_review.jobs.verifier_results_view import unchecked_facts, unchecked_left_out, unchecked_rows
from appsec_review.reporting.lean_marks import mark_fields, set_apart
from appsec_review.reporting.review_scope import RATING, rating_fields


def claim_facts(row: Mapping[str, Any], package: Mapping[str, Any] | None = None) -> list[tuple[str, str]]:
    """The facts of one claim, with a rating that isn't final from the report's finding, or else from the claim's row."""
    severity = row["severity"]
    before = None if severity["rating"] or severity["ceiling"] else severity.get("before_vetting")
    return [*unchecked_facts(row), *(rating_fields(package or {}) or rating_fields({RATING: before}))]


def listed_claims(report: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The rows of one final report: ``title`` and ``facts``. A claim that a Lean proof moved out of the main lists
    is not here; every other Lean decision and a severity that is not final are among the facts."""
    packages = [*report["verification_backlog"], *report["withheld"]]
    moved = {row["claim_id"] for row in set_apart(packages)}
    by_claim = {row["claim_id"]: row for row in packages}
    return [{"claim_id": row["claim_id"], "title": row["title"],
             "facts": [*claim_facts(row, package), *mark_fields(package)]}
            for row in unchecked_rows(report.get("verifier_results"), packages, moved)
            for package in (by_claim.get(row["claim_id"], {}),)]


def left_out_note(report: Mapping[str, Any], rows: list[dict[str, Any]]) -> str | None:
    return unchecked_left_out(report.get("verifier_results"), rows)


__all__ = ["claim_facts", "left_out_note", "listed_claims"]
