"""The Lean decisions of a run, as the two report jobs show them.

Both jobs read the saved run once, beside what the publication gate certified. A decision marks findings in
the Markdown, HTML and PDF reports. It is in no file that another job or a later run reads, because no agent
that works on a finding may see an earlier decision about it.
"""
from __future__ import annotations

import os
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from appsec_review.lean.determination.claims import ClaimSet
from appsec_review.reporting.lean_marks import (
    PAGE_HTML,
    PAGE_MARKDOWN,
    LeanMarks,
    LeanReportError,
    marked_view,
)
from appsec_review.reporting.linked_page import render_html, render_markdown
from appsec_review.reporting.suite.lean_determination import LeanDecisions, make_marks, words
from appsec_review.reporting.suite.lean_determination_pages import TITLE, Places, decision_page
from appsec_review.reporting.suite.library_advisories import LibraryAdvisories
from appsec_review.runtime.artifacts import Artifact, ResolvedInput
from appsec_review.runtime.job import JobContext
from appsec_review.storage import atomic_bytes

from .artifacts import (
    DEPENDENCY_HANDOFF,
    LEAN_CLAIM_INTAKE,
    LEAN_ROUND_BUNDLE,
    LEAN_RUN_RECORD,
    NATIVE_ADVISORY_LOOKUP,
)
from .bound_artifacts import read_bound
from .job_lean_claim_intake.job import RUN_SOURCE_ID
from .job_lean_round_record.records import published_run, round_folder

INPUTS = (LEAN_RUN_RECORD, LEAN_ROUND_BUNDLE, LEAN_CLAIM_INTAKE)
PAGE_INPUTS = (*INPUTS, DEPENDENCY_HANDOFF, NATIVE_ADVISORY_LOOKUP)


@dataclass(frozen=True, slots=True)
class PublishedDecisions:
    decisions: LeanDecisions
    marks: LeanMarks


def read_decisions(context: JobContext, *, move_refuted: bool) -> PublishedDecisions | None:
    """The decisions of this run, or nothing if the Lean jobs were off or had no contract for the target."""
    if LEAN_RUN_RECORD not in context.consumes or (published := published_run(context)) is None:
        return None
    run, bundles = published
    decisions = LeanDecisions.of(run, bundles)
    found = context.require_inputs(LEAN_CLAIM_INTAKE)
    if len(found) != 1:
        raise LeanReportError(f"this run has {len(found)} records of how its findings were read")
    claims_of, left_out = _findings_of_review(found[0].read_json(), run.claims)
    return PublishedDecisions(decisions, make_marks(decisions, claims_of, left_out, move_refuted))


def _findings_of_review(intake: Mapping[str, Any], claims: ClaimSet) -> tuple[dict[str, list[str]], dict[str, str]]:
    """Which claims each finding of the review itself became, and why the others became none.

    A claim that continues an earlier one keeps the finding ID of the earlier run. Only the intake record
    has the ID that this run's reports use.
    """
    if intake["claim_set"]["sha256"] != claims.identity_sha256:
        raise LeanReportError("the findings were read again after the Lean run was saved")
    claims_of: defaultdict[str, list[str]] = defaultdict(list)
    for row in intake["claims"]:
        if row["source_id"] == RUN_SOURCE_ID and row["reported"] is not None:
            claims_of[row["reported"]["source_finding_id"]].append(row["claim_id"])
    return dict(claims_of), {row.source_finding_id: words(row.reason) for row in claims.excluded
                             if row.source_id == RUN_SOURCE_ID}


def write_page(context: JobContext, decisions: LeanDecisions, folder: Path) -> tuple[Path, Path]:
    """Write the page with every decision in full, as Markdown and as HTML."""
    rounds = context.inputs(LEAN_ROUND_BUNDLE)
    beside = _from(folder, rounds[0], context) if rounds else None
    page = decision_page(decisions, Places(
        _from(folder, context.inputs(LEAN_RUN_RECORD)[0], context),
        {row.contract.id: f"{beside}/{round_folder(row.contract.id)}" for row in decisions.record.rounds}
        if beside else {}),
        LibraryAdvisories(_context(context, DEPENDENCY_HANDOFF), _context(context, NATIVE_ADVISORY_LOOKUP)))
    markdown, html = folder / PAGE_MARKDOWN, folder / PAGE_HTML
    atomic_bytes(markdown, render_markdown(page).encode())
    atomic_bytes(html, render_html(page, TITLE).encode())
    return markdown, html


def _context(context: JobContext, artifact: Artifact) -> Mapping[str, Any] | None:
    """A record that only adds to the page. Without it the page says what is not known, and nothing fails."""
    if artifact not in context.consumes:
        return None
    try:
        return context.read_first_json(artifact)
    except FileNotFoundError:
        return None


def _from(folder: Path, item: ResolvedInput, context: JobContext) -> str | None:
    """The input as a path from ``folder``, or nothing for a development input outside the run.

    It names the attempt itself, so a later attempt of the Lean jobs does not change where a link leads.
    """
    found = Path(item.path).resolve()
    if not found.is_relative_to(Path(context.run_root).resolve()):
        return None
    return Path(os.path.relpath(found, folder.resolve())).as_posix()


def with_decisions(report: Mapping[str, Any], assembled: Mapping[str, Any], id_key: str, lists: Sequence[str],
                   fixed_lists: Sequence[str] = ()) -> Mapping[str, Any]:
    """The report as its readable forms show it. Without Lean decisions it is the report itself."""
    lean = assembled.get("lean")
    return marked_view(report, LeanMarks.from_json(lean["marks"]) if lean else None, id_key, lists, fixed_lists)


def check_page(run_root: Path, assembled: Mapping[str, Any]) -> None:
    """Fails if a published page is missing or is no longer what this job wrote."""
    for ref in (assembled.get("lean") or {}).get("page", {}).values():
        read_bound(run_root, ref)
