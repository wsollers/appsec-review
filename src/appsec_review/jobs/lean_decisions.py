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
from typing import Any, ClassVar

import appsec_review
from appsec_review.interchange import ProducerStatus
from appsec_review.lean.determination.claims import ClaimSet
from appsec_review.reporting.lean_marks import (
    NOTICE,
    PAGE_HTML,
    PAGE_MARKDOWN,
    LeanMarks,
    LeanReportError,
    marked_view,
)
from appsec_review.reporting.linked_page import Block, render_html, render_markdown
from appsec_review.reporting.suite.lean_determination import LeanDecisions, make_marks, words
from appsec_review.reporting.suite.lean_determination_pages import TITLE, Places, decision_page
from appsec_review.reporting.suite.lean_determination_times import job_times
from appsec_review.reporting.suite.lean_nothing_judged import Cause, NothingJudged, Supplied, group
from appsec_review.reporting.suite.library_advisories import LibraryAdvisories
from appsec_review.review.models import ClaimState
from appsec_review.runtime.artifacts import Artifact, ResolvedInput, completed_instances
from appsec_review.runtime.job import JobContext
from appsec_review.storage import atomic_bytes
from appsec_review.storage.atomic import canonical_json_sha256, platform_file_sha256

from .artifacts import (
    DEPENDENCY_HANDOFF,
    LEAN_CLAIM_INTAKE,
    LEAN_ROUND_BUNDLE,
    LEAN_RUN_RECORD,
    NATIVE_ADVISORY_LOOKUP,
)
from .bound_artifacts import read_bound
from .job_lean_claim_intake.job import RUN_SOURCE_ID
from .job_lean_determination.reading import published_documents
from .job_lean_round_record.records import NO_MODEL, published_run, round_folder

INPUTS = (LEAN_RUN_RECORD, LEAN_ROUND_BUNDLE, LEAN_CLAIM_INTAKE)
_FAILED_TWICE = " degraded to COMPLETED_WITH_GAPS after retry fault: "  # how the runtime words it
PAGE_INPUTS = (*INPUTS, DEPENDENCY_HANDOFF, NATIVE_ADVISORY_LOOKUP)
# What the final report counts as an explicit negative. A claim without enough evidence was not rejected.
REJECTED = frozenset({ClaimState.CONTRADICTED, ClaimState.NOT_REACHABLE,
                      ClaimState.NOT_EXPLOITABLE_IN_OBSERVED_CONFIGURATION})

# The code that says how a report shows a decision. The Lean code that it uses is not here: it is in the key of a
# Lean job that both report jobs read, and they repeat after that job.
SHOWN_BY = ("jobs/lean_decisions.py", "reporting/lean_marks.py", "reporting/linked_page.py",
            "reporting/suite/lean_determination*.py", "reporting/suite/lean_nothing_judged.py",
            "reporting/suite/library_advisories.py")


def shown_by(repository_root: Path) -> dict[str, str]:
    """The files of ``SHOWN_BY`` with their digests."""
    package = Path(repository_root) / "src" / "appsec_review"
    if not (package / "jobs" / "lean_decisions.py").is_file():
        package = Path(appsec_review.__file__).parent
    return {path.relative_to(package).as_posix(): platform_file_sha256(path)
            for pattern in SHOWN_BY for path in sorted(package.glob(pattern))}


def decisions_shown_identity(_target: Path | None, run_root: Path, repository_root: Path) -> str | None:
    """The input identity of both report jobs, so that a resumed run shows no decision the way older code did.

    A run without a result of the Lean jobs has none: its reports show no decision, and they stay as they are.
    """
    if not any(completed_instances(run_root, row.job) for row in (LEAN_RUN_RECORD, LEAN_CLAIM_INTAKE)):
        return None
    return canonical_json_sha256({"shown_by": shown_by(repository_root)})


@dataclass(frozen=True, slots=True)
class PublishedDecisions:
    decisions: LeanDecisions
    marks: LeanMarks
    event: ClassVar[str] = "LEAN_DECISIONS_REPORTED"

    @property
    def shown(self) -> dict[str, Any]:
        """What the report keeps of this for ``with_decisions``."""
        return {"marks": self.marks.as_json()}

    @property
    def measures(self) -> dict[str, Any]:
        return {"findings": len(self.decisions.findings),
                "outcomes": {key.value: count for key, count in sorted(self.decisions.outcomes.items())},
                "undecided_reasons": {key.value: count for key, count in self.decisions.reasons},
                "complete": self.decisions.record.complete, "move_refuted_findings": self.marks.move_refuted}

    def page(self, context: JobContext, folder: Path) -> tuple[Block, ...]:
        rounds = context.inputs(LEAN_ROUND_BUNDLE)
        beside = _from(folder, rounds[0], context) if rounds else None
        return decision_page(self.decisions, Places(
            _from(folder, context.inputs(LEAN_RUN_RECORD)[0], context),
            {row.contract.id: f"{beside}/{round_folder(row.contract.id)}" for row in self.decisions.record.rounds}
            if beside else {}),
            LibraryAdvisories(_context(context, DEPENDENCY_HANDOFF), _context(context, NATIVE_ADVISORY_LOOKUP)),
            job_times(context.run_root, (*(row.job_id for row in self.decisions.record.jobs), LEAN_RUN_RECORD.job)))


@dataclass(frozen=True, slots=True)
class NoDecisions:
    """The Lean jobs were on and no decision was saved."""

    found: NothingJudged
    event: ClassVar[str] = "LEAN_DECISIONS_MISSING"

    @property
    def shown(self) -> dict[str, Any]:
        return {"notice": list(self.found.notice())}

    @property
    def measures(self) -> dict[str, Any]:
        return {"findings": self.found.supplied.count if self.found.supplied else None,
                "reasons": [row.short for row in self.found.causes]}

    def page(self, context: JobContext, folder: Path) -> tuple[Block, ...]:
        return self.found.page(_from(folder, context.inputs(LEAN_CLAIM_INTAKE)[0], context)
                               if self.found.supplied else None)


def read_decisions(context: JobContext, *, move_refuted: bool) -> PublishedDecisions | NoDecisions | None:
    """The decisions of this run or why it has none. Nothing at all if the Lean jobs were off."""
    if LEAN_RUN_RECORD not in context.consumes:
        return None
    if (published := published_run(context)) is None:
        return _no_decisions(context)
    run, bundles = published
    decisions = LeanDecisions.of(run, bundles)
    found = published_documents(context, LEAN_CLAIM_INTAKE)
    if len(found) != 1:
        raise LeanReportError(f"this run has {len(found)} records of how its findings were read")
    claims_of, left_out, rejected = _findings_of_review(found[0], run.claims)
    return PublishedDecisions(decisions, make_marks(decisions, claims_of, left_out, move_refuted, rejected))


def _findings_of_review(intake: Mapping[str, Any], claims: ClaimSet,
                        ) -> tuple[dict[str, list[str]], dict[str, str], set[str]]:
    """Which claims each finding of the review itself became, why the others became none, and which
    findings the review rejected.

    A claim that continues an earlier one keeps the finding ID and the state of the earlier run. Only the
    intake record has those of this run.
    """
    if intake["claim_set"]["sha256"] != claims.identity_sha256:
        raise LeanReportError("the findings were read again after the Lean run was saved")
    claims_of: defaultdict[str, list[str]] = defaultdict(list)
    rejected = set()
    for row in intake["claims"]:
        if row["source_id"] == RUN_SOURCE_ID and row["reported"] is not None:
            finding = row["reported"]["source_finding_id"]
            claims_of[finding].append(row["claim_id"])
            if row["reported"]["upstream_state"] in REJECTED:
                rejected.add(finding)
    return dict(claims_of), {row.source_finding_id: words(row.reason) for row in claims.excluded
                             if row.source_id == RUN_SOURCE_ID}, rejected


def _no_decisions(context: JobContext) -> NoDecisions | None:
    ended = {row["terminal_status"] for row in context.upstream_statuses(LEAN_RUN_RECORD.job).values()}
    read = bool(context.upstream_statuses(LEAN_CLAIM_INTAKE.job) and context.inputs(LEAN_CLAIM_INTAKE))
    if not ended and not read:
        return None
    intake = published_documents(context, LEAN_CLAIM_INTAKE) if read else ()
    failed = (_failed_intake(context),) if read and not intake else ()
    causes = group([_reason(gap.scope_id, gap.reason, context)
                    for _, gap in context.iter_upstream_gaps(LEAN_RUN_RECORD.job)])
    if ProducerStatus.NOT_APPLICABLE in ended:
        causes = (Cause("No component contract is for this target, so there was nothing to make a model of."),)
    elif not ended:
        causes = (Cause(f"{LEAN_RUN_RECORD.job} did not run or did not finish, so no decision was saved."),)
    elif not causes and not failed:
        raise LeanReportError(f"{LEAN_RUN_RECORD.job} finished without a run record and does not say why")
    return NoDecisions(NothingJudged((*failed, *causes), Supplied.from_intake(intake[0]) if intake else None))


def _failed_intake(context: JobContext) -> Cause:
    """The runtime lets a run go on after a job failed twice, with a placeholder for each of its records."""
    said = dict.fromkeys(_reason(None, gap.reason, context)[1]
                         for _, gap in context.iter_upstream_gaps(LEAN_CLAIM_INTAKE.job))
    return Cause(" ".join(("There is no record of the findings that Lean was given.", *said)))


def _reason(contract: str | None, reason: str, context: JobContext) -> tuple[str | None, str]:
    """The contract that a gap is about and its reason, without where on this machine the run lies."""
    for folder in (context.run_root, context.repository_root):
        reason = reason.replace(f"{folder}/", "").replace(f"{Path(folder).resolve()}/", "")
    text = reason.removeprefix(f"{contract}{NO_MODEL}")
    contract = contract if text != reason else None
    unit, twice, messages = text.partition(_FAILED_TWICE)
    return contract, f"{unit.partition('.')[0]} failed twice: {messages}" if twice else text


def write_page(context: JobContext, found: PublishedDecisions | NoDecisions, folder: Path) -> tuple[Path, Path]:
    """Write the page about the Lean run, as Markdown and as HTML."""
    page = found.page(context, folder)
    markdown, html = folder / PAGE_MARKDOWN, folder / PAGE_HTML
    atomic_bytes(markdown, render_markdown(page).encode())
    atomic_bytes(html, render_html(page, TITLE).encode())
    return markdown, html


def _context(context: JobContext, artifact: Artifact) -> Mapping[str, Any] | None:
    """A record that only adds to the page. Without it the page says what is not known, and nothing fails."""
    if artifact not in context.consumes:
        return None
    try:
        return next(iter(published_documents(context, artifact)), None)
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


def with_decisions(report: Mapping[str, Any], assembled: Mapping[str, Any], id_key: str, state_key: str,
                   lists: Sequence[str], fixed_lists: Sequence[str] = ()) -> Mapping[str, Any]:
    """The report as its readable forms show it. If the Lean jobs were off, it is the report itself."""
    lean = assembled.get("lean") or {}
    if "notice" in lean:
        return {**report, NOTICE: tuple(lean["notice"])}
    return marked_view(report, LeanMarks.from_json(lean["marks"]) if lean else None, id_key, state_key, lists,
                       fixed_lists)


def check_page(run_root: Path, assembled: Mapping[str, Any]) -> None:
    """Fails if a published page is missing or is no longer what this job wrote."""
    for ref in (assembled.get("lean") or {}).get("page", {}).values():
        read_bound(run_root, ref)
