"""Deterministic report rendering for a finished review run.

``load_document`` reads a run directory (read-only) into a renderer-neutral :class:`Document`;
``render_latex`` fills the LaTeX template and ``render_html`` writes one self-contained HTML page.
Streamlined visual executive candidates (Candidate A, Candidate B, Candidate C) are built from
``final-report.json`` via :func:`build_executive_candidate_document` and
:func:`render_executive_candidates`. All renderers are pure functions of the run's artifacts:
the same run gives byte-identical output, with no clock, locale, network or randomness. The PDF
itself is produced by the ``tool-report-latex`` image (``scripts/render-report.sh`` and
``scripts/render-report.ps1``).
"""
from .detailed_finding_report import (
    build_detailed_finding_report,
    render_detailed_html,
    render_detailed_latex,
    render_detailed_markdown,
    write_defect_diagram_files,
)
from .executive_candidates import (
    CANDIDATE_IDS,
    CANDIDATE_LABELS,
    CANDIDATE_SUBTITLES,
    CANDIDATE_TITLES,
    RenderedExecutiveCandidate,
    ReportDocument,
    build_executive_candidate_document,
    normalize_candidate_id,
    render_executive_candidate_html,
    render_executive_candidate_latex,
    render_executive_candidate_markdown,
    render_executive_candidates,
)
from .findings_summary import (
    SUMMARY_FILENAME,
    build_findings_summary,
    load_run_findings_context,
    render_findings_summary_markdown,
    render_run_findings_summary,
)
from .html import render_html
from .latex import render_latex
from .loader import Selection, load_document
from .model import Document
from .threat_model_report import (
    BuiltThreatModelReport,
    ISSUE_TABLE_HEADERS,
    PieceReportView,
    build_threat_model_report,
    render_threat_model_html,
    render_threat_model_latex,
    render_threat_model_markdown,
    write_threat_model_diagram_files,
)
from .tokens import Limits

__all__ = [
    "BuiltThreatModelReport",
    "CANDIDATE_IDS",
    "CANDIDATE_LABELS",
    "CANDIDATE_SUBTITLES",
    "CANDIDATE_TITLES",
    "Document",
    "ISSUE_TABLE_HEADERS",
    "Limits",
    "PieceReportView",
    "RenderedExecutiveCandidate",
    "ReportDocument",
    "SUMMARY_FILENAME",
    "Selection",
    "build_detailed_finding_report",
    "build_executive_candidate_document",
    "build_findings_summary",
    "build_threat_model_report",
    "load_document",
    "load_run_findings_context",
    "normalize_candidate_id",
    "render_executive_candidate_html",
    "render_executive_candidate_latex",
    "render_executive_candidate_markdown",
    "render_detailed_html",
    "render_detailed_latex",
    "render_detailed_markdown",
    "render_executive_candidates",
    "render_findings_summary_markdown",
    "render_html",
    "render_latex",
    "render_run_findings_summary",
    "render_threat_model_html",
    "render_threat_model_latex",
    "render_threat_model_markdown",
    "write_defect_diagram_files",
    "write_threat_model_diagram_files",
]
