"""The model-facing view of a review package (``package-view/11``, review-protocol-v2.md section 4).

The view of a lead is ``package-view/12`` when it is asked to have callers; it differs in nothing else.

The stored package is hash-pinned and keeps every identity and every gap. A review cell is shown a *view* of
it, built at cell time and never stored as an identity: labelled sections (``L`` lead, ``S`` source, ``K`` sink,
``R`` range, ``G`` guard, ``F`` call site, ``P`` path, ``E`` entry point, ``M`` memory context, ``C``
corroborating finding, ``B`` build, ``T`` tag, ``X`` material gap, ``O`` other context) whose labels the
application assigns in a fixed order, so one package always yields the same labels.

* Source text is read through the accepted source index (``RetrievalCore.read_source_lines``: the entity must
  resolve, the file hash must equal the indexed hash). The function span is the lead's function; the type
  declarations are those of the types its signature and body mention, looked up in the accepted index; a type
  that cannot be located is a named gap, never silently absent. When the neighborhood is bounded by a dataflow
  path (``bound.kind == "dataflow_path"``) and carries a slice, only the slice's lines are shown, one ``slice``
  row per function, with ``...| n line(s) elided`` markers and per-line ``reasons``; the lead's line is always
  shown. A call-depth bound keeps the whole function extent. What the view does not show of the lead's own
  function is written to ``function_source.jsonl`` (counted under ``files``, reachable with ``expand``).
* After that come functions which the lead's function calls at or before the lead's line, the ones that set up what
  the line uses first (``review.setup_functions``), one ``called:`` row each, with the line of the call, what the
  function has to do with the lead's line and how the call was resolved. What is left out, cut or not resolved is a
  gap. ``max_view_setup_bytes`` bounds them for the whole package; 0 shows none.
* Last come the nearest callers of the lead's function with the source around each call (``review.view_callers``), one
  ``caller:`` row each; ``calls`` says which line calls it and how that is known. A gap counts what is left out, or
  says that no caller was found, which does not show that there is none. ``max_view_caller_bytes`` bounds them; 0, the
  default, shows none. They only use room that the rest leaves: of a view that is too large, callers are dropped
  first. Only the one short gap that says so can take the place of something else.
* A hunt package shows the source windows it is assigned (``scope.source_windows``, ``review.source_windows``), one
  ``unit`` row each. Together a unit's packages show every line of its program source.
* Coverage gaps that do not bear on the lead stay in the stored package and are written once to a
  hash-referenced ``gaps.jsonl`` (counted under ``files``); only gaps whose scope is the package, its function,
  build unit, file or sink are shown inline as ``X`` labels, what the package itself cut first and equal texts as
  one row with their number. Every stored gap is accounted: inline plus file.
* The view has a byte budget. Rows are dropped from the least valuable section first, a hunt's leads last, counted in
  ``omitted`` and named by a ``truncated`` ``X`` label. Every dropped row goes to ``omitted_rows.jsonl`` with its
  identity, as do the campaign functions, entry points and candidate trust boundaries a hunt partition has no room
  for; ``expand`` pages through the file.
* A hunt package references its unit's context once (``unit_context``, schema v7, T-5000) instead of embedding it.
  The view shows that reference (schema, hash, size and counts) under ``unit_context`` and writes the entries to
  the hash-referenced ``unit_context.jsonl`` (counted under ``files``, reachable with ``expand``) rather than
  rendering them as ``T`` and ``O`` rows. The identities stay citable: the label table knows every identity the
  resolved package names. A finding-lead package that had to leave context entries out references its complete
  list the same way: the entries its body embeds are rows, and ``unit_context.jsonl`` lists all of them.

Guard rows repeat what a ``guard_fact`` states (``review.fact_summary``); a view never says a guard is adequate.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from contextlib import closing
from dataclasses import dataclass, field, replace
import time
import hashlib
import inspect
import json
from pathlib import PurePosixPath
import re
from typing import Any

from appsec_review.debug_symbols.inlining import (
    MAX_COMPILED_DEBUG_BYTES,
    MAX_COMPILED_DEBUG_RECORDS,
    build_compiled_debug_layouts,
)
from appsec_review.graph.bounds import compiled_function_has_no_guard
from appsec_review.machine_faults import raise_machine_fault
from appsec_review.retrieval.short_rows import CONTEXT, line_bytes
from appsec_review.review.context_rows import OwnLines, list_context
from appsec_review.review.identity import sha256_hex
from appsec_review.review.models import IntegrityError
from appsec_review.review.labels import LabelTable
from appsec_review.review.artifact_context import (
    extract_scan_security_properties,
    format_hardening_flags,
    normalize_security_properties,
)
from appsec_review.review.neighborhood import function_extent, type_names
from appsec_review.review.packages import (
    CALLER_PRODUCER, GRAPH_MISSES, MAX_CONTROL_ASSESSMENT_TIER, MAX_INLINE_GAP, compact_control_assessment,
)
from appsec_review.review.schemas import VIEW_SCHEMA_FILE, validate as validate_schema
from appsec_review.review.scope import ScopeGap
from appsec_review.review.secret_redaction import redact_source_line, redact_source_text
from appsec_review.review.setup_functions import SetupFunctions
from appsec_review.review.slicing.contract import GAP_PATH_UNAVAILABLE, SLICE_PRODUCER
from appsec_review.review.slicing.spans import function_extents, macro_extent
from appsec_review.review.source_windows import (
    EVALUATOR_ROOTS, TARGET_GUIDANCE_RE, SourceWindow, merge_ranges, shown_bytes, shown_line, windows_of,
)
from appsec_review.review.threat_links import BOUNDARY_ROLE, MODEL_CHECK_ROLE, ThreatLinks, reduced_record
from appsec_review.review.tool_paths import GAP_PREFIX as TOOL_PATH_GAP_PREFIX, MAX_PATHS, MAX_STEPS, reduce_tool_path
from appsec_review.review.view_callers import ViewCallers

VIEW_SCHEMA = "appsec-review/review-package-view/1"
VIEW_RULE = "appsec-review/package-view/11"
CALLERS_VIEW_RULE = "appsec-review/package-view/12"     # a lead's view that is asked to have callers
GAP_VIEW_RULE = "appsec-review/package-gap-view/1"
# The gap that a full view keeps instead of what was to be said about callers.
CALLERS_NOT_SAID = "callers: none is shown; the view is full, so the reasons are left out"
PROTOCOL = "review-protocol/2"
MAX_INLINE_GAPS = 12
MAX_INLINE_CORROBORATION = 5
# Byte-budget tiers of a tool path: (lines around a step, or None for no code; paths; steps per path).
TOOL_PATH_TIERS: tuple[tuple[int | None, int, int], ...] = (
    (1, MAX_PATHS, MAX_STEPS), (0, MAX_PATHS, MAX_STEPS), (None, MAX_PATHS, MAX_STEPS), (None, MAX_PATHS, 6),
    (None, MAX_PATHS, 2), (None, 1, 2))
TOOL_PATH_NOTE = (
    "The analysis tool's own reported source-to-sink path. It is not matched to the code graph and is not a verified "
    "dataflow_path: check each step in the source. A step has no label; cite the lead label in cite_as.")
WINDOW_LINES = 12
MAX_MEMBER_WINDOWS = 4
MAX_TYPE_LINES = 30
SANITIZED_KEYS = frozenset({"package_id", "manifest_sha256", "input_fingerprint", "run_id"})
DECLARATION_KINDS = frozenset({"CXXRecordDecl", "RecordDecl", "EnumDecl", "TypedefDecl", "TypeAliasDecl",
                               "ClassTemplateDecl", "ClassDecl", "StructDecl"})
# Sections trimmed first when the view exceeds its byte budget. Source and sinks are never trimmed, nor is the lead of
# a finding-lead package; the scanner leads of a hunt package go last of all.
TRIM_ORDER = ("other", "tags", "model", "memory", "corroboration", "callees", "callers", "flows", "entries", "guards",
              "ranges")
UNIT_CONTEXT_FILE = "unit_context.jsonl"
FUNCTION_SOURCE_FILE = "function_source.jsonl"
OMITTED_ROWS_FILE = "omitted_rows.jsonl"
# What only the package records about a context entry; its other fields are on the line and in the index.
_RECORDED_ONLY_HERE = frozenset({"control_assessment", "document_navigation", "bounded_analysis"})
_ROW_LABEL_BYTES = len('"label": "F12345", ') + len(", ")
FUNCTION_SOURCE_LINES = 40
_FILE_ROWS = ("gaps.jsonl", "corroborating_findings.jsonl", UNIT_CONTEXT_FILE, FUNCTION_SOURCE_FILE, OMITTED_ROWS_FILE)
PEELF_DISSECTION_PRODUCER = "tool-exe-viewer:peelf_dissection/1"
PEELF_DISSECTION_ROLE = "peelf_dissection"
COMPILED_DEBUG_LAYOUT_ROLE = "compiled_debug_layout"
COMPILED_INLINE_FRAME_ROLE = "compiled_inline_frame"
CONTRACT_CHUNK_ROLE = "contract_chunk"
DFD_PEER_ROUTE_ROLE = "dfd_peer_route"
SCA_REACHABILITY_ROLE = "sca_reachability"
MAX_INLINE_SCA_REACHABILITY_BYTES = 4096
_BINARY_FUNCTION_PREFIX = "asr:binary_function:"
MAX_PEELF_DISSECTION_ROWS = 8
MAX_PEELF_SUMMARY_CHARS = 180
MAX_CONTRACT_REF_ROWS = 4
MAX_PEER_ROUTE_REF_ROWS = 3
MAX_CONTRACT_SUMMARY_CHARS = 240
_VIEW_API_ROUTE_RE = re.compile(
    r"""(?:https?://[^\s"'`/]+|(?<![A-Za-z0-9_.-]))(?P<route>/(?:api|v[1-9][0-9]*)/[A-Za-z0-9_./<>:{}-]+)"""
)
_NATIVE_SOURCE_SUFFIXES = frozenset({
    ".c", ".cc", ".cpp", ".cxx", ".c++", ".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp", ".tcc",
    ".s", ".asm", ".m", ".mm", ".rs", ".go",
})


@dataclass(frozen=True, slots=True)
class ViewLimits:
    max_bytes: int = 48 * 1024
    max_source_lines: int = 160
    max_type_declarations: int = 6
    max_setup_bytes: int = 0
    max_setup_lines: int = 80
    max_caller_bytes: int = 0
    max_caller_lines: int = 60
    max_callers: int = 6

    @classmethod
    def from_settings(cls, packages: Any) -> "ViewLimits":
        return cls(int(packages.max_view_bytes), int(packages.max_view_source_lines),
                   int(packages.max_view_type_declarations), int(packages.max_view_setup_bytes),
                   int(packages.max_view_setup_lines), int(packages.max_view_caller_bytes),
                   int(packages.max_view_caller_lines), int(packages.max_view_callers))


@dataclass(frozen=True, slots=True)
class PackageView:
    document: Mapping[str, Any]
    labels: Mapping[str, str]                            # label -> logical identity
    files: Mapping[str, tuple[Mapping[str, Any], ...]]   # file name -> rows (hash-referenced in ``files``)
    locator_paths: frozenset[str]                        # paths a path+line locator may name
    lead_refs: tuple[str, ...]                           # lead observation ids, in L order
    packaged_refs: frozenset[str]                        # every identity the stored package names
    texts: Mapping[str, str] = field(default_factory=dict)   # X label -> the material gap it names
    compiled_debug_layouts: tuple[Mapping[str, Any], ...] = ()
    lookup_gaps: tuple[str, ...] = ()                    # evidence lookups that failed; for the job, not the model
    own_lines: OwnLines = field(default_factory=dict)    # what the package is about: lists start with what is on it
    # How ``unit_context.jsonl`` is listed (review/context_rows.py): one line per entry or group, and what there is.
    context_lines: tuple[Mapping[str, Any], ...] = ()
    context_totals: Mapping[str, Any] = field(default_factory=dict)

    def table(self, extra_known: Iterable[str] = ()) -> LabelTable:
        return LabelTable(self.labels, known=(*self.packaged_refs, *extra_known), texts=self.texts)

    def with_extra(self, refs: Iterable[str], *, prefix: str = "A") -> tuple["PackageView", dict[str, str]]:
        """This view with ``prefix`` labels (``A`` by default: a claim\'s affected entities; ``J`` for the rows a
        judge is shown) for identities it has no label for. Returns every given identity\'s label."""
        labels = dict(self.labels)
        by_ref: dict[str, str] = {}
        for label, ref in labels.items():
            by_ref.setdefault(ref, label)
        added: dict[str, str] = {}
        count = sum(1 for label in labels if label.startswith(prefix))
        for ref in refs:
            if ref not in by_ref:
                count += 1
                labels[f"{prefix}{count}"] = ref
                by_ref[ref] = f"{prefix}{count}"
            added[ref] = by_ref[ref]
        return replace(
            self,
            labels=labels,
            packaged_refs=(self.packaged_refs if self.packaged_refs.issuperset(added)
                           else self.packaged_refs | frozenset(added)),
            compiled_debug_layouts=self.compiled_debug_layouts,
        ), added

    @property
    def view_sha256(self) -> str:
        return sha256_hex(dict(self.document))


def page_of_rows(files: Mapping[str, Sequence[Mapping[str, Any]]], name: str, offset: int,
                 max_bytes: int) -> dict[str, Any] | None:
    """The rows of a package file from ``offset`` that fit ``max_bytes``, at least one; None for an unknown file."""
    rows = files.get(name)
    if rows is None:
        return None
    end, used = offset, 0
    while end < len(rows):
        used += len(file_bytes(rows[end:end + 1])) + 1
        if used > max_bytes and end > offset:
            break
        end += 1
    return {"file": name, "offset": offset, "count": len(rows), "rows": list(rows[offset:end]),
            "next_offset": end if end < len(rows) else None}


def context_lines_of(view: Any, name: Any) -> Sequence[Mapping[str, Any]] | None:
    """The lines of the unit context, or the entries behind one of its group labels; None for anything else."""
    lines = getattr(view, "context_lines", ())
    if not lines or not isinstance(name, str):
        return None
    if name == UNIT_CONTEXT_FILE:
        return lines
    group = next((line for line in lines if "count" in line and line["label"] == name), None)
    return None if group is None else \
        view.files[UNIT_CONTEXT_FILE][group["start"]:group["start"] + group["count"]]


def is_context_group(view: Any, name: Any) -> bool:
    return name != UNIT_CONTEXT_FILE and context_lines_of(view, name) is not None


def context_page(view: Any, name: str, offset: int, max_bytes: int) -> dict[str, Any] | None:
    """The lines of such a list from ``offset`` that fit ``max_bytes`` as they are shown, at least one."""
    lines = context_lines_of(view, name)
    if lines is None:
        return None
    end, used = offset, 0
    while end < len(lines):
        used += line_bytes(lines[end], CONTEXT)
        if used > max_bytes and end > offset:
            break
        end += 1
    totals = view.context_totals if name == UNIT_CONTEXT_FILE else {"entries": len(lines)}
    return {"file": name, "offset": offset, "count": len(lines), "rows": list(lines[offset:end]),
            "next_offset": end if end < len(lines) else None,
            "totals": dict(totals) if not offset else {key: totals[key] for key in ("entries", "lines") if key in totals}}


def _failed_place(assessment: Mapping[str, Any] | None) -> Mapping[str, Any]:
    """The path and line a failed control was found at. Its index row has no location."""
    failure = (assessment or {}).get("failure") or {}
    return failure if failure.get("path") and failure.get("start_line") else {}


def _cites(evidence: Mapping[str, Any], place: Mapping[str, Any]) -> bool:
    locator = evidence.get("locator") or {}
    return bool(place) and locator.get("kind") == "source" and locator.get("path") == place["path"] and (
        locator["lines"][0] <= place["start_line"] <= locator["lines"][1])


def context_record(view: Any, ref: str) -> Mapping[str, Any] | None:
    """The package's own record of a context entry, if it says more than the index and the entry's line do."""
    rows = (getattr(view, "files", None) or {}).get(UNIT_CONTEXT_FILE, ())
    return next((row for row in rows if row["ref"] == ref and not _RECORDED_ONLY_HERE.isdisjoint(row)), None)


def own_lines_of(package: Mapping[str, Any], source: Iterable[Mapping[str, Any]],
                 leads: Iterable[Mapping[str, Any]]) -> dict[str, tuple[tuple[int, int], ...]]:
    """What a package is about, by file: the source it shows, its leads, the functions and entry points of its area."""
    ranges: dict[str, list[tuple[int, int]]] = {}
    for row in source:
        first, _, last = str(row["lines"]).partition("-")
        ranges.setdefault(str(row["path"]), []).append((int(first), int(last or first)))
    area = package.get("campaign_listing") or package.get("campaign_area") or {}
    for place in (*(lead["where"] for lead in leads), *area.get("functions", ()), *area.get("entry_points", ())):
        if place.get("path"):
            lines = ranges.setdefault(str(place["path"]), [])
            if place.get("line"):
                lines.append((int(place["line"]), int(place["line"])))
    return {path: tuple(merge_ranges(lines)) for path, lines in sorted(ranges.items())}


def file_bytes(rows: Sequence[Mapping[str, Any]]) -> bytes:
    return b"".join(json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8") + b"\n"
                    for row in rows)


def is_material_gap(gap: Mapping[str, Any], *, partition_key: str, unit_key: str | None, terms: Iterable[str]) -> bool:
    """Whether a stored coverage gap bears on this package (``package-gap-view/1``).

    Material: its scope is the package partition (or its unit), or its scope or reason names the package's
    paths, function, build unit, a lead or a sink. Everything else is run-wide or about other code.
    """
    scope = str(gap.get("scope", ""))
    if scope == partition_key or (unit_key and (scope == unit_key or scope.startswith(unit_key + "#"))):
        return True
    text = f"{scope} {gap.get('reason', '')}"
    return any(term in text for term in terms if term)


class _Builder:
    def __init__(self, package: Mapping[str, Any], core: Any, limits: ViewLimits, setup: SetupFunctions | None = None):
        self.package, self.core, self.limits, self.setup = package, core, limits, setup
        self.neighborhood: Mapping[str, Any] = package.get("neighborhood") or {}
        self._locations: dict[str, Mapping[str, Any] | None] = {}
        self._lines: dict[str, tuple[Mapping[str, Any] | None, str | None]] = {}
        self._names: dict[str, str | None] = {}
        self.lookup_gaps: list[str] = []
        self.function_source: list[dict[str, Any]] = []
        self.locator_paths: set[str] = set()
        self._rendered_source_rows: tuple[Mapping[str, Any], ...] = ()
        self._sca_cache: tuple[list[dict[str, Any]], dict[str, dict[str, Any]], list[tuple[str, str, int]], frozenset[str]] | None = None
        self._sca_unlisted_sites = 0
        self._artifact_sec_cache: tuple[dict[str, dict[str, Any]], list[str], list[dict[str, Any]]] | None = None
        # path -> (start, end) lines of ``secret`` leads: the literal there never reaches the model (secret-redaction/1)
        self.secret_lines: dict[str, list[tuple[int, int]]] = {}

    # -- reads through the accepted index -----------------------------------------------------------------
    def location(self, ref: str) -> Mapping[str, Any] | None:
        if ref not in self._locations:
            try:
                found = self.core.find(identity=ref, limit=1)["results"]
            except (ValueError, LookupError) as exc:
                raise_machine_fault(exc)
                found = []
            location = found[0].get("location") if found else None
            self._locations[ref] = location if isinstance(location, Mapping) else None
        return self._locations[ref]

    def name(self, ref: str) -> str | None:
        if ref not in self._names:
            try:
                found = self.core.find(identity=ref, limit=1)["results"]
            except (ValueError, LookupError) as exc:
                raise_machine_fault(exc)
                found = []
            self._names[ref] = str(found[0].get("name")) if found and found[0].get("name") else None
        return self._names[ref]

    def source(self, ref: str) -> tuple[Mapping[str, Any] | None, str | None]:
        if ref not in self._lines:
            try:
                self._lines[ref] = self.core.read_source_lines(identity=ref)
            except (ValueError, LookupError, OSError) as exc:
                raise_machine_fault(exc)
                self._lines[ref] = (None, f"source could not be read: {type(exc).__name__}")
        return self._lines[ref]

    # -- sections ------------------------------------------------------------------------------------------
    def leads(self) -> list[dict[str, Any]]:
        rows = []
        function = self.neighborhood.get("function") or {}
        # The first menu entry is the anchor lead (highest effective severity): the neighborhood's function is its own.
        # A member's line may lie in another function; it is shown with its source window, not named here.
        for number, lead in enumerate(self.package.get("lead_menu", ())):
            ref = str(lead["observation_id"])
            location = self.location(ref) or _failed_place(lead.get("control_assessment"))
            where = {"path": location.get("path"), "line": location.get("start_line"),
                     "function": function.get("name") if number == 0 else None}
            if location.get("path"):
                self.locator_paths.add(str(location["path"]))
                if lead.get("lead_family") == "secret":
                    self._hide_secret(location)
            row = {"ref": ref, "family": lead.get("lead_family"), "scanner": lead.get("scanner"),
                   "rule": lead.get("rule_id"), "severity": lead.get("reported_severity"),
                   "native_severity": lead.get("native_severity"), "message": lead.get("message"),
                   "cwe": list(lead.get("rule_cwe", ())), "where": where,
                   "location_exact": lead.get("location_exact"), "suppression": lead.get("suppression_status"),
                   "duplicate_of": lead.get("duplicate_of"),
                   "weaknesses": [{"cwe": item.get("cwe_id"), "name": item.get("name")}
                                  for item in lead.get("weaknesses", ())]}
            if lead.get("unlocated_disposition"):
                row.update({key: lead[key] for key in ("unlocated_disposition", "unlocated_detail") if key in lead})
            if "admission_reasons" in lead:
                row["admission"] = list(lead["admission_reasons"])
                row["advisory"] = lead.get("advisory_context")
            elif lead.get("advisory_summary") is not None:
                row["advisory"] = lead.get("advisory_summary")
            if lead.get("artifacts"):
                sec_by_art, _, _ = self.artifact_security_info()
                enriched_arts = []
                for art in lead["artifacts"]:
                    if isinstance(art, Mapping):
                        aid = str(art.get("identity") or "")
                        aprops = sec_by_art.get(aid)
                        if aprops and "security_properties" not in art:
                            enriched_arts.append({
                                **art,
                                "security_properties": dict(aprops),
                                "hardening": format_hardening_flags(aprops),
                            })
                        else:
                            enriched_arts.append(dict(art))
                    else:
                        enriched_arts.append(art)
                row["artifacts"] = enriched_arts
            if lead.get("lead_family") == "dependency_advisory":
                _, sca_by_lead, _, _ = self.sca_reachability_info()
                sca_summary = sca_by_lead.get(ref)
                if sca_summary is not None:
                    base_adv = dict(row["advisory"]) if isinstance(row.get("advisory"), Mapping) else {}
                    row["advisory"] = {**base_adv, "sca_reachability": sca_summary}
            if lead.get("control_assessment"):
                row["control_assessment"] = lead["control_assessment"]
            rows.append(row)
        return rows

    def _hide_secret(self, location: Mapping[str, Any]) -> None:
        if location.get("path") and location.get("start_line"):
            start = int(location["start_line"])
            self.secret_lines.setdefault(str(location["path"]), []).append(
                (start, max(start, int(location.get("end_line") or start))))

    def paged_leads(self) -> list[dict[str, Any]]:
        """The scanner leads at a hunt package's source that its menu has no room for."""
        listed = {str(lead["observation_id"]) for lead in self.package.get("lead_menu", ())}
        rows = []
        for lead in self.package.get("lead_listing", ()):
            if lead["observation_id"] in listed:
                continue
            path = lead.get("path")
            if path:
                self.locator_paths.add(str(path))
            if lead["lead_family"] == "secret":
                self._hide_secret(self.location(str(lead["observation_id"])) or {})
            rows.append({"section": "leads", "ref": lead["observation_id"], "family": lead["lead_family"],
                         "scanner": lead.get("scanner"), "rule": lead.get("rule_id"),
                         "severity": lead.get("reported_severity"), "message": lead.get("message"),
                         "cwe": list(lead.get("rule_cwe", ())), "where": {"path": path, "line": lead.get("line")},
                         **({"unlocated_disposition": lead["unlocated_disposition"]}
                            if "unlocated_disposition" in lead else {})})
        return rows

    def source_rows(self, leads: Sequence[Mapping[str, Any]]) -> tuple[list[dict[str, Any]], list[str]]:
        rows, gaps = self._build_source_rows(leads)
        self._rendered_source_rows = tuple(rows)
        return rows, gaps

    def _build_source_rows(self, leads: Sequence[Mapping[str, Any]]) -> tuple[list[dict[str, Any]], list[str]]:
        """The anchor lead's function span (or dataflow slice) and the declarations of the types it mentions, plus
        the gaps found.

        A clustered package (several leads of one defect site) renders its source from the anchor, the first
        menu entry: the member leads' lines join the slice as ``lead`` reasons, and a member whose line lies
        outside the shown span gets a ``member`` window of its own. Run 2026-11-16-0005 rendered no source at all
        for six of eight clustered packages and reported no gap; unavailable source is now a named local gap.
        """
        scope = self.package.get("scope") or {}
        if self.package.get("kind") == "hunt":
            if (windows := windows_of(scope)) is not None:
                return self.unit_source_rows(windows)
            if scope.get("operation"):
                return self.operation_source_rows(scope["operation"])
        if self.package.get("kind") != "finding_lead" or not leads:
            return [], []
        lead, members = leads[0], list(leads[1:])
        if lead.get("control_assessment"):
            return self.control_source_rows(lead["control_assessment"])
        if lead.get("family") == "dependency_advisory" and not lead["where"].get("path"):
            sca_src_rows, sca_gaps = self._dependency_sca_source_rows()
            if sca_src_rows:
                return sca_src_rows, sca_gaps
        if lead.get("artifacts") and not lead["where"].get("path"):
            return [], []
        gaps: list[str] = []
        function = self.neighborhood.get("function")
        located, reason = self.source(lead["ref"])
        if located is None:
            if lead.get("family") == "dependency_advisory":
                sca_src_rows, sca_gaps = self._dependency_sca_source_rows()
                if sca_src_rows:
                    return sca_src_rows, sca_gaps
            return [], [f"no source text for the lead: {reason}"]
        location, lines = located["location"], located["lines"]
        path, line = str(location["path"]), int(location["start_line"])
        member_lines = {int(item["where"]["line"]): str(item["ref"]) for item in members
                        if item["where"].get("path") == path and item["where"].get("line")}
        bound, record = self.neighborhood.get("bound") or {}, self.neighborhood.get("slice")
        if bound.get("kind") == "dataflow_path" and isinstance(record, Mapping) and record.get("functions"):
            rows, slice_gaps = self.slice_rows(str(lead["ref"]), location, lines, record, member_lines=member_lines)
            gaps.extend(slice_gaps)
            if rows:
                self.locator_paths.add(path)
                shown = [int(number) for row in rows if row["path"] == path for number in row["reasons"]]
                if shown:
                    rows.extend(self._type_rows(path, lines, min(shown), max(shown), rows[0]["ref"], gaps))
                if function and function.get("path") == path \
                        and function.get("file_sha256") in (None, location["file_sha256"]):
                    first, last, _open = self._extent(lines, function, path)
                    self._continue(function, path, location["file_sha256"], lines, first, last, shown, gaps)
                rows.extend(self.member_rows(members, path, shown, gaps))
                rows.extend(self._setup_rows(leads, rows, gaps))
                return rows, gaps

        if function and function.get("path") == path and function.get("file_sha256") not in (None, location["file_sha256"]):
            gaps.append("the function's file changed after package assembly; its extent is not shown")
            function = None
        if not function:
            around = [item for item in function_extents(lines, path) if item[0] <= line <= item[1]]
            if around:
                start, _end, name = min(around, key=lambda item: item[1] - item[0])
                macro = macro_extent(lines, line, path)
                if macro is not None:
                    start, name = macro.first, macro.name
                function = {"symbol": lead["ref"], "name": name, "path": path, "start_line": start}
                gaps.append("no graph symbol places the lead in a known function; " + (
                    "the function found around the lead line in the source text is shown" if macro is None else
                    f"the macro-style definition {name} is shown, found by text and therefore less certain"))
        if function and function.get("path") == path:
            first, last, truncated = self._extent(lines, function, path)
            ref, extent = str(function["symbol"]), f"{first}-{last}"
            if not first <= line <= last:
                first, last, truncated, shown = self._outside_function(lines, line, path)
                gaps.append(f"the lead's line {line} lies outside the {function['name']} extent {extent}; {shown}")
                ref = lead["ref"]
            else:
                if truncated:
                    gaps.append(f"the end of {function['name']} was not found in its file; lines {first}-{last} are "
                                "shown")
                whole = first, last
                first, last = self._lead_window(path, lines, first, last, line)
                truncated = truncated or whole != (first, last)
                self._continue(function, path, location["file_sha256"], lines, *whole, range(first, last + 1), gaps)
        else:
            first, last, truncated, shown = self._outside_function(lines, line, path)
            gaps.append(f"no graph symbol places the lead in a known function; {shown}")
            ref = lead["ref"]
        rows = [self._span(ref, path, location["file_sha256"], lines, first, last, "function", truncated)]
        self.locator_paths.add(path)
        rows.extend(self._type_rows(path, lines, first, last, ref, gaps))
        rows.extend(self.member_rows(members, path, list(range(first, last + 1)), gaps))
        rows.extend(self._setup_rows(leads, rows, gaps))
        return rows, gaps

    def _setup_rows(self, leads: Sequence[Mapping[str, Any]], shown: Sequence[Mapping[str, Any]], gaps: list[str]
                    ) -> list[dict[str, Any]]:
        """The functions called before the lead's line, and before the lines of the leads that share its package."""
        room = self.limits.max_setup_bytes
        if self.setup is None or room <= 0:
            return []
        rows: list[dict[str, Any]] = []
        seen = [(str(row["path"]), *map(int, str(row["lines"]).split("-"))) for row in shown if row["role"] != "slice"]
        asked: set[tuple[str, int]] = set()
        said = set(gaps)
        for lead in leads:
            where = lead.get("where") or {}
            at = str(where.get("path") or ""), int(where.get("line") or 0)
            if not all(at) or at in asked:
                continue
            if len(asked) > MAX_MEMBER_WINDOWS:
                gaps.append("called functions: only looked up for the first leads of this package")
                break
            asked.add(at)
            found = self.setup.find(*at, max_bytes=room, max_lines=self.limits.max_setup_lines, shown=seen)
            for item in found.blocks:
                room -= item.size
                seen.append((item.path, item.first, item.last))
                text = [self._line(item.path, number, line) for number, line in enumerate(item.lines, item.first)]
                rows.append({
                    "ref": str(shown[0]["ref"]),           # the lead's function: its own identity may not be granted
                    "role": f"called:{item.name or 'a function'}", "path": item.path, "lines": f"{item.first}-{item.last}",
                    "file_sha256": item.sha256, "truncated": item.last < item.end, "text": text,
                    "called": {"line": item.called_at, "why": item.why, "resolved": item.how}})
                self.locator_paths.add(item.path)
            where_from = "" if len(asked) == 1 else f" (for line {at[1]} of {at[0]})"
            for gap in found.gaps:
                text = f"called functions{where_from}: {gap}"
                if text not in said:
                    said.add(text)
                    gaps.append(text)
        return rows

    def caller_rows(self, callers: ViewCallers, leads: Sequence[Mapping[str, Any]], shown: Sequence[Mapping[str, Any]]
                    ) -> tuple[list[dict[str, Any]], list[str]]:
        """The nearest callers of the functions with the leads, and what to say about the ones that are not shown."""
        places = [(str(where["path"]), int(where["line"])) for lead in leads
                  if (where := lead.get("where") or {}).get("path") and where.get("line")]
        if not places or not shown:
            return [], ["callers: not looked up, because the source of the lead's function is not shown"]
        found = callers.find(
            places, max_bytes=self.limits.max_caller_bytes, max_lines=self.limits.max_caller_lines,
            max_callers=self.limits.max_callers,
            shown=[(str(row["path"]), *map(int, str(row["lines"]).split("-"))) for row in shown if row["role"] != "slice"])
        rows = []
        for item in found.blocks:
            text = [line if line.startswith("...|") else self._line(item.path, int(line.partition("|")[0]), line)
                    for line in item.lines]
            rows.append({
                "ref": str(shown[0]["ref"]),               # the lead's function: a caller's identity may not be granted
                "role": f"caller:{item.name}", "path": item.path, "lines": f"{item.first}-{item.last}",
                "file_sha256": item.sha256, "truncated": item.truncated, "text": text,
                "calls": {"function": item.function, "line": item.line, "how": item.how, "established": item.established,
                          "registration": item.registration, "in_analysed_build": item.analysed,
                          **({"outside_input_reaches_the_caller": True} if item.from_input else {}),
                          **({"on_recorded_route": True} if item.on_route else {}),
                          **({"through": list(item.through)} if item.through else {}),
                          **({"within": item.within} if item.within else {}),
                          **({"other_lines": list(item.other_lines)} if item.other_lines else {})}})
        return rows, list(found.notes)

    def _extent(self, lines: Sequence[str], function: Mapping[str, Any], path: str) -> tuple[int, int, bool]:
        """The whole function; when its end cannot be found, as much of it as one view shows."""
        start = int(function["start_line"])
        first, last, open_end = function_extent(lines, start, path, max_lines=max(1, len(lines)))
        return function_extent(lines, start, path, max_lines=self.limits.max_source_lines) if open_end else (
            first, last, False)

    def _lead_window(self, path: str, lines: Sequence[str], first: int, last: int, line: int) -> tuple[int, int]:
        """The part of the lead's function the view has room for: from its start when that reaches the lead's line,
        else the lines around the lead's line. Half of the byte budget is left to the facts."""
        room = self.limits.max_bytes // 2

        def end_from(start: int) -> int:
            used, end = 0, start
            for number in range(start, min(last, start + self.limits.max_source_lines - 1) + 1):
                used += shown_bytes(number, self._line(path, number, lines[number - 1].rstrip()))
                if used > room and number > start:
                    break
                end = number
            return end

        end = end_from(first)
        if end < min(last, line + WINDOW_LINES) and line > first:
            first = max(first, line - self.limits.max_source_lines // 2)
            while (end := end_from(first)) < min(last, line + WINDOW_LINES) and first < line:
                first += max(1, (line - first) // 2)
        return first, end

    def _continue(self, function: Mapping[str, Any], path: str, file_sha: str, lines: Sequence[str], first: int,
                  last: int, shown: Iterable[int], gaps: list[str]) -> None:
        """Write the lines of the lead's function the view does not show to ``function_source.jsonl``."""
        visible = set(shown)
        missing = [number for number in range(first, last + 1) if number not in visible]
        if not missing:
            return
        ranges = merge_ranges((number, number) for number in missing)
        for start, end in ranges:
            for offset in range(start, end + 1, FUNCTION_SOURCE_LINES):
                stop = min(end, offset + FUNCTION_SOURCE_LINES - 1)
                self.function_source.append({
                    "ref": str(function["symbol"]), "path": path, "lines": f"{offset}-{stop}", "file_sha256": file_sha,
                    "text": [shown_line(number, self._line(path, number, lines[number - 1].rstrip()))
                             for number in range(offset, stop + 1)]})
        named = ", ".join(f"{start}-{end}" for start, end in ranges[:6])
        more = f" and {len(ranges) - 6} more ranges" if len(ranges) > 6 else ""
        gaps.append(f"{len(missing)} of {last - first + 1} lines of {function['name']} are not shown here (lines "
                    f"{named}{more}); expand files={FUNCTION_SOURCE_FILE} pages through them")

    def _type_rows(self, path: str, lines: Sequence[str], first: int, last: int, ref: str, gaps: list[str]
                   ) -> list[dict[str, Any]]:
        rows = []
        names = type_names(lines, first, last, limit=None)
        shown = names[:self.limits.max_type_declarations]
        for name in shown:
            row, gap = self._declaration(name, path, lines, ref)
            if row is not None:
                rows.append(row)
            if gap:
                gaps.append(gap)
        if len(names) > len(shown):
            gaps.append(f"{len(shown)} of {len(names)} types the shown source names were looked up; not looked up: "
                        + ", ".join(names[len(shown):][:12])
                        + (f" and {len(names) - len(shown) - 12} more" if len(names) - len(shown) > 12 else ""))
        return rows

    def unit_source_rows(self, windows: Sequence[SourceWindow]) -> tuple[list[dict[str, Any]], list[str]]:
        """The source windows of a hunt package. Credentials are removed, whichever scanner missed them."""
        rows: list[dict[str, Any]] = []
        gaps: list[str] = []
        texts: dict[str, list[str]] = {}
        for window in windows:
            ref, path, first, last = window.source_id, window.path, window.start_line, window.end_line
            located, reason = self.source(ref)
            if located is None or located["location"].get("path") != path or last > len(located["lines"]):
                gaps.append(f"lines {first}-{last} of {path} are assigned to this package but not shown: "
                            f"{reason or 'the accepted source differs'}")
                continue
            if ref not in texts:
                # One source line stays one line for the redaction, whatever separators it contains.
                text = "\n".join(" ".join(line.splitlines()) for line in located["lines"])
                texts[ref] = redact_source_text(text)[0].split("\n")
            rows.append(self._span(ref, path, located["location"]["file_sha256"], texts[ref], first, last, "unit",
                                   False))
            self.locator_paths.add(path)
        return rows, gaps

    def _outside_function(self, lines: Sequence[str], line: int, path: str) -> tuple[int, int, bool, str]:
        """What to show of a line that no graph function holds, and the words that say so."""
        macro = macro_extent(lines, line, path, max_lines=self.limits.max_source_lines)
        if macro is None:
            return (max(1, line - WINDOW_LINES), min(len(lines), line + WINDOW_LINES), False,
                    "a window around the lead line is shown")
        cut = f", cut at {self.limits.max_source_lines} lines" if macro.truncated else ""
        return (macro.first, macro.last, macro.truncated,
                f"the macro-style definition {macro.name} is shown, found by text and therefore less certain{cut}")

    def member_rows(self, members: Sequence[Mapping[str, Any]], anchor_path: str, shown: Sequence[int],
                    gaps: list[str]) -> list[dict[str, Any]]:
        """A ``member`` window for every clustered lead whose line the anchor's span does not show (bounded by
        ``MAX_MEMBER_WINDOWS``); a member whose source cannot be read is a named gap."""
        rows: list[dict[str, Any]] = []
        visible = set(shown)
        for member in members:
            where = member.get("where") or {}
            if where.get("path") == anchor_path and where.get("line") in visible:
                continue
            if len(rows) >= MAX_MEMBER_WINDOWS:
                gaps.append(f"{len(members)} clustered leads: only {MAX_MEMBER_WINDOWS} member windows are shown; "
                            "the rest share the anchor's site")
                break
            located, reason = self.source(str(member["ref"]))
            if located is None:
                gaps.append(f"no source text for clustered lead {member['ref'][:40]}: {reason}")
                continue
            location, lines = located["location"], located["lines"]
            path, line = str(location["path"]), int(location["start_line"])
            first, last = max(1, line - WINDOW_LINES), min(len(lines), line + WINDOW_LINES)
            rows.append(self._span(str(member["ref"]), path, location["file_sha256"], lines, first, last, "member", False))
            self.locator_paths.add(path)
        return rows

    def operation_source_rows(self, operation: Mapping[str, Any]) -> tuple[list[dict[str, Any]], list[str]]:
        located, reason = self.source(operation["source_id"])
        if located is None:
            return [], [f"operation source unavailable: {reason}"]
        location, lines = located["location"], located["lines"]
        first, last = operation["start_line"], operation["end_line"]
        if (location["path"] != operation["path"] or location["file_sha256"] != operation["file_sha256"]
                or not 1 <= first <= last <= len(lines)):
            return [], ["operation anchor differs from accepted source; no excerpt is shown"]
        end = min(len(lines), last + WINDOW_LINES, first + self.limits.max_source_lines - 1)
        start = max(1, first - min(WINDOW_LINES, max(0, self.limits.max_source_lines - (end - first + 1))))
        row = self._span(operation["source_id"], operation["path"], operation["file_sha256"], lines,
                         start, end, "cited_source", end < last)
        self.locator_paths.add(operation["path"])
        gaps = ["Operation source is a bounded display window, not complete control or whole-file proof."]
        if end < last:
            gaps.append(f"{end - first + 1} of {last - first + 1} lines of the operation are shown; read_excerpt "
                        f"reads lines {end + 1}-{last} of {operation['path']}")
        return [row], gaps

    def control_source_rows(self, assessment: Mapping[str, Any]) -> tuple[list[dict[str, Any]], list[str]]:
        """Cited source is context for an OWASP interpretation, never a location of the conclusion."""
        from appsec_review.owasp_workbench.evidence import redact

        rows, gaps, seen = [], [], set()
        remaining = self.limits.max_source_lines
        unshown = 0
        place = _failed_place(assessment)
        # The code the control fails at comes first: the line budget must not run out before it.
        for evidence in sorted(assessment.get("evidence", ()), key=lambda item: not _cites(item, place)):
            locator = evidence.get("locator") or {}
            if evidence.get("resolved") is not True or locator.get("kind") != "source":
                continue
            ref, span = evidence["source_identity"], locator["lines"]
            key = ref, tuple(span)
            if key in seen:
                continue
            seen.add(key)
            located, reason = self.source(ref)
            if located is None:
                gaps.append(f"no source text for OWASP underlying evidence: {reason}")
                continue
            location, lines = located["location"], located["lines"]
            if (location["path"] != locator["path"] or location["file_sha256"] != locator["file_sha256"]
                    or not 1 <= span[0] <= span[1] <= len(lines)):
                gaps.append("OWASP underlying citation differs from accepted source; no excerpt is shown")
                continue
            if remaining <= 0:
                unshown += 1
                continue
            last = min(span[1], span[0] + remaining - 1)
            safe_lines = redact("\n".join(lines) + "\n")[0].splitlines()
            rows.append(self._span(ref, locator["path"], locator["file_sha256"], safe_lines,
                                   span[0], last, "cited_source", last < span[1]))
            self.locator_paths.add(locator["path"])
            remaining -= last - span[0] + 1
            if last < span[1]:
                gaps.append(f"OWASP cited source span was cut by the view line budget: {last - span[0] + 1} of "
                            f"{span[1] - span[0] + 1} lines of {locator['path']}:{span[0]}-{span[1]} are shown")
        if unshown:
            gaps.append(f"{unshown} further OWASP source evidence spans exceed the view line budget and are not shown; "
                        "expand the underlying references")
        if place and not any(row["path"] == place["path"] and first <= place["start_line"] <= last for row in rows
                             for first, last in [map(int, row["lines"].split("-"))]):
            gaps.append(f"the code the control fails at, {place['path']}:{place['start_line']}, is not shown")
        return rows, gaps

    def slice_rows(self, lead_ref: str, location: Mapping[str, Any], lines: Sequence[str],
                   record: Mapping[str, Any], *, member_lines: Mapping[int, str] | None = None
                   ) -> tuple[list[dict[str, Any]], list[str]]:
        """Only the dataflow slice's lines, one row per slice function, with elision markers between runs.

        Returns no rows (so the caller falls back to the whole function extent) when the lead file's slice
        names another file hash. A slice function in another file is shown only when an identity on it reads
        back at the slice's hash; otherwise it is a named gap. The lead's own line is always shown, and the
        ``member_lines`` of clustered leads in the lead's file join every slice function whose extent holds them.
        """
        path, sha, line = str(location["path"]), str(location["file_sha256"]), int(location["start_line"])
        member_lines = dict(member_lines or {})
        rows: list[dict[str, Any]] = []
        gaps: list[str] = []
        remaining = self.limits.max_source_lines
        lead_shown = False
        for function in record.get("functions", ()):
            fpath, fsha, symbol = str(function["path"]), str(function["file_sha256"]), function.get("function")
            if fpath == path:
                if fsha != sha:
                    return [], [f"the dataflow slice of {fpath} names a different file hash than the accepted "
                                "source; the whole function extent is shown instead"]
                file_lines = lines
            else:
                located, reason = self.source(str(symbol)) if symbol else (None, "the slice names no function identity")
                if (located is None or located["location"].get("path") != fpath
                        or located["location"].get("file_sha256") != fsha):
                    gaps.append(f"the dataflow slice lines in {fpath} could not be read at the slice's file hash "
                                f"({reason or 'the function resolves elsewhere'}); they are not shown")
                    continue
                file_lines = located["lines"]
            reasons = {int(item["line"]): ",".join(item.get("reasons", ())) for item in function.get("lines", ())}
            if fpath == path and int(function["first"]) <= line <= int(function["last"]):
                reasons.setdefault(line, "lead")
                lead_shown = True
            if fpath == path:
                for member_line in member_lines:
                    if int(function["first"]) <= member_line <= int(function["last"]):
                        reasons.setdefault(member_line, "lead")
            numbers = sorted(number for number in reasons if 1 <= number <= len(file_lines))
            if remaining <= 0 or not numbers:
                if numbers:
                    gaps.append(f"{len(numbers)} dataflow slice lines in {fpath} exceed the view line budget and are "
                                "not shown; expand the path")
                continue
            truncated = bool(function.get("truncated")) or len(numbers) > remaining
            if len(numbers) > remaining:
                keep = [line] if line in numbers else []
                keep += [number for number in numbers if number != line][:remaining - len(keep)]
                gaps.append(f"{len(keep)} of {len(numbers)} dataflow slice lines in {fpath} are shown, the view line "
                            "budget holds no more; expand the path")
                numbers = sorted(keep)
            remaining -= len(numbers)
            rows.append(self._slice_span(str(symbol or lead_ref), fpath, fsha, file_lines, numbers,
                                         int(function["first"]), int(function["last"]),
                                         {str(number): reasons[number] for number in numbers}, truncated))
            self.locator_paths.add(fpath)
        if rows and not lead_shown and 1 <= line <= len(lines):
            rows.insert(0, self._slice_span(lead_ref, path, sha, lines, [line], line, line, {str(line): "lead"}, False))
        return rows, gaps

    def _slice_span(self, ref: str, path: str, file_sha: str, lines: Sequence[str], numbers: Sequence[int],
                    first: int, last: int, reasons: Mapping[str, str], truncated: bool) -> dict[str, Any]:
        text: list[str] = []
        previous = first - 1
        for number in numbers:
            if number > previous + 1:
                text.append(f"...| {number - previous - 1} line(s) elided")
            text.append(shown_line(number, self._line(path, number, lines[number - 1].rstrip())))
            previous = number
        if last > previous:
            text.append(f"...| {last - previous} line(s) elided")
        return {"ref": ref, "role": "slice", "path": path, "lines": f"{first}-{last}", "file_sha256": file_sha,
                "truncated": truncated, "text": text, "reasons": dict(reasons)}

    def _line(self, path: str, number: int, text: str) -> str:
        for start, end in self.secret_lines.get(path, ()):
            if start <= number <= end:
                return redact_source_line(text, whole_line=end > start)
        return text

    def tool_path(self, record: Mapping[str, Any], context: int | None, by_ref: Mapping[str, str]
                  ) -> tuple[dict[str, Any], int, int]:
        """The view of a ``package-tool-path/1`` record, the code lines shown and the steps whose code is unreadable.

        Code is shown only from the very file version the tool reported the step for, each line once.
        """
        shown: set[tuple[str, int]] = set()
        count = unread = 0
        paths = []
        for item in record["paths"]:
            steps = []
            for raw in item["steps"]:
                path, number = raw["path"], raw["line"]
                step = {"step": raw["step"], "role": raw["role"],
                        "at": f"{path}:{number}" if path is not None else None, "message": raw["message"]}
                if raw.get("unconfirmed_file"):
                    step["unconfirmed_file"] = raw["unconfirmed_file"]
                if path is not None and context is not None:
                    accepted = record["files"].get(path)
                    found = self.source(accepted["ref"])[0] if accepted else None
                    if (found is None or (found["location"] or {}).get("file_sha256") != accepted["sha256"]
                            or number > len(found["lines"])):
                        unread += 1
                    else:
                        lines = found["lines"]
                        code = [shown_line(at, self._line(path, at, lines[at - 1].rstrip()))
                                for at in range(max(1, number - context), min(len(lines), number + context) + 1)
                                if (path, at) not in shown]
                        shown.update((path, at) for at in range(number - context, number + context + 1))
                        count += len(code)
                        if code:
                            step["code"] = code
                steps.append(step)
            paths.append({"cite_as": by_ref.get(item["ref"]), "tool": item["tool"], "step_count": item["step_count"],
                          "omitted_steps": item["omitted_steps"], "steps": steps})
        return ({"basis": record["basis"], "note": TOOL_PATH_NOTE, "paths": paths,
                 "omitted_paths": record["omitted_paths"]}, count, unread)

    def _span(self, ref: str, path: str, file_sha: str, lines: Sequence[str], first: int, last: int, role: str,
              truncated: bool) -> dict[str, Any]:
        text = [shown_line(number, self._line(path, number, lines[number - 1].rstrip()))
                for number in range(first, last + 1)]
        return {"ref": ref, "role": role, "path": path, "lines": f"{first}-{last}", "file_sha256": file_sha,
                "truncated": truncated, "text": text}

    def _declaration(self, name: str, lead_path: str, lead_lines: Sequence[str], fallback_ref: str
                     ) -> tuple[dict[str, Any] | None, str | None]:
        try:
            found = self.core.find(kind="ast_node", name=name, limit=8)["results"]
        except (ValueError, LookupError):
            found = []
        candidates = sorted((item for item in found if isinstance(item.get("payload"), Mapping)
                             and item["payload"].get("kind") in DECLARATION_KINDS and item.get("location")),
                            key=lambda item: ((item["location"]["path"] != lead_path), item["identity"]))
        entities = set(self.package.get("retrieval", {}).get("entity_ids", ()))
        for item in candidates:
            located, _reason = self.source(item["identity"])
            if located is None:
                continue
            location = located["location"]
            first, end = int(location["start_line"]), int(location["end_line"])
            last = min(end, first + MAX_TYPE_LINES - 1)
            self.locator_paths.add(str(location["path"]))
            ref = item["identity"] if item["identity"] in entities else fallback_ref
            return self._span(ref, str(location["path"]), location["file_sha256"], located["lines"], first, last,
                              f"type:{name}", end > last), self._type_gap(name, first, last, end)
        pattern = re.compile(rf"^\s*(?:typedef\s+)?(?:struct|class|union|enum)\s+{re.escape(name)}\b[^;]*$")
        for index, text in enumerate(lead_lines, start=1):
            if pattern.match(text):
                first, end, _open = function_extent(lead_lines, index, lead_path, max_lines=len(lead_lines))
                last = min(end, first + MAX_TYPE_LINES - 1)
                span = self._span(fallback_ref, lead_path, self._file_sha(lead_path, fallback_ref), lead_lines, first,
                                  last, f"type:{name}", end > last)
                return span, self._type_gap(name, first, last, end)
        return None, (f"the declaration of type {name} was not found in the accepted index or the lead's file; "
                      "sizes of its fields are unknown")

    @staticmethod
    def _type_gap(name: str, first: int, last: int, end: int) -> str | None:
        return (f"{last - first + 1} of {end - first + 1} lines of the declaration of type {name} are shown"
                if end > last else None)

    def _file_sha(self, path: str, ref: str) -> str:
        located, _reason = self.source(ref)
        return str(located["location"]["file_sha256"]) if located else ""

    def tags(self, refs: Sequence[str]) -> list[dict[str, Any]]:
        return [{"ref": ref, "tag": self.name(ref)} for ref in refs]

    def peelf_dissection_rows(self) -> list[dict[str, Any]]:
        raw_indexes = getattr(self.core, "indexes", None)
        if self.core is None or not hasattr(self.core, "find"):
            return []
        if not isinstance(raw_indexes, (Mapping, set, frozenset, list, tuple)) or "build_security" not in raw_indexes:
            return []
        collected: list[str] = []
        seen_canon: set[str] = set()

        def _collect(raw_p: Any) -> None:
            canon = _normalize_native_source_path(raw_p)
            if canon and _is_native_source_path(canon) and canon not in seen_canon:
                seen_canon.add(canon)
                collected.append(canon)

        for p in sorted(self.locator_paths):
            _collect(p)
        for srow in self._rendered_source_rows:
            if isinstance(srow, Mapping):
                _collect(srow.get("path"))
        fn = self.neighborhood.get("function")
        if isinstance(fn, Mapping):
            _collect(fn.get("path"))
        sl = self.neighborhood.get("slice")
        if isinstance(sl, Mapping):
            for item in sl.get("functions") or ():
                if isinstance(item, Mapping):
                    _collect(item.get("path"))
        scope = self.package.get("scope") if isinstance(self.package.get("scope"), Mapping) else {}
        op = scope.get("operation")
        if isinstance(op, Mapping):
            _collect(op.get("path"))
        campaign = self.package.get("campaign_area")
        if isinstance(campaign, Mapping):
            for item in campaign.get("functions") or ():
                if isinstance(item, Mapping):
                    _collect(item.get("path"))
            for item in campaign.get("entry_points") or ():
                if isinstance(item, Mapping):
                    _collect(item.get("path"))
        if not collected:
            for sid in scope.get("source_ids") or ():
                if isinstance(sid, str):
                    loc = self.location(sid)
                    if isinstance(loc, Mapping):
                        _collect(loc.get("path"))
        native_paths = collected[:MAX_PEELF_DISSECTION_ROWS]
        if not native_paths:
            return []
        max_res = getattr(getattr(self.core, "limits", None), "max_results", None)
        eff_limit = min(MAX_PEELF_DISSECTION_ROWS, max_res) if isinstance(max_res, int) and max_res > 0 else MAX_PEELF_DISSECTION_ROWS
        use_indexes = _core_supports_indexes(self.core)
        focus_fn = str((self.neighborhood.get("function") or {}).get("name") or "").strip()
        focus_bare = focus_fn.rsplit("::", 1)[-1] if focus_fn else ""
        candidates: list[tuple[tuple[int, str, int, str, str], dict[str, Any]]] = []
        seen_refs: set[str] = set()
        queried_paths: set[str] = set()
        for path in native_paths:
            for qpath in _peelf_query_paths(path):
                if qpath in queried_paths:
                    continue
                queried_paths.add(qpath)
                try:
                    if use_indexes:
                        resp = self.core.find(kind="binary_function", path=qpath, indexes=("build_security",), limit=eff_limit)
                    else:
                        resp = self.core.find(kind="binary_function", path=qpath, limit=eff_limit)
                except TypeError:
                    try:
                        resp = self.core.find(kind="binary_function", path=qpath, limit=eff_limit)
                    except (ValueError, LookupError, PermissionError, TypeError, OSError) as exc:
                        raise_machine_fault(exc)
                        resp = {}
                except (ValueError, LookupError, PermissionError, OSError) as exc:
                    raise_machine_fault(exc)
                    resp = {}
                results = resp.get("results") if isinstance(resp, Mapping) else ()
                for item in results or ():
                    if not isinstance(item, Mapping):
                        continue
                    ref = item.get("identity")
                    if not isinstance(ref, str) or not ref.startswith(_BINARY_FUNCTION_PREFIX) or ref in seen_refs:
                        continue
                    if item.get("kind") not in (None, "binary_function"):
                        continue
                    payload = item.get("payload")
                    if not isinstance(payload, Mapping) or payload.get("producer") != PEELF_DISSECTION_PRODUCER:
                        continue
                    seen_refs.add(ref)
                    loc = item.get("location") if isinstance(item.get("location"), Mapping) else {}
                    raw_loc_path = str(loc.get("path") or payload.get("source_file") or path).strip()
                    loc_path = _normalize_native_source_path(raw_loc_path) or raw_loc_path
                    raw_line = loc.get("start_line") or loc.get("line") or payload.get("source_line") or 0
                    loc_line = int(raw_line) if isinstance(raw_line, int) and not isinstance(raw_line, bool) and raw_line > 0 else 0
                    raw_fn = str(payload.get("demangled_name") or payload.get("function") or item.get("name") or "unknown").strip()
                    raw_bare = raw_fn.rsplit("::", 1)[-1]
                    is_focus = 0 if focus_fn and (raw_fn == focus_fn or raw_bare == focus_bare) else 1
                    summary = _format_peelf_summary(item, payload)
                    row: dict[str, Any] = {
                        "ref": ref,
                        "role": PEELF_DISSECTION_ROLE,
                        "kind": "binary_function",
                        "summary": summary,
                    }
                    if loc_path:
                        row["path"] = loc_path
                    if loc_line > 0:
                        row["line"] = loc_line
                    sort_key = (is_focus, loc_path, loc_line, raw_fn, ref)
                    candidates.append((sort_key, row))
        candidates.sort(key=lambda pair: pair[0])
        return [row for _, row in candidates[:MAX_PEELF_DISSECTION_ROWS]]

    def artifact_security_info(self) -> tuple[dict[str, dict[str, Any]], list[str], list[dict[str, Any]]]:
        if self._artifact_sec_cache is not None:
            return self._artifact_sec_cache
        props_by_art: dict[str, dict[str, Any]] = {}
        summaries: list[dict[str, Any]] = []
        scope = self.package.get("scope") if isinstance(self.package.get("scope"), Mapping) else {}
        build_unit_id = scope.get("build_unit_id") if isinstance(scope.get("build_unit_id"), str) else None
        art_meta: dict[str, dict[str, Any]] = {}
        for aid in scope.get("artifact_ids") or ():
            if isinstance(aid, str) and aid:
                art_meta.setdefault(aid, {"identity": aid})
        for lm in self.package.get("lead_menu") or ():
            if not isinstance(lm, Mapping):
                continue
            for art in lm.get("artifacts") or ():
                if isinstance(art, Mapping) and isinstance(art.get("identity"), str):
                    aid = art["identity"]
                    art_meta[aid] = dict(art)
                    inline_p = normalize_security_properties(art)
                    if inline_p:
                        props_by_art[aid] = inline_p
        raw_indexes = getattr(self.core, "indexes", None)
        has_obs = isinstance(raw_indexes, (Mapping, set, frozenset, list, tuple)) and "observations" in raw_indexes
        has_art = isinstance(raw_indexes, (Mapping, set, frozenset, list, tuple)) and "artifacts" in raw_indexes
        if self.core is not None and hasattr(self.core, "find"):
            use_idx = _core_supports_indexes(self.core)
            blint_rows: list[Mapping[str, Any]] = []
            if has_obs:
                try:
                    max_r = getattr(getattr(self.core, "limits", None), "max_results", 20)
                    lim = min(20, max_r) if isinstance(max_r, int) and max_r > 0 else 20
                    resp = (
                        self.core.find(name="blint", indexes=("observations",), limit=lim)
                        if use_idx
                        else self.core.find(name="blint", limit=lim)
                    )
                    blint_rows = [
                        r for r in (resp.get("results") or () if isinstance(resp, Mapping) else ())
                        if isinstance(r, Mapping)
                    ]
                except (ValueError, LookupError, PermissionError, TypeError, OSError) as exc:
                    raise_machine_fault(exc)
                    blint_rows = []
            scans_by_art: dict[str, list[Mapping[str, Any]]] = {}
            for brow in blint_rows:
                bpl = brow.get("payload") if isinstance(brow.get("payload"), Mapping) else {}
                if bpl.get("record_kind") != "scan_summary":
                    continue
                bart = bpl.get("artifact") if isinstance(bpl.get("artifact"), Mapping) else {}
                can_id = bart.get("canonical_identity") or bpl.get("subject_artifact")
                b_unit = bart.get("build_unit_id")
                if isinstance(can_id, str) and can_id:
                    if can_id in art_meta or (build_unit_id and b_unit == build_unit_id):
                        art_meta.setdefault(
                            can_id,
                            {
                                "identity": can_id,
                                "name": PurePosixPath(str(bart.get("workspace_path") or bart.get("path") or can_id)).name,
                                "workspace_path": bart.get("workspace_path"),
                                "path": bart.get("path"),
                            },
                        )
                        scans_by_art.setdefault(can_id, []).append(brow)
            for aid in sorted(art_meta):
                meta = art_meta[aid]
                ent_payload: Mapping[str, Any] | None = None
                if has_art and aid not in props_by_art:
                    try:
                        f_resp = (
                            self.core.find(identity=aid, indexes=("artifacts",), limit=1)
                            if use_idx
                            else self.core.find(identity=aid, limit=1)
                        )
                        f_rows = f_resp.get("results") or () if isinstance(f_resp, Mapping) else ()
                        if f_rows and isinstance(f_rows[0], Mapping):
                            ent_payload = f_rows[0].get("payload") if isinstance(f_rows[0].get("payload"), Mapping) else None
                    except (ValueError, LookupError, PermissionError, TypeError, OSError) as exc:
                        raise_machine_fault(exc)
                        ent_payload = None
                extracted = extract_scan_security_properties(
                    scans_by_art.get(aid, ()),
                    entity_payload=ent_payload,
                    name=meta.get("name"),
                    workspace_path=meta.get("workspace_path"),
                    path=meta.get("path"),
                )
                if extracted:
                    props_by_art[aid] = {**extracted, **props_by_art.get(aid, {})}
        all_flags: list[str] = []
        for aid in sorted(props_by_art):
            p = props_by_art[aid]
            for f_tok in format_hardening_flags(p):
                if f_tok not in all_flags:
                    all_flags.append(f_tok)
            art_name = str(art_meta.get(aid, {}).get("name") or aid[-12:])
            summaries.append({"ref": aid, "artifact": art_name, **p})
        self._artifact_sec_cache = (props_by_art, all_flags[:16], summaries[:8])
        return self._artifact_sec_cache

    def sca_reachability_info(
        self,
    ) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]], list[tuple[str, str, int]], frozenset[str]]:
        if self._sca_cache is not None:
            return self._sca_cache
        lead_menu = [m for m in (self.package.get("lead_menu") or ()) if isinstance(m, Mapping)]
        is_dep = self.package.get("lead_family") == "dependency_advisory" or any(
            m.get("lead_family") == "dependency_advisory" for m in lead_menu
        )
        if not is_dep:
            self._sca_cache = ([], {}, [], frozenset())
            return self._sca_cache

        scope = self.package.get("scope") if isinstance(self.package.get("scope"), Mapping) else {}
        citable_refs: set[str] = set()
        for sid in scope.get("source_ids") or ():
            if isinstance(sid, str) and sid.startswith("asr:"):
                citable_refs.add(sid)
        for aid in scope.get("artifact_ids") or ():
            if isinstance(aid, str) and aid.startswith("asr:"):
                citable_refs.add(aid)

        source_id_by_path: dict[str, str] = {}
        for sid in list(citable_refs):
            if sid.startswith("asr:source_file:"):
                loc = self.location(sid)
                if isinstance(loc, Mapping) and isinstance(loc.get("path"), str):
                    norm_p = _normalize_native_source_path(loc["path"]) or loc["path"].strip("/")
                    source_id_by_path[norm_p] = sid

        artifact_links: list[dict[str, str]] = []
        seen_art_links: set[str] = set()
        for entry in self.package.get("context") or ():
            if not isinstance(entry, Mapping):
                continue
            eid = str(entry.get("id") or "")
            ekind = str(entry.get("kind") or "")
            if eid.startswith("asr:") and ekind in {"executable", "library", "object_file", "build_action"}:
                citable_refs.add(eid)
                if eid not in seen_art_links and len(artifact_links) < 6:
                    seen_art_links.add(eid)
                    nm = self.name(eid) or ekind
                    artifact_links.append({"ref": eid, "kind": ekind, "name": str(nm)[:80]})
        if isinstance(self.neighborhood.get("build"), Mapping) and isinstance(self.neighborhood["build"].get("ref"), str):
            bref = self.neighborhood["build"]["ref"]
            if bref.startswith("asr:"):
                citable_refs.add(bref)

        raw_signals: dict[str, Mapping[str, Any]] = {}
        dep_pkg_refs: list[str] = []
        def _unredacted_payload(entity_id: str) -> Mapping[str, Any] | None:
            rcore = self.core
            seen_c: set[int] = set()
            while rcore is not None and id(rcore) not in seen_c:
                seen_c.add(id(rcore))
                nxt = getattr(rcore, "_core", None) or getattr(rcore, "_raw", None)
                if nxt is None:
                    break
                rcore = nxt
            r_idx = getattr(rcore, "indexes", None)
            db_fn = getattr(rcore, "_database", None)
            if isinstance(r_idx, Mapping) and callable(db_fn):
                dl = time.monotonic() + 5.0
                for idx_nm in ("inventory", "components", "observations", "precomputed"):
                    for shard in r_idx.get(idx_nm) or ():
                        try:
                            with closing(db_fn(shard, dl)) as db:
                                row = db.execute(
                                    "SELECT payload_json FROM entities WHERE identity=? LIMIT 1",
                                    (entity_id,),
                                ).fetchone()
                            if row is not None and row[0]:
                                parsed_pl = json.loads(row[0])
                                if isinstance(parsed_pl, Mapping):
                                    return parsed_pl
                        except Exception as exc:  # noqa: BLE001
                            raise_machine_fault(exc)
                            continue
            return None

        if self.core is not None and hasattr(self.core, "find"):
            for entry in self.package.get("context") or ():
                if not isinstance(entry, Mapping):
                    continue
                eid = str(entry.get("id") or "")
                ekind = str(entry.get("kind") or "")
                if not eid.startswith("asr:"):
                    continue
                if entry.get("role") == "dependency" or ekind in {"review_signal", "dependency_package"}:
                    citable_refs.add(eid)
                    if ekind == "dependency_package" and eid not in dep_pkg_refs:
                        dep_pkg_refs.append(eid)
                    pl = _unredacted_payload(eid)
                    if pl is None:
                        try:
                            found = self.core.find(identity=eid, limit=1).get("results") or ()
                        except (ValueError, LookupError, PermissionError, TypeError, OSError) as exc:
                            raise_machine_fault(exc)
                            found = ()
                        if found and isinstance(found[0], Mapping) and isinstance(found[0].get("payload"), Mapping):
                            pl = found[0]["payload"]
                    if isinstance(pl, Mapping):
                        res = pl.get("result") if isinstance(pl.get("result"), Mapping) else pl
                        if pl.get("signal_kind") == "sca_reachability" or res.get("reachability") or res.get("reachability_class"):
                            raw_signals[eid] = res

        query_fn = getattr(self.core, "query_sca_reachability", None) if self.core is not None else None
        if callable(query_fn):
            adv_queries: list[tuple[str | None, str | None]] = []
            for lm in lead_menu:
                if lm.get("lead_family") != "dependency_advisory":
                    continue
                rid = str(lm.get("rule_id") or "").strip()
                if rid:
                    adv_queries.append((rid, None))
                adv_ctx = lm.get("advisory_context") or lm.get("advisory_summary") or {}
                if isinstance(adv_ctx, Mapping):
                    for adv_item in adv_ctx.get("advisories") or ():
                        if isinstance(adv_item, Mapping):
                            aid = str(adv_item.get("advisory_id") or "").strip()
                            pkg_nm = str(adv_item.get("package") or "").strip()
                            if aid:
                                adv_queries.append((aid, pkg_nm or None))
            seen_q: set[tuple[str | None, str | None]] = set()
            for aid_q, pkg_q in adv_queries[:6]:
                if (aid_q, pkg_q) in seen_q:
                    continue
                seen_q.add((aid_q, pkg_q))
                try:
                    q_resp = query_fn(advisory_id=aid_q, package=pkg_q, limit=8)
                except (ValueError, LookupError, PermissionError, TypeError, OSError) as exc:
                    raise_machine_fault(exc)
                    q_resp = {}
                for row in (q_resp.get("results") or () if isinstance(q_resp, Mapping) else ()):
                    if not isinstance(row, Mapping):
                        continue
                    rid_ent = str(row.get("identity") or "")
                    if not rid_ent.startswith("asr:"):
                        continue
                    citable_refs.add(rid_ent)
                    if str(row.get("kind") or "") == "dependency_package" and rid_ent not in dep_pkg_refs:
                        dep_pkg_refs.append(rid_ent)
                    pl = _unredacted_payload(rid_ent) or (row.get("payload") if isinstance(row.get("payload"), Mapping) else {})
                    res = pl.get("result") if isinstance(pl.get("result"), Mapping) else pl
                    if pl.get("signal_kind") == "sca_reachability" or res.get("reachability") or res.get("reachability_class"):
                        raw_signals.setdefault(rid_ent, res)

        call_windows: list[tuple[str, str, int]] = []
        unlisted_sites = 0
        seen_windows: set[tuple[str, int]] = set()
        sca_rows: list[dict[str, Any]] = []
        use_idx = _core_supports_indexes(self.core) if self.core is not None else False
        raw_indexes = getattr(self.core, "indexes", None)
        has_src_idx = isinstance(raw_indexes, (Mapping, set, frozenset, list, tuple)) and "source" in raw_indexes

        for sig_ref in sorted(raw_signals):
            res = raw_signals[sig_ref]
            rc = str(res.get("reachability_class") or res.get("reachability") or "unknown")
            pkg_name = str(res.get("package_name") or res.get("package") or "")
            pkg_ver = res.get("package_version") if res.get("package_version") is not None else res.get("version")
            adv_id = str(res.get("advisory_id") or res.get("advisory") or "")
            cves = [str(c) for c in (res.get("cve_ids") or ()) if isinstance(c, str) and c][:4]
            ffi_mechs = [str(m) for m in (res.get("ffi_mechanisms") or ()) if isinstance(m, str) and m][:4]
            ev_refs: set[str] = {sig_ref, *dep_pkg_refs[:4]}
            for raw_ev in res.get("evidence_refs") or ():
                if isinstance(raw_ev, str) and raw_ev.startswith("asr:"):
                    ev_refs.add(raw_ev)
                    citable_refs.add(raw_ev)
                elif isinstance(raw_ev, Mapping):
                    cand = raw_ev.get("identity") or raw_ev.get("entity_id") or raw_ev.get("ref")
                    if isinstance(cand, str) and cand.startswith("asr:"):
                        ev_refs.add(cand)
                        citable_refs.add(cand)

            header_includes: list[dict[str, Any]] = []
            bounded_calls: list[dict[str, Any]] = []
            call_sites = res.get("call_sites") or ()
            unlisted_sites += len(call_sites[6:])
            for cs in call_sites[:6]:
                if not isinstance(cs, Mapping):
                    continue
                raw_cp = str(cs.get("path") or "").strip()
                clean_cp = _normalize_native_source_path(raw_cp) or raw_cp.strip("/")
                if not clean_cp:
                    continue
                ln_raw = cs.get("line")
                ln = int(ln_raw) if isinstance(ln_raw, int) and not isinstance(ln_raw, bool) and ln_raw > 0 else 1
                sym = str(cs.get("symbol") or "")[:120]
                src_ref = source_id_by_path.get(clean_cp)
                if src_ref is None and has_src_idx and self.core is not None and hasattr(self.core, "find"):
                    try:
                        s_resp = (
                            self.core.find(kind="source_file", path=clean_cp, indexes=("source",), limit=1)
                            if use_idx
                            else self.core.find(kind="source_file", path=clean_cp, limit=1)
                        )
                        s_rows = s_resp.get("results") or () if isinstance(s_resp, Mapping) else ()
                        if s_rows and isinstance(s_rows[0], Mapping) and str(s_rows[0].get("identity") or "").startswith("asr:source_file:"):
                            src_ref = str(s_rows[0]["identity"])
                            source_id_by_path[clean_cp] = src_ref
                    except (ValueError, LookupError, PermissionError, TypeError, OSError) as exc:
                        raise_machine_fault(exc)
                        src_ref = None
                if src_ref:
                    citable_refs.add(src_ref)
                    ev_refs.add(src_ref)
                    if (clean_cp, ln) not in seen_windows:
                        seen_windows.add((clean_cp, ln))
                        call_windows.append((src_ref, clean_cp, ln))
                cs_entry: dict[str, Any] = {"path": clean_cp, "line": ln, "symbol": sym}
                if isinstance(cs.get("kind"), str):
                    cs_entry["kind"] = cs["kind"]
                if isinstance(cs.get("ffi_mechanism"), str):
                    cs_entry["ffi_mechanism"] = cs["ffi_mechanism"]
                if src_ref:
                    cs_entry["source_ref"] = src_ref
                bounded_calls.append(cs_entry)
                if cs.get("kind") == "package_import" or cs.get("ffi_mechanism") == "direct_include" or sym.endswith((".h", ".hpp", ".hh", ".hxx")):
                    inc_entry: dict[str, Any] = {"path": clean_cp, "line": ln, "header": sym}
                    if src_ref:
                        inc_entry["source_ref"] = src_ref
                    header_includes.append(inc_entry)

            for al in artifact_links[:4]:
                ev_refs.add(al["ref"])

            sca_row: dict[str, Any] = {
                "ref": sig_ref,
                "role": SCA_REACHABILITY_ROLE,
                "kind": sig_ref.split(":", 2)[1] if sig_ref.count(":") >= 2 else "review_signal",
                "advisory_id": adv_id,
                "cve_ids": cves,
                "package_name": pkg_name,
                "package_version": pkg_ver,
                "reachability_class": rc,
                "reachability": rc,
                "ffi_mechanisms": ffi_mechs,
                "header_includes": header_includes[:4],
                "call_sites": bounded_calls[:6],
                "artifact_links": artifact_links[:4],
                "evidence_refs": sorted(ev_refs)[:12],
            }
            if isinstance(res.get("purl"), str) and res["purl"]:
                sca_row["purl"] = res["purl"][:160]
            sca_rows.append(sca_row)

        def _sca_bytes(items: Sequence[Mapping[str, Any]]) -> int:
            return len(json.dumps(list(items), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))

        while sca_rows and _sca_bytes(sca_rows) > MAX_INLINE_SCA_REACHABILITY_BYTES:
            if len(sca_rows) > 1:
                sca_rows.pop()
                continue
            only = sca_rows[0]
            if len(only["call_sites"]) > 2:
                only["call_sites"] = only["call_sites"][:2]
                only["header_includes"] = only["header_includes"][:2]
            elif len(only["artifact_links"]) > 1:
                only["artifact_links"] = only["artifact_links"][:1]
            elif len(only["evidence_refs"]) > 4:
                only["evidence_refs"] = only["evidence_refs"][:4]
            else:
                break

        sca_by_lead: dict[str, dict[str, Any]] = {}
        if sca_rows:
            for lm in lead_menu:
                if lm.get("lead_family") != "dependency_advisory":
                    continue
                lref = str(lm.get("observation_id") or "")
                rule_up = str(lm.get("rule_id") or "").strip().upper()
                matched_row = next(
                    (
                        r for r in sca_rows
                        if str(r.get("advisory_id") or "").upper() == rule_up
                        or rule_up in {str(name).upper() for field in ("cve_ids", "aliases")
                                       for name in raw_signals[r["ref"]].get(field) or ()}
                    ),
                    sca_rows[0],
                )
                sca_by_lead[lref] = {
                    k: matched_row[k]
                    for k in (
                        "ref", "advisory_id", "package_name", "package_version", "reachability_class",
                        "ffi_mechanisms", "header_includes", "call_sites", "artifact_links", "evidence_refs",
                    )
                    if k in matched_row
                }

        self._sca_unlisted_sites = unlisted_sites
        self._sca_cache = (sca_rows, sca_by_lead, call_windows, frozenset(citable_refs))
        return self._sca_cache

    def _dependency_sca_source_rows(self) -> tuple[list[dict[str, Any]], list[str]]:
        _, _, call_windows, _ = self.sca_reachability_info()
        rows: list[dict[str, Any]] = []
        gaps: list[str] = []
        sites = len(call_windows) + self._sca_unlisted_sites
        if sites > min(len(call_windows), MAX_MEMBER_WINDOWS):
            gaps.append(f"{min(len(call_windows), MAX_MEMBER_WINDOWS)} of {sites} call sites of the dependency are "
                        "shown; the advisory's sca_reachability row lists up to 6, its reference leads to all of them")
        shown_refs: set[str] = set()
        for src_ref, _clean_p, ln in call_windows[:MAX_MEMBER_WINDOWS]:
            located, _reason = self.source(src_ref)
            if located is None:
                continue
            location, lines = located["location"], located["lines"]
            path = str(location["path"])
            first = max(1, ln - WINDOW_LINES)
            last = min(len(lines), ln + WINDOW_LINES)
            rows.append(self._span(src_ref, path, location["file_sha256"], lines, first, last, "cited_source", False))
            self.locator_paths.add(path)
            shown_refs.add(src_ref)
        scope = self.package.get("scope") if isinstance(self.package.get("scope"), Mapping) else {}
        pending = [sid for sid in scope.get("source_ids") or () if isinstance(sid, str) and sid not in shown_refs]
        for index, sid in enumerate(pending):
            if len(rows) >= MAX_MEMBER_WINDOWS:
                gaps.append(f"{len(pending) - index} further source files of the package are not shown; build files "
                            "among them can be read with read_excerpt")
                break
            if sid in shown_refs:
                continue
            located, _ = self.source(sid)
            if located is None:
                continue
            location, lines = located["location"], located["lines"]
            path = str(location["path"])
            if PurePosixPath(path).name.lower() in {"cmakelists.txt", "makefile", "meson.build", "conanfile.txt", "vcpkg.json", "package.json", "cargo.toml", "pyproject.toml"}:
                first, last = 1, min(len(lines), max(24, WINDOW_LINES * 2))
                rows.append(self._span(sid, path, location["file_sha256"], lines, first, last, "cited_source", len(lines) > last))
                if len(lines) > last:
                    gaps.append(f"{last} of {len(lines)} lines of the build file {path} are shown; read_excerpt reads "
                                "the rest")
                self.locator_paths.add(path)
                shown_refs.add(sid)
        return rows, gaps

    def compiled_debug_layouts(
        self,
        source_rows: Sequence[Mapping[str, Any]] | None = None,
    ) -> tuple[list[dict[str, Any]], tuple[str, ...]]:
        if self.core is None:
            return [], ()
        raw_core = self.core
        seen_cores: set[int] = set()
        while raw_core is not None and id(raw_core) not in seen_cores:
            seen_cores.add(id(raw_core))
            nxt = getattr(raw_core, "_core", None)
            if nxt is None:
                nxt = getattr(raw_core, "_raw", None)
            if nxt is None:
                break
            raw_core = nxt
        raw_indexes = getattr(raw_core, "indexes", None)
        if (
            not isinstance(raw_indexes, Mapping)
            or not raw_indexes.get("debug_symbols")
            or not hasattr(raw_core, "_database")
        ):
            return [], ()

        eff_source_rows = self._rendered_source_rows if source_rows is None else source_rows
        scope = self.package.get("scope") if isinstance(self.package.get("scope"), Mapping) else {}
        op = scope.get("operation") if isinstance(scope.get("operation"), Mapping) else None
        campaign = self.package.get("campaign_area") if isinstance(self.package.get("campaign_area"), Mapping) else None
        fn = self.neighborhood.get("function") if isinstance(self.neighborhood.get("function"), Mapping) else None
        sl = self.neighborhood.get("slice") if isinstance(self.neighborhood.get("slice"), Mapping) else None

        source_ids: list[str] = []
        seen_sids: set[str] = set()

        def _add_sid(val: Any) -> None:
            if (
                isinstance(val, str)
                and val.startswith(("asr:source_file:", "asr:source_span:"))
                and val not in seen_sids
            ):
                seen_sids.add(val)
                source_ids.append(val)

        for sid in scope.get("source_ids") or ():
            _add_sid(sid)
        if op is not None:
            _add_sid(op.get("source_id"))
        for srow in eff_source_rows:
            if isinstance(srow, Mapping):
                _add_sid(srow.get("ref"))
        if not source_ids:
            for eid in (self.package.get("retrieval") or {}).get("entity_ids") or ():
                _add_sid(eid)
                if len(source_ids) >= 16:
                    break

        path_set: set[str] = set()

        def _add_path(val: Any) -> None:
            if isinstance(val, str) and val.strip() and _is_native_source_path(val):
                path_set.add(val.strip())

        for p in sorted(self.locator_paths):
            _add_path(p)
        for srow in eff_source_rows:
            if isinstance(srow, Mapping):
                _add_path(srow.get("path"))
        if fn is not None:
            _add_path(fn.get("path"))
        if sl is not None:
            for item in sl.get("functions") or ():
                if isinstance(item, Mapping):
                    _add_path(item.get("path"))
        if op is not None:
            _add_path(op.get("path"))
        if campaign is not None:
            for item in campaign.get("functions") or ():
                if isinstance(item, Mapping):
                    _add_path(item.get("path"))
            for item in campaign.get("entry_points") or ():
                if isinstance(item, Mapping):
                    _add_path(item.get("path"))
        for sid in source_ids:
            loc = self.location(sid)
            if isinstance(loc, Mapping):
                _add_path(loc.get("path"))
        native_paths = sorted(path_set)

        fn_names: list[str] = []
        if fn is not None and isinstance(fn.get("name"), str) and fn["name"].strip():
            fn_names.append(fn["name"].strip())
        if campaign is not None:
            for item in campaign.get("functions") or ():
                if isinstance(item, Mapping) and isinstance(item.get("name"), str) and item["name"].strip():
                    cand_fn = item["name"].strip()
                    if cand_fn not in fn_names:
                        fn_names.append(cand_fn)

        type_cands: list[str] = []
        seen_types: set[str] = set()

        def _add_type(tname: str) -> None:
            cleaned_t = tname.strip()
            if cleaned_t and cleaned_t not in seen_types:
                seen_types.add(cleaned_t)
                type_cands.append(cleaned_t)

        for srow in eff_source_rows:
            if not isinstance(srow, Mapping):
                continue
            role = str(srow.get("role") or "")
            if role.startswith("type:") and len(role) > 5:
                _add_type(role[5:])
            raw_lines: list[str] = []
            for entry in srow.get("text") or ():
                if isinstance(entry, str) and "| " in entry and not entry.startswith("...| "):
                    raw_lines.append(entry.split("| ", 1)[1])
            if raw_lines:
                for cand in type_names(raw_lines, 1, len(raw_lines), limit=16):
                    _add_type(cand)

        if not eff_source_rows and source_ids:
            for sid in source_ids:
                located, _ = self.source(sid)
                if isinstance(located, Mapping):
                    loc_obj = located.get("location") if isinstance(located.get("location"), Mapping) else {}
                    loc_path = str(loc_obj.get("path") or "")
                    if not _is_native_source_path(loc_path):
                        continue
                    flines = located.get("lines") or ()
                    if not flines:
                        continue
                    if (
                        fn is not None
                        and fn.get("path") == loc_path
                        and isinstance(fn.get("start_line"), int)
                        and 1 <= int(fn["start_line"]) <= len(flines)
                    ):
                        first_ln, last_ln, _ = function_extent(
                            flines,
                            int(fn["start_line"]),
                            loc_path,
                            max_lines=self.limits.max_source_lines,
                        )
                    else:
                        first_ln, last_ln = 1, min(len(flines), self.limits.max_source_lines)
                    for cand in type_names(flines, first_ln, last_ln, limit=16):
                        _add_type(cand)

        if not native_paths and not source_ids and not fn_names and not type_cands:
            return [], ()

        raw_layouts, raw_refs = build_compiled_debug_layouts(
            self.core,
            source_paths=native_paths,
            source_ids=source_ids,
            function_names=fn_names,
            type_candidates=type_cands,
            max_records=MAX_COMPILED_DEBUG_RECORDS,
            max_bytes=MAX_COMPILED_DEBUG_BYTES,
            gaps_out=self.lookup_gaps,
        )
        if not raw_layouts:
            return [], ()
        cleaned_layouts = [_sanitize_compiled_debug_record(rec) for rec in raw_layouts]
        while (
            cleaned_layouts
            and len(
                json.dumps(cleaned_layouts, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            )
            > MAX_COMPILED_DEBUG_BYTES
        ):
            cleaned_layouts.pop()
        cleaned_refs = tuple(str(rec["ref"]) for rec in cleaned_layouts)
        return cleaned_layouts, cleaned_refs

    def contract_and_peer_rows(
        self,
        source_rows: Sequence[Mapping[str, Any]],
        *,
        allowed_refs: set[str] | None,
    ) -> list[dict[str, Any]]:
        if self.core is None or not hasattr(self.core, "search"):
            return []
        raw_indexes = getattr(self.core, "indexes", None)
        if not isinstance(raw_indexes, (Mapping, set, frozenset, list, tuple)):
            return []
        has_docs = "documents" in raw_indexes
        peer_indexes = tuple(idx for idx in ("source", "graph") if idx in raw_indexes)
        if not has_docs and not peer_indexes:
            return []

        route_tokens: list[str] = []
        own_paths = {p.replace("\\", "/").strip("/") for p in self.locator_paths if p}
        for srow in source_rows:
            if isinstance(srow.get("path"), str) and srow["path"]:
                own_paths.add(srow["path"].replace("\\", "/").strip("/"))
            for line_txt in srow.get("text") or ():
                if not isinstance(line_txt, str):
                    continue
                for match in _VIEW_API_ROUTE_RE.finditer(line_txt):
                    cleaned = match.group("route").strip().rstrip(".:/-")
                    segs = [
                        seg for seg in cleaned.split("/")
                        if seg and not seg.startswith((":", "{", "<")) and not any(ch in seg for ch in "{}<>")
                    ][:3]
                    if len(segs) >= 2:
                        tok = "/" + "/".join(segs)
                        if tok not in route_tokens:
                            route_tokens.append(tok)
                        if len(segs) >= 3 and not re.fullmatch(r"v[1-9][0-9]*", segs[1].lower()):
                            base_tok = f"/{segs[0]}/{segs[1]}"
                            if base_tok not in route_tokens:
                                route_tokens.append(base_tok)
                        if len(route_tokens) >= 4:
                            break
                if len(route_tokens) >= 4:
                    break
            if len(route_tokens) >= 4:
                break
        if not route_tokens:
            return []

        max_res = getattr(getattr(self.core, "limits", None), "max_results", None)
        eff_limit = min(8, max_res) if isinstance(max_res, int) and max_res > 0 else 8
        out_rows: list[dict[str, Any]] = []
        seen_refs: set[str] = set()

        def _clean_rel_path(raw_p: Any) -> str | None:
            if not isinstance(raw_p, str) or not raw_p.strip():
                return None
            norm = raw_p.replace("\\", "/").strip().strip("/")
            if not norm or norm == "." or ".." in PurePosixPath(norm).parts:
                return None
            if TARGET_GUIDANCE_RE.search(norm):
                return None
            if any(part.lower() in EVALUATOR_ROOTS for part in PurePosixPath(norm).parts):
                return None
            return norm

        if has_docs:
            for rtok in route_tokens:
                if len(out_rows) >= MAX_CONTRACT_REF_ROWS:
                    break
                try:
                    resp = self.core.search(query=rtok, indexes=("documents",), limit=eff_limit)
                except (ValueError, LookupError, PermissionError, TypeError, OSError) as exc:
                    raise_machine_fault(exc)
                    resp = {}
                for item in (resp.get("results") if isinstance(resp, Mapping) else ()) or ():
                    if len(out_rows) >= MAX_CONTRACT_REF_ROWS or not isinstance(item, Mapping):
                        break
                    ref = item.get("identity")
                    kind = str(item.get("kind") or "")
                    if (
                        not isinstance(ref, str)
                        or ref in seen_refs
                        or ref.startswith(_TOOL_OBS_PREFIX)
                        or kind == "tool_observation"
                        or item.get("index") == "observations"
                        or kind not in {"document_record", "document_chunk", "document", "document_section"}
                    ):
                        continue
                    if allowed_refs is not None and ref not in allowed_refs:
                        continue
                    if _has_tool_observation_ref(item):
                        continue
                    loc = item.get("location") if isinstance(item.get("location"), Mapping) else {}
                    payload = item.get("payload") if isinstance(item.get("payload"), Mapping) else {}
                    if payload.get("document_kind") == "unit_test" or payload.get("subtype") in {"case", "heading"}:
                        continue
                    doc_path = _clean_rel_path(loc.get("path") or payload.get("path") or item.get("path"))
                    if doc_path is None or doc_path in own_paths:
                        continue
                    if isinstance(item.get("name"), str) and TARGET_GUIDANCE_RE.search(item["name"]):
                        continue
                    seen_refs.add(ref)
                    raw_txt = str(item.get("text") or item.get("name") or rtok).strip()
                    clean_txt = " ".join(redact_source_line(raw_txt, assignments=False).replace(_TOOL_OBS_PREFIX, "").split())
                    row: dict[str, Any] = {
                        "ref": ref,
                        "role": CONTRACT_CHUNK_ROLE,
                        "kind": kind,
                        "path": doc_path,
                        "route": rtok,
                        "summary": clean_txt[:MAX_CONTRACT_SUMMARY_CHARS],
                    }
                    raw_ln = loc.get("start_line")
                    if isinstance(raw_ln, int) and not isinstance(raw_ln, bool) and raw_ln > 0:
                        row["line"] = raw_ln
                    out_rows.append(row)

        if peer_indexes:
            peer_count = 0
            for rtok in route_tokens:
                if peer_count >= MAX_PEER_ROUTE_REF_ROWS:
                    break
                try:
                    resp = self.core.search(query=rtok, indexes=peer_indexes, limit=eff_limit)
                except (ValueError, LookupError, PermissionError, TypeError, OSError) as exc:
                    raise_machine_fault(exc)
                    resp = {}
                for item in (resp.get("results") if isinstance(resp, Mapping) else ()) or ():
                    if peer_count >= MAX_PEER_ROUTE_REF_ROWS or not isinstance(item, Mapping):
                        break
                    ref = item.get("identity")
                    kind = str(item.get("kind") or "")
                    if (
                        not isinstance(ref, str)
                        or ref in seen_refs
                        or ref.startswith(_TOOL_OBS_PREFIX)
                        or kind == "tool_observation"
                        or item.get("index") == "observations"
                        or kind not in {"source_file", "entry_point", "symbol"}
                    ):
                        continue
                    if allowed_refs is not None and ref not in allowed_refs:
                        continue
                    if _has_tool_observation_ref(item):
                        continue
                    loc = item.get("location") if isinstance(item.get("location"), Mapping) else {}
                    payload = item.get("payload") if isinstance(item.get("payload"), Mapping) else {}
                    peer_path = _clean_rel_path(
                        loc.get("path") or payload.get("path") or (item.get("name") if kind == "source_file" else None)
                    )
                    if peer_path is None or peer_path in own_paths:
                        continue
                    seen_refs.add(ref)
                    peer_count += 1
                    raw_nm = str(item.get("name") or peer_path).strip()
                    clean_nm = " ".join(redact_source_line(raw_nm, assignments=False).replace(_TOOL_OBS_PREFIX, "").split())
                    prow: dict[str, Any] = {
                        "ref": ref,
                        "role": DFD_PEER_ROUTE_ROLE,
                        "kind": kind,
                        "path": peer_path,
                        "route": rtok,
                        "summary": f"{rtok} peer in {peer_path}: {clean_nm}"[:MAX_CONTRACT_SUMMARY_CHARS],
                    }
                    raw_ln = loc.get("start_line")
                    if isinstance(raw_ln, int) and not isinstance(raw_ln, bool) and raw_ln > 0:
                        prow["line"] = raw_ln
                    out_rows.append(prow)

        return out_rows


def _normalize_native_source_path(path: str | None) -> str | None:
    if not isinstance(path, str) or not path.strip():
        return None
    norm = path.replace("\\", "/").strip().strip("/")
    while norm.startswith("./"):
        norm = norm[2:]
    while norm.startswith("source/") and len(norm) > len("source/"):
        norm = norm[len("source/"):]
    if not norm or norm == "." or ".." in PurePosixPath(norm).parts:
        return None
    return norm


def _peelf_query_paths(path: str) -> tuple[str, ...]:
    canon = _normalize_native_source_path(path)
    raw = path.replace("\\", "/").strip().strip("/")
    variants: list[str] = []
    for cand in (canon, f"source/{canon}" if canon else None, raw):
        if isinstance(cand, str) and cand and cand not in variants:
            variants.append(cand)
    return tuple(variants)


def _is_native_source_path(path: str | None) -> bool:
    return bool(path) and PurePosixPath(str(path)).suffix.lower() in _NATIVE_SOURCE_SUFFIXES


def _core_supports_indexes(core: Any) -> bool:
    find_fn = getattr(core, "find", None)
    if find_fn is None:
        return False
    try:
        params = inspect.signature(find_fn).parameters
    except (TypeError, ValueError):
        return True
    return "indexes" in params or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())


def _peelf_guard_text(guard: Any) -> str:
    if isinstance(guard, str):
        text = " ".join(guard.split())
    elif isinstance(guard, Mapping):
        raw = (
            guard.get("summary")
            or guard.get("display")
            or guard.get("instruction")
            or guard.get("asm")
            or guard.get("condition")
            or guard.get("text")
        )
        if isinstance(raw, str) and raw.strip():
            text = " ".join(raw.split())
        elif isinstance(guard.get("mnemonic"), str) and guard["mnemonic"].strip():
            ops = guard.get("operands")
            op_str = (
                ", ".join(str(x).strip() for x in ops if str(x).strip())
                if isinstance(ops, Sequence) and not isinstance(ops, (str, bytes, bytearray))
                else str(ops or "").strip()
            )
            text = f"{guard['mnemonic'].strip()} {op_str}".strip()
        else:
            parts = [
                f"{k}={v}"
                for k in ("va", "operator", "op", "bound")
                if (v := guard.get(k)) is not None and isinstance(v, (str, int, float, bool))
            ]
            text = " ".join(parts)
    else:
        text = ""
    if not text:
        return ""
    return " ".join(redact_source_line(text).replace(_TOOL_OBS_PREFIX, "").split())[:96]


def _format_peelf_summary(item: Mapping[str, Any], payload: Mapping[str, Any]) -> str:
    raw_fn = str(payload.get("demangled_name") or payload.get("function") or item.get("name") or "unknown").strip()
    fn_name = redact_source_line(raw_fn, assignments=False).replace(_TOOL_OBS_PREFIX, "").strip() or "unknown"
    frame_bytes = payload.get("stack_frame_bytes")
    frame_token = (
        f"frame={frame_bytes}B"
        if isinstance(frame_bytes, int) and not isinstance(frame_bytes, bool)
        else "frame=unknown"
    )
    canary = payload.get("has_stack_canary")
    canary_token = f"canary={canary}" if isinstance(canary, bool) else "canary=unknown"
    buf_tokens: list[str] = []
    raw_buffers = payload.get("local_buffers")
    if isinstance(raw_buffers, Sequence) and not isinstance(raw_buffers, (str, bytes, bytearray)):
        for buf in raw_buffers[:4]:
            if isinstance(buf, Mapping):
                bname = redact_source_line(str(buf.get("name") or "local").strip(), assignments=False)
                btype = redact_source_line(str(buf.get("type") or "").strip(), assignments=False)
                bsize = buf.get("size_bytes")
                if btype and ("[" in btype or not isinstance(bsize, int) or isinstance(bsize, bool)):
                    buf_tokens.append(f"{bname}:{btype}")
                elif btype and isinstance(bsize, int) and not isinstance(bsize, bool):
                    buf_tokens.append(f"{bname}:{btype}[{bsize}B]")
                elif isinstance(bsize, int) and not isinstance(bsize, bool):
                    buf_tokens.append(f"{bname}:{bsize}B")
                elif bname:
                    buf_tokens.append(bname)
            elif isinstance(buf, str) and buf.strip():
                buf_tokens.append(redact_source_line(buf.strip(), assignments=False))
    buffers_token = f"buffers={','.join(buf_tokens)}" if buf_tokens else "buffers=none"
    raw_guards = payload.get("dominating_guards")
    guard_tokens: list[str] = []
    total_guards = 0
    if isinstance(raw_guards, Sequence) and not isinstance(raw_guards, (str, bytes, bytearray)):
        total_guards = len(raw_guards)
        for guard in raw_guards[:2]:
            rendered = _peelf_guard_text(guard)
            if rendered:
                guard_tokens.append(rendered)
    if total_guards > 0 and guard_tokens:
        guards_token = f"guards={total_guards} ({'; '.join(guard_tokens)})"
    elif total_guards > 0 or compiled_function_has_no_guard(payload):
        guards_token = f"guards={total_guards}"
    else:
        guards_token = "guards=unknown"
    assembled = f"{fn_name} {frame_token} {canary_token} {buffers_token} {guards_token}"
    cleaned = " ".join(redact_source_line(assembled, assignments=False).replace(_TOOL_OBS_PREFIX, "").split())
    return cleaned[:MAX_PEELF_SUMMARY_CHARS]


def _clean_debug_text(text: str) -> str:
    return redact_source_line(text, assignments=False).replace(_TOOL_OBS_PREFIX, "")


def _sanitize_compiled_debug_record(rec: Mapping[str, Any]) -> dict[str, Any]:
    out = dict(rec)
    for key in ("name", "summary", "inlined_into", "type_kind"):
        if isinstance(out.get(key), str):
            out[key] = _clean_debug_text(out[key])
    if isinstance(out.get("members"), Sequence) and not isinstance(out.get("members"), (str, bytes, bytearray)):
        clean_members: list[dict[str, Any]] = []
        for member in out["members"]:
            if isinstance(member, Mapping):
                cm = dict(member)
                for mkey in ("name", "type"):
                    if isinstance(cm.get(mkey), str):
                        cm[mkey] = _clean_debug_text(cm[mkey])
                clean_members.append(cm)
        out["members"] = clean_members
    return out


def _compiled_debug_view_fields(rec: Mapping[str, Any]) -> dict[str, Any]:
    kind = str(rec["kind"])
    out: dict[str, Any] = {
        "kind": kind,
        "name": _clean_debug_text(str(rec.get("name") or "")),
        "summary": _clean_debug_text(str(rec.get("summary") or "")),
    }
    if kind == "type_layout":
        if isinstance(rec.get("byte_size"), int) and not isinstance(rec.get("byte_size"), bool):
            out["byte_size"] = int(rec["byte_size"])
        if isinstance(rec.get("type_kind"), str) and rec["type_kind"]:
            out["type_kind"] = _clean_debug_text(str(rec["type_kind"]))
        if isinstance(rec.get("members"), Sequence) and not isinstance(rec.get("members"), (str, bytes, bytearray)):
            out["members"] = [dict(m) for m in rec["members"] if isinstance(m, Mapping)]
        if isinstance(rec.get("members_omitted"), int) and rec["members_omitted"] > 0:
            out["members_omitted"] = int(rec["members_omitted"])
    else:
        if isinstance(rec.get("inlined_into"), str) and rec["inlined_into"]:
            out["inlined_into"] = _clean_debug_text(str(rec["inlined_into"]))
    src_path = rec.get("source_path") or rec.get("path")
    if isinstance(src_path, str) and src_path:
        out["path"] = src_path
    line = rec.get("line")
    if isinstance(line, int) and not isinstance(line, bool) and line > 0:
        out["line"] = line
    return out


def _gap_text(gap: Mapping[str, Any]) -> str:
    return f"{gap.get('producer')}: {gap.get('state')}: {gap.get('reason')}"


def _calls_note(package: Mapping[str, Any]) -> str | None:
    """What a hunt view states in place of two empty lists: assembly looks up the calls of a lead's function only, so
    here empty lists would read as "nothing calls it"."""
    nb = package.get("neighborhood") or {}
    if package.get("kind") != "hunt" or nb.get("call_depth") is None or nb.get("callers") or nb.get("callees"):
        return None
    if "graph" not in ((package.get("retrieval") or {}).get("indexes") or ()):
        return "not looked up: there is no code graph"
    return ("not looked up: find (indexes graph, kind symbol, definition line), then query_code_graph callers or "
            f"callees; {GRAPH_MISSES}")


def _inline_gap_text(gap: Mapping[str, Any]) -> tuple[str, bool]:
    """The gap as the document states it, and whether that is all of it. What the package itself cut keeps its
    whole text, because the text ends with the way to the rest."""
    text = _gap_text(gap)
    if len(text) <= MAX_INLINE_GAP or gap.get("state") == "truncated":
        return text, True
    return f"{text[:MAX_INLINE_GAP]} ... (whole text in gaps.jsonl)", False


def campaign_view(campaign: Any, *, complete: bool = False) -> dict[str, Any] | None:
    """The view of a package's ``campaign_area``: names, paths and lines, never identities or prose beyond the
    planner's mission. The two lists are bounded unless ``complete``."""
    if not isinstance(campaign, Mapping):
        return None
    bound = None if complete else 400
    return {"rule": str(campaign.get("rule", "")), "authority": "routing_context",
            "plan_id": str(campaign.get("plan_id", "")), "area_id": str(campaign.get("area_id", "")),
            "title": str(campaign.get("title", ""))[:120], "mission": str(campaign.get("mission", ""))[:1000],
            "weakness_classes": [str(item) for item in campaign.get("weakness_classes", ())][:8],
            "priority": int(campaign.get("priority", 0)), "agents": int(campaign.get("agents", 0)),
            "functions": [{"name": str(item.get("name", ""))[:160], "path": str(item.get("path", "")),
                           "line": item.get("line")} for item in campaign.get("functions", ())][:bound],
            "entry_points": [{"path": item.get("path"), "line": item.get("line"),
                              "display": str(item.get("display", ""))[:120]}
                             for item in campaign.get("entry_points", ())][:bound]}


def campaign_paths(package: Mapping[str, Any]) -> set[str]:
    """The files of the campaign area, which a hunter may name in a locator whether or not a window shows them."""
    area = package.get("campaign_listing") or package.get("campaign_area")
    return {item["path"] for section in ("functions", "entry_points")
            for item in (area.get(section, ()) if isinstance(area, Mapping) else ())
            if isinstance(item.get("path"), str) and item["path"]}


def campaign_rows_left_out(package: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The functions and entry points of the campaign area that ``campaign_view`` doesn't show."""
    area = package.get("campaign_area")
    if not isinstance(area, Mapping):
        return []
    listing = package.get("campaign_listing") or area
    shown = campaign_view(area) or {}
    left_out: list[dict[str, Any]] = []
    for section, name in (("functions", "name"), ("entry_points", "display")):
        items = listing.get(section, ())
        inline = {(item.get("identity"), row["path"], row["line"], row[name])
                  for item, row in zip(area.get(section, ()), shown[section])}
        whole = campaign_view({**area, section: items}, complete=True) or {}
        left_out.extend(
            {"section": f"campaign_{section}", **({"ref": item["identity"]} if item.get("identity") else {}), **row}
            for item, row in zip(items, whole[section])
            if (item.get("identity"), row["path"], row["line"], row[name]) not in inline)
    return left_out


def neighborhood_rows_left_out(package: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The sinks and entry points of a hunted unit that the package's body has no room for."""
    neighborhood = package.get("neighborhood") or {}
    return [{"section": section, **row} for section, rows in (package.get("neighborhood_listing") or {}).items()
            for shown in [{item["ref"] for item in neighborhood.get(section, ())}]
            for row in rows if row["ref"] not in shown]


_TOOL_OBS_PREFIX = "asr:tool_observation:"
_SCANNER_CONTEXT_ROLES = frozenset(
    {"bounded_analysis", "for_leads", "corroborating_findings", "corroboration", "duplicate_of"}
)


def _has_tool_observation_ref(value: Any) -> bool:
    if isinstance(value, str):
        return value.startswith(_TOOL_OBS_PREFIX)
    if isinstance(value, Mapping):
        if value.get("kind") == "tool_observation":
            return True
        return any(
            _has_tool_observation_ref(k) or _has_tool_observation_ref(v)
            for k, v in value.items()
        )
    if isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        return any(_has_tool_observation_ref(item) for item in value)
    return False


def _without_scanner_route(gap: Mapping[str, Any]) -> dict[str, Any]:
    """The gap without the clauses that send the reader to a scanner lookup."""
    clauses = [clause for clause in str(gap.get("reason", "")).split("; ") if "tool_observation" not in clause]
    return {**gap, "reason": "; ".join(clauses)}


def _blind_tool_path_gaps(gaps: Sequence[Any], neighborhood: Any) -> list[Any]:
    """``gaps`` without a word of a tool's path: the lead reads as one without a correlated dataflow path."""
    depth = neighborhood.get("call_depth") if isinstance(neighborhood, Mapping) else None
    kept, restored = [], False
    for gap in gaps:
        if not (isinstance(gap, Mapping) and gap.get("producer") == SLICE_PRODUCER
                and str(gap.get("reason", "")).startswith(TOOL_PATH_GAP_PREFIX)):
            kept.append(gap)
        elif not restored:
            restored = True
            plain = ScopeGap(SLICE_PRODUCER, str(gap.get("scope")), "unavailable",
                             f"{GAP_PATH_UNAVAILABLE}: no correlated dataflow path for this lead; the "
                             f"neighborhood is bounded by call depth {depth}").record()
            if plain not in gaps:
                kept.append(plain)
    if restored:                                    # the stored order, so the position says nothing either
        kept.sort(key=lambda gap: str(gap.get("gap_id")) if isinstance(gap, Mapping) else "")
    return kept


def _sanitize_package_for_blind_view(package: Mapping[str, Any]) -> dict[str, Any]:
    sanitized = dict(package)
    sanitized["lead_menu"] = []
    sanitized.pop("lead_listing", None)
    sanitized["lead_family"] = None
    if "rule_predicates" in sanitized:
        sanitized["rule_predicates"] = []
    if "for_leads" in sanitized:
        sanitized["for_leads"] = []
    if "corroborating_findings" in sanitized:
        sanitized["corroborating_findings"] = []
    if isinstance(sanitized.get("bounded_analysis"), Mapping):
        ba = {
            k: v
            for k, v in sanitized["bounded_analysis"].items()
            if k not in {"for_leads", "corroborating_findings"} and not _has_tool_observation_ref(v)
        }
        sanitized["bounded_analysis"] = ba
    if "evidence" in sanitized:
        sanitized["evidence"] = [
            dict(entry) if isinstance(entry, Mapping) else entry
            for entry in sanitized.get("evidence", ())
            if not _has_tool_observation_ref(entry)
        ]
    if "context" in sanitized:
        clean_context = []
        for entry in sanitized.get("context", ()):
            if not isinstance(entry, Mapping):
                continue
            if entry.get("kind") == "tool_observation":
                continue
            if str(entry.get("role", "")) in _SCANNER_CONTEXT_ROLES:
                continue
            if _has_tool_observation_ref(entry):
                continue
            clean_entry = {
                k: v
                for k, v in entry.items()
                if k not in {"bounded_analysis", "for_leads", "corroborating_findings"}
            }
            clean_context.append(clean_entry)
        sanitized["context"] = clean_context
    if "embedded_context" in sanitized:
        sanitized["embedded_context"] = [
            item for item in sanitized["embedded_context"] if not _has_tool_observation_ref(item)]
    if "coverage_gaps" in sanitized:
        sanitized["coverage_gaps"] = [
            gap for gap in map(_without_scanner_route, sanitized["coverage_gaps"]) if gap["reason"]]
    if isinstance(sanitized.get("neighborhood"), Mapping):
        nb = dict(sanitized["neighborhood"])
        nb["corroboration"] = []
        for section in ("sinks", "ranges", "guards", "callers", "callees", "flows", "entries"):
            if section in nb and isinstance(nb[section], Sequence):
                nb[section] = [
                    row for row in nb[section] if not _has_tool_observation_ref(row)
                ]
        if isinstance(nb.get("chain"), Mapping):
            chain = dict(nb["chain"])
            for chain_key in ("hops", "entries"):
                if chain_key in chain and isinstance(chain[chain_key], Sequence):
                    chain[chain_key] = [
                        row for row in chain[chain_key] if not _has_tool_observation_ref(row)
                    ]
            nb["chain"] = chain
        if isinstance(nb.get("bound"), Mapping) and _has_tool_observation_ref(nb["bound"]):
            nb["bound"] = None
        if isinstance(nb.get("function"), Mapping) and _has_tool_observation_ref(nb["function"]):
            nb["function"] = None
        nb.pop("tool_path", None)
        sanitized["neighborhood"] = nb
    if "coverage_gaps" in sanitized:
        sanitized["coverage_gaps"] = [
            gap
            for gap in sanitized.get("coverage_gaps", ())
            if not (
                (isinstance(gap, Mapping) and gap.get("producer") == "bounded_analysis")
                or _has_tool_observation_ref(gap)
            )
        ]
        sanitized["coverage_gaps"] = _blind_tool_path_gaps(sanitized["coverage_gaps"], sanitized.get("neighborhood"))
    if isinstance(sanitized.get("retrieval"), Mapping):
        ret = dict(sanitized["retrieval"])
        if "entity_ids" in ret:
            ret["entity_ids"] = [
                eid
                for eid in ret.get("entity_ids", ())
                if not str(eid).startswith(_TOOL_OBS_PREFIX)
            ]
        if "indexes" in ret:
            ret["indexes"] = [idx for idx in ret.get("indexes", ()) if idx != "observations"]
        sanitized["retrieval"] = ret
    if isinstance(sanitized.get("rank"), Mapping) and isinstance(sanitized["rank"].get("basis"), Sequence):
        rank_doc = dict(sanitized["rank"])
        delta = 0
        basis_rows = []
        for sig in rank_doc["basis"]:
            if isinstance(sig, Mapping) and sig.get("signal") == "lead_hints" and sig.get("value") not in (0, None):
                delta += int(sig["value"])
                basis_rows.append({**dict(sig), "value": 0, "reason": None})
            else:
                basis_rows.append(sig)
        if delta:
            rank_doc["basis"] = basis_rows
            if isinstance(rank_doc.get("score"), int):
                rank_doc["score"] = max(0, rank_doc["score"] - delta)
            sanitized["rank"] = rank_doc
    return sanitized


def build_view(
    package: Mapping[str, Any],
    core: Any,
    limits: ViewLimits = ViewLimits(),
    *,
    scanner_blind: bool = False,
    setup: SetupFunctions | None = None,
    callers: ViewCallers | None = None,
) -> PackageView:
    """Build the labelled, budgeted view of ``package`` (routing fields are set by the caller per cell).

    ``setup`` finds the functions called before a lead's line, and ``callers`` the callers of its function; without
    them the view has none. A hunt's view never has callers.
    """
    raw_package = package
    granted_entity_ids = set((raw_package.get("retrieval") or {}).get("entity_ids") or ())
    if scanner_blind:
        package = _sanitize_package_for_blind_view(package)
    listed = package.get("context", ())
    embedded = ({(role, ref) for role, ref in package["embedded_context"]} if "embedded_context" in package else None)
    if embedded is not None:
        package = {**package, "context": [entry for entry in listed if (entry["role"], entry["id"]) in embedded]}
    builder = _Builder(package, core, limits, setup)
    nb = builder.neighborhood
    leads = builder.leads()
    paged = builder.paged_leads()
    source, source_gaps = builder.source_rows(leads)
    rule = VIEW_RULE
    caller_rows: list[dict[str, Any]] = []                  # apart from ``source``: nothing else may depend on them
    caller_notes: list[str] = []
    callers_dropped: list[str] = []
    if callers is not None and limits.max_caller_bytes > 0 and package.get("kind") == "finding_lead" and not scanner_blind:
        rule = CALLERS_VIEW_RULE
        caller_rows, caller_notes = builder.caller_rows(callers, leads, source)
    scope = package.get("scope", {})
    partition_key = str(scope.get("partition_key", ""))
    unit_key = partition_key.split("#", 1)[0] if package.get("kind") == "hunt" else None

    neighborhood_refs = {row["ref"] for name in ("sinks", "ranges", "guards", "callers", "callees", "flows", "entries",
                                                  "corroboration") for row in nb.get(name, ())}
    neighborhood_refs |= {nb["build"]["ref"]} if nb.get("build") else set()
    neighborhood_refs |= {nb["function"]["symbol"]} if nb.get("function") else set()
    lead_refs = {lead["ref"] for lead in leads}
    # A hunt package's context is unit-wide and referenced once (T-5000): it goes to a file, not into rows. Of a
    # lead package's complete list, the entries the body embeds are rows as well.
    unit_reference = package.get("unit_context") if isinstance(package.get("unit_context"), Mapping) else None
    unit_facets = package.get("unit_facets") if isinstance(package.get("unit_facets"), Mapping) else None
    tag_names = {identity: row["tag"] for row in (unit_facets or {}).get("tags", ()) for identity in row["entity_ids"]}
    tag_refs, memory, other, unit_rows = [], [], [], []
    for entry in listed:
        ref, role = entry["id"], entry["role"]
        if ref in neighborhood_refs or ref in lead_refs:
            continue
        navigation = {}
        if role == "control_context" and entry["kind"] == "precomputed_fact" and not entry.get("control_assessment"):
            found = core.find(identity=ref, indexes=("precomputed",), limit=1)["results"]
            payload = found[0]["payload"] if found else {}
            result = payload.get("result") or {}
            if payload.get("fact_type") in {"document_drift", "document_mapping"}:
                if result.get("authority") != "provisional_navigation_lead":
                    raise ValueError("document package context lost its provisional authority")
                navigation = {"document_navigation": {
                    key: result[key] for key in ("authority", "drift_kind", "mapping_status", "subject",
                                                "summary", "method", "route", "handler_path", "handler_line",
                                                "spec_path") if key in result}}
        bounded = {}
        if role == "bounded_analysis":
            from appsec_review.review.bounded_analysis import summary as bounded_summary
            found = builder.core.find(identity=ref, limit=1)["results"]
            if len(found) != 1 or found[0]["kind"] != "review_signal":
                raise IntegrityError("CBMC package context no longer resolves to its accepted result")
            bounded = {"bounded_analysis": bounded_summary(found[0]["payload"])}
        linked = {}
        if role in {BOUNDARY_ROLE, MODEL_CHECK_ROLE}:
            found = core.find(identity=ref, indexes=("precomputed",), limit=1)["results"]
            if not found:
                raise IntegrityError("a threat model fact of the package context is no longer in the accepted index")
            linked = ThreatLinks.shown(role, found[0]["payload"])
        if unit_reference is not None:
            tag = entry.get("tag") or tag_names.get(ref)
            unit_rows.append({"ref": ref, "role": role, "kind": entry["kind"], **({"tag": tag} if tag else {}),
                              **{key: entry[key] for key in ("name", "path", "line", "end_line") if key in entry},
                              **navigation, **bounded, **linked,
                              **({"control_assessment": entry["control_assessment"]}
                                 if entry.get("control_assessment") is not None else {})})
            if embedded is None or (role, ref) not in embedded:
                continue
        if entry["kind"] == "tag_assignment":
            tag_refs.append(ref)
        elif role in {"points_to", "indirect_call", "memory_object"}:
            memory.append({"ref": ref, "role": role, "kind": entry["kind"]})
        else:
            other.append({"ref": ref, "role": role, "kind": entry["kind"],
                          **navigation, **bounded, **linked,
                          **({"control_assessment": entry["control_assessment"]}
                             if entry.get("control_assessment") is not None else {})})

    own_lines = own_lines_of(package, source, [*leads, *paged])
    context_listing = list_context(unit_rows, own_lines)
    unit_rows = list(context_listing.rows)
    if scanner_blind and unit_reference is not None:
        if not unit_rows:
            unit_reference = None
        else:
            unit_bytes = file_bytes(unit_rows)
            base_counts = dict(unit_reference.get("counts") or {})
            unit_reference = {
                "schema": unit_reference["schema"],
                "sha256": hashlib.sha256(unit_bytes).hexdigest(),
                "size_bytes": len(unit_bytes),
                "counts": {
                    "context_entries": len(unit_rows),
                    "source_ids": int(base_counts.get("source_ids", 0)),
                    "entity_ids": len((package.get("retrieval") or {}).get("entity_ids", ())),
                },
            }

    existing_memory_refs = {item["ref"] for item in memory}
    peelf_rows = [
        row
        for row in builder.peelf_dissection_rows()
        if row["ref"] not in neighborhood_refs
        and row["ref"] not in lead_refs
        and row["ref"] not in existing_memory_refs
    ]
    memory.extend(peelf_rows)
    dissection_refs = {row["ref"] for row in peelf_rows}
    existing_memory_refs.update(dissection_refs)

    compiled_layouts, compiled_debug_refs = builder.compiled_debug_layouts(source)
    for rec in compiled_layouts:
        ref = str(rec["ref"])
        if granted_entity_ids and ref not in granted_entity_ids:
            continue
        if ref in neighborhood_refs or ref in lead_refs or ref in existing_memory_refs:
            continue
        existing_memory_refs.add(ref)
        role = COMPILED_DEBUG_LAYOUT_ROLE if rec.get("kind") == "type_layout" else COMPILED_INLINE_FRAME_ROLE
        memory.append({"ref": ref, "role": role, **_compiled_debug_view_fields(rec)})
    build_debug_items: list[tuple[str, dict[str, Any]]] = (
        [(str(rec["ref"]), _compiled_debug_view_fields(rec)) for rec in compiled_layouts]
        if nb.get("build") and compiled_layouts
        else []
    )

    sca_citable_refs: frozenset[str] = frozenset()
    if not scanner_blind:
        sca_rows, _, _, sca_citable_refs = builder.sca_reachability_info()
        if sca_rows:
            sca_by_ref = {str(r["ref"]): r for r in sca_rows}
            hydrated_other: list[dict[str, Any]] = []
            placed_sca: set[str] = set()
            for r_ref, s_row in sca_by_ref.items():
                if r_ref not in neighborhood_refs and r_ref not in lead_refs:
                    hydrated_other.append(dict(s_row))
                    placed_sca.add(r_ref)
            for item in other:
                if item["ref"] in placed_sca:
                    continue
                hydrated_other.append(item)
            existing_all_refs = (
                neighborhood_refs
                | lead_refs
                | set(tag_refs)
                | {s["ref"] for s in source}
                | {m["ref"] for m in memory}
                | {o["ref"] for o in hydrated_other}
            )
            for extra_ref in sorted(sca_citable_refs):
                if extra_ref in existing_all_refs or extra_ref.startswith(_TOOL_OBS_PREFIX):
                    continue
                ekind = extra_ref.split(":", 2)[1] if extra_ref.count(":") >= 2 else "entity"
                hydrated_other.append({"ref": extra_ref, "role": "dependency", "kind": ekind})
                existing_all_refs.add(extra_ref)
            other = hydrated_other

    _, blint_hardening_flags, blint_sec_summaries = (
        ({}, [], []) if scanner_blind else builder.artifact_security_info()
    )

    contract_peer_refs: set[str] = set()
    if unit_reference is None and package.get("kind") == "hunt":
        allowed_extra = (
            None
            if scanner_blind
            else set((package.get("retrieval") or {}).get("entity_ids", ()))
        )
        existing_other_refs = {item["ref"] for item in other} | {item["ref"] for item in memory}
        extra_other_rows = [
            row
            for row in builder.contract_and_peer_rows(source, allowed_refs=allowed_extra)
            if row["ref"] not in neighborhood_refs
            and row["ref"] not in lead_refs
            and row["ref"] not in existing_other_refs
        ]
        other.extend(extra_other_rows)
        contract_peer_refs = {row["ref"] for row in extra_other_rows}

    rows: dict[str, list[dict[str, Any]]] = {
        "sinks": [dict(item) for item in nb.get("sinks", ())], "ranges": [dict(item) for item in nb.get("ranges", ())],
        "guards": [dict(item) for item in nb.get("guards", ())], "callers": [dict(item) for item in nb.get("callers", ())],
        "callees": [dict(item) for item in nb.get("callees", ())], "flows": [dict(item) for item in nb.get("flows", ())],
        "entries": [dict(item) for item in nb.get("entries", ())], "memory": memory,
        "corroboration": [dict(item) for item in nb.get("corroboration", ())],
        "tags": builder.tags(tag_refs), "other": other,
        "model": list((scope.get("operation") or {}).get("model_context", ()))}

    # Gaps: material ones inline (bounded), everything else in the hash-referenced file.
    terms = {str(item) for item in builder.locator_paths} | {lead["ref"] for lead in leads} | neighborhood_refs
    terms.update(scope.get("artifact_ids", ()))
    terms |= {str(scope.get("build_unit_id"))} if scope.get("build_unit_id") else set()
    if nb.get("function") and len(nb["function"]["name"]) >= 4:
        terms.add(nb["function"]["name"])
    material, file_gaps = [], []
    for gap in package.get("coverage_gaps", ()):
        (material if is_material_gap(gap, partition_key=partition_key, unit_key=unit_key, terms=terms)
         else file_gaps).append(gap)
    # What the package itself cut comes first, then what qualifies the callers, because a list without callers reads
    # as "nothing calls it"; gaps that say the same about different scopes share one row.
    alike: dict[str, list[Mapping[str, Any]]] = {}
    for gap in sorted(material, key=lambda gap: (gap.get("state") != "truncated",
                                                 gap.get("producer") != CALLER_PRODUCER)):
        alike.setdefault(_gap_text(gap), []).append(gap)
    stated = list(alike.values())
    inline_gaps = [_inline_gap_text(gaps[0])[0] + (f" (x{len(gaps)}, scopes in gaps.jsonl)" if len(gaps) > 1 else "")
                   for gaps in stated[:MAX_INLINE_GAPS]]
    inline_count = sum(map(len, stated[:MAX_INLINE_GAPS]))
    file_gaps.extend(gap for gaps in stated[MAX_INLINE_GAPS:] for gap in gaps)
    clipped_gaps = [gap for gaps in stated[:MAX_INLINE_GAPS] if len(gaps) > 1 or not _inline_gap_text(gaps[0])[1]
                    for gap in gaps]
    local_gaps = list(source_gaps)
    if nb.get("build") is None and package.get("kind") == "finding_lead":
        pass                                      # a missing build summary is already a stored build_provenance gap
    omitted: dict[str, int] = {}
    omitted_rows = [*paged, *neighborhood_rows_left_out(package), *campaign_rows_left_out(package),
                    *({"section": "trust_boundaries", **row} for row in package.get("trust_boundary_listing", ()))]
    trust_boundaries = dict(scope["trust_boundaries"]) if "trust_boundaries" in scope else None
    campaign = campaign_view(package.get("campaign_area"))

    texts: dict[str, str] = {}

    def side_file(items: Sequence[Mapping[str, Any]]) -> tuple[tuple[Mapping[str, Any], ...], dict[str, Any]]:
        data = file_bytes(items)
        return tuple(items), {"count": len(items), "bytes": len(data), "sha256": sha256_hex(data.decode("utf-8"))}

    # Rows taken out of the view go to omitted_rows.jsonl; these files stay the same whatever is taken out.
    unchanged = {name: side_file(items) for name, items in (
        ("gaps.jsonl", [*clipped_gaps, *file_gaps]), (UNIT_CONTEXT_FILE, unit_rows),
        (FUNCTION_SOURCE_FILE, builder.function_source)) if items}
    if UNIT_CONTEXT_FILE in unchanged:
        unchanged[UNIT_CONTEXT_FILE][1]["lines"] = len(context_listing.lines)

    def render() -> tuple[dict[str, Any], dict[str, str], dict[str, tuple[Mapping[str, Any], ...]]]:
        labels: dict[str, str] = {}
        texts.clear()
        by_ref: dict[str, str] = {}
        counters: dict[str, int] = {}

        def label(letter: str, ref: str | None) -> str:
            counters[letter] = counters.get(letter, 0) + 1
            text = f"{letter}{counters[letter]}"
            if ref is not None:
                labels[text] = ref
                by_ref.setdefault(ref, text)
            return text

        def labelled(letter: str, items: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
            out = []
            for item in items:
                if item["ref"] in by_ref:
                    continue
                out.append({"label": label(letter, item["ref"]), **item})
            return out

        view_leads = [
            {
                "label": label("L", lead["ref"]),
                **lead,
                **(
                    {"control_assessment": compact_control_assessment(lead["control_assessment"], control_tier)}
                    if control_tier > 0 and isinstance(lead.get("control_assessment"), Mapping)
                    else {}
                ),
            }
            for lead in leads
        ]
        view_source = [{"label": label("S", item["ref"]), **item} for item in [*source, *caller_rows]]
        chain = nb.get("chain") or {}
        chain_view = {"reached": bool(chain.get("reached")), "depth_limit": chain.get("depth_limit"),
                      "hops": labelled("F", chain.get("hops", ())), "entries": labelled("E", chain.get("entries", ()))}
        slice_record = nb.get("slice") if isinstance(nb.get("slice"), Mapping) else None
        calls_note = _calls_note(package)
        neighborhood = {
            "rule": nb.get("rule"), "call_depth": nb.get("call_depth"), "chain": chain_view,
            "bound": dict(nb["bound"]) if isinstance(nb.get("bound"), Mapping) else None,
            "slice": ({"paths": len(slice_record.get("paths", ())),
                       "lines": sum(len(item.get("lines", ())) for item in slice_record.get("functions", ())),
                       "omitted_lines": (slice_record.get("omitted") or {}).get("lines", 0),
                       "strategies": {item["name"]: item["state"] for item in slice_record.get("strategies", ())}}
                      if slice_record is not None else None),
            "function": ({"name": nb["function"]["name"], "path": nb["function"]["path"],
                          "line": nb["function"]["start_line"], "basis": nb["function"]["basis"]}
                         if nb.get("function") else None),
            "sinks": labelled("K", rows["sinks"]), "ranges": labelled("R", rows["ranges"]),
            "guards": labelled("G", rows["guards"]),
            **({"callers_and_callees": calls_note} if calls_note else
               {"callers": labelled("F", rows["callers"]), "callees": labelled("F", rows["callees"])}),
            "flows": labelled("P", rows["flows"]), "entries": labelled("E", rows["entries"]),
            "memory": labelled("M", rows["memory"]),
        }
        unread_steps = 0
        if tool_path is not None:
            context, max_paths, max_steps = TOOL_PATH_TIERS[tool_tier]
            shown_path = reduce_tool_path(tool_path, max_paths, max_steps) if tool_tier else tool_path
            neighborhood["tool_path"], code_lines, unread_steps = builder.tool_path(shown_path, context, by_ref)
            if tool_tier == 0:
                tool_code_lines[0] = code_lines
            else:
                omitted["tool_path_code"] = tool_code_lines[0] - code_lines
                omitted["tool_path_steps"] = (sum(len(item["steps"]) for item in tool_path["paths"])
                                              - sum(len(item["steps"]) for item in shown_path["paths"]))
        corroboration = labelled("C", rows["corroboration"][:MAX_INLINE_CORROBORATION])
        inline_rest = rows["corroboration"][MAX_INLINE_CORROBORATION:]
        tags = labelled("T", rows["tags"])
        compacted_other_input = [
            {
                **item,
                **(
                    {"control_assessment": compact_control_assessment(item["control_assessment"], control_tier)}
                    if control_tier > 0 and isinstance(item.get("control_assessment"), Mapping)
                    else {}
                ),
            }
            for item in rows["other"]
        ]
        other_rows = labelled("O", compacted_other_input)
        build = None
        if nb.get("build"):
            build = {"label": label("B", nb["build"]["ref"]), **{k: v for k, v in nb["build"].items() if k not in
                                                                  {"rule", "ref"}}}
            if blint_hardening_flags:
                cur_bh = list(build.get("hardening") or ())
                build["hardening"] = [*cur_bh, *(h for h in blint_hardening_flags if h not in cur_bh)]
            if blint_sec_summaries:
                build["security_properties"] = [dict(s) for s in blint_sec_summaries]
            if build_debug_items:
                build["compiled_debug_layouts"] = [
                    {
                        **({"label": m_label} if (m_label := by_ref.get(ref)) else {}),
                        **item,
                    }
                    for ref, item in build_debug_items
                ]
        elif blint_sec_summaries:
            first_ref = str(blint_sec_summaries[0]["ref"])
            build = {
                "label": label("B", first_ref),
                "compiler": None,
                "flags": [],
                "flags_omitted": 0,
                "hardening": list(blint_hardening_flags),
                "security_properties": [dict(s) for s in blint_sec_summaries],
                "actions": 1,
                "complete": True,
            }
        gap_texts = [*inline_gaps, *local_gaps]
        if unread_steps:
            gap_texts.append(f"tool path: the source of {unread_steps} step(s) is not readable here in the version the "
                             "tool reported; their code is not shown")
        dropped = {key: value for key, value in omitted.items() if value}
        if dropped:
            gap_texts.append("view byte budget: omitted " + ", ".join(f"{key}={value}" for key, value in sorted(dropped.items()))
                         + ("; omitted_rows.jsonl lists them" if set(dropped) - {"control_assessment", "tool_path_code"} else ""))
        material_rows = []
        gap_texts += caller_notes                           # last, so that no other label depends on them
        if callers_dropped:
            gap_texts.append(f"callers: {len(callers_dropped)} of these are not shown after all, because the view is full: "
                             f"{', '.join(callers_dropped[:4])}"[:300] if caller_notes else
                             f"callers: {len(callers_dropped)} or more exist and are not shown, because the view is full")
        for item in gap_texts:
            marker = label("X", None)
            texts[marker] = item
            material_rows.append({"label": marker, "text": item})
        corroborating_rows = [dict(item) for item in inline_rest]
        tool_path_rows = [{"section": "tool_path_steps", "ref": item["ref"], "tool": item["tool"], **step}
                          for item in nb["tool_path"]["paths"] for step in item["steps"]
                          ] if omitted.get("tool_path_steps") else []
        files: dict[str, tuple[Mapping[str, Any], ...]] = {}
        file_index: dict[str, Any] = {}
        changing = {name: side_file(items) for name, items in (
            ("corroborating_findings.jsonl", corroborating_rows),
            (OMITTED_ROWS_FILE, [*tool_path_rows, *omitted_rows])) if items}
        for name, (items, entry) in (unchanged | changing).items():
            files[name], file_index[name] = items, entry
        document: dict[str, Any] = {
            "schema": VIEW_SCHEMA, "rule": rule, "protocol": PROTOCOL, "kind": package.get("kind"),
            "lane": package.get("lane"), "lead_family": package.get("lead_family"),
            "persona": None, "stack_profile": None,
            "scope": {"component_id": scope.get("component_id"), "build_unit_id": scope.get("build_unit_id"),
                      "partition_key": partition_key,
                      **({"trust_boundary_id": scope.get("trust_boundary_id"),
                          "trust_boundaries": dict(trust_boundaries)} if trust_boundaries is not None else {})},
            "partition": package.get("partition"), "rank": package.get("rank"),
            "leads": view_leads, "source": view_source, "neighborhood": neighborhood, "build": build,
            "corroboration": corroboration, "tags": tags, "other_context": other_rows,
            "material_gaps": material_rows, "gap_counts": {
                "stored": len(package.get("coverage_gaps", ())), "inline": inline_count, "file": len(file_gaps)},
            "files": file_index, "omitted": dropped,
            "proof_obligations": list(package.get("proof_obligations", ())),
            "graph_families": list((package.get("retrieval") or {}).get("graph_families", ())),
            "truncation": package.get("truncation"),
            "unit_context": ({"schema": unit_reference["schema"], "sha256": unit_reference["sha256"],
                              "size_bytes": unit_reference["size_bytes"], "counts": dict(unit_reference["counts"]),
                              "file": UNIT_CONTEXT_FILE} if unit_reference is not None else None),
            # Collation facets of the hunted unit (T-5008): closed tag ids and the obligations they derive.
            # Routing data for the hunt, never evidence; nothing free-text reaches the worker here.
            "facets": ({"rule": unit_facets["rule"], "tags": [row["tag"] for row in unit_facets.get("tags", ())],
                        "target_classes": list(unit_facets.get("target_classes", ())),
                        "obligations": [{"obligation": item["obligation"], "basis_tags": list(item["basis_tags"])}
                                        for item in unit_facets.get("obligations", ())]}
                       if unit_facets and package.get("kind") == "hunt" else None),
            # The hunting campaign plan's area record of a hunt package (hunting-campaign/1, review/hunt_plan.py):
            # the mission and weakness classes the planner set and the functions and entry points of this unit it
            # assigned. Routing context, never evidence; null on a finding-lead view or a rank-selected unit.
            "campaign_area": campaign,
        }
        operation = scope.get("operation")
        if operation is not None:
            document["scope"]["operation"] = {
                "authority": "routing_context", "path": operation["path"],
                "lines": [operation["start_line"], operation["end_line"]],
                "questions": list(operation["questions"]), "limitations": list(operation["limitations"]),
                "model_context_count": len(operation["model_context"]), "model_context": rows["model"],
            }
        return document, labels, files

    def take_out(excess: int) -> bool:
        """Take rows out, the section least needed first, until they are worth ``excess`` bytes of the view.

        A row counts with at least what it takes in the view, so that none is taken out that could have stayed.
        """
        nonlocal trust_boundaries
        taken: list[dict[str, Any]] = []
        while excess > 0:
            section = next((name for name in TRIM_ORDER
                            if rows[name] or (name == "memory" and build_debug_items)), None)
            routed = next((name for name in ("functions", "entry_points") if campaign and campaign[name]), None)
            if section is None and routed:
                section, item = f"campaign_{routed}", campaign[routed].pop()
                identity = package["campaign_area"][routed][len(campaign[routed])].get("identity")
                item = {**({"ref": identity} if identity else {}), **item}
            elif section is None and trust_boundaries is not None and trust_boundaries.get("candidates"):
                candidates = trust_boundaries["candidates"]
                trust_boundaries = reduced_record(trust_boundaries)
                taken.extend({"section": "trust_boundaries", **item} for item in reversed(candidates))
                omitted["trust_boundaries"] = len(candidates)
                excess -= len(json.dumps(candidates, ensure_ascii=False).encode("utf-8"))
                continue
            elif section is None and package.get("kind") == "hunt" and leads:
                section, item = "leads", leads.pop()
            elif section is None:
                break
            elif section == "memory" and build_debug_items:
                ref, fields = build_debug_items.pop()
                section, item = "compiled_debug_layouts", {"ref": ref, **fields}
            else:
                last = rows[section].pop()
                item = last if isinstance(last, Mapping) else {"ref": last}
            taken.append({"section": section, **item})
            omitted[section] = omitted.get(section, 0) + 1
            excess -= len(json.dumps(item, ensure_ascii=False).encode("utf-8")) + _ROW_LABEL_BYTES
        omitted_rows[:0] = reversed(taken)
        return bool(taken)

    control_tier = 0
    # The tool's path shrinks before any other row goes; only a view with nothing else to drop leaves it out.
    tool_path = nb.get("tool_path")
    tool_tier = 0
    tool_code_lines = [0]
    has_lead_control = any(isinstance(lead.get("control_assessment"), Mapping) for lead in leads) or any(
        isinstance(item.get("control_assessment"), Mapping) for item in rows["other"]
    )
    while True:
        document, labels, files = render()
        excess = len(json.dumps(document, sort_keys=True, ensure_ascii=False).encode("utf-8")) - limits.max_bytes
        if excess <= 0:
            break
        if caller_rows:
            callers_dropped.append(caller_rows.pop()["role"].partition(":")[2])
            continue
        if caller_notes and (callers_dropped or caller_notes != [CALLERS_NOT_SAID]):
            caller_notes = [] if callers_dropped else [CALLERS_NOT_SAID]
            continue
        if tool_path is not None and tool_tier < len(TOOL_PATH_TIERS) - 1:
            tool_tier += 1
            continue
        if has_lead_control and control_tier < MAX_CONTROL_ASSESSMENT_TIER:
            control_tier += 1
            omitted["control_assessment"] = control_tier
            continue
        if take_out(excess):
            continue
        if tool_path is not None:
            omitted["tool_path_steps"] = sum(len(item["steps"]) for item in tool_path["paths"])
            tool_path = None
        else:
            document["omitted"] = {**document["omitted"], "view_over_budget": True}
            break
    builder.locator_paths.update(row["path"] for row in caller_rows)
    if tool_path is not None:
        builder.locator_paths.update(step["at"].rpartition(":")[0]
                                     for item in document["neighborhood"]["tool_path"]["paths"] for step in item["steps"]
                                     if step["at"] is not None
                                     and step["at"].rpartition(":")[0] in tool_path["files"])
    validate_schema(VIEW_SCHEMA_FILE, document, "package view")
    return PackageView(
        document=document, labels=labels, files=files,
        locator_paths=frozenset(builder.locator_paths | campaign_paths(package)),
        lead_refs=tuple(lead["ref"] for lead in leads), texts=dict(texts),
        packaged_refs=frozenset({
            *(package.get("retrieval") or {}).get("entity_ids", ()),
            *lead_refs,
            *dissection_refs,
            *contract_peer_refs,
            *compiled_debug_refs,
            *sca_citable_refs,
        }),
        compiled_debug_layouts=tuple(compiled_layouts),
        lookup_gaps=tuple(dict.fromkeys(builder.lookup_gaps)),
        own_lines=own_lines, context_lines=context_listing.lines, context_totals=context_listing.totals,
    )


def build_package_view(
    package: Mapping[str, Any],
    core: Any,
    limits: ViewLimits = ViewLimits(),
    *,
    scanner_blind: bool = False,
) -> PackageView:
    """Build the labelled, budgeted view of ``package`` with optional fail-closed scanner blindness."""
    return build_view(package, core, limits, scanner_blind=scanner_blind)


def _join_audit_path(prefix: str, key: str) -> str:
    return f"{prefix}.{key}" if prefix else key


def _audit_document_leaks(value: Any, prefix: str, leaks: set[str], *, is_view: bool = False) -> None:
    if isinstance(value, str):
        if value.startswith(_TOOL_OBS_PREFIX):
            leaks.add(prefix or "value")
        return
    if isinstance(value, Mapping):
        if value.get("kind") == "tool_observation":
            leaks.add(_join_audit_path(prefix, "kind"))
        if value.get("role") in _SCANNER_CONTEXT_ROLES:
            leaks.add(_join_audit_path(prefix, "role"))
        for raw_key, item in value.items():
            key = str(raw_key)
            field_path = _join_audit_path(prefix, key)
            if key.startswith(_TOOL_OBS_PREFIX):
                leaks.add(field_path)
            if key in {"lead_menu", "lead_listing", "scanner_leads"} and item:
                leaks.add(field_path)
            elif is_view and prefix in {"view", ""} and key == "leads" and item:
                leaks.add(field_path)
            elif key == "tool_path" and item:
                leaks.add(field_path)
            elif key == "rule_predicates" and item:
                leaks.add(field_path)
            elif key in {"for_leads", "corroborating_findings"} and item:
                leaks.add(field_path)
            elif key in {"corroboration", "corroborating_findings.jsonl"} and item:
                leaks.add(field_path)
            elif key == "bounded_analysis" and isinstance(item, Mapping):
                if item.get("for_leads"):
                    leaks.add(_join_audit_path(field_path, "for_leads"))
                if item.get("corroborating_findings"):
                    leaks.add(_join_audit_path(field_path, "corroborating_findings"))
            _audit_document_leaks(item, field_path, leaks, is_view=is_view)
        return
    if isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        for index, item in enumerate(value):
            _audit_document_leaks(item, f"{prefix}[{index}]", leaks, is_view=is_view)


def audit_scanner_blind_leakage(
    package_doc: Mapping[str, Any],
    view_doc: Mapping[str, Any] | None = None,
) -> tuple[str, ...]:
    """Return sorted leaked scanner field paths across ``package_doc`` and optional ``view_doc``."""
    leaks: set[str] = set()
    _audit_document_leaks(package_doc, "", leaks, is_view=bool(package_doc.get("schema") == VIEW_SCHEMA))
    if view_doc is not None:
        _audit_document_leaks(view_doc, "view", leaks, is_view=True)
    return tuple(sorted(leaks))


__all__ = [
    "COMPILED_DEBUG_LAYOUT_ROLE",
    "COMPILED_INLINE_FRAME_ROLE",
    "CONTRACT_CHUNK_ROLE",
    "DFD_PEER_ROUTE_ROLE",
    "FUNCTION_SOURCE_FILE",
    "GAP_VIEW_RULE",
    "PEELF_DISSECTION_PRODUCER",
    "PEELF_DISSECTION_ROLE",
    "PROTOCOL",
    "PackageView",
    "UNIT_CONTEXT_FILE",
    "VIEW_RULE",
    "VIEW_SCHEMA",
    "ViewLimits",
    "audit_scanner_blind_leakage",
    "build_package_view",
    "build_view",
    "file_bytes",
    "is_material_gap",
]
