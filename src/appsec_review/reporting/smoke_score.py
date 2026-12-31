"""Smoke-run verification harness (T-5019): did a completed run do the right thing and produce the right things.

``score_run`` reads one run's *published* artifacts only (``runs/<run-id>/data/``: the accepted index
set, each job's ``latest.json`` handoff and the attempt artifacts those handoffs bind, the review job's
package assembly, claim projection, findings, the gate and report documents, the graph scorecard, the
model-execution receipts and the review budget ledger) and writes one closed document,
``appsec-review/smoke-score/1``, plus a one-screen text summary under ``data/verification/``. It never
changes anything else in the run, never opens the target, and never runs a tool or a model.

Two parts:

* **Structural checks** need no answer key. Each is ``pass``, ``fail`` or ``not_applicable`` (the dataset
  the check needs was not published) and names the evidence paths it read. A ``not_applicable`` check is a
  named coverage gap of the run, never a pass.
* **Keyed scoring** runs only when the user supplies the smoke answer key
  (``appsec-review/smoke-answer-key/1``, ``~/smoke-work/tools/answer-key-schema.md``). Every planted item
  is matched by its target-relative path plus line range (or function range when the key gives a
  function and no span), or by exact package/version and advisory identifiers for dependency items.
  Titles are never matched. A claim is on a code item only when the claim's *primary site* (the location of
  its ``affected_construct`` evidence; else the dossier source rows with that predicate; else a locator in the
  finding title) falls inside the item's span: entry-point, reachability, guard and impact citations are
  context and never a match, and a lead matches by its own location only.
  Per item the document records whether the file was in the accepted scope and
  its disposition, its facet tags, the leads that hit it (family, scanner, rule, admission), the packages
  that carried it (lane, package id), the claims raised on it, the judge verdicts, whether it reached the
  report and the citing source lines, then the outcome against the key's ``expected_disposition``, the one
  funnel stage the item reached (``stage_of``) and its axis (``axis_of``: the key's ``axis`` when present,
  else derived from the CWE through the predicate roll-up and the executive dimension map). Per axis the
  document gives recall, precision, coverage, stage counts and, when the key carries ``real_severity``, the
  severity the review admitted on and published (``axis_metrics``). The scorecard document and PDF are
  built from this document by ``smoke_scorecard``.

Everything here is a measurement of the run's published records. It is not evidence about the target: a
planted item the run missed is a miss of the run, and a check the run could not support is a gap.
The separate ``--decision-quality`` action writes only an external audit of sealed results; it
compares the mechanical joins with optional independent judgments, never modifying the run.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import closing
from dataclasses import dataclass, field
from datetime import datetime
from functools import cached_property
import hashlib
import json
from pathlib import Path
import re
import sqlite3
from typing import Any

from appsec_review.config.limits import ALL
from appsec_review.interchange import ProducerStatus
from appsec_review.review.adjudication import classify_blue_claim
from appsec_review.review.dispositions import FIRST_PARTY, SourceDispositions
from appsec_review.review.issue_stream import KEPT_FOR_TYPE, Outcome, gate_records
from appsec_review.review.models import (
    Admissibility, CellRecord, CellStatus, EvidenceRelation, Lane, Predicate, RelationKind, Role,
)
from appsec_review.review.independent_club import (
    BOARD_SCHEMA as INDEPENDENT_CLUB_BOARD_SCHEMA,
    COHORT_ACCOUNTING_SCHEMA as INDEPENDENT_CLUB_ACCOUNTING_SCHEMA,
    HANDOFF_SCHEMA as INDEPENDENT_CLUB_HANDOFF_SCHEMA,
    JOB_ID as INDEPENDENT_CLUB_JOB,
    PROPOSITION_HANDOFF_SCHEMA as INDEPENDENT_CLUB_PROPOSITION_HANDOFF_SCHEMA,
    AssignmentLifecycle,
    BlueChallengeDisposition,
    FailureLayer,
    FollowupResolution,
    InboxDeliveryState,
)
from appsec_review.review.team_contracts import (
    BLUE_ADJUDICATION_SUMMARY_SCHEMA, HUNT_SCOPE_ACCOUNTING_SCHEMA, SAST_ALERT_ACCOUNTING_SCHEMA,
)
from appsec_review.storage import run_folder
from appsec_review.storage.shared import safe_path

SCHEMA = "appsec-review/smoke-score/1"
SCHEMA_PATH = "docs/schemas/smoke-score.schema.json"
KEY_SCHEMA = "appsec-review/smoke-answer-key/1"
OUTPUT_DIRECTORY = Path("data") / "verification"
JSON_NAME = "smoke-score.json"
TEXT_NAME = "smoke-score.txt"

REVIEW_JOB = "job_inference_security_review"
GATE_JOB = "job_final_publication_gate"
REPORT_JOB = "job_final_report_publication"
DOSSIER_JOB = "job_dossier_publication"
GRAPH_JOB = "job_code_graph_index"
TAGGING_JOB = "job_security_tagging"
PRIORITY_JOB = "job_review_prioritization"
FACET_SHARD = "facets"
FACET_NAMESPACES = ("role", "exposure", "trust", "mechanism", "asset", "state")
PLANTED_CLASSES = ("true_positive_code", "true_positive_dependency", "fixed_code", "fixed_dependency",
                   "false_positive")
CODE_CLASSES = frozenset({"true_positive_code", "fixed_code", "false_positive"})
DEPENDENCY_CLASSES = frozenset({"true_positive_dependency", "fixed_dependency"})
EXPECTED_DISPOSITIONS = ("reported", "reported-as-fixed", "squelched")
CHECK_IDS = ("units_cover_first_party_once", "first_party_files_have_facets", "no_lead_outside_first_party",
             "classified_sink_paths_eligible", "scorecard_lists_first_party_functions_once",
             "jobs_terminal_status_tabulated")
# The closed terminal_status vocabulary (interchange.ProducerStatus); anything else is a control-layer defect.
TERMINAL_STATUSES = frozenset(str(status) for status in ProducerStatus)
MAX_JSON_BYTES = 64 * 1024 * 1024
MAX_OFFENDERS = 10_000
MAX_CITING_LINES = 4_096
MAX_ITEM_MATCHES = 100_000
_SAFE_ATTEMPT = re.compile(r"^attempt_\d{4}$")
# A relation locator: ``path:start-end#bytes@file_sha256``; a title locator is the same ``path:start[-end]`` form.
_LOCATOR = re.compile(r"(?P<path>[A-Za-z0-9_./+-]+):(?P<start>\d+)(?:-(?P<end>\d+))?")
# The evidence predicate whose location is a claim's primary site (the sink / affected construct). Citations with
# any other predicate (attacker_input_control entry points, reachability, guards, impact) are context, never a match.
PRIMARY_PREDICATE = "affected_construct"
SITE_SOURCES = ("relations", "dossier", "title", "none", "dependency")
_IDENTIFIER_SAFE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{2,}$")
# Entity kinds whose location is a whole file (or a file-level ranking row): they never cite a planted span.
FILE_LEVEL_KINDS = frozenset({"source_file", "priority_item", "review_context_file", "component", "project"})

# -- axes and funnel stages ------------------------------------------------------------------------------
# The key's closed axis vocabulary (smoke-answer-key v1.1.0 ``axis``): id, label and the short rim key of
# the radar chart (at most RADAR_KEY_CHARS characters).
AXES: tuple[tuple[str, str, str], ...] = (
    ("memory_safety", "Memory safety", "MEM"),
    ("numeric_handling", "Numeric handling", "NUM"),
    ("control_injection", "Control and injection", "INJ"),
    ("format_string", "Format string", "FMT"),
    ("concurrency", "Concurrency", "CONC"),
    ("parsing_data", "Parsing and data", "PARS"),
    ("access_control", "Access control", "ACC"),
    ("secrets_crypto", "Secrets and crypto", "SEC"),
    ("resource_exhaustion", "Resource exhaustion", "RES"),
    ("dead_code", "Dead code", "DEAD"),
    ("supply_chain", "Supply chain", "SUP"),
)
AXIS_IDS = tuple(axis for axis, _, _ in AXES)
AXIS_LABEL = {axis: label for axis, label, _ in AXES}
AXIS_KEY = {axis: key for axis, _, key in AXES}
UNASSIGNED_AXIS = "unassigned"
# The executive report's dimension keys (reporting.dimensions.DIMENSIONS) mapped onto the key's axes.
AXIS_OF_DIMENSION = {
    "Auth": "access_control", "AzZ": "access_control", "Inj": "control_injection", "Mem": "memory_safety",
    "Pars": "parsing_data", "Cryp": "secrets_crypto", "API": "control_injection", "Path": "resource_exhaustion",
    "Logi": "concurrency", "Deps": "supply_chain", "CICD": "supply_chain", "Hard": "supply_chain",
    "M": "memory_safety", "N": "numeric_handling", "C": "control_injection", "P": "parsing_data",
    "A": "access_control", "S": "secrets_crypto", "R": "concurrency", "X": "resource_exhaustion",
    "K": "supply_chain",
}
AXIS_OF_PREDICATE = {
    "memory_corruption": "memory_safety", "out_of_bounds_read": "memory_safety", "use_after_free": "memory_safety",
    "integer_error": "numeric_handling",
    "injection": "control_injection", "command_injection": "control_injection", "code_injection": "control_injection",
    "sql_injection": "control_injection", "path_traversal": "control_injection", "ssrf": "control_injection",
    "deserialization": "parsing_data",
    "authn_bypass": "access_control", "authz_bypass": "access_control",
    "crypto_weakness": "secrets_crypto", "info_disclosure": "secrets_crypto",
    "race_condition": "concurrency",
    "resource_exhaustion": "resource_exhaustion",
    "insecure_configuration": "supply_chain", "supply_chain_compromise": "supply_chain",
}
# CWE-134 rolls up to memory corruption in the predicate vocabulary; the key keeps a format-string axis.
AXIS_OF_CWE = {"CWE-134": "format_string"}
AXIS_BASES = ("key", "cwe", "cwe_rollup", "class", "none")
# One stage per planted item: how far it travelled through the review before it was lost (or arrived).
CODE_STAGES = ("not_observed", "not_admitted", "no_claim", "answer_rejected", "set_aside", "out_of_scope", "refuted",
               "unverified", "confirmed")
DEPENDENCY_STAGES = ("not_identified", "no_version", "no_advisory", "reported")
NEGATIVE_STAGES = ("correctly_passed", "false_report")
STAGES = (*CODE_STAGES, *DEPENDENCY_STAGES, *NEGATIVE_STAGES)
# Stages at or past ``no_claim``: the item was admitted or hunted, so the review looked at it. ``set_aside`` isn't one
# of them, see ``_covered``.
COVERED_STAGES = frozenset({"no_claim", "answer_rejected", "out_of_scope", "refuted", "unverified", "confirmed", "reported"})
# Analyst roles whose cells propose claims; their terminal records decide ``answer_rejected``.
RED_ROLES = frozenset({"red_team_analyst", "hypothesis_hunter"})
MAX_LEDGER_BYTES = 256 * 1024 * 1024
CONFIRMED_STAGES = frozenset({"confirmed", "reported"})
POSITIVE_CLASSES = frozenset({"true_positive_code", "true_positive_dependency"})
NEGATIVE_CLASSES = frozenset({"fixed_code", "fixed_dependency", "false_positive"})
_NORM_CWE_RE = re.compile(r"CWE-0*(\d+)", re.IGNORECASE)
CWE_EQUIVALENCE_GROUPS: tuple[frozenset[str], ...] = (
    frozenset({"CWE-119", "CWE-120", "CWE-121", "CWE-122", "CWE-131", "CWE-787", "CWE-788"}),
    frozenset({"CWE-119", "CWE-125", "CWE-126", "CWE-127", "CWE-170"}),
    frozenset({"CWE-190", "CWE-191", "CWE-192", "CWE-194", "CWE-195", "CWE-196", "CWE-197", "CWE-680", "CWE-681", "CWE-682"}),
    frozenset({"CWE-74", "CWE-77", "CWE-78", "CWE-88", "CWE-150"}),
    frozenset({"CWE-74", "CWE-93", "CWE-113", "CWE-150"}),
    frozenset({"CWE-22", "CWE-23", "CWE-36", "CWE-59", "CWE-61", "CWE-73"}),
    frozenset({"CWE-415", "CWE-416", "CWE-825"}),
    frozenset({"CWE-362", "CWE-416"}),
    frozenset({"CWE-89", "CWE-564", "CWE-943"}),
    frozenset({"CWE-79", "CWE-80", "CWE-83", "CWE-87"}),
    frozenset({"CWE-94", "CWE-95", "CWE-96", "CWE-1336"}),
    frozenset({"CWE-287", "CWE-288", "CWE-290", "CWE-294", "CWE-306", "CWE-384"}),
    frozenset({"CWE-256", "CWE-259", "CWE-312", "CWE-321", "CWE-522", "CWE-798"}),
    frozenset({"CWE-269", "CWE-284", "CWE-285", "CWE-639", "CWE-732", "CWE-862", "CWE-863"}),
    frozenset({"CWE-295", "CWE-311", "CWE-319", "CWE-326", "CWE-327", "CWE-328", "CWE-330", "CWE-338", "CWE-347"}),
    frozenset({"CWE-362", "CWE-366", "CWE-367"}),
    frozenset({"CWE-400", "CWE-401", "CWE-409", "CWE-674", "CWE-770", "CWE-772", "CWE-789", "CWE-835", "CWE-1333"}),
    frozenset({"CWE-494", "CWE-829", "CWE-1104", "CWE-1357", "CWE-1395"}),
    frozenset({"CWE-611", "CWE-776"}),
)

_PREDICATE_SMOKE_CWES: Mapping[str, str] = {
    "memory_corruption": "CWE-787",
    "use_after_free": "CWE-416",
    "out_of_bounds_read": "CWE-125",
    "integer_error": "CWE-190",
    "injection": "CWE-74",
    "command_injection": "CWE-78",
    "sql_injection": "CWE-89",
    "code_injection": "CWE-94",
    "path_traversal": "CWE-22",
    "ssrf": "CWE-918",
    "deserialization": "CWE-502",
    "authn_bypass": "CWE-287",
    "authz_bypass": "CWE-862",
    "info_disclosure": "CWE-200",
    "crypto_weakness": "CWE-327",
    "race_condition": "CWE-362",
    "resource_exhaustion": "CWE-400",
    "insecure_configuration": "CWE-16",
    "supply_chain_compromise": "CWE-1395",
}


def normalize_smoke_cwe(value: Any) -> str | None:
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        return f"CWE-{value}"
    if isinstance(value, str):
        match = _NORM_CWE_RE.search(value)
        if match:
            return f"CWE-{int(match.group(1))}"
    return None


def infer_smoke_claim_cwe(claim: Mapping[str, Any], titles: Iterable[str] = ()) -> str | None:
    """Resolve a claim's CWE from ``weakness_cwe``, finding titles, or ``security_predicate`` (M2-14)."""
    explicit = normalize_smoke_cwe(claim.get("weakness_cwe") or claim.get("cwe"))
    if explicit is not None:
        return explicit
    for title in titles:
        from_title = normalize_smoke_cwe(title)
        if from_title is not None:
            return from_title
    pred = claim.get("security_predicate")
    if isinstance(pred, str):
        return _PREDICATE_SMOKE_CWES.get(pred.strip().lower())
    return None


def cwes_compatible(
    cwe_a: Any,
    cwe_b: Any,
    *,
    security_predicate: str | None = None,
    titles: Iterable[str] = (),
    disallow_unmapped_wildcard: bool = False,
) -> bool:
    """Whether two CWE identifiers match directly, belong to the same sibling group, or one is absent."""
    norm_a = normalize_smoke_cwe(cwe_a)
    if norm_a is None:
        return True
    norm_b = normalize_smoke_cwe(cwe_b)
    if norm_b is None:
        for title in titles:
            norm_b = normalize_smoke_cwe(title)
            if norm_b is not None:
                break
    if norm_b is None and isinstance(security_predicate, str):
        norm_b = _PREDICATE_SMOKE_CWES.get(security_predicate.strip().lower())
    if norm_b is None:
        return not disallow_unmapped_wildcard
    if norm_a == norm_b:
        return True
    return any(norm_a in group and norm_b in group for group in CWE_EQUIVALENCE_GROUPS)
REFUTING_STATES = frozenset({"contradicted", "not_reachable", "not_exploitable_in_observed_configuration"})
PENDING_STATES = frozenset({"proposed", "supported", "insufficient_evidence", "confirmed"})
UNDECIDED_BUCKETS = frozenset({"verification_backlog", "withheld"})
SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")
SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITIES)}   # lower is more severe
REAL_SEVERITIES = frozenset({"critical", "high", "medium", "low"})
HIGH_SEVERITIES = frozenset({"critical", "high"})
LOW_CONFIDENCE_PLANTED = 3


class SmokeScoreError(ValueError):
    """The scorer could not run (usage or input error), or produced a document outside its schema."""


# -- bounded read-only access to the run -------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Location:
    path: str
    start_line: int
    end_line: int
    entity_id: str
    kind: str | None = None

    @property
    def file_level(self) -> bool:
        return self.kind in FILE_LEVEL_KINDS

    def overlaps(self, path: str, start: int | None, end: int | None) -> bool:
        if self.path != path:
            return False
        if start is None or end is None:
            return True
        return self.start_line <= end and self.end_line >= start

    def record(self) -> dict[str, Any]:
        return {"path": self.path, "start_line": self.start_line, "end_line": self.end_line,
                "entity_id": self.entity_id}


@dataclass(frozen=True, slots=True)
class Observation:
    """One ``tool_observation`` row of an accepted shard: a lead candidate."""

    identity: str
    scanner: str
    job: str | None
    family: str | None
    rule_id: str | None
    shard: str
    location: Location | None
    payload_text: str
    reported_severity: str | None = None


class RunData:
    """Lazy, bounded, read-only reader over one run directory; every read is recorded as evidence."""

    def __init__(self, run_dir: Path) -> None:
        self.run_dir = Path(run_dir)
        self.data = self.run_dir / "data"
        self.run_id = self.run_dir.name
        self.gaps: list[str] = []
        self._gap_set: set[str] = set()
        self.evidence: set[str] = set()
        self._json: dict[Path, Any] = {}
        self._shards: list[dict[str, Any]] | None = None
        self._config: Mapping[str, Any] | None = None
        self._dispositions: SourceDispositions | None = None
        self._sources: dict[str, dict[str, Any]] | None = None
        self._facets: dict[str, set[str]] | None | bool = False
        self._observations: list[Observation] | None = None
        self._assembly: dict[str, Any] | None | bool = False
        self._handoffs: dict[str, tuple[Path, Mapping[str, Any]] | None] = {}
        self._red_cells: dict[str, list[dict[str, Any]]] | None = None
        self._blue_cells: list[dict[str, Any]] | None = None
        self._independent_club_handoff_doc: Mapping[str, Any] | None | bool = False

    # recording -----------------------------------------------------------------------------------
    def gap(self, message: str) -> None:
        if message not in self._gap_set:
            self._gap_set.add(message)
            self.gaps.append(message)

    def rel(self, path: Path) -> str:
        try:
            return Path(path).resolve().relative_to(self.run_dir.resolve()).as_posix()
        except ValueError:
            return Path(path).name

    def seen(self, path: Path) -> str:
        relative = self.rel(path)
        self.evidence.add(relative)
        return relative

    def read_json(self, path: Path, name: str) -> Any | None:
        path = Path(path)
        if path in self._json:
            return self._json[path]
        value = None
        try:
            if path.stat().st_size > MAX_JSON_BYTES:
                self.gap(f"{name}: {self.rel(path)} exceeds the {MAX_JSON_BYTES} byte read bound")
            else:
                value = json.loads(path.read_text(encoding="utf-8"))
                self.seen(path)
        except FileNotFoundError:
            self.gap(f"{name}: {self.rel(path)} is missing")
        except (OSError, ValueError) as exc:
            self.gap(f"{name}: {self.rel(path)} is unreadable ({type(exc).__name__})")
        self._json[path] = value
        return value

    def glob_json(self, pattern: str, name: str) -> list[tuple[Path, Any]]:
        found = []
        for path in sorted(self.run_dir.glob(pattern)):
            value = self.read_json(path, name)
            if value is not None:
                found.append((path, value))
        return found

    def read_jsonl(self, path: Path, name: str) -> list[Any]:
        """Every JSON object of a JSON-lines file (bounded); a bad line is a named gap, not a failure."""
        path = Path(path)
        try:
            if path.stat().st_size > MAX_LEDGER_BYTES:
                self.gap(f"{name}: {self.rel(path)} exceeds the {MAX_LEDGER_BYTES} byte read bound")
                return []
            text = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            self.gap(f"{name}: {self.rel(path)} is missing")
            return []
        except (OSError, UnicodeDecodeError) as exc:
            self.gap(f"{name}: {self.rel(path)} is unreadable ({type(exc).__name__})")
            return []
        self.seen(path)
        records = []
        for number, line in enumerate(text.split("\n"), start=1):
            if not line.strip():
                continue
            try:
                records.append(json.loads(line))
            except ValueError:
                self.gap(f"{name}: {self.rel(path)} line {number} is not JSON")
        return records

    # configuration -------------------------------------------------------------------------------
    def resolved_config(self) -> Mapping[str, Any]:
        if self._config is None:
            value = self.read_json(self.data / "configuration" / "resolved.json", "resolved configuration")
            self._config = value if isinstance(value, Mapping) else {}
        return self._config

    def review_settings(self) -> Mapping[str, Any]:
        jobs = self.resolved_config().get("jobs")
        job = jobs.get(REVIEW_JOB) if isinstance(jobs, Mapping) else None
        settings = job.get("settings") if isinstance(job, Mapping) else None
        return settings if isinstance(settings, Mapping) else {}

    def dispositions(self) -> SourceDispositions:
        if self._dispositions is None:
            table = self.review_settings().get("source_dispositions")
            try:
                self._dispositions = SourceDispositions.from_mapping(table)
            except ValueError as exc:
                self.gap(f"source dispositions: resolved configuration is invalid ({exc})")
                self._dispositions = SourceDispositions()
            if table is None:
                self.gap("source dispositions: resolved configuration declares none; every path is first-party")
        return self._dispositions

    # accepted index set --------------------------------------------------------------------------
    def _ingest_manifest_shards(self, manifest_path: Path, manifest: Mapping[str, Any]) -> None:
        raw_entries = manifest.get("indexes") if isinstance(manifest.get("indexes"), list) else manifest.get("shards")
        if not isinstance(raw_entries, list):
            return
        seen_keys = {(s["name"], s["shard_id"], s["relative_path"]) for s in (self._shards or ())}
        for entry in raw_entries:
            if not isinstance(entry, Mapping) or not isinstance(entry.get("relative_path"), str):
                continue
            key = (str(entry.get("name")), str(entry.get("shard_id", "default")), entry["relative_path"])
            if key in seen_keys:
                continue
            seen_keys.add(key)
            path = self.run_dir / entry["relative_path"]
            if not path.is_file():
                self.gap(f"index shard missing: {entry['relative_path']}")
                continue
            verified = _sha256(path) == entry.get("sha256")
            if not verified:
                self.gap(f"index shard does not hash to the manifest: {entry['relative_path']}")
            producer = entry.get("producer") if isinstance(entry.get("producer"), Mapping) else {}
            assert self._shards is not None
            self._shards.append({"name": str(entry.get("name")), "shard_id": str(entry.get("shard_id", "default")),
                                 "path": path, "relative_path": entry["relative_path"], "verified": verified,
                                 "producer": dict(producer), "job": producer.get("job")})
        _ = manifest_path

    def accepted_shards(self) -> list[dict[str, Any]]:
        if self._shards is not None:
            return self._shards
        self._shards = []
        accepted_pointer = self.data / "indices" / "accepted.json"
        if not accepted_pointer.exists() and ((self.run_dir / "jobs").is_dir() or (self.run_dir / "run.json").is_file()):
            from appsec_review.jobs.artifacts import REVIEW_INDEX_MANIFEST
            from appsec_review.retrieval.index import MANIFEST_SCHEMA
            from appsec_review.runtime.artifacts import completed_instances, resolve_artifact_inputs

            manifest_paths: list[Path] = []
            for _inst, cur_dir, _st in completed_instances(
                self.run_dir, "job_document_issue_analysis"
            ):
                doc_nav = (
                    cur_dir / "out" / "document_navigation" / "retrieval-manifest.json"
                ).resolve()
                if doc_nav.is_file():
                    manifest_paths.append(doc_nav)
            if completed_instances(self.run_dir, REVIEW_INDEX_MANIFEST.job):
                for item in resolve_artifact_inputs(self.run_dir, REVIEW_INDEX_MANIFEST):
                    if item.path.is_file() and item.path.suffix == ".json":
                        manifest_paths.append(item.path)
            if not manifest_paths and (self.run_dir / "jobs").is_dir():
                for job_entry in sorted((self.run_dir / "jobs").iterdir(), key=lambda p: p.name):
                    if not job_entry.is_dir() or job_entry.is_symlink():
                        continue
                    for _inst, inst_dir, _st in completed_instances(self.run_dir, job_entry.name):
                        out_dir = inst_dir / "out"
                        if not out_dir.is_dir():
                            continue
                        for cand in sorted(out_dir.glob("*/*.json")):
                            if not cand.is_file():
                                continue
                            try:
                                raw = json.loads(cand.read_text(encoding="utf-8"))
                            except (OSError, ValueError):
                                continue
                            if isinstance(raw, Mapping) and raw.get("schema") == MANIFEST_SCHEMA:
                                manifest_paths.append(cand)
            if not manifest_paths:
                self.gap("accepted index set: no immutable retrieval index manifest was published")
                return self._shards
            for m_path in manifest_paths:
                manifest = self.read_json(m_path, "accepted index manifest")
                if isinstance(manifest, Mapping):
                    self._ingest_manifest_shards(m_path, manifest)
            self._shards.sort(key=lambda item: (item["name"], item["shard_id"], item["relative_path"]))
            return self._shards

        accepted = self.read_json(accepted_pointer, "accepted index set")
        if not isinstance(accepted, Mapping) or not isinstance(accepted.get("manifest_path"), str):
            self.gap("accepted index set: data/indices/accepted.json names no manifest")
            return self._shards
        manifest_path = self.run_dir / accepted["manifest_path"]
        manifest = self.read_json(manifest_path, "accepted index manifest")
        if not isinstance(manifest, Mapping) or not isinstance(manifest.get("indexes"), list):
            return self._shards
        if accepted.get("manifest_sha256") and _sha256(manifest_path) != accepted["manifest_sha256"]:
            self.gap(f"accepted index manifest: {self.rel(manifest_path)} does not hash to accepted.json")
        self._ingest_manifest_shards(manifest_path, manifest)
        self._shards.sort(key=lambda item: (item["name"], item["shard_id"], item["relative_path"]))
        return self._shards

    def shards(self, name: str, shard_id: str | None = None) -> list[dict[str, Any]]:
        return [item for item in self.accepted_shards()
                if item["name"] == name and (shard_id is None or item["shard_id"] == shard_id)]

    def rows(self, shard: Mapping[str, Any], kinds: Sequence[str] = ()) -> Iterator[dict[str, Any]]:
        """Entity rows joined with their location, in identity order; never interpreted as instructions."""
        self.seen(shard["path"])
        sql = ("SELECT e.identity, e.kind, e.native_id, e.name, e.payload_json, l.path, l.file_sha256, "
               "l.start_line, l.end_line FROM entities e LEFT JOIN locations l ON l.entity_id = e.identity")
        parameters: list[Any] = []
        if kinds:
            sql += " WHERE e.kind IN (" + ",".join("?" for _ in kinds) + ")"
            parameters.extend(kinds)
        sql += " ORDER BY e.identity"
        try:
            with closing(sqlite3.connect(f"file:{Path(shard['path']).as_posix()}?mode=ro&immutable=1", uri=True)) as database:
                database.row_factory = sqlite3.Row
                for row in database.execute(sql, parameters):
                    location = None
                    if row["path"] is not None:
                        location = Location(str(row["path"]), int(row["start_line"] or 0), int(row["end_line"] or 0),
                                            str(row["identity"]), str(row["kind"]))
                    yield {"identity": str(row["identity"]), "kind": str(row["kind"]), "native_id": str(row["native_id"]),
                           "name": str(row["name"]), "payload_text": str(row["payload_json"]),
                           "location": location, "shard": shard}
        except sqlite3.Error as exc:
            self.gap(f"index shard unreadable: {shard['relative_path']} ({type(exc).__name__})")

    def locate(self, identities: Iterable[str]) -> dict[str, list[Location]]:
        """Resolve entity identities to source locations across every accepted shard (bounded IN queries)."""
        wanted = sorted({item for item in identities if isinstance(item, str) and item})
        found: dict[str, list[Location]] = defaultdict(list)
        if not wanted:
            return {}
        for shard in self.accepted_shards():
            try:
                with closing(sqlite3.connect(f"file:{Path(shard['path']).as_posix()}?mode=ro&immutable=1", uri=True)) as database:
                    for start in range(0, len(wanted), 500):
                        chunk = wanted[start:start + 500]
                        sql = ("SELECT l.entity_id, l.path, l.start_line, l.end_line, e.kind FROM locations l "
                               "LEFT JOIN entities e ON e.identity = l.entity_id WHERE l.entity_id IN ("
                               + ",".join("?" for _ in chunk) + ")")
                        for entity_id, path, start_line, end_line, kind in database.execute(sql, chunk):
                            location = Location(str(path), int(start_line or 0), int(end_line or 0), str(entity_id),
                                                str(kind) if kind is not None else None)
                            if location not in found[str(entity_id)]:
                                found[str(entity_id)].append(location)
                self.seen(shard["path"])
            except sqlite3.Error as exc:
                self.gap(f"index shard unreadable: {shard['relative_path']} ({type(exc).__name__})")
        return {key: sorted(value, key=lambda item: (item.path, item.start_line, item.end_line))
                for key, value in found.items()}

    # derived views ---------------------------------------------------------------------------------
    def source_files(self) -> dict[str, dict[str, Any]]:
        """Accepted ``source_file`` rows by target-relative path, with identity, language and disposition."""
        if self._sources is not None:
            return self._sources
        self._sources = {}
        dispositions = self.dispositions()
        for shard in self.shards("source"):
            for row in self.rows(shard, ("source_file",)):
                path = row["location"].path if row["location"] else row["native_id"]
                payload = _payload(row)
                self._sources[path] = {"identity": row["identity"], "language": payload.get("language"),
                                       "disposition": dispositions.classify(path)}
        if not self.shards("source"):
            self.gap("source index: no accepted source shard; the run published no file inventory")
        return self._sources

    def first_party_code_files(self) -> list[str]:
        return sorted(path for path, item in self.source_files().items()
                      if item["disposition"] == FIRST_PARTY and item["language"])

    def facets(self) -> dict[str, set[str]] | None:
        """Facet tags per path from the ``facets`` tags shard (T-5008), or ``None`` when it was not published."""
        if self._facets is not False:
            return self._facets  # type: ignore[return-value]
        shards = self.shards("tags", FACET_SHARD)
        if not shards:
            self._facets = None
            return None
        facets: dict[str, set[str]] = defaultdict(set)
        for shard in shards:
            for row in self.rows(shard, ("tag_assignment",)):
                payload = _payload(row)
                namespace = str(payload.get("namespace") or str(payload.get("tag", "")).split(":", 1)[0])
                if namespace not in FACET_NAMESPACES:
                    continue
                subject = payload.get("subject") if isinstance(payload.get("subject"), Mapping) else {}
                path = subject.get("path") or (row["location"].path if row["location"] else None)
                if isinstance(path, str) and path:
                    facets[path].add(str(payload.get("tag")))
        self._facets = dict(facets)
        return self._facets

    def observations(self) -> list[Observation]:
        """Every accepted ``tool_observation`` row: what the scanners reported, before any admission."""
        if self._observations is not None:
            return self._observations
        from appsec_review.review.lead_families import CLASS_FAMILY, producer_decision
        found: list[Observation] = []
        for shard in self.accepted_shards():
            if shard["name"] not in ("observations", "build_security", "evidence", "inventory"):
                continue
            for row in self.rows(shard, ("tool_observation",)):
                payload = _payload(row)
                common = payload.get("common") if isinstance(payload.get("common"), Mapping) else {}
                scanner = str(common.get("scanner") or shard["producer"].get("producer")
                              or shard["producer"].get("tool_id") or shard["shard_id"])
                decision = producer_decision(shard["job"], scanner)
                family = decision.family if decision is not None else CLASS_FAMILY.get(
                    str(common.get("observation_class") or ""))
                reported = common.get("reported_severity")
                severity = _string(reported.get("value")) if isinstance(reported, Mapping) else _string(reported)
                found.append(Observation(row["identity"], scanner, shard["job"], family,
                                         _string(common.get("rule_id")) or _string(payload.get("rule_id")),
                                         f"{shard['name']}/{shard['shard_id']}", row["location"], row["payload_text"],
                                         severity.lower() if severity else None))
        self._observations = sorted(found, key=lambda item: item.identity)
        return self._observations

    # job handoffs ----------------------------------------------------------------------------------
    def _pinned_document(self, reference: object, name: str) -> Mapping[str, Any]:
        if not isinstance(reference, Mapping) or not isinstance(reference.get("path"), str):
            raise SmokeScoreError(f"{name}: malformed artifact reference")
        try:
            path = safe_path(self.run_dir, reference["path"])
            if not path.is_file():
                raise ValueError("not a regular run-owned file")
            with path.open("rb") as stream:
                data = stream.read(MAX_JSON_BYTES + 1)
            if len(data) > MAX_JSON_BYTES:
                raise ValueError("exceeds JSON read bound")
            if hashlib.sha256(data).hexdigest() != reference.get("sha256"):
                raise ValueError("SHA-256 mismatch")
            document = json.loads(data)
            if not isinstance(document, dict):
                raise ValueError("expected a JSON object")
        except (ValueError, OSError) as exc:
            raise SmokeScoreError(f"{name}: {reference['path']}: {exc}") from exc
        self.seen(path)
        return document

    def job_ids(self) -> list[str]:
        names: set[str] = set()
        for jobs_root in (self.run_dir / "jobs", self.data / "jobs"):
            if jobs_root.is_dir() and not jobs_root.is_symlink():
                names.update(path.name for path in jobs_root.iterdir() if path.is_dir() and not path.is_symlink())
        return sorted(names)

    def handoff(self, job_id: str) -> tuple[Path, Mapping[str, Any]] | None:
        """The hash-verified ``latest.json`` handoff (or immutable completed instance) of one job."""
        if job_id in self._handoffs:
            return self._handoffs[job_id]
        result = None
        from appsec_review.indexing.store import accepted_handoff
        from appsec_review.runtime.artifacts import completed_instances

        instances = completed_instances(self.run_dir, job_id)
        if instances:
            record = accepted_handoff(self.run_dir, job_id)
            _, primary_dir, primary_st = next(((i, d, s) for i, d, s in instances if i == "default"), instances[0])
            primary_resolved = primary_dir.resolve()
            inst_dirs: list[Path] = []
            starts: list[str] = []
            ends: list[str] = []
            gap_total = 0
            for _inst, inst_dir, _st in instances:
                resolved_dir = inst_dir.resolve()
                inst_dirs.append(resolved_dir)
                st_doc = self.read_json(resolved_dir / "status.json", f"{job_id} instance status")
                if isinstance(st_doc, Mapping):
                    if isinstance(st_doc.get("started_at"), str):
                        starts.append(st_doc["started_at"])
                    if isinstance(st_doc.get("completed_at"), str):
                        ends.append(st_doc["completed_at"])
                    gap_total += int(st_doc.get("gap_count") or 0)
            base_handoff = dict(record.handoff) if record is not None else {}
            term = str(primary_st.get("terminal_status") or "SUCCEEDED")
            base_handoff.setdefault("status", "ACCEPTED")
            base_handoff.setdefault("execution_status", term.lower())
            base_handoff.setdefault("completion_status", term.lower() if term.lower() in TERMINAL_STATUSES else "succeeded")
            if starts:
                base_handoff.setdefault("started_at", min(starts))
            if ends:
                base_handoff.setdefault("completed_at", max(ends))
            base_handoff.setdefault("coverage", {"gap_count": gap_total})
            base_handoff["_immutable"] = True
            base_handoff["_attempt_dir"] = primary_resolved
            base_handoff["_instance_dirs"] = inst_dirs
            result = (primary_resolved / "status.json", base_handoff)
            self._handoffs[job_id] = result
            return result

        pointer = self.data / "jobs" / job_id / "latest.json"
        if pointer.exists() or pointer.is_symlink():
            if pointer.is_symlink():
                raise SmokeScoreError(f"{job_id}: latest pointer is a symbolic link")
            latest = self.read_json(pointer, f"{job_id} latest pointer")
            if not isinstance(latest, Mapping) or not isinstance(latest.get("handoff_path"), str):
                raise SmokeScoreError(f"{job_id}: latest pointer is malformed")
            handoff = self._pinned_document({"path": latest["handoff_path"], "sha256": latest.get("handoff_sha256")},
                                           f"{job_id} handoff")
            if (handoff.get("job_id") != job_id or handoff.get("status") != "ACCEPTED"
                    or handoff.get("attempt_id") != latest.get("attempt_id")
                    or handoff.get("run_id", self.run_id) != self.run_id):
                raise SmokeScoreError(f"{job_id}: handoff does not match the accepted run and attempt")
            result = (self.run_dir / latest["handoff_path"], handoff)
        self._handoffs[job_id] = result
        return result

    def attempt_dir(self, job_id: str) -> Path | None:
        found = self.handoff(job_id)
        if found is None:
            return None
        if found[1].get("_immutable") and isinstance(found[1].get("_attempt_dir"), Path):
            return found[1]["_attempt_dir"]
        attempt = found[1].get("attempt_id")
        if not isinstance(attempt, str) or not _SAFE_ATTEMPT.match(attempt):
            return found[0].parent
        return self.data / "jobs" / job_id / "attempts" / attempt

    def attempt_json(self, job_id: str, pattern: str, name: str) -> list[tuple[Path, Any]]:
        found_handoff = self.handoff(job_id)
        if found_handoff is None:
            return []
        attempt = self.attempt_dir(job_id)
        if attempt is None:
            return []
        direct = [(path, value) for path, value in
                  ((path, self.read_json(path, name)) for path in sorted(attempt.glob(pattern))) if value is not None]
        if direct or not found_handoff[1].get("_immutable"):
            return direct
        parts = [p for p in pattern.split("/") if p]
        tail_glob = "/".join(parts[-2:]) if len(parts) >= 2 and "*" in parts[-1] else parts[-1]
        matches: list[tuple[Path, Any]] = []
        seen_paths: set[Path] = set()
        for inst_dir in found_handoff[1].get("_instance_dirs", (attempt,)):
            for root in (inst_dir / "out", inst_dir):
                if not root.is_dir():
                    continue
                for path in sorted(root.rglob(tail_glob)):
                    if not path.is_file() or path in seen_paths:
                        continue
                    seen_paths.add(path)
                    value = self.read_json(path, name)
                    if value is not None:
                        matches.append((path, value))
        return matches

    def _immutable_schema_doc(self, job_id: str, schema: str, name: str) -> Mapping[str, Any] | None:
        found_handoff = self.handoff(job_id)
        if found_handoff is None or not found_handoff[1].get("_immutable"):
            return None
        for inst_dir in found_handoff[1].get("_instance_dirs", ()):
            out_dir = inst_dir / "out"
            if not out_dir.is_dir():
                continue
            for cand in sorted(p for p in out_dir.rglob("*.json") if p.is_file()):
                try:
                    raw = json.loads(cand.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                if isinstance(raw, Mapping) and raw.get("schema") == schema:
                    doc = self.read_json(cand, name)
                    if isinstance(doc, Mapping):
                        if "run_id" in doc and doc.get("run_id") != self.run_id:
                            raise SmokeScoreError(f"{name}: belongs to a different run")
                        return doc
        return None

    def red_cells(self) -> dict[str, list[dict[str, Any]]]:
        """The red (claim-proposing) cells per package from the sealed lane ledgers' ``cell_terminal`` records,
        each with its terminal status and the classes of the gaps it recorded (run 2026-11-16-0005: eight lane A
        red cells, five of them ``invalid`` with ``schema_error`` gaps and no claim behind them)."""
        if self._red_cells is not None:
            return self._red_cells
        cells: dict[str, list[dict[str, Any]]] = defaultdict(list)
        attempt = self.attempt_dir(REVIEW_JOB)
        ledgers = sorted(attempt.glob("steps/*/tasks/teams/ledger.jsonl")) if attempt is not None else []
        if not ledgers and attempt is not None:
            ledgers = sorted(p for p in attempt.rglob("ledger.jsonl") if p.is_file())
        for ledger in ledgers:
            records = [record for record in self.read_jsonl(ledger, "review lane ledger") if isinstance(record, Mapping)]
            gap_classes = {}
            for record in records:
                body = record.get("body") if isinstance(record.get("body"), Mapping) else {}
                gap = body.get("gap")
                if record.get("kind") == "gap_recorded" and isinstance(gap, Mapping) and isinstance(gap.get("gap_id"), str):
                    gap_classes[gap["gap_id"]] = _string(gap.get("gap_class")) or "unknown"
            for record in records:
                body = record.get("body") if isinstance(record.get("body"), Mapping) else {}
                cell = body.get("cell")
                if record.get("kind") != "cell_terminal" or not isinstance(cell, Mapping):
                    continue
                if cell.get("role") not in RED_ROLES or not isinstance(cell.get("package_id"), str):
                    continue
                classes = sorted({gap_classes.get(str(gap_id), "unknown") for gap_id in cell.get("gap_ids") or ()})
                cells[cell["package_id"]].append({"cell_id": str(cell.get("cell_id")), "role": str(cell.get("role")),
                                                  "status": _string(cell.get("status")) or "unknown",
                                                  "gap_classes": classes})
        self._red_cells = {package_id: sorted(rows, key=lambda row: row["cell_id"]) for package_id, rows in cells.items()}
        return self._red_cells

    # review publication ----------------------------------------------------------------------------
    def assembly(self) -> dict[str, Any] | None:
        """The review job's package assembly: admission, packages (with lead ids and source ids), units."""
        if self._assembly is not False:
            return self._assembly  # type: ignore[return-value]
        manifests = self.attempt_json(REVIEW_JOB, "steps/packages/tasks/*/assembly/package-manifest.json",
                                      "review package manifest")
        if not manifests:
            manifests = self.attempt_json("job_review_package_assembly", "out/review_packages/*/manifest.json",
                                          "review package manifest")
        if not manifests:
            self._assembly = None
            return None
        admission: dict[str, dict[str, Any]] = {}
        packages: list[dict[str, Any]] = []
        units: list[dict[str, Any]] = []
        counts: list[Mapping[str, Any]] = []
        for manifest_path, manifest in manifests:
            if not isinstance(manifest, Mapping):
                continue
            for entry in manifest.get("admission", ()):
                if isinstance(entry, Mapping) and isinstance(entry.get("lead_id"), str):
                    admission.setdefault(entry["lead_id"], dict(entry))
            for unit in manifest.get("units", ()):
                if isinstance(unit, Mapping):
                    units.append({"unit_key": str(unit.get("unit_key")), "source_ids": [str(x) for x in unit.get("source_ids", ())],
                                  "hunted": bool(unit.get("hunted")), "package_ids": [str(x) for x in unit.get("package_ids", ())],
                                  "manifest": self.rel(manifest_path)})
            if isinstance(manifest.get("counts"), Mapping):
                counts.append(manifest["counts"])
            for entry in manifest.get("packages", ()):
                if not isinstance(entry, Mapping) or not isinstance(entry.get("package_id"), str):
                    continue
                package_id = entry["package_id"]
                if not _IDENTIFIER_SAFE.match(package_id):
                    continue
                beside = manifest_path.name == "manifest.json"  # the assembly job's own layout
                body_path = manifest_path.parent / ("" if beside else "packages") / f"{package_id}.json"
                body = self.read_json(body_path, f"review package {package_id[:24]}")
                if beside:
                    del self._json[body_path]  # tens of thousands of packages, each read once
                lead_ids: list[str] = []
                source_ids: list[str] = []
                if isinstance(body, Mapping):
                    lead_ids = sorted({str(lead.get("observation_id")) for lead in body.get("lead_menu", ())
                                       if isinstance(lead, Mapping) and lead.get("observation_id")})
                    scope = body.get("scope") if isinstance(body.get("scope"), Mapping) else {}
                    source_ids = [str(x) for x in scope.get("source_ids", ())]
                    reference = body.get("unit_context")
                    if isinstance(reference, Mapping) and isinstance(reference.get("path"), str):
                        unit_doc = self.read_json(manifest_path.parent / reference["path"], "package unit context")
                        if isinstance(unit_doc, Mapping) and isinstance(unit_doc.get("scope"), Mapping):
                            source_ids = [str(x) for x in unit_doc["scope"].get("source_ids", ())]
                packages.append({"package_id": package_id, "kind": str(entry.get("kind")),
                                 "lane": _string(entry.get("lane")) or "unassigned",
                                 "unit_key": entry.get("unit_key"), "lead_ids": lead_ids,
                                 "source_ids": sorted(set(source_ids)), "path": self.rel(body_path)})
        packages.sort(key=lambda item: item["package_id"])
        units.sort(key=lambda item: item["unit_key"])
        self._assembly = {"admission": admission, "packages": packages, "units": units, "counts": counts,
                          # The assembly job names neither: a run that stopped before the review admitted nothing yet.
                          "admission_recorded": any("admission" in item for _, item in manifests
                                                    if isinstance(item, Mapping)),
                          "units_recorded": any("units" in item for _, item in manifests if isinstance(item, Mapping)),
                          "manifests": [self.rel(path) for path, _ in manifests]}
        return self._assembly

    def projection(self) -> Mapping[str, Any] | None:
        found = self.attempt_json(REVIEW_JOB, "steps/publication/tasks/*/projection.json", "claim projection")
        return found[-1][1] if found and isinstance(found[-1][1], Mapping) else None

    def merge_document(self) -> Mapping[str, Any] | None:
        found = self.attempt_json(REVIEW_JOB, "steps/merge/tasks/*/merge.json", "merged claims")
        return found[-1][1] if found and isinstance(found[-1][1], Mapping) else None

    @cached_property
    def _published_review(self) -> Mapping[str, Any] | None:
        accepted = self.handoff(REVIEW_JOB)
        if accepted is None:
            return None
        if accepted[1].get("_immutable"):
            imm_doc = self._immutable_schema_doc(
                REVIEW_JOB,
                "appsec-review/inference-review-handoff/3",
                "published inference review",
            )
            if imm_doc is not None:
                return imm_doc
        outputs = accepted[1].get("outputs")
        if not isinstance(outputs, Mapping):
            raise SmokeScoreError("accepted review has no unit outputs")
        publication = outputs.get("publication.publish_handoff")
        if publication is None:
            return None
        if not isinstance(publication, Mapping):
            raise SmokeScoreError("accepted review has malformed publication output")
        if "artifact" not in publication:
            return None
        review = self._pinned_document(publication["artifact"], "published inference review")
        if review.get("run_id") != self.run_id:
            raise SmokeScoreError("published inference review belongs to a different run")
        return review

    def _team_accounting(self, name: str, schema: str) -> Mapping[str, Any] | None:
        review = self._published_review
        if review is not None and review.get(name) is not None:
            if review.get("schema") != "appsec-review/inference-review-handoff/3":
                raise SmokeScoreError(f"{name}: unsupported inference review handoff")
            document = self._pinned_document(review[name], name)
            if document.get("schema") != schema:
                raise SmokeScoreError(f"{name}: expected {schema}")
            return document
        return self._immutable_schema_doc(REVIEW_JOB, schema, name)

    def sast_alert_accounting(self) -> Mapping[str, Any] | None:
        return self._team_accounting("sast_alert_accounting", SAST_ALERT_ACCOUNTING_SCHEMA)

    def hunt_scope_accounting(self) -> Mapping[str, Any] | None:
        return self._team_accounting("hunt_scope_accounting", HUNT_SCOPE_ACCOUNTING_SCHEMA)

    def blue_adjudication_summary(self) -> Mapping[str, Any] | None:
        return self._team_accounting("blue_adjudication_summary", BLUE_ADJUDICATION_SUMMARY_SCHEMA)

    def _verify_handoff_member(self, job_id: str, reference: object, name: str) -> None:
        accepted = self.handoff(job_id)
        if accepted is None:
            return
        artifacts = accepted[1].get("artifacts")
        if not isinstance(artifacts, list):
            return
        if not isinstance(reference, Mapping) or not isinstance(reference.get("path"), str):
            raise SmokeScoreError(f"{name}: malformed artifact reference")
        if not any(
            isinstance(entry, Mapping)
            and entry.get("path") == reference["path"]
            and entry.get("sha256") == reference.get("sha256")
            for entry in artifacts
        ):
            raise SmokeScoreError(f"{name}: {reference['path']} absent from accepted artifact set")

    def independent_club_handoff(self) -> Mapping[str, Any] | None:
        """Hash-verified ``independent-review-club-handoff/1`` summary, or ``None`` when unpublished."""
        if self._independent_club_handoff_doc is not False:
            return self._independent_club_handoff_doc  # type: ignore[return-value]
        accepted = self.handoff(INDEPENDENT_CLUB_JOB)
        if accepted is None:
            self._independent_club_handoff_doc = None
            return None
        if accepted[1].get("_immutable"):
            imm_doc = self._immutable_schema_doc(
                INDEPENDENT_CLUB_JOB,
                INDEPENDENT_CLUB_HANDOFF_SCHEMA,
                "published independent review club",
            )
            if imm_doc is not None:
                self._independent_club_handoff_doc = imm_doc
                return imm_doc
            if self._immutable_schema_doc(
                INDEPENDENT_CLUB_JOB,
                INDEPENDENT_CLUB_ACCOUNTING_SCHEMA,
                "independent_club.accounting",
            ) is not None:
                synth = {"schema": INDEPENDENT_CLUB_HANDOFF_SCHEMA, "run_id": self.run_id}
                self._independent_club_handoff_doc = synth
                return synth
            self._independent_club_handoff_doc = None
            return None
        outputs = accepted[1].get("outputs")
        if not isinstance(outputs, Mapping):
            raise SmokeScoreError("accepted independent review club has no unit outputs")
        publication = outputs.get("publication.publish_handoff")
        if publication is None:
            self._independent_club_handoff_doc = None
            return None
        if not isinstance(publication, Mapping):
            raise SmokeScoreError("accepted independent review club has malformed publication output")
        if "artifact" not in publication or publication["artifact"] is None:
            self._independent_club_handoff_doc = None
            return None
        self._verify_handoff_member(
            INDEPENDENT_CLUB_JOB,
            publication["artifact"],
            "published independent review club",
        )
        document = self._pinned_document(publication["artifact"], "published independent review club")
        if document.get("schema") != INDEPENDENT_CLUB_HANDOFF_SCHEMA:
            raise SmokeScoreError(
                f"published independent review club: expected {INDEPENDENT_CLUB_HANDOFF_SCHEMA}"
            )
        if document.get("run_id") != self.run_id:
            raise SmokeScoreError("published independent review club belongs to a different run")
        if "attempt_id" in document and document.get("attempt_id") != accepted[1].get("attempt_id"):
            raise SmokeScoreError("published independent review club attempt mismatch")
        self._independent_club_handoff_doc = document
        return document

    def _independent_club_document(self, field_name: str, schema: str) -> Mapping[str, Any] | None:
        handoff_doc = self.independent_club_handoff()
        if handoff_doc is None:
            return None
        if handoff_doc.get(field_name) is not None:
            ref = handoff_doc[field_name]
            self._verify_handoff_member(INDEPENDENT_CLUB_JOB, ref, f"independent_club.{field_name}")
            document = self._pinned_document(ref, f"independent_club.{field_name}")
            if document.get("schema") != schema:
                raise SmokeScoreError(f"independent_club.{field_name}: expected {schema}")
            if "run_id" in document and document.get("run_id") != self.run_id:
                raise SmokeScoreError(f"independent_club.{field_name}: belongs to a different run")
            return document
        return self._immutable_schema_doc(INDEPENDENT_CLUB_JOB, schema, f"independent_club.{field_name}")

    def independent_club_accounting(self) -> Mapping[str, Any] | None:
        """Hash-verified ``independent-club-accounting/1`` document, or ``None`` when unpublished."""
        return self._independent_club_document("accounting", INDEPENDENT_CLUB_ACCOUNTING_SCHEMA)

    def independent_club_verifier_handoffs(self) -> Mapping[str, Any] | None:
        """Hash-verified ``independent-club-verifier-handoff/1`` document, or ``None`` when unpublished."""
        return self._independent_club_document("verifier_handoffs", INDEPENDENT_CLUB_PROPOSITION_HANDOFF_SCHEMA)

    def independent_club_board(self) -> Mapping[str, Any] | None:
        """Hash-verified ``independent-club-board/1`` document, or ``None`` when unpublished."""
        return self._independent_club_document("board", INDEPENDENT_CLUB_BOARD_SCHEMA)

    def independent_club_verification_downstream(self) -> Mapping[str, Any] | None:
        review = self._published_review
        if review is not None and review.get("independent_club_verification") is not None:
            ref = review["independent_club_verification"]
            self._verify_handoff_member(REVIEW_JOB, ref, "independent_club_verification")
            document = self._pinned_document(ref, "independent_club_verification")
            if "run_id" in document and document.get("run_id") != self.run_id:
                raise SmokeScoreError("independent_club_verification: belongs to a different run")
            return document
        found = self.attempt_json(REVIEW_JOB, "out/independent_club_verification/*.json", "independent_club_verification")
        if found and isinstance(found[-1][1], Mapping):
            doc = found[-1][1]
            if "run_id" in doc and doc.get("run_id") != self.run_id:
                raise SmokeScoreError("independent_club_verification: belongs to a different run")
            return doc
        return None

    def independent_club_summary(self, *, keyed: Mapping[str, Any] | None = None) -> dict[str, Any] | None:
        """Deterministic cohort telemetry and efficacy summary for ``job_independent_review_club``."""
        handoff_doc = self.independent_club_handoff()
        acct = self.independent_club_accounting()
        if handoff_doc is None or acct is None:
            return None
        vh_doc = self.independent_club_verifier_handoffs()
        board_doc = self.independent_club_board()
        return _compute_independent_club_summary(
            self,
            handoff_doc=handoff_doc,
            acct=acct,
            vh_doc=vh_doc,
            board_doc=board_doc,
            keyed=keyed,
        )

    def adjudications_document(self) -> Mapping[str, Any] | None:
        found = self.attempt_json(REVIEW_JOB, "steps/adjudicate/tasks/*/adjudications.json",
                                  "claim adjudications")
        return found[-1][1] if found and isinstance(found[-1][1], Mapping) else None

    def blue_cells_from_ledgers(self) -> list[dict[str, Any]]:
        if self._blue_cells is not None:
            return self._blue_cells
        rows: list[dict[str, Any]] = []
        attempt = self.attempt_dir(REVIEW_JOB)
        ledgers = sorted(attempt.glob("steps/*/tasks/teams/ledger.jsonl")) if attempt is not None else []
        if not ledgers and attempt is not None:
            ledgers = sorted(p for p in attempt.rglob("ledger.jsonl") if p.is_file())
        for ledger in ledgers:
            for record in self.read_jsonl(ledger, "review lane ledger"):
                if not isinstance(record, Mapping) or record.get("kind") != "cell_terminal":
                    continue
                body = record.get("body") if isinstance(record.get("body"), Mapping) else {}
                cell = body.get("cell")
                if isinstance(cell, Mapping) and cell.get("role") == Role.BLUE_TEAM_REFUTER.value:
                    rows.append(dict(cell))
        self._blue_cells = rows
        return rows

    def finding_packages(self) -> list[Mapping[str, Any]]:
        found = self.attempt_json(REVIEW_JOB, "steps/publication/tasks/*/findings/*.json", "finding package")
        return [value for _, value in found if isinstance(value, Mapping) and value.get("claim_id")]

    def dossiers_by_claim(self) -> dict[str, Mapping[str, Any]]:
        """Published dossier documents by claim id (``finding.claim_id``), from the dossier job's attempt."""
        found = self.attempt_json(DOSSIER_JOB, "steps/dossiers/tasks/*/items/*/dossier.json", "dossier")
        result: dict[str, Mapping[str, Any]] = {}
        for _path, document in found:
            finding = document.get("finding") if isinstance(document, Mapping) and isinstance(document.get("finding"), Mapping) else {}
            claim_id = _string(finding.get("claim_id")) or _string(document.get("claim_id"))
            if claim_id and isinstance(document.get("sources"), list):
                result.setdefault(claim_id, document)
        return result

    def gate_document(self) -> Mapping[str, Any] | None:
        found = self.attempt_json(GATE_JOB, "steps/*/tasks/*/final-publication-gate.json", "final publication gate")
        return found[-1][1] if found and isinstance(found[-1][1], Mapping) else None

    def final_report(self) -> Mapping[str, Any] | None:
        found = self.attempt_json(REPORT_JOB, "steps/*/tasks/*/final-report.json", "final report")
        return found[-1][1] if found and isinstance(found[-1][1], Mapping) else None

    def scorecard(self) -> tuple[Path, Mapping[str, Any]] | None:
        found = self.attempt_json(GRAPH_JOB, "steps/acceptance/tasks/*/graph-quality-scorecard.json",
                                  "graph quality scorecard")
        return (found[-1][0], found[-1][1]) if found and isinstance(found[-1][1], Mapping) else None

    def priority_document(self) -> Mapping[str, Any] | None:
        found = self.attempt_json(PRIORITY_JOB, "steps/prioritize/tasks/*/artifacts/priority.json", "priority ranking")
        return found[-1][1] if found and isinstance(found[-1][1], Mapping) else None

    def syntax_facts(self) -> Mapping[str, Any] | None:
        found = self.attempt_json(PRIORITY_JOB, "steps/extract/tasks/*/artifacts/syntax-facts.json", "syntax facts")
        return found[-1][1] if found and isinstance(found[-1][1], Mapping) else None


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _payload(row: Mapping[str, Any]) -> Mapping[str, Any]:
    try:
        value = json.loads(row["payload_text"])
    except ValueError:
        return {}
    return value if isinstance(value, Mapping) else {}


def _string(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def _bounded(values: Iterable[str], limit: int = MAX_OFFENDERS) -> list[str]:
    ordered = sorted(set(values))
    return ordered[:limit]


def _check(check_id: str, status: str, summary: str, *, counts: Mapping[str, int] | None = None,
           offenders: Iterable[str] = (), evidence: Iterable[str] = ()) -> dict[str, Any]:
    return {"check_id": check_id, "status": status, "summary": summary,
            "counts": {key: int(value) for key, value in sorted((counts or {}).items())},
            "offenders": _bounded(offenders), "evidence": _bounded(evidence, 500)}


# -- structural checks ---------------------------------------------------------------------------------


def check_units(run: RunData) -> dict[str, Any]:
    check_id = "units_cover_first_party_once"
    assembly = run.assembly()
    if assembly is None:
        return _check(check_id, "not_applicable", "the review job published no package assembly (no review units)")
    if not assembly["units_recorded"]:
        return _check(check_id, "not_applicable", "the run has assembled packages but no review units yet")
    files = run.first_party_code_files()
    by_identity = {item["identity"]: path for path, item in run.source_files().items()}
    membership: Counter[str] = Counter()
    for unit in assembly["units"]:
        for identity in set(unit["source_ids"]):
            path = by_identity.get(identity)
            if path is not None:
                membership[path] += 1
    missing = [path for path in files if membership[path] == 0]
    repeated = [f"{path} x{membership[path]}" for path in files if membership[path] > 1]
    counts = {"first_party_code_files": len(files), "in_one_unit": sum(1 for p in files if membership[p] == 1),
              "in_no_unit": len(missing), "in_several_units": len(repeated), "units": len(assembly["units"])}
    status = "pass" if not missing and not repeated and files else "fail"
    summary = (f"{counts['in_one_unit']}/{len(files)} first-party code files are in exactly one review unit"
               if files else "the accepted source index lists no first-party code file")
    return _check(check_id, status, summary, counts=counts, offenders=[*missing, *repeated], evidence=assembly["manifests"])


def check_facets(run: RunData) -> dict[str, Any]:
    check_id = "first_party_files_have_facets"
    facets = run.facets()
    if facets is None:
        return _check(check_id, "not_applicable", f"no accepted tags shard '{FACET_SHARD}' (collation pass, T-5008) was published")
    files = run.first_party_code_files()
    missing = [path for path in files if not facets.get(path)]
    counts = {"first_party_code_files": len(files), "with_facets": len(files) - len(missing), "without_facets": len(missing),
              "facet_tags": sum(len(tags) for tags in facets.values())}
    evidence = [shard["relative_path"] for shard in run.shards("tags", FACET_SHARD)]
    status = "pass" if files and not missing else "fail"
    return _check(check_id, status, f"{counts['with_facets']}/{len(files)} first-party code files carry facet tags",
                  counts=counts, offenders=missing, evidence=evidence)


def check_scope(run: RunData) -> dict[str, Any]:
    check_id = "no_lead_outside_first_party"
    assembly = run.assembly()
    if assembly is None:
        return _check(check_id, "not_applicable", "the review job published no package assembly (no admitted leads, packages or claims)")
    if not assembly["admission_recorded"]:
        return _check(check_id, "not_applicable", "the run has assembled packages but the review admitted no lead yet")
    dispositions = run.dispositions()
    by_id = {item.identity: item for item in run.observations()}
    by_identity = {item["identity"]: path for path, item in run.source_files().items()}
    offenders: list[str] = []
    admitted = 0
    for lead_id, entry in sorted(assembly["admission"].items()):
        if entry.get("status") != "admitted":
            continue
        admitted += 1
        observation = by_id.get(lead_id)
        path = observation.location.path if observation and observation.location else None
        if path is not None and dispositions.classify(path) != FIRST_PARTY:
            offenders.append(f"admitted lead {lead_id[:40]} at {path} ({dispositions.classify(path)})")
    for package in assembly["packages"]:
        for identity in package["source_ids"]:
            path = by_identity.get(identity)
            if path is not None and dispositions.classify(path) != FIRST_PARTY:
                offenders.append(f"package {package['package_id'][:40]} scope {path} ({dispositions.classify(path)})")
        for lead_id in package["lead_ids"]:
            observation = by_id.get(lead_id)
            path = observation.location.path if observation and observation.location else None
            if path is not None and dispositions.classify(path) != FIRST_PARTY:
                offenders.append(f"package {package['package_id'][:40]} lead at {path} ({dispositions.classify(path)})")
    claims = 0
    projection = run.projection()
    if projection is not None:
        claim_rows = [claim for claim in projection.get("claims", ()) if isinstance(claim, Mapping)]
        claims = len(claim_rows)
        located = run.locate(entity for claim in claim_rows for entity in claim.get("affected_entities", ()))
        for claim in claim_rows:
            for entity in claim.get("affected_entities", ()):
                for location in located.get(str(entity), ()):
                    if dispositions.classify(location.path) != FIRST_PARTY:
                        offenders.append(f"claim {str(claim.get('claim_id'))[:40]} at {location.path} "
                                         f"({dispositions.classify(location.path)})")
    counts = {"admitted_leads": admitted, "packages": len(assembly["packages"]), "claims": claims,
              "outside_first_party": len(set(offenders)), "dispositions_configured": int(dispositions.configured)}
    status = "pass" if not offenders else "fail"
    summary = f"{counts['outside_first_party']} lead, package or claim locations outside first-party code"
    return _check(check_id, status, summary, counts=counts, offenders=offenders, evidence=assembly["manifests"])


def check_dataflow_eligibility(run: RunData) -> dict[str, Any]:
    check_id = "classified_sink_paths_eligible"
    shards = [shard for shard in run.shards("graph") if shard["producer"].get("family") == "dataflow_path"
              or shard["shard_id"].endswith("-dataflow_path")]
    if not shards:
        return _check(check_id, "not_applicable", "no accepted dataflow_path graph shard was published")
    counts: Counter[str] = Counter()
    offenders: list[str] = []
    for shard in shards:
        for row in run.rows(shard, ("dataflow_path",)):
            payload = _payload(row)
            result = payload.get("result") if isinstance(payload.get("result"), Mapping) else {}
            sink = result.get("sink") if isinstance(result.get("sink"), Mapping) else {}
            sink_class = _string(sink.get("sink_class")) or "unclassified"
            admissibility = payload.get("admissibility") if isinstance(payload.get("admissibility"), Mapping) else {}
            eligible = bool(admissibility.get("direct_eligible"))
            counts["paths"] += 1
            if sink_class == "unclassified":
                counts["unclassified_sink"] += 1
                continue
            counts["classified_sink"] += 1
            if eligible:
                counts["classified_eligible"] += 1
            else:
                reasons = ",".join(str(x) for x in admissibility.get("ineligibility_reasons", ())) or "no reason"
                where = f"{row['location'].path}:{row['location'].start_line}" if row["location"] else "unlocated"
                offenders.append(f"{row['identity'][:48]} {sink_class} at {where}: {reasons}")
    status = "pass" if not offenders else "fail"
    summary = (f"{counts['classified_eligible']}/{counts['classified_sink']} paths with a classified sink are eligible; "
               f"{counts['unclassified_sink']} paths have an unclassified sink")
    return _check(check_id, status, summary, counts=counts, offenders=offenders,
                  evidence=[shard["relative_path"] for shard in shards])


def check_scorecard(run: RunData) -> dict[str, Any]:
    check_id = "scorecard_lists_first_party_functions_once"
    if run.handoff(GRAPH_JOB) is None:
        return _check(check_id, "not_applicable", f"{GRAPH_JOB} published no handoff")
    found = run.scorecard()
    if found is None:
        return _check(check_id, "fail", f"{GRAPH_JOB} ran but published no graph-quality-scorecard.json (T-5016)",
                      evidence=[run.rel(run.attempt_dir(GRAPH_JOB) or run.data)])
    path, document = found
    dispositions = run.dispositions()
    seen: Counter[tuple[str, str, int]] = Counter()
    offenders: list[str] = []
    functions = omitted = 0
    for scope in document.get("scopes", ()):
        if not isinstance(scope, Mapping):
            continue
        omitted += int(scope.get("functions_omitted") or 0)
        for function in scope.get("functions", ()):
            if not isinstance(function, Mapping):
                continue
            functions += 1
            key = (str(function.get("path")), str(function.get("name")), int(function.get("line") or 0))
            seen[key] += 1
            if function.get("path") and dispositions.classify(str(function["path"])) != FIRST_PARTY:
                offenders.append(f"{key[0]}:{key[2]} {key[1]} is {dispositions.classify(key[0])}")
    offenders.extend(f"{path_}:{line} {name} listed {count} times" for (path_, name, line), count in seen.items() if count > 1)
    totals = document.get("totals") if isinstance(document.get("totals"), Mapping) else {}
    declared = totals.get("first_party_functions")
    if declared is not None and int(declared) != functions + omitted:
        offenders.append(f"totals.first_party_functions={declared} but {functions} functions are listed and "
                         f"{omitted} omitted")
    counts = {"functions": functions, "distinct_functions": len(seen), "scopes": len(document.get("scopes", ())),
              "paths": int(totals.get("paths") or 0), "paths_eligible": int(totals.get("paths_eligible") or 0)}
    status = "pass" if not offenders else "fail"
    return _check(check_id, status, f"scorecard lists {functions} first-party functions, {len(seen)} distinct",
                  counts=counts, offenders=offenders, evidence=[run.rel(path)])


def _elapsed_seconds(record: Mapping[str, Any]) -> float | None:
    started, completed = record.get("started_at"), record.get("completed_at")
    try:
        if isinstance(started, str) and isinstance(completed, str):
            return (datetime.fromisoformat(completed) - datetime.fromisoformat(started)).total_seconds()
    except (TypeError, ValueError):
        return None
    return None


def _duration_seconds(record: Mapping[str, Any]) -> float | None:
    elapsed = _elapsed_seconds(record)
    return max(0.0, round(elapsed, 3)) if elapsed is not None else None


def job_table(run: RunData) -> list[dict[str, Any]]:
    """One row per job directory: terminal statuses, declared gaps by code, step and task durations."""
    from appsec_review.runtime.artifacts import iter_instance_gaps

    rows = []
    for job_id in run.job_ids():
        found = run.handoff(job_id)
        if found is None:
            rows.append({"job_id": job_id, "attempt_id": None, "status": None, "completion_status": None,
                         "execution_status": None, "duration_seconds": None, "gap_count": 0, "gaps_by_code": {},
                         "units": [], "steps": [], "task_seconds": None, "published": False})
            continue
        path, handoff = found
        outcomes = run.read_json(run.run_dir / handoff["outcomes"]["path"], f"{job_id} outcomes") \
            if isinstance(handoff.get("outcomes"), Mapping) and isinstance(handoff["outcomes"].get("path"), str) else None
        gaps_by_code: Counter[str] = Counter()
        if isinstance(outcomes, Mapping):
            for gap in outcomes.get("gaps", ()):
                if isinstance(gap, Mapping):
                    gaps_by_code[str(gap.get("code") or "unknown")] += 1
        if handoff.get("_immutable"):
            for inst_dir in handoff.get("_instance_dirs", ()):
                gaps_file = inst_dir / "gaps.jsonl"
                if gaps_file.is_file():
                    run.seen(gaps_file)
                    for pgap in iter_instance_gaps(inst_dir):
                        gaps_by_code[str(pgap.code or "unknown")] += 1
        coverage = handoff.get("coverage") if isinstance(handoff.get("coverage"), Mapping) else {}
        units = []
        outputs = handoff.get("outputs") if isinstance(handoff.get("outputs"), Mapping) else {}
        for unit_id, output in sorted(outputs.items()):
            terminal = output.get("terminal_status") if isinstance(output, Mapping) else None
            if handoff.get("_immutable") and terminal is None:
                continue
            # A unit output without a terminal_status is counted as undeclared, not as an unknown word.
            units.append({"unit_id": str(unit_id), "terminal_status": _string(terminal),
                          "known": terminal is None or terminal in TERMINAL_STATUSES})
        attempt = run.attempt_dir(job_id)
        steps = []
        task_seconds = 0.0
        if attempt is not None:
            for lifecycle_path in sorted(attempt.glob("steps/*/lifecycle.json")):
                lifecycle = run.read_json(lifecycle_path, f"{job_id} step lifecycle")
                if isinstance(lifecycle, Mapping):
                    steps.append({"step_id": str(lifecycle.get("step_id") or lifecycle_path.parent.name),
                                  "status": _string(lifecycle.get("status")),
                                  "duration_ms": max(0, int(lifecycle.get("duration_ms") or 0))})
            for status_path in sorted(attempt.glob("steps/*/tasks/*/status.json")):
                status = run.read_json(status_path, f"{job_id} task status")
                if isinstance(status, Mapping):
                    seconds = _duration_seconds(status)
                    task_seconds += seconds or 0.0
            if handoff.get("_immutable") and not steps:
                for inst_dir in handoff.get("_instance_dirs", (attempt,)):
                    for status_path in sorted(inst_dir.glob("*/*/status.json")):
                        rel_parts = status_path.relative_to(inst_dir).parts
                        if rel_parts[0] in {"out", "inputs", "steps", "units"} or rel_parts[0].startswith("."):
                            continue
                        st_doc = run.read_json(status_path, f"{job_id} step status")
                        if not isinstance(st_doc, Mapping):
                            continue
                        unit_label = str(st_doc.get("unit_id") or f"{rel_parts[1]}.{rel_parts[0]}")
                        sec = _duration_seconds(st_doc)
                        task_seconds += sec or 0.0
                        raw_term = st_doc.get("terminal_status")
                        if raw_term is None:
                            res_path = status_path.with_name("result.json")
                            if res_path.is_file():
                                res_doc = run.read_json(res_path, f"{job_id} step result")
                                if isinstance(res_doc, Mapping):
                                    raw_term = res_doc.get("terminal_status")
                        if raw_term is None:
                            raw_term = st_doc.get("status")
                        norm_term = str(raw_term).upper() if isinstance(raw_term, str) and raw_term else None
                        steps.append({
                            "step_id": unit_label,
                            "status": _string(raw_term),
                            "duration_ms": max(0, int(st_doc["duration_ms"]) if st_doc.get("duration_ms") is not None else int((sec or 0.0) * 1000)),
                        })
                        if not any(u["unit_id"] == unit_label for u in units):
                            units.append({
                                "unit_id": unit_label,
                                "terminal_status": norm_term,
                                "known": norm_term is None or norm_term in TERMINAL_STATUSES,
                            })
        rows.append({"job_id": job_id, "attempt_id": _string(handoff.get("attempt_id")), "status": _string(handoff.get("status")),
                     "completion_status": _string(handoff.get("completion_status")),
                     "execution_status": _string(handoff.get("execution_status")),
                     "duration_seconds": _duration_seconds(handoff),
                     "gap_count": int(coverage.get("gap_count") or sum(gaps_by_code.values())),
                     "gaps_by_code": dict(sorted(gaps_by_code.items())), "units": units, "steps": steps,
                     "task_seconds": max(0.0, round(task_seconds, 3)), "published": True})
    return rows


def check_jobs(run: RunData, jobs: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    check_id = "jobs_terminal_status_tabulated"
    if not jobs:
        return _check(check_id, "not_applicable", "the run has no data/jobs directory")
    offenders = []
    evidence_paths: list[str] = []
    for job in jobs:
        if not job["published"]:
            offenders.append(f"{job['job_id']}: no readable latest.json handoff")
        else:
            found_h = run.handoff(str(job["job_id"]))
            if found_h is not None and found_h[1].get("_immutable"):
                evidence_paths.append(run.rel(found_h[0]))
            else:
                evidence_paths.append(f"data/jobs/{job['job_id']}/latest.json")
        for unit in job["units"]:
            if not unit["known"]:
                offenders.append(f"{job['job_id']} {unit['unit_id']}: terminal_status {unit['terminal_status']!r} is not in the vocabulary")
    by_completion = Counter(str(job["completion_status"]) for job in jobs if job["published"])
    counts = {"jobs": len(jobs), "published": sum(1 for job in jobs if job["published"]),
              "declared_gaps": sum(job["gap_count"] for job in jobs),
              "units": sum(len(job["units"]) for job in jobs),
              "units_without_terminal_status": sum(1 for job in jobs for unit in job["units"]
                                                   if unit["terminal_status"] is None),
              **{f"completion_{key}": value for key, value in by_completion.items()}}
    status = "pass" if not offenders else "fail"
    summary = f"{counts['published']}/{len(jobs)} jobs published a handoff; {counts['declared_gaps']} declared gaps"
    return _check(check_id, status, summary, counts=counts, offenders=offenders,
                  evidence=evidence_paths)


def model_calls(run: RunData) -> dict[str, Any]:
    """Model calls per job from the model-execution receipts, and the review job's budget ledger."""
    by_job: dict[str, dict[str, Any]] = {}
    receipts = 0
    root = run.data / "inference-executions"
    for path in sorted(root.glob("*/*/*.json")) if root.is_dir() else ():
        receipt = run.read_json(path, "model execution receipt")
        if not isinstance(receipt, Mapping) or receipt.get("schema") != "appsec-review/model-execution-receipt/1":
            continue
        receipts += 1
        job = str(receipt.get("job_id") or "unknown")
        row = by_job.setdefault(job, {"calls": 0, "succeeded": 0, "failed": 0, "elapsed_ms": 0, "input_tokens": 0,
                                      "output_tokens": 0, "usage_unavailable": 0})
        row["calls"] += 1
        row["succeeded" if receipt.get("status") == "SUCCEEDED" else "failed"] += 1
        row["elapsed_ms"] += int(receipt.get("elapsed_ms") or 0)
        usage = receipt.get("usage") if isinstance(receipt.get("usage"), Mapping) else {}
        if usage.get("input_tokens") is None and usage.get("output_tokens") is None:
            row["usage_unavailable"] += 1
        row["input_tokens"] += int(usage.get("input_tokens") or 0)
        row["output_tokens"] += int(usage.get("output_tokens") or 0)
    budget_path = run.data / "jobs" / REVIEW_JOB / "budget" / "budget.json"
    accepted_attempt = run.attempt_dir(REVIEW_JOB)
    if accepted_attempt is not None and (accepted_attempt / "budget" / "budget.json").is_file():
        budget_path = accepted_attempt / "budget" / "budget.json"
    budget = None
    if budget_path.is_file():
        state = run.read_json(budget_path, "review budget ledger")
        if isinstance(state, Mapping):
            limits = state.get("limits") if isinstance(state.get("limits"), Mapping) else {}
            budget = {"path": run.rel(budget_path), "exhausted": _string(state.get("exhausted")),
                      "usage": {name: int(state.get(name) or 0) for name in
                                ("model_turns", "input_tokens", "output_tokens", "retrieval_queries")},
                      "limits": {name: limits[name] for name in
                                 ("max_model_turns", "max_input_tokens", "max_output_tokens", "max_retrieval_queries")
                                 if type(limits.get(name)) is int or limits.get(name) == ALL},
                      "team_packages": {str(k): int(v) for k, v in sorted((state.get("team_packages") or {}).items())}}
    return {"receipts": receipts, "by_job": dict(sorted(by_job.items())), "review_budget": budget}


# -- keyed scoring -----------------------------------------------------------------------------------


@dataclass
class _Planted:
    record: Mapping[str, Any]
    item_id: str
    klass: str
    expected: str
    path: str | None = None
    function: str | None = None
    start: int | None = None
    end: int | None = None
    match_basis: str = "path"
    package: str | None = None
    version: str | None = None
    identifiers: tuple[str, ...] = ()
    location: str | None = None
    cwe: str | None = None
    axis: str = UNASSIGNED_AXIS
    axis_basis: str = "none"
    real_severity: str | None = None


def axis_of(record: Mapping[str, Any]) -> tuple[str, str]:
    """The key's ``axis`` when it names a member of the vocabulary; else the axis the CWE rolls up to
    (``SECURITY_PREDICATE_CWE_ROLLUP`` then the executive dimension map); else ``supply_chain`` for a
    dependency item; else ``unassigned``. Returns the axis and the basis it came from."""
    axis = record.get("axis")
    if isinstance(axis, str) and axis in AXIS_IDS:
        return axis, "key"
    cwe = record.get("cwe")
    if isinstance(cwe, str) and cwe.strip():
        cwe = cwe.strip().upper()
        if cwe in AXIS_OF_CWE:
            return AXIS_OF_CWE[cwe], "cwe"
        from appsec_review.review.models import SECURITY_PREDICATE_CWE_ROLLUP
        from .dimensions import DIMENSION_OF_PREDICATE
        predicate = SECURITY_PREDICATE_CWE_ROLLUP.get(cwe)
        if predicate is not None and predicate.value in AXIS_OF_PREDICATE:
            return AXIS_OF_PREDICATE[predicate.value], "cwe_rollup"
        dimension = DIMENSION_OF_PREDICATE.get(predicate.value) if predicate is not None else None
        if dimension in AXIS_OF_DIMENSION:
            return AXIS_OF_DIMENSION[dimension], "cwe_rollup"
    if str(record.get("class")) in DEPENDENCY_CLASSES:
        return "supply_chain", "class"
    return UNASSIGNED_AXIS, "none"


def _planted_items(key: Mapping[str, Any], run: RunData) -> list[_Planted]:
    items = []
    for record in key.get("planted", ()):
        if not isinstance(record, Mapping):
            continue
        klass = str(record.get("class"))
        item = _Planted(record, str(record.get("id")), klass, str(record.get("expected_disposition")))
        item.cwe = _string(record.get("cwe"))
        item.axis, item.axis_basis = axis_of(record)
        severity = _string(record.get("real_severity"))
        item.real_severity = severity.lower() if severity and severity.lower() in REAL_SEVERITIES else None
        if klass in CODE_CLASSES:
            item.path = _string(record.get("file"))
            item.function = _string(record.get("function"))
            span = record.get("span") if isinstance(record.get("span"), Mapping) else record.get("introduced_span")
            start = int(span.get("start_line") or 0) if isinstance(span, Mapping) else 0
            end = int(span.get("end_line") or 0) if isinstance(span, Mapping) else 0
            if start > 0 and end >= start:
                item.start, item.end, item.match_basis = start, end, "span"
            elif item.path and item.function:
                found = _function_range(run, item.path, item.function)
                if found is not None:
                    item.start, item.end, item.match_basis = found[0], found[1], "function"
        elif klass in DEPENDENCY_CLASSES:
            item.package = _string(record.get("package"))
            item.version = _string(record.get("version")) or _string(record.get("vulnerable_version"))
            item.identifiers = tuple(sorted({value for value in (record.get("osv"), record.get("cve"))
                                             if isinstance(value, str) and _IDENTIFIER_SAFE.match(value)}))
            item.location = _string(record.get("location"))
            item.match_basis = "identifier"
        items.append(item)
    return sorted(items, key=lambda item: item.item_id)


def _function_range(run: RunData, path: str, function: str) -> tuple[int, int] | None:
    facts = run.syntax_facts()
    if not isinstance(facts, Mapping):
        return None
    files = facts.get("files") if isinstance(facts.get("files"), Mapping) else {}
    record = files.get(path) if isinstance(files, Mapping) else None
    if not isinstance(record, Mapping):
        return None
    for unit in record.get("units", ()):
        if isinstance(unit, Mapping) and unit.get("name") == function:
            try:
                return int(unit["start_line"]), int(unit["end_line"])
            except (KeyError, TypeError, ValueError):
                return None
    return None


def _observation_matches(item: _Planted, observation: Observation) -> bool:
    if item.klass in CODE_CLASSES:
        return item.path is not None and observation.location is not None \
            and observation.location.overlaps(item.path, item.start, item.end)
    for identifier in item.identifiers:
        if re.search(r'(?<![A-Za-z0-9._-])' + re.escape(identifier) + r'(?![A-Za-z0-9._-])', observation.payload_text):
            return True
    return False


def _dependency_components(run: RunData, item: _Planted) -> list[dict[str, Any]]:
    """Inventory ``dependency_package`` rows whose name equals the planted package exactly, with their version."""
    found: dict[str, dict[str, Any]] = {}
    if not item.package:
        return []
    for shard in run.shards("inventory"):
        for row in run.rows(shard, ("dependency_package",)):
            if row["name"] == item.package:
                payload = _payload(row)
                found.setdefault(row["identity"], {"identity": row["identity"], "version": _string(payload.get("version"))})
    return [found[identity] for identity in sorted(found)][:MAX_ITEM_MATCHES]


def _dependency_rows(components: Sequence[Mapping[str, Any]], item: _Planted) -> list[str]:
    """The component identities whose version equals the planted version exactly (every row when the key names none)."""
    return sorted(row["identity"] for row in components if item.version is None or row["version"] == item.version)


def _technical_severity(finding: Mapping[str, Any]) -> str | None:
    """The technical severity rating the review published with a finding package (``ship_block.inputs``)."""
    block = finding.get("ship_block") if isinstance(finding.get("ship_block"), Mapping) else {}
    inputs = block.get("inputs") if isinstance(block.get("inputs"), Mapping) else {}
    technical = inputs.get("technical_severity") if isinstance(inputs.get("technical_severity"), Mapping) else {}
    rating = _string(technical.get("rating")) or _string(finding.get("technical_severity"))
    return rating.lower() if rating else None


def _locator_location(locator: Any, entity_id: Any, kind: Any) -> Location | None:
    found = _LOCATOR.match(locator) if isinstance(locator, str) else None
    if found is None:
        return None
    start = int(found.group("start"))
    end = int(found.group("end") or start)
    return Location(found.group("path"), start, max(start, end), str(entity_id or "locator"), _string(kind))


def primary_sites(claim: Mapping[str, Any], relations: Mapping[str, Any], dossier: Mapping[str, Any] | None,
                  titles: Iterable[str]) -> tuple[list[Location], str]:
    """The claim's primary site(s) and where they came from.

    In order: the locations of the claim's evidence relations with predicate ``affected_construct`` (whole-file
    entities never count); else the dossier ``sources`` rows whose entity carries that predicate in the dossier's
    evidence; else a ``path:line[-line]`` locator in a finding title. Entry points, reachability, guards and
    impact citations are context and never a site.
    """
    sites: list[Location] = []
    for relation in relations.get(str(claim.get("claim_id")), ()) or ():
        if not isinstance(relation, Mapping) or relation.get("predicate") != PRIMARY_PREDICATE:
            continue
        if _string(relation.get("entity_kind")) in FILE_LEVEL_KINDS:
            continue
        location = _locator_location(relation.get("locator"), relation.get("entity_id"), relation.get("entity_kind"))
        if location is not None and location not in sites:
            sites.append(location)
    if sites:
        return sites, "relations"
    if dossier is not None:
        wanted = {str(row.get("entity_id")) for row in dossier.get("evidence", ()) if isinstance(row, Mapping)
                  and row.get("predicate") == PRIMARY_PREDICATE and _string(row.get("entity_kind")) not in FILE_LEVEL_KINDS}
        for row in dossier.get("sources", ()):
            if not isinstance(row, Mapping) or str(row.get("entity_id")) not in wanted:
                continue
            try:
                location = Location(str(row["path"]), int(row["start_line"]), int(row["end_line"]), str(row["entity_id"]))
            except (KeyError, TypeError, ValueError):
                continue
            if location not in sites:
                sites.append(location)
        if sites:
            return sites, "dossier"
    for title in titles:
        location = _locator_location(_LOCATOR.search(title).group(0) if _LOCATOR.search(title) else None, "title", None)
        if location is not None and location not in sites:
            sites.append(location)
    return (sites, "title") if sites else ([], "none")


def _claim_entities(claim: Mapping[str, Any], relations: Mapping[str, Any]) -> list[str]:
    entities = [str(x) for x in claim.get("affected_entities", ())]
    for relation in relations.get(str(claim.get("claim_id")), ()) or ():
        if isinstance(relation, Mapping) and isinstance(relation.get("entity_id"), str):
            entities.append(relation["entity_id"])
    return sorted(set(entities))


def keyed_scoring(run: RunData, key: Mapping[str, Any], *, matches_only: bool = False) -> dict[str, Any]:
    """Return the legacy score, or only the mechanical item joins without lane diagnostics."""
    items = _planted_items(key, run)
    need_leads = not matches_only or any(item.klass in DEPENDENCY_CLASSES for item in items)
    sources = {} if matches_only else run.source_files()
    facets = None if matches_only else run.facets()
    observations = run.observations() if need_leads else []
    assembly = run.assembly() if need_leads else None
    projection = run.projection()
    merge = run.merge_document() if need_leads else None
    claims = [dict(claim) for claim in (projection or {}).get("claims", ()) if isinstance(claim, Mapping)]
    raw_relations = (projection or {}).get("relations") if isinstance((projection or {}).get("relations"), Mapping) else {}
    relations: dict[str, Any] = {str(k): list(v) if isinstance(v, (list, tuple)) else v for k, v in raw_relations.items()}
    ds_ver_for_score = run.independent_club_verification_downstream()
    if isinstance(ds_ver_for_score, Mapping) and isinstance(ds_ver_for_score.get("propositions"), list):
        by_cid = {str(c.get("claim_id")): c for c in claims if _string(c.get("claim_id"))}
        for vp in ds_ver_for_score["propositions"]:
            if not isinstance(vp, Mapping) or not _string(vp.get("claim_id")):
                continue
            vcid = str(vp["claim_id"])
            vpkg = f"independent_club:{vp.get('proposition_id', vcid)}"
            if vcid in by_cid:
                existing_lanes = list(by_cid[vcid].get("origin_lanes") or [])
                if "independent_review_club" not in existing_lanes:
                    by_cid[vcid]["origin_lanes"] = sorted({*existing_lanes, "independent_review_club"})
                existing_pkgs = list(by_cid[vcid].get("proposal_packages") or [])
                if vpkg not in existing_pkgs:
                    by_cid[vcid]["proposal_packages"] = sorted({*existing_pkgs, vpkg})
            else:
                synth_claim = {
                    "claim_id": vcid,
                    "lane": "independent_review_club",
                    "package_id": vpkg,
                    "state": str(vp.get("state") or "proposed"),
                    "weakness_cwe": vp.get("cwe_id"),
                    "security_predicate": vp.get("security_predicate"),
                    "affected_entities": list(vp.get("affected_entities") or ()),
                    "origin_lanes": ["independent_review_club"],
                    "proposal_packages": [vpkg],
                    "origin_submissions": [{"proposition_id": vp.get("proposition_id"), "lane": "independent_review_club"}],
                }
                claims.append(synth_claim)
                by_cid[vcid] = synth_claim
            v_rels = vp.get("resolved_relations")
            if isinstance(v_rels, list) and v_rels:
                existing_rel_list = list(relations.get(vcid) or [])
                seen_rids = {str(r.get("relation_id")) for r in existing_rel_list if isinstance(r, Mapping)}
                for vr in v_rels:
                    if isinstance(vr, Mapping) and str(vr.get("relation_id")) not in seen_rids:
                        existing_rel_list.append(dict(vr))
                relations[vcid] = existing_rel_list
    judge_verdicts = (projection or {}).get("judge_verdicts") if isinstance((projection or {}).get("judge_verdicts"), Mapping) else {}
    proposal_packages = (merge or {}).get("proposal_packages") if isinstance((merge or {}).get("proposal_packages"), Mapping) else {}
    findings = run.finding_packages()
    gate = None if matches_only else run.gate_document()
    report = run.final_report()
    buckets: dict[str, str] = {}
    if gate is not None:
        for package in gate.get("packages", ()):
            if isinstance(package, Mapping) and isinstance(package.get("finding_package_id"), str):
                buckets[package["finding_package_id"]] = str(package.get("bucket"))
    reported_claims: set[str] = set()
    if report is not None:
        for finding in report.get("findings", ()):
            if isinstance(finding, Mapping) and isinstance(finding.get("claim_id"), str):
                reported_claims.add(finding["claim_id"])
    dossiers = run.dossiers_by_claim()
    titles_by_claim: dict[str, list[str]] = defaultdict(list)
    for finding in findings:
        if _string(finding.get("title")):
            titles_by_claim[str(finding["claim_id"])].append(str(finding["title"]))
    for finding in (report or {}).get("findings", ()) if report is not None else ():
        if isinstance(finding, Mapping) and _string(finding.get("title")) and isinstance(finding.get("claim_id"), str):
            titles_by_claim[finding["claim_id"]].append(str(finding["title"]))
    sites_by_claim = {str(claim.get("claim_id")): primary_sites(claim, relations, dossiers.get(str(claim.get("claim_id"))),
                                                               titles_by_claim.get(str(claim.get("claim_id")), ()))
                      for claim in claims}
    packages_by_lead: dict[str, list[dict[str, Any]]] = defaultdict(list)
    packages_by_source: dict[str, list[dict[str, Any]]] = defaultdict(list)
    package_lanes: dict[str, str] = {}
    for package in (assembly or {}).get("packages", ()):
        if _string(package.get("package_id")) and _string(package.get("lane")):
            package_lanes[str(package["package_id"])] = str(package["lane"])
        for lead_id in package["lead_ids"]:
            packages_by_lead[lead_id].append(package)
        for identity in package["source_ids"]:
            packages_by_source[identity].append(package)
    claim_proposal_packages_by_id: dict[str, list[str]] = {}
    claim_origin_lanes_by_id: dict[str, list[str]] = {}
    claim_cwe_by_id: dict[str, str | None] = {}
    claim_inferred_cwe_by_id: dict[str, str | None] = {}
    for claim in claims:
        cid = str(claim.get("claim_id"))
        pkgs_for_claim = _claim_proposal_packages(claim, merge)
        claim_proposal_packages_by_id[cid] = pkgs_for_claim
        claim_origin_lanes_by_id[cid] = _claim_origin_lanes(claim, merge, package_lanes, pkgs_for_claim)
        claim_cwe_by_id[cid] = normalize_smoke_cwe(claim.get("weakness_cwe") or claim.get("cwe"))
        claim_inferred_cwe_by_id[cid] = infer_smoke_claim_cwe(claim, titles_by_claim.get(cid, ()))
    tp_primary_sites_by_claim: dict[str, list[Location]] = defaultdict(list)
    for tp_item in items:
        if tp_item.klass != "true_positive_code" or not tp_item.path:
            continue
        for claim in claims:
            cid = str(claim.get("claim_id"))
            if not cwes_compatible(tp_item.cwe, claim_cwe_by_id.get(cid)):
                continue
            sites, _ = sites_by_claim[cid]
            for location in sites:
                if location.overlaps(tp_item.path, tp_item.start, tp_item.end):
                    if location not in tp_primary_sites_by_claim[cid]:
                        tp_primary_sites_by_claim[cid].append(location)
    findings_by_claim: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for finding in findings:
        findings_by_claim[str(finding["claim_id"])].append(finding)
    red_cells = run.red_cells() if assembly and not matches_only else {}
    set_aside, kept = ({}, {}) if matches_only else _gated_by_item(run, items, observations)
    matched_claims_by_item: dict[str, set[str]] = {}
    rows = []
    for item in items:
        source = sources.get(item.path) if item.path else None
        hits = [] if matches_only and item.klass not in DEPENDENCY_CLASSES else [
            obs for obs in observations if _observation_matches(item, obs)
        ]
        hit_ids = {obs.identity for obs in hits}
        components = _dependency_components(run, item) if item.klass in DEPENDENCY_CLASSES else []
        dependency_rows = _dependency_rows(components, item) if item.klass in DEPENDENCY_CLASSES else []
        leads = []
        for obs in hits[:MAX_ITEM_MATCHES]:
            admission = (assembly or {}).get("admission", {}).get(obs.identity, {})
            effective = _string(admission.get("effective_severity"))
            leads.append({"lead_id": obs.identity, "family": obs.family, "scanner": obs.scanner, "rule_id": obs.rule_id,
                          "start_line": obs.location.start_line if obs.location else None,
                          "admission": _string(admission.get("status")) or ("unknown" if assembly else "no_review"),
                          "exclusion": _string(admission.get("exclusion")),
                          "reported_severity": obs.reported_severity,
                          "effective_severity": effective.lower() if effective else None})
        packages: dict[str, dict[str, Any]] = {}
        for lead_id in hit_ids:
            for package in packages_by_lead.get(lead_id, ()):
                packages.setdefault(package["package_id"], {"package_id": package["package_id"], "lane": package["lane"],
                                                            "kind": package["kind"], "via": "lead",
                                                            "red_cells": list(red_cells.get(package["package_id"], ()))})
        if source is not None:
            for package in packages_by_source.get(source["identity"], ()):
                packages.setdefault(package["package_id"], {"package_id": package["package_id"], "lane": package["lane"],
                                                            "kind": package["kind"], "via": "unit",
                                                            "red_cells": list(red_cells.get(package["package_id"], ()))})
        matched_claims = []
        citing: list[Location] = []
        for claim in claims:
            claim_id = str(claim.get("claim_id"))
            matched = False
            site_source = "none"
            if item.klass in DEPENDENCY_CLASSES:
                # A dependency item has no span: the claim is on it when it names the advisory lead or the
                # component row, or was raised from the finding-lead package that carries that lead.
                entities = _claim_entities(claim, relations)
                proposing = set(claim_proposal_packages_by_id.get(claim_id, ())) | {str(claim.get("package_id"))}
                matched = any(entity in hit_ids or entity in dependency_rows for entity in entities) or any(
                    package_id in packages and packages[package_id]["via"] == "lead"
                    and packages[package_id]["kind"] == "finding_lead" for package_id in proposing)
                site_source = "dependency"
            elif item.path:
                if item.klass in NEGATIVE_CLASSES and not cwes_compatible(
                    item.cwe,
                    claim_inferred_cwe_by_id.get(claim_id),
                    disallow_unmapped_wildcard=(item.cwe is not None),
                ):
                    continue
                # Only the claim's primary site (the affected construct) can fall inside the planted span; a
                # citation of an entry point or a dataflow context inside the span is never a match.
                # When a claim already matches a planted TP at its primary sink span, non-overlapping caller
                # or sibling spans cited under affected_construct do not bleed over onto negative items.
                sites, site_source = sites_by_claim[claim_id]
                tp_sites = tp_primary_sites_by_claim.get(claim_id) if item.klass in NEGATIVE_CLASSES else None
                for location in sites:
                    if tp_sites and not any(
                        location.overlaps(tp_loc.path, tp_loc.start_line, tp_loc.end_line)
                        for tp_loc in tp_sites
                    ):
                        continue
                    if location.overlaps(item.path, item.start, item.end):
                        matched = True
                        citing.append(location)
            if matched:
                matched_claims.append({
                    "claim_id": claim_id,
                    "state": _string(claim.get("state")),
                    "lane": _string(claim.get("lane")),
                    "package_id": _string(claim.get("package_id")),
                    "origin_lanes": list(claim_origin_lanes_by_id.get(claim_id, ())),
                    "proposal_packages": list(claim_proposal_packages_by_id.get(claim_id, ())),
                    "site_source": site_source,
                })
        if matches_only:
            rows.append({"id": item.item_id, "class": item.klass,
                         "claims": sorted(matched_claims, key=lambda row: row["claim_id"])})
            continue
        matched_claim_ids = {claim["claim_id"] for claim in matched_claims}
        compatible_claim_ids = {
            claim["claim_id"]
            for claim in matched_claims
            if item.klass in DEPENDENCY_CLASSES or cwes_compatible(item.cwe, claim_cwe_by_id.get(claim["claim_id"]))
        }
        matched_claims_by_item[item.item_id] = matched_claim_ids
        verdicts = [{"claim_id": claim_id, "verdict": _string(verdict.get("verdict")), "cell_id": _string(verdict.get("cell_id"))}
                    for claim_id in sorted(matched_claim_ids)
                    for verdict in judge_verdicts.get(claim_id, ()) if isinstance(verdict, Mapping)]
        finding_rows = [{"finding_package_id": str(finding.get("finding_package_id")), "claim_id": claim_id,
                         "state": _string(finding.get("state")), "bucket": buckets.get(str(finding.get("finding_package_id"))),
                         "technical_severity": _technical_severity(finding)}
                        for claim_id in sorted(matched_claim_ids)
                        for finding in findings_by_claim.get(claim_id, ())
                        if _string(finding.get("state")) != "confirmed" or claim_id in compatible_claim_ids]
        reported = any(claim_id in reported_claims for claim_id in compatible_claim_ids)
        citing_lines = sorted({loc.record()["entity_id"]: loc for loc in citing}.values(),
                              key=lambda loc: (loc.path, loc.start_line, loc.entity_id))[:MAX_CITING_LINES]
        item_set_aside = set_aside.get(item.item_id, [])
        observed = _observed_disposition(leads, packages, matched_claims, finding_rows, reported, item_set_aside)
        outcome, reason = _outcome(item, observed, reported, report is not None, matched_claims)
        row = {
            "id": item.item_id, "class": item.klass, "expected_disposition": item.expected,
            "cwe": item.cwe, "axis": item.axis, "axis_basis": item.axis_basis, "real_severity": item.real_severity,
            "file": item.path, "function": item.function,
            "span": {"start_line": item.start, "end_line": item.end} if item.start is not None else None,
            "match_basis": item.match_basis, "package": item.package, "version": item.version,
            "identifiers": list(item.identifiers), "location": item.location,
            "in_accepted_scope": None if item.klass in DEPENDENCY_CLASSES else source is not None,
            "disposition": (source or {}).get("disposition") if source else (
                run.dispositions().classify(item.path) if item.path else None),
            "facets": sorted(facets.get(item.path, ())) if facets is not None and item.path else [],
            "facets_available": facets is not None,
            "dependency_rows": dependency_rows[:MAX_ITEM_MATCHES], "components": components,
            "leads": sorted(leads, key=lambda row: row["lead_id"]),
            "packages": sorted(packages.values(), key=lambda row: row["package_id"]),
            "claims": sorted(matched_claims, key=lambda row: row["claim_id"]),
            "judge_verdicts": verdicts,
            "finding_packages": sorted(finding_rows, key=lambda row: row["finding_package_id"]),
            "reported": reported, "citing_lines": [loc.record() for loc in citing_lines],
            "observed_disposition": observed, "outcome": outcome, "outcome_reason": reason,
            "set_aside": item_set_aside, "kept_for_type": kept.get(item.item_id, []),
        }
        row["stage"], row["stage_evidence"] = stage_of(row)
        rows.append(row)
    if matches_only:
        return {"items": rows}
    team_grades = _team_grades(
        run=run,
        rows=rows,
        sources=sources,
        assembly=assembly,
        projection=projection,
        claims=claims,
        relations=relations,
        claim_origin_lanes_by_id=claim_origin_lanes_by_id,
        claim_proposal_packages_by_id=claim_proposal_packages_by_id,
        reported_claims=reported_claims,
        report_available=report is not None,
    )
    return {"items": rows, "metrics": _metrics(rows, reported_claims, report is not None, claim_cwe_by_id),
            "by_axis": axis_metrics(rows), "funnel": dict(sorted(Counter(row["stage"] for row in rows).items())),
            "team_grades": team_grades,
            "complexity": _complexity(run, key.get("complexity")),
            "publication_available": {"review_assembly": assembly is not None, "claim_projection": projection is not None,
                                      "finding_packages": bool(findings), "gate": gate is not None, "report": report is not None,
                                      "facets": facets is not None}}


def _gated_by_item(run: RunData, items: Sequence[_Planted], observations: Sequence[Observation],
                   ) -> tuple[dict[str, list[dict[str, Any]]], dict[str, list[dict[str, Any]]]]:
    """By planted item (same site and weakness, or its advisory lead), the issues that the issue gate set aside and
    those that it kept only for their weakness type."""
    code: dict[str, list[_Planted]] = defaultdict(list)
    by_lead: dict[str, list[str]] = defaultdict(list)
    for item in items:
        if item.klass in DEPENDENCY_CLASSES:
            for obs in observations:
                if _observation_matches(item, obs):
                    by_lead[obs.identity].append(item.item_id)
        elif item.path:
            code[item.path].append(item)
    set_aside: dict[str, list[dict[str, Any]]] = defaultdict(list)
    kept: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for record in gate_records(run.run_dir):
        if record.outcome is not Outcome.PASSED:
            result = set_aside
        elif KEPT_FOR_TYPE in record.marks:
            result = kept
        else:
            continue
        hits = {identity for lead in (record.issue_id, *record.leads) for identity in by_lead.get(lead, ())}
        for place in record.locations:
            start = place.get("start_line") or 1
            location = Location(str(place["path"]), start, place.get("end_line") or start, record.issue_id)
            hits.update(item.item_id for item in code.get(location.path, ())
                        if location.overlaps(location.path, item.start, item.end)
                        and (not record.weaknesses or any(cwes_compatible(item.cwe, cwe) for cwe in record.weaknesses)))
        for identity in hits:
            if len(result[identity]) < MAX_ITEM_MATCHES:
                result[identity].append({
                    "issue_id": record.issue_id, "lane": record.lane, "package_id": record.package_id,
                    "label": record.label or KEPT_FOR_TYPE, "severity": record.rating.text,
                    "critical_type": record.rating.critical_type})
    return set_aside, kept


def _most_severe(values: Iterable[Any]) -> str | None:
    ranked = [str(value) for value in values if isinstance(value, str) and value in SEVERITY_RANK]
    return min(ranked, key=SEVERITY_RANK.__getitem__) if ranked else None


def _severity_list(leads: Sequence[Mapping[str, Any]], field_name: str) -> str:
    values = sorted({str(row[field_name]) for row in leads if row.get(field_name)},
                    key=lambda value: SEVERITY_RANK.get(value, len(SEVERITIES)))
    return ",".join(values) or "none"


def stage_of(row: Mapping[str, Any]) -> tuple[str, str]:
    """The one funnel stage a scored item reached, with the evidence line for it.

    Decided from the item's own record (leads and their admission, packages, claims and their states, finding
    packages and their gate bucket, whether a finding reached the report, dependency components), so the same
    record always yields the same stage. Positives travel ``not_observed`` -> ``not_admitted`` -> ``no_claim``
    -> ``answer_rejected`` -> ``set_aside`` -> ``out_of_scope`` / ``refuted`` / ``unverified`` -> ``confirmed`` (dependencies:
    ``not_identified`` -> ``no_version`` -> ``no_advisory`` -> the same middle -> ``reported``); the stage is the
    furthest point reached. ``answer_rejected`` is ``no_claim`` with a cause: every red cell on the item's packages
    ended ``invalid`` with a ``schema_error`` gap, so the analyst's answer was lost to the shape contract rather
    than declined; a package whose red cells succeeded and declined, or ended on another gap class, stays
    ``no_claim``. ``set_aside`` is an issue that the issue gate left out of vetting. Negatives (fixed and
    false-positive items) are ``correctly_passed`` or ``false_report``.
    """
    stage, evidence = _stage_of(row)
    if types := sorted({str(issue["critical_type"]) for issue in row.get("kept_for_type") or ()}):
        evidence += f"; {KEPT_FOR_TYPE} ({', '.join(types)})"
    return stage, evidence


def _stage_of(row: Mapping[str, Any]) -> tuple[str, str]:
    klass, leads, packages = str(row["class"]), row["leads"], row["packages"]
    claims, findings, reported = row["claims"], row["finding_packages"], bool(row["reported"])
    admitted = [lead for lead in leads if lead.get("admission") == "admitted"]
    hunted = any(package.get("via") == "unit" for package in packages)
    lead_packages = sum(1 for package in packages if package.get("via") == "lead")
    states = sorted({str(claim.get("state")) for claim in claims})
    buckets = sorted({str(finding.get("bucket")) for finding in findings if finding.get("bucket")})
    dependency = klass in DEPENDENCY_CLASSES
    if klass in NEGATIVE_CLASSES:
        if states:
            detail = f"claim states {', '.join(states)}"
        elif leads:
            detail = f"{len(leads)} lead(s), {len(admitted)} admitted"
        elif hunted:
            detail = "in a hunt unit, no lead and no claim"
        elif row.get("set_aside"):
            detail = "set aside by the issue gate"
        else:
            detail = "no lead and no claim"
        if reported:
            return "false_report", f"a finding on this {klass.replace('_', ' ')} reached the report ({detail})"
        return "correctly_passed", f"not reported; {detail}"
    if dependency:
        components = row.get("components") or []
        versions = sorted({str(component["version"]) for component in components if component.get("version")})
        if not components and not leads:
            return "not_identified", f"no dependency_package row named {row.get('package')} and no advisory lead"
        if components and not versions and not leads:
            return "no_version", f"{len(components)} component row(s) named {row.get('package')} carry no version"
        if not leads:
            wanted = ", ".join(row.get("identifiers") or ()) or "the advisory"
            return "no_advisory", (f"component {row.get('package')} {'/'.join(versions)} identified; "
                                   f"no lead names {wanted}")
    elif not leads and not hunted and not claims:
        span = row.get("span") or {}
        where = f"{row.get('file')}:{span.get('start_line')}-{span.get('end_line')}" if span else str(row.get("file"))
        return "not_observed", f"no scanner lead at {where} and no claim"
    arrived = "reported" if dependency else "confirmed"
    if reported:
        return arrived, f"a matching finding reached the report (claim states {', '.join(states) or 'none'})"
    if any(finding.get("state") == "confirmed" and finding.get("bucket") == "publishable" for finding in findings):
        return arrived, "finding package confirmed and publishable, not in the report"
    if claims:
        state_set = set(states)
        if state_set & PENDING_STATES or set(buckets) & UNDECIDED_BUCKETS:
            return "unverified", (f"claim states {', '.join(states)}; gate buckets {', '.join(buckets) or 'none'}; "
                                  "decision pending or not independently confirmed")
        if state_set & REFUTING_STATES:
            return "refuted", f"claim states {', '.join(states)}"
        return "out_of_scope", f"{len(claims)} claim(s) decided {', '.join(states)} only"
    if set_aside := row.get("set_aside"):
        reasons = Counter(f"{issue['label']}, severity {issue['severity']}" + (
            f", although {issue['critical_type']} is usually critical" if issue["critical_type"] else "")
            for issue in set_aside)
        return "set_aside", "; ".join(f"{count} issue(s) {reason}" for reason, count in sorted(reasons.items()))
    red_cells = [cell for package in packages for cell in package.get("red_cells") or ()]
    rejected = [cell for cell in red_cells
                if cell.get("status") == "invalid" and "schema_error" in (cell.get("gap_classes") or ())]
    if (admitted or hunted or lead_packages) and red_cells and len(rejected) == len(red_cells):
        return "answer_rejected", (f"{len(red_cells)} red cell(s) over {len(packages)} package(s) all ended invalid with "
                                   f"schema_error gaps ({', '.join(sorted({cell['role'] for cell in red_cells}))}); "
                                   "the analyst answer was rejected on shape, no claim was proposed")
    if admitted or hunted or lead_packages:
        return "no_claim", (f"{len(admitted)} admitted lead(s) (effective severity {_severity_list(admitted, 'effective_severity')}); "
                            f"packages via lead {lead_packages}, via unit {len(packages) - lead_packages}; no claim proposed")
    exclusions = Counter(str(lead.get("exclusion") or "none") for lead in leads)
    return "not_admitted", (f"{len(leads)} lead(s), none admitted: exclusion "
                            + ", ".join(f"{name} x{count}" for name, count in sorted(exclusions.items()))
                            + f"; reported severity {_severity_list(leads, 'reported_severity')}; "
                            f"effective severity {_severity_list(leads, 'effective_severity')}")


def _ratio(numerator: int, denominator: int) -> float | None:
    return round(numerator / denominator, 4) if denominator else None


def _severity_handling(members: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Planted severity against the effective severity the review admitted on and the one it published."""
    items = []
    flagged = 0
    for row in members:
        planted = row.get("real_severity")
        if not planted:
            continue
        admitted = [lead for lead in row["leads"] if lead.get("admission") == "admitted"]
        basis = admitted or list(row["leads"])
        effective = _most_severe(lead.get("effective_severity") for lead in basis)
        published = _most_severe(finding.get("technical_severity") for finding in row["finding_packages"])
        below = bool(planted in HIGH_SEVERITIES and effective is not None
                     and SEVERITY_RANK[effective] > SEVERITY_RANK[planted])
        flagged += below
        items.append({"id": row["id"], "planted": planted, "admitted_effective": effective,
                      "admitted_basis": "admitted_leads" if admitted else ("all_leads" if basis else "no_lead"),
                      "published_technical": published, "planted_high_admitted_below": below})
    return {"keyed": bool(items), "planted_high_admitted_below": flagged, "items": items}


def _covered(row: Mapping[str, Any]) -> bool:
    """Whether the review looked at the item. One that was only rated and set aside was not examined: it counts when
    a package, a hunt or a claim existed for it."""
    if row["stage"] == "set_aside":
        return bool(row["packages"] or any(issue["package_id"] for issue in row["set_aside"]))
    return row["stage"] in COVERED_STAGES


def axis_metrics(rows: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Per axis (in vocabulary order, ``unassigned`` last, axes without items omitted): planted true positives,
    confirmed, recall, coverage, negatives, correctly passed, false reports, precision, stage counts, the
    low-confidence mark (fewer than ``LOW_CONFIDENCE_PLANTED`` planted) and the severity-handling rows."""
    members_by_axis: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for row in rows:
        members_by_axis[str(row.get("axis") or UNASSIGNED_AXIS)].append(row)
    result = []
    for axis in (*AXIS_IDS, UNASSIGNED_AXIS):
        members = members_by_axis.get(axis)
        if not members:
            continue
        positives = [row for row in members if row["class"] in POSITIVE_CLASSES]
        negatives = [row for row in members if row["class"] in NEGATIVE_CLASSES]
        confirmed = sum(1 for row in positives if row["stage"] in CONFIRMED_STAGES)
        covered = sum(1 for row in positives if _covered(row))
        false_reports = sum(1 for row in negatives if row["stage"] == "false_report")
        result.append({"axis": axis, "label": AXIS_LABEL.get(axis, "Unassigned"), "key": AXIS_KEY.get(axis, "-"),
                       "planted": len(positives), "confirmed": confirmed, "recall": _ratio(confirmed, len(positives)),
                       "covered": covered, "coverage": _ratio(covered, len(positives)),
                       "negatives": len(negatives), "correctly_passed": len(negatives) - false_reports,
                       "false_reports": false_reports, "precision": _ratio(confirmed, confirmed + false_reports),
                       "stages": dict(sorted(Counter(str(row["stage"]) for row in members).items())),
                       "low_confidence": len(positives) < LOW_CONFIDENCE_PLANTED,
                       "severity": _severity_handling(members)})
    return result


def _observed_disposition(leads: Sequence[Mapping[str, Any]], packages: Mapping[str, Any],
                          claims: Sequence[Mapping[str, Any]], findings: Sequence[Mapping[str, Any]], reported: bool,
                          set_aside: Sequence[Mapping[str, Any]] = ()) -> str:
    if reported:
        return "reported"
    if any(row.get("bucket") == "verification_backlog" for row in findings):
        return "verification_backlog"
    if any(row.get("bucket") == "withheld" for row in findings):
        return "withheld"
    if findings:
        return "finding_not_reported"
    if claims:
        return "claimed_not_published"
    if set_aside:
        return "set_aside_by_issue_gate"
    if any(row["via"] == "lead" for row in packages.values()):
        return "packaged"
    if any(row["admission"] == "admitted" for row in leads):
        return "admitted_not_packaged"
    if leads:
        return "lead_not_admitted"
    if any(row["via"] == "unit" for row in packages.values()):
        return "in_hunt_unit_only"
    return "not_observed"


def _outcome(item: _Planted, observed: str, reported: bool, report_available: bool,
             claims: Sequence[Mapping[str, Any]]) -> tuple[str, str]:
    if not report_available:
        return "not_evaluable", "the run published no final report"
    if item.expected == "reported":
        return ("hit", "a matching finding reached the report") if reported else ("miss", f"observed {observed}")
    if item.expected == "reported-as-fixed":
        return ("miss", "a fixed item was reported as a finding") if reported else ("hit", f"not reported ({observed})")
    if item.expected == "squelched":
        if reported:
            return "miss", "a planted false positive reached the report"
        refuted = [row for row in claims if row.get("state") in ("contradicted", "not_reachable",
                                                                  "not_exploitable_in_observed_configuration")]
        return "hit", (f"refuted by {len(refuted)} claim(s)" if refuted else f"not reported ({observed})")
    return "not_evaluable", f"unknown expected_disposition {item.expected!r}"


def _metrics(
    rows: Sequence[Mapping[str, Any]],
    reported_claims: set[str],
    report_available: bool,
    claim_cwes: Mapping[str, str | None] | None = None,
) -> dict[str, Any]:
    by_class: dict[str, dict[str, Any]] = {}
    for klass in PLANTED_CLASSES:
        members = [row for row in rows if row["class"] == klass]
        hits = sum(1 for row in members if row["outcome"] == "hit")
        misses = sum(1 for row in members if row["outcome"] == "miss")
        total = len(members)
        evaluable = report_available and total > 0
        by_class[klass] = {"planted": total, "hit": hits, "miss": misses,
                           "not_evaluable": total - hits - misses,
                           "recall": round(hits / total, 4) if evaluable and klass.startswith("true_positive") else None,
                           "squelch_rate": round(hits / total, 4) if evaluable and klass == "false_positive" else None,
                           "fixed_rate": round(hits / total, 4) if evaluable and klass.startswith("fixed") else None}
    true_claims: set[str] = set()
    planted_claims: set[str] = set()
    for row in rows:
        is_dep = str(row["class"]) in DEPENDENCY_CLASSES
        row_cwe = row.get("cwe")
        ids = {
            claim["claim_id"]
            for claim in row["claims"]
            if is_dep or claim_cwes is None or cwes_compatible(row_cwe, claim_cwes.get(claim["claim_id"]))
        }
        planted_claims |= ids
        if row["class"].startswith("true_positive"):
            true_claims |= ids
    reported_total = len(reported_claims)
    matched_true = len(reported_claims & true_claims)
    matched_other = len(reported_claims & (planted_claims - true_claims))
    return {"by_class": by_class, "report_available": report_available,
            "reported_findings": reported_total,
            "reported_findings_matching_planted_true_positives": matched_true,
            "reported_findings_matching_planted_fixed_or_false_positive": matched_other,
            "reported_findings_unmatched": reported_total - matched_true - matched_other,
            "precision": round(matched_true / reported_total, 4) if report_available and reported_total else None,
            "recall": (round(sum(c["hit"] for k, c in by_class.items() if k.startswith("true_positive"))
                             / sum(c["planted"] for k, c in by_class.items() if k.startswith("true_positive")), 4)
                       if report_available and sum(c["planted"] for k, c in by_class.items() if k.startswith("true_positive"))
                       else None)}


def _complexity(run: RunData, expected: Any) -> dict[str, Any] | None:
    if not isinstance(expected, Mapping):
        return None
    path, function = _string(expected.get("file")), _string(expected.get("function"))
    document = run.priority_document()
    result: dict[str, Any] = {"file": path, "function": function, "expected_cyclomatic": expected.get("cyclomatic"),
                              "expected_top_rank": expected.get("expected_top_rank"),
                              "observed_cyclomatic": None, "function_rank": None, "file_rank": None,
                              "ranked_functions": 0, "ranked_files": 0, "share_above_threshold_positive": None,
                              "available": document is not None, "top_rank": None}
    if document is None:
        return result
    functions = [row for row in document.get("functions", ()) if isinstance(row, Mapping)]
    files = [row for row in document.get("files", ()) if isinstance(row, Mapping)]
    result["ranked_functions"], result["ranked_files"] = len(functions), len(files)
    for position, row in enumerate(sorted(functions, key=lambda r: (int(r.get("rank") or 10 ** 9), str(r.get("name")))), 1):
        name = row.get("name") or str(row.get("function_id") or "").split("#", 1)[-1].split("@", 1)[0]
        if row.get("path") == path and name == function:
            features = row.get("features") if isinstance(row.get("features"), Mapping) else {}
            result["observed_cyclomatic"] = features.get("cyclomatic", row.get("cyclomatic"))
            result["function_rank"] = int(row.get("rank") or position)
            break
    for position, row in enumerate(sorted(files, key=lambda r: (int(r.get("rank") or 10 ** 9), str(r.get("path")))), 1):
        if row.get("path") == path:
            result["file_rank"] = int(row.get("rank") or position)
            share = row.get("share_above_threshold")
            if isinstance(share, Mapping):
                result["share_above_threshold_positive"] = any((value or 0) > 0 for value in share.values())
            elif isinstance(share, (int, float)):
                result["share_above_threshold_positive"] = share > 0
            break
    if result["function_rank"] is not None:
        result["top_rank"] = result["function_rank"] == 1
    elif result["file_rank"] is not None:
        result["top_rank"] = result["file_rank"] == 1
    if result["observed_cyclomatic"] is None and path and function:
        facts = run.syntax_facts()
        files_facts = (facts or {}).get("files") if isinstance((facts or {}).get("files"), Mapping) else {}
        record = files_facts.get(path) if isinstance(files_facts, Mapping) else None
        for unit in (record or {}).get("units", ()) if isinstance(record, Mapping) else ():
            if isinstance(unit, Mapping) and unit.get("name") == function:
                result["observed_cyclomatic"] = unit.get("cyclomatic")
    return result


# -- document ------------------------------------------------------------------------------------------


def load_answer_key(path: Path) -> dict[str, Any]:
    """The user-supplied answer key; only its schema id and the planted list are required."""
    try:
        document = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SmokeScoreError(f"answer key {path} is unreadable: {exc}") from exc
    if not isinstance(document, Mapping) or document.get("schema") != KEY_SCHEMA:
        raise SmokeScoreError(f"answer key {path} is not {KEY_SCHEMA}")
    if not isinstance(document.get("planted"), list):
        raise SmokeScoreError(f"answer key {path} has no planted list")
    return dict(document)


def score_run(run_dir: Path, answer_key: Mapping[str, Any] | None = None, *, key_path: Path | None = None) -> dict[str, Any]:
    run_dir = Path(run_dir)
    if not (run_dir / "data").is_dir() and not (run_dir / "jobs").is_dir() and not (run_dir / "run.json").is_file():
        raise SmokeScoreError(f"{run_dir} has no data/ or jobs/ directory; it is not a run")
    run = RunData(run_dir)
    jobs = job_table(run)
    checks = [check_units(run), check_facets(run), check_scope(run), check_dataflow_eligibility(run),
              check_scorecard(run), check_jobs(run, jobs)]
    keyed = keyed_scoring(run, answer_key) if answer_key is not None else None
    key_record = None
    if answer_key is not None:
        key_record = {"schema": KEY_SCHEMA, "sha256": hashlib.sha256(_canonical(answer_key)).hexdigest(),
                      "language": _string(answer_key.get("language")), "tag": _string(answer_key.get("tag")),
                      "commit": _string(answer_key.get("commit")), "planted": len(answer_key.get("planted", ())),
                      "version": _string(answer_key.get("version")),
                      "chains": len(answer_key["chains"]) if isinstance(answer_key.get("chains"), list) else 0,
                      "path": str(key_path) if key_path is not None else None}
    club_summary = run.independent_club_summary(keyed=keyed)
    document: dict[str, Any] = {
        "schema": SCHEMA, "run_id": run.run_id,
        "authority": "a measurement of the run's published records; never evidence about the target",
        "answer_key": key_record,
        "structural_checks": checks,
        "check_counts": dict(Counter(check["status"] for check in checks)),
        "jobs": jobs, "model_calls": model_calls(run), "keyed": keyed,
        "evidence_paths": sorted(run.evidence), "gaps": sorted(run.gaps),
    }
    if _schema_allows_root_property("independent_review_club"):
        document["independent_review_club"] = club_summary
    validate_document(document)
    return document


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")



def _claim_proposal_packages(claim: Mapping[str, Any], merge: Mapping[str, Any] | None) -> list[str]:
    claim_id = str(claim.get("claim_id") or "")
    pkgs: set[str] = set()
    raw_claim_pkgs = claim.get("proposal_packages")
    if isinstance(raw_claim_pkgs, list):
        pkgs.update(str(p) for p in raw_claim_pkgs if _string(p))
    merge_pkgs = (merge or {}).get("proposal_packages")
    if isinstance(merge_pkgs, Mapping) and isinstance(merge_pkgs.get(claim_id), list):
        pkgs.update(str(p) for p in merge_pkgs[claim_id] if _string(p))
    for sub in claim.get("origin_submissions", ()) if isinstance(claim.get("origin_submissions"), list) else ():
        if isinstance(sub, Mapping) and _string(sub.get("package_id")):
            pkgs.add(str(sub["package_id"]))
    if _string(claim.get("package_id")):
        pkgs.add(str(claim["package_id"]))
    return sorted(pkgs)


def _claim_origin_lanes(
    claim: Mapping[str, Any],
    merge: Mapping[str, Any] | None,
    package_lanes: Mapping[str, str],
    proposal_pkgs: Sequence[str],
) -> list[str]:
    claim_id = str(claim.get("claim_id") or "")
    lanes: set[str] = set()
    raw_lanes = claim.get("origin_lanes")
    if isinstance(raw_lanes, list):
        lanes.update(str(ln) for ln in raw_lanes if _string(ln))
    merge_lanes = (merge or {}).get("origin_lanes")
    if isinstance(merge_lanes, Mapping) and isinstance(merge_lanes.get(claim_id), list):
        lanes.update(str(ln) for ln in merge_lanes[claim_id] if _string(ln))
    for sub in claim.get("origin_submissions", ()) if isinstance(claim.get("origin_submissions"), list) else ():
        if isinstance(sub, Mapping) and _string(sub.get("lane")):
            lanes.add(str(sub["lane"]))
    dup_proposals = (merge or {}).get("duplicate_proposals")
    if isinstance(dup_proposals, Mapping) and isinstance(dup_proposals.get(claim_id), Mapping):
        for ln, cnt in dup_proposals[claim_id].items():
            if _string(ln) and isinstance(cnt, int) and cnt > 0:
                lanes.add(str(ln))
    for pid in proposal_pkgs:
        if pid in package_lanes:
            lanes.add(package_lanes[pid])
        elif pid.startswith("hunt"):
            lanes.add("hunt")
        elif pid.startswith("finding_lead"):
            lanes.add("lead")
        elif pid.startswith(("independent_club", "club_")):
            lanes.add("independent_review_club")
    if not lanes and _string(claim.get("lane")):
        lanes.add(str(claim["lane"]))
    return sorted(lanes)


def _confirmed_claim_ids_for_row(
    row: Mapping[str, Any],
    reported_claims: set[str],
    report_available: bool,
) -> set[str]:
    row_claims = [c for c in row.get("claims", ()) if isinstance(c, Mapping) and _string(c.get("claim_id"))]
    row_claim_ids = {str(c["claim_id"]) for c in row_claims}
    confirmed: set[str] = set()
    if report_available:
        confirmed |= row_claim_ids & reported_claims
    for c in row_claims:
        if (
            c.get("state") == "confirmed"
            and "independent_review_club" in (c.get("origin_lanes") or ())
            and str(c["claim_id"]) in row_claim_ids
        ):
            confirmed.add(str(c["claim_id"]))
    for fp in row.get("finding_packages", ()) if isinstance(row.get("finding_packages"), list) else ():
        if (
            isinstance(fp, Mapping)
            and fp.get("state") == "confirmed"
            and fp.get("bucket") == "publishable"
            and str(fp.get("claim_id") or "") in row_claim_ids
        ):
            confirmed.add(str(fp["claim_id"]))
    if not confirmed and (row.get("stage") in CONFIRMED_STAGES or row.get("stage") == "false_report"):
        confirmed |= {str(c["claim_id"]) for c in row_claims if c.get("state") == "confirmed"}
    return confirmed


def _coerce_blue_cell(raw: Mapping[str, Any]) -> CellRecord | None:
    if raw.get("role") != Role.BLUE_TEAM_REFUTER.value:
        return None
    cell_id = _string(raw.get("cell_id"))
    claim_id = _string(raw.get("claim_id"))
    if not cell_id or not claim_id:
        return None
    lane_raw = _string(raw.get("lane"))
    lane = Lane(lane_raw) if lane_raw in {item.value for item in Lane} else Lane.LEAD
    status_raw = _string(raw.get("status"))
    status = CellStatus(status_raw) if status_raw in {item.value for item in CellStatus} else CellStatus.FAILED
    attempts = int(raw["attempts"]) if isinstance(raw.get("attempts"), int) and raw["attempts"] >= 0 else 1
    gaps = tuple(str(g) for g in (raw.get("gap_ids") or ()) if _string(g))
    return CellRecord(
        cell_id=cell_id,
        lane=lane,
        package_id=_string(raw.get("package_id")) or "pkg",
        role=Role.BLUE_TEAM_REFUTER,
        persona=_string(raw.get("persona")) or "blue",
        stack_profile=_string(raw.get("stack_profile")) or "default",
        task=_string(raw.get("task")) or "refute",
        claim_id=claim_id,
        status=status,
        attempts=attempts,
        gap_ids=gaps,
        receipt_sha256=_string(raw.get("receipt_sha256")),
    )


def _coerce_blue_relation(raw: Mapping[str, Any], claim_id: str, index: int) -> tuple[EvidenceRelation | None, str | None]:
    kind_raw = _string(raw.get("kind")) or RelationKind.SUPPORTS.value
    if kind_raw in {"weakens", "mitigates"}:
        kind = RelationKind.CONTRADICTS
    elif kind_raw in {item.value for item in RelationKind}:
        kind = RelationKind(kind_raw)
    else:
        return None, None
    pred_raw = _string(raw.get("predicate")) or Predicate.AFFECTED_CONSTRUCT.value
    predicate = Predicate(pred_raw) if pred_raw in {item.value for item in Predicate} else Predicate.AFFECTED_CONSTRUCT
    adm_raw = _string(raw.get("admissibility")) or Admissibility.DIRECT.value
    admissibility = Admissibility(adm_raw) if adm_raw in {item.value for item in Admissibility} else Admissibility.DIRECT
    cell_id = _string(raw.get("producing_cell_id")) or _string(raw.get("origin_cell_id"))
    synthetic_blue_cell_id: str | None = None
    if raw.get("role") == Role.BLUE_TEAM_REFUTER.value or (cell_id and "blue" in cell_id.lower()):
        synthetic_blue_cell_id = cell_id or f"synthetic-blue-{claim_id}-{index}"
        cell_id = synthetic_blue_cell_id
    rel = EvidenceRelation(
        relation_id=_string(raw.get("relation_id")) or f"rel-{claim_id}-{index}",
        claim_id=_string(raw.get("claim_id")) or claim_id,
        predicate=predicate,
        kind=kind,
        entity_id=_string(raw.get("entity_id")) or "ent:span",
        entity_kind=_string(raw.get("entity_kind")) or "span",
        admissibility=admissibility,
        shard_id=_string(raw.get("shard_id")) or "shard",
        content_sha256=_string(raw.get("content_sha256")) or ("0" * 64),
        locator=_string(raw.get("locator")) or "",
        complete=bool(raw.get("complete", True)),
        producing_cell_id=cell_id or "cell",
        retrieval_receipt_sha256=_string(raw.get("retrieval_receipt_sha256")) or ("0" * 64),
        reason=_string(raw.get("reason")),
        provenance=raw.get("provenance") if isinstance(raw.get("provenance"), Mapping) else None,
    )
    return rel, synthetic_blue_cell_id


def _blue_claim_summaries(
    *,
    run: RunData,
    projection: Mapping[str, Any] | None,
    claims: Sequence[Mapping[str, Any]],
    relations: Mapping[str, Any],
    claim_origin_lanes_by_id: Mapping[str, Sequence[str]],
    claim_proposal_packages_by_id: Mapping[str, Sequence[str]],
) -> tuple[bool, str, dict[str, dict[str, Any]]]:
    blue_doc = run.blue_adjudication_summary()
    if isinstance(blue_doc, Mapping) and isinstance(blue_doc.get("claims"), list):
        by_id: dict[str, dict[str, Any]] = {}
        for entry in blue_doc["claims"]:
            if not isinstance(entry, Mapping) or not _string(entry.get("claim_id")):
                continue
            cid = str(entry["claim_id"])
            if entry.get("final_state") == "duplicate":
                continue
            exposed = bool(entry.get("exposed_to_blue"))
            challenged = bool(entry.get("direct_challenge", entry.get("blue_challenged", False)))
            decisive = bool(entry.get("decisive_refutation", entry.get("decisively_refuted", False)))
            unresolved = bool(entry.get("unresolved_challenge", False))
            by_id[cid] = {
                "claim_id": cid,
                "exposed_to_blue": exposed,
                "direct_challenge": challenged,
                "decisive_refutation": decisive,
                "unresolved_challenge": unresolved,
                "final_state": str(entry.get("final_state") or ""),
                "classification": str(entry.get("classification") or ""),
            }
        return True, "blue_adjudication_summary", by_id

    if projection is None:
        return False, "unavailable", {}

    adj_doc = run.adjudications_document()
    adj_by_claim: dict[str, tuple[str, str | None]] = {}
    if isinstance(adj_doc, Mapping) and isinstance(adj_doc.get("adjudications"), list):
        for item in adj_doc["adjudications"]:
            if isinstance(item, Mapping) and _string(item.get("claim_id")) and _string(item.get("state")):
                adj_by_claim[str(item["claim_id"])] = (
                    str(item["state"]),
                    _string(item.get("deciding_row")),
                )

    blue_cells_by_key: dict[tuple[str, str], CellRecord] = {}
    raw_cells = projection.get("cells")
    if isinstance(raw_cells, Mapping):
        for cell_list in raw_cells.values():
            if not isinstance(cell_list, list):
                continue
            for raw_cell in cell_list:
                if isinstance(raw_cell, Mapping):
                    parsed = _coerce_blue_cell(raw_cell)
                    if parsed is not None:
                        blue_cells_by_key[(parsed.cell_id, parsed.claim_id)] = parsed
    if not blue_cells_by_key:
        for raw_cell in run.blue_cells_from_ledgers():
            parsed = _coerce_blue_cell(raw_cell)
            if parsed is not None:
                blue_cells_by_key[(parsed.cell_id, parsed.claim_id)] = parsed
    has_explicit_blue_cells = bool(blue_cells_by_key)

    by_id = {}
    for claim in claims:
        cid = _string(claim.get("claim_id"))
        if not cid:
            continue
        final_state, deciding_row = adj_by_claim.get(cid, (str(claim.get("state") or "proposed"), None))
        if final_state == "duplicate" or claim.get("state") == "duplicate":
            continue
        raw_rels = relations.get(cid, ()) if isinstance(relations.get(cid), list) else ()
        coerced_rels: list[EvidenceRelation] = []
        claim_blue_cells: dict[str, CellRecord] = {
            cell.cell_id: cell for (_cell_id, c_claim_id), cell in blue_cells_by_key.items() if c_claim_id == cid
        }
        for idx, raw_rel in enumerate(raw_rels):
            if not isinstance(raw_rel, Mapping):
                continue
            rel, synth_cell_id = _coerce_blue_relation(raw_rel, cid, idx)
            if rel is None:
                continue
            coerced_rels.append(rel)
            if not has_explicit_blue_cells and synth_cell_id and synth_cell_id not in claim_blue_cells:
                claim_blue_cells[synth_cell_id] = CellRecord(
                    cell_id=synth_cell_id,
                    lane=Lane.LEAD,
                    package_id="pkg",
                    role=Role.BLUE_TEAM_REFUTER,
                    persona="blue",
                    stack_profile="default",
                    task="refute",
                    claim_id=cid,
                    status=CellStatus.SUCCEEDED,
                    attempts=1,
                    gap_ids=(),
                    receipt_sha256=None,
                )
        if not has_explicit_blue_cells and claim.get("exposed_to_blue") is True and not claim_blue_cells:
            synth_id = f"synthetic-blue-{cid}"
            claim_blue_cells[synth_id] = CellRecord(
                cell_id=synth_id,
                lane=Lane.LEAD,
                package_id="pkg",
                role=Role.BLUE_TEAM_REFUTER,
                persona="blue",
                stack_profile="default",
                task="refute",
                claim_id=cid,
                status=CellStatus.SUCCEEDED,
                attempts=1,
                gap_ids=(),
                receipt_sha256=None,
            )
        summary = classify_blue_claim(
            claim_id=cid,
            final_state=final_state,
            deciding_row=deciding_row,
            origin_lanes=claim_origin_lanes_by_id.get(cid, ()),
            proposal_packages=claim_proposal_packages_by_id.get(cid, ()),
            blue_cells=tuple(claim_blue_cells.values()),
            relations=tuple(coerced_rels),
        )
        by_id[cid] = summary.to_json()
    return False, "claim_projection", by_id



def _team_grades(
    *,
    run: RunData,
    rows: Sequence[Mapping[str, Any]],
    sources: Mapping[str, Mapping[str, Any]],
    assembly: Mapping[str, Any] | None,
    projection: Mapping[str, Any] | None,
    claims: Sequence[Mapping[str, Any]],
    relations: Mapping[str, Any],
    claim_origin_lanes_by_id: Mapping[str, Sequence[str]],
    claim_proposal_packages_by_id: Mapping[str, Sequence[str]],
    reported_claims: set[str],
    report_available: bool,
) -> dict[str, Any]:
    sast_doc = run.sast_alert_accounting()
    sast_present = isinstance(sast_doc, Mapping)
    if sast_present:
        assert sast_doc is not None
        counts_src = sast_doc.get("counts") if isinstance(sast_doc.get("counts"), Mapping) else sast_doc
        eligible_total = int(
            counts_src.get("eligible_total", counts_src.get("eligible_alerts_total", len(sast_doc.get("alerts", ()))))
        )
        unaccounted_total = int(counts_src.get("unaccounted_total", counts_src.get("unaccounted_alerts_total", 0)))
        incomplete_total = int(counts_src.get("incomplete_total", counts_src.get("incomplete_alerts_total", 0)))
        set_aside_total = int(counts_src.get("set_aside_total", 0))
        excluded_total = int(
            counts_src.get("excluded_out_of_scope_total", len(sast_doc.get("excluded_out_of_scope", ())))
        )
        accounted_total = int(counts_src.get("accounted_alerts_total", max(0, eligible_total - unaccounted_total)))
        accounting_complete = bool(
            sast_doc.get(
                "all_eligible_complete",
                counts_src.get("accounting_complete", unaccounted_total == 0 and incomplete_total == 0),
            )
        )
        raw_disp = (
            sast_doc.get("by_disposition")
            if isinstance(sast_doc.get("by_disposition"), Mapping)
            else counts_src.get("by_disposition")
        )
        by_disposition: dict[str, int] | None = (
            {str(k): int(v) for k, v in sorted(raw_disp.items())} if isinstance(raw_disp, Mapping) else {}
        )
        sast_reason: str | None = None
    else:
        eligible_total = None
        accounted_total = None
        unaccounted_total = None
        incomplete_total = None
        set_aside_total = None
        excluded_total = None
        accounting_complete = None
        by_disposition = None
        sast_reason = "sast_alert_accounting_not_published"

    tp_code_with_sast = [r for r in rows if r["class"] == "true_positive_code" and len(r["leads"]) > 0]
    true_defect_items_with_sast_lead = len(tp_code_with_sast)
    true_defects_retained_to_claim = sum(
        1 for r in tp_code_with_sast if any("lead" in (c.get("origin_lanes") or ()) for c in r["claims"])
    )
    true_defects_retained_to_report = sum(
        1
        for r in tp_code_with_sast
        if r["stage"] in CONFIRMED_STAGES
        and any(
            "lead" in (c.get("origin_lanes") or ())
            for c in r["claims"]
            if c["claim_id"] in _confirmed_claim_ids_for_row(r, reported_claims, report_available)
        )
    )
    true_defect_retention_rate = _ratio(true_defects_retained_to_report, true_defect_items_with_sast_lead)
    true_defect_retention_reason = (
        "zero_sast_observed_true_defects" if true_defect_items_with_sast_lead == 0 else None
    )

    neg_code_with_sast = [r for r in rows if r["class"] in {"fixed_code", "false_positive"} and len(r["leads"]) > 0]
    negative_items_with_sast_lead = len(neg_code_with_sast)
    false_leads_reported_via_lead = sum(
        1
        for r in neg_code_with_sast
        if r["stage"] == "false_report"
        and any(
            "lead" in (c.get("origin_lanes") or ())
            for c in r["claims"]
            if c["claim_id"] in _confirmed_claim_ids_for_row(r, reported_claims, report_available)
        )
    )
    false_leads_filtered_before_report = negative_items_with_sast_lead - false_leads_reported_via_lead
    false_lead_filtering_rate = _ratio(false_leads_filtered_before_report, negative_items_with_sast_lead)
    false_lead_filtering_reason = (
        "zero_sast_observed_negative_items" if negative_items_with_sast_lead == 0 else None
    )

    sast_triage = {
        "artifact_present": sast_present,
        "eligible_alerts_total": eligible_total,
        "accounted_alerts_total": accounted_total,
        "unaccounted_alerts_total": unaccounted_total,
        "incomplete_alerts_total": incomplete_total,
        "set_aside_alerts_total": set_aside_total,
        "excluded_out_of_scope_total": excluded_total,
        "accounting_complete": accounting_complete,
        "by_disposition": by_disposition,
        "reason": sast_reason,
        "true_defect_items_with_sast_lead": true_defect_items_with_sast_lead,
        "true_defects_retained_to_claim": true_defects_retained_to_claim,
        "true_defects_retained_to_report": true_defects_retained_to_report,
        "true_defect_retention_rate": true_defect_retention_rate,
        "true_defect_retention_reason": true_defect_retention_reason,
        "negative_items_with_sast_lead": negative_items_with_sast_lead,
        "false_leads_filtered_before_report": false_leads_filtered_before_report,
        "false_lead_filtering_rate": false_lead_filtering_rate,
        "false_lead_filtering_reason": false_lead_filtering_reason,
    }

    hunt_doc = run.hunt_scope_accounting()
    hunt_present = isinstance(hunt_doc, Mapping)
    valid_cohorts = {
        "independent_scanner_blind",
        "scanner_assisted_diagnostic",
        "legacy_scanner_assisted",
        "unknown",
    }
    if hunt_present:
        assert hunt_doc is not None
        raw_cohort = str(hunt_doc.get("cohort") or "unknown")
        cohort = raw_cohort if raw_cohort in valid_cohorts else "unknown"
        scanner_blind: bool | None = (
            bool(hunt_doc["scanner_blind"]) if isinstance(hunt_doc.get("scanner_blind"), bool) else None
        )
        leaked_fields = sorted({str(f) for f in (hunt_doc.get("leaked_scanner_fields") or ()) if _string(f)})
        configured_units = [str(u) for u in (hunt_doc.get("configured_unit_keys") or ()) if _string(u)]
        assigned_units = [str(u) for u in (hunt_doc.get("assigned_unit_keys") or ()) if _string(u)]
        completed_units = [str(u) for u in (hunt_doc.get("completed_unit_keys") or ()) if _string(u)]
        incomplete_units = list(hunt_doc.get("incomplete_units") or ())
        configured_units_count: int | None = len(configured_units)
        assigned_units_count: int | None = len(assigned_units)
        completed_units_count: int | None = len(completed_units)
        incomplete_units_count: int | None = len(incomplete_units)
        scope_complete: bool | None = bool(
            hunt_doc.get("scope_complete", not incomplete_units and set(assigned_units) <= set(completed_units))
        )
        hunt_reason: str | None = None
    else:
        hunt_pkgs = [p for p in (assembly or {}).get("packages", ()) if p.get("lane") == "hunt"]
        if any(p.get("lead_ids") for p in hunt_pkgs):
            cohort = "legacy_scanner_assisted"
            scanner_blind = False
        else:
            cohort = "unknown"
            scanner_blind = None
        leaked_fields = []
        assigned_units = [
            str(u["unit_key"])
            for u in (assembly or {}).get("units", ())
            if isinstance(u, Mapping) and u.get("hunted") and _string(u.get("unit_key"))
        ]
        configured_units_count = None
        assigned_units_count = len(assigned_units) if assembly is not None and assembly["units_recorded"] else None
        completed_units_count = None
        incomplete_units_count = None
        scope_complete = None
        hunt_reason = "hunt_scope_accounting_not_published"

    assigned_unit_set = set(assigned_units)
    hunted_source_ids: set[str] = set()
    for unit in (assembly or {}).get("units", ()):
        if isinstance(unit, Mapping) and (unit.get("hunted") or str(unit.get("unit_key") or "") in assigned_unit_set):
            hunted_source_ids.update(str(sid) for sid in (unit.get("source_ids") or ()) if _string(sid))

    def _in_hunt_scope(row: Mapping[str, Any]) -> bool:
        if any(p.get("lane") == "hunt" for p in row.get("packages", ())):
            return True
        fpath = _string(row.get("file"))
        if not fpath:
            return False
        src_entry = sources.get(fpath)
        if isinstance(src_entry, Mapping) and str(src_entry.get("identity") or "") in hunted_source_ids:
            return True
        return any(fpath == u or fpath.startswith(u.rstrip("/") + "/") for u in assigned_unit_set if u)

    tp_code_rows = [r for r in rows if r["class"] == "true_positive_code"]
    in_assigned_hunt_scope_total = sum(1 for r in tp_code_rows if _in_hunt_scope(r))
    discovered_by_hunt_claim = sum(
        1 for r in tp_code_rows if any("hunt" in (c.get("origin_lanes") or ()) for c in r["claims"])
    )

    confirmed_by_hunt = 0
    unique_to_hunt = 0
    overlap_with_lead = 0
    unique_to_lead = 0
    for r in tp_code_rows:
        if r["stage"] not in CONFIRMED_STAGES:
            continue
        conf_ids = _confirmed_claim_ids_for_row(r, reported_claims, report_available)
        conf_lanes: set[str] = set()
        for c in r["claims"]:
            if c["claim_id"] in conf_ids:
                conf_lanes.update(str(ln) for ln in (c.get("origin_lanes") or ()) if _string(ln))
        has_hunt = "hunt" in conf_lanes
        has_lead = "lead" in conf_lanes
        if has_hunt:
            confirmed_by_hunt += 1
        if has_hunt and has_lead:
            overlap_with_lead += 1
        elif has_hunt:
            unique_to_hunt += 1
        elif has_lead:
            unique_to_lead += 1

    scoped_recall = _ratio(confirmed_by_hunt, in_assigned_hunt_scope_total)
    scoped_recall_reason = "zero_positive_items_in_hunt_scope" if in_assigned_hunt_scope_total == 0 else None

    independent_review = {
        "artifact_present": hunt_present,
        "cohort": cohort,
        "scanner_blind": scanner_blind,
        "leaked_scanner_fields": leaked_fields,
        "configured_units_count": configured_units_count,
        "assigned_units_count": assigned_units_count,
        "completed_units_count": completed_units_count,
        "incomplete_units_count": incomplete_units_count,
        "scope_complete": scope_complete,
        "reason": hunt_reason,
        "in_assigned_hunt_scope_total": in_assigned_hunt_scope_total,
        "discovered_by_hunt_claim": discovered_by_hunt_claim,
        "confirmed_by_hunt": confirmed_by_hunt,
        "unique_to_hunt": unique_to_hunt,
        "overlap_with_lead": overlap_with_lead,
        "unique_to_lead": unique_to_lead,
        "scoped_recall": scoped_recall,
        "scoped_recall_reason": scoped_recall_reason,
    }

    blue_present, blue_basis, claim_summaries = _blue_claim_summaries(
        run=run,
        projection=projection,
        claims=claims,
        relations=relations,
        claim_origin_lanes_by_id=claim_origin_lanes_by_id,
        claim_proposal_packages_by_id=claim_proposal_packages_by_id,
    )
    blue_reason = "claim_projection_not_published" if blue_basis == "unavailable" else None

    positive_claim_ids: set[str] = set()
    negative_claim_ids: set[str] = set()
    published_false_claim_ids: set[str] = set()
    negative_items_without_claims = 0
    for r in rows:
        r_claim_ids = {str(c["claim_id"]) for c in r["claims"] if c.get("state") != "duplicate"}
        if r["class"] in POSITIVE_CLASSES:
            positive_claim_ids |= r_claim_ids
        elif r["class"] in NEGATIVE_CLASSES:
            if not r_claim_ids:
                negative_items_without_claims += 1
            negative_claim_ids |= r_claim_ids
            if r["stage"] == "false_report":
                published_false_claim_ids |= _confirmed_claim_ids_for_row(r, reported_claims, report_available)

    ambiguous_claim_ids = positive_claim_ids & negative_claim_ids
    false_claim_ids = (negative_claim_ids - ambiguous_claim_ids) & set(claim_summaries)
    true_claim_ids = (positive_claim_ids - ambiguous_claim_ids) & set(claim_summaries)

    exposed_false = [claim_summaries[cid] for cid in sorted(false_claim_ids) if claim_summaries[cid]["exposed_to_blue"]]
    not_referred_false_claims = sum(1 for cid in false_claim_ids if not claim_summaries[cid]["exposed_to_blue"])
    distinct_false_claims_exposed = len(exposed_false)
    explicit_false_claim_challenges = sum(1 for s in exposed_false if s["direct_challenge"])
    decisive_false_claim_refutations = sum(1 for s in exposed_false if s["decisive_refutation"])
    unchallenged_false_claims = sum(1 for s in exposed_false if not s["direct_challenge"])
    false_claims_surviving_to_report = sum(
        1
        for s in exposed_false
        if s["claim_id"] in published_false_claim_ids
        or (not report_available and s["final_state"] == "confirmed" and s["claim_id"] in false_claim_ids)
    )
    passive_non_blue_false_non_reports = sum(
        1
        for s in exposed_false
        if not s["direct_challenge"]
        and s["claim_id"] not in published_false_claim_ids
        and s["final_state"] != "confirmed"
    )
    false_claim_challenge_rate = _ratio(explicit_false_claim_challenges, distinct_false_claims_exposed)
    false_claim_challenge_reason = "zero_false_claims_exposed" if distinct_false_claims_exposed == 0 else None
    decisive_refutation_rate = _ratio(decisive_false_claim_refutations, distinct_false_claims_exposed)
    decisive_refutation_reason = "zero_false_claims_exposed" if distinct_false_claims_exposed == 0 else None

    exposed_true = [claim_summaries[cid] for cid in sorted(true_claim_ids) if claim_summaries[cid]["exposed_to_blue"]]
    not_referred_true_claims = sum(1 for cid in true_claim_ids if not claim_summaries[cid]["exposed_to_blue"])
    distinct_true_claims_exposed = len(exposed_true)
    explicit_true_claim_challenges = sum(1 for s in exposed_true if s["direct_challenge"])
    over_refuted_true_claims = sum(1 for s in exposed_true if s["decisive_refutation"])
    true_claims_retained = distinct_true_claims_exposed - over_refuted_true_claims
    true_claim_retention_rate = _ratio(true_claims_retained, distinct_true_claims_exposed)
    true_claim_retention_reason = "zero_true_claims_exposed" if distinct_true_claims_exposed == 0 else None

    challenged_not_refuted_claims = sum(
        1 for s in claim_summaries.values() if s["direct_challenge"] and not s["decisive_refutation"]
    )
    unresolved_challenges_total = sum(1 for s in claim_summaries.values() if s["unresolved_challenge"])

    blue_adjudication = {
        "artifact_present": blue_present,
        "basis": blue_basis,
        "reason": blue_reason,
        "distinct_claims_total": len(claim_summaries),
        "challenged_not_refuted_claims": challenged_not_refuted_claims,
        "unresolved_challenges_total": unresolved_challenges_total,
        "ambiguous_claims_excluded": len(ambiguous_claim_ids),
        "negative_items_without_claims": negative_items_without_claims,
        "not_referred_false_claims": not_referred_false_claims,
        "distinct_false_claims_exposed": distinct_false_claims_exposed,
        "explicit_false_claim_challenges": explicit_false_claim_challenges,
        "decisive_false_claim_refutations": decisive_false_claim_refutations,
        "unchallenged_false_claims": unchallenged_false_claims,
        "passive_non_blue_false_non_reports": passive_non_blue_false_non_reports,
        "false_claims_surviving_to_report": false_claims_surviving_to_report,
        "false_claim_challenge_rate": false_claim_challenge_rate,
        "false_claim_challenge_reason": false_claim_challenge_reason,
        "decisive_refutation_rate": decisive_refutation_rate,
        "decisive_refutation_reason": decisive_refutation_reason,
        "not_referred_true_claims": not_referred_true_claims,
        "distinct_true_claims_exposed": distinct_true_claims_exposed,
        "explicit_true_claim_challenges": explicit_true_claim_challenges,
        "over_refuted_true_claims": over_refuted_true_claims,
        "true_claims_retained": true_claims_retained,
        "true_claim_retention_rate": true_claim_retention_rate,
        "true_claim_retention_reason": true_claim_retention_reason,
    }

    return {
        "sast_triage": sast_triage,
        "independent_review": independent_review,
        "blue_adjudication": blue_adjudication,
    }



def _extract_score_telemetry(
    score: Mapping[str, Any],
    override: Mapping[str, Any] | None,
) -> tuple[float | None, int | None, float | None]:
    duration_seconds: float | None = None
    total_tokens: int | None = None
    cost_usd: float | None = None

    if isinstance(override, Mapping):
        if isinstance(override.get("duration_seconds"), (int, float)) and not isinstance(override.get("duration_seconds"), bool):
            duration_seconds = float(override["duration_seconds"])
        if isinstance(override.get("total_tokens"), int) and not isinstance(override.get("total_tokens"), bool):
            total_tokens = int(override["total_tokens"])
        elif isinstance(override.get("tokens"), int) and not isinstance(override.get("tokens"), bool):
            total_tokens = int(override["tokens"])
        if isinstance(override.get("cost_usd"), (int, float)) and not isinstance(override.get("cost_usd"), bool):
            cost_usd = float(override["cost_usd"])

    if duration_seconds is None and isinstance(score.get("jobs"), list):
        job_durations = [
            float(j["duration_seconds"])
            for j in score["jobs"]
            if isinstance(j, Mapping)
            and j.get("published")
            and isinstance(j.get("duration_seconds"), (int, float))
            and not isinstance(j.get("duration_seconds"), bool)
        ]
        if job_durations:
            duration_seconds = round(sum(job_durations), 4)

    if total_tokens is None and isinstance(score.get("model_calls"), Mapping):
        mc = score["model_calls"]
        by_job = mc.get("by_job")
        if isinstance(by_job, Mapping) and by_job:
            total_tokens = sum(
                int(row.get("input_tokens") or 0) + int(row.get("output_tokens") or 0)
                for row in by_job.values()
                if isinstance(row, Mapping)
            )

    return duration_seconds, total_tokens, cost_usd


def compare_smoke_scores(
    baseline: Mapping[str, Any],
    candidate: Mapping[str, Any],
    *,
    baseline_telemetry: Mapping[str, Any] | None = None,
    candidate_telemetry: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Compare two keyed ``smoke-score/1`` documents on the same corpus for marginal batch evaluation."""
    base_keyed = baseline.get("keyed")
    cand_keyed = candidate.get("keyed")
    if not isinstance(base_keyed, Mapping) or not isinstance(cand_keyed, Mapping):
        raise SmokeScoreError("compare_smoke_scores requires keyed smoke-score documents")

    base_items = {
        str(row["id"]): row
        for row in (base_keyed.get("items") or ())
        if isinstance(row, Mapping) and _string(row.get("id"))
    }
    cand_items = {
        str(row["id"]): row
        for row in (cand_keyed.get("items") or ())
        if isinstance(row, Mapping) and _string(row.get("id"))
    }
    shared_ids = sorted(set(base_items) & set(cand_items))

    base_key_sha = (
        _string(baseline["answer_key"].get("sha256"))
        if isinstance(baseline.get("answer_key"), Mapping)
        else None
    )
    cand_key_sha = (
        _string(candidate["answer_key"].get("sha256"))
        if isinstance(candidate.get("answer_key"), Mapping)
        else None
    )
    if base_key_sha and cand_key_sha:
        key_matches = base_key_sha == cand_key_sha
    else:
        key_matches = bool(shared_ids) and set(base_items) == set(cand_items)

    def _is_confirmed_positive(row: Mapping[str, Any]) -> bool:
        if row.get("class") not in POSITIVE_CLASSES:
            return False
        stage = row.get("stage")
        if isinstance(stage, str) and stage:
            return stage in CONFIRMED_STAGES
        return row.get("outcome") == "hit"

    def _is_false_report(row: Mapping[str, Any]) -> bool:
        if row.get("class") not in NEGATIVE_CLASSES:
            return False
        return row.get("stage") == "false_report" or bool(row.get("reported"))

    base_confirmed = {iid for iid in shared_ids if _is_confirmed_positive(base_items[iid])}
    cand_confirmed = {iid for iid in shared_ids if _is_confirmed_positive(cand_items[iid])}

    unique_cand = sorted(cand_confirmed - base_confirmed)
    unique_base = sorted(base_confirmed - cand_confirmed)
    overlapping = sorted(base_confirmed & cand_confirmed)
    net_additional = len(cand_confirmed) - len(base_confirmed)

    base_false = {iid for iid in shared_ids if _is_false_report(base_items[iid])}
    cand_false = {iid for iid in shared_ids if _is_false_report(cand_items[iid])}
    false_prevented = sorted(base_false - cand_false)
    false_added = sorted(cand_false - base_false)

    def _challenged_not_refuted(keyed_doc: Mapping[str, Any]) -> int | None:
        tg = keyed_doc.get("team_grades")
        if not isinstance(tg, Mapping):
            return None
        blue = tg.get("blue_adjudication")
        if not isinstance(blue, Mapping):
            return None
        val = blue.get("challenged_not_refuted_claims", blue.get("unresolved_challenges_total"))
        return int(val) if isinstance(val, int) and not isinstance(val, bool) else None

    base_cnr = _challenged_not_refuted(base_keyed)
    cand_cnr = _challenged_not_refuted(cand_keyed)
    unresolved_delta = (cand_cnr - base_cnr) if (base_cnr is not None and cand_cnr is not None) else None

    b_dur, b_tok, b_cost = _extract_score_telemetry(baseline, baseline_telemetry)
    c_dur, c_tok, c_cost = _extract_score_telemetry(candidate, candidate_telemetry)

    delta_dur = round(c_dur - b_dur, 4) if (b_dur is not None and c_dur is not None) else None
    delta_tok = (c_tok - b_tok) if (b_tok is not None and c_tok is not None) else None
    delta_cost = round(c_cost - b_cost, 6) if (b_cost is not None and c_cost is not None) else None

    add_count = len(unique_cand)
    if add_count > 0:
        per_additional: dict[str, Any] | None = {
            "seconds_per_additional_true_defect": round(delta_dur / add_count, 4) if delta_dur is not None else None,
            "tokens_per_additional_true_defect": round(delta_tok / add_count, 4) if delta_tok is not None else None,
            "cost_usd_per_additional_true_defect": round(delta_cost / add_count, 6) if delta_cost is not None else None,
        }
        per_additional_reason: str | None = None
    else:
        per_additional = None
        per_additional_reason = "zero_additional_true_defects"

    return {
        "baseline_run_id": _string(baseline.get("run_id")),
        "candidate_run_id": _string(candidate.get("run_id")),
        "key_matches": key_matches,
        "shared_item_ids_count": len(shared_ids),
        "unique_true_defects_candidate_only": unique_cand,
        "unique_true_defects_baseline_only": unique_base,
        "overlapping_true_defects": overlapping,
        "net_additional_true_defects": net_additional,
        "false_reports_prevented": false_prevented,
        "false_reports_added": false_added,
        "unresolved_challenges_delta": unresolved_delta,
        "delta_duration_seconds": delta_dur,
        "delta_tokens": delta_tok,
        "delta_cost_usd": delta_cost,
        "per_additional_true_finding": per_additional,
        "per_additional_true_finding_reason": per_additional_reason,
    }


def _opt_int(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return int(value)


def _int_map(raw: Any, canonical_keys: Sequence[str] = ()) -> dict[str, int] | None:
    if not isinstance(raw, Mapping):
        return None
    out: dict[str, int] = {key: 0 for key in canonical_keys}
    for k, v in raw.items():
        if isinstance(v, int) and not isinstance(v, bool) and v >= 0:
            out[str(k)] = int(v)
    return dict(sorted(out.items())) if not canonical_keys else {
        **{k: out[k] for k in canonical_keys},
        **{k: out[k] for k in sorted(out) if k not in canonical_keys},
    }


def _extract_club_propositions(vh_doc: Mapping[str, Any] | None) -> list[Mapping[str, Any]]:
    if not isinstance(vh_doc, Mapping):
        return []
    for key in ("propositions", "handoffs", "records", "items"):
        val = vh_doc.get(key)
        if isinstance(val, list):
            return [item for item in val if isinstance(item, Mapping)]
    return []


def _compute_independent_club_summary(
    run: RunData,
    *,
    handoff_doc: Mapping[str, Any],
    acct: Mapping[str, Any],
    vh_doc: Mapping[str, Any] | None,
    board_doc: Mapping[str, Any] | None,
    keyed: Mapping[str, Any] | None,
) -> dict[str, Any]:
    teams_configured = _opt_int(acct.get("teams_configured"))
    logical_participants_total = _opt_int(acct.get("logical_participants_total"))
    max_concurrent_inflight_observed = _opt_int(acct.get("max_concurrent_inflight_observed"))
    club_deadline_seconds = _opt_int(acct.get("club_deadline_seconds"))
    club_elapsed_ms = _opt_int(acct.get("club_elapsed_ms"))
    deadline_expired = acct.get("deadline_expired") if isinstance(acct.get("deadline_expired"), bool) else None

    sast_blind = acct.get("sast_blind") if isinstance(acct.get("sast_blind"), bool) else None
    raw_leaked = acct.get("leaked_sast_fields")
    leaked_sast_fields: list[str] | None = (
        sorted({str(x) for x in raw_leaked if _string(x)}) if isinstance(raw_leaked, (list, tuple)) else None
    )
    sast_blind_verified = (
        bool(sast_blind is True and leaked_sast_fields == [])
        if (sast_blind is not None and leaked_sast_fields is not None)
        else None
    )

    eligible_components_total = _opt_int(acct.get("eligible_components_total"))
    untagged_total = _opt_int(acct.get("untagged_first_party_components_total"))
    withheld_non_blind_components = _opt_int(acct.get("withheld_non_blind_components"))
    areas_available = _opt_int(acct.get("areas_available"))
    areas_claimed = _opt_int(acct.get("areas_claimed"))
    areas_closed = _opt_int(acct.get("areas_closed"))
    areas_uncovered = _opt_int(acct.get("areas_uncovered"))
    area_claim_collisions = _opt_int(acct.get("area_claim_collisions"))

    board_denom = areas_available if areas_available is not None else eligible_components_total
    if areas_closed is not None and board_denom is not None:
        board_ratio = _ratio(areas_closed, board_denom)
        board_reason = "zero_available_areas" if board_denom == 0 else None
    else:
        board_ratio = None
        board_reason = "board_counts_unavailable"
    claimed_ratio = (
        _ratio(areas_claimed, board_denom)
        if (areas_claimed is not None and board_denom is not None)
        else None
    )

    untagged_claimed = _opt_int(acct.get("untagged_first_party_claimed"))
    untagged_closed = _opt_int(acct.get("untagged_first_party_closed"))
    if isinstance(board_doc, Mapping):
        board_rows = None
        for bkey in ("items", "areas", "records"):
            if isinstance(board_doc.get(bkey), list):
                board_rows = [item for item in board_doc[bkey] if isinstance(item, Mapping)]
                break
        if board_rows is not None:
            untagged_rows = [item for item in board_rows if item.get("untagged_first_party") is True]
            if untagged_total is None:
                untagged_total = len(untagged_rows)
            untagged_claimed = sum(
                1
                for item in untagged_rows
                if item.get("state") in ("assigned", "closed") or bool(_string(item.get("claimed_by_team")))
            )
            untagged_closed = sum(1 for item in untagged_rows if item.get("state") == "closed")

    if untagged_closed is not None and untagged_total is not None:
        untagged_ratio = _ratio(untagged_closed, untagged_total)
        untagged_reason = "zero_untagged_first_party_components" if untagged_total == 0 else None
    else:
        untagged_ratio = None
        untagged_reason = "untagged_coverage_unavailable"

    lifecycle_order = tuple(item.value for item in AssignmentLifecycle)
    lifecycle_map = _int_map(acct.get("assignments_by_lifecycle"), lifecycle_order)
    assignments_total = sum(lifecycle_map.values()) if lifecycle_map is not None else None
    deduplicated_resubmissions = _opt_int(acct.get("deduplicated_resubmissions"))
    expired_post_deadline_skips = _opt_int(acct.get("expired_post_deadline_skips"))
    no_claim_teams = _opt_int(acct.get("no_claim_teams"))

    failure_layer_keys = tuple(item.value for item in FailureLayer if item is not FailureLayer.NONE)
    failures_map = _int_map(acct.get("failures_by_layer"), failure_layer_keys)
    failures_total = (
        sum(failures_map.get(k, 0) for k in failure_layer_keys) if failures_map is not None else None
    )

    sealed_outside_in = _opt_int(acct.get("sealed_outside_in_count"))
    sealed_inside_out = _opt_int(acct.get("sealed_inside_out_count"))
    sealed_total = (
        sealed_outside_in + sealed_inside_out
        if (sealed_outside_in is not None and sealed_inside_out is not None)
        else None
    )

    indep_facts = _opt_int(acct.get("independent_facts_count"))
    collab_facts = _opt_int(acct.get("collaborative_facts_count"))
    facts_total = (
        indep_facts + collab_facts if (indep_facts is not None and collab_facts is not None) else None
    )

    inbox_keys = tuple(item.value for item in InboxDeliveryState)
    team_inbox = _int_map(acct.get("team_inbox_counts"), inbox_keys)
    cross_team_inbox = _int_map(acct.get("cross_team_inbox_counts"), inbox_keys)
    recipient_access_denials = _opt_int(acct.get("recipient_access_denials"))

    blue_keys = tuple(item.value for item in BlueChallengeDisposition)
    blue_disp = _int_map(acct.get("blue_dispositions"), blue_keys)
    propositions_emitted = _opt_int(acct.get("propositions_emitted"))
    propositions_disputed = _opt_int(acct.get("propositions_disputed_by_blue"))
    zero_prop_blue_skips = _opt_int(acct.get("zero_proposition_blue_skips"))
    lead_blue_disagreements = _opt_int(acct.get("lead_blue_disagreements_preserved"))

    followup_keys = tuple(item.value for item in FollowupResolution)
    followups_map = _int_map(acct.get("autonomous_followups_by_resolution"), followup_keys)
    if followups_map is not None:
        depth1_dispatched = followups_map.get("dispatched_depth1", 0)
        depth1_settled = followups_map.get("settled", 0)
        unresolved_missing = followups_map.get("unresolved_missing_evidence", 0)
        denied_total = (
            followups_map.get("denied_depth_limit", 0)
            + followups_map.get("denied_expired", 0)
            + followups_map.get("denied_out_of_scope", 0)
        )
        unresolved_gaps_total: int | None = unresolved_missing + denied_total
    else:
        depth1_dispatched = None
        depth1_settled = None
        unresolved_missing = None
        denied_total = None
        unresolved_gaps_total = None

    verifier_handoffs_emitted = _opt_int(acct.get("verifier_handoffs_emitted"))
    propositions = _extract_club_propositions(vh_doc)
    verifier_propositions_count = len(propositions) if vh_doc is not None else None
    missing_sources = _int_map(acct.get("missing_sources_by_kind"))

    # Downstream claim & keyed attribution
    ds_ver = run.independent_club_verification_downstream()
    # The review can give a proposition another claim ID, because its first one belongs to a claim of a review lane.
    given_ids = {
        str(row["proposition_id"]): str(row["claim_id"])
        for key in ("propositions", "not_vetted")
        for row in ((ds_ver.get(key) or ()) if isinstance(ds_ver, Mapping) else ())
        if isinstance(row, Mapping) and _string(row.get("proposition_id")) and _string(row.get("claim_id"))
    }
    club_claim_ids: set[str] = {
        given_ids.get(str(p.get("proposition_id")), str(p["claim_id"])) for p in propositions if _string(p.get("claim_id"))
    }
    club_prop_ids: set[str] = {
        str(p["proposition_id"]) for p in propositions if _string(p.get("proposition_id"))
    }
    if isinstance(ds_ver, Mapping):
        for rkey in ("propositions", "outcomes", "records", "items", "claims"):
            rval = ds_ver.get(rkey)
            if isinstance(rval, list):
                for entry in rval:
                    if isinstance(entry, Mapping):
                        for ckey in ("claim_id", "merged_claim_id", "final_claim_id"):
                            if _string(entry.get(ckey)):
                                club_claim_ids.add(str(entry[ckey]))

    projection = run.projection()
    merge = run.merge_document()
    assembly = run.assembly()
    report = run.final_report()
    reported_claims: set[str] = set()
    if isinstance(report, Mapping):
        for finding in report.get("findings", ()):
            if isinstance(finding, Mapping) and _string(finding.get("claim_id")):
                reported_claims.add(str(finding["claim_id"]))

    package_lanes: dict[str, str] = {}
    for pkg in (assembly or {}).get("packages", ()):
        if isinstance(pkg, Mapping) and _string(pkg.get("package_id")) and _string(pkg.get("lane")):
            package_lanes[str(pkg["package_id"])] = str(pkg["lane"])

    club_lanes_markers = {"independent_review_club", "independent_club", "club"}
    claim_has_club: dict[str, bool] = {}
    claim_has_lead_or_hunt: dict[str, bool] = {}

    if isinstance(projection, Mapping) and isinstance(projection.get("claims"), list):
        for claim in projection["claims"]:
            if not isinstance(claim, Mapping) or not _string(claim.get("claim_id")):
                continue
            cid = str(claim["claim_id"])
            pkgs = _claim_proposal_packages(claim, merge)
            lanes = set(_claim_origin_lanes(claim, merge, package_lanes, pkgs))
            subs = claim.get("origin_submissions") if isinstance(claim.get("origin_submissions"), list) else ()
            from_prop = any(
                isinstance(s, Mapping) and _string(s.get("proposition_id")) in club_prop_ids
                for s in subs
            )
            has_club = bool(cid in club_claim_ids or (lanes & club_lanes_markers) or from_prop)
            has_lh = bool("lead" in lanes or "hunt" in lanes)
            claim_has_club[cid] = has_club
            claim_has_lead_or_hunt[cid] = has_lh

    unique_to_club: int | None = None
    overlap_with_lh: int | None = None
    discovered_by_club: int | None = None
    confirmed_by_club: int | None = None
    attribution_basis = "unavailable"
    attribution_available = False

    if isinstance(keyed, Mapping) and isinstance(keyed.get("items"), list):
        attribution_available = True
        attribution_basis = "keyed_true_positives"
        report_avail = bool((keyed.get("metrics") or {}).get("report_available"))
        tp_rows = [
            r for r in keyed["items"]
            if isinstance(r, Mapping) and r.get("class") == "true_positive_code"
        ]
        discovered_by_club = 0
        confirmed_by_club = 0
        unique_to_club = 0
        overlap_with_lh = 0
        for r in tp_rows:
            r_claims = [c for c in r.get("claims", ()) if isinstance(c, Mapping) and _string(c.get("claim_id"))]
            if any(
                claim_has_club.get(str(c["claim_id"]), False)
                or bool(set(c.get("origin_lanes") or ()) & club_lanes_markers)
                or str(c["claim_id"]) in club_claim_ids
                for c in r_claims
            ):
                discovered_by_club += 1
            if r.get("stage") not in CONFIRMED_STAGES:
                continue
            conf_ids = _confirmed_claim_ids_for_row(r, reported_claims, report_avail)
            row_club = False
            row_lh = False
            for c in r_claims:
                cid = str(c["claim_id"])
                if cid not in conf_ids:
                    continue
                c_lanes = set(str(ln) for ln in (c.get("origin_lanes") or ()) if _string(ln))
                if claim_has_club.get(cid, False) or bool(c_lanes & club_lanes_markers) or cid in club_claim_ids:
                    row_club = True
                if claim_has_lead_or_hunt.get(cid, False) or "lead" in c_lanes or "hunt" in c_lanes:
                    row_lh = True
            if row_club:
                confirmed_by_club += 1
                if row_lh:
                    overlap_with_lh += 1
                else:
                    unique_to_club += 1
    elif isinstance(projection, Mapping) and isinstance(projection.get("claims"), list):
        attribution_available = True
        attribution_basis = "confirmed_claims"
        discovered_by_club = 0
        confirmed_by_club = 0
        unique_to_club = 0
        overlap_with_lh = 0
        for claim in projection["claims"]:
            if not isinstance(claim, Mapping) or not _string(claim.get("claim_id")):
                continue
            if claim.get("state") == "duplicate":
                continue
            cid = str(claim["claim_id"])
            if not claim_has_club.get(cid, False):
                continue
            discovered_by_club += 1
            is_conf = (cid in reported_claims) if report is not None else (claim.get("state") == "confirmed")
            if is_conf:
                confirmed_by_club += 1
                if claim_has_lead_or_hunt.get(cid, False):
                    overlap_with_lh += 1
                else:
                    unique_to_club += 1

    return {
        "available": True,
        "run_id": run.run_id,
        "attempt_id": _string(acct.get("attempt_id")) or _string(handoff_doc.get("attempt_id")),
        "cohort": _string(acct.get("cohort")) or "independent_review_club",
        "teams_configured": teams_configured,
        "logical_participants_total": logical_participants_total,
        "max_concurrent_inflight_observed": max_concurrent_inflight_observed,
        "club_deadline_seconds": club_deadline_seconds,
        "club_elapsed_ms": club_elapsed_ms,
        "deadline_expired": deadline_expired,
        "sast_blind": sast_blind,
        "leaked_sast_fields": leaked_sast_fields,
        "sast_blind_verified": sast_blind_verified,
        "board_coverage": {
            "numerator": areas_closed,
            "denominator": board_denom,
            "ratio": board_ratio,
            "reason": board_reason,
            "claimed_numerator": areas_claimed,
            "claimed_ratio": claimed_ratio,
            "eligible_components_total": eligible_components_total,
            "withheld_non_blind_components": withheld_non_blind_components,
            "areas_available": areas_available,
            "areas_over_limit": _opt_int(acct.get("areas_over_limit")),
            "areas_claimed": areas_claimed,
            "areas_closed": areas_closed,
            "areas_uncovered": areas_uncovered,
            "area_claim_collisions": area_claim_collisions,
        },
        "untagged_first_party_coverage": {
            "total": untagged_total,
            "claimed": untagged_claimed,
            "closed": untagged_closed,
            "numerator": untagged_closed,
            "denominator": untagged_total,
            "ratio": untagged_ratio,
            "reason": untagged_reason,
        },
        "area_claim_collisions": area_claim_collisions,
        "assignments_by_lifecycle": lifecycle_map,
        "assignments_total": assignments_total,
        "deduplicated_resubmissions": deduplicated_resubmissions,
        "expired_post_deadline_skips": expired_post_deadline_skips,
        "no_claim_teams": no_claim_teams,
        "failures_by_layer": failures_map,
        "failures_total": failures_total,
        "sealed_observations": {
            "outside_in": sealed_outside_in,
            "inside_out": sealed_inside_out,
            "total": sealed_total,
        },
        "fact_origins": {
            "independent": indep_facts,
            "collaborative": collab_facts,
            "total": facts_total,
        },
        "inbox_delivery": {
            "team_inbox": team_inbox,
            "cross_team_inbox": cross_team_inbox,
            "recipient_access_denials": recipient_access_denials,
        },
        "blue_challenges": {
            "propositions_emitted": propositions_emitted,
            "propositions_disputed_by_blue": propositions_disputed,
            "dispositions": blue_disp,
            "zero_proposition_blue_skips": zero_prop_blue_skips,
            "lead_blue_disagreements_preserved": lead_blue_disagreements,
        },
        "autonomous_followups": {
            "by_resolution": followups_map,
            "depth1_dispatched": depth1_dispatched,
            "depth1_settled": depth1_settled,
            "unresolved_missing_evidence": unresolved_missing,
            "denied_total": denied_total,
            "unresolved_gaps_total": unresolved_gaps_total,
        },
        "verifier_handoffs_emitted": verifier_handoffs_emitted,
        "verifier_propositions_count": verifier_propositions_count,
        "missing_sources_by_kind": missing_sources,
        "downstream_attribution": {
            "available": attribution_available,
            "basis": attribution_basis,
            "unique_to_independent_club": unique_to_club,
            "overlap_with_lead_or_hunt": overlap_with_lh,
            "discovered_by_independent_club": discovered_by_club,
            "confirmed_by_independent_club": confirmed_by_club,
        },
        "unique_to_independent_club": unique_to_club,
        "overlap_with_lead_or_hunt": overlap_with_lh,
    }


def independent_club_summary_for_run(
    run_dir: Path,
    *,
    score: Mapping[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Read-only helper returning the hash-verified ``independent_club_summary`` for ``run_dir``."""
    run_path = Path(run_dir)
    if not (run_path / "data").is_dir():
        return None
    keyed = score.get("keyed") if isinstance(score, Mapping) and isinstance(score.get("keyed"), Mapping) else None
    return RunData(run_path).independent_club_summary(keyed=keyed)


def _schema_allows_root_property(prop_name: str) -> bool:
    from appsec_review.application_paths import application_asset
    schema = json.loads(application_asset(SCHEMA_PATH).read_text(encoding="utf-8"))
    props = schema.get("properties")
    return isinstance(props, Mapping) and prop_name in props


def validate_document(document: Mapping[str, Any]) -> None:
    """Check the document against ``docs/schemas/smoke-score.schema.json`` (closed)."""
    from jsonschema import Draft202012Validator
    from appsec_review.application_paths import application_asset
    schema = json.loads(application_asset(SCHEMA_PATH).read_text(encoding="utf-8"))
    errors = sorted(Draft202012Validator(schema).iter_errors(document), key=lambda error: list(error.path))
    if errors:
        first = errors[0]
        where = "/".join(str(part) for part in first.path) or "<root>"
        raise SmokeScoreError(f"smoke score violates its schema at {where}: {first.message}")


def render_summary(document: Mapping[str, Any], *, independent_club: Mapping[str, Any] | None = None) -> str:
    """One screen of text: checks, jobs, model calls and, with a key, the per-item table and metrics."""
    lines = [f"Smoke score ({document['schema']}) run {document['run_id']}",
             "checks: " + ", ".join(f"{key}={value}" for key, value in sorted(document["check_counts"].items()))]
    for check in document["structural_checks"]:
        lines.append(f"  [{check['status']:>14}] {check['check_id']}: {check['summary']}")
        for offender in check["offenders"][:3]:
            lines.append(f"                   - {offender}")
    jobs = document["jobs"]
    published = [job for job in jobs if job["published"]]
    lines.append(f"jobs: {len(published)}/{len(jobs)} published; "
                 + ", ".join(f"{k}={v}" for k, v in sorted(Counter(str(j['completion_status']) for j in published).items())))
    slowest = sorted((job for job in published if job["duration_seconds"] is not None),
                     key=lambda job: -job["duration_seconds"])[:5]
    for job in slowest:
        lines.append(f"  {job['job_id']:<40} {job['completion_status']:<20} {job['duration_seconds']:>9.1f}s gaps={job['gap_count']}")
    calls = document["model_calls"]
    lines.append(f"model calls: {calls['receipts']} receipts in {len(calls['by_job'])} jobs")
    for job, row in sorted(calls["by_job"].items(), key=lambda item: -item[1]["calls"])[:4]:
        lines.append(f"  {job:<40} calls={row['calls']} ok={row['succeeded']} failed={row['failed']} "
                     f"in={row['input_tokens']} out={row['output_tokens']}")
    budget = calls["review_budget"]
    if budget is not None:
        usage, limits = budget["usage"], budget["limits"]
        lines.append("review budget: " + ", ".join(f"{name}={usage[name]}/{limits.get('max_' + name, '?')}" for name in usage)
                     + (f" exhausted={budget['exhausted']}" if budget["exhausted"] else ""))
    keyed = document["keyed"]
    if keyed is None:
        lines.append("keyed scoring: no answer key supplied (structural checks only)")
    else:
        for item in keyed["items"]:
            where = f"{item['file']}:{item['span']['start_line']}" if item["span"] else (item["file"] or item["package"] or "")
            lines.append(f"  {item['id']:<8} {item['class']:<26} {item['outcome']:<14} {item['stage']:<16} "
                         f"{item['observed_disposition']:<22} "
                         f"leads={len(item['leads'])} pkgs={len(item['packages'])} claims={len(item['claims'])} "
                         f"judge={','.join(str(v['verdict']) for v in item['judge_verdicts']) or '-'} {where}")
        metrics = keyed["metrics"]
        lines.append(f"metrics: precision={metrics['precision']} recall={metrics['recall']} "
                     f"reported={metrics['reported_findings']} matched_tp={metrics['reported_findings_matching_planted_true_positives']} "
                     f"matched_fp_or_fixed={metrics['reported_findings_matching_planted_fixed_or_false_positive']} "
                     f"unmatched={metrics['reported_findings_unmatched']}")
        for klass, row in metrics["by_class"].items():
            if row["planted"]:
                lines.append(f"  {klass:<26} planted={row['planted']} hit={row['hit']} miss={row['miss']} "
                             f"not_evaluable={row['not_evaluable']}")
        for axis in keyed["by_axis"]:
            lines.append(f"  axis {axis['axis']:<20} planted={axis['planted']} confirmed={axis['confirmed']} "
                         f"recall={axis['recall']} precision={axis['precision']} coverage={axis['coverage']} "
                         f"false_reports={axis['false_reports']}"
                         + (" low_confidence" if axis["low_confidence"] else ""))
        complexity = keyed["complexity"]
        if complexity is not None:
            lines.append(f"complexity: {complexity['file']}:{complexity['function']} cyclomatic expected={complexity['expected_cyclomatic']} "
                         f"observed={complexity['observed_cyclomatic']} function_rank={complexity['function_rank']} "
                         f"file_rank={complexity['file_rank']} top_rank={complexity['top_rank']}")
        tg = keyed.get("team_grades")
        if isinstance(tg, Mapping):
            st, ir, ba = tg["sast_triage"], tg["independent_review"], tg["blue_adjudication"]
            lines.append(
                f"team sast_triage: artifact={st['artifact_present']} "
                f"tp_retained={st['true_defects_retained_to_report']}/{st['true_defect_items_with_sast_lead']} "
                f"rate={st['true_defect_retention_rate']} "
                f"fp_filtered={st['false_leads_filtered_before_report']}/{st['negative_items_with_sast_lead']} "
                f"rate={st['false_lead_filtering_rate']}"
            )
            lines.append(
                f"team independent_review: cohort={ir['cohort']} blind={ir['scanner_blind']} "
                f"scoped_recall={ir['scoped_recall']} ({ir['confirmed_by_hunt']}/{ir['in_assigned_hunt_scope_total']}) "
                f"hunt_only={ir['unique_to_hunt']} overlap={ir['overlap_with_lead']} lead_only={ir['unique_to_lead']}"
            )
            lines.append(
                f"team blue_adjudication: false_exposed={ba['distinct_false_claims_exposed']} "
                f"challenged={ba['explicit_false_claim_challenges']} refuted={ba['decisive_false_claim_refutations']} "
                f"refute_rate={ba['decisive_refutation_rate']} "
                f"true_exposed={ba['distinct_true_claims_exposed']} over_refuted={ba['over_refuted_true_claims']}"
            )
    club_doc = (
        independent_club
        if isinstance(independent_club, Mapping)
        else (
            document.get("independent_review_club")
            if isinstance(document.get("independent_review_club"), Mapping)
            else None
        )
    )
    if isinstance(club_doc, Mapping) and club_doc.get("available") is not False:
        bc = club_doc.get("board_coverage") if isinstance(club_doc.get("board_coverage"), Mapping) else {}
        uc = (
            club_doc.get("untagged_first_party_coverage")
            if isinstance(club_doc.get("untagged_first_party_coverage"), Mapping)
            else {}
        )
        bl = club_doc.get("blue_challenges") if isinstance(club_doc.get("blue_challenges"), Mapping) else {}
        bdisp = bl.get("dispositions") if isinstance(bl.get("dispositions"), Mapping) else {}
        fu = club_doc.get("autonomous_followups") if isinstance(club_doc.get("autonomous_followups"), Mapping) else {}
        lines.append(
            f"independent_review_club: cohort={club_doc.get('cohort')} "
            f"sast_blind={club_doc.get('sast_blind')} "
            f"board={bc.get('numerator')}/{bc.get('denominator')} ({bc.get('ratio')}) "
            f"untagged={uc.get('numerator')}/{uc.get('denominator')} "
            f"collisions={club_doc.get('area_claim_collisions')} "
            f"handoffs={club_doc.get('verifier_handoffs_emitted')} "
            f"blue_contradicts={bdisp.get('contradicts')} narrows={bdisp.get('narrows')} "
            f"unresolved={bdisp.get('unresolved')} zero_prop_skips={bl.get('zero_proposition_blue_skips')} "
            f"followups_settled={fu.get('depth1_settled')} unresolved_gaps={fu.get('unresolved_gaps_total')} "
            f"unique={club_doc.get('unique_to_independent_club')} "
            f"overlap={club_doc.get('overlap_with_lead_or_hunt')}"
        )
    lines.append(f"reader gaps: {len(document['gaps'])}; evidence paths read: {len(document['evidence_paths'])}")
    for gap in document["gaps"][:3]:
        lines.append(f"  - {gap}")
    return "\n".join(lines) + "\n"


def write_outputs(run_dir: Path, document: Mapping[str, Any], summary: str) -> tuple[Path, Path]:
    """Write the document and the summary under ``data/verification/``; nothing else in the run is touched."""
    out = Path(run_dir) / OUTPUT_DIRECTORY
    out.mkdir(parents=True, exist_ok=True)
    json_path, text_path = out / JSON_NAME, out / TEXT_NAME
    json_path.write_bytes(json.dumps(document, sort_keys=True, indent=1, ensure_ascii=False).encode("utf-8") + b"\n")
    text_path.write_text(summary, encoding="utf-8", newline="\n")
    return json_path, text_path


def main(argv: Sequence[str] | None = None) -> int:
    import argparse
    parser = argparse.ArgumentParser(prog="smoke-score", description=__doc__.splitlines()[0])
    parser.add_argument("--run", required=True, type=run_folder, help="run directory, e.g. runs/2026-11-14-0005")
    parser.add_argument("--answer-key", default=None, help="the smoke answer key (appsec-review/smoke-answer-key/1); "
                                                           "without it only the structural checks run")
    parser.add_argument("--decision-quality", type=Path, metavar="DIR",
                        help="instead export operator-only decision accounting to a new directory outside the run")
    parser.add_argument("--decision-labels", type=Path, metavar="JSON",
                        help="independent post-run judgments bound to this --decision-quality measurement")
    parser.add_argument("--decision-baseline", type=run_folder, metavar="RUN",
                        help="completed baseline run for a paired decision-quality comparison against --run")
    parser.add_argument("--baseline-labels", type=Path, metavar="JSON",
                        help="independent decision-labels/2 bound to --decision-baseline")
    parser.add_argument("--pdf", dest="pdf", action=argparse.BooleanOptionalAction, default=None,
                        help="also write data/verification/smoke-scorecard.tex and .pdf (through the pinned LaTeX image) "
                             "with a receipt; on by default when the answer key is given, never fails the scoring")
    parser.add_argument("--compare", default=None, metavar="RUN",
                        help="another scored run (a run id beside this run, or a run directory): print the per-axis "
                             "recall and precision deltas from it to this run, read from both smoke-score.json files")
    parser.add_argument("--quiet", action="store_true", help="do not print the summary")
    arguments = parser.parse_args(argv)
    import sys
    run_dir = arguments.run
    if arguments.decision_labels is not None and arguments.decision_quality is None:
        parser.error("--decision-labels requires --decision-quality")
    if arguments.decision_baseline is not None or arguments.baseline_labels is not None:
        if None in (arguments.decision_baseline, arguments.baseline_labels, arguments.decision_labels,
                    arguments.decision_quality):
            parser.error("pairing requires --decision-quality, --decision-labels, --decision-baseline and --baseline-labels")
    if arguments.decision_quality is not None:
        if not arguments.answer_key or arguments.pdf or arguments.compare is not None:
            parser.error("--decision-quality requires --answer-key and cannot be combined with --pdf or --compare")
        from .decision_quality import export_quality
        try:
            export_quality(run_dir, Path(arguments.answer_key), arguments.decision_quality, arguments.decision_labels,
                           baseline=arguments.decision_baseline, baseline_labels=arguments.baseline_labels)
        except (OSError, ValueError) as exc:
            print(f"smoke-score: {exc}", file=sys.stderr)
            return 2
        if not arguments.quiet:
            print(f"Decision quality written to {arguments.decision_quality}")
        return 0
    from . import smoke_scorecard
    try:
        key = load_answer_key(Path(arguments.answer_key)) if arguments.answer_key else None
        document = score_run(run_dir, key, key_path=Path(arguments.answer_key) if arguments.answer_key else None)
        club_summary = independent_club_summary_for_run(run_dir, score=document)
    except SmokeScoreError as exc:
        print(f"smoke-score: {exc}", file=sys.stderr)
        return 2
    summary = render_summary(document, independent_club=club_summary)
    json_path, text_path = write_outputs(run_dir, document, summary)
    if not arguments.quiet:
        print(summary, end="")
        print(f"written: {json_path.as_posix()} and {text_path.as_posix()}")
    render = arguments.pdf if arguments.pdf is not None else key is not None
    if render and key is None:
        print("smoke-score: --pdf needs the answer key; no scorecard written", file=sys.stderr)
    elif render:
        receipt = smoke_scorecard.render_scorecard(run_dir, document, independent_club=club_summary)
        if not arguments.quiet:
            print(smoke_scorecard.receipt_line(receipt, run_dir))
    if arguments.compare:
        other = Path(arguments.compare) if Path(arguments.compare).is_dir() else run_dir.parent / arguments.compare
        try:
            print(smoke_scorecard.compare_text(smoke_scorecard.load_score(other), document), end="")
        except SmokeScoreError as exc:
            print(f"smoke-score: {exc}", file=sys.stderr)
            return 2
    return 0


__all__ = ["AXES", "AXIS_IDS", "INDEPENDENT_CLUB_JOB", "MAX_CITING_LINES", "MAX_ITEM_MATCHES", "MAX_OFFENDERS",
           "SCHEMA", "STAGES", "RunData", "SmokeScoreError", "axis_metrics", "axis_of", "compare_smoke_scores",
           "independent_club_summary_for_run", "keyed_scoring", "load_answer_key", "main", "primary_sites",
           "render_summary", "score_run", "stage_of", "validate_document", "write_outputs"]
