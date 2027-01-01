"""Run-pinned evidence bundles and citation re-resolution using the shared retrieval boundary."""
from __future__ import annotations

from bisect import insort
from collections import Counter, OrderedDict
from contextlib import closing
from copy import deepcopy
from dataclasses import dataclass, field
from functools import lru_cache
import json
from pathlib import Path
import re
import sqlite3
import sys
import threading
import time
from typing import Any, Collection, Iterator, Mapping, Sequence

from appsec_review.config.owasp import OwaspSettings
from appsec_review.jobs.project_sources import ProjectListing, project_listing
from appsec_review.retrieval.core import RetrievalCore, RetrievalGap, retrieval_caller
from appsec_review.retrieval.model import EntityKind, LogicalIdentity, normalize_relative_path
from appsec_review.retrieval.source_resolution import read_source_bytes
from appsec_review.retrieval.source_text import decode_source_text
from appsec_review.review.dispositions import FIRST_PARTY
from appsec_review.review.scope import AcceptedScope, accept_manifest
from appsec_review.review.secret_redaction import REDACTION_RULE, placeholder, redact_source_text
from appsec_review.storage.validation import validation_scope
from .standards import digest
from . import c_subjects, macros as macro_code
from .obligations import PROCEDURES
from .build_files import COMPILED, NOT_COMPILED, NOT_IN_BUILDS, UNKNOWN, BuildFiles, is_header
from .linked_classes import apply_linked_classes
from .macros import Macros
from .not_asked import library_files
from .preprocessor import Range, compiled_definitions, overlap, without_lines
from .question_sets import QuestionSets, question_sets
from .read_focus import SourceText
from .compiled_branches import Branches
from .recorded_expansions import Expansions, Recorded
from .subject_selection import (
    C_CPP, LANGUAGE_LABELS, SELECTION_RULE, SourceSubject, max_excerpt_chars, parse_gaps, parse_late, parse_subjects,
    select_subjects, subject_language, unread_blocks,
)


# Pauses before a lookup that was interrupted or failed is asked again.
LOOKUP_RETRY_PAUSES = (0.2, 1.0)


class EvidenceLookupError(ValueError):
    """An evidence lookup did not complete after its retries; nothing is known about the record."""


class EvidenceRecordError(ValueError):
    """One accepted record can't be used: its place, owner or build unit is missing, ambiguous or contradictory."""


class _LookupInterrupted(Exception):
    """The index answered that it ran out of time or failed; the answer is not a real truncation."""


UPSTREAM_JOBS: tuple[str, ...] = (
    "job_artifact_indexing",
    "job_artifact_security_analysis",
    "job_binary_evidence_indexing",
    "job_ci_configuration_analysis",
    "job_clang_static_analysis",
    "job_code_graph_index",
    "job_codeql_analysis",
    "job_cpg_analysis",
    "job_cpp_compiled_analysis",
    "job_cpp_symbol_index",
    "job_dependency_intelligence",
    "job_evidence_collection",
    "job_language_build",
    "job_post_build_security_assessment",
    "job_profile_data",
    "job_review_prioritization",
    "job_security_tagging",
    "job_svf_alias_analysis",
    "job_target_analysis_plan",
    "job_target_catalog",
    "job_test_coverage",
    "job_tree_sitter_ast",
)
# The phrase that marks the first-party exclusion gap of component_evidence (run 2026-11-17-0003).
FIRST_PARTY_EXCLUSION = "outside the first-party disposition"
UPSTREAM_INDEXES = ("source", "components", "build", "artifacts", "build_security", "compiled",
                    "analysis", "evidence", "inventory", "observations", "documents", "tags",
                    "priority", "graph")
_SECRET_NAME = r"(?:api[_-]?key|password|passwd|secret|credential|private[_-]?key|(?:access[_-]?)?token|authorization)"
_ROUTING_INDEXES = frozenset({"tags", "priority", "graph"})
# D1 (run 2026-11-16-0005): tag discovery reads the tags index alone; priority and graph rows are a
# separately capped context list, so a large graph shard can no longer hide the target class.
_CONTEXT_INDEXES = frozenset({"priority", "graph"})
# Kinds of priority and graph records in the order they are offered as context, each with its share. Where input
# enters, where it is used and how it gets there help an assessor most; calls and names are plentiful and come last.
_CONTEXT_KINDS = (
    ("entry_point", 4), ("sink_site", 4), ("dataflow_path", 4), ("flow_summary", 4), ("priority_item", 4),
    ("guard_fact", 1), ("range_fact", 1), ("review_flow_step", 1), ("review_signal", 1), ("review_context_file", 1),
    ("points_to_set", 1), ("indirect_call_targets", 1), ("memory_object", 1), ("tool_observation", 1),
    ("ir_entity", 1), ("call_site", 1), ("symbol", 1),
)
_MAX_CONTEXT_LABEL = 200
_CLASSIFYING_NAMESPACES = frozenset({"target", "role", "exposure", "trust", "mechanism", "asset", "state"})
_CLASSIFYING_COMPONENT_TAGS = frozenset({"component:android-mobile", "component:ios-mobile"})
_CLOSED_TAXONOMY_NAMESPACES = frozenset({
    "func", "infra", "platform", "data", "surface", "component", "lang",
    "role", "exposure", "trust", "mechanism", "asset", "state", "target",
    "gap", "asvs", "asvs5", "masvs", "masvs2", "mastg", "nist53r5", "ssdf",
    "k8s-pss", "slsa1", "top10-2025", "api-top10-2023", "cicd-top10",
    "k8s-top10-2022", "scorecard", "cwe", "cert-c", "cert-cpp",
    "misra-c2012", "misra-cpp2023", "vuln", "capec", "attack", "owasp",
    "capability",
})
_TAG_NAME = re.compile(r"^[a-z][a-z0-9-]*(?::[a-z0-9][a-z0-9.-]*){1,3}$")
_ROUTING_BASES = frozenset({"declared", "invoked", "derived", "reported"})
_BASIS_RANK = {"derived": 0, "declared": 1, "invoked": 2, "reported": 3}
_MAX_CLASSIFYING_TAGS_PER_COMPONENT = 256
_MAX_TAG_EVIDENCE = 16
_CONCLUSION_KINDS = frozenset({
    "precomputed_fact", "finding_package", "review_unit", "review_signal", "review_flow_step",
    "review_context_file", "coverage_cell",
})
_SOURCE_KINDS = frozenset({"source_file", "source_span", "symbol", "ast_node", "ir_entity"})
# Records that say where a risk is: sinks, input entries, flows and scanner findings. A symbol covers its whole
# function, so taking symbols (or syntax nodes) as hints would mark nearly every function.
_HINT_KINDS = ("sink_site", "entry_point", "dataflow_path", "tool_observation")
# These kinds never become a subject, a hint or an extra record, and there can be millions of them.
_UNINDEXED_KINDS = _SOURCE_KINDS | _CONCLUSION_KINDS | {"component", "project", "tag_assignment", "priority_item"}
_MAX_NAMED_PATHS = 20
_MAX_APART_SUBJECTS = 256  # per component and family, on top of the evidence cap
_MAX_EXTRA_RECORDS = 60
_AUTHORITATIVE_INDEX = {
    "source_file": "source", "component": "components", "project": "components",
    "build_action": "build", "tool_observation": "observations", "tag_assignment": "tags",
    "priority_item": "priority",
}
_REBOUND_OWNERSHIP = frozenset({"ambiguous", "shared", "unowned"})
_MAX_MANIFEST_BYTES = 16_777_216
_REDACTION_REACH = 4096
EVIDENCE_RULE = "appsec-review/owasp-evidence-binding/5"


def _is_taxonomy_tag(value: Any) -> bool:
    return (isinstance(value, str) and bool(_TAG_NAME.fullmatch(value))
            and value.split(":", 1)[0] in _CLOSED_TAXONOMY_NAMESPACES)


def _canonical_tag_name(name: Any, raw_tag: Any = None) -> str | None:
    for candidate in (name, raw_tag):
        if isinstance(candidate, str) and _TAG_NAME.fullmatch(candidate):
            return candidate
    return None


def _clamp_treesitter_location(location: Mapping[str, Any] | None) -> Mapping[str, Any] | None:
    if (
        isinstance(location, Mapping)
        and str(location.get("mapping_method") or "").startswith("tree-sitter")
        and location.get("end_column") in {0, 1}
        and type(location.get("start_line")) is int
        and type(location.get("end_line")) is int
        and location["end_line"] > location["start_line"]
    ):
        return {**location, "end_line": location["end_line"] - 1}
    return location


# Separators that end a line for ``str.splitlines`` but not for compilers, parsers or scanners.
_INLINE_SEPARATORS = {ord(char): " " for char in "\v\f\x1c\x1d\x1e\x85\u2028\u2029"}
# Python ignores the indentation before a form feed, so a space in its place would change the code.
_LEADING_FORM_FEED = re.compile(r"(?m)^[ \t\f]*\f")


def workbench_text(data: bytes) -> str:
    """Decoded source whose ``splitlines`` numbers match compiler and scanner line numbers."""
    return _LEADING_FORM_FEED.sub("", decode_source_text(data).text).translate(_INLINE_SEPARATORS)


def redact(text: str) -> tuple[str, bool]:
    """The shared source redaction, also for short literals beside a credential name; taxonomy tags stay.

    Every request of a part repeats the texts of the one before, so the latest answers are kept.
    """
    return _redact_short(text) if len(text) <= _SHORT_TEXT_CHARS else _redact_long(text)


_CONTINUED = re.compile(r"(?m)^(?:[^\n]*\\\r?\n)+[^\r\n]*")
_LINE_JOIN = re.compile(r"\\(\r?\n)")


def _redact_once(text: str) -> tuple[str, bool]:
    def hide(part: str) -> str:
        return redact_source_text(part, named_credentials=True, keep=_is_taxonomy_tag)[0]

    def joined(match: re.Match[str]) -> str:
        """Continued lines are one line of code, so a credential can be on another line than its name."""
        whole = _LINE_JOIN.sub("", match[0])
        hidden = hide(whole)
        return match[0] if hidden == whole else hidden + "".join(f" \\{end}" for end in _LINE_JOIN.findall(match[0]))

    clean = hide(text)
    if "\\\n" in clean or "\\\r\n" in clean:
        clean = _CONTINUED.sub(joined, clean)
    return (clean, True) if clean != text else (text, False)


_SHORT_TEXT_CHARS = 512
_redact_short = lru_cache(maxsize=32768)(_redact_once)
_redact_long = lru_cache(maxsize=2048)(_redact_once)


def _redact_window(raw: str, cap: int) -> tuple[str, bool, int]:
    """Redact only what an excerpt of ``cap`` characters can show; also return how many characters were not read.

    The text read goes past the bound and ends between two words, so no credential is cut before it is hidden.
    """
    window = raw[:cap + _REDACTION_REACH]
    if len(window) < len(raw):
        spaces = [match.start() for match in re.finditer(r"\s", window[cap:])]
        window = window[:cap + spaces[-1]] if spaces else window
    text, changed = redact(window)
    return text, changed, len(raw) - len(window)


def _redact_data(value: Any) -> Any:
    if isinstance(value, Mapping):
        result = {}
        for key, child in value.items():
            key_text = str(key)
            if _is_taxonomy_tag(key_text):
                result[key] = _redact_data(child)
            elif (re.search(_SECRET_NAME, key_text, re.I)
                  and key not in {"source_identity", "logical_id", "identity"}
                  and not _is_taxonomy_tag(child)):
                result[key] = placeholder(len(str(child)))
            else:
                result[key] = _redact_data(child)
        return result
    if isinstance(value, (tuple, list)):
        return [_redact_data(child) for child in value]
    if isinstance(value, str):
        return value if _is_taxonomy_tag(value) else redact(value)[0]
    return value


def _meaningful(value: Any) -> bool:
    if isinstance(value, Mapping):
        return any(_meaningful(child) for key, child in value.items()
                   if key not in {"component_id", "build_unit_id", "identity", "logical_id", "sha256", "subject"})
    if isinstance(value, (list, tuple)):
        return any(_meaningful(child) for child in value)
    return value is not None and value != ""


def _evidence_content(record: Mapping[str, Any]) -> dict[str, Any]:
    """Keep content/scope/rules, excluding only the resolver's publication-derived wrapper IDs."""
    return {
        **{key: value for key, value in record.items() if key not in {"evidence_id", "reference"}},
        "reference": {key: value for key, value in record["reference"].items() if key != "publication"},
    }


@dataclass(slots=True)
class _ComponentRecords:
    """What the accepted subject indexes say about one component; hints keep only the compared fields."""
    # path -> (file sha256, first line, last line, end column, whether other source bytes are an error)
    hints: dict[str, list[tuple[Any, int, int, Any, bool]]] = field(default_factory=dict)
    extras: list[str] = field(default_factory=list)
    unresolved_locations: int = 0
    non_subject_by_path: dict[str, int] = field(default_factory=dict)


@dataclass(slots=True)
class _SubjectIndex:
    by_component: dict[str, _ComponentRecords] = field(default_factory=dict)
    ambiguous_records: int = 0
    # Kinds of records the scan bound cut, with the number of index parts that hold more of them.
    unread: dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class _PathOwners:
    """Components that own a path, and the closest-folder components that declarations may name."""
    owners: tuple[str, ...] = ()
    folder: tuple[str, ...] = ()


@dataclass(slots=True)
class _OpenSource:
    """One hash-verified read of an accepted source, shared by every excerpt taken from it."""
    data: bytes
    lines: list[str]
    key_markers: tuple[tuple[int, bool], ...]
    subjects: dict[tuple[int, int], list[SourceSubject]] | None = None
    late: dict[tuple[int, int], list[SourceSubject]] | None = None

    @classmethod
    def of(cls, data: bytes, *, source_file: bool) -> _OpenSource:
        lines = workbench_text(data).splitlines() or ([""] if len(data) == 0 and source_file else [])
        markers = []
        for number, line in enumerate(lines, 1):
            if "PRIVATE KEY-----" in line:
                if "-----END " in line:
                    markers.append((number, False))
                elif "-----BEGIN " in line:
                    markers.append((number, True))
        return cls(data, lines, tuple(markers))

    def inside_private_key(self, start: int) -> bool:
        private = False
        for number, begins in self.key_markers:
            if number >= start:
                break
            private = begins
        return private


class _ReadAnswers:
    """Materialised answers of this process, oldest use dropped first, within a byte bound.

    The key holds everything the answer depends on. Each caller gets its own copy.
    """

    def __init__(self, max_bytes: int):
        self.max_bytes, self.size = max_bytes, 0
        self._lock = threading.Lock()
        self._items: OrderedDict[str, str] = OrderedDict()

    def get(self, key: str) -> dict[str, Any] | None:
        with self._lock:
            text = self._items.get(key)
            if text is None:
                return None
            self._items.move_to_end(key)
        return json.loads(text)

    def put(self, key: str, value: Mapping[str, Any]) -> None:
        text = json.dumps(value)
        if json.loads(text) != value:
            return  # Not plain JSON data, so a stored copy would differ.
        with self._lock:
            old = self._items.pop(key, None)
            self.size -= len(old) if old is not None else 0
            if len(text) > self.max_bytes:
                return
            self._items[key] = text
            self.size += len(text)
            while self.size > self.max_bytes:
                self.size -= len(self._items.popitem(last=False)[1])


# Parts and cells of one process ask for the same few records again and again.
_READ_ANSWERS = _ReadAnswers(64 * 1024 * 1024)


class _ParsedFiles:
    """What parsing gave for the latest files of a worker, oldest use dropped first; a dropped file is parsed again.

    The bound counts source bytes; the parsed subjects take about two and a half times as much memory.
    """

    def __init__(self, max_source_bytes: int):
        self.max_source_bytes, self.size = max_source_bytes, 0
        self._lock = threading.Lock()
        self._items: OrderedDict[tuple[Any, ...], tuple[int, Any]] = OrderedDict()

    def get(self, key: tuple[Any, ...]) -> Any | None:
        with self._lock:
            if (item := self._items.get(key)) is None:
                return None
            self._items.move_to_end(key)
            return item[1]

    def put(self, key: tuple[Any, ...], value: Any, source_bytes: int) -> None:
        with self._lock:
            self.size += source_bytes - self._items.pop(key, (0, None))[0]
            self._items[key] = source_bytes, value
            while self.size > self.max_source_bytes:
                self.size -= self._items.popitem(last=False)[1][0]


# Large enough for all C/C++ files of a large target: building the packages can read them in order twice.
_PARSED_SOURCE_BYTES = 128 * 1024 * 1024

# One file at a time: a parse keeps the interpreter busy anyway, and the scanner remembers only the latest file.
_PARSING = threading.Lock()


class EvidenceResolver:
    def __init__(self, core: RetrievalCore, scope: AcceptedScope, max_source_lines: int = 120):
        if type(max_source_lines) is not int or not 1 <= max_source_lines <= 2000:
            raise ValueError("OWASP source line cap must be between 1 and 2000")
        if (core.run_id != scope.run_id or core.run_root != scope.run_root
                or core.manifest_sha256 != scope.manifest_sha256
                or getattr(core, "view_identity", core.manifest_sha256)
                != getattr(scope, "view_identity", scope.manifest_sha256)
                or core.manifest["target_snapshot"] != scope.target_snapshot):
            raise ValueError("evidence resolver run/target/manifest isolation mismatch")
        self.core, self.scope = core, scope
        self.max_source_lines = max_source_lines
        # Shared by the copies for the parts of a request, so these live as long as the worker.
        self._subject_cache = _ParsedFiles(_PARSED_SOURCE_BYTES)
        self._parse_gap_cache = _ParsedFiles(_PARSED_SOURCE_BYTES)
        # Whether functions that only the second reading of a C/C++ file finds are known (see ``c_heads``).
        self.reads_late = True
        self._late_cache = _ParsedFiles(_PARSED_SOURCE_BYTES)
        self._entity_cache: dict[str, tuple[Mapping[str, Any], tuple[Mapping[str, Any], ...]]] = {}
        self._subject_indexes: dict[tuple[int, tuple[Any, ...]], _SubjectIndex] = {}
        self._roots: dict[int, tuple[Any, dict[str, tuple[Any, ...]]]] = {}
        self._known_ids: dict[str, tuple[Any, dict[str, Any]]] = {}
        self._listing: tuple[Any, ProjectListing] | None = None
        self._path_owners: dict[str, _PathOwners] = {}
        self._without_project: frozenset[str] = frozenset()
        self._first_party: tuple[Any, frozenset[str]] | None = None
        self._priorities: tuple[dict[str, int], bool] | None = None
        self.metrics = {"attempts": 0, "denials": 0, "truncations": 0, "missing": 0}
        self.shards = {(item["name"], item["shard_id"]): item for item in scope.shards
                       if item["name"] in UPSTREAM_INDEXES
                       and item.get("producer", {}).get("job") in UPSTREAM_JOBS}

    @retrieval_caller(job_id="job_owasp_control_assessment", caller_kind="owasp_evidence", if_unset=True)
    def query(self, method: str, **parameters: Any) -> Mapping[str, Any]:
        self.metrics["attempts"] += 1
        response = getattr(self.core, method)(**parameters)
        self.metrics["truncations"] += int(bool(response.get("truncated")
                                                    or response.get("pagination", {}).get("next_cursor")))
        self.metrics["missing"] += int(not response["results"])
        return response

    @retrieval_caller(job_id="job_owasp_control_assessment", caller_kind="owasp_evidence", if_unset=True)
    def _entity(self, identity: str) -> Mapping[str, Any]:
        for pause in (*LOOKUP_RETRY_PAUSES, None):
            try:
                return self._entity_once(identity)
            except (sqlite3.OperationalError, RetrievalGap, _LookupInterrupted) as error:
                if pause is None:
                    raise EvidenceLookupError(
                        f"citation lookup did not complete: {type(error).__name__}: {error}") from error
                time.sleep(pause)
        raise AssertionError("unreachable")

    def _entity_once(self, identity: str) -> Mapping[str, Any]:
        cached = self._entity_cache.get(identity)
        if cached is not None:
            value, shards = cached
            for shard in shards:
                database = self.core._database(shard, self.core.clock() + self.core.limits.timeout_ms / 1000)
                database.close()
            return deepcopy(value)
        kind = LogicalIdentity.parse(identity).kind.value
        original = _AUTHORITATIVE_INDEX.get(kind)
        phases = (((original,), tuple(index for index in UPSTREAM_INDEXES if index != original))
                  if original is not None else (UPSTREAM_INDEXES,))
        values = []
        checked_indexes = set()
        # The existing authoritative-index preference lets us avoid opening unrelated shards.
        # Fall back only when that index supplies no admissible original record.
        for indexes in phases:
            checked_indexes.update(indexes)
            cursor = None
            for _ in range(len(self.scope.shards) + 1):
                result = self.query("find", identity=identity, indexes=indexes,
                                    limit=min(self.core.limits.max_results, max(1, len(self.scope.shards))),
                                    cursor=cursor)
                if result["truncated"]:
                    if result.get("status") in {"timeout", "error"}:
                        raise _LookupInterrupted("; ".join(map(str, result.get("coverage_gaps", ())))
                                                 or str(result["status"]))
                    raise EvidenceRecordError("citation lookup was truncated")
                for item in result["results"]:
                    shard = self.shards.get((item["index"], item["shard_id"]))
                    if shard is None:
                        continue
                    # Bind the original indexed record, not retrieval's lossy display sanitization.
                    with closing(self.core._database(shard, self.core.clock() + self.core.limits.timeout_ms / 1000)) as database:
                        row = database.execute("SELECT payload_json FROM entities WHERE identity=?", (identity,)).fetchone()
                    clamped_loc = _clamp_treesitter_location(item.get("location"))
                    item = {
                        **item,
                        "payload": json.loads(row["payload_json"]),
                        **({"location": clamped_loc} if clamped_loc is not None else {}),
                    }
                    if self._original(item):
                        values.append(item)
                cursor = result.get("pagination", {}).get("next_cursor")
                if not cursor:
                    break
            else:
                raise EvidenceRecordError("citation lookup exceeded accepted shard bound")
            if values:
                break
        authoritative = [item for item in values if item["index"] == original]
        if authoritative:
            values = authoritative
        if original in {"source", "components", "build"}:
            catalog = [item for item in values if self.shards[(item["index"], item["shard_id"])]
                       .get("producer", {}).get("job") == "job_target_catalog"]
            if catalog:
                values = catalog
        if not values:
            raise EvidenceRecordError("citation is missing, ambiguous or outside accepted upstream publications")
        values.sort(key=lambda item: (item["index"], item["shard_id"]))
        comparable = lambda item: {key: item.get(key) for key in (
            "identity", "kind", "native_id", "name", "payload", "location")}
        if any(comparable(item) != comparable(values[0]) for item in values[1:]):
            raise EvidenceRecordError("citation has conflicting accepted original records")
        # Retain only byte-pinned record data. Every reuse reopens all searched shards through
        # the live grant, publication-receipt and custody verifier above.
        shards = tuple(shard for name in sorted(checked_indexes)
                       for shard in self.core.indexes.get(name, ()))
        self._entity_cache[identity] = (deepcopy(values[0]), shards)
        return values[0]

    @staticmethod
    def _original(entity: Mapping[str, Any]) -> bool:
        payload = entity.get("payload") or {}
        producer = payload.get("producer")
        return (entity["kind"] not in _CONCLUSION_KINDS
                and producer not in ("bounded_inference", "model", "worker", "inference")
                and not any(key in payload for key in ("model_output", "model_text", "worker_conclusion")))

    def _by_id(self, field: str, items: Any) -> dict[str, Any]:
        """The scope's components or build units by their identifier, built once for all records."""
        known = self._known_ids.get(field)
        if known is None or known[0] is not items:
            known = self._known_ids[field] = (items, {getattr(item, field): item for item in reversed(items)})
        return known[1]

    def _owners(self, path: str | None, items: Any) -> tuple[Any, ...]:
        """Return every item with the closest root; several projects may share one folder."""
        if path is None:
            return ()
        path = normalize_relative_path(path)
        known = self._roots.get(id(items))
        if known is None or known[0] is not items:
            grouped: dict[str, list[Any]] = {}
            for item in items:
                grouped.setdefault(item.root, []).append(item)
            known = self._roots[id(items)] = (items, {root: tuple(value) for root, value in grouped.items()})
        roots = known[1]
        while path not in roots:
            path = path.rpartition("/")[0]
            if not path:
                return roots.get(".", ())
        return roots[path]

    def project_files(self) -> ProjectListing:
        """Read the accepted project manifests once; a manifest that changed since acceptance is an error."""
        components = self.scope.components
        if self._listing is None or self._listing[0] is not components:
            known = {item.component_id for item in components}
            shards = tuple(shard for (name, _), shard in self.shards.items()
                           if name == "components" and shard["producer"]["job"] == "job_target_catalog")
            manifests, folders = [], set()
            for row in self.scope.store.entities(shards, kinds=("component",), limit=None):
                payload = row["payload"]
                component_id, manifest, sha256 = (payload.get(key) for key in (
                    "component_id", "manifest", "manifest_sha256"))
                if component_id in known and isinstance(manifest, str) and isinstance(sha256, str):
                    manifests.append((component_id, normalize_relative_path(manifest), sha256))
                elif manifest is None:
                    folders.add(component_id)
            identities = {source.path: source.identity for source in self.scope.source_files}

            def read(path: str, sha256: str | None) -> bytes:
                if sha256 is None:
                    sha256 = self._entity(identities[path])["location"]["file_sha256"]
                return read_source_bytes(self.core.run_root, self.core.target_root,
                                         target_snapshot=self.scope.target_snapshot, path=path, sha256=sha256,
                                         native=None, limit=_MAX_MANIFEST_BYTES)

            self._listing = (components, project_listing(manifests, identities, read))
            self._path_owners, self._without_project = {}, frozenset(folders)
        return self._listing[1]

    def path_owners(self, path: str | None) -> _PathOwners:
        """Return the components whose project lists ``path``, else those with the closest root.

        A listing outranks the folder of a project that also states its own sources. A closest folder
        whose manifest states none (CMake, SDK-style, package managers) keeps its claim beside it; a component
        without a manifest is only a folder and has no claim to a listed file.
        """
        if path is None:
            return _PathOwners()
        listing = self.project_files()
        found = self._path_owners.get(path)
        if found is None:
            folder = tuple(item.component_id for item in self._owners(path, self.scope.components))
            listed = listing.owners.get(normalize_relative_path(path), ())
            if listed:
                folder = tuple(item for item in folder if item not in self._without_project)
            owned = {*listed, *(item for item in folder if item not in listing.explicit)} if listed else folder
            found = self._path_owners[path] = _PathOwners(tuple(sorted(owned)) if listed else folder, folder)
        return found

    def prepare(self) -> None:
        """Build what every copy of this resolver needs, so that the copies share it instead of repeating it."""
        self.project_files()
        self._is_first_party(None)

    def _is_first_party(self, path: str | None) -> bool:
        files = self.scope.source_files
        if self._first_party is None or self._first_party[0] is not files:
            self._first_party = (files, frozenset(source.path for source in files
                                                 if getattr(source, "disposition", FIRST_PARTY) == FIRST_PARTY))
        return path in self._first_party[1]

    def file_priorities(self, bound: int) -> tuple[dict[str, int], bool]:
        """Return the accepted review rank of each ranked file, and whether the read bound was reached."""
        if self._priorities is None:
            ranks: dict[str, int] = {}
            capped = False
            shards = tuple(shard for (name, _), shard in self.shards.items() if name == "priority")
            for number, row in enumerate(self.scope.store.entities(shards, kinds=("priority_item",), limit=bound + 1)):
                if number == bound:
                    capped = True
                    break
                payload = row["payload"]
                path, rank = payload.get("path"), payload.get("rank")
                if payload.get("scope") == "file" and isinstance(path, str) and type(rank) is int:
                    ranks[path] = min(rank, ranks.get(path, rank))
            self._priorities = (ranks, capped)
        return self._priorities

    def _build(self, entity: Mapping[str, Any]) -> str | None:
        location, payload = entity.get("location") or {}, entity.get("payload") or {}
        subject = payload.get("subject") or {}
        graph_scope = payload.get("scope") or {}
        shard = self.shards.get((entity.get("index"), entity.get("shard_id")), {})
        declared = [value for value in (payload.get("build_unit_id"),
                    subject.get("build_unit_id") if isinstance(subject, Mapping) else None,
                    graph_scope.get("build_unit_id") if isinstance(graph_scope, Mapping) else None,
                    shard.get("producer", {}).get("build_unit_id")) if value is not None]
        if any(not isinstance(value, str) or not value for value in declared):
            raise EvidenceRecordError("accepted evidence has an invalid build-unit identity")
        owners = {item.build_unit_id for item in self._owners(location.get("path"), self.scope.build_units)}
        if not declared and len(owners) == 1:
            declared.extend(owners)
        if len(set(declared)) > 1 or (declared and owners and declared[0] not in owners):
            raise EvidenceRecordError("accepted evidence build unit disagrees with source scope")
        if declared and declared[0] not in self._by_id("build_unit_id", self.scope.build_units):
            raise EvidenceRecordError("accepted evidence names an unknown build unit")
        return declared[0] if declared else None

    def _component(self, entity: Mapping[str, Any], component_id: str) -> str | None:
        """Return ``component_id`` when it owns the record, otherwise the record's actual owner."""
        owners = self._component_ids(entity)
        if component_id in owners:
            return component_id
        return owners[0] if owners else None

    def _component_ids(self, entity: Mapping[str, Any]) -> tuple[str, ...]:
        """Return every component that owns the record: one, or all that list or share its source file."""
        location, payload = entity.get("location") or {}, entity.get("payload") or {}
        subject = payload.get("subject")
        graph_scope = payload.get("scope") or {}
        if location.get("ambiguous"):
            raise EvidenceRecordError("accepted evidence source mapping is ambiguous")
        path = location.get("path") or (subject.get("path") if isinstance(subject, Mapping) else None)
        path = path or payload.get("path")
        for owner in (payload, subject):
            if not isinstance(owner, Mapping) or owner.get("component_ownership") in (None, "owned"):
                continue
            # The producer could not name one component from folders alone; the first-party file it is
            # about still has owners here. A source the disposition excluded never gets one.
            if (str(owner["component_ownership"]) not in _REBOUND_OWNERSHIP or not self._is_first_party(path)
                    or str(owner.get("component_ownership_basis") or "").startswith("source-disposition:")):
                raise EvidenceRecordError("accepted evidence has shared, ambiguous or unresolved component ownership")
        resolved = self.path_owners(path)
        owners = resolved.owners
        declared = [value for value in (payload.get("component_id"), payload.get("component"),
                    subject.get("component_id") if isinstance(subject, Mapping) else None,
                    graph_scope.get("component_id") if isinstance(graph_scope, Mapping) else None)
                    if value is not None]
        if any(not isinstance(value, str) or not value for value in declared):
            raise EvidenceRecordError("accepted evidence has an invalid component identity")
        if not owners and path is not None and not path.startswith("@generated/"):
            raise EvidenceRecordError("accepted evidence source has no component ownership")
        unit = self._build(entity)
        build = self._by_id("build_unit_id", self.scope.build_units).get(unit)
        if not owners and build is not None:
            owners = tuple(item.component_id for item in self._owners(build.root, self.scope.components))
            if len(owners) > 1 and not declared:
                raise EvidenceRecordError("accepted evidence has ambiguous component ownership")
        if len(set(declared)) > 1:
            raise EvidenceRecordError("accepted evidence component disagrees with source scope")
        if declared and owners and declared[0] not in owners:
            if declared[0] not in resolved.folder:
                raise EvidenceRecordError("accepted evidence component disagrees with source scope")
            # The producer derived this component from the folder; the project listing is stronger.
            return owners
        if declared and declared[0] not in self._by_id("component_id", self.scope.components):
            raise EvidenceRecordError("accepted evidence names an unknown component")
        return (declared[0],) if declared else owners

    def subject_index(self, bound: int) -> _SubjectIndex:
        """Read at most ``bound`` useful index records once and group them by owning component.

        Every component reads the same bounded records, so one pass serves them all. Only kinds that can be used
        are read. The bound is divided between the kinds and then between the index parts one record at a time, so
        neither a large part nor a frequent kind hides the others; what a kind leaves goes to the next.
        """
        key = (bound, tuple(self.scope.components))
        cached = self._subject_indexes.get(key)
        if cached is not None:
            return cached
        index = _SubjectIndex()
        for row in self._subject_rows(bound, index.unread):
            if not self._original(row):
                continue
            try:
                owners = self._component_ids(row)
            except ValueError:
                index.ambiguous_records += 1
                continue
            if not owners:
                continue
            owned = [index.by_component.setdefault(owner, _ComponentRecords()) for owner in owners]
            location = _clamp_treesitter_location(row.get("location"))
            scanner = row["kind"] == "tool_observation" and row["index"] not in _ROUTING_INDEXES
            if location and row["kind"] in _HINT_KINDS:
                if (not location.get("ambiguous")
                        and all(type(location.get(name)) is int for name in ("start_line", "end_line"))
                        and 1 <= location["start_line"] <= location["end_line"]):
                    sha256 = location.get("file_sha256")
                    hint = (sys.intern(sha256) if isinstance(sha256, str) else None, location["start_line"],
                            location["end_line"], location.get("end_column"), not scanner)
                    for records in owned:
                        records.hints.setdefault(location["path"], []).append(hint)
                elif not scanner:
                    for records in owned:
                        records.unresolved_locations += 1
            if row["index"] not in _ROUTING_INDEXES and (scanner or row["kind"] not in _HINT_KINDS):
                for records in owned:
                    if location is not None:
                        path = location["path"]
                        records.non_subject_by_path[path] = records.non_subject_by_path.get(path, 0) + 1
                    else:
                        records.extras.append(row["identity"])
        self._subject_indexes[key] = index
        return index

    def _subject_rows(self, bound: int, unread: dict[str, int]) -> Iterator[Mapping[str, Any]]:
        shards = [shard for (name, _), shard in sorted(self.shards.items()) if name not in {"tags", "priority"}]
        plain = [shard for shard in shards if shard["name"] not in _ROUTING_INDEXES]
        other = tuple(sorted(kind.value for kind in EntityKind
                             if kind.value not in _UNINDEXED_KINDS and kind.value not in _HINT_KINDS))
        groups = [*(((kind,), shards) for kind in _HINT_KINDS), (other, plain)]
        remaining = bound
        for number, (kinds, parts) in enumerate(groups):
            for row in _shared_rows(self.scope, parts, kinds, remaining // (len(groups) - number), unread):
                remaining -= 1
                yield row

    def _source(self, entity: Mapping[str, Any], *, limit: int = 16_777_216) -> bytes:
        location = entity["location"]
        self.metrics["attempts"] += 1
        data = read_source_bytes(self.core.run_root, self.core.target_root,
            target_snapshot=self.scope.target_snapshot, path=location["path"],
            sha256=location["file_sha256"], native=location.get("producer_location"), limit=limit)
        is_empty_source_file = (
            len(data) == 0
            and entity.get("kind") == "source_file"
            and (
                location.get("start_byte"),
                location.get("end_byte"),
                location.get("start_line"),
                location.get("end_line"),
            ) == (0, 0, 1, 1)
        )
        if not is_empty_source_file and (
            any(type(location[key]) is not int for key in ("start_byte", "end_byte", "start_line", "end_line"))
            or not 0 <= location["start_byte"] < location["end_byte"] <= len(data)
            or not 1 <= location["start_line"] <= location["end_line"]
            or location["end_line"] > len(data.splitlines()) and not (
                # The target catalog counts the lines of a whole file on its decoded text.
                entity.get("kind") == "source_file"
                and location["end_line"] <= len(decode_source_text(data).text.splitlines()))
        ):
            raise EvidenceRecordError("accepted source span is outside verified content")
        return data

    def _subjects(self, data: bytes, sha: str, language: str, off: tuple[Range, ...] = ()
                  ) -> tuple[SourceSubject, ...]:
        """The subjects of a source, read without the lines ``off``."""
        if (known := self._subject_cache.get((sha, off))) is None:
            with _PARSING:
                if (known := self._subject_cache.get((sha, off))) is None:
                    text = without_lines(workbench_text(data), off)
                    known = parse_subjects(text, language=language)
                    self._subject_cache.put((sha, off), known, len(data))
                    if language == C_CPP and self.reads_late:  # The scanner still holds this file's result.
                        self._late_cache.put((sha, off), (parse_late(text), unread_blocks(text)), len(data))
        return known

    def _late_subjects(self, data: bytes, sha: str, off: tuple[Range, ...] = ()
                       ) -> tuple[tuple[SourceSubject, ...], tuple[tuple[int, int], ...]]:
        """The C/C++ subjects only the second reading finds, and the blocks neither reading could name."""
        if (known := self._late_cache.get((sha, off))) is None:
            text = without_lines(workbench_text(data), off)
            with _PARSING:
                known = parse_late(text), unread_blocks(text)
            self._late_cache.put((sha, off), known, len(data))
        return known

    def _parse_gaps(self, text: str, sha: str, language: str) -> tuple[str, ...]:
        if (known := self._parse_gap_cache.get((sha, language))) is None:
            with _PARSING:
                known = parse_gaps(text, language=language)
            self._parse_gap_cache.put((sha, language), known, len(text))
        return known

    def source_text(self, identity: str) -> SourceText:
        """The accepted file behind a source record, for choosing lines; excerpts still come from `materialize`."""
        entity = self._entity(identity)
        location = entity.get("location")
        if location is None:
            raise ValueError("only a source record has lines")
        data = self._source(entity)
        language = subject_language(location["path"])
        try:
            subjects = self._subjects(data, location["file_sha256"], language) if language else ()
        except (SyntaxError, ValueError, RecursionError):
            subjects = ()
        return SourceText(location["path"], location["file_sha256"], workbench_text(data).splitlines(), subjects,
                          language, location.get("producer_location"))

    def materialize(self, identity: str, *, component_id: str,
                    locator: Mapping[str, Any] | None = None, max_lines: int | None = None) -> dict[str, Any]:
        return self.materialize_each(identity, component_id=component_id, locators=(locator,),
                                     max_lines=max_lines)[0]

    def materialize_each(self, identity: str, *, component_id: str,
                         locators: Sequence[Mapping[str, Any] | None],
                         max_lines: int | None = None) -> list[dict[str, Any]]:
        """Materialize several spans of one record after a single custody check of its source bytes."""
        max_lines = self.max_source_lines if max_lines is None else max_lines
        if type(max_lines) is not int or not 1 <= max_lines <= self.max_source_lines:
            raise ValueError("citation source line bound exceeds configured cap")
        entity = self._entity(identity)
        if self._component(entity, component_id) != component_id:
            raise ValueError("citation concerns a different or unresolved component")
        # The bytes are read and checked on every call; only the work on them is shared.
        data = self._source(entity) if entity.get("location") is not None else None
        shard = self.shards[(entity["index"], entity["shard_id"])]
        scope = digest([str(self.core.run_root), self.scope.run_id, self.scope.target_snapshot,
                        self.scope.manifest_sha256, getattr(self.scope, "view_identity", None), component_id,
                        max_lines, shard["sha256"], shard.get("gaps"), self._build(entity), {**entity}])
        opened, answers = None, []
        for locator in locators:
            key = digest([scope, locator])
            answer = _READ_ANSWERS.get(key)
            if answer is None:
                if opened is None and data is not None:
                    opened = _OpenSource.of(data, source_file=entity.get("kind") == "source_file")
                answer = self._excerpt(entity, opened, component_id=component_id, locator=locator,
                                       max_lines=max_lines)
                _READ_ANSWERS.put(key, answer)
            self.metrics["truncations"] += int(answer["truncated"])
            answers.append(answer)
        return answers

    def _excerpt(self, entity: Mapping[str, Any], opened: _OpenSource | None, *, component_id: str,
                 locator: Mapping[str, Any] | None, max_lines: int) -> dict[str, Any]:
        identity = entity["identity"]
        shard = self.shards[(entity["index"], entity["shard_id"])]
        location = entity.get("location")
        payload = entity.get("payload", {})
        gaps, truncated, source_subject = [], False, None
        excerpt_cap = max_excerpt_chars(max_lines)
        if shard.get("gaps"):
            gaps.extend(redact(str(item))[0] for item in shard["gaps"])
        if location is not None:
            lines = opened.lines
            first, last = (1, len(lines)) if entity["kind"] == "source_file" else (
                location["start_line"], location["end_line"])
            start, end = first, min(last, first + max_lines - 1)
            expected = {"kind": "source", "path": location["path"], "file_sha256": location["file_sha256"],
                        "lines": [start, end], "source_custody": location.get("producer_location")}
            if locator is not None:
                if (set(locator) != set(expected) or any(locator[key] != expected[key]
                        for key in expected if key != "lines")):
                    raise ValueError("citation source identity or custody differs from accepted evidence")
                span = locator.get("lines")
                if (not isinstance(span, list) or len(span) != 2 or any(type(n) is not int for n in span)
                        or not 1 <= span[0] <= span[1] <= len(lines)
                        or span[1] - span[0] + 1 > max_lines):
                    raise ValueError("citation source span is invalid")
                if entity["kind"] != "source_file" and (
                        span[0] < location["start_line"] or span[1] > location["end_line"]):
                    raise ValueError("citation span escapes its accepted subject")
                expected["lines"] = span
                start, end = span
            raw = "\n".join(lines[start - 1:end])
            language = subject_language(location["path"])
            if language is not None and entity["kind"] in _SOURCE_KINDS:
                if opened.subjects is None:
                    opened.subjects = {}
                    try:
                        for item in self._subjects(opened.data, location["file_sha256"], language):
                            opened.subjects.setdefault((item.first, item.last), []).append(item)
                    except (SyntaxError, ValueError, RecursionError):
                        pass
                if self.reads_late and language == C_CPP and opened.late is None and (start, end) not in opened.subjects:
                    opened.late = {}
                    try:
                        for item in self._late_subjects(opened.data, location["file_sha256"])[0]:
                            opened.late.setdefault((item.first, item.last), []).append(item)
                    except (ValueError, RecursionError):
                        pass
                complete = opened.subjects.get((start, end)) or (opened.late or {}).get((start, end))
                if complete:
                    subject = min(complete, key=lambda item: (item.kind != "module", item.name))
                    source_subject = {**subject.record(), "complete": True,
                                      "outside_lines": len(lines) - (end - start + 1)}
            private = opened.inside_private_key(start)
            excerpt, was_redacted, unread = _redact_window(
                ("-----BEGIN PRIVATE KEY-----\n" if private else "") + raw, excerpt_cap)
            if private:
                excerpt = excerpt.split("\n", 1)[1]
                was_redacted = excerpt != raw
            category = ("declaration" if entity["index"] in _ROUTING_INDEXES else
                        "source" if entity["kind"] in _SOURCE_KINDS
                        else "scanner_observation" if entity["kind"] == "tool_observation" else "declaration")
            omitted = (start - first) + (last - end)
            if source_subject is not None and source_subject["outside_lines"]:
                gaps.append(f"complete source subject lines {start}-{end}; "
                            f"{source_subject['outside_lines']} file lines outside subject remain unassessed")
            elif omitted:
                gaps.append(f"source excerpt bounded to lines {start}-{end}; {omitted} accepted subject lines omitted")
                truncated = True
        else:
            field = next((key for key in ("result", "checks", "artifact", "headers", "hardening", "tag", "score")
                          if _meaningful(payload.get(key))), None)
            if field is None and entity["kind"] in {"component", "project", "build_action"} and any(
                    payload.get(key) for key in ("root", "build_system", "languages", "frameworks")):
                field = "component_id" if payload.get("component_id") else "build_unit_id" if payload.get("build_unit_id") else None
            if field is None:
                raise ValueError("accepted artifact/fact has no meaningful structured locator")
            expected = {"kind": "artifact" if entity["index"] == "artifacts" else "structured_fact",
                        "pointer": f"/payload/{field}", "artifact_sha256": payload.get("sha256")}
            if locator is not None and dict(locator) != expected:
                raise ValueError("citation artifact/fact locator differs from accepted content")
            raw = json.dumps(payload[field], sort_keys=True)
            rendered_field = (entity["name"]
                              if field == "tag" and payload[field] == "<redacted>" and _is_taxonomy_tag(entity.get("name"))
                              else payload[field])
            excerpt = json.dumps(_redact_data(rendered_field), sort_keys=True)
            was_redacted = excerpt != json.dumps(rendered_field, sort_keys=True)
            excerpt, text_redacted, unread = _redact_window(excerpt, excerpt_cap)
            was_redacted = was_redacted or text_redacted
            category = "declaration" if entity["index"] in {
                "components", "build", "documents", "inventory", *_ROUTING_INDEXES} else "static_fact"
            gaps.append("accepted structured metadata; not proof of implemented or deployed behavior")
        if entity["index"] in _ROUTING_INDEXES:
            gaps.append("tags, priorities and code graph are routing/context only, not control proof")
        build = self._build(entity)
        reference = {
            "schema": "appsec-review/owasp-evidence-reference/1", "run_id": self.scope.run_id,
            "target_snapshot": self.scope.target_snapshot, "component_id": component_id,
            "build_unit_id": build, "environment": "unestablished",
            "source_identity": identity, "entity_kind": entity["kind"],
            "publication": {"manifest_sha256": self.scope.manifest_sha256, "index": entity["index"],
                            "shard_id": entity["shard_id"], "sha256": shard["sha256"]},
            "locator": expected, "content_sha256": digest({
                "identity": identity, "payload": payload, "location": location,
                "locator": expected, "content": raw}),
        }
        omitted = max(0, len(excerpt) - excerpt_cap) + unread
        if omitted:
            gaps.append(f"excerpt character cap reached; {omitted} redacted characters omitted")
            truncated = True
        return {
            "evidence_id": digest(reference), "reference": reference, "category": category,
            "excerpt": excerpt[:excerpt_cap], "redaction": {"rule": REDACTION_RULE, "applied": was_redacted},
            "truncated": truncated, "limitations": gaps,
            "expansion": {"tool": "find", "identity": identity},
            **({"source_subject": source_subject} if source_subject is not None else {}),
        }

    def resolve(self, citation: Mapping[str, Any], *, component_id: str) -> dict[str, Any]:
        try:
            if citation.get("run_id") != self.scope.run_id or citation.get("target_snapshot") != self.scope.target_snapshot:
                raise ValueError("citation run/target isolation mismatch")
            value = self.materialize(str(citation.get("source_identity", "")), component_id=component_id,
                                     locator=citation.get("locator"))
            if value["reference"] != dict(citation):
                raise ValueError("citation publication, scope or recorded content identity changed")
            return value
        except (ValueError, OSError, UnicodeError):
            self.metrics["denials"] += 1
            raise


class QualifiedSubject(ValueError):
    """A function with a class name: whether the text calls it can't be told here, not that it isn't called."""


def prerequisite_binding(primary: Mapping[str, Any], context: Mapping[str, Any]) -> dict[str, Any]:
    """Bind already re-resolved C/C++ caller/callee context, not a call-graph or predicate proof."""
    first, second = primary["reference"], context["reference"]
    if any(first.get(key) != second.get(key) for key in
           ("run_id", "target_snapshot", "component_id", "build_unit_id", "environment")):
        raise ValueError("prerequisite context differs from the primary source scope")
    functions = []
    for record in (primary, context):
        source = record.get("source_subject", {})
        if (record.get("category") != "source" or source.get("language") != c_subjects.LANGUAGE
                or source.get("kind") != "function" or not source.get("complete")):
            raise ValueError("prerequisite context requires complete C/C++ source functions")
        name = source.get("name")
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
            raise QualifiedSubject("qualified source subjects require a semantic prerequisite adapter")
        scan = c_subjects.scan_excerpt(record["excerpt"])
        if (scan.gaps or len(scan.functions) != 1 or scan.functions[0].kind != "function"
                or scan.functions[0].name != name):
            raise ValueError("prerequisite context has ambiguous or unresolved source definitions")
        functions.append(scan.functions[0])
    for caller_index, callee_index, kind in ((1, 0, "caller"), (0, 1, "callee")):
        records = (primary, context)
        callee = functions[callee_index]
        # Scoped/overloaded methods and indirect dispatch need an accepted semantic adapter.
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", callee.name):
            continue
        callee_text = c_subjects.blank_excerpt(records[callee_index]["excerpt"])
        head = callee_text[:callee_text.find("{")]
        if (re.search(r"\bstatic\b", head)
                and first["locator"]["path"] != second["locator"]["path"]):
            continue
        caller_text = c_subjects.blank_excerpt(records[caller_index]["excerpt"])
        body_start = caller_text.find("{") + 1
        body = caller_text[body_start:]
        call = re.search(r"(?<![\w.>:])\b" + re.escape(callee.name) + r"\s*\(", body)
        if call is None:
            continue
        if body[:call.start()].rstrip().endswith((".", "->", "::")):
            continue
        # A local declaration of that name would make even this contextual link ambiguous.
        shadow = re.compile(r"\b" + re.escape(callee.name) + r"\b")
        if shadow.search(caller_text[:body_start]) or shadow.search(body[:call.start()]):
            continue
        prefix = re.split(r"[;{}]", body[:call.start()])[-1].strip()
        words = prefix.replace("*", " ").replace("&", " ").split()
        if prefix != "return" and words and all(re.fullmatch(r"[A-Za-z_]\w*", word) for word in words):
            continue
        return {"kind": kind, "basis": "source_call_context; semantic binding remains analyst_assessed",
                "primary": dict(first), "context": dict(second), "callee_name": callee.name,
                "call_line": records[caller_index]["reference"]["locator"]["lines"][0]
                + caller_text.count("\n", 0, body_start + call.start())}
    raise ValueError("authentic evidence has no source-bound caller/callee prerequisite relationship")


def supported_source(source: Any) -> bool:
    """A recogniser reads Python and C/C++ sources (T-5013); every other language is a named gap."""
    return subject_language(source.path, source.language) is not None


def _file_rounds(files: Mapping[int, Sequence[int]]) -> list[tuple[int, int]]:
    """(file, subject) pairs: the first subject of each file in file order, then the second of each, and so on."""
    return [(file, subject) for _, file, subject in sorted(
        (turn, file, subject) for file, items in files.items() for turn, subject in enumerate(items))]


def _choose_subjects(files: Sequence[Sequence[SourceSubject]], late: Collection[int], cap: int
                     ) -> list[list[int]]:
    """Which subjects of each file get one of ``cap`` places, as ascending positions.

    Controls are served through the kinds of function they look for. Each round gives every kind one place, the
    rarest kind first, and a function counts for all its kinds, so a common kind gets more only after every kind
    has had its turn. Inside a kind the files take turns. Files in ``late`` share what the others leave, except for
    a kind found nowhere else. Call-linked context functions come after every recognised one.
    """
    reviewed = {rule.recognizer for rule in PROCEDURES}

    def kinds_of(item: SourceSubject) -> list[str]:
        return [kind for kind in item.families if kind in reviewed] or ["other"]

    early: dict[str, dict[int, list[int]]] = {}
    delayed: dict[str, dict[int, list[int]]] = {}
    context: list[dict[int, list[int]]] = [{}, {}]
    for file, items in enumerate(files):
        for position, item in enumerate(items):
            if not item.recognized:
                context[file in late].setdefault(file, []).append(position)
                continue
            for kind in kinds_of(item):
                (delayed if file in late else early).setdefault(kind, {}).setdefault(file, []).append(position)
    chosen: set[tuple[int, int]] = set()

    def share(waiting: Mapping[str, Mapping[int, Sequence[int]]]) -> None:
        rounds = {kind: _file_rounds(places) for kind, places in waiting.items()}
        order = sorted(rounds, key=lambda kind: (len(rounds[kind]), rounds[kind][0], kind))
        queues = {kind: iter(rounds[kind]) for kind in order}
        taken = dict.fromkeys(order, 0)
        turn = 0
        while queues and len(chosen) < cap:
            turn += 1
            for kind in order:
                if kind not in queues or taken[kind] >= turn or len(chosen) >= cap:
                    continue
                place = next((item for item in queues[kind] if item not in chosen), None)
                if place is None:
                    del queues[kind]
                    continue
                chosen.add(place)
                for served in kinds_of(files[place[0]][place[1]]):
                    if served in taken:
                        taken[served] += 1

    share({**{kind: value for kind, value in delayed.items() if kind not in early}, **early})
    share(delayed)
    for group in context:
        for place in _file_rounds(group)[:max(0, cap - len(chosen))]:
            chosen.add(place)
    result: list[list[int]] = [[] for _ in files]
    for file, position in sorted(chosen):
        result[file].append(position)
    return result


def _build_order(source: Any, membership: str, component_is_built: bool) -> int:
    """Compiled files, then headers a build read, then files of unknown membership, then files left out.

    The order says where to spend the evidence cap, not that a file is safe or a control does not apply. A
    language without such builds keeps its place beside the compiled files, and so does every file of a
    component that no accepted list shows as built.
    """
    if membership == NOT_COMPILED:
        return 3
    if not component_is_built or subject_language(source.path, source.language) != "c-cpp":
        return 0
    if membership == UNKNOWN:
        return 2
    return 1 if is_header(source.path) else 0


def _marked(record: Mapping[str, Any], subject: SourceSubject, off: Sequence[Range]) -> dict[str, Any]:
    """The evidence of a function with the lines no reviewed build compiled, and without what was recognised there."""
    lines = overlap(((subject.first, subject.last),), off)
    if not lines:
        return dict(record)
    read = subject.record()
    return {**record, "switched_off_lines": [list(item) for item in lines],
            "source_subject": {**record["source_subject"],
                               **{key: read[key] for key in ("recognisers", "entries") if key in read}}}


def component_evidence(resolver: EvidenceResolver, component_id: str, files: Any, settings: OwaspSettings,
                       *, builds: BuildFiles | None = None, omitted_by_kind: dict[str, int] | None = None
                       ) -> tuple[list[dict[str, Any]], list[str]]:
    """Bound discovery reads per component; delivery independently re-verifies selected sources.

    With ``builds``, files a recorded build compiled come first, files known to be in no build only get what the
    others leave, and every source sample carries its ``build_membership``. A file or function that every reviewed
    build left out is no subject, and a chosen function names its ``switched_off_lines``. ``omitted_by_kind``
    receives, for each recogniser, how many matching functions were found but are not in the evidence.

    ``max_discovery_bytes`` bounds what is read of the files no recorded build is known to have compiled. The compiled
    ones are always searched, and whatever is read once that many bytes were read shares the evidence places that the
    files before it leave.
    """
    supported = supported_source
    gaps = []
    index = resolver.subject_index(settings.max_discovery_files * 8)
    records = index.by_component.get(component_id) or _ComponentRecords()
    hints, ambiguous_records = records.hints, index.ambiguous_records
    unresolved_locations = records.unresolved_locations
    if index.unread:
        cut = ", ".join(f"{kind} in {count} index {'part' if count == 1 else 'parts'}"
                        for kind, count in sorted(index.unread.items()))
        gaps.append("accepted subject index scan cap reached; further locations omitted (count unknown): "
                    f"unread {cut}")
    if ambiguous_records:
        noun = "record" if ambiguous_records == 1 else "records"
        gaps.append(f"accepted index record has ambiguous or conflicting ownership; {ambiguous_records} {noun} omitted")
    if unresolved_locations:
        noun = "location" if unresolved_locations == 1 else "locations"
        gaps.append(f"accepted subject location is unresolved; {unresolved_locations} {noun} omitted")
    located = sorted(records.non_subject_by_path.items())
    for path, count in located[:_MAX_NAMED_PATHS]:
        noun = "record" if count == 1 else "records"
        gaps.append(f"{path}: {count} located non-subject {noun} omitted; "
                    "source evidence is selected through the bounded source inventory")
    if len(located) > _MAX_NAMED_PATHS:
        rest = located[_MAX_NAMED_PATHS:]
        gaps.append(f"{sum(count for _, count in rest)} more located non-subject records in {len(rest)} more files "
                    "omitted; source evidence is selected through the bounded source inventory")
    # First-party review (T-165 dispositions; run 2026-11-17-0003 D-owasp_control_assessment-1): sources the
    # configured dispositions place outside first_party (vendored, sdk, generated, test) are not subjects.
    # The exclusion is a named gap with its count; scanners and indexes still cover those trees.
    distinct = list({(source.path, source.identity): source for source in files}.values())
    excluded: dict[str, int] = {}
    for source in distinct:
        disposition = getattr(source, "disposition", FIRST_PARTY)
        if disposition != FIRST_PARTY:
            excluded[disposition] = excluded.get(disposition, 0) + 1
    if excluded:
        detail = ", ".join(f"{name} {count}" for name, count in sorted(excluded.items()))
        gaps.append(f"{sum(excluded.values())} accepted source files {FIRST_PARTY_EXCLUSION} excluded "
                    f"from subject selection ({detail}); their subjects are unassessed")
    ranks, ranks_capped = resolver.file_priorities(settings.max_discovery_files * 8)
    if ranks_capped:
        gaps.append("accepted review priority scan cap reached; files beyond it are read in path order")
    first_party = [source for source in distinct if getattr(source, "disposition", FIRST_PARTY) == FIRST_PARTY]
    reviewed = [source for source in first_party if builds is None or not builds.leaves_out(source.path)]
    if absent := len(first_party) - len(reviewed):
        noun = "source file is" if absent == 1 else "source files are"
        gaps.append(f"{absent} accepted {noun} {NOT_IN_BUILDS}: none of them compiled or included the code, so its "
                    "functions are unassessed; another build may contain them")
    membership = {source.path: builds.membership(source.path) if builds else UNKNOWN for source in distinct}
    built = COMPILED in membership.values()
    ordered = sorted(reviewed,
                     key=lambda source: (not supported(source),
                                         _build_order(source, membership[source.path], built),
                                         source.path not in hints,
                                         ranks.get(source.path, sys.maxsize), source.path, source.identity))
    omitted_files = max(0, len(ordered) - settings.max_discovery_files)
    if omitted_files:
        gaps.append(f"max_discovery_files reached; {omitted_files} accepted files omitted (subject count unknown)")
    remaining = settings.max_discovery_bytes
    # Subjects are chosen before any excerpt is built, so one large file cannot use the whole evidence cap.
    chosen: list[tuple[Any, Mapping[str, Any], list[SourceSubject], tuple[Range, ...]]] = []
    # Functions that act on a remote sender's request, per file; they get places of their own.
    apart: list[tuple[Any, Mapping[str, Any], list[SourceSubject], tuple[Range, ...]]] = []
    switched_off, only_there = 0, 0
    left_out: list[Collection[str]] = []
    unread_files, displaced_hints = 0, 0
    read_bytes, past_budget = 0, set()
    for source in ordered[:settings.max_discovery_files]:
        entity = resolver._entity(source.identity)
        location = entity.get("location")
        if location is None or location["path"] != source.path:
            raise EvidenceRecordError("accepted source inventory disagrees with original source location")
        try:
            owner = resolver._component(entity, component_id)
        except ValueError:
            gaps.append(f"{source.path}: ambiguous source ownership; 1 file omitted (subject count unknown)")
            continue
        if owner != component_id:
            gaps.append(f"{source.path}: unresolved source ownership; 1 file omitted (subject count unknown)")
            continue
        if not supported(source):
            gaps.append(f"{source.path}: unsupported source language; 1 file omitted (subject count unknown); "
                        f"source sha256 {location['file_sha256']}")
            continue
        compiled_file = builds is not None and membership[source.path] == COMPILED
        try:
            data = resolver._source(entity, **({} if compiled_file else {"limit": remaining}))
        except ValueError as exc:
            if str(exc) != "source exceeds excerpt verification bound":
                raise
            gaps.append(f"{source.path}: max_discovery_bytes reached; 1 file omitted (subject count unknown)")
            unread_files += 1
            continue
        read_bytes += len(data)
        if read_bytes > settings.max_discovery_bytes:
            past_budget.add(source.path)
        if not compiled_file:
            remaining -= len(data)
        language = subject_language(source.path, source.language)
        try:
            text = workbench_text(data)
            parsed = resolver._subjects(data, location["file_sha256"], language)
        except (UnicodeError, SyntaxError, ValueError, RecursionError):
            gaps.append(f"{source.path}: accepted {LANGUAGE_LABELS[language]} source parse failure; "
                        "1 file omitted (subject count unknown)")
            continue
        gaps.extend(f"{source.path}: {gap}"
                    for gap in resolver._parse_gaps(text, location["file_sha256"], language))
        line_count = len(text.splitlines())
        verified_hints = []
        for sha256, start_line, end_line, end_column, pinned in hints.get(source.path, ()):
            hint = {"file_sha256": sha256, "start_line": start_line, "end_line": end_line,
                    "end_column": end_column}
            if hint["file_sha256"] != location["file_sha256"]:
                if not pinned:
                    continue  # A scanner may have read other bytes; its record is no hint for this source.
                # The index and the inventory describe different bytes: mixed or altered publications.
                raise EvidenceRecordError("accepted subject index location disagrees with original source")
            if (
                line_count > 0
                and hint["end_line"] == line_count + 1
                and hint.get("end_column") in {0, 1}
                and hint["start_line"] <= line_count
            ):
                hint = {**hint, "end_line": line_count}
            if hint["end_line"] <= max(1, line_count):
                verified_hints.append(hint)
            else:
                displaced_hints += 1
        off = builds.off_lines(source.path, text) if builds and language == c_subjects.LANGUAGE else ()
        try:
            compiled = resolver._subjects(data, location["file_sha256"], language, off) if off else parsed
        except (ValueError, RecursionError):
            off = ()
        if off:
            text, whole = without_lines(text, off), parsed
            parsed = tuple(compiled_definitions(whole, compiled, off))
            still = {(item.first, item.last, item.name) for item in parsed}
            gone = sum(item.recognized and (item.first, item.last, item.name) not in still for item in whole)
            switched_off += gone
            only_there += max(0, sum(item.recognized for item in whole) - gone
                              - sum(item.recognized for item in parsed))
        selected, omitted = select_subjects(parsed, text, max_lines=settings.max_source_lines,
                                           hints=verified_hints, language=language)
        gaps.extend(f"{source.path}: {gap}" for gap in omitted)
        if not any(item.kind == "module" for item in selected):
            kept = {(item.first, item.last, item.name) for item in selected}
            in_functions = {kind for item in parsed if item.kind != "module" for kind in item.families}
            for item in parsed:
                if item.recognized and (item.first, item.last, item.name) not in kept:
                    left_out.append([kind for kind in item.families
                                     if item.kind != "module" or kind not in in_functions])
        if selected:
            chosen.append((source, location, selected, off))
        if found := [item for item in parsed if item.apart]:
            apart.append((source, location, found, off))
    evidence, omitted_subjects, omitted_context, omitted_uncompiled = [], 0, 0, 0
    late = {number for number, (source, *_) in enumerate(chosen)
            if source.path in past_budget or membership[source.path] == NOT_COMPILED}
    places = _choose_subjects([selected for _, _, selected, _ in chosen], late, settings.max_evidence_per_component)
    samples: dict[str, int] = {}
    for (source, location, selected, off), positions in zip(chosen, places):
        label = membership[source.path]
        samples[label] = samples.get(label, 0) + len(positions)
        taken = set(positions)
        omitted_uncompiled += (len(selected) - len(positions)) * (label == NOT_COMPILED)
        for subject in (item for number, item in enumerate(selected) if number not in taken):
            omitted_subjects += subject.recognized
            omitted_context += not subject.recognized
            left_out.append(subject.families)
        if positions:
            locators = [{"kind": "source", "path": source.path, "file_sha256": location["file_sha256"],
                         "lines": [subject.first, subject.last],
                         "source_custody": location.get("producer_location")}
                        for subject in (selected[number] for number in positions)]
            labels = {"build_membership": label} if builds is not None else {}
            evidence.extend({"component_id": component_id, **_marked(value, selected[number], off), **labels}
                            for number, value in zip(positions, resolver.materialize_each(
                                source.identity, component_id=component_id, locators=locators), strict=True))
    if unread_files:
        noun = "file" if unread_files == 1 else "files"
        order = "review-priority order" if ranks else "path order because no accepted review priority ranks them"
        gaps.append(f"discovery byte budget of {settings.max_discovery_bytes} exhausted; {unread_files} supported "
                    f"source {noun} not read (subject count unknown); files are read in {order}")
    if displaced_hints:
        noun = "location" if displaced_hints == 1 else "locations"
        gaps.append(f"accepted subject location ends after its verified source; {displaced_hints} {noun} omitted")
    if omitted_subjects:
        gaps.append(f"evidence cap reached; {omitted_subjects} complete recognized subjects omitted")
    if omitted_context:
        gaps.append(f"evidence cap reached; {omitted_context} call-linked context functions omitted")
    if switched_off or only_there:
        gaps.append(f"{switched_off + only_there} recognized functions are {NOT_IN_BUILDS}: the preprocessor switched "
                    f"off {switched_off} of them completely in every one, and {only_there} matched only on lines it "
                    "switched off; that code is unassessed and another build may contain it")
    if omitted_uncompiled:
        gaps.append(f"evidence cap reached; {omitted_uncompiled} of the omitted functions are in files that no "
                    "recorded build compiled; the other files use the cap first")
    if samples.get(COMPILED) or samples.get(NOT_COMPILED):
        gaps.append(f"source samples by build: {samples.get(COMPILED, 0)} from files a recorded build compiled or "
                    f"included, {samples.get(NOT_COMPILED, 0)} from files no recorded build compiled, "
                    f"{samples.get(UNKNOWN, 0)} from files whose build membership is unknown; a file that no recorded "
                    "build compiled may still be used elsewhere")
    placed = {(source.path, selected[number].first, selected[number].last)
              for (source, _, selected, _), positions in zip(chosen, places) for number in positions}
    own_places, more = _apart_evidence(resolver, component_id, apart, placed, membership if builds else {},
                                       max_lines=settings.max_source_lines)
    left_out.extend((family,) for family in more.elements())
    if omitted_by_kind is not None:
        for families in left_out:
            for kind in families:
                omitted_by_kind[kind] = omitted_by_kind.get(kind, 0) + 1
    extra_ids = sorted(set(records.extras))
    available = min(_MAX_EXTRA_RECORDS, max(0, settings.max_evidence_per_component - len(evidence)))
    if len(extra_ids) > available:
        gaps.append(f"evidence cap reached; {len(extra_ids) - available} accepted non-subject records omitted")
    unreadable: dict[str, list[str]] = {}
    for identity in extra_ids[:available]:
        try:
            value = resolver.materialize(identity, component_id=component_id)
        except ValueError as exc:
            unreadable.setdefault(f"{type(exc).__name__}: {exc}", []).append(identity)
        else:
            evidence.append({"component_id": component_id, **value})
    gaps.extend(f"accepted non-subject record could not be read; {len(found)} omitted, first {found[0]}: {error}"
                for error, found in sorted(unreadable.items()))
    return [*evidence, *own_places], [f"{component_id}: {gap}" for gap in gaps]


def _apart_evidence(resolver: EvidenceResolver, component_id: str,
                    files: Sequence[tuple[Any, Mapping[str, Any], Sequence[SourceSubject], Sequence[Range]]],
                    placed: Collection[tuple[str, int, int]], membership: Mapping[str, str], *, max_lines: int
                    ) -> tuple[list[dict[str, Any]], Counter[str]]:
    """The functions of the families of ``c_subjects.APART`` that are not in the evidence yet.

    They come on top of the evidence cap, up to a bound of their own for each family, so no other control loses a
    function to them. The files take turns, and files that no recorded build compiled come last. The second value
    counts what each family had to leave out.
    """
    omitted: Counter[str] = Counter()
    taken: dict[tuple[int, int], list[str]] = {}
    for family in c_subjects.APART:
        waiting: tuple[dict[int, list[int]], dict[int, list[int]]] = ({}, {})
        for number, (source, _, subjects, _) in enumerate(files):
            for position, item in enumerate(subjects):
                if family not in item.apart or (source.path, item.first, item.last) in placed:
                    continue
                if item.last - item.first + 1 > max_lines:
                    omitted[family] += 1
                    continue
                waiting[membership.get(source.path) == NOT_COMPILED].setdefault(number, []).append(position)
        order = [place for group in waiting for place in _file_rounds(group)]
        omitted[family] += max(0, len(order) - _MAX_APART_SUBJECTS)
        for place in order[:_MAX_APART_SUBJECTS]:
            taken.setdefault(place, []).append(family)
    evidence = []
    in_files: dict[int, list[int]] = {}
    for number, position in sorted(taken):
        in_files.setdefault(number, []).append(position)
    for number, positions in in_files.items():
        source, location, subjects, off = files[number]
        items = [(subjects[position], taken[number, position]) for position in positions]
        records = resolver.materialize_each(source.identity, component_id=component_id, locators=[
            {"kind": "source", "path": source.path, "file_sha256": location["file_sha256"],
             "lines": [item.first, item.last], "source_custody": location.get("producer_location")}
            for item, _ in items])
        for (item, families), record in zip(items, records, strict=True):
            subject = record.get("source_subject") or {}
            if record["truncated"] or subject.get("complete") is not True:
                omitted.update(families)
                continue
            value = _marked(record, item, off)
            value["source_subject"] = {**value["source_subject"],
                                       "recognisers": {family: list(item.apart[family]) for family in sorted(families)}}
            evidence.append({"component_id": component_id, **value,
                             **({"build_membership": membership[source.path]} if source.path in membership else {})})
    return evidence, omitted


def _routing_record(row: Mapping[str, Any]) -> dict[str, Any]:
    payload = row["payload"]
    name = row.get("name")
    canonical = _canonical_tag_name(name, payload.get("tag"))
    return {
        "identity": row["identity"], "kind": row["kind"], "index": row["index"],
        # The entity name is the tag itself (closed vocabulary); the payload copy may be redacted.
        "name": canonical,
        "content_sha256": digest({"payload": payload, "location": row.get("location")}),
        "usage": "routing_only",
        "tag": canonical if canonical is not None else _redact_data(payload.get("tag")),
        "basis": _redact_data(payload.get("basis")), "subject": _redact_data(payload.get("subject")),
        # tag-assignment/1 keeps the assignment id beside the subject; citations name it when present.
        "assignment_id": payload.get("assignment_id") if isinstance(payload.get("assignment_id"), str) else None,
        "evidence": _redact_data(payload.get("evidence", [])),
        "context": _redact_data({key: payload[key] for key in (
            "rank", "score", "scope", "family", "classification", "result", "source", "target",
            "guard", "sink", "entry_point", "frameworks", "language") if key in payload}),
    }


def _context_record(row: Mapping[str, Any]) -> dict[str, Any]:
    """A routing record that also says what the graph or priority row is called and where it is."""
    location = row.get("location") or {}
    record = _routing_record(row)
    if row.get("name"):
        record["label"] = _redact_data(" ".join(str(row["name"]).split()))[:_MAX_CONTEXT_LABEL]
    if location.get("path"):
        record["location"] = {"path": location["path"],
                              "lines": [location.get("start_line"), location.get("end_line")]}
    return record


def _shared_rows(scope: AcceptedScope, shards: Sequence[Mapping[str, Any]], kinds: Sequence[str], budget: int,
                 unread: dict[str, int]) -> Iterator[Mapping[str, Any]]:
    """At most ``budget`` rows of these kinds, one from each shard in turn; ``unread`` gets how many shards hold more."""
    store = scope.store  # Each access builds the selection again from every shard record.
    readers = [iter(store.entities((shard,), kinds=kinds, limit=budget + 1)) for shard in shards]
    waiting, given, cut = readers, 0, 0
    try:
        while waiting:
            still = []
            for reader in waiting:
                row = next(reader, None)
                if row is None:
                    continue
                if given == budget:
                    cut += 1
                    continue
                given += 1
                still.append(reader)
                yield row
            waiting = still
        if cut:
            unread[kinds[0] if len(kinds) == 1 else "other kinds"] = cut
    finally:
        for reader in readers:
            if hasattr(reader, "close"):
                reader.close()


def _component_context(
    scope: AcceptedScope, resolver: EvidenceResolver, cap: int, files: Mapping[str, Sequence[Any]],
    builds: BuildFiles | None,
) -> tuple[dict[str, list[dict[str, Any]]], dict[str, int], dict[str, int], int]:
    """Each component's priority and graph context, at most ``cap`` records, most useful first.

    Both limits are shared. The scan limit is divided between the kinds by weight, and each kind's part between
    the shards one row at a time, so neither a large build nor a frequent kind uses it all; what a kind leaves goes
    to the next. The records of a component are then taken in rounds: a round holds up to ``weight`` rows of each
    kind from each build scope, kinds in ``_CONTEXT_KINDS`` order. When accepted compiler lists show which builds
    read the component's files, the rounds of the other listed builds come after theirs.

    Returns the records, the number of read records left out for each component, the kinds with unread rows (and in
    how many shards), and the number of records with ambiguous ownership.
    """
    shards = tuple(item for key, item in sorted(resolver.shards.items()) if key[0] in _CONTEXT_INDEXES)
    listed = {kind for kind, _ in _CONTEXT_KINDS}
    groups = [((kind,), weight) for kind, weight in _CONTEXT_KINDS]
    # Any other kind is read together, before the two that name most of a program.
    groups.insert(-2, (tuple(sorted(kind.value for kind in EntityKind if kind.value not in listed)), 1))
    preferred = {component_id: builds.scopes_reading(source.path for source in sources) if builds else frozenset()
                 for component_id, sources in files.items()}
    # Sorted (place, record) pairs; a place never repeats inside a component.
    kept: dict[str, list[tuple[tuple[Any, ...], dict[str, Any]]]] = {}
    seen: dict[tuple[str, int, str], int] = {}
    omitted: dict[str, int] = {}
    unread: dict[str, int] = {}
    ambiguous = 0
    # At least ``cap`` rows of each kind, so a target with few components can fill its records from any one of them.
    remaining = cap * max(4 * len(scope.components), sum(weight for _, weight in groups))
    for number, (kinds, weight) in enumerate(groups):
        budget = max(1, remaining * weight // sum(item for _, item in groups[number:])) if remaining else 0
        for row in _shared_rows(scope, shards, kinds, budget, unread):
            remaining -= 1
            if not resolver._original(row):
                continue
            try:
                owners = resolver._component_ids(row)
            except ValueError:
                ambiguous += 1
                continue
            row_scope = row["payload"].get("scope")
            scope_id = str(row_scope.get("scope_id") or "") if isinstance(row_scope, Mapping) else ""
            record = None
            for owner in owners:
                position = seen.get((owner, number, scope_id), 0)
                seen[owner, number, scope_id] = position + 1
                wanted = preferred.get(owner)
                other_build = bool(wanted and builds and scope_id in builds.read_by_scope and scope_id not in wanted)
                place = (other_build, position // weight, number, position % weight, scope_id)
                records = kept.setdefault(owner, [])
                if len(records) == cap:
                    omitted[owner] = omitted.get(owner, 0) + 1
                    if not cap or place > records[-1][0]:
                        continue
                    records.pop()
                record = record or _context_record(row)
                insort(records, (place, dict(record)), key=lambda item: item[0])
    return {owner: [record for _, record in records] for owner, records in kept.items()}, omitted, unread, ambiguous


def _classifying(row: Mapping[str, Any]) -> bool:
    """A component-subject ``target:*`` or facet assignment: the records classification reads (T-5008)."""
    payload = row["payload"]
    subject = payload.get("subject")
    tag = _canonical_tag_name(row.get("name"), payload.get("tag"))
    basis = payload.get("basis")
    if not (isinstance(subject, Mapping) and subject.get("kind") == "component"
            and tag is not None and isinstance(basis, str) and basis in _ROUTING_BASES):
        return False
    namespace = tag.split(":", 1)[0]
    if namespace == "target" and basis != "derived":
        return False
    return namespace in _CLASSIFYING_NAMESPACES or tag in _CLASSIFYING_COMPONENT_TAGS


def _coalesce_classifying(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Coalesce duplicate component-classifying records by canonical tag name with bounded merged evidence."""
    if len(records) <= 1:
        return list(records)
    grouped: dict[str, list[dict[str, Any]]] = {}
    passthrough: list[dict[str, Any]] = []
    for item in records:
        tag = _canonical_tag_name(item.get("name"), item.get("tag"))
        if tag is None:
            passthrough.append(item)
        else:
            grouped.setdefault(tag, []).append(item)
    coalesced: list[tuple[tuple[str, str], dict[str, Any]]] = []
    for tag, group in grouped.items():
        ordered = sorted(
            group,
            key=lambda item: (
                _BASIS_RANK.get(str(item.get("basis") or ""), 99),
                str(item.get("identity") or ""),
                str(item.get("assignment_id") or ""),
            ),
        )
        if len(ordered) == 1:
            primary = ordered[0]
        else:
            primary = dict(ordered[0])
            merged_evidence: list[Any] = []
            seen_evidence: set[str] = set()
            for candidate in ordered:
                ev_items = candidate.get("evidence")
                if not isinstance(ev_items, list):
                    continue
                for ev in ev_items:
                    encoded = json.dumps(ev, sort_keys=True, separators=(",", ":"))
                    if encoded not in seen_evidence:
                        seen_evidence.add(encoded)
                        merged_evidence.append(ev)
                        if len(merged_evidence) >= _MAX_TAG_EVIDENCE:
                            break
                if len(merged_evidence) >= _MAX_TAG_EVIDENCE:
                    break
            primary["evidence"] = merged_evidence
            primary["content_sha256"] = digest({
                "coalesced_identities": [str(item.get("identity") or "") for item in ordered],
                "tag": tag,
                "basis": primary.get("basis"),
                "evidence": merged_evidence,
            })
        coalesced.append(((str(primary.get("identity") or ""), tag), primary))
    coalesced.sort(key=lambda pair: pair[0])
    return [item for _, item in coalesced] + passthrough


def _macros(resolver: EvidenceResolver, files: Sequence[Any], builds: BuildFiles | None) -> Macros | None:
    """The macros of the reviewed builds, or ``None`` when no build has usable compiler records."""
    if builds is None or not builds.recorded:
        return None
    known = {source.path: source for source in files}

    def read(path: str) -> str | None:
        if path not in known:
            return None
        try:
            return workbench_text(resolver._source(resolver._entity(known[path].identity)))
        except (ValueError, UnicodeError):
            return None

    return Macros(builds.recorded, paths=known, read=read, unrecorded=builds.unrecorded, accepted=[
        path for path, item in known.items()
        if getattr(item, "disposition", FIRST_PARTY) == FIRST_PARTY and supported_source(item)])


MAX_INCLUDED = 24  # reviewed files searched around one file for a definition that an answer calls missing


def _macro_table(resolver: EvidenceResolver, files: Sequence[Any], macros: Macros, evidence: Sequence[Mapping[str, Any]],
                 recorded: Recorded | None = None) -> tuple[dict[str, Any], list[str]]:
    """The macros of the asked functions, and what the compiler's own records of them settled."""
    known = {source.path: source for source in files
             if getattr(source, "disposition", FIRST_PARTY) == FIRST_PARTY and supported_source(source)}

    def source(path: str) -> SourceText | None:
        try:
            return resolver.source_text(known[path].identity) if path in known else None
        except (ValueError, UnicodeError):
            return None

    def hide(text: str) -> str:
        return redact(text)[0]

    expansions = None if recorded is None else Expansions(recorded, macros, hide)
    found = macro_code.table(macros, evidence, source=source, hide=hide, expansions=expansions)
    files: dict[str, int] = {}
    around: dict[str, list[int]] = {}
    for path in sorted({record["reference"]["locator"]["path"] for record in evidence
                        if (record.get("source_subject") or {}).get("language") == c_subjects.LANGUAGE}):
        numbers = [files.setdefault(known[other].identity, len(files)) for other in macros.included(path)
                   if other in known][:MAX_INCLUDED]
        if numbers:
            around[path] = numbers
    asked = {record["reference"]["locator"]["path"] for record in evidence
             if (record.get("source_subject") or {}).get("language") == c_subjects.LANGUAGE}
    near = asked | {path for path, item in known.items() if item.identity in files}
    return {**found, "files": list(files), "around": around, "readers": {path: macros.labels(path) for path in sorted(asked)},
            "defined": macro_code.indexed(macros, near, hide), "constants": macros.constants(near)}, [] if expansions is None else expansions.summary()


def _left_out(branches: Branches | None, macros: Macros | None, evidence: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """The lines of the asked functions that a build leaves out, and the functions that are in no reviewed build."""
    lines, whole = {}, {}
    for record in evidence if branches is not None and macros is not None else ():
        if "path" in record["reference"]["locator"]:
            entry, everywhere = branches.of(record, macros.recorded, unrecorded=macros.unrecorded)
            lines |= {record["evidence_id"]: entry} if entry else {}
            whole |= {record["evidence_id"]: everywhere} if everywhere else {}
    return {**({"left_out_lines": lines} if lines else {}), **({"not_compiled": whole} if whole else {})}


def _library_files(resolver: EvidenceResolver, components: Sequence[Mapping[str, Any]],
                   names: Mapping[str, str]) -> dict[str, dict[str, str]]:
    """The accepted source files of bundled libraries whose release the dependency analysis identified and looked up."""
    def recorded(index: str, kind: str) -> list[Mapping[str, Any]]:
        shards = tuple(shard for (name, _), shard in resolver.shards.items()
                       if name == index and shard["producer"]["job"] == "job_dependency_intelligence")
        return [row["payload"] for row in resolver.scope.store.entities(shards, kinds=(kind,), limit=None)
                if resolver._original(row)] if shards else []

    lookups = recorded("observations", "tool_observation")
    if not lookups:
        return {}
    owners: dict[str, list[str]] = {}
    for component in components:
        for path in component["paths"]:
            owners.setdefault(path, []).append(component["component_id"])
    return library_files(
        recorded("inventory", "dependency_package"), lookups, owners, {item["component_id"]: {**item, "name": names.get(item["component_id"])} for item in components})


def accepted_inputs(core: RetrievalCore, settings: OwaspSettings, *, manifest_path: Path,
                    builds: BuildFiles | None = None, recorded: Recorded | None = None,
                    branches: Branches | None = None) -> dict[str, Any]:
    scope = accept_manifest(core.run_root, manifest_path=manifest_path,
                            manifest_sha256=core.manifest_sha256, dispositions=settings.source_dispositions,
                            selection=getattr(core, "selection", None))
    resolver = EvidenceResolver(core, scope, max_source_lines=settings.max_source_lines)
    resolver.reads_late = settings.handler_questions
    # A record without an own index is looked up in every shard, and checked in all of them on each reuse.
    if keep_open := getattr(core, "keep_every_shard_open", None):
        keep_open()
    components, evidence, limitations = [], [], []
    macros = _macros(resolver, scope.source_files, builds)
    for (index, shard_id), shard in sorted(resolver.shards.items()):
        limitations.extend(f"{index}/{shard_id}: {redact(str(gap))[0]}" for gap in shard.get("gaps", ()))
    # Read the manifests before any record: a changed manifest fails here, not once per record.
    limitations.extend(resolver.project_files().limitations())
    gaps: list[str] = []
    routes: dict[str, list[dict[str, Any]]] = {item.component_id: [] for item in scope.components}
    # D1: classification reads tag_assignment rows of the tags index under their own cap. A dropped
    # component-level target/facet record is a gap (the class cannot be read), never a limitation.
    tag_shards = tuple(item for key, item in resolver.shards.items() if key[0] == "tags")
    tag_limit = settings.max_tag_records
    tag_scan_complete = True
    ambiguous_routing = 0
    # A shared file's record reaches every owner, so it is built once, and only while an owner has room.
    omitted_tags: dict[str, int] = {}
    file_tags: dict[str, int] = {}
    for number, row in enumerate(scope.store.entities(tag_shards, kinds=("tag_assignment",), limit=tag_limit + 1)):
        if number == tag_limit:
            tag_scan_complete = False
            gaps.append("tag index scan cap reached; target class and facet records may be unread (count unknown)")
            break
        if not resolver._original(row):
            continue
        try:
            owners = resolver._component_ids(row)
        except ValueError:
            ambiguous_routing += 1
            continue
        classifying_row = _classifying(row)
        keep = owners
        if not classifying_row:
            keep = tuple(owner for owner in owners
                         if file_tags.get(owner, 0) < settings.max_evidence_per_component)
            for owner in keep:
                file_tags[owner] = file_tags.get(owner, 0) + 1
            for owner in set(owners) - set(keep):
                omitted_tags[owner] = omitted_tags.get(owner, 0) + 1
        if keep:
            record = {**_routing_record(row), "classifies_component": classifying_row}
            for owner in keep:
                routes[owner].append(dict(record))
    project_rows = sorted(
        (row for row in scope.store.entities(tuple(resolver.shards.values()), kinds=("project",), limit=64)
         if resolver._original(row) and str(row.get("identity") or "").startswith("asr:project:")),
        key=lambda row: (0 if row.get("index") == "components" else 1 if row.get("index") == "source"
                         else 2 if row.get("index") == "build" else 3, str(row.get("identity") or "")),
    )

    def _resolve_project_id(comp: Any, payload: Mapping[str, Any]) -> str:
        explicit = payload.get("project_id")
        if explicit:
            return str(explicit)
        comp_root = (str(comp.root or "").strip("./") or ".")
        for proj in project_rows:
            proj_payload = proj.get("payload") if isinstance(proj.get("payload"), Mapping) else {}
            proj_root = str(proj_payload.get("root") or proj_payload.get("source_dir") or "").strip("./") or "."
            if proj_root == comp_root or comp_root.startswith(proj_root + "/") or proj_root == ".":
                return str(proj["identity"])
        if project_rows:
            return str(project_rows[0]["identity"])
        return str(comp.identity)

    files_by_component: dict[str, list[Any]] = {}
    shared_by_component: dict[str, int] = {}
    unowned: dict[str, int] = {}
    for source in scope.source_files:
        owners = resolver.path_owners(source.path).owners
        if not owners:
            disposition = getattr(source, "disposition", FIRST_PARTY)
            unowned[disposition] = unowned.get(disposition, 0) + 1
        for owner in owners:
            files_by_component.setdefault(owner, []).append(source)
            if len(owners) > 1:
                shared_by_component[owner] = shared_by_component.get(owner, 0) + 1
    if unowned:
        detail = ", ".join(f"{name} {count}" for name, count in sorted(unowned.items()))
        limitations.append(f"{sum(unowned.values())} accepted source files belong to no component ({detail}): no "
                           "accepted project lists them and no component folder contains them; they are unassessed")

    # Priority and graph rows are context for packages; their cap is a limitation, not a gap.
    with validation_scope(core.run_root):  # each part is opened once per kind; check its unchanged bytes once
        context, omitted_context, unread, ambiguous_context = _component_context(
            scope, resolver, settings.max_evidence_per_component, files_by_component, builds)
    ambiguous_routing += ambiguous_context
    if unread:
        detail = ", ".join(f"{kind} in {count} index part{'s' if count > 1 else ''}" for kind, count in unread.items())
        limitations.append("routing index scan cap reached; further priority/graph context records may be omitted "
                           f"(count unknown): {detail}")
    if ambiguous_routing:
        limitations.append(
            "accepted routing record has ambiguous or conflicting ownership"
            if ambiguous_routing == 1 else
            f"accepted routing record has ambiguous or conflicting ownership ({ambiguous_routing} records)"
        )

    # Inventory walks are over accepted indices, never the target tree, and stop at named bounds.
    component_names: dict[str, str] = {}
    for component in sorted(scope.components, key=lambda item: item.component_id):
        raw = resolver._entity(component.identity)
        payload = raw["payload"]
        component_names[component.component_id] = str(payload.get("name") or raw.get("name") or "")
        refs = []
        try:
            refs.append(resolver.materialize(component.identity, component_id=component.component_id)["reference"])
        except ValueError as exc:
            limitations.append(f"{component.component_id}: {exc}")
        files = files_by_component.get(component.component_id, [])
        shared = shared_by_component.get(component.component_id, 0)
        if shared:
            limitations.append(f"{component.component_id}: {shared} source {'file' if shared == 1 else 'files'} "
                               "shared with other components by folder or project listing; assessed under each of them")
        cid = component.component_id
        cap = settings.max_evidence_per_component
        raw_classifying = [item for item in routes[cid] if item["classifies_component"]]
        classifying = _coalesce_classifying(raw_classifying)
        classifying_cap = min(settings.max_tag_records, _MAX_CLASSIFYING_TAGS_PER_COMPONENT)
        kept_classifying = classifying[:classifying_cap]
        dropped_classifying = max(0, len(classifying) - len(kept_classifying))
        routing = kept_classifying + [item for item in routes[cid] if not item["classifies_component"]]
        omitted_non_classifying = omitted_tags.get(cid, 0)
        if dropped_classifying:
            gaps.append(f"{cid}: tag record cap omitted {dropped_classifying} target class or facet records; "
                        "the component classification is unread")
        elif omitted_non_classifying:
            limitations.append(f"{cid}: tag record cap reached; {omitted_non_classifying} "
                               "file-level tag records omitted")
        if not tag_scan_complete:
            gaps.append(f"{cid}: tag index scan incomplete; target class and facet records may be unread")
        graph_context = context.get(cid, [])
        if omitted_context.get(cid):
            limitations.append(f"{cid}: routing cap reached; {'at least ' if unread else ''}{omitted_context[cid]} "
                               "priority/graph context records omitted")
        omitted_by_kind: dict[str, int] = {}
        selected, component_gaps = component_evidence(resolver, cid, files, settings, builds=builds,
                                                      omitted_by_kind=omitted_by_kind)
        evidence.extend(selected)
        # Sources outside the first-party disposition are excluded coverage (a gap), not a method limitation.
        # So is code no reviewed build contains.
        excluded = [item for item in component_gaps if FIRST_PARTY_EXCLUSION in item or NOT_IN_BUILDS in item]
        gaps.extend(excluded)
        limitations.extend(item for item in component_gaps if item not in excluded)
        # D2: a component whose accepted sources no recogniser reads has no subjects to assess; the
        # applicability rows name that cause instead of an unresolved class (T-5011/T-5013).
        supported_files = sum(1 for source in files if supported_source(source))
        languages = sorted({subject_language(source.path, source.language) for source in files} - {None})
        source_support = {"supported_files": supported_files, "unsupported_files": len(files) - supported_files,
                          "evidence_count": len(selected), "languages": languages,
                          "recognisers": "python, c-cpp (T-5013)",
                          **({"omitted_subjects": dict(sorted(omitted_by_kind.items()))} if omitted_by_kind else {})}
        tag_subjects: dict[str, set[str]] = {}
        for item in routing:
            tag_key = _canonical_tag_name(item.get("name"), item.get("tag"))
            if tag_key is not None:
                subject = item["subject"] if isinstance(item["subject"], Mapping) else {}
                tag_subjects.setdefault(tag_key, set()).add(str(subject.get("logical_id") or item["identity"]))
        tag_cloud = {
            "usage": "routing_only", "counts": {tag: len(subjects) for tag, subjects in sorted(tag_subjects.items())},
            "count_metric": "distinct_subjects", "counts_are_lower_bounds": True,
            "reading_rule": "Absent tags are unknown, never proof of absence.",
        }
        components.append({
            "target_id": scope.target_snapshot, "project_id": _resolve_project_id(component, payload),
            "component_id": component.component_id, "paths": sorted(source.path for source in files),
            "languages": sorted({source.language for source in files if source.language}),
            "frameworks": _redact_data(list(payload.get("frameworks") or ())),
            "tags": _redact_data(list(payload.get("tags") or ())),
            "evidence": refs, "run_id": scope.run_id, "root": component.root,
            "routing_context": routing,
            "graph_context": graph_context,
            "tag_cloud": tag_cloud,
            "source_support": source_support,
            "tag_records_omitted": dropped_classifying,
            "tag_scan_complete": tag_scan_complete,
            "gaps": [item for item in gaps if item.startswith(cid + ":")],
            "evidence_fingerprint": digest({
                "evidence": [_evidence_content(item) for item in selected],
                "routing_context": routing, "graph_context": graph_context, "tag_cloud": tag_cloud,
                "source_support": source_support,
                "discovery_inventory": sorted((source.path, source.identity) for source in files),
                "coverage": [item for item in limitations if item.startswith(component.component_id + ":")],
                "rules": {"binding": EVIDENCE_RULE, "selection": SELECTION_RULE, "redaction": REDACTION_RULE,
                          "max_source_lines": settings.max_source_lines,
                          "max_discovery_files": settings.max_discovery_files,
                          "max_discovery_bytes": settings.max_discovery_bytes,
                          "max_evidence_per_component": settings.max_evidence_per_component},
            }),
            "limitations": [item for item in limitations if item.startswith(component.component_id + ":")],
        })
    sets = QuestionSets()
    if settings.handler_questions:
        sets = question_sets(resolver, [source for source in scope.source_files
                                        if getattr(source, "disposition", FIRST_PARTY) == FIRST_PARTY], builds, evidence)
    limitations.extend(apply_linked_classes(resolver, components, sets.handlers, builds))
    evidence.extend(sets.evidence)
    gaps.extend(sets.gaps)
    limitations.extend(sets.limitations)
    left_out = _left_out(branches, macros, evidence)
    absent = sorted({source.path for source in scope.source_files if builds is not None
                     and builds.leaves_out(source.path)})
    found: dict[str, Any] = {}
    if macros is not None:
        found, settled = _macro_table(resolver, scope.source_files, macros, evidence, recorded)
        limitations.extend(settled)
    elif recorded is not None:
        gaps.append("recorded macro expansions are not used: no reviewed build has usable compiler records to compare them with")
    libraries = _library_files(resolver, components, component_names)
    scope.verify()
    return {
        "components": components, "evidence": evidence, "input_mode": "accepted_indexes",
        "retrieval_manifest": {"path": scope.manifest_path.relative_to(core.run_root).as_posix(),
                               "sha256": scope.manifest_sha256, "target_snapshot": scope.target_snapshot,
                               **({"view_identity": scope.view_identity,
                                   "selection_sha256": scope.selection.sha256,
                                   "excluded_shards": [{"name": item["name"], "shard_id": item["shard_id"],
                                       "producer": item["producer"]["job"], "disposition": "not_selected"}
                                       for item in scope.excluded_shards]}
                                  if getattr(scope, "selection", None) is not None else {})},
        "limitations": limitations, "gaps": gaps, "retrieval_metrics": dict(resolver.metrics),
        **({"not_in_builds": absent} if absent else {}),
        **({"macros": found} if any(found.get(key) for key in ("entries", "around", "defined")) else {}),
        **({"library_files": libraries} if libraries else {}),
        **({"handlers": sets.handlers} if sets.handlers else {}),
        **({"unread_blocks": sets.unread} if sets.unread else {}),
        **({"messages_not_checked": sets.undefined + sets.unsure} if sets.undefined or sets.unsure else {}),
        **left_out,
    }
