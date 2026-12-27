"""Bounded readers that turn accepted retrieval shards into observed tag assignments.

Every reader queries immutable, hash-verified index shards; none scans the target tree. Producer
text is data: it is matched against pinned rules and never interpreted as an instruction.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import sqlite3
from typing import Any

from appsec_review.jobs.cataloging import (
    MANIFEST_ECOSYSTEMS, MANIFEST_SUFFIX_ECOSYSTEMS, SOURCE_ECOSYSTEMS, manifest_ecosystem,
)
from appsec_review.jobs.component_ownership import Ownership, resolve_ownership
from appsec_review.graph.analyzers import NO_ARGUMENT
from appsec_review.jobs.project_sources import (
    LISTED_BASIS, PROJECT_SUFFIXES, SOLUTION_ECOSYSTEM, SOLUTION_ONLY_BASIS, ProjectListing, ProjectUnreadable,
    project_listing, settle_ownership,
)
from appsec_review.graph.catalog import LANGUAGE_ALIASES
from appsec_review.graph.contract import fact_identity, validate_payload
from appsec_review.graph.crosscheck import SourceFile
from appsec_review.retrieval import EntityKind, LogicalIdentity, SourceLocation
from appsec_review.retrieval.core import resolve_accepted_manifest
from appsec_review.retrieval.index import load_verified_manifest
from appsec_review.retrieval.model import LOCATION_SCHEMA, normalize_relative_path
from appsec_review.retrieval.source_resolution import read_source_bytes, source_native
from appsec_review.retrieval.source_text import WINDOWS_1252, decode_source_text
from appsec_review.review.dispositions import FIRST_PARTY, SourceDispositions
from appsec_review.storage import canonical_json
from appsec_review.storage.validation import verified_digest
from appsec_review.swift_policy import SWIFT_KNOWN_GAP, is_swift_language, is_swift_path

from .behavior import SelectionCards
from .privacy_accessors import ReadSite, _classified_pii_read, read_assignments, servlet_call
from .taxonomy import (
    CapabilityRules, TaxonomyError, Vocabulary, assignment, merge_assignments, normalize_cert, normalize_cwe, segment,
)


TAG_INDEX = "tags"
_NO_PROJECT = "unowned: no project lists the file and only solution files share its folder"
REQUIRED_INDEXES = ("source", "observations", "components")
_SEVERITIES = {"critical", "high", "medium", "low"}
_NON_FINDING_CATEGORIES = {"software_inventory", "tool_diagnostic"}
_REVIEW_SIGNAL_MARKER = "appsec-review.review-signal."
_ADVISORY_ID_RE = re.compile(r"^(?:CVE|GHSA|OSV|PYSEC|RUSTSEC|GO|DSA|USN|ALAS|RHSA)-", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class Row:
    identity: str
    kind: str
    native_id: str
    name: str
    payload: Mapping[str, Any]
    location: Mapping[str, Any] | None


_SOURCE = "json_extract({}.payload_json, '$.syntax.source_identity')"
# ``syntax_lookup`` starts with the source file, so the calls are looked up file by file. The list of files comes from
# the index as well: each step jumps to the next one, and the last row is NULL, for nodes that name no file.
_INDEXED_WRITTEN_CALLS = f"""e.identity IN (
    WITH RECURSIVE sources(source) AS (
        SELECT (SELECT {_SOURCE.format("n")} FROM entities n INDEXED BY syntax_lookup WHERE n.kind = 'ast_node'
                AND {_SOURCE.format("n")} IS NOT NULL ORDER BY 1 LIMIT 1)
        UNION ALL
        SELECT (SELECT {_SOURCE.format("n")} FROM entities n INDEXED BY syntax_lookup WHERE n.kind = 'ast_node'
                AND {_SOURCE.format("n")} > sources.source ORDER BY 1 LIMIT 1)
        FROM sources WHERE sources.source IS NOT NULL)
    SELECT c.identity FROM sources CROSS JOIN entities c INDEXED BY syntax_lookup WHERE c.kind = 'ast_node'
    AND {_SOURCE.format("c")} IS sources.source
    AND json_extract(c.payload_json, '$.syntax.category') = 'call_expression'
    AND json_extract(c.payload_json, '$.syntax.written_name') IN ({{}}))"""


class AcceptedIndexes:
    """The accepted manifest for one run, excluding any earlier tag shards."""

    def __init__(self, run_root: Path, *, manifest_path: Path | None = None,
                 manifest_sha256: str | None = None):
        self.run_root = Path(run_root)
        if manifest_path is None or manifest_sha256 is None:
            manifest_path, manifest_sha = resolve_accepted_manifest(self.run_root)
        else:
            manifest_sha = manifest_sha256
        self.manifest, self.manifest_sha256 = load_verified_manifest(self.run_root, manifest_path, manifest_sha)
        self.manifest_path = manifest_path
        self.target_snapshot = str(self.manifest["target_snapshot"])
        self.identities = [dict(item) for item in self.manifest["indexes"] if item["name"] != TAG_INDEX]

    def shards(self, name: str) -> list[Mapping[str, Any]]:
        return sorted((item for item in self.identities if item["name"] == name),
                      key=lambda item: str(item.get("shard_id", "default")))

    def _open(self, identity: Mapping[str, Any]) -> sqlite3.Connection:
        path = (self.run_root / str(identity["relative_path"])).resolve()
        if self.run_root.resolve() not in path.parents or not path.is_file():
            raise ValueError(f"index is unavailable: {identity['name']}/{identity.get('shard_id')}")
        try:
            verified_digest(self.run_root, path, str(identity["sha256"]))
        except ValueError as exc:
            raise ValueError(f"index integrity mismatch: {identity['name']}/{identity.get('shard_id')}") from exc
        database = sqlite3.connect(f"file:{path.as_posix()}?mode=ro&immutable=1", uri=True)
        database.row_factory = sqlite3.Row
        database.execute("PRAGMA query_only=ON")
        return database

    def rows(self, identity: Mapping[str, Any], kinds: tuple[str, ...], limit: int) -> tuple[list[Row], bool]:
        """Return at most ``limit`` entities of ``kinds`` in identity order, and whether the bound was hit."""
        placeholders = ",".join("?" for _ in kinds)
        return self._rows(identity, f"e.kind IN ({placeholders})", kinds, limit)

    def written_calls(self, identity: Mapping[str, Any], names: tuple[str, ...], limit: int) -> tuple[list[Row], bool]:
        """Bound the matching syntax calls, not every identifier or every node in the syntax tree."""
        placeholders = ",".join("?" for _ in names)
        with self._open(identity) as database:
            indexed = database.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'syntax_lookup'").fetchone() is not None
        # ``+`` keeps SQLite from walking every node in identity order to look for these few.
        return self._rows(identity, _INDEXED_WRITTEN_CALLS.format(placeholders) if indexed else
                          "e.kind = 'ast_node' AND "
                          "json_extract(e.payload_json, '$.syntax.category') = 'call_expression' AND "
                          f"json_extract(e.payload_json, '$.syntax.written_name') IN ({placeholders})", names, limit,
                          order="+e.identity" if indexed else "e.identity")

    def _rows(self, identity: Mapping[str, Any], predicate: str, values: tuple[str, ...],
              limit: int, *, order: str = "e.identity") -> tuple[list[Row], bool]:
        with self._open(identity) as database:
            hits = database.execute(
                "SELECT e.identity, e.kind, e.native_id, e.name, e.payload_json, l.path, l.file_sha256, "
                "l.start_byte, l.end_byte, l.start_line, l.end_line, l.start_column, l.end_column, "
                "l.target_snapshot, l.mapping_method, l.confidence "
                ", l.ambiguous, l.producer_location_json "
                f"FROM entities e LEFT JOIN locations l ON l.entity_id = e.identity "
                f"WHERE {predicate} ORDER BY {order} LIMIT ?", (*values, limit + 1)).fetchall()
        rows = []
        for value in hits[:limit]:
            location = None
            if value["path"] is not None:
                location = {key: value[key] for key in (
                    "path", "file_sha256", "start_byte", "end_byte", "start_line", "end_line",
                    "start_column", "end_column", "target_snapshot", "mapping_method", "confidence")}
                if identity["name"] in {"graph", "analysis"}:
                    location["ambiguous"] = bool(value["ambiguous"])
                    location["producer_location"] = json.loads(value["producer_location_json"])
            rows.append(Row(value["identity"], value["kind"], value["native_id"], value["name"],
                            json.loads(value["payload_json"]), location))
        return rows, len(hits) > limit

    def source_bytes(self, location: Mapping[str, Any]) -> bytes:
        """Resolve only this accepted location, through the existing bounded custody verifier."""
        return read_source_bytes(
            self.run_root, Path(str(self.manifest["target_root"])),
            target_snapshot=self.target_snapshot, path=location["path"], sha256=location["file_sha256"],
            native=source_native(location.get("producer_location", {})))

    def coverage(self, identity: Mapping[str, Any]) -> list[dict[str, Any]]:
        with self._open(identity) as database:
            return [{"area": row["area"], "status": row["status"], "gap": row["gap"]}
                    for row in database.execute("SELECT area, status, gap FROM coverage ORDER BY area, status")]


OWNERSHIP_RULES_VERSION = "appsec-review/component-ownership/2"
OWNERSHIP_STATUSES = ("owned", "shared", "ambiguous", "unowned", "not_applicable")


def ownership_rules() -> dict[str, Any]:
    """Versioned identity of the component-ownership rules, including the central ecosystem tables."""
    tables = {"manifest_names": MANIFEST_ECOSYSTEMS, "manifest_suffixes": MANIFEST_SUFFIX_ECOSYSTEMS,
              "source_suffixes": SOURCE_ECOSYSTEMS}
    return {"version": OWNERSHIP_RULES_VERSION,
            "tables_sha256": hashlib.sha256(canonical_json(tables)).hexdigest()}


def component_topology_sha256(components: Iterable[Mapping[str, Any]], rules: Mapping[str, Any],
                              project_sources: Mapping[str, Any] | None = None) -> str:
    """Hash the component roots, manifests, ecosystems and project source lists with the ownership rules."""
    return hashlib.sha256(canonical_json({"components": [dict(item) for item in components],
                                          "project_sources": dict(project_sources or {}),
                                          "ownership_rules": dict(rules)})).hexdigest()


@dataclass(frozen=True, slots=True)
class Scope:
    """Subjects that every collector shares: the project and the cataloged components."""

    target_snapshot: str
    project: Mapping[str, Any]
    components: tuple[Mapping[str, Any], ...]
    dispositions: SourceDispositions = SourceDispositions()
    listing: ProjectListing = ProjectListing()
    # path -> (folder decision, decision with the project source lists)
    _decisions: dict[str | None, tuple[Ownership, Ownership]] = field(
        init=False, repr=False, compare=False, default_factory=dict)

    def _decide(self, path: str | None) -> tuple[Ownership, Ownership]:
        found = self._decisions.get(path)
        if found is None:
            folder = resolve_ownership(path, self.components)
            near = [item for item in self.components if item["component_id"] in folder.candidates]
            projects = [item for item in near if item.get("ecosystem") != SOLUTION_ECOSYSTEM]
            candidates = folder
            if folder.status == "ambiguous" and projects and len(projects) < len(near):
                candidates = resolve_ownership(path, projects)
            found = self._decisions[path] = (folder, settle_ownership(
                candidates, self.listing.owners.get(path, ()) if path else (), explicit=self.listing.explicit,
                solutions=[item["component_id"] for item in near if item not in projects]))
        return found

    def ownership(self, path: str | None) -> Ownership:
        """Every component that owns ``path``: its folder's component and the projects that list it."""
        return self._decide(path)[1]

    def disagrees(self, path: str | None, component_id: str | None) -> bool:
        """Whether a producer's component contradicts both the folder and the project source lists."""
        folder, decision = self._decide(path)
        return bool(component_id and folder.component_ids and component_id not in folder.component_ids
                    and component_id not in decision.component_ids)

    def subjects(self, kind: str, logical_id: str, path: str | None = None, **extra: Any) -> list[dict[str, Any]]:
        """Return one subject per component the path resolves to, or one unassigned subject.

        A file that project lists give to several components gets one ``shared`` subject that names them
        all: shared code of a large product has tens of owners, and one record per owner would multiply
        every assignment.
        """
        disposition = self.dispositions.classify(path)
        if path is not None and disposition != FIRST_PARTY:
            base: dict[str, Any] = {
                "kind": kind,
                "logical_id": logical_id,
                "component_id": None,
                "project_id": self.project["logical_id"],
                "component_ownership": "unowned",
                "component_ownership_basis": f"source-disposition:{disposition}",
                "path": path,
            }
            base.update({key: item for key, item in extra.items() if item is not None})
            return [base]
        decision = self.ownership(path)
        base = {"kind": kind, "logical_id": logical_id, "component_id": None,
                "project_id": self.project["logical_id"],
                "component_ownership": decision.status,
                "component_ownership_basis": decision.basis}
        if decision.status in {"shared", "ambiguous"}:
            base["component_candidates"] = list(decision.candidates)
        if path:
            base["path"] = path
        base.update({key: item for key, item in extra.items() if item is not None})
        if not decision.component_ids or (decision.basis == LISTED_BASIS and len(decision.component_ids) > 1):
            return [base]
        return [{**base, "component_id": component_id} for component_id in decision.component_ids]

    def component_subject(self, component_id: str) -> dict[str, Any] | None:
        for component in self.components:
            if component["component_id"] == component_id:
                return {"kind": "component", "logical_id": component["logical_id"], "component_id": component_id,
                        "project_id": self.project["logical_id"], "component_ownership": "owned",
                        "component_ownership_basis": "component-subject"}
        return None


def resolve_scope(indexes: AcceptedIndexes, limit: int) -> tuple[Scope, list[str]]:
    gaps: list[str] = []
    project_id = LogicalIdentity.derive(EntityKind.PROJECT, indexes.target_snapshot,
                                        {"scope": "security-tagging", "target_snapshot": indexes.target_snapshot})
    project = {"kind": "project", "logical_id": project_id.value, "component_id": None,
               "project_id": project_id.value, "component_ownership": "not_applicable",
               "component_ownership_basis": "project-subject"}
    components = []
    for identity in indexes.shards("components"):
        rows, truncated = indexes.rows(identity, (EntityKind.COMPONENT.value,), limit)
        if truncated:
            gaps.append(f"components/{identity.get('shard_id')}: component bound {limit} reached")
        for row in rows:
            component_id = row.payload.get("component_id")
            if isinstance(component_id, str) and component_id:
                manifest = row.payload.get("manifest")
                manifest = manifest if isinstance(manifest, str) and manifest else None
                components.append({"component_id": component_id, "logical_id": row.identity,
                                   "root": str(row.payload.get("root") or "."), "manifest": manifest,
                                   "ecosystem": manifest_ecosystem(manifest)})
    components.sort(key=lambda item: (item["component_id"], item["logical_id"]))
    return Scope(indexes.target_snapshot, project, tuple(components)), gaps


def read_project_sources(indexes: AcceptedIndexes, scope: Scope, limit: int) -> tuple[ProjectListing, list[str]]:
    """Read each cataloged project file once, hash-checked, and return who lists which accepted file."""
    known = {str(item["component_id"]) for item in scope.components}
    gaps: list[str] = []
    manifests: list[tuple[str, str, str]] = []
    for identity in indexes.shards("components"):
        for row in indexes.rows(identity, (EntityKind.COMPONENT.value,), limit)[0]:
            component_id, manifest, digest = (row.payload.get(key) for key in (
                "component_id", "manifest", "manifest_sha256"))
            if (component_id not in known or not isinstance(manifest, str)
                    or not manifest.lower().endswith(PROJECT_SUFFIXES)):
                continue
            if not isinstance(digest, str):
                gaps.append(f"project-sources:{manifest}: the catalog records no digest for the project file; "
                            "its source list is unknown")
                continue
            manifests.append((str(component_id), normalize_relative_path(manifest), digest))
    if not manifests:
        return ProjectListing(), gaps
    digests: dict[str, str] = {}
    for identity in indexes.shards("source"):
        rows, truncated = indexes.rows(identity, (EntityKind.SOURCE_FILE.value,), limit)
        if truncated:
            gaps.append(f"project-sources:source_bound: source/{identity.get('shard_id')}: {limit}")
        for row in rows:
            if row.location is not None and row.location.get("target_snapshot") == scope.target_snapshot:
                digests[str(row.location["path"])] = str(row.location["file_sha256"])

    def read(path: str, digest: str | None) -> bytes:
        try:
            return indexes.source_bytes({"path": path, "file_sha256": digest or digests[path]})
        except (OSError, ValueError) as exc:
            raise ProjectUnreadable(str(exc)) from exc

    listing = project_listing(sorted(set(manifests)), digests, read)
    return listing, sorted({*gaps, *listing.gaps()})


def _evidence(row: Row, identity: Mapping[str, Any]) -> dict[str, Any]:
    value: dict[str, Any] = {"ref": row.identity, "index": identity["name"],
                             "shard_id": identity.get("shard_id", "default"), "index_sha256": identity["sha256"]}
    if row.location is not None:
        value.update({"path": row.location["path"], "file_sha256": row.location["file_sha256"],
                      "span": {"start_line": row.location["start_line"], "end_line": row.location["end_line"]},
                      "location": dict(row.location)})
    return value


def _path_tags(rules: CapabilityRules, path: str) -> list[tuple[str, str]]:
    name = PurePosixPath(path).name
    tags = []
    for rule in rules.path_rules:
        names = rule.get("names", ())
        suffixes = tuple(rule.get("suffixes", ()))
        prefixes = tuple(rule.get("prefixes", ()))
        if prefixes and not path.startswith(prefixes):
            continue
        if names or suffixes:
            if not (name in names or (suffixes and name.endswith(suffixes))):
                continue
        tags.extend((tag, rule["id"]) for tag in rule["emit"])
    return tags


def collect_source_facts(indexes: AcceptedIndexes, scope: Scope, vocabulary: Vocabulary,
                         rules: CapabilityRules, limit: int, *,
                         enable_swift: bool = False,
                         dispositions: SourceDispositions | None = None) -> tuple[list[dict[str, Any]], list[str]]:
    """Declared language and configuration-file facts from the cataloged source inventory."""
    active_dispositions = scope.dispositions if dispositions is None else dispositions
    records: list[dict[str, Any]] = []
    gaps: list[str] = []
    for identity in indexes.shards("source"):
        rows, truncated = indexes.rows(identity, (EntityKind.SOURCE_FILE.value,), limit)
        if truncated:
            gaps.append(f"source/{identity.get('shard_id')}: source-file bound {limit} reached")
        for row in rows:
            if row.location is None:
                continue
            path = row.location["path"]
            if active_dispositions.classify(path) != FIRST_PARTY:
                continue
            if not enable_swift and (is_swift_path(path) or is_swift_language(row.payload.get("language"))):
                gaps.append(SWIFT_KNOWN_GAP)
                continue
            subjects = scope.subjects("source_file", row.identity, path)
            evidence = [_evidence(row, identity)]
            emitted: list[tuple[str, str]] = []
            language = row.payload.get("language")
            if isinstance(language, str) and language:
                tag = rules.languages.get(language)
                if tag is None:
                    gaps.append(f"language has no lang tag mapping: {language}")
                else:
                    emitted.append((tag, "catalog-language"))
            emitted.extend(_path_tags(rules, path))
            for subject in subjects:
                for tag, rule_id in emitted:
                    records.append(assignment(
                        vocabulary=vocabulary, tag=tag, basis="declared", subject=subject,
                        producer={"name": "capability-rules", "rule_id": rule_id, "version": rules.sha256},
                        evidence=evidence))
    return records, sorted(set(gaps))


class InexactLocation(ValueError):
    """A well-formed accepted fact whose producer deliberately recorded an inexact span.

    Analyzer diagnostic points (``analyzer-diagnostic-point``, confidence 0.5, zero width) are the
    common case: they belong to this snapshot and are not malformed, but a tag needs an exact span.
    """

    def __init__(self, method: str) -> None:
        super().__init__(f"source location is inexact ({method})")
        self.method = method


_UNAMBIGUOUS_LINE_METHODS = frozenset({
    "codeql-line-only",
    "codeql-sarif-line",
    "codeql-sarif-region",
    "sarif-line-exact",
})


def _is_excluded_disposition_site(row: Row, snapshot: str, dispositions: SourceDispositions) -> bool:
    """Return True when a snapshot-bound, canonically pathed site lies outside ``first_party``."""
    if not dispositions.configured or not isinstance(row.payload, Mapping) or not isinstance(row.location, Mapping):
        return False
    if row.location.get("target_snapshot") != snapshot:
        return False
    raw_path = row.location.get("path")
    file_sha = row.location.get("file_sha256")
    if not isinstance(raw_path, str) or not isinstance(file_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", file_sha):
        return False
    try:
        normalized = normalize_relative_path(raw_path)
    except ValueError:
        return False
    return dispositions.classify(normalized) != FIRST_PARTY


def _needs_line_byte_resolution(row: Row) -> bool:
    return (
        row.kind in {"entry_point", "sink_site"}
        and isinstance(row.location, Mapping)
        and row.location.get("start_byte") is None
        and row.location.get("end_byte") is None
    )


def _materialize_line_bytes(row: Row, snapshot: str, source: SourceFile) -> Row:
    """Resolve exact UTF-8 byte offsets from verified source bytes for an unambiguous line/column site."""
    loc = row.location
    if not isinstance(loc, Mapping):
        raise ValueError("source location is missing")
    if loc.get("target_snapshot") != snapshot:
        raise ValueError("source location belongs to another snapshot")
    raw_path = loc.get("path")
    file_sha = loc.get("file_sha256")
    if not isinstance(raw_path, str) or not isinstance(file_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", file_sha):
        raise ValueError("location requires target snapshot and file sha256")
    norm_path = normalize_relative_path(raw_path)
    start_line = loc.get("start_line")
    end_line = loc.get("end_line")
    if type(start_line) is not int or type(end_line) is not int or start_line < 1 or end_line < start_line:
        raise ValueError("source location coordinates are malformed")
    start_col = loc.get("start_column")
    end_col = loc.get("end_column")
    has_cols = type(start_col) is int and type(end_col) is int
    no_cols = start_col is None and end_col is None
    if not (has_cols or no_cols) or (has_cols and (start_col < 1 or end_col < 1)):
        raise ValueError("source location coordinates are malformed")
    method = loc.get("mapping_method")
    raw_conf = loc.get("confidence")
    if not isinstance(method, str) or not method.strip() or type(raw_conf) not in {int, float}:
        raise ValueError("invalid location mapping metadata")
    conf = float(raw_conf)
    if not 0.0 <= conf <= 1.0:
        raise ValueError("invalid location mapping metadata")
    ambiguous = bool(loc.get("ambiguous", False))
    line_method_ok = method in _UNAMBIGUOUS_LINE_METHODS and 0.0 < conf <= 1.0
    if ambiguous:
        if conf != 1.0:
            raise InexactLocation(method)
        raise ValueError("source location is ambiguous")
    if conf != 1.0 and not line_method_ok:
        raise InexactLocation(method)
    if has_cols:
        sb = source.offset(start_line, start_col)
        eb = source.offset(end_line, end_col)
        if sb is None or eb is None:
            raise ValueError("accepted lines/columns do not resolve to source bytes")
        resolved_start_col, resolved_end_col = start_col, end_col
    else:
        if end_line > source.line_count:
            raise ValueError("accepted lines do not resolve to source bytes")
        sb = source.line_starts[start_line - 1]
        eb = source.line_starts[end_line] - 1 if end_line < source.line_count else source.size
        if eb > sb and source.data[eb - 1 : eb] == b"\r":
            eb -= 1
        end_line_start = source.line_starts[end_line - 1]
        end_line_bytes = source.data[end_line_start:eb]
        try:
            end_line_text = end_line_bytes.decode("utf-8")
        except UnicodeDecodeError:
            if decode_source_text(source.data).encoding != WINDOWS_1252:
                raise
            end_line_text = end_line_bytes.decode("utf-8", errors="surrogateescape")  # as SourceFile.offset counts
        resolved_start_col = 1
        resolved_end_col = 1 + len(end_line_text.encode("utf-16-le", errors="surrogatepass")) // 2
    if eb <= sb:
        raise InexactLocation(method)
    resolved_loc = {
        "producer_location": {},
        **loc,
        "path": norm_path,
        "start_byte": sb,
        "end_byte": eb,
        "start_column": resolved_start_col,
        "end_column": resolved_end_col,
        "confidence": conf,
        "ambiguous": False,
    }
    return replace(row, location=resolved_loc)


def _exact_location(row: Row, snapshot: str) -> SourceLocation:
    if not isinstance(row.location, Mapping):
        raise ValueError("source location is missing")
    location = SourceLocation(**row.location)
    numeric = ("start_byte", "end_byte", "start_line", "end_line", "start_column", "end_column")
    if any(type(row.location[key]) is not int for key in numeric):
        raise ValueError("source location coordinates are malformed")
    if location.target_snapshot != snapshot:
        raise ValueError("source location belongs to another snapshot")
    line_located_ok = (
        not location.ambiguous
        and location.mapping_method in _UNAMBIGUOUS_LINE_METHODS
        and 0.0 < location.confidence <= 1.0
        and location.end_byte > location.start_byte
    )
    if (not line_located_ok and location.confidence != 1.0) or location.end_byte <= location.start_byte:
        raise InexactLocation(str(location.mapping_method))
    if location.ambiguous:
        raise ValueError("source location is ambiguous")
    return location


def _graph_location(row: Row, snapshot: str, *, allow_line_native_identity: bool = False) -> SourceLocation:
    """Recheck the graph contract and identity, never trusting a published eligibility flag alone."""
    validate_payload(row.payload)
    if row.kind != row.payload["family"] or row.kind not in {"entry_point", "sink_site", "call_site"}:
        raise ValueError("family differs from the accepted entity kind")
    location = _exact_location(row, snapshot)
    if (location.schema != LOCATION_SCHEMA
            or not all(v is None or isinstance(v, str) for v in row.payload["producer"].values())
            or any(not all(isinstance(v, str) for v in pin.values()) for pin in row.payload["upstream"])):
        raise ValueError("graph provenance is malformed")
    result = row.payload["result"]
    scope = row.payload["scope"]
    if (not isinstance(scope["scope_id"], str) or not isinstance(scope["language"], str)
            or not scope["language"] or any(scope[key] is not None
            and (not isinstance(scope[key], str) or not scope[key]) for key in ("component_id", "build_unit_id"))):
        raise ValueError("graph scope identities are malformed")
    base_fields: dict[str, Any] = {}
    if row.kind == "call_site":
        base_fields.update(caller_symbol=result["caller"]["symbol"], callee_name=result["callee"]["display"])
        LogicalIdentity(EntityKind.SYMBOL, base_fields["caller_symbol"])
    else:
        field = "source_class" if row.kind == "entry_point" else "sink_class"
        if not isinstance(result.get(field), str) or not result[field]:
            raise ValueError("operation class is missing")
        base_fields[field] = result[field]
    if row.kind == "sink_site":
        argument = result["argument_index"]
        if argument is not None and (type(argument) is not int or argument < NO_ARGUMENT):
            raise ValueError("sink argument index is invalid")
        # A call without a dangerous argument publishes null, but its identity is built with NO_ARGUMENT.
        base_fields["argument_index"] = NO_ARGUMENT if argument is None else argument
    native = {"scope_id": row.payload["scope"]["scope_id"], "path": location.path,
              "start_byte": location.start_byte, "end_byte": location.end_byte, **base_fields}
    valid_identities = {fact_identity(row.kind, snapshot, native).value}
    if allow_line_native_identity and row.kind != "call_site":
        entity_kind = EntityKind(row.kind)
        line_native = {"scope_id": row.payload["scope"]["scope_id"], "path": location.path,
                       "start_line": location.start_line, "end_line": location.end_line, **base_fields}
        valid_identities.add(LogicalIdentity.derive(entity_kind, snapshot, line_native).value)
        col_native = {**line_native, "start_column": location.start_column, "end_column": location.end_column}
        valid_identities.add(LogicalIdentity.derive(entity_kind, snapshot, col_native).value)
    if row.identity not in valid_identities or row.native_id != row.identity:
        raise ValueError("graph native identity does not resolve to the accepted site")
    return location


def _resolving_span(location: SourceLocation, source: SourceFile) -> bool:
    """Check absolute lines/columns against the exact, hash-verified byte range."""
    start = source.offset(location.start_line, location.start_column)
    end = source.offset(location.end_line, location.end_column)
    return (start, end) == (location.start_byte, location.end_byte)


def _graph_gap_note(note: str) -> str:
    # Normalizer gaps can quote a target-owned name or a whole source expression.
    if "truncated" in note or "bound reached" in note:
        return "producer reported truncated coverage"
    return "producer reported incomplete coverage"


def _site_subjects(scope: Scope, location: SourceLocation) -> list[dict[str, Any]]:
    site = LogicalIdentity.derive(EntityKind.SOURCE_SPAN, scope.target_snapshot, {
        "path": location.path, "sha256": location.file_sha256,
        "start_byte": location.start_byte, "end_byte": location.end_byte})
    return scope.subjects("source_span", site.value, location.path,
                          native_address=f"graph-site:{location.path}:{location.start_byte}:{location.end_byte}")


def collect_graph_facts(indexes: AcceptedIndexes, scope: Scope, vocabulary: Vocabulary,
                        rules: CapabilityRules, limit: int, *,
                        enable_swift: bool = False,
                        selection_cards: SelectionCards | None = None,
                        dispositions: SourceDispositions | None = None) -> tuple[list[dict[str, Any]], list[str]]:
    """Observed operations only: no vulnerability, control-satisfaction or deployment inference.

    The existing per-shard entity bound also bounds graph reads. Source verification holds only
    one bounded file at a time; immutable graph references retain their original producer/scope.
    """
    active_dispositions = scope.dispositions if dispositions is None else dispositions
    records: list[dict[str, Any]] = []
    reads: list[ReadSite] = []
    unsupported_selector = False
    gaps: list[str] = []
    shards = indexes.shards("graph")
    if not shards:
        return [], ["graph-capability:missing_graph: accepted graph index is unavailable"]
    pending: list[tuple[Row, Mapping[str, Any]]] = []
    contents: dict[str, bytes] = {}
    conflicts: set[str] = set()
    for identity in shards:
        gaps.extend(f"graph-capability:producer_coverage: {identity.get('shard_id', 'default')}: {_graph_gap_note(note)}"
                    for note in identity.get("gaps", ()))
        producer = identity.get("producer", {})
        if producer.get("family") == "call_site":
            if (not rules.privacy or producer.get("job") != "job_code_graph_index"
                    or ("language" in producer and LANGUAGE_ALIASES.get(
                        str(producer["language"]).strip().lower()) != "java")):
                continue
            rows, truncated = indexes.rows(identity, ("call_site",), limit)
        else:
            rows, truncated = indexes.rows(identity, ("entry_point", "sink_site"), limit)
        if truncated:
            gaps.append(f"graph-capability:entity_bound: {identity.get('shard_id', 'default')}: {limit}")
        for row in rows:
            content = hashlib.sha256(canonical_json({"kind": row.kind, "native_id": row.native_id,
                                                     "payload": row.payload, "location": row.location})).digest()
            previous = contents.setdefault(row.identity, content)
            if previous != content:
                conflicts.add(row.identity)
            if row.kind == "call_site":
                result = row.payload.get("result") if isinstance(row.payload, Mapping) else None
                if not isinstance(result, Mapping) or not servlet_call(result):
                    continue
            pending.append((row, identity))
    if not pending:
        gaps.append("graph-capability:missing_site_facts: accepted graph contains no entry_point or sink_site facts")
    cached_key: bytes | None = None
    cached_source: SourceFile | None = None
    cached_error: str | None = None
    inexact: Counter[tuple[str, str, str]] = Counter()
    for row, identity in sorted(pending, key=lambda item: (
            str((item[0].location or {}).get("path", "")), item[0].identity,
            str(item[1].get("shard_id", "default")))):
        def gap(reason: str, detail: str) -> None:
            ref = (row.identity if isinstance(row.identity, str) and
                   re.fullmatch(r"asr:[a-z_]+:[0-9a-f]{64}", row.identity) else "invalid-ref")
            gaps.append(f"graph-capability:{reason}: {ref}: {detail}")

        if row.identity in conflicts:
            gap("conflicting_fact", "accepted shards disagree on the same logical fact")
            continue
        if _is_excluded_disposition_site(row, scope.target_snapshot, active_dispositions):
            continue
        line_materialized = False
        if _needs_line_byte_resolution(row):
            loc_map = row.location
            assert isinstance(loc_map, Mapping)
            try:
                validate_payload(row.payload)
                norm_path = normalize_relative_path(str(loc_map.get("path") or ""))
                file_sha = str(loc_map.get("file_sha256") or "")
                if loc_map.get("target_snapshot") != scope.target_snapshot or not re.fullmatch(r"[0-9a-f]{64}", file_sha):
                    raise ValueError("invalid graph site")
            except (ValueError, TypeError, KeyError, AttributeError):
                detail = ("source location belongs to another snapshot" if isinstance(row.location, Mapping)
                          and row.location.get("target_snapshot") != scope.target_snapshot else "invalid graph site")
                gap("malformed_fact", detail)
                continue
            try:
                pre_native = source_native(loc_map.get("producer_location", {}))
            except ValueError:
                gap("source_unresolved", "invalid source provenance")
                continue
            pre_key = canonical_json({"path": norm_path, "sha256": file_sha, "native": pre_native})
            if pre_key != cached_key:
                cached_key, cached_source, cached_error = pre_key, None, None
                try:
                    cached_source = SourceFile(file_sha, indexes.source_bytes({**loc_map, "path": norm_path}))
                except (OSError, ValueError, TypeError, KeyError):
                    cached_error = "source bytes could not be verified"
            if cached_error is not None or cached_source is None:
                gap("source_unresolved", cached_error or "source bytes could not be verified")
                continue
            try:
                row = _materialize_line_bytes(row, scope.target_snapshot, cached_source)
                line_materialized = True
            except InexactLocation as exc:
                method = exc.method if exc.method in {
                    "analyzer-diagnostic-point", "codeql-line-only", "codeql-macro-expansion-site", "codeql-name-scan",
                    *_UNAMBIGUOUS_LINE_METHODS,
                } else "inexact mapping"
                inexact[(str(identity.get("shard_id", "default")), row.kind, method)] += 1
                continue
            except UnicodeError:
                gap("source_unresolved", "source bytes are not decodable text")
                continue
            except (ValueError, TypeError, KeyError, AttributeError) as exc:
                if "accepted lines" in str(exc):
                    gap("source_span_mismatch", "accepted lines/columns do not resolve to the exact byte span")
                else:
                    gap("malformed_fact", "invalid graph site")
                continue
        try:
            location = _graph_location(row, scope.target_snapshot, allow_line_native_identity=line_materialized)
        except InexactLocation as exc:
            # One aggregated gap per shard, family and mapping method, distinct from a real snapshot mismatch.
            method = exc.method if exc.method in {
                "analyzer-diagnostic-point", "codeql-line-only", "codeql-macro-expansion-site", "codeql-name-scan",
                *_UNAMBIGUOUS_LINE_METHODS,
            } else "inexact mapping"
            inexact[(str(identity.get("shard_id", "default")), row.kind, method)] += 1
            continue
        except (ValueError, TypeError, KeyError, AttributeError):
            detail = ("source location belongs to another snapshot" if isinstance(row.location, Mapping)
                      and row.location.get("target_snapshot") != scope.target_snapshot else "invalid graph site")
            gap("malformed_fact", detail)
            continue
        if active_dispositions.classify(location.path) != FIRST_PARTY:
            continue
        eligibility = row.payload["admissibility"]
        for note in row.payload["gaps"]:
            gap("producer_fact_gap", _graph_gap_note(note))
        if eligibility["direct_eligible"] is not True:
            gap("ineligible_fact", ",".join(eligibility["ineligibility_reasons"]))
            continue
        if not enable_swift and (is_swift_path(location.path)
                                 or is_swift_language(row.payload["scope"]["language"])):
            gap("unsupported_language", SWIFT_KNOWN_GAP)
            continue
        field = "source_class" if row.kind == "entry_point" else "sink_class"
        klass = row.payload["result"].get(field)
        language = LANGUAGE_ALIASES.get(row.payload["scope"]["language"].strip().lower())
        matched = [rule for rule in rules.graph_rules
                   if rule["family"] == row.kind and klass in rule["classes"]
                   and ("languages" not in rule or language is not None and language in {
                       LANGUAGE_ALIASES.get(name.strip().lower()) for name in rule["languages"]})]
        if not matched and row.kind != "call_site":
            gap("unmapped_class", f"{row.kind}: no semantics-preserving vocabulary mapping")
            continue
        try:
            native = source_native(location.producer_location)
        except ValueError:
            gap("source_unresolved", "invalid source provenance")
            continue
        key = canonical_json({"path": location.path, "sha256": location.file_sha256, "native": native})
        if key != cached_key:
            cached_key, cached_source, cached_error = key, None, None
            try:
                cached_source = SourceFile(location.file_sha256, indexes.source_bytes(row.location))
            except (OSError, ValueError, TypeError, KeyError):
                cached_error = "source bytes could not be verified"
        if cached_error is not None:
            gap("source_unresolved", cached_error)
            continue
        if cached_source is None or not _resolving_span(location, cached_source):
            gap("source_span_mismatch", "accepted lines/columns do not resolve to the exact byte span")
            continue
        ownership = scope.ownership(location.path)
        component = row.payload["scope"]["component_id"]
        if scope.disagrees(location.path, component):
            gap("component_scope_disagreement", "graph scope and source ownership disagree")
            continue
        if ownership.status in {"ambiguous", "unowned"}:
            gap("component_ownership", _NO_PROJECT if ownership.basis == SOLUTION_ONLY_BASIS else ownership.status)
        subjects = _site_subjects(scope, location)
        producer = identity.get("producer", {})
        src_location = {**row.location, "producer_location": native}
        if location.mapping_method not in ("codeql-location-exact", "codeql-exact", "tree-sitter-call-expression"):
            src_location["mapping_method"] = "verified-graph-span"
        evidence = {**_evidence(row, identity), "graph_family": row.kind,
                    "location": src_location,
                    "graph_producer": dict(row.payload["producer"]), "graph_scope": dict(row.payload["scope"]),
                    "graph_upstream": list(row.payload["upstream"]),
                    "index_producer": {k: producer[k] for k in (
                        "job", "unit", "language", "scope_id", "build_unit_id", "rule", "catalog_release",
                        "family", "kind", "attempt_id") if k in producer and (
                            producer[k] is None or isinstance(producer[k], str))}}
        if rules.privacy and klass in rules.privacy.output_classes and row.kind == "sink_site":
            operand = row.payload["result"].get("operand")
            if isinstance(operand, Mapping) and operand.get("exact") is True:
                loc = operand.get("location")
                if (isinstance(loc, Mapping) and all(loc.get(k) == src_location[k] for k in (
                        "target_snapshot", "path", "file_sha256"))
                        and type(loc.get("start_byte")) is int and type(loc.get("end_byte")) is int
                        and location.start_byte <= loc["start_byte"] < loc["end_byte"] <= location.end_byte):
                    evidence["output_class"] = klass
                    evidence["output_operand"] = {k: loc.get(k) for k in (
                        "target_snapshot", "path", "file_sha256", "start_byte", "end_byte")}
        graph_scope = row.payload["scope"]
        if (rules.privacy and producer.get("job") == "job_code_graph_index"
                and producer.get("scope_id") == graph_scope["scope_id"]
                and producer.get("family", row.kind) == row.kind
                and all(producer.get(k, graph_scope[k]) == graph_scope[k] for k in ("language", "build_unit_id"))):
            read = _classified_pii_read(row.kind, row.payload, cached_source.data, location, rules.privacy)
            if read:
                reads.append(ReadSite(read, {**evidence, "index_producer": {k: producer[k] for k in (
                    "job", "scope_id", "family") if k in producer}}, subjects, producer.get("attempt_id")))
            elif row.kind == "call_site" or row.payload["result"].get("catalog_rule") in (
                    "cpp.source.api.getenv", "cpp.source.api.secure_getenv"):
                unsupported_selector = True
        for rule in matched:
            for tag in rule["emit"]:
                records.extend(assignment(
                    vocabulary=vocabulary, tag=tag, basis="invoked", subject=subject,
                    producer={"name": row.payload["producer"]["name"], "rule_id": rule["id"],
                              "version": rules.sha256, "graph_producer": dict(row.payload["producer"])},
                    evidence=[evidence],
                    flow_role="sink" if row.kind == "sink_site" and vocabulary.namespace(tag).flow_role else None)
                    for subject in subjects)
    for (shard_id, family, method), count in sorted(inexact.items()):
        gaps.append(f"graph-capability:inexact_location: {shard_id}: {count} {family} fact(s) carry an inexact "
                    f"source location ({method}); the sites are not tagged")
    records.extend(read_assignments(reads, vocabulary, rules.sha256, selection_cards or {}))
    if unsupported_selector:
        gaps.append("privacy-read:unsupported_selector: dynamic, unsupported or unmapped accessor selector")
    return merge_assignments(records), sorted(set(gaps))


def producer_key(row: Row, identity: Mapping[str, Any]) -> str:
    producer = identity.get("producer") if isinstance(identity.get("producer"), Mapping) else {}
    if row.payload.get("producer") == "codeql":
        return "codeql"
    if producer.get("job") == "job_ci_configuration_analysis":
        return f"ci:{row.payload.get('tool_id') or producer.get('tool_id') or 'unknown'}"
    return str(row.payload.get("tool_id") or producer.get("producer") or producer.get("tool_id") or "unknown")


def _producer_matches(patterns: tuple[str, ...], key: str) -> bool:
    return any(pattern == "*" or pattern == key or (pattern.endswith("*") and key.startswith(pattern[:-1]))
               for pattern in patterns)


def _parse_cwe_candidate(value: Any, *, allow_bare_int: bool = False) -> list[str]:
    if isinstance(value, bool) or value is None:
        return []
    if isinstance(value, int):
        tag = normalize_cwe(f"CWE-{value}") if value > 0 else None
        return [tag] if tag else []
    if isinstance(value, Mapping):
        return _parse_cwe_candidate(value.get("id") or value.get("cwe_id") or value.get("cwe"), allow_bare_int=True)
    if isinstance(value, (list, tuple, set)):
        found: list[str] = []
        for item in value:
            found.extend(_parse_cwe_candidate(item, allow_bare_int=allow_bare_int))
        return found
    if not isinstance(value, str):
        return []
    text = value.strip()
    if not text:
        return []
    if allow_bare_int and text.isdigit() and int(text) > 0:
        tag = normalize_cwe(f"CWE-{int(text)}")
        return [tag] if tag else []
    lowered = text.lower()
    if lowered.startswith(("external/cwe/", "cwe")):
        direct = normalize_cwe(text)
        if direct is not None:
            return [direct]
        if re.match(r"(?i)^cwe-\d+\s*:", text):
            prefixed = normalize_cwe(text.split(":", 1)[0])
            if prefixed is not None:
                return [prefixed]
    return []


def _sarif_cwe_tags(payload: Mapping[str, Any]) -> list[str]:
    tags: list[str] = []
    for container in (payload.get("rule"), payload):
        properties = container.get("properties") if isinstance(container, Mapping) else None
        if isinstance(properties, Mapping):
            tags.extend(_parse_cwe_candidate(properties.get("tags")))
            tags.extend(_parse_cwe_candidate(properties.get("cwe"), allow_bare_int=True))
    rule_mapping = payload.get("rule_mapping")
    if isinstance(rule_mapping, Mapping):
        tags.extend(_parse_cwe_candidate(rule_mapping.get("cwe"), allow_bare_int=True))
    tags.extend(_parse_cwe_candidate(payload.get("cwe_family"), allow_bare_int=True))
    for key in ("cwe", "cwe_id", "cwe_ids", "cwes"):
        tags.extend(_parse_cwe_candidate(payload.get(key), allow_bare_int=True))
    advisory = payload.get("advisory")
    if isinstance(advisory, Mapping):
        tags.extend(_parse_cwe_candidate(advisory.get("cwes") or advisory.get("cwe"), allow_bare_int=True))
    return sorted(set(tags))


def _cert_tags(row: Row, rule_id: str) -> list[str]:
    tags: list[str] = []
    direct = normalize_cert(rule_id)
    if direct is not None:
        tags.append(direct)
    if "cert" in rule_id.lower():
        for part in re.split(r"[./:]+", rule_id):
            candidate = normalize_cert(part)
            if candidate is not None:
                tags.append(candidate)
    rule_mapping = row.payload.get("rule_mapping")
    if isinstance(rule_mapping, Mapping):
        for field_name in ("cert", "cert_also"):
            raw = rule_mapping.get(field_name)
            items = raw if isinstance(raw, (list, tuple, set)) else ([raw] if raw is not None else [])
            for item in items:
                if isinstance(item, str):
                    candidate = normalize_cert(item)
                    if candidate is not None:
                        tags.append(candidate)
    return sorted(set(tags))


def _advisory_severity(payload: Mapping[str, Any]) -> str:
    raw = payload.get("severity") or payload.get("native_severity")
    if not raw and isinstance(payload.get("observation"), Mapping):
        vuln = payload["observation"].get("vulnerability")
        if isinstance(vuln, Mapping):
            raw = vuln.get("severity")
    severity = str(raw or "unknown").strip().lower()
    if severity == "moderate":
        severity = "medium"
    return severity if severity in _SEVERITIES else "unknown"


def _has_advisory_identifier(payload: Mapping[str, Any]) -> bool:
    for field_name in ("advisory_id", "advisory", "cve", "cve_id"):
        value = payload.get(field_name)
        if isinstance(value, str) and _ADVISORY_ID_RE.match(value.strip()):
            return True
        if isinstance(value, Mapping):
            adv_id = value.get("id") or value.get("advisory_id")
            if isinstance(adv_id, str) and _ADVISORY_ID_RE.match(adv_id.strip()):
                return True
    return str(payload.get("category") or "") in {"vulnerability_matching", "sca"}


def _extract(kind: str, row: Row, rule_id: str, rules: CapabilityRules,
             producer: str = "") -> list[tuple[str, str, str]]:
    """Return ``(tag, basis, rule_id)`` triples produced by a named extractor."""
    if kind == "sarif-rule-cwe-tags":
        return [(tag, "reported", kind) for tag in _sarif_cwe_tags(row.payload)]
    if kind == "cert-rule-id":
        return [(tag, "reported", kind) for tag in _cert_tags(row, rule_id)]
    if kind == "advisory-severity":
        return [(f"vuln:severity:{_advisory_severity(row.payload)}", "reported", kind)]
    if kind == "advisory-metadata":
        if any(r["id"] == "advisory-match" and _producer_matches(tuple(r["producers"]), producer)
               for r in rules.observation_rules):
            return []
        if not _has_advisory_identifier(row.payload):
            return []
        return [
            ("cwe:1395", "reported", kind),
            (f"vuln:severity:{_advisory_severity(row.payload)}", "reported", "advisory-severity"),
        ]
    if kind == "package-capability":
        package = str(row.payload.get("package") or "").strip().lower()
        return [(tag, "declared", rule["id"]) for rule in rules.package_rules
                if package and package in {value.lower() for value in rule["packages"]} for tag in rule["emit"]]
    raise TaxonomyError(f"unknown extractor: {kind}")


def collect_observation_facts(indexes: AcceptedIndexes, scope: Scope, vocabulary: Vocabulary,
                              rules: CapabilityRules, limit: int, *,
                              dispositions: SourceDispositions | None = None
                              ) -> tuple[list[dict[str, Any]], list[str]]:
    """Reported weakness, advisory, and CI capability tags from normalized tool observations."""
    active_dispositions = scope.dispositions if dispositions is None else dispositions
    records: list[dict[str, Any]] = []
    gaps: list[str] = []
    for identity in indexes.shards("observations"):
        rows, truncated = indexes.rows(identity, (EntityKind.TOOL_OBSERVATION.value,), limit)
        if truncated:
            gaps.append(f"observations/{identity.get('shard_id')}: observation bound {limit} reached")
        for row in rows:
            category = str(row.payload.get("category") or "")
            if (category == "tool_diagnostic"
                    or row.payload.get("record_kind") == "scan_summary"
                    or (row.payload.get("finding_capable") is False and category != "software_inventory")):
                continue
            identity_producer = identity.get("producer") if isinstance(identity.get("producer"), Mapping) else {}
            is_dependency_advisory = (
                category in {"software_inventory", "vulnerability_matching", "sca"}
                or identity_producer.get("job") == "job_dependency_intelligence"
                or _has_advisory_identifier(row.payload)
            )
            path = row.location["path"] if row.location else row.payload.get("path")
            if (isinstance(path, str) and path
                    and not is_dependency_advisory
                    and active_dispositions.classify(path) != FIRST_PARTY):
                continue
            key = producer_key(row, identity)
            rule_id = str(row.payload.get("native_rule_id") or row.payload.get("rule_id") or row.name)
            emitted: list[tuple[str, str, str]] = []
            for rule in rules.observation_rules:
                if not _producer_matches(tuple(rule["producers"]), key):
                    continue
                if rule.get("rule_ids") and rule_id not in rule["rule_ids"]:
                    continue
                if rule.get("extract"):
                    emitted.extend(_extract(rule["extract"], row, rule_id, rules, key))
                emitted.extend((tag, "reported", rule["id"]) for tag in rule.get("emit", ()))
            ci_job = None
            if key.startswith("ci:") and row.payload.get("job") and row.location:
                ci_job = {"path": row.location["path"], "job": str(row.payload["job"])}
            subjects = scope.subjects("tool_observation", row.identity, path if isinstance(path, str) else None)
            evidence = [_evidence(row, identity)]
            finding_tags = [item for item in emitted if item[1] == "reported"]
            if (not finding_tags
                    and category not in _NON_FINDING_CATEGORIES
                    and _REVIEW_SIGNAL_MARKER not in rule_id):
                emitted.append(("gap:crosswalk-unmapped", "reported", "unmapped-producer-rule"))
            for tag, basis, source_rule in sorted(set(emitted)):
                producer = {"name": key, "rule_id": rule_id, "mapping_rule": source_rule,
                            "version": rules.sha256}
                if ci_job is not None:
                    producer["ci_job"] = ci_job
                records.extend(assignment(vocabulary=vocabulary, tag=tag, basis=basis, subject=subject,
                                          producer=producer, evidence=evidence) for subject in subjects)
    return records, sorted(set(gaps))


def collect_coverage_gaps(indexes: AcceptedIndexes, scope: Scope, vocabulary: Vocabulary,
                          rules: CapabilityRules) -> tuple[list[dict[str, Any]], list[str]]:
    """Gap tags for every shard that reports incomplete coverage, and for absent required indexes."""
    records: list[dict[str, Any]] = []
    notes: list[str] = []
    for identity in indexes.identities:
        kind = rules.coverage_gaps.get(str(identity["name"]))
        if kind is None:
            continue
        coverage = [row for row in indexes.coverage(identity) if row["status"] != "complete"]
        declared = [str(item) for item in identity.get("gaps", ())]
        if not coverage and not declared:
            continue
        shard_id = str(identity.get("shard_id", "default"))
        parameterized = kind.split(":", 1)[1] in vocabulary.namespaces["gap"].parameterized
        tag = f"{kind}:{segment(shard_id)}" if parameterized else kind
        evidence = [{"ref": f"index:{identity['name']}/{shard_id}", "index": identity["name"],
                     "shard_id": shard_id, "index_sha256": identity["sha256"],
                     "coverage": coverage[:10], "declared_gaps": declared[:10]}]
        records.append(assignment(
            vocabulary=vocabulary, tag=tag, basis="reported", subject=dict(scope.project),
            producer={"name": "retrieval-coverage", "rule_id": f"coverage:{identity['name']}",
                      "version": rules.sha256}, evidence=evidence))
    for name in REQUIRED_INDEXES:
        if indexes.shards(name):
            continue
        kind = rules.coverage_gaps[name]
        parameterized = kind.split(":", 1)[1] in vocabulary.namespaces["gap"].parameterized
        tag = f"{kind}:index-unavailable" if parameterized else kind
        notes.append(f"required index is unavailable in the accepted manifest: {name}")
        records.append(assignment(
            vocabulary=vocabulary, tag=tag, basis="reported", subject=dict(scope.project),
            producer={"name": "retrieval-coverage", "rule_id": f"required:{name}", "version": rules.sha256},
            evidence=[{"ref": f"manifest:{indexes.manifest_sha256}", "index": name, "missing": True,
                       "manifest_sha256": indexes.manifest_sha256}]))
    return records, notes
